package isolation

// Release over a link: the report's counts reach a non-owner without the
// lists (cleanup.go), and the tree host.apply brings back is encoded and
// bounded like tree.changes (treewire.go). A Host stands in for LocalHost
// here so the wire is all that is tested, and no box is needed.

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

// releaseHost is a Host whose Release is release; every other method is
// the nil Host's, and a test that reaches one panics.
type releaseHost struct {
	Host
	release func(ReleaseOptions) (CleanupReport, error)
}

func (h releaseHost) Release(_ context.Context, _ string, opts ReleaseOptions) (CleanupReport, error) {
	return h.release(opts)
}

// applyLink is a RemoteHost on h, each end with its own config: what the
// host wrote to the link, and the host.apply params the client was sent.
type applyLink struct {
	rh    *RemoteHost
	wire  *countConn // what the host wrote
	mu    sync.Mutex
	apply json.RawMessage
}

func newApplyLink(t *testing.T, h Host, id Identity, srvCfg, cliCfg peerConfig) *applyLink {
	t.Helper()
	a, b := net.Pipe()
	l := &applyLink{wire: &countConn{ReadWriteCloser: b}}
	s := &hostServer{h: h, link: id, handles: map[string]*hostHandle{}}
	srv := acceptPeer(l.wire, "host", id, s.handle, srvCfg)
	ctx, stop := context.WithCancel(context.Background())
	rh := &RemoteHost{opts: RemoteHostOptions{NoRedial: true}, ctx: ctx, stop: stop, mux: newClientMux(),
		boxes: map[*remoteBox]bool{}, applies: map[string]func(TreeRef, io.Reader, []string) error{}}
	p, err := dialPeer(t.Context(), a, func(ctx context.Context, p *Peer, m string, raw json.RawMessage) (any, error) {
		if m == "host.apply" {
			l.mu.Lock()
			l.apply = raw
			l.mu.Unlock()
		}
		return rh.handle(ctx, p, m, raw)
	}, cliCfg)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	rh.p = p
	l.rh = rh
	t.Cleanup(func() { rh.Close(); srv.Close() })
	return l
}

func (l *applyLink) encoding() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var in applyParams
	_ = json.Unmarshal(l.apply, &in)
	return in.Encoding
}

// applyHost releases by handing Apply tarBytes, as LocalHost does with a
// pushed tree's changes.
func applyHost(tarBytes []byte) releaseHost {
	return releaseHost{release: func(opts ReleaseOptions) (CleanupReport, error) {
		if err := opts.Apply(TreeRef{Dir: "/w/tree"}, bytes.NewReader(tarBytes), []string{"gone"}); err != nil {
			return CleanupReport{}, err
		}
		return CleanupReport{Box: "b1", Clean: true}, nil
	}}
}

// untar is the files of a tar, by name. It returns its error rather than
// failing the test: Apply runs on the link's goroutine, not the test's.
func untar(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return out, err
		}
		out[h.Name] = string(b)
	}
}

// appliedBytes is the host's wire bytes for one Release that brings files
// back, checking they arrive whole.
func appliedBytes(t *testing.T, srvCfg, cliCfg peerConfig, files map[string]string) (int64, *applyLink) {
	t.Helper()
	var tb bytes.Buffer
	io.Copy(&tb, tarOf(t, files, nil))
	l := newApplyLink(t, applyHost(tb.Bytes()), Identity{ID: "me", Owner: true}, srvCfg, cliCfg)
	before := l.wire.n.Load()
	var got map[string]string
	_, err := l.rh.Release(t.Context(), "b1", ReleaseOptions{Apply: func(where TreeRef, r io.Reader, del []string) error {
		if where.Dir != "/w/tree" || len(del) != 1 || del[0] != "gone" {
			t.Errorf("apply got where %+v deleted %v", where, del)
		}
		var err error
		got, err = untar(r)
		return err
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(files) {
		t.Fatalf("%d files came back, %d sent", len(got), len(files))
	}
	for name, body := range files {
		if got[name] != body {
			t.Fatalf("%s did not come back whole: %d bytes", name, len(got[name]))
		}
	}
	return l.wire.n.Load() - before, l
}

// The tree coming back at Release is the push's mirror: gzip when both
// ends offer tree.gzip, or the way home costs what the push saved.
func TestAReleasedTreeComesBackGzippedWhenBothEndsOfferIt(t *testing.T) {
	files := sourceTree(t, 2<<20)
	gz, l := appliedBytes(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}), files)
	if enc := l.encoding(); enc != encodingGzip {
		t.Errorf("both ends offer tree.gzip and host.apply went as %q", enc)
	}
	plain, l := appliedBytes(t, newPeerConfig(LinkOptions{}), legacyConfig(), files)
	if enc := l.encoding(); enc != "" {
		t.Errorf("a client without tree.gzip was sent encoding %q", enc)
	}
	t.Logf("2 MiB of this module's source back at Release: %d wire bytes gzipped, %d plain (%.1fx)", gz, plain, float64(plain)/float64(gz))
	if gz*2 > plain {
		t.Errorf("gzip saved too little: %d wire bytes against %d plain", gz, plain)
	}
}

// Either end without tree.gzip gets (or sends) a plain tar, and the
// changes still come back whole.
func TestAReleasedTreeIsAPlainTarWhenAnEndLacksTreeGzip(t *testing.T) {
	for name, c := range map[string][2]peerConfig{
		"old client": {newPeerConfig(LinkOptions{}), legacyConfig()},
		"old host":   {legacyConfig(), newPeerConfig(LinkOptions{})},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pkg/a.go": "package a", "big": string(bytes.Repeat([]byte("y"), 300<<10))}
			n, l := appliedBytes(t, c[0], c[1], files)
			if enc := l.encoding(); enc != "" {
				t.Errorf("gzip on a link where one end lacks it: %q", enc)
			}
			if n < 300<<10 {
				t.Errorf("%d wire bytes for 300 KiB: the tar was compressed anyway", n)
			}
		})
	}
}

// The client's own LinkOptions bound what Apply reads, whatever the host
// sends: over them the Release fails with ErrTreeLimit (LocalHost then
// keeps the box), and Apply saw nothing past the limit.
func TestAReleasedTreeOverTheClientsLimitStopsAtTheClient(t *testing.T) {
	var tb bytes.Buffer
	io.Copy(&tb, manyFilesTar(t, 200))
	for name, cfg := range map[string]peerConfig{
		"gzipped": newPeerConfig(LinkOptions{TreeMaxFiles: 50}),
		"plain":   {link: LinkOptions{TreeMaxFiles: 50}.resolved(), version: "1.0", features: legacyConfig().features},
	} {
		t.Run(name, func(t *testing.T) {
			l := newApplyLink(t, applyHost(tb.Bytes()), Identity{ID: "me", Owner: true}, newPeerConfig(LinkOptions{}), cfg)
			seen := 0
			_, err := l.rh.Release(t.Context(), "b1", ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, _ []string) error {
				tr := tar.NewReader(r)
				for {
					if _, err := tr.Next(); err != nil {
						return err
					}
					seen++
				}
			}})
			if !errors.Is(err, ErrTreeLimit) {
				t.Fatalf("200 files past a client's TreeMaxFiles 50: %v", err)
			}
			if seen > 50 {
				t.Errorf("Apply read %d entries past a limit of 50", seen)
			}
		})
	}
}

// A dirty release names what was left to the owner only; a non-owner gets
// how MUCH was left (Left) with the lists emptied, so it can say "1
// process left" without parsing the error's text. The Host here does not
// count: the wire must.
func TestANonOwnerReleaseGetsTheCountsButNotTheList(t *testing.T) {
	dirty := releaseHost{release: func(ReleaseOptions) (CleanupReport, error) {
		r := CleanupReport{Box: "b1", Killed: 1,
			ProcessesLeft: []LeftProcess{{PID: 4242, Argv: []string{"/home/me/bin/server", "--secret-flag"}}},
			PathsLeft:     []string{"/home/me/.cache/box/scratch", "/sys/fs/cgroup/me/box"},
			ListenersLeft: []Listener{{Proto: "tcp", Addr: "127.0.0.1:8080", Port: 8080, PID: 4242}}}
		return r, dirtyError(r)
	}}
	want := LeftCounts{Processes: 1, Paths: 2, Listeners: 1}
	cfg := newPeerConfig(LinkOptions{})

	other := newApplyLink(t, dirty, Identity{ID: "unix:9999"}, cfg, cfg)
	rep, err := other.rh.Release(t.Context(), "b1", ReleaseOptions{})
	if !errors.Is(err, ErrDirty) {
		t.Errorf("a dirty release to a non-owner: %v, want ErrDirty", err)
	}
	if rep.Left != want {
		t.Errorf("a non-owner's counts: %+v, want %+v", rep.Left, want)
	}
	if rep.ProcessesLeft != nil || rep.PathsLeft != nil || rep.ListenersLeft != nil {
		t.Errorf("a non-owner sees what is left: %+v", rep)
	}

	owner := newApplyLink(t, dirty, Identity{ID: "me", Owner: true}, cfg, cfg)
	rep, err = owner.rh.Release(t.Context(), "b1", ReleaseOptions{})
	if !errors.Is(err, ErrDirty) {
		t.Errorf("a dirty release to the owner: %v, want ErrDirty", err)
	}
	if rep.Left != want {
		t.Errorf("the owner's counts: %+v, want %+v", rep.Left, want)
	}
	if len(rep.ProcessesLeft) != 1 || rep.ProcessesLeft[0].PID != 4242 || len(rep.PathsLeft) != 2 || len(rep.ListenersLeft) != 1 {
		t.Errorf("the owner lost the lists: %+v", rep)
	}
}
