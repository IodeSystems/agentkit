package isolation

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countConn counts the bytes this end writes to the link.
type countConn struct {
	io.ReadWriteCloser
	n atomic.Int64
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// legacyConfig is a 1.0 end: no tree.gzip, no window in its Hello (held to
// the fixed 64 KiB), the features 1.0 offered.
func legacyConfig() peerConfig {
	return peerConfig{link: LinkOptions{}.resolved(), version: "1.0",
		features: []string{"pty", "jobs", "expose", "udp", "workspaces", "edit"}}
}

// treeLink is a RemoteScope on a LocalScope, each end with its own config.
type treeLink struct {
	r     *RemoteScope
	local *LocalScope
	dir   string     // scratch for the trees
	wire  *countConn // what the client wrote
	srv   *Peer
	mu    sync.Mutex
	calls map[string]json.RawMessage // the server's last params per method
}

func newTreeLink(t *testing.T, srvCfg, cliCfg peerConfig) *treeLink {
	t.Helper()
	l := &treeLink{local: newLocal(t), dir: t.TempDir(), calls: map[string]json.RawMessage{}}
	a, b := net.Pipe()
	l.wire = &countConn{ReadWriteCloser: a}
	inner := newServer(ServeConfig{Scope: l.local, Tree: l.local}, nil).handle
	l.srv = acceptPeer(b, "box", Identity{ID: "me", Owner: true}, func(ctx context.Context, p *Peer, m string, raw json.RawMessage) (any, error) {
		l.mu.Lock()
		l.calls[m] = raw
		l.mu.Unlock()
		return inner(ctx, p, m, raw)
	}, srvCfg)
	l.r = &RemoteScope{mux: newClientMux(), owns: true}
	p, err := dialPeer(t.Context(), l.wire, l.r.mux.handle, cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	l.r.conn.Store(&scopeConn{p: p})
	t.Cleanup(func() { l.r.Close(); l.srv.Close() })
	return l
}

func (l *treeLink) encoding(method string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var in treeParams
	_ = json.Unmarshal(l.calls[method], &in)
	return in.Encoding
}

// sourceTree is this module's own Go source, up to max bytes: a tree
// that deflates the way a real push does.
func sourceTree(t testing.TB, max int) map[string]string {
	files := map[string]string{}
	total := 0
	filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil || total >= max {
			return filepath.SkipDir
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && p != ".." {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") {
			b, err := os.ReadFile(p)
			if err == nil {
				files[strings.TrimPrefix(p, "../")] = string(b)
				total += len(b)
			}
		}
		return nil
	})
	if total < max/2 {
		t.Fatalf("only %d bytes of source found", total)
	}
	return files
}

func randomTree(n, size int) map[string]string {
	files := map[string]string{}
	for i := range n {
		b := make([]byte, size)
		rand.Read(b)
		files[fmt.Sprintf("blob%d.bin", i)] = string(b)
	}
	return files
}

// pushedBytes is the client's wire bytes for one push of files.
func pushedBytes(t *testing.T, srvCfg, cliCfg peerConfig, files map[string]string) (int64, *treeLink) {
	t.Helper()
	l := newTreeLink(t, srvCfg, cliCfg)
	before := l.wire.n.Load()
	dir := filepath.Join(l.dir, "tree")
	if err := l.r.PushTree(t.Context(), dir, tarOf(t, files, nil)); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != body {
			t.Fatalf("%s did not arrive whole: %d bytes, %v", name, len(got), err)
		}
	}
	return l.wire.n.Load() - before, l
}

func TestAPushedTreeIsGzippedWhenBothEndsOfferIt(t *testing.T) {
	files := sourceTree(t, 2<<20)
	gz, l := pushedBytes(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}), files)
	if enc := l.encoding("tree.push"); enc != "gzip" {
		t.Errorf("both ends offer tree.gzip and the push went as %q", enc)
	}
	plain, l := pushedBytes(t, legacyConfig(), newPeerConfig(LinkOptions{}), files)
	if enc := l.encoding("tree.push"); enc != "" {
		t.Errorf("a 1.0 agent was sent encoding %q", enc)
	}
	t.Logf("2 MiB of this module's source: %d wire bytes gzipped, %d plain (%.1fx)", gz, plain, float64(plain)/float64(gz))
	if gz*2 > plain { // BestSpeed deflates Go source ~3x
		t.Errorf("gzip saved too little: %d wire bytes against %d plain", gz, plain)
	}
}

// Incompressible bytes cost deflate's stored blocks (5 bytes per 64 KiB):
// gzip is never the reason a push is bigger. Allowed: 0.5% plus 4 KiB.
func TestAnIncompressibleTreeIsNotMadeBiggerByGzip(t *testing.T) {
	files := randomTree(8, 256<<10) // 2 MiB
	gz, _ := pushedBytes(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}), files)
	plain, _ := pushedBytes(t, legacyConfig(), newPeerConfig(LinkOptions{}), files)
	t.Logf("2 MiB of random: %d wire bytes gzipped, %d plain", gz, plain)
	if gz > plain+plain/200+4096 {
		t.Errorf("gzip made random bytes bigger: %d wire bytes against %d plain", gz, plain)
	}
}

// Every pairing of a 1.0 end and this build pushes and fetches a tree, and
// a 1.0 end is never sent gzip, nor asked for it.
func TestATreeGoesBothWaysWithAnAgentWithoutTreeGzip(t *testing.T) {
	for name, c := range map[string][2]peerConfig{
		"old agent":  {legacyConfig(), newPeerConfig(LinkOptions{})},
		"old client": {newPeerConfig(LinkOptions{}), legacyConfig()},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pkg1/file1.go": "package x", "a": strings.Repeat("y", 300<<10)}
			_, l := pushedBytes(t, c[0], c[1], files)
			dir := filepath.Join(l.dir, "tree")
			os.WriteFile(filepath.Join(dir, "pkg1/file1.go"), []byte("changed"), 0o644)
			var out bytes.Buffer
			if _, err := l.r.Changes(t.Context(), dir, &out); err != nil {
				t.Fatal(err)
			}
			tr := tar.NewReader(&out)
			h, err := tr.Next()
			if err != nil || h.Name != "pkg1/file1.go" {
				t.Fatalf("changes: %v %v", h, err)
			}
			if l.encoding("tree.push") != "" || l.encoding("tree.changes") != "" {
				t.Errorf("gzip on a link where one end lacks it: push %q, changes %q", l.encoding("tree.push"), l.encoding("tree.changes"))
			}
		})
	}
}

func TestTheWindowIsTheSmallerOfTheTwoEnds(t *testing.T) {
	cfg := func(w int) peerConfig { return newPeerConfig(LinkOptions{Window: w}) }
	for _, c := range []struct {
		name     string
		srv, cli peerConfig
		want     int
	}{
		{"server smaller", cfg(256 << 10), cfg(4 << 20), 256 << 10},
		{"client smaller", cfg(4 << 20), cfg(256 << 10), 256 << 10},
		{"defaults", cfg(0), cfg(0), 1 << 20},
		{"old server", legacyConfig(), cfg(4 << 20), 64 << 10},
		{"old client", cfg(4 << 20), legacyConfig(), 64 << 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := net.Pipe()
			srv := acceptPeer(b, "box", Identity{}, func(context.Context, *Peer, string, json.RawMessage) (any, error) {
				return "pong", nil
			}, c.srv)
			defer srv.Close()
			cl, err := dialPeer(t.Context(), a, nil, c.cli)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			if cl.window() != c.want || srv.window() != c.want {
				t.Fatalf("window: client %d, server %d, want %d", cl.window(), srv.window(), c.want)
			}
			if s := cl.OpenStream(false); s.credit != c.want {
				t.Errorf("a new stream's credit is %d, want %d", s.credit, c.want)
			}
			// The server holds the client to the smaller window, not its
			// own: exactly the window unread is fine, a chunk more fails.
			chunk := base64.StdEncoding.EncodeToString(make([]byte, 32<<10))
			for range c.want / (32 << 10) {
				cl.Notify("stream.data", streamMsg{ID: 101, Data: chunk})
			}
			if err := cl.Call(t.Context(), "ping", nil, nil); err != nil {
				t.Fatalf("a full window failed the link: %v", err)
			}
			cl.Notify("stream.data", streamMsg{ID: 101, Data: chunk})
			select {
			case <-srv.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("a send past the smaller window did not fail the link")
			}
		})
	}
}

// bigFile is a tar of a few small files and then one of size zeros,
// written as it is read. A push stopped at a limit stops reading it, so
// the test's end closes the reader: else the writer stays blocked on its
// next 1 MiB and leaks (it is what a hung run's goroutine dump showed in
// io.(*pipe).write, a bystander, not the hang).
func bigFileTar(t *testing.T, size int64) io.Reader {
	pr, pw := io.Pipe()
	t.Cleanup(func() { pr.Close() })
	go func() {
		tw := tar.NewWriter(pw)
		for _, n := range []string{"a", "d/b"} {
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			tw.Write([]byte("x"))
		}
		tw.WriteHeader(&tar.Header{Name: "d/bomb", Mode: 0o644, Size: size, Typeflag: tar.TypeReg})
		zero := make([]byte, 1<<20)
		for left := size; left > 0; left -= int64(len(zero)) {
			if _, err := tw.Write(zero[:min(left, int64(len(zero)))]); err != nil {
				pw.CloseWithError(err)
				return
			}
		}
		pw.CloseWithError(tw.Close())
	}()
	return pr
}

func manyFilesTar(t *testing.T, n int) io.Reader {
	files := map[string]string{}
	for i := range n {
		files[fmt.Sprintf("d%d/f%d", i%10, i)] = "x"
	}
	return tarOf(t, files, nil)
}

func TestADecompressionBombStopsAtTheLimitAndLeavesNothing(t *testing.T) {
	limits := newPeerConfig(LinkOptions{TreeMaxBytes: 1 << 20, TreeMaxFiles: 100})
	for _, c := range []struct {
		name string
		cli  peerConfig
		tar  func(t *testing.T) io.Reader
	}{
		{"bytes, gzipped", newPeerConfig(LinkOptions{}), func(t *testing.T) io.Reader { return bigFileTar(t, 256<<20) }},
		{"files, gzipped", newPeerConfig(LinkOptions{}), func(t *testing.T) io.Reader { return manyFilesTar(t, 1000) }},
		{"files, plain", legacyConfig(), func(t *testing.T) io.Reader { return manyFilesTar(t, 1000) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newTreeLink(t, limits, c.cli)
			fresh := filepath.Join(l.dir, "fresh", "tree")
			if err := l.r.PushTree(t.Context(), fresh, c.tar(t)); !errors.Is(err, ErrTreeLimit) {
				t.Fatalf("got %v, want ErrTreeLimit", err)
			}
			if _, err := os.Stat(filepath.Join(l.dir, "fresh")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the stopped push left its tree: %v", err)
			}
			// Into a tree that was there: what the push made goes, what
			// was there stays, even a file the push had overwritten.
			old := filepath.Join(l.dir, "old")
			os.MkdirAll(filepath.Join(old, "d"), 0o755)
			os.MkdirAll(filepath.Join(old, "d0"), 0o755)
			for _, f := range []string{"keep", "a", "d0/f0"} {
				os.WriteFile(filepath.Join(old, f), []byte("mine"), 0o644)
			}
			if err := l.r.PushTree(t.Context(), old, c.tar(t)); !errors.Is(err, ErrTreeLimit) {
				t.Fatalf("got %v, want ErrTreeLimit", err)
			}
			var left []string
			filepath.WalkDir(old, func(p string, _ os.DirEntry, _ error) error {
				rel, _ := filepath.Rel(old, p)
				left = append(left, rel)
				return nil
			})
			if strings.Join(left, " ") != ". a d d0 d0/f0 keep" {
				t.Errorf("left in a tree that was there: %v", left)
			}
		})
	}
}

// The limits bind both directions: Changes is bounded by the CLIENT's,
// whatever the far end sends.
func TestChangesOverTheReceiversLimitStopAtTheReceiver(t *testing.T) {
	l := newTreeLink(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{TreeMaxBytes: 1 << 20}))
	dir := filepath.Join(l.dir, "tree")
	if err := l.r.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1"}, nil)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "big"), make([]byte, 4<<20), 0o644)
	var out bytes.Buffer
	if _, err := l.r.Changes(t.Context(), dir, &out); !errors.Is(err, ErrTreeLimit) {
		t.Fatalf("got %v, want ErrTreeLimit", err)
	}
	if out.Len() > 1<<20+64<<10 {
		t.Errorf("%d bytes reached the caller past a 1 MiB limit", out.Len())
	}
}

// LinkOptions reach the link through the public constructors: ServeHost's
// limits bind what a RemoteHost pushes, and the window is the smaller
// end's; an invalid ServeHostConfig.Link fails every call rather than
// serving with other limits.
func TestServeHostAndRemoteHostApplyTheirLinkOptions(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	serve := func(link LinkOptions) func(context.Context) (io.ReadWriteCloser, error) {
		return func(context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			p := ServeHost(b, Identity{ID: "me", Owner: true}, h, ServeHostConfig{Link: link})
			t.Cleanup(func() { p.Close() })
			return a, nil
		}
	}
	rh, err := NewRemoteHost(t.Context(), serve(LinkOptions{Window: 256 << 10, TreeMaxFiles: 10}), RemoteHostOptions{Link: LinkOptions{Window: 512 << 10}, NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	if w := rh.p.window(); w != 256<<10 {
		t.Errorf("window %d, want the server's 256 KiB", w)
	}
	root, err := rh.Root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "tree")
	if err := root.PushTree(t.Context(), dir, manyFilesTar(t, 20)); !errors.Is(err, ErrTreeLimit) {
		t.Errorf("20 files past a host's TreeMaxFiles 10: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stopped push left its tree: %v", err)
	}

	bad, err := NewRemoteHost(t.Context(), serve(LinkOptions{Window: -1}), RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	if _, err := bad.List(t.Context(), ListOptions{}); err == nil || !strings.Contains(err.Error(), "ServeHostConfig.Link") {
		t.Errorf("a host served with an invalid Link answered: %v", err)
	}
}

// Over two hops (client → host → box agent) the host's own limit stops a
// push before the box writes a file past it, and the box leaves nothing.
func TestATreeOverTheHostsLimitLeavesNothingInTheBox(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	rh, err := NewRemoteHost(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		p := ServeHost(b, Identity{ID: "me", Owner: true}, h, ServeHostConfig{Link: LinkOptions{TreeMaxFiles: 50}})
		t.Cleanup(func() { p.Close() })
		return a, nil
	}, RemoteHostOptions{As: "session-a", NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	work := t.TempDir()
	spec := boxSpec
	spec.Mounts = []Mount{{Src: work, RW: true}}
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	dir := filepath.Join(work, "tree")
	if err := b.PushTree(t.Context(), dir, manyFilesTar(t, 200)); !errors.Is(err, ErrTreeLimit) {
		t.Fatalf("got %v, want ErrTreeLimit through both hops", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the box kept part of a stopped push: %v", err)
	}
	if err := b.PushTree(t.Context(), dir, manyFilesTar(t, 40)); err != nil {
		t.Errorf("a push under the limit: %v", err)
	}
}

// failingReader fails its first Read: a source the sender stops on before
// it wrote a byte.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

// What a RemoteScope sends as a bare close, with no data before it, ends
// the far end's call: an empty Put (its CloseWrite races the fs.put call
// to the far end) and a push whose source fails at once (as the host's
// limiter does to its push to the box when it stops a tree before gzip
// flushed a frame). Each hung, at random, until the close was held for
// the call that names its stream (TestACloseThatBeatsTheCallNamingItsStreamIsNotLost
// is the deterministic one).
func TestAnEmptyPutAndAPushStoppedBeforeItsFirstByteEnd(t *testing.T) {
	l := newTreeLink(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for i := range 20 {
		p := filepath.Join(l.dir, fmt.Sprintf("empty%d", i))
		if sum, err := l.r.Put(ctx, p, bytes.NewReader(nil), 0o644); err != nil || sum.Size != 0 {
			t.Fatalf("an empty put: %+v %v", sum, err)
		}
		stop := fmt.Errorf("%w: stopped at once", ErrTreeLimit)
		if err := l.r.PushTree(ctx, filepath.Join(l.dir, fmt.Sprintf("t%d", i)), failingReader{stop}); err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a push stopped before its first byte: %v", err)
		}
	}
}
