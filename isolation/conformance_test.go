package isolation

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Every Scope behaves the same in process and over a link: each scenario
// runs against a LocalScope and against a RemoteScope served by one.

type scopeMaker func(t *testing.T, owner Identity, cfg ServeConfig) Scope

func scopes() map[string]scopeMaker {
	return map[string]scopeMaker{
		"local": func(t *testing.T, _ Identity, cfg ServeConfig) Scope { return cfg.Scope },
		"remote": func(t *testing.T, id Identity, cfg ServeConfig) Scope {
			a, b := net.Pipe()
			srv := ServeScope(b, "box", id, cfg)
			r, err := Connect(t.Context(), a)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.Close(); srv.Close() })
			return r
		},
	}
}

func newLocal(t *testing.T) *LocalScope {
	s := NewLocalScope(LocalConfig{Env: []string{"PATH=" + os.Getenv("PATH")}, Dir: t.TempDir()})
	t.Cleanup(func() { s.Close() })
	return s
}

func eachScope(t *testing.T, fn func(t *testing.T, s Scope, local *LocalScope)) {
	for name, mk := range scopes() {
		t.Run(name, func(t *testing.T) {
			l := newLocal(t)
			fn(t, mk(t, Identity{ID: "me", Owner: true}, ServeConfig{Scope: l, Tree: l}), l)
		})
	}
}

func TestConformanceExecStreamsExitAndBootstrap(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		var out, errb syncBuf
		p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "cat; echo e >&2; exit 4"}, Stdin: strings.NewReader("in\n"), Stdout: &out, Stderr: &errb})
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.Wait()
		if err != nil || st.Code != 4 || out.String() != "in\n" || errb.String() != "e\n" {
			t.Errorf("%+v %v %q %q", st, err, out.String(), errb.String())
		}
		p, _ = s.Exec(t.Context(), ExecSpec{Argv: []string{"no-such-isolation-cmd"}})
		if st, _ := p.Wait(); !st.Bootstrap || st.Code != ExitBootstrap {
			t.Errorf("bootstrap: %+v", st)
		}
	})
}

func TestConformanceAJobOutlivesItsCallerAndReattachesWithAKeyboard(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		ctx, cancel := context.WithCancel(t.Context())
		p, err := s.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo ready; read x; echo got-$x"}, Background: true, Name: "j"})
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		p.Detach()
		var out syncBuf
		h, err := s.Job(t.Context(), p.ID(), 0, &out)
		if err != nil {
			t.Fatal(err)
		}
		out.waitFor("ready\n")
		io.WriteString(h.Stdin(), "k\n")
		st, _ := h.Wait()
		if st.Code != 0 || out.String() != "ready\ngot-k\n" {
			t.Errorf("%+v %q", st, out.String())
		}
	})
}

func TestConformanceSignalAndPromote(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		var out syncBuf
		ctx, cancel := context.WithCancel(t.Context())
		p, _ := s.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Stdout: &out})
		out.waitFor("up")
		if err := p.Background("promoted"); err != nil {
			t.Fatal(err)
		}
		cancel()
		p.Signal(syscall.SIGTERM)
		if st, _ := p.Wait(); st.Signal != "terminated" {
			t.Errorf("%+v", st)
		}
	})
}

func TestConformancePutGetEditAndConflict(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, l *LocalScope) {
		path := filepath.Join(l.exec.dir, "f.txt")
		data := bytes.Repeat([]byte("line\n"), 100000)
		sum, err := s.Put(t.Context(), path, bytes.NewReader(data), 0o644)
		want := sha256.Sum256(data)
		if err != nil || sum.SHA256 != hex.EncodeToString(want[:]) {
			t.Fatalf("%+v %v", sum, err)
		}
		var got bytes.Buffer
		if g, err := s.Get(t.Context(), path, &got); err != nil || g != sum || !bytes.Equal(got.Bytes(), data) {
			t.Fatalf("get %+v %v", g, err)
		}
		os.WriteFile(path, []byte("a\nb\n"), 0o644)
		sha := sha256.Sum256([]byte("a\nb\n"))
		res, err := s.Edit(t.Context(), path, []Edit{{Old: "b", New: "B"}}, hex.EncodeToString(sha[:]))
		if err != nil || !strings.Contains(res.Diff, "+B") {
			t.Fatalf("%+v %v", res, err)
		}
		_, err = s.Edit(t.Context(), path, []Edit{{Old: "a", New: "A"}}, hex.EncodeToString(sha[:]))
		var ce *ConflictError
		if !errors.As(err, &ce) || ce.CurrentSHA != res.SHA256 {
			t.Errorf("conflict: %v", err)
		}
		if _, err := s.Stat(t.Context(), filepath.Join(l.exec.dir, "missing")); !errors.Is(err, ErrNotFound) {
			t.Errorf("missing: %v", err)
		}
	})
}

func TestConformanceDialAndExpose(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		box, _ := net.Listen("tcp", "127.0.0.1:0") // a server "in the box"
		defer box.Close()
		go func() {
			for {
				c, err := box.Accept()
				if err != nil {
					return
				}
				io.WriteString(c, "from-box\n")
				c.Close()
			}
		}()
		c, err := s.Dial(t.Context(), "tcp", box.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if l, _ := bufio.NewReader(c).ReadString('\n'); l != "from-box\n" {
			t.Errorf("dial: %q", l)
		}
		c.Close()
		// Expose: the box listens, the caller's side answers.
		x, err := s.Expose(t.Context(), "tcp", "127.0.0.1:0", func(ctx context.Context) (Conn, error) {
			a, b := net.Pipe()
			go func() { io.WriteString(b, "from-host\n"); b.Close() }()
			return a, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer x.Close()
		addr := x.(interface{ Addr() net.Addr }).Addr().String()
		inbox, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if l, _ := bufio.NewReader(inbox).ReadString('\n'); l != "from-host\n" {
			t.Errorf("expose: %q", l)
		}
	})
}

func TestConformanceTreePushAndChanges(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, l *LocalScope) {
		tr := s.(interface {
			PushTree(context.Context, string, io.Reader) error
			Changes(context.Context, string, io.Writer) ([]string, error)
		})
		dir := filepath.Join(l.exec.dir, "w")
		if err := tr.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1", "b": "2"}, nil)); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "a"), []byte("changed"), 0o644)
		os.Remove(filepath.Join(dir, "b"))
		var out bytes.Buffer
		deleted, err := tr.Changes(t.Context(), dir, &out)
		if err != nil || len(deleted) != 1 || deleted[0] != "b" || out.Len() == 0 {
			t.Errorf("%v %v %d", deleted, err, out.Len())
		}
	})
}

func TestConformanceEventsAndMCP(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, l *LocalScope) {
		if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "cat", Command: []string{"cat"}}}); err != nil {
			t.Fatal(err)
		}
		m, err := s.MCP(t.Context(), "cat")
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(m.Stdio, "ping\n")
		if l, _ := bufio.NewReader(m.Stdio).ReadString('\n'); l != "ping\n" {
			t.Errorf("mcp: %q", l)
		}
		m.Stdio.Close()
		l.Record(Event{Kind: "x"})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		got := make(chan string, 8)
		go s.Events(ctx, 0, func(e Event) { got <- e.Kind })
		for k := range got {
			if k == "x" {
				return
			}
		}
	})
}

// A link that is not the owner's is sideways: with no Authorizer it is
// denied, and the denial is recorded.
func TestASidewaysCallerIsDeniedWithNoAuthorizerAndRecorded(t *testing.T) {
	l := newLocal(t)
	var denied []string
	cfg := ServeConfig{Scope: l, Owner: "session-a", Events: func(e Event) Event {
		if e.Denied != "" {
			denied = append(denied, e.Access.Op)
		}
		return l.Record(e)
	}}
	s := scopes()["remote"](t, Identity{ID: "session-b"}, cfg)
	_, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"true"}})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if len(denied) != 1 || denied[0] != "exec.start" {
		t.Errorf("%v", denied)
	}
	// The owner's link passes.
	own := scopes()["remote"](t, Identity{ID: "session-a"}, cfg)
	p, err := own.Exec(t.Context(), ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
}

func TestTheRootBoxRunsOnlyForTheOwnerOrAnAllow(t *testing.T) {
	l := newLocal(t)
	var unconfined int
	cfg := ServeConfig{Scope: l, Root: true, Events: func(e Event) Event {
		if e.Unconfined && e.Denied == "" {
			unconfined++
		}
		return l.Record(e)
	}}
	if _, err := scopes()["remote"](t, Identity{ID: "agent"}, cfg).Exec(t.Context(), ExecSpec{Argv: []string{"true"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("a non-owner ran in the root box: %v", err)
	}
	p, err := scopes()["remote"](t, Identity{ID: "carl", Owner: true}, cfg).Exec(t.Context(), ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if unconfined != 1 {
		t.Errorf("unconfined execs recorded: %d", unconfined)
	}
}

func TestSetMCPServersIsTheOwnersAndAProjectServerAsksTheAuthorizer(t *testing.T) {
	l := newLocal(t)
	l.SetMCPServers(t.Context(), []MCPServer{{Name: "proj", Command: []string{"cat"}, Source: "project"}})
	asked := ""
	cfg := ServeConfig{Scope: l, Owner: "session-a", Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == OpProjectMCP {
			asked = a.Target
			return Decision{Verdict: Deny, Reason: "not trusted yet"}, nil
		}
		return Decision{Verdict: Allow}, nil
	}}
	s := scopes()["remote"](t, Identity{ID: "agent"}, cfg)
	if err := s.SetMCPServers(t.Context(), nil); !errors.Is(err, ErrDenied) {
		t.Errorf("a non-owner set the MCP config: %v", err)
	}
	if _, err := s.MCP(t.Context(), "proj"); !errors.Is(err, ErrDenied) || asked != "proj" {
		t.Errorf("project server: %v (asked %q)", err, asked)
	}
}

// Listings and the record name paths, argv and peers: a sideways link that
// may not exec may not read them either.
func TestASidewaysCallerCannotListOrReadTheRecord(t *testing.T) {
	l := newLocal(t)
	l.Record(Event{Kind: "access", Access: &Access{Op: "exec.start", Target: "secret-tool"}})
	s := scopes()["remote"](t, Identity{ID: "session-b"}, ServeConfig{Scope: l, Owner: "session-a"})
	if _, err := s.Jobs(t.Context()); !errors.Is(err, ErrDenied) {
		t.Errorf("jobs: %v", err)
	}
	if _, err := s.Listeners(t.Context()); !errors.Is(err, ErrDenied) {
		t.Errorf("listeners: %v", err)
	}
	if _, err := s.MCPServers(t.Context()); !errors.Is(err, ErrDenied) {
		t.Errorf("mcp servers: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var got []Event
	if err := s.Events(ctx, 0, func(e Event) { got = append(got, e) }); !errors.Is(err, ErrDenied) || len(got) != 0 {
		t.Errorf("events: %v %v", err, got)
	}
}

// One ownership predicate: a box agent served with no Owner treats its one
// link as the owner, so the host agent may configure it.
func TestABoxAgentsOnlyLinkMaySetItsMCPConfig(t *testing.T) {
	l := newLocal(t)
	s := scopes()["remote"](t, Identity{}, ServeConfig{Scope: l})
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "c", Command: []string{"cat"}}}); err != nil {
		t.Errorf("%v", err)
	}
	// The person (Identity.Owner) owns a session's box too.
	s2 := scopes()["remote"](t, Identity{ID: "carl", Owner: true}, ServeConfig{Scope: l, Owner: "session-a"})
	if _, err := s2.Jobs(t.Context()); err != nil {
		t.Errorf("the host's owner was sideways: %v", err)
	}
}

// A refused upload returns its refusal: the upload's stream was never
// taken, and the copier must not wait for credit forever.
func TestARefusedPutOfMoreThanTheWindowReturnsTheRefusal(t *testing.T) {
	l := newLocal(t)
	s := scopes()["remote"](t, Identity{ID: "session-b"}, ServeConfig{Scope: l, Owner: "session-a"})
	done := make(chan error, 1)
	go func() {
		_, err := s.Put(t.Context(), filepath.Join(l.exec.dir, "f"), bytes.NewReader(make([]byte, 1<<20)), 0o644)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a refused Put hung")
	}
}

// Streams are forgotten once both ends closed: a long-lived link does not
// grow by a stream table entry per exec.
func TestAFinishedExecLeavesNoStreamOnEitherEnd(t *testing.T) {
	l := newLocal(t)
	a, b := net.Pipe()
	srv := ServeScope(b, "box", Identity{}, ServeConfig{Scope: l})
	r, err := Connect(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer srv.Close()
	for range 20 {
		var out syncBuf
		p, err := r.Exec(t.Context(), ExecSpec{Argv: []string{"echo", "x"}, Stdin: strings.NewReader("in"), Stdout: &out, Stderr: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		p.Wait()
	}
	count := func(p *Peer) int {
		p.smu.Lock()
		defer p.smu.Unlock()
		return len(p.streams)
	}
	// The server's last close frames may still be in flight: wait on them
	// through a round trip (a call is answered after every earlier frame).
	r.Jobs(t.Context())
	if n := count(r.Peer()); n != 0 {
		t.Errorf("client holds %d streams", n)
	}
	if n := count(srv); n != 0 {
		t.Errorf("server holds %d streams", n)
	}
}

// A far end that sends past the credit it was granted fails the link
// instead of being buffered without bound.
func TestAPeerSendingPastItsCreditFailsTheLink(t *testing.T) {
	a, b := net.Pipe()
	srv := Accept(b, "box", Identity{}, func(ctx context.Context, p *Peer, m string, raw json.RawMessage) (any, error) {
		return nil, nil
	})
	defer srv.Close()
	cl, err := Dial(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	chunk := base64.StdEncoding.EncodeToString(make([]byte, 32<<10))
	for range cl.window()/(32<<10) + 2 { // 64 KiB past the window, nothing read
		if cl.Notify("stream.data", streamMsg{ID: 1, Data: chunk}) != nil {
			break
		}
	}
	select {
	case <-srv.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the link survived a peer sending past its credit")
	}
}

func TestConformancePlainFileOps(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, l *LocalScope) {
		ctx := t.Context()
		d := l.exec.dir
		p := filepath.Join(d, "a")
		if err := s.WriteFile(ctx, p, []byte("0123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := s.ReadFile(ctx, p, 2, 3); err != nil || string(b) != "234" {
			t.Errorf("read %q %v", b, err)
		}
		if fi, err := s.Stat(ctx, p); err != nil || fi.Size != 10 || fi.Mode.Perm() != 0o600 {
			t.Errorf("stat %+v %v", fi, err)
		}
		os.Mkdir(filepath.Join(d, "sub"), 0o755)
		os.WriteFile(filepath.Join(d, "sub", "x"), nil, 0o644)
		if es, err := s.ReadDir(ctx, d); err != nil || len(es) != 2 {
			t.Errorf("readdir %+v %v", es, err)
		}
		if err := s.Remove(ctx, filepath.Join(d, "sub"), true); err != nil {
			t.Error(err)
		}
		if _, err := s.ReadFile(ctx, filepath.Join(d, "sub", "x"), 0, 0); !errors.Is(err, ErrNotFound) {
			t.Errorf("removed: %v", err)
		}
	})
}

func TestConformanceWatchReportsAWriteAndEndsWithItsCtx(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, l *LocalScope) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		seen := make(chan string, 64)
		ended := make(chan error, 1)
		go func() { ended <- s.Watch(ctx, l.exec.dir, func(e FileEvent) { seen <- e.Path }) }()
		tick := time.NewTicker(20 * time.Millisecond) // the watch may not be armed yet
		defer tick.Stop()
		target := filepath.Join(l.exec.dir, "w.txt")
	loop:
		for {
			select {
			case p := <-seen:
				if p == target {
					break loop
				}
			case <-tick.C:
				os.WriteFile(target, []byte("x"), 0o644)
			case err := <-ended:
				if errors.Is(err, ErrNotImplemented) {
					t.Skipf("no watch on %s: %v (and the error reached the caller)", runtime.GOOS, err)
				}
				t.Fatalf("watch ended early: %v", err)
			case <-ctx.Done():
				t.Fatal("no event for the write")
			}
		}
		cancel()
		if err := <-ended; err != nil {
			t.Errorf("watch ended with %v", err)
		}
	})
}

func TestConformanceJobsListAndResizeAPty(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		var out syncBuf
		p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "stty size; read x; stty size"}, Pty: &PtySize{Rows: 10, Cols: 40}, Background: true, Name: "tty", Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		out.waitFor("10 40")
		js, err := s.Jobs(t.Context())
		if err != nil || len(js) != 1 || js[0].Name != "tty" || !js[0].Pty {
			t.Errorf("jobs %+v %v", js, err)
		}
		if err := p.Resize(PtySize{Rows: 30, Cols: 100}); err != nil {
			t.Fatal(err)
		}
		io.WriteString(p.Stdin(), "\n")
		out.waitFor("30 100")
		p.Wait()
	})
}

func TestConformanceListenersAndMCPServersList(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		ls, err := s.Listeners(t.Context())
		switch {
		case errors.Is(err, ErrNotImplemented):
			t.Logf("no listeners on %s: %v (and the error reached the caller)", runtime.GOOS, err)
		case err != nil:
			t.Fatal(err)
		case !slices.ContainsFunc(ls, func(l Listener) bool { return l.Port == port }):
			t.Errorf("port %d not listed", port)
		}
		s.SetMCPServers(t.Context(), []MCPServer{{Name: "web", URL: "http://127.0.0.1:1/mcp", Env: []string{"TOKEN=x"}}})
		ms, err := s.MCPServers(t.Context())
		if err != nil || len(ms) != 1 || ms[0].Name != "web" {
			t.Errorf("%+v %v", ms, err)
		}
	})
}
