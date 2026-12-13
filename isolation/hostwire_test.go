package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// hostLink serves a LocalHost on a unix socket the way dun-agent does
// (identity from SO_PEERCRED), and can drop every link it holds or stop
// accepting, to stand in for dund's restarts and dun-agent being
// unreachable.
type hostLink struct {
	t    *testing.T
	ln   *net.UnixListener
	path string

	mu     sync.Mutex
	peers  []*Peer
	paused chan struct{} // non-nil: accept holds connections until closed
	as     func(Identity) Identity
}

func serveHostLink(t *testing.T, h Host) *hostLink {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l := &hostLink{t: t, ln: ln, path: path}
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			l.mu.Lock()
			wait := l.paused
			l.mu.Unlock()
			if wait != nil {
				<-wait
			}
			id, err := UnixPeerIdentity(c)
			if err != nil {
				c.Close()
				continue
			}
			l.mu.Lock()
			if l.as != nil {
				id = l.as(id)
			}
			l.peers = append(l.peers, ServeHost(c, id, h, ServeHostConfig{}))
			l.mu.Unlock()
		}
	}()
	t.Cleanup(func() { ln.Close(); l.drop() })
	return l
}

func (l *hostLink) dial(ctx context.Context) (io.ReadWriteCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", l.path)
}

// drop closes every link the host side holds (dund's process died).
func (l *hostLink) drop() {
	l.mu.Lock()
	ps := l.peers
	l.peers = nil
	l.mu.Unlock()
	for _, p := range ps {
		p.Close()
	}
}

func (l *hostLink) pause() {
	l.mu.Lock()
	l.paused = make(chan struct{})
	l.mu.Unlock()
}

func (l *hostLink) resume() {
	l.mu.Lock()
	close(l.paused)
	l.paused = nil
	l.mu.Unlock()
}

func remoteHost(t *testing.T, l *hostLink, opts RemoteHostOptions) *RemoteHost {
	t.Helper()
	rh, err := NewRemoteHost(t.Context(), l.dial, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

var boxSpec = Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}}

func TestSOPeercredNamesTheOwnersUID(t *testing.T) {
	a, b, err := unixPair(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	id, err := UnixPeerIdentity(a)
	if err != nil || !id.Owner || id.ID == "" {
		t.Errorf("%+v %v", id, err)
	}
}

func unixPair(dir string) (*net.UnixConn, *net.UnixConn, error) {
	path := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	done := make(chan *net.UnixConn, 1)
	go func() { c, _ := ln.AcceptUnix(); done <- c }()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	return <-done, c, nil
}

// The whole Host over a link: acquire, exec in the box, list, release.
func TestTheHostWorksOverALink(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{As: "session-a"})
	ctx := t.Context()
	if c, err := rh.Capacity(ctx); err != nil || len(c.Kinds) == 0 {
		t.Errorf("capacity %+v %v", c, err)
	}
	if r, err := rh.Resolve(ctx, boxSpec); err != nil || r.Kind != KindBwrap {
		t.Errorf("resolve %+v %v", r, err)
	}
	b, res, err := rh.Acquire(ctx, boxSpec)
	if err != nil || res.Kind != KindBwrap {
		t.Fatalf("%v %+v", err, res)
	}
	if out := runIn(t, b, "echo in-box"); out != "in-box\n" {
		t.Errorf("%q", out)
	}
	if info, err := b.Info(ctx); err != nil || info.Owner != "session:session-a" {
		t.Errorf("info %+v %v", info, err)
	}
	if ls, _ := rh.List(ctx, ListOptions{}); len(ls) != 1 || ls[0].ID != b.ID() {
		t.Errorf("list %+v", ls)
	}
	if _, err := rh.Release(ctx, b.ID(), ReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if ls, _ := rh.List(ctx, ListOptions{}); len(ls) != 0 {
		t.Errorf("listed after release: %+v", ls)
	}
}

// The link drops (dun-agent restarted its listener, dund's socket broke):
// each attached box starts its orphan timer, RemoteHost redials and
// reopens, and the SAME Box value works, its main job still running.
func TestAnInProcessRedialKeepsTheBoxValueAndItsMainJob(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	reconnected := make(chan struct{}, 1)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", OnReconnect: func() { reconnected <- struct{}{} }})
	spec := boxSpec
	spec.Reattach = true // a drop, not a close: dun's session box opts in (drop.go)
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; read x; echo bye"}, Main: true, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("up")
	job := p.ID()
	// Hold the redial until the orphan timer has started: the server
	// closes a dropped link's handles in its own goroutine, and a redial
	// that reopens first keeps the count above zero, so (correctly) no
	// orphan timer starts at all. That was this test's flake.
	l.pause()
	l.drop()
	evs.waitFor(t, "box.orphan", b.ID())
	l.resume()
	<-reconnected
	js, err := b.Jobs(t.Context())
	if err != nil || len(js) != 1 || js[0].ID != job || js[0].Exit != nil {
		t.Fatalf("after redial: %+v %v", js, err)
	}
	var again syncBuf
	jp, err := b.Job(t.Context(), job, 0, &again)
	if err != nil {
		t.Fatal(err)
	}
	again.waitFor("up")
	io.WriteString(jp.Stdin(), "\n")
	again.waitFor("bye")
}

// A real dund restart is a new process: it finds the session's box by its
// Labels and opens it; the main job never stopped.
func TestANewClientRecoversTheBoxByLabelsOverTheLink(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	old := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
	spec := boxSpec
	spec.Labels = map[string]string{"session": "s-42"}
	spec.Reattach = true // old.Close ends the link: a drop (drop.go)
	b, _, err := old.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; read x"}, Main: true, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("up")
	job := p.ID()
	old.Close() // the old dund is gone

	fresh := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
	ls, err := fresh.List(t.Context(), ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ls, func(bi BoxInfo) bool { return bi.Spec.Labels["session"] == "s-42" })
	if i < 0 {
		t.Fatalf("not found by label: %+v", ls)
	}
	b2, err := fresh.Open(t.Context(), ls[i].ID)
	if err != nil {
		t.Fatal(err)
	}
	if js, _ := b2.Jobs(t.Context()); len(js) != 1 || js[0].ID != job || js[0].Exit != nil {
		t.Errorf("the main job after a restart: %+v", js)
	}
}

// The orphan timer fired while dun-agent was unreachable: the reconnect
// says so (OnBoxGone, ErrGone), never a silent ErrClosed forever.
func TestABoxReleasedWhileUnreachableIsReportedGone(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	l := serveHostLink(t, h)
	gone := make(chan string, 1)
	reconnected := make(chan struct{}, 1)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a",
		OnBoxGone: func(id string) { gone <- id }, OnReconnect: func() { reconnected <- struct{}{} }})
	spec := boxSpec
	spec.Orphan = 50 * time.Millisecond
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	l.pause() // unreachable
	l.drop()
	evs.waitFor(t, "box.release", b.ID())
	l.resume()
	if id := <-gone; id != b.ID() {
		t.Errorf("gone %s", id)
	}
	<-reconnected
	if _, err := b.Jobs(t.Context()); !errors.Is(err, ErrGone) || !errors.Is(err, ErrNotFound) {
		t.Errorf("a gone box answered %v", err)
	}
}

// One owner link carries several sessions; they are Sideways to each other.
func TestSessionsOnOneOwnerLinkCannotReachEachOthersBoxes(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{})
	a := WithSession(t.Context(), "session-a")
	bctx := WithSession(t.Context(), "session-b")
	box, _, err := rh.Acquire(a, boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	if _, err := rh.Open(bctx, box.ID()); !errors.Is(err, ErrDenied) {
		t.Errorf("b opened a's box: %v", err)
	}
	if _, err := rh.Release(bctx, box.ID(), ReleaseOptions{Discard: true}); !errors.Is(err, ErrDenied) {
		t.Errorf("b released a's box: %v", err)
	}
	if ls, _ := rh.List(bctx, ListOptions{}); len(ls) != 0 {
		t.Errorf("b lists a's box: %+v", ls)
	}
	if _, err := rh.Root(bctx); !errors.Is(err, ErrDenied) {
		t.Errorf("a session reached the root box: %v", err)
	}
	// No session: the person, who owns everything.
	if ls, _ := rh.List(t.Context(), ListOptions{}); len(ls) != 1 {
		t.Errorf("the owner's list: %+v", ls)
	}
	if r, err := rh.Root(t.Context()); err != nil {
		t.Errorf("the owner's root: %v", err)
	} else {
		r.Close()
	}
}

// A link that is not the owner's cannot name a session or reach Root.
func TestANonOwnerLinkCannotAssertASession(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	l := serveHostLink(t, h)
	l.mu.Lock()
	l.as = func(Identity) Identity { return Identity{ID: "unix:9999"} }
	l.mu.Unlock()
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
	if _, _, err := rh.Acquire(t.Context(), boxSpec); !errors.Is(err, ErrDenied) {
		t.Errorf("a non-owner acted as a session: %v", err)
	}
	if _, err := rh.Root(WithSession(t.Context(), "")); !errors.Is(err, ErrDenied) {
		t.Errorf("a non-owner reached the root box: %v", err)
	}
}

// Release with Apply over the link: the changes come back to the client's
// Apply; an Apply that fails keeps the box.
func TestReleaseOverTheLinkAppliesOnTheClientAndKeepsTheBoxOnFailure(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{As: "session-a"})
	work := t.TempDir()
	spec := boxSpec
	spec.Mounts = []Mount{{Src: work, RW: true}}
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "tree")
	if err := b.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1", "b": "2"}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, b, "echo changed > "+dir+"/a; rm "+dir+"/b")
	_, err = rh.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(TreeRef, io.Reader, []string) error {
		return errors.New("the worktree is locked")
	}})
	if err == nil {
		t.Fatal("a failed Apply released the box")
	}
	if ls, _ := rh.List(t.Context(), ListOptions{}); len(ls) != 1 {
		t.Fatalf("the box was not kept: %+v", ls)
	}
	var n int64
	var deleted []string
	_, err = rh.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(_ TreeRef, tar io.Reader, del []string) error {
		n, _ = io.Copy(io.Discard, tar)
		deleted = del
		return nil
	}})
	if err != nil || n == 0 || !slices.Equal(deleted, []string{"b"}) {
		t.Errorf("%v tar=%d deleted=%v", err, n, deleted)
	}
}
