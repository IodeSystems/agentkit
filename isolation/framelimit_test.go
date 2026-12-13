package isolation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeUntilRefused writes chunks of 'a' (no newline) to c until a write
// fails or max bytes went, and returns how many bytes went.
func writeUntilRefused(c net.Conn, max int) int {
	chunk := bytes.Repeat([]byte("a"), 4<<10)
	sent := 0
	for sent < max {
		n, err := c.Write(chunk)
		sent += n
		if err != nil {
			break
		}
	}
	return sent
}

// A far end that is no one yet (before isolation.hello) and sends bytes
// with no newline made the serving end buffer all of them: 1 GiB pre-hello
// grew a fleet Manager's heap by 1.7 GiB. The link now fails at 64 KiB.
func TestALineWithNoNewlineBeforeTheHelloFailsTheLinkNotTheHeap(t *testing.T) {
	a, b := net.Pipe()
	srv := Accept(b, "host", Identity{}, nil)
	defer srv.Close()
	defer a.Close()
	sent := writeUntilRefused(a, 64<<20)
	// What the server took: the cap, plus at most its bufio buffer and the
	// chunk in flight.
	if sent > helloFrame+64<<10+8<<10 {
		t.Fatalf("the server read %d bytes of one pre-hello frame (cap %d)", sent, helloFrame)
	}
	select {
	case <-srv.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the link did not fail")
	}
	if !errors.Is(srv.Err(), ErrFrameLimit) {
		t.Fatalf("err %v, want ErrFrameLimit", srv.Err())
	}
}

// The dialing end is held to the same cap until its hello is answered: a
// fleet Manager DIALS its member links (NewRemoteHost over the member's
// stream), so its far end is the stranger.
func TestAnEndlessAnswerToTheHelloFailsTheDialingEnd(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	sent := make(chan int, 1)
	go func() {
		buf := make([]byte, 4<<10)
		_, _ = b.Read(buf) // the hello call
		sent <- writeUntilRefused(b, 64<<20)
		_, _ = io.Copy(io.Discard, b) // the dialer's $/cancel, if it sends one
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := Dial(ctx, a, nil); err == nil {
		t.Fatal("Dial took an endless answer")
	}
	if n := <-sent; n > helloFrame+64<<10+8<<10 {
		t.Fatalf("the dialer read %d bytes of its hello's answer (cap %d)", n, helloFrame)
	}
}

// After the hello the cap is the end's own MaxFrame: a frame under it is
// served (the hello cap does not stay), one over it fails the link.
func TestAFrameOverMaxFrameFailsTheLinkAndOneUnderItIsServed(t *testing.T) {
	a, b := net.Pipe()
	const max = 512 << 10
	srv := acceptPeer(b, "box", Identity{}, func(ctx context.Context, p *Peer, m string, raw json.RawMessage) (any, error) {
		return len(raw), nil
	}, newPeerConfig(LinkOptions{MaxFrame: max}))
	defer srv.Close()
	c, err := Dial(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var n int
	if err := c.Call(t.Context(), "x", strings.Repeat("a", max/2), &n); err != nil || n < max/2 {
		t.Fatalf("a %d-byte frame under a %d cap: %d, %v", max/2, max, n, err)
	}
	if err := c.Call(t.Context(), "x", strings.Repeat("a", max+1), nil); err == nil {
		t.Fatal("a frame over MaxFrame was served")
	}
	<-srv.Done()
	if !errors.Is(srv.Err(), ErrFrameLimit) {
		t.Fatalf("err %v, want ErrFrameLimit", srv.Err())
	}
}

// A MaxFrame below the largest frame this package itself sends would fail a
// link on an ordinary fs.read; it is refused, not clamped.
func TestAMaxFrameBelowAnFsReadAnswerIsRefused(t *testing.T) {
	if err := (LinkOptions{MaxFrame: minFrame - 1}).check(); err == nil {
		t.Fatal("MaxFrame below minFrame was taken")
	}
	if err := (LinkOptions{MaxFrame: minFrame}).check(); err != nil {
		t.Fatal(err)
	}
}

// endless is an io.Reader of 'x' forever, counting what it gave.
type endless struct{ n int }

func (e *endless) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'x'
	}
	e.n += len(b)
	return len(b), nil
}

// box.events comes from the box's own agent: a json.Decoder buffered one
// endless value whole. A line over maxEventLine ends the reading.
func TestAnEndlessEventLineEndsTheReadingNotTheHeap(t *testing.T) {
	src := &endless{}
	var got []FileEvent
	done := make(chan struct{})
	go func() {
		decodeLines(io.MultiReader(strings.NewReader(`{"path":"/a","op":"write"}`+"\n"), src), func(e FileEvent) { got = append(got, e) })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("decodeLines read an endless line for 10 s")
	}
	if len(got) != 1 || got[0].Path != "/a" {
		t.Fatalf("events %+v", got)
	}
	if src.n > maxEventLine+64<<10 {
		t.Fatalf("read %d bytes of one line (cap %d)", src.n, maxEventLine)
	}
}

// opScope records which FS call a served WriteFile became.
type opScope struct {
	Scope
	mu  sync.Mutex
	ops []string
}

func (o *opScope) op(s string) {
	o.mu.Lock()
	o.ops = append(o.ops, s)
	o.mu.Unlock()
}

func (o *opScope) WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error {
	o.op("write")
	return o.Scope.WriteFile(ctx, path, data, perm)
}

func (o *opScope) Put(ctx context.Context, path string, r io.Reader, perm fs.FileMode) (Sum, error) {
	o.op("put")
	return o.Scope.Put(ctx, path, r, perm)
}

// A WriteFile past MaxWrite is streamed (fs.put): in one fs.write it would
// be a frame near the far end's MaxFrame, and past it a failed link.
func TestAWriteFilePastMaxWriteIsStreamedNotOneFrame(t *testing.T) {
	dir := t.TempDir()
	l := NewLocalScope(LocalConfig{Dir: dir})
	defer l.Close()
	sc := &opScope{Scope: l}
	a, b := net.Pipe()
	srv := ServeScope(b, "box", Identity{}, ServeConfig{Scope: sc})
	defer srv.Close()
	r, err := Connect(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.WriteFile(t.Context(), dir+"/small", []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("b"), MaxWrite+1)
	if err := r.WriteFile(t.Context(), dir+"/big", big, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := r.Stat(t.Context(), dir+"/big")
	if err != nil || fi.Size != int64(len(big)) {
		t.Fatalf("big: %+v %v", fi, err)
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if strings.Join(sc.ops, ",") != "write,put" {
		t.Fatalf("ops %v, want write,put", sc.ops)
	}
}
