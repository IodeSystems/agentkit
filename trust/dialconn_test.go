package trust

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// pipeDialer is a DialOptions.Conn over net.Pipe, framed by the caller
// (securelink.FrameConn, as a byte stream must be) and served by l's
// Server (ServeConn over the same framing): it counts the dials and keeps
// the client end of the newest one so a test can drop it.
type pipeDialer struct {
	l     *linked
	ctx   context.Context
	mu    sync.Mutex
	n     int
	last  net.Conn
	serve sync.WaitGroup
}

func (p *pipeDialer) dial(context.Context) (securelink.Conn, error) {
	a, b := net.Pipe()
	p.mu.Lock()
	p.n++
	p.last = a
	p.mu.Unlock()
	p.serve.Add(1)
	go func() {
		defer p.serve.Done()
		p.l.srv.ServeConn(p.ctx, securelink.FrameConn(b), nil)
		b.Close()
	}()
	return securelink.FrameConn(a), nil
}

func (p *pipeDialer) dials() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

func TestDialOverAGivenTransportHandshakesCallsAndReconnectsByCallingConnAgain(t *testing.T) {
	l := newLinked(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	p := &pipeDialer{l: l, ctx: ctx}
	t.Cleanup(func() { cancel(); p.serve.Wait() })
	c, err := Dial(t.Context(), "", l.hk, l.pin(), DialOptions{Conn: p.dial})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var k KeysInfo
	if err := c.Call(t.Context(), mTrustKeys, struct{}{}, &k); err != nil || len(k.Keys) == 0 {
		t.Fatalf("%+v %v", k, err)
	}
	if p.dials() != 1 {
		t.Fatalf("%d dials", p.dials())
	}
	// Drop the stream: the next call (or the one after, if the first
	// still held the dead link) dials again through Conn.
	p.mu.Lock()
	p.last.Close()
	p.mu.Unlock()
	var callErr error
	for range 2 {
		if callErr = c.Call(t.Context(), mTrustKeys, struct{}{}, &k); callErr == nil {
			break
		}
	}
	if callErr != nil || p.dials() != 2 {
		t.Fatalf("after a drop: %d dials, %v", p.dials(), callErr)
	}
}

func TestDialOverAGivenTransportStillPinsTrustsKey(t *testing.T) {
	l := newLinked(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	p := &pipeDialer{l: l, ctx: ctx}
	t.Cleanup(func() { cancel(); p.serve.Wait() })
	other, _ := securelink.GenerateKeypair()
	pin := l.pin()
	pin.X25519 = other.PublicKey()
	if _, err := Dial(t.Context(), "", l.hk, pin, DialOptions{Conn: p.dial}); err == nil || !strings.Contains(err.Error(), "DialOptions.Conn") {
		t.Fatalf("another trust key over the transport: %v", err)
	}
}

func TestDialOverAGivenTransportRefusesWhatItCannotCheck(t *testing.T) {
	l := newLinked(t, false)
	if _, err := Dial(t.Context(), "", l.hk, l.pin(), DialOptions{}); err == nil {
		t.Fatal("no URL and no Conn")
	}
	down := errors.New("relay down")
	if _, err := Dial(t.Context(), "relay://trust", l.hk, l.pin(), DialOptions{Conn: func(context.Context) (securelink.Conn, error) { return nil, down }}); !errors.Is(err, down) || !strings.Contains(err.Error(), "relay://trust") {
		t.Fatalf("Conn's error: %v", err)
	}
	// PeerUID checks a socket Dial opens; with Conn there is none, so
	// the pair is refused before Conn is called.
	called := false
	uid := 0
	conn := func(context.Context) (securelink.Conn, error) { called = true; return nil, down }
	if _, err := Dial(t.Context(), "", l.hk, l.pin(), DialOptions{Conn: conn, PeerUID: &uid}); !errors.Is(err, ErrInvalid) || called {
		t.Fatalf("PeerUID with Conn: %v (Conn called: %v)", err, called)
	}
}

// msgConn is one end of a message-framed transport with no byte stream
// under it (dun's relay shape): whole messages over channels.
type msgConn struct {
	in, out chan []byte
	done    chan struct{}
	once    *sync.Once
}

func msgPipe() (*msgConn, *msgConn) {
	ab, ba, done, once := make(chan []byte, 16), make(chan []byte, 16), make(chan struct{}), &sync.Once{}
	return &msgConn{in: ba, out: ab, done: done, once: once}, &msgConn{in: ab, out: ba, done: done, once: once}
}

func (m *msgConn) ReadMessage() ([]byte, error) {
	select {
	case b := <-m.in:
		return b, nil
	case <-m.done:
		return nil, io.EOF
	}
}

func (m *msgConn) WriteMessage(b []byte) error {
	select {
	case m.out <- append([]byte(nil), b...):
		return nil
	case <-m.done:
		return net.ErrClosed
	}
}

func (m *msgConn) Close() error { m.once.Do(func() { close(m.done) }); return nil }

func TestDialOverAMessageFramedTransportNeedsNoByteStream(t *testing.T) {
	l := newLinked(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	var serve sync.WaitGroup
	t.Cleanup(func() { cancel(); serve.Wait() })
	conn := func(context.Context) (securelink.Conn, error) {
		a, b := msgPipe()
		serve.Add(1)
		go func() { defer serve.Done(); l.srv.ServeConn(ctx, b, nil); b.Close() }()
		return a, nil
	}
	c, err := Dial(t.Context(), "relay:trust", l.hk, l.pin(), DialOptions{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var k KeysInfo
	if err := c.Call(t.Context(), mTrustKeys, struct{}{}, &k); err != nil || len(k.Keys) == 0 {
		t.Fatalf("%+v %v", k, err)
	}
}
