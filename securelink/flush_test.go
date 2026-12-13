package securelink

import (
	"errors"
	"io"
	"testing"
	"time"
)

// closeWithin runs c and fails the test (rather than hanging it) when c
// has not returned within d.
func closeWithin(t *testing.T, c io.Closer, d time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("Stream's Close has not returned after %v", d)
		return nil
	}
}

// Measured in isolation/fleet: a test's deferred link Close hung the run in
// sessionStream.Close on a session whose transport had dropped, with
// Linger 0 and nothing reattaching. The flush waited for acks that could
// never come. It now gives up after FlushTimeout with no ack, and the far
// end does not read it as a clean end.
func TestClosingAStreamWhoseTransportIsGoneForGoodDoesNotHang(t *testing.T) {
	r := newRig(t)
	_, cut, _ := r.connect(t)
	<-r.sstream
	se := r.cl.Session()
	se.FlushTimeout = 50 * time.Millisecond
	cut()
	if _, err := io.WriteString(r.cstream, "never acked"); err != nil {
		t.Fatal(err)
	}
	if err := closeWithin(t, r.cstream, 10*time.Second); !errors.Is(err, ErrFlushTimeout) {
		t.Errorf("Close: %v, want ErrFlushTimeout", err)
	}
	if closed, err := se.Closed(); !closed || !errors.Is(err, ErrFlushTimeout) {
		t.Errorf("the session after a cut flush: closed %v, %v", closed, err)
	}
}

// The other way a flush never ends: the transport is up but the peer never
// acks (its reader is stuck, e.g. behind its own full Stream buffer).
func TestClosingAStreamToAPeerThatNeverAcksDoesNotHang(t *testing.T) {
	it, _, _, _ := established(t) // the far transport is never read
	s := NewSession("s", nil)
	s.FlushTimeout = 50 * time.Millisecond
	st := s.Stream()
	if err := s.Attach(it, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(st, "never acked"); err != nil {
		t.Fatal(err)
	}
	if err := closeWithin(t, st, 10*time.Second); !errors.Is(err, ErrFlushTimeout) {
		t.Errorf("Close: %v, want ErrFlushTimeout", err)
	}
}

// The bound is on silence, not on the whole flush: what the peer does ack
// is waited for, and a flush that completes closes cleanly.
func TestAStreamCloseThatIsAckedReturnsNilAndTheFarEndReadsEOF(t *testing.T) {
	r := newRig(t)
	r.connect(t)
	ss := <-r.sstream
	r.cl.Session().FlushTimeout = 5 * time.Second
	if _, err := io.WriteString(r.cstream, "bye"); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() { b, _ := io.ReadAll(ss); got <- string(b) }()
	if err := closeWithin(t, r.cstream, 10*time.Second); err != nil {
		t.Errorf("Close: %v", err)
	}
	if b := <-got; b != "bye" {
		t.Errorf("the far end read %q", b)
	}
}

// The peer's close frame raced a write of this side's that failed because
// the peer closed its end right after sending it: the write's detach came
// first and the close, now on a stale transport, was ignored. The session
// sat detached (with Linger 0, for good: a Send waiting for acks never
// returned; measured as a 10-minute hang in isolation/fleet).
func TestAPeersCloseIsHonouredAfterAWriteFailureDetachedItsTransport(t *testing.T) {
	it, _, _, _ := established(t)
	s := NewSession("s", nil)
	if err := s.Attach(it, 0); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	s.detach(it, io.ErrClosedPipe)                                // the failed write
	_ = s.handle(it, gen, frame(frameClose, 0, 0, []byte("bye"))) // read on it before its reader saw the detach
	closed, err := s.Closed()
	var pc PeerClosed
	if !closed || !errors.As(err, &pc) || pc.Reason != "bye" {
		t.Errorf("after the peer's close on the detached transport: closed %v, %v", closed, err)
	}
}
