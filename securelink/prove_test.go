package securelink

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// proveRig is a rig whose server session, detaches and close are seen.
type proveRig struct {
	*rig
	sess     chan *Session
	detached chan struct{}
}

func newProveRig(t *testing.T, linger time.Duration) *proveRig {
	r := &proveRig{rig: newRig(t), sess: make(chan *Session, 4), detached: make(chan struct{}, 16)}
	r.sv.Linger = linger
	r.sv.OnSession = func(se *Session, _ Accepted) {
		se.OnDetach = func(error) { r.detached <- struct{}{} }
		r.sstream <- se.Stream()
		r.sess <- se
	}
	return r
}

func waitClosed(t *testing.T, s *Session, within time.Duration, what string) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(within):
		t.Fatalf("%s: the session is still open after %s", what, within)
	}
}

// A resume hello replays (IK's first message has no responder freshness).
// Replayed while the session was detached, it was attached at once and
// stopped the Linger timer: a session whose peer was gone for good stayed
// open as long as the replayer held the connection (PoC: Linger 1 s, open
// after 5 s). Linger now runs until a frame proves the transport.
func TestAReplayedResumeHelloOnADetachedSessionDoesNotStopItsLinger(t *testing.T) {
	const linger = 300 * time.Millisecond
	r := newProveRig(t, linger)
	_, cut, _ := r.connect(t)
	ss := <-r.sess
	cut()
	<-r.detached
	msg1, cut, resumed := r.connect(t)
	if !resumed {
		t.Fatal("not resumed")
	}
	// The client goes away for good.
	cut()
	<-r.detached
	replay(t, r.sv, msg1)
	waitClosed(t, ss, 20*linger+5*time.Second, "Linger after a replayed hello")
}

// The real peer's resume still stops the Linger: its first frame (an ack,
// always) proves it, ServeProof's channel is closed and Proven is true.
func TestAResumeThatSendsAFrameStopsTheLinger(t *testing.T) {
	const linger = 300 * time.Millisecond
	r := newProveRig(t, linger)
	_, cut, _ := r.connect(t)
	ss := <-r.sess
	sst := <-r.sstream
	cut()
	<-r.detached
	ca, sa, _ := dropPair()
	type served struct {
		resumed bool
		proved  <-chan struct{}
		err     error
	}
	sc := make(chan served, 1)
	go func() {
		_, resumed, proved, err := r.sv.ServeProof(t.Context(), sa)
		sc <- served{resumed, proved, err}
	}()
	if _, resumed, err := r.cl.Connect(t.Context(), ca); err != nil || !resumed {
		t.Fatalf("resume: %v %v", resumed, err)
	}
	sv := <-sc
	if sv.err != nil || !sv.resumed {
		t.Fatalf("served: %+v", sv)
	}
	select {
	case <-sv.proved:
	case <-time.After(10 * time.Second):
		t.Fatal("the resumed transport never proved itself")
	}
	if !ss.Proven() {
		t.Fatal("proved closed, but the session is not Proven")
	}
	select {
	case <-ss.Done():
		t.Fatal("a proven resume closed at its Linger")
	case <-time.After(5 * linger):
	}
	io.WriteString(r.cstream, "still here")
	got := make([]byte, 10)
	if _, err := io.ReadFull(sst, got); err != nil || string(got) != "still here" {
		t.Errorf("after the resume: %q %v", got, err)
	}
}

// A peer that stops reading (a zero TCP window) blocked a FrameConn write
// for as long as the connection stayed up. A stream that takes deadlines
// is now bounded per message.
func TestAFrameConnWriteToAPeerThatNeverReadsFails(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if fc := FrameConn(a).(*frameConn); fc.wto != writeTimeout {
		t.Fatalf("FrameConn's write timeout %s, want %s", fc.wto, writeTimeout)
	}
	fc := &frameConn{rw: a, wto: 50 * time.Millisecond}
	errc := make(chan error, 1)
	go func() { errc <- fc.WriteMessage([]byte("nobody reads this")) }()
	select {
	case err := <-errc:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("err %v, want a deadline", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the write is still blocked")
	}
}

// A replayer that reads the handshake's answer and then nothing: the
// session's write to it (the ack an attach always sends) blocked under
// the session's write lock, and every Send behind it. The deadline drops
// the transport and Send goes on.
func TestAReplayerThatNeverReadsDoesNotWedgeSend(t *testing.T) {
	r := newProveRig(t, time.Minute)
	_, cut, _ := r.connect(t)
	ss := <-r.sess
	cut()
	<-r.detached
	msg1, cut, _ := r.connect(t)
	cut()
	<-r.detached
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ca := FrameConn(a)
	go r.sv.Serve(t.Context(), &frameConn{rw: b, wto: 50 * time.Millisecond})
	if err := ca.WriteMessage(msg1); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.ReadMessage(); err != nil { // the welcome; then silence
		t.Fatal(err)
	}
	select { // the attach's write timed out
	case <-r.detached:
	case <-time.After(10 * time.Second):
		t.Fatal("the attach's write to a peer that never reads is still blocked")
	}
	sent := make(chan error, 1)
	go func() { sent <- ss.Send([]byte("queued for the real peer")) }()
	select {
	case err := <-sent:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Send is wedged behind a peer that never reads")
	}
}
