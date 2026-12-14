package securelink

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorder keeps the first message written on a Conn: a captured msg1.
type recorder struct {
	Conn
	first chan []byte
}

func (r *recorder) WriteMessage(b []byte) error {
	select {
	case r.first <- append([]byte(nil), b...):
	default:
	}
	return r.Conn.WriteMessage(b)
}

// replay writes a captured msg1 on a fresh connection to sv, reads the
// answer it cannot decrypt, and holds the connection open.
func replay(t *testing.T, sv *ResumeServer, msg1 []byte) {
	t.Helper()
	ca, sa, cut := dropPair()
	t.Cleanup(cut)
	served := make(chan struct{})
	go func() { sv.Serve(t.Context(), sa); close(served) }()
	if err := ca.WriteMessage(msg1); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	// Keep reading, as a socket's buffer would: a pipe blocks the
	// server's writes until someone reads.
	go func() {
		for {
			if _, err := ca.ReadMessage(); err != nil {
				return
			}
		}
	}()
	<-served
}

type rig struct {
	sv      *ResumeServer
	cl      *ResumeClient
	sstream chan io.ReadWriteCloser
	cstream io.ReadWriteCloser
}

func newRig(t *testing.T) *rig {
	c, s := keys(t)
	r := &rig{sstream: make(chan io.ReadWriteCloser, 8)}
	r.sv = &ResumeServer{Prologue: "p", Static: s, Verify: allowAll,
		OnSession: func(se *Session, _ Accepted) { r.sstream <- se.Stream() }}
	r.cl = &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public,
		OnSession: func(se *Session) { r.cstream = se.Stream() }}
	return r
}

// connect runs one handshake; msg1 is the client's first message.
func (r *rig) connect(t *testing.T) (msg1 []byte, cut func(), resumed bool) {
	t.Helper()
	ca, sa, cut := dropPair()
	rec := &recorder{Conn: ca, first: make(chan []byte, 1)}
	served := make(chan error, 1)
	go func() { _, _, err := r.sv.Serve(t.Context(), sa); served <- err }()
	_, resumed, err := r.cl.Connect(t.Context(), rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	return <-rec.first, cut, resumed
}

// Review finding: a replayed resume hello detached the live transport.
func TestAReplayedResumeHelloDoesNotCutTheLiveSession(t *testing.T) {
	r := newRig(t)
	_, cut, _ := r.connect(t)
	ss := <-r.sstream
	cut()
	msg1, _, resumed := r.connect(t) // a resume: its hello names the session
	if !resumed {
		t.Fatal("not resumed")
	}
	se := r.cl.Session()
	replay(t, r.sv, msg1)
	replay(t, r.sv, msg1)
	if !se.Attached() {
		t.Fatal("the client lost its transport")
	}
	io.WriteString(r.cstream, "still here")
	got := make([]byte, 10)
	if _, err := io.ReadFull(ss, got); err != nil || string(got) != "still here" {
		t.Errorf("the live session stopped: %q %v", got, err)
	}
}

// Review finding: replayed new-session hellos filled MaxSessions.
func TestReplayedNewSessionHellosCannotFillTheSessionLimit(t *testing.T) {
	r := newRig(t)
	r.sv.MaxSessions = 3 // the real one, ONE unproven replay, and room for another
	msg1, _, _ := r.connect(t)
	for range 5 {
		replay(t, r.sv, msg1)
	}
	other := &ResumeClient{Prologue: "p", Static: mustKey(t), PeerStatic: r.sv.Static.(Keypair).Public}
	ca, sa, _ := dropPair()
	served := make(chan error, 1)
	go func() { _, _, err := r.sv.Serve(t.Context(), sa); served <- err }()
	if _, _, err := other.Connect(t.Context(), ca); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Errorf("a real client was refused after replays: %v", err)
	}
}

func mustKey(t *testing.T) Keypair {
	k, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Review finding: Detach left a session with no transport and no timer.
func TestADetachedSessionEndsAfterItsLinger(t *testing.T) {
	r := newRig(t)
	r.connect(t)
	se := r.cl.Session()
	se.Linger = time.Millisecond
	se.Detach()
	<-se.Done() // would hang forever before the fix
}

// Review finding: after a reconnect, a new reader delivered while the old
// one was still inside OnData.
func TestPayloadsAreDeliveredOneAtATimeInOrderAcrossAReconnect(t *testing.T) {
	c, s := keys(t)
	var inFlight atomic.Int32
	var mu sync.Mutex
	var order []string
	entered, release := make(chan struct{}), make(chan struct{})
	got := make(chan struct{}, 2)
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll, OnSession: func(se *Session, _ Accepted) {
		se.OnData = func(b []byte) {
			if inFlight.Add(1) > 1 {
				t.Error("OnData ran concurrently")
			}
			if string(b) == "1" {
				close(entered)
				<-release
			}
			mu.Lock()
			order = append(order, string(b))
			mu.Unlock()
			inFlight.Add(-1)
			got <- struct{}{}
		}
	}}
	cl := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public}
	connect := func() func() {
		ca, sa, cut := dropPair()
		go sv.Serve(context.Background(), sa)
		if _, _, err := cl.Connect(t.Context(), ca); err != nil {
			t.Fatal(err)
		}
		return cut
	}
	cut := connect()
	se := cl.Session()
	se.Send([]byte("1"))
	<-entered
	cut()
	connect()
	// The new reader waits behind the old one's delivery, so on a pipe this
	// Send waits too: it must not be what releases it.
	go se.Send([]byte("2"))
	close(release)
	<-got
	<-got
	if order[0] != "1" || order[1] != "2" {
		t.Errorf("order %v", order)
	}
}

// Review finding: a session refused at registration was already handed to
// OnSession, and never closed.
func TestASessionRefusedAtRegistrationIsNeverHandedOut(t *testing.T) {
	c, s := keys(t)
	var calls atomic.Int32
	handed := false
	sv := &ResumeServer{Prologue: "p", Static: s,
		Verify: func(Hello) (Accepted, error) {
			if calls.Add(1) > 1 {
				return Accepted{}, errors.New("removed meanwhile")
			}
			return Accepted{}, nil
		},
		OnSession: func(*Session, Accepted) { handed = true }}
	cl := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public}
	ca, sa, _ := dropPair()
	served := make(chan error, 1)
	go func() { _, _, err := sv.Serve(t.Context(), sa); served <- err }()
	cl.Connect(t.Context(), ca)
	if err := <-served; err == nil || handed {
		t.Errorf("err %v handed %v", err, handed)
	}
}

// Review finding: OnDetach ran under the write lock, so reconnecting from
// it deadlocked.
func TestReconnectingFromOnDetachDoesNotDeadlock(t *testing.T) {
	r := newRig(t)
	_, cut, _ := r.connect(t)
	<-r.sstream
	se := r.cl.Session()
	resumed := make(chan bool, 1)
	se.OnDetach = func(error) {
		se.OnDetach = nil
		go func() { _, _, res := r.connect(t); resumed <- res }()
	}
	cut()
	se.Send([]byte("x")) // a write failure may be what detaches
	if !<-resumed {
		t.Error("not resumed")
	}
}

// Review finding: Close while detached dropped what Write had accepted.
func TestClosingAStreamWhileDisconnectedDeliversWhatWasWritten(t *testing.T) {
	r := newRig(t)
	_, cut, _ := r.connect(t)
	ss := <-r.sstream
	cut()
	io.WriteString(r.cstream, "bye")
	closed := make(chan struct{})
	go func() { r.cstream.Close(); close(closed) }()
	r.connect(t)
	b, err := io.ReadAll(ss)
	if err != nil || string(b) != "bye" {
		t.Errorf("%q %v", b, err)
	}
	<-closed
}

// dun's WebRTC channel is set up for one device: another member's key is
// refused INSIDE the handshake (nothing sent back), not completed and cut.
func TestAChannelForOneDeviceRefusesAnotherKeyInsideTheHandshake(t *testing.T) {
	want, s := keys(t)
	other := mustKey(t)
	var handed atomic.Int32
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll,
		OnSession: func(*Session, Accepted) { handed.Add(1) }}
	serve := func(k Keypair) (initErr, servErr error) {
		ca, sa, cut := dropPair()
		defer cut()
		served := make(chan error, 1)
		go func() { _, _, err := sv.ServeWith(t.Context(), sa, OnlyKey(want.Public)); served <- err }()
		cl := &ResumeClient{Prologue: "p", Static: k, PeerStatic: s.Public}
		_, _, initErr = cl.Connect(t.Context(), ca)
		return initErr, <-served
	}
	ie, se := serve(other)
	if !errors.Is(se, ErrNotThisPeer) || ie == nil || handed.Load() != 0 {
		t.Errorf("another key: init %v serve %v handed %d", ie, se, handed.Load())
	}
	if ie, se = serve(want); ie != nil || se != nil || handed.Load() != 1 {
		t.Errorf("the device: init %v serve %v handed %d", ie, se, handed.Load())
	}
}
