package fleet

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// stranger is a fresh key's session to f's Manager: in a non-Paired pool
// any key passes the handshake and waits for its member.hello.
func stranger(t *testing.T, f *fixture) io.ReadWriteCloser {
	t.Helper()
	kp, _ := securelink.GenerateKeypair()
	c, err := f.ln.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var stream io.ReadWriteCloser
	cl := &securelink.ResumeClient{Prologue: Prologue, Static: kp, PeerStatic: f.key.Public,
		// Before the session reads, as a member does: the Manager's
		// isolation.hello comes at once.
		OnSession: func(s *securelink.Session) {
			stream = s.Stream()
			// A dropped transport ends the session: nothing redials a
			// stranger, and with Linger 0 its Send waited for one for good
			// (a 10-minute hang under load, not a failure).
			s.Linger = 15 * time.Second
		}}
	s, _, err := cl.Connect(t.Context(), securelink.FrameConn(c))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(nil) })
	return stream
}

// A stranger that streamed bytes with no newline before member.hello grew
// the Manager's heap by all of them (1 GiB sent, 1.7 GiB heap). The link
// is now failed after a bounded amount.
func TestAStrangersEndlessLineBeforeTheHelloIsCutOffNotBuffered(t *testing.T) {
	att := &keyed{} // not Paired: every key reaches member.hello
	f := newFixture(t, []Pool{{Name: "c", Provider: Static(nil), Attestor: att}}, func(c *Config) { c.HelloTimeout = time.Minute })
	st := stranger(t, f)
	chunk := bytes.Repeat([]byte("a"), 64<<10)
	sent := 0
	var werr error
	for sent < 256<<20 {
		if _, werr = st.Write(chunk); werr != nil {
			break
		}
		sent += len(chunk)
	}
	if sent >= 256<<20 {
		t.Fatalf("the Manager took %d MiB of one line before member.hello", sent>>20)
	}
	// The Manager ended the session itself, saying why: not a flush of a
	// link whose acks sat behind its own wedged reader, ended (if at all)
	// by a write timeout or a clean close that names nothing.
	if werr == nil || !strings.Contains(werr.Error(), "member.hello") {
		t.Errorf("the stranger's write ended with %v, not the pre-hello cap", werr)
	}
}

// Well-formed frames under the link's MaxFrame are no better: before
// member.hello a member link may send preHelloBytes in all. Without that a
// stranger holds a 64 MiB frame in the Manager per admitted connection
// for HelloTimeout.
func TestAStrangersFramesBeforeTheHelloAreBoundedInAll(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "c", Provider: Static(nil), Attestor: att}}, func(c *Config) { c.HelloTimeout = time.Minute })
	p := isolation.Accept(stranger(t, f), "host", isolation.Identity{}, nil)
	defer p.Close()
	// A round trip first: this end answered the Manager's isolation.hello
	// before it read the answer to its ping, so every frame below is read
	// after the handshake, under the link's MaxFrame, not its hello cap.
	if err := p.Call(t.Context(), "member.ping", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	for range 64 { // 16 MiB: far past preHelloBytes
		// A notification the Manager drops: only the byte count matters.
		if err := p.Notify("x.junk", strings.Repeat("j", 256<<10)); err != nil {
			return // the Manager ended the link
		}
	}
	select {
	case <-p.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("the Manager read 16 MiB from a link with no member.hello and kept it open")
	}
}

// capture is a securelink.Conn that keeps the first message written on it
// and fails the write: a handshake's first message, never sent.
type capture struct{ msg []byte }

func (c *capture) WriteMessage(b []byte) error {
	c.msg = append([]byte(nil), b...)
	return errors.New("captured")
}
func (c *capture) ReadMessage() ([]byte, error) { return nil, io.EOF }
func (c *capture) Close() error                 { return nil }

// A resumed transport gave its admission slot back the moment its
// handshake ended, though a recorded resume hello replays (IK's first
// message has no freshness from the responder): a replayer held
// connections past MaxPending (and, on a detached session, kept it from
// its Linger). The slot is now held until a frame proves the transport,
// and one that sends none in HandshakeTimeout is closed.
func TestAReplayedResumeHelloIsClosedAtTheHandshakeTimeout(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.HandshakeTimeout = time.Second })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s"})
	tm.mem.mu.Lock()
	sid := tm.mem.sessions[0].s.ID
	tm.mem.mu.Unlock()
	// The member's resume hello for its live session: the bytes a
	// recording of its next reconnect would hold.
	cl := &securelink.ResumeClient{Prologue: Prologue, Static: tm.key, PeerStatic: f.key.Public}
	cl.SetSession(securelink.NewSession(sid, f.key.Public))
	var cp capture
	if _, _, err := cl.Connect(t.Context(), &cp); err == nil || cp.msg == nil {
		t.Fatalf("no hello captured: %v", err)
	}
	rc, err := f.ln.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	frame := append([]byte{byte(len(cp.msg) >> 8), byte(len(cp.msg))}, cp.msg...)
	if _, err := rc.Write(frame); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, rc); close(ended) }() // reads, never writes a frame
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("a replayed resume hello's connection is still open after 10 s (HandshakeTimeout 1 s)")
	}
	// The member's own session is untouched.
	if _, err := f.m.memberFor(t, "s-1").rh.List(own(t.Context()), isolation.ListOptions{}); err != nil {
		t.Errorf("the member's link after the replay: %v", err)
	}
}
