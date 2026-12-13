package securelink

// The resume handshake: which Session a new transport belongs to. It rides
// in the Noise handshake's payloads, so it costs no round trip and is
// encrypted: the initiator's hello names the session it had (empty for a
// new one) and the last frame it received; the responder's welcome names
// the session (that one, or a new one when it is gone) and the last frame
// it received. Each side then resends what the other lacks (Attach).
//
// The JSON is dun's tunnel's byte for byte ({"v":1,"session":…,"recv":N}
// / {"v":1,"session":…,"recv":N,"resumed":bool}), so the desk's TypeScript
// client resumes against a ResumeServer unchanged.
//
// A session is resumed only by the key that made it: another key that
// names its id gets a new session (nothing tells it the id existed).

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// ResumeVersion is the resume handshake's version, in its payloads.
const ResumeVersion = 1

type resumeHello struct {
	V       int    `json:"v"`
	Session string `json:"session,omitempty"`
	Recv    uint64 `json:"recv"`
}

type resumeWelcome struct {
	V       int    `json:"v"`
	Session string `json:"session"`
	Recv    uint64 `json:"recv"`
	Resumed bool   `json:"resumed"`
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ResumeServer is the responder's side: it keeps sessions across
// reconnects.
type ResumeServer struct {
	Prologue string
	Static   Identity
	// Verify decides each handshake (its Reply is replaced by the welcome).
	// It is asked again when a NEW session is registered, under the lock
	// CloseWhere takes, so a key removed between the two never keeps a
	// session: it should be cheap and answer from current state.
	Verify Verifier
	// OnSession sees a new session before it reads: set its callbacks, or
	// take its Stream, here.
	OnSession func(*Session, Accepted)
	// Linger is how long a session waits for its peer to come back (0: 2m).
	Linger time.Duration
	// MaxSessions bounds the sessions kept (0: 1024).
	MaxSessions int

	mu       sync.Mutex
	sessions map[string]*Session
}

// Serve runs the handshake on c and attaches it to its session, a resumed
// one or a new one. On error c is closed.
func (sv *ResumeServer) Serve(ctx context.Context, c Conn) (s *Session, resumed bool, err error) {
	return sv.ServeWith(ctx, c, nil)
}

// ServeProof is Serve, and proved is closed when the transport it attached
// settles: its first frame from the peer arrived (Session.Proven is then
// true), or it ended without one (it failed, was dropped unproven, a newer
// transport replaced it, the session closed). The handshake alone proves
// nothing: an IK first message replays (attachProven), so a caller that
// holds a resource for a peer until it is known (a fleet Manager's
// admission slot) holds it until proved, under its own bound.
func (sv *ResumeServer) ServeProof(ctx context.Context, c Conn) (s *Session, resumed bool, proved <-chan struct{}, err error) {
	return sv.serve(ctx, c, nil)
}

// ServeWith is Serve with one more check for this connection only, run
// inside the handshake after Verify (and again with it at registration):
// a refusal sends nothing back. It is for a transport set up for one peer
// (a WebRTC channel a device asked for inside its tunnel): another key's
// handshake must not complete on it, not complete and then be cut. It
// narrows Verify; it cannot change who the peer is (Verify's Accepted).
func (sv *ResumeServer) ServeWith(ctx context.Context, c Conn, check func(Hello) error) (s *Session, resumed bool, err error) {
	s, resumed, _, err = sv.serve(ctx, c, check)
	return s, resumed, err
}

func (sv *ResumeServer) serve(ctx context.Context, c Conn, check func(Hello) error) (s *Session, resumed bool, proved <-chan struct{}, err error) {
	verify := func(h Hello) (Accepted, error) {
		a, err := sv.Verify(h)
		if err == nil && check != nil {
			err = check(h)
		}
		return a, err
	}
	var old *Session
	var peerRecv uint64
	var welcome resumeWelcome
	var hello Hello
	t, acc, err := Respond(ctx, c, RespConfig{Prologue: sv.Prologue, Static: sv.Static, Verify: func(h Hello) (Accepted, error) {
		if sv.Verify == nil {
			return Accepted{}, errors.New("securelink: no Verifier")
		}
		a, err := verify(h)
		if err != nil {
			return Accepted{}, err
		}
		var rh resumeHello
		if err := json.Unmarshal(h.Payload, &rh); err != nil || rh.V != ResumeVersion {
			return Accepted{}, errors.New("securelink: a resume hello of another version")
		}
		hello = h
		sv.mu.Lock()
		m := sv.sessions[rh.Session]
		sv.mu.Unlock()
		if m != nil && subtle.ConstantTimeCompare(m.Peer, h.Static) == 1 {
			if closed, _ := m.Closed(); !closed && rh.Recv <= m.sentSeq() {
				// Not detached here: this hello may be a replay
				// (attachProven decides, after the handshake).
				old, peerRecv = m, rh.Recv
				welcome = resumeWelcome{V: ResumeVersion, Session: m.ID, Recv: m.Recv(), Resumed: true}
			}
		}
		if old == nil {
			welcome = resumeWelcome{V: ResumeVersion, Session: newSessionID()}
		}
		a.Reply, _ = json.Marshal(welcome)
		return a, nil
	}})
	if err != nil {
		return nil, false, nil, err
	}
	if old != nil {
		pc, err := old.attachProven(t, peerRecv)
		return old, true, pc, err
	}
	s = NewSession(welcome.Session, t.Peer())
	s.Linger = sv.Linger
	if s.Linger == 0 {
		s.Linger = 2 * time.Minute
	}
	limit := sv.MaxSessions
	if limit == 0 {
		limit = 1024
	}
	// Checked before OnSession, so a refused session was never handed out.
	// A new session is unproven until the peer's first frame (a replayed
	// hello makes one too): at most one unproven session per key is kept,
	// so replays cannot fill MaxSessions, and an unproven one is closed
	// after proveWithin.
	var stale []*Session
	sv.mu.Lock()
	if _, err := verify(hello); err != nil {
		sv.mu.Unlock()
		_ = t.Close()
		return nil, false, nil, err
	}
	for _, o := range sv.sessions {
		if subtle.ConstantTimeCompare(o.Peer, s.Peer) == 1 && !o.isProven() {
			stale = append(stale, o)
		}
	}
	if len(sv.sessions)-len(stale) >= limit {
		sv.mu.Unlock()
		_ = t.Close()
		return nil, false, nil, errors.New("securelink: too many sessions")
	}
	if sv.sessions == nil {
		sv.sessions = map[string]*Session{}
	}
	sv.sessions[s.ID] = s
	sv.mu.Unlock()
	for _, o := range stale {
		o.Close(errors.New("securelink: replaced by a newer unproven session"))
	}
	if sv.OnSession != nil {
		sv.OnSession(s, acc)
	}
	prev := s.OnClose
	s.OnClose = func(err error) {
		sv.mu.Lock()
		if sv.sessions[s.ID] == s {
			delete(sv.sessions, s.ID)
		}
		sv.mu.Unlock()
		if prev != nil {
			prev(err)
		}
	}
	if closed, _ := s.Closed(); closed { // closed before the hook was set
		sv.mu.Lock()
		if sv.sessions[s.ID] == s {
			delete(sv.sessions, s.ID)
		}
		sv.mu.Unlock()
	}
	time.AfterFunc(proveWithin, func() {
		if !s.isProven() {
			s.Close(errors.New("securelink: the peer never proved its handshake"))
		}
	})
	first := s.awaitProof()
	return s, false, first, s.Attach(t, 0)
}

// CloseWhere ends every session f picks (a removed key).
func (sv *ResumeServer) CloseWhere(f func(*Session) bool, reason error) {
	sv.mu.Lock()
	var ss []*Session
	for _, s := range sv.sessions {
		if f(s) {
			ss = append(ss, s)
		}
	}
	sv.mu.Unlock()
	for _, s := range ss {
		s.Close(reason)
	}
}

// ResumeClient is the initiator's side: one session to a responder,
// resumed by each Connect.
type ResumeClient struct {
	Prologue   string
	Static     Identity
	PeerStatic []byte
	Random     io.Reader
	// OnSession sees a new session (the first, or the responder lost the
	// old one, which is then closed) before it reads.
	OnSession func(*Session)

	mu sync.Mutex
	s  *Session
}

// Session is the current session (nil before the first Connect).
// SetSession makes s the client's session: the next Connect asks to
// resume it. For tests (a hello naming a chosen id) and for a client that
// keeps its session across a restart of its own.
func (cl *ResumeClient) SetSession(s *Session) {
	cl.mu.Lock()
	cl.s = s
	cl.mu.Unlock()
}

// ErrNotThisPeer is OnlyKey's refusal.
var ErrNotThisPeer = errors.New("securelink: another key than the one this transport was set up for")

// OnlyKey is a ServeWith check that accepts the one static key.
func OnlyKey(static []byte) func(Hello) error {
	want := append([]byte(nil), static...)
	return func(h Hello) error {
		if subtle.ConstantTimeCompare(want, h.Static) != 1 {
			return ErrNotThisPeer
		}
		return nil
	}
}

func (cl *ResumeClient) Session() *Session {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return cl.s
}

// ErrNewSession closes a session the responder no longer had.
var ErrNewSession = errors.New("securelink: the responder started a new session")

// Connect runs a handshake on c and resumes the session, or starts one.
func (cl *ResumeClient) Connect(ctx context.Context, c Conn) (s *Session, resumed bool, err error) {
	old := cl.Session()
	h := resumeHello{V: ResumeVersion}
	if old != nil {
		if closed, _ := old.Closed(); !closed {
			old.Detach()
			h.Session = old.ID
			h.Recv = old.Recv()
		}
	}
	payload, _ := json.Marshal(h)
	t, reply, err := Initiate(ctx, c, InitConfig{Prologue: cl.Prologue, Static: cl.Static,
		PeerStatic: cl.PeerStatic, Payload: payload, Random: cl.Random})
	if err != nil {
		return nil, false, err
	}
	var w resumeWelcome
	if err := json.Unmarshal(reply, &w); err != nil || w.V != ResumeVersion || w.Session == "" {
		_ = t.Close()
		return nil, false, errors.New("securelink: a resume welcome of another version")
	}
	if old != nil && w.Resumed && w.Session == old.ID {
		return old, true, old.Attach(t, w.Recv)
	}
	if old != nil {
		old.Close(ErrNewSession)
	}
	s = NewSession(w.Session, t.Peer())
	if cl.OnSession != nil {
		cl.OnSession(s)
	}
	cl.mu.Lock()
	cl.s = s
	cl.mu.Unlock()
	return s, false, s.Attach(t, 0)
}
