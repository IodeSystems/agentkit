package fleet

// The agent end of a fleet (design §10a): what `box-agent connect` runs. A
// Member dials OUT to its manager (pull-based: the manager never needs to
// reach the machine), over TCP and securelink with the manager's key
// pinned, says member.hello, and serves its Host to the manager with
// isolation.ServeHost, Forwarded: every call names its original caller,
// so the member's host decides secrets and records under the real Who
// and Link, never the manager's.
//
// A transport that drops resumes the securelink session underneath; a
// session that ends (Linger ran out, the manager restarted) is a new one:
// a new hello, and the manager finds the boxes still running (Host.List).
// What the manager could not be told while it was away (a box ended: its
// cleanup report) is queued and sent on the next link.
//
// The member's host decides nothing the manager already decided: give its
// LocalHost ManagerDecides as its Authorizer (box-agent connect does). The
// only link the member serves is its manager's, which proved the pinned
// key.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// MemberConfig is the agent end's.
type MemberConfig struct {
	// Dial reaches the manager (TCP, `--manager host:port`). Required.
	Dial func(ctx context.Context) (net.Conn, error)
	// ManagerKey is the manager's static public key, pinned: no other
	// completes the handshake.
	ManagerKey []byte
	// Key is this member's static key: what the pool's Attestor knows it
	// by (a pairing).
	Key securelink.Keypair
	// Pool is the recorded pool it asks to join; Slots how many boxes it
	// runs at once (the pool may cap it).
	Pool  string
	Slots int
	// Declared is the declaration it presents (`--declare`): refused
	// unless the pool records that exact one. It must be its host's own
	// (LocalHostConfig.Declared), or KindHost claims what was not sent.
	Declared *isolation.Declaration
	// Evidence is `--evidence-cmd`'s stdout, run at every hello, for the
	// pool's Attestor (AWS: the identity document and signature). nil:
	// none.
	Evidence func(ctx context.Context) ([]byte, error)
	// Preempt watches for the machine's interruption (`--preempt-cmd`): it
	// returns the deadline when one is announced, and is called again
	// after. nil: never.
	Preempt func(ctx context.Context) (time.Time, error)
	// Link is the member's end of the link (isolation.LinkOptions).
	Link isolation.LinkOptions
	// Logf reports what the member does (dial errors, a refusal); nil
	// is silent.
	Logf func(format string, args ...any)
}

// ManagerDecides is a fleet member's Authorizer: every call reaches the
// member through its manager, which decided it with the fleet's
// Authorizer (Config.Authorizer) before forwarding, so the member allows
// it. Set it on the member's LocalHost and nowhere else: on a host any
// other link reaches it is no gate at all.
func ManagerDecides(context.Context, isolation.Access) (isolation.Decision, error) {
	return isolation.Decision{Verdict: isolation.Allow, Reason: "decided by the fleet manager"}, nil
}

// Member is a fleet member's agent end.
type Member struct {
	cfg MemberConfig

	mu       sync.Mutex
	host     isolation.Host
	peer     *isolation.Peer // the current session's link, after its hello
	pending  []boxEnded      // box ends the manager has not been told
	draining bool            // host.drain on this session: a new session starts undrained
	drained  bool            // host.drained was sent for this drain
	// preempted is the interruption deadline once one was announced: the
	// member takes no box after it, and tells each new session again.
	preempted time.Time
	sess      *securelink.Session
	ready     chan struct{} // closed at each accepted hello (tests wait on it)
}

// NewMember checks cfg. Run starts it, with the Host it serves.
func NewMember(cfg MemberConfig) (*Member, error) {
	switch {
	case cfg.Dial == nil:
		return nil, errors.New("fleet: MemberConfig.Dial is required")
	case len(cfg.ManagerKey) != 32:
		return nil, errors.New("fleet: MemberConfig.ManagerKey must be the manager's 32-byte static key")
	case cfg.Pool == "":
		return nil, errors.New("fleet: MemberConfig.Pool is required")
	}
	return &Member{cfg: cfg, ready: make(chan struct{})}, nil
}

func (m *Member) logf(format string, args ...any) {
	if m.cfg.Logf != nil {
		m.cfg.Logf(format, args...)
	}
}

// HostEvent is the member host's event hook (LocalHostConfig.OnEvent):
// every box.release (its cleanup report) is queued for the manager, which
// applies the box's after-policy from it, whoever ended the box.
func (m *Member) HostEvent(ev isolation.Event) {
	if ev.Kind != "box.release" || ev.Access == nil || ev.Cleanup == nil {
		return
	}
	m.mu.Lock()
	m.pending = append(m.pending, boxEnded{Box: ev.Access.Box, Why: ev.Access.Target, Report: *ev.Cleanup})
	p := m.peer
	m.mu.Unlock()
	if p != nil {
		go m.flush(p)
	}
}

// flush sends the queued box ends on p, then host.drained when a drain
// left no box.
func (m *Member) flush(p *isolation.Peer) {
	for {
		m.mu.Lock()
		if m.peer != p || len(m.pending) == 0 {
			m.mu.Unlock()
			break
		}
		next := m.pending[0]
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := p.Call(ctx, "member.box-ended", next, nil)
		cancel()
		if err != nil {
			return // the next link sends it
		}
		m.mu.Lock()
		if len(m.pending) > 0 && m.pending[0].Box == next.Box {
			m.pending = m.pending[1:]
		}
		m.mu.Unlock()
	}
	m.checkDrained(p)
}

// checkDrained says host.drained once a drain has no box left.
func (m *Member) checkDrained(p *isolation.Peer) {
	m.mu.Lock()
	if !m.draining || m.drained || m.host == nil || m.peer != p {
		m.mu.Unlock()
		return
	}
	h := m.host
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bs, err := h.List(ctx, isolation.ListOptions{})
	if err != nil || len(bs) > 0 {
		return
	}
	m.mu.Lock()
	if m.drained {
		m.mu.Unlock()
		return
	}
	m.drained = true
	m.mu.Unlock()
	if err := p.Call(ctx, "host.drained", struct{}{}, nil); err != nil {
		m.mu.Lock()
		m.drained = false
		m.mu.Unlock()
	}
}

// memberHost is the Host the member serves: its host, refusing Acquire
// while draining, and answering host.drain.
type memberHost struct {
	isolation.Host
	m *Member
}

func (h memberHost) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	h.m.mu.Lock()
	d := h.m.draining || !h.m.preempted.IsZero()
	h.m.mu.Unlock()
	if d {
		return nil, isolation.Resolution{}, fmt.Errorf("fleet: member: %w", isolation.ErrDraining)
	}
	return h.Host.Acquire(ctx, spec)
}

// Drain is host.drain: no new box; host.drained when the last is released.
func (h memberHost) Drain(ctx context.Context) error {
	h.m.mu.Lock()
	h.m.draining = true
	p := h.m.peer
	h.m.mu.Unlock()
	if p != nil {
		go h.m.checkDrained(p)
	}
	return nil
}

func (h memberHost) Authorizer() isolation.Authorizer {
	if a, ok := h.Host.(isolation.AuthorizerSource); ok {
		return a.Authorizer()
	}
	return ManagerDecides
}

func (h memberHost) Decisions() *isolation.Decisions {
	if d, ok := h.Host.(isolation.DecisionsSource); ok {
		return d.Decisions()
	}
	return nil
}

type taints interface {
	Taints(context.Context) ([]isolation.Taint, error)
	ClearTaint(context.Context, string) error
}

func (h memberHost) Taints(ctx context.Context) ([]isolation.Taint, error) {
	if t, ok := h.Host.(taints); ok {
		return t.Taints(ctx)
	}
	return nil, nil
}

func (h memberHost) ClearTaint(ctx context.Context, box string) error {
	if t, ok := h.Host.(taints); ok {
		return t.ClearTaint(ctx, box)
	}
	return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
}

func (h memberHost) Reprobe() []isolation.Probe {
	if r, ok := h.Host.(interface{ Reprobe() []isolation.Probe }); ok {
		return r.Reprobe()
	}
	return nil
}

// Run serves h to the manager until ctx ends: it dials, resumes or starts
// a session, says hello on each new one, and dials again (jittered
// backoff, up to 30 s) after a drop or a refusal. It returns ctx's error.
func (m *Member) Run(ctx context.Context, h isolation.Host) error {
	m.mu.Lock()
	m.host = h
	m.mu.Unlock()
	if m.cfg.Preempt != nil {
		go m.watchPreempt(ctx)
	}
	type sessionUp struct {
		s      *securelink.Session
		stream io.ReadWriteCloser
		detach chan struct{}
	}
	var cur *sessionUp
	cl := &securelink.ResumeClient{Prologue: Prologue, Static: m.cfg.Key, PeerStatic: m.cfg.ManagerKey,
		OnSession: func(s *securelink.Session) {
			cur = &sessionUp{s: s, stream: s.Stream(), detach: make(chan struct{}, 1)}
			d := cur.detach
			s.OnDetach = func(error) {
				select {
				case d <- struct{}{}:
				default:
				}
			}
		}}
	delay := 100 * time.Millisecond
	backoff := func(why string, err error) error {
		m.logf("fleet member: %s: %v (again in %s)", why, err, delay)
		t := time.NewTimer(delay + jitter(delay))
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		delay = min(delay*2, 30*time.Second)
		return nil
	}
	var served *sessionUp
	for ctx.Err() == nil {
		c, err := m.cfg.Dial(ctx)
		if err != nil {
			if berr := backoff("dial the manager", err); berr != nil {
				return berr
			}
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, resumed, err := cl.Connect(hctx, securelink.FrameConn(c))
		cancel()
		if err != nil {
			_ = c.Close()
			if berr := backoff("handshake with the manager", err); berr != nil {
				return berr
			}
			continue
		}
		su := cur
		if !resumed || served != su {
			served = su
			if err := m.serve(ctx, su.s, su.stream); err != nil {
				su.s.Close(err)
				if berr := backoff("member.hello", err); berr != nil {
					return berr
				}
				continue
			}
		}
		delay = 100 * time.Millisecond
		select {
		case <-ctx.Done():
			su.s.Close(errors.New("fleet: the member stopped"))
			return ctx.Err()
		case <-su.detach:
		case <-su.s.Done():
		}
	}
	return ctx.Err()
}

// serve starts ServeHost on a new session and says hello on it.
func (m *Member) serve(ctx context.Context, s *securelink.Session, stream io.ReadWriteCloser) error {
	mgr := isolation.SecureIdentity(securelink.Accepted{Static: m.cfg.ManagerKey}, func(securelink.Accepted) bool { return true })
	p := isolation.ServeHost(stream, mgr, memberHost{Host: m.host, m: m}, isolation.ServeHostConfig{Forwarded: true, Link: m.cfg.Link})
	hctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	hello := isolation.MemberHello{Pool: m.cfg.Pool, Slots: m.cfg.Slots, Declared: m.cfg.Declared}
	caps, err := m.host.Capacity(hctx)
	if err != nil {
		return fmt.Errorf("fleet: the member's capacity: %w", err)
	}
	caps.Held = nil
	hello.Capacity = caps
	if m.cfg.Evidence != nil {
		if hello.Evidence, err = m.cfg.Evidence(hctx); err != nil {
			return fmt.Errorf("fleet: evidence: %w", err)
		}
	}
	var w memberWelcome
	if err := p.Call(hctx, "member.hello", hello, &w); err != nil {
		return fmt.Errorf("fleet: the manager refused member.hello: %w", err)
	}
	m.logf("fleet member: enrolled as %s in pool %s", w.Member, w.Pool)
	m.mu.Lock()
	// The manager decides afresh on a new session: an old drain was that
	// session's (a recreate drains, then the machine comes back clean).
	m.peer, m.sess = p, s
	m.draining, m.drained = false, false
	dl := m.preempted
	close(m.ready)
	m.ready = make(chan struct{})
	m.mu.Unlock()
	if !dl.IsZero() {
		go m.tellPreempt(p, dl)
	}
	go m.flush(p)
	return nil
}

// watchPreempt tells the manager each interruption notice: host.preempt
// with its deadline, on the current link.
func (m *Member) watchPreempt(ctx context.Context) {
	for ctx.Err() == nil {
		dl, err := m.cfg.Preempt(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.logf("fleet member: preempt watch: %v", err)
			t := time.NewTimer(5 * time.Second)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		m.mu.Lock()
		m.preempted = dl
		p := m.peer
		m.mu.Unlock()
		if p != nil {
			m.tellPreempt(p, dl)
		}
	}
}

// tellPreempt is host.preempt on p.
func (m *Member) tellPreempt(p *isolation.Peer, dl time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := p.Call(ctx, "host.preempt", preemptNotice{Deadline: dl}, nil); err != nil {
		m.logf("fleet member: host.preempt: %v", err)
	}
}

// jitter is up to a fifth of d, added (as isolation's redial does).
func jitter(d time.Duration) time.Duration {
	return time.Duration(time.Now().UnixNano() % (int64(d)/5 + 1))
}
