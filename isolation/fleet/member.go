package fleet

// The agent end of a fleet (design §10a): what `box-agent connect` runs. A
// Member dials OUT to its managers (pull-based: a manager never needs to
// reach the machine), over TCP and securelink with each manager's key
// pinned, says member.hello, and serves its Host to each with
// isolation.ServeHost, Forwarded: every call names its original caller,
// so the member's host decides secrets and records under the real Who
// and Link, never the manager's, with the manager's link as Access.Via.
//
// One member, several managers (aw4's daemon handover). MemberConfig.
// Managers lists every pinned manager link; the member holds one session
// per (link key, manager INSTANCE): a Manager process names its instance
// (Config.Instance) when it welcomes the member, so an old and a new
// daemon that share one static key and one address are still two
// sessions, never one replacing the other. Each session is its own
// ServeHost over the SAME Host, and owns exactly the boxes it acquired:
// List, Open and Release on a session see only that (key, instance)'s
// boxes, so one manager never sees, opens or releases another's (and so
// no Job or Lookup on them either: those go through a handle Open gives).
// There is no box transfer between managers. A manager restarted with
// the SAME Instance (dun persists one) gets its boxes back: they are its
// instance's, for as long as the host's orphan bound keeps them. A new
// session is never last-one-wins over a LIVE one: two Manager processes
// claiming one Instance meet here, so welcome pings the old session first
// and refuses the new one while the old answers (welcome).
//
// A manager's session ends one of two ways, and the member does not need
// to be told which: member.bye first (the manager's Close: "stop and
// release") releases that instance's boxes; no bye (its Detach, a crash)
// leaves them, as the links ending DROP every handle the manager held:
// the host's orphan timer starts, and a box without Spec.Reattach has its
// jobs killed (isolation's "Drop and close"). A detach is never a release.
//
// Host-wide acts are a per-link grant, ManagerLink.HostAdmin: draining the
// whole machine, reading and clearing every taint, re-running probes, the
// root box. Without it a manager drains only its own session (it takes no
// new box there), reads and clears only its own boxes' taints, and is
// told (MemberHello.HostAdmin) so it never destroys a machine other
// managers share.
//
// The slots a member's other sessions hold are told to each session
// (MemberHello.Held at hello, member.load after every change), so the
// manager counts them as used: a box whose manager is gone stops counting
// once it is released (that manager's Close: member.bye) or reaped by the
// host's orphan bound (a drop).
// That count is a hint, and it trails: two managers placing at once each
// read a free slot. So the member enforces Slots itself: an Acquire past
// them is refused as at capacity (sessionHost.Acquire), and the manager
// places the box elsewhere.
//
// A transport that drops resumes the securelink session underneath; a
// session that ends (Linger ran out, the manager restarted) is a new one:
// a new hello, and the manager finds its instance's boxes still running
// (Host.List). What the manager could not be told while it was away (a
// box ended: its cleanup report) is queued per (key, instance) and sent on
// that instance's next session. member.redial (the old manager's
// Handover) dials the link's address again WITHOUT dropping the session it
// came on: a new instance there is a second session; the same instance is
// refused by that manager as a duplicate of a live session, and dropped.
//
// The member's host decides nothing the manager already decided: give its
// LocalHost ManagerDecides as its Authorizer (box-agent connect does).
// MemberConfig.Ceiling is the member's own cap on top: a deny-only check
// of every call, whatever the manager decided.
//
// Wire (manager → member, beside every host.* call; ServeHostConfig.Calls):
//
//	member.welcome  {"member", "pool", "instance"}: before the hello's reply,
//	                so the session's box scope is known before its first List
//	member.ping     {} → {}: the manager's liveness check (Config.PingInterval)
//	member.redial   {}: dial this link's address again, keeping this session
//	member.bye      {}: the manager closes: release this instance's boxes
//	member.undrain  {}: take boxes again after a drain
//
// (member → manager: member.hello, member.box-ended, member.load {"held"},
// host.drained, host.preempt; manager.go.)

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// ManagerLink is one manager a member serves.
type ManagerLink struct {
	// Addr is where the manager listens (`--manager host:port`), given to
	// MemberConfig.Dial.
	Addr string
	// Key is the manager's static public key, pinned: no other completes
	// the handshake on this link.
	Key []byte
	// Name names the link in the member's records and to the Ceiling
	// (Access.Via.ID); "" is securelink.KeyID(Key).
	Name string
	// HostAdmin grants this manager the member's host-wide acts: a
	// member-wide drain, every taint (read and clear), Reprobe, and the
	// root box (still capped by the Ceiling, and asked only by a
	// SingleOwner pool's Manager), and the root box's MCP servers
	// (host.mcp, host.mcp-list). Without it a manager acts on its own
	// boxes only (their own MCP servers included) and never destroys the
	// machine.
	HostAdmin bool
}

// MemberConfig is the agent end's.
type MemberConfig struct {
	// Managers is every manager this member serves, each on its own
	// session(s). At least one.
	Managers []ManagerLink
	// Dial reaches a manager's Addr; nil is TCP.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// Key is this member's static key: what each pool's Attestor knows it
	// by (a pairing).
	Key securelink.Keypair
	// Pool is the recorded pool it asks to join; Slots how many boxes it
	// runs at once, across every manager (the pool may cap it).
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
	// Ceiling is the member's own cap (dun): asked after the manager's
	// decision (ManagerDecides) on EVERY call to the member's Host and
	// every call on a box handle a manager opened, it may only deny (a
	// non-nil error refuses the call, as ErrDenied); it is synchronous and
	// never Pending. nil: no cap.
	//
	// It decides on Op, Kind, Spec and Via, never on Who: Via (the
	// authenticated manager link, its Name or KeyID) is the one identity
	// the member proved, so the Access it gets has Who and Link zeroed and
	// the forwarded caller only as Access.Claimed, the manager's claim about
	// its caller, for a record or a log. Reprobe is asked too (host.reprobe).
	// To forbid the root box, deny OpRootExec (the Root call itself is
	// asked as OpRootExec).
	Ceiling func(ctx context.Context, a isolation.Access) error
	// Link is the member's end of each link (isolation.LinkOptions).
	Link isolation.LinkOptions
	// Logf reports what the member does (dial errors, a refusal, a
	// replaced session); nil is silent.
	Logf func(format string, args ...any)
	// PingTimeout bounds member.welcome's ping of a live session to the
	// same (key, instance) before a new one may replace it (welcome).
	// 0 = 10 s.
	PingTimeout time.Duration
	// Upgrade is the member's own rules for a manager's upgrade of its
	// binary (memberupgrade.go); nil refuses every upgrade.
	Upgrade *UpgradePolicy
	// Version is this binary's version, told at hello and compared by an
	// upgrade's downgrade guard; "" = isolation.AgentVersion().
	Version string
	// Resume is the state an upgrade's exec handed this process
	// (Resumed): its boxes' owners, the box ends not yet told, and the
	// upgrade's outcome to report. nil: none.
	Resume *Resume
}

// ManagerDecides is a fleet member's Authorizer: every call reaches the
// member through its manager, which decided it with the fleet's
// Authorizer (Config.Authorizer) before forwarding, so the member allows
// it. Set it on the member's LocalHost and nowhere else: on a host any
// other link reaches it is no gate at all. MemberConfig.Ceiling is the
// member's own cap on top of it.
//
// One exception: during a forwarded host.profile, host.move or
// host.syscalls, the asks only the member's host can word (a profile
// update's direction, a loosening's owner op, a move's loosenings:
// relayedOps) are relayed to
// the Manager, which decides them with the fleet's Authorizer as the
// forwarded call's caller, after the member's Ceiling (profilemove.go).
func ManagerDecides(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
	if r, ok := relayed(ctx, a); ok {
		return r(ctx, a)
	}
	return isolation.Decision{Verdict: isolation.Allow, Reason: "decided by the fleet manager"}, nil
}

// memberWelcomed is member.welcome's answer.
type memberWelcomed struct {
	Link string `json:"link"`
}

// owner is the session scope a box belongs to: the manager link's key
// and the manager instance that acquired it.
type owner struct {
	key      string // securelink.KeyID of the link's key
	instance string
}

// mlink is one configured manager link.
type mlink struct {
	cfg ManagerLink
	key string             // KeyID(cfg.Key)
	id  isolation.Identity // the link's identity on every call (Access.Via)
}

// msession is one session to one manager instance.
type msession struct {
	l    *mlink
	s    *securelink.Session
	peer *isolation.Peer
	// instance is set by member.welcome, once; until then the session
	// scopes to no box.
	instance string
	draining bool          // this session's drain (a non-admin's host.drain)
	drained  bool          // host.drained was sent for it
	live     bool          // in Member.sessions
	load     chan struct{} // member.load wanted (cap 1)
	flush    chan struct{} // box ends to send (cap 1)
	cl       *securelink.ResumeClient
	detach   chan struct{} // a transport dropped (cap 1)
	// cert and certSig are the manager's certificate, from member.welcome
	// (an upgrade of a signed member needs it).
	cert, certSig []byte
}

func (ms *msession) owner() owner { return owner{key: ms.l.key, instance: ms.instance} }

// Member is a fleet member's agent end.
type Member struct {
	cfg   MemberConfig
	links []*mlink

	mu       sync.Mutex
	host     isolation.Host
	runCtx   context.Context
	sessions []*msession          // welcomed sessions, oldest first
	owners   map[string]owner     // a live box's session scope, by member box id
	pending  map[owner][]boxEnded // box ends that instance was not told yet
	// ends is the final reports of the last maxKeptEnds boxes, by member
	// box id with the link key that owned them (endOrder oldest first):
	// what member.box-report answers a manager that ended a box as unknown
	// (lost, or missing at a sweep) and asks again when the member is back.
	ends     map[string]keptEnd
	endOrder []string
	// adminDrain is an admin's host.drain: no session takes a box. It is
	// the session's that asked, and ends with it.
	adminDrain *msession
	// preempted is the interruption deadline once one was announced: the
	// member takes no box after it, and tells each new session again.
	preempted time.Time
	ready     chan struct{} // closed at each session change (tests wait on it)
	// pingHold, when set (tests), holds every member.ping until closed: a
	// silent handler. Atomic: the ping handler takes no lock (a slow link's
	// liveness must not wait on the member's busiest mutex).
	pingHold atomic.Pointer[chan struct{}]
	// claimPing, when set (tests), answers welcome's liveness check of an
	// old session in place of its member.ping when ok.
	claimPing atomic.Pointer[func(o *msession) (alive, ok bool)]
	// claims is the (key, instance) scopes a member.welcome is claiming
	// now: recorded before the old session's ping, so a second claimant of
	// the same scope meanwhile is refused (welcome).
	claims map[owner]*msession
	// reserved is the Acquires past the slot check and not yet in owners:
	// counted against Slots with them (sessionHost.Acquire).
	reserved int

	// The upgrade (memberupgrade.go): one in flight (upgrading), its
	// member-wide drain (upDrain), the outcome owed to the upgrading
	// link's next hello (owed), and Run's restart requests.
	upgrading bool
	upDrain   bool
	owed      *owedUpgrade
	// toldAck is an upgrade whose outcome was told and whose cleanup ran,
	// until the manager has that too (member.upgrade-told, or the next
	// hello's Told).
	toldAck   *toldAck
	restartCh chan *restartReq
	// rwg is the runners of Run's current round (a member.redial's too).
	rwg *sync.WaitGroup
	// runCancel ends the current round's runners (m.mu held to call it).
	runCancel context.CancelFunc
}

// keptEnd is one box's final report, kept for member.box-report.
type keptEnd struct {
	key string // the link key (securelink.KeyID) whose session owned it
	end boxEnded
}

// maxKeptEnds bounds the final reports kept for member.box-report.
const maxKeptEnds = 1024

// NewMember checks cfg. Run starts it, with the Host it serves.
func NewMember(cfg MemberConfig) (*Member, error) {
	if len(cfg.Managers) == 0 {
		return nil, errors.New("fleet: MemberConfig.Managers needs at least one manager")
	}
	if cfg.Pool == "" {
		return nil, errors.New("fleet: MemberConfig.Pool is required")
	}
	m := &Member{cfg: cfg, ready: make(chan struct{}), owners: map[string]owner{}, pending: map[owner][]boxEnded{}, claims: map[owner]*msession{},
		ends: map[string]keptEnd{}, restartCh: make(chan *restartReq)}
	seen := map[string]bool{}
	for i, l := range cfg.Managers {
		if len(l.Key) != 32 {
			return nil, fmt.Errorf("fleet: MemberConfig.Managers[%d].Key must be the manager's 32-byte static key", i)
		}
		if l.Addr == "" {
			return nil, fmt.Errorf("fleet: MemberConfig.Managers[%d].Addr is required", i)
		}
		if err := isolation.CheckSecureID(l.Name, l.Key); err != nil {
			return nil, fmt.Errorf("fleet: MemberConfig.Managers[%d].Name: %w", i, err)
		}
		ml := &mlink{cfg: l, key: securelink.KeyID(l.Key)}
		ml.cfg.Key = slices.Clone(l.Key)
		ml.id = isolation.SecureIdentity(securelink.Accepted{ID: l.Name, Static: ml.cfg.Key}, func(securelink.Accepted) bool { return true })
		if seen[ml.id.ID] {
			return nil, fmt.Errorf("fleet: MemberConfig.Managers[%d]: a second link named %s (a link's Name, or its key, names it to the Ceiling)", i, ml.id.ID)
		}
		seen[ml.id.ID] = true
		m.links = append(m.links, ml)
	}
	if cfg.Resume != nil {
		m.resume(cfg.Resume)
	} else {
		m.resumeFromDisk()
	}
	return m, nil
}

func (m *Member) logf(format string, args ...any) {
	if m.cfg.Logf != nil {
		m.cfg.Logf(format, args...)
	}
}

// HostEvent is the member host's event hook (LocalHostConfig.OnEvent):
// every box.release (its cleanup report) is queued for the instance that
// owned the box, which applies the box's after-policy from it, whoever
// ended the box; the slot it held is free for every other session.
func (m *Member) HostEvent(ev isolation.Event) {
	if ev.Kind != "box.release" || ev.Access == nil || ev.Cleanup == nil {
		return
	}
	id := ev.Access.Box
	m.mu.Lock()
	o, ok := m.owners[id]
	if ok {
		delete(m.owners, id)
		end := boxEnded{Box: id, Why: ev.Access.Target, Report: *ev.Cleanup}
		q := m.pending[o]
		if len(q) >= maxPendingEnds {
			q = q[1:] // the oldest goes: an instance that never returns must not grow this
		}
		m.pending[o] = append(q, end)
		if _, had := m.ends[id]; !had {
			m.endOrder = append(m.endOrder, id)
		}
		m.ends[id] = keptEnd{key: o.key, end: end}
		for len(m.endOrder) > maxKeptEnds {
			delete(m.ends, m.endOrder[0])
			m.endOrder = m.endOrder[1:]
		}
	}
	ss := slices.Clone(m.sessions)
	m.mu.Unlock()
	for _, ms := range ss {
		if ok && ms.owner() == o {
			signal(ms.flush)
		}
		signal(ms.load)
	}
}

// maxPendingEnds bounds one instance's queue of untold box ends.
const maxPendingEnds = 1024

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// sender is a session's one goroutine for its own calls to the manager,
// in order: queued box ends, its load, its drained.
func (m *Member) sender(ms *msession) {
	for {
		select {
		case <-ms.peer.Done():
			return
		case <-ms.flush:
			m.flushEnds(ms)
		case <-ms.load:
			m.sendLoad(ms)
		}
		m.checkDrained(ms)
	}
}

// flushEnds sends the box ends queued for ms's instance.
func (m *Member) flushEnds(ms *msession) {
	o := ms.owner()
	for {
		m.mu.Lock()
		q := m.pending[o]
		if !ms.live || len(q) == 0 {
			m.mu.Unlock()
			return
		}
		next := q[0]
		m.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := ms.peer.Call(ctx, "member.box-ended", next, nil)
		cancel()
		if err != nil {
			return // the next session of this instance sends it
		}
		m.mu.Lock()
		if q := m.pending[o]; len(q) > 0 && q[0].Box == next.Box {
			if len(q) == 1 {
				delete(m.pending, o)
			} else {
				m.pending[o] = q[1:]
			}
		}
		m.mu.Unlock()
	}
}

// heldOthersLocked is the boxes held for OTHER scopes than o: what o's
// manager must count as used. A box whose manager has no session (a
// crash, a Detach) still counts: it runs until the host's orphan bound
// reaps it (box.release) or its instance comes back and adopts it, and a
// slot it fills is not free, so a 1-slot member never runs two (aw4). The
// cost is a successor that waits for the orphan bound when nobody adopts.
// m.mu is held.
func (m *Member) heldOthersLocked(o owner) int {
	n := 0
	for _, x := range m.owners {
		if x != o {
			n++
		}
	}
	return n
}

func (m *Member) sendLoad(ms *msession) {
	m.mu.Lock()
	held := m.heldOthersLocked(ms.owner())
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = ms.peer.Call(ctx, "member.load", memberLoad{Held: held}, nil)
}

// checkDrained says host.drained once a drain has no box left: the
// session's own boxes, or every box for an admin's member-wide drain.
func (m *Member) checkDrained(ms *msession) {
	m.mu.Lock()
	if !ms.live || !ms.draining || ms.drained {
		m.mu.Unlock()
		return
	}
	n := 0
	for _, o := range m.owners {
		if m.adminDrain == ms || o == ms.owner() {
			n++
		}
	}
	if n > 0 {
		m.mu.Unlock()
		return
	}
	ms.drained = true
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ms.peer.Call(ctx, "host.drained", struct{}{}, nil); err != nil {
		m.mu.Lock()
		ms.drained = false
		m.mu.Unlock()
	}
}

// sessionHost is the Host one session serves: the member's host, scoped
// to the session's boxes, refusing Acquire while draining, with the
// Ceiling on every call and the host-wide acts gated by HostAdmin.
type sessionHost struct {
	m  *Member
	ms *msession
}

var errNotAdmin = errors.New("this manager link is not the member's host admin (ManagerLink.HostAdmin)")

// ceil asks the Ceiling about a, with Via the session's link when the
// call did not name it (it always does on a served link).
func (h sessionHost) ceil(ctx context.Context, a isolation.Access) error {
	if h.m.cfg.Ceiling == nil {
		return nil
	}
	a.Claimed = &isolation.Claim{Who: isolation.IdentityFrom(ctx), Link: isolation.LinkFrom(ctx)}
	if a.Via = isolation.ViaFrom(ctx); a.Via == (isolation.Identity{}) {
		a.Via = h.ms.l.id
	}
	if err := h.m.cfg.Ceiling(ctx, ceilingAccess(a)); err != nil {
		return fmt.Errorf("%w: %s refused by the member's Ceiling: %v", isolation.ErrDenied, a.Op, err)
	}
	return nil
}

// ceilingAccess is a as the Ceiling is asked it: Who and Link, the
// manager's forwarded claim, are moved into Claimed and zeroed, so the
// only identity left to decide on is Via, the one the member proved
// (MemberConfig.Ceiling).
func ceilingAccess(a isolation.Access) isolation.Access {
	if a.Claimed == nil {
		a.Claimed = &isolation.Claim{Who: a.Who, Link: a.Link}
	}
	a.Who, a.Link = isolation.Identity{}, isolation.Identity{}
	return a
}

// mine reports whether box id is this session's.
func (h sessionHost) mine(id string) bool {
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	o, ok := h.m.owners[id]
	return ok && h.ms.instance != "" && o == h.ms.owner()
}

func notFound(id string) error {
	return fmt.Errorf("fleet: member: box %s: %w", id, isolation.ErrNotFound)
}

func (h sessionHost) Capacity(ctx context.Context) (isolation.Capacity, error) {
	if err := h.ceil(ctx, isolation.Access{Op: "host.capacity"}); err != nil {
		return isolation.Capacity{}, err
	}
	c, err := h.m.host.Capacity(ctx)
	if err != nil {
		return c, err
	}
	// Held is the boxes: only this session's are its to see.
	c.Held = slices.DeleteFunc(c.Held, func(b isolation.BoxInfo) bool { return !h.mine(b.ID) })
	return c, nil
}

// Health is the member's; without HostAdmin its disk paths, caches and
// warnings are redacted (Health.Redacted): they are the machine's, and a
// manager that acts on its own boxes only reads the numbers.
func (h sessionHost) Health(ctx context.Context) (isolation.Health, error) {
	if err := h.ceil(ctx, isolation.Access{Op: "host.health"}); err != nil {
		return isolation.Health{}, err
	}
	hl, err := h.m.host.Health(ctx)
	if err != nil || h.ms.l.cfg.HostAdmin {
		return hl, err
	}
	return hl.Redacted(), nil
}

func (h sessionHost) Endpoints(ctx context.Context) ([]isolation.EndpointInfo, error) {
	if err := h.ceil(ctx, isolation.Access{Op: "host.endpoints"}); err != nil {
		return nil, err
	}
	es, err := h.m.host.Endpoints(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(es, func(e isolation.EndpointInfo) bool { return e.Box != "" && e.Box != "root" && !h.mine(e.Box) }), nil
}

func (h sessionHost) Resolve(ctx context.Context, spec isolation.Spec) (isolation.Resolution, error) {
	asked := spec.Redacted()
	if err := h.ceil(ctx, isolation.Access{Op: "host.resolve", Spec: &asked, Policy: spec.Policy, TargetLabels: spec.Labels}); err != nil {
		return isolation.Resolution{}, err
	}
	return h.m.host.Resolve(ctx, spec)
}

func (h sessionHost) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	h.m.mu.Lock()
	d := h.ms.draining || h.m.adminDrain != nil || !h.m.preempted.IsZero() || h.m.upDrain
	scoped := h.ms.instance != ""
	h.m.mu.Unlock()
	if d {
		return nil, isolation.Resolution{}, fmt.Errorf("fleet: member: %w", isolation.ErrDraining)
	}
	if !scoped {
		return nil, isolation.Resolution{}, fmt.Errorf("fleet: member: an acquire before member.welcome: %w", isolation.ErrDenied)
	}
	asked := spec.Redacted()
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpAcquire, Spec: &asked, Policy: spec.Policy, TargetLabels: spec.Labels}); err != nil {
		return nil, isolation.Resolution{}, err
	}
	// Slots are the member's, across every manager. Each Manager counts
	// the others' boxes only from member.load, a hint that trails every
	// Acquire, so two Managers placing at once each saw a free slot and a
	// 1-slot member ran two boxes. The member is where they meet: past
	// its Slots (its boxes, and the Acquires reserved and still starting)
	// it refuses, as at capacity, which a Manager takes as "full, place
	// it elsewhere" (place.go).
	h.m.mu.Lock()
	if n, slots := len(h.m.owners)+h.m.reserved, h.m.slots(); n >= slots {
		h.m.mu.Unlock()
		return nil, isolation.Resolution{}, &isolation.AtCapacityError{Name: slotsCapacity,
			Reason: fmt.Sprintf("fleet member is full: %d of its %d slots are taken, across every manager", n, slots)}
	}
	h.m.reserved++
	h.m.mu.Unlock()
	b, res, err := h.m.host.Acquire(ctx, spec)
	h.m.mu.Lock()
	h.m.reserved--
	if err != nil {
		h.m.mu.Unlock()
		return nil, res, err
	}
	h.m.owners[b.ID()] = h.ms.owner()
	ss := slices.Clone(h.m.sessions)
	h.m.mu.Unlock()
	for _, ms := range ss {
		if ms != h.ms {
			signal(ms.load)
		}
	}
	return b, res, nil
}

// slotsCapacity is the AtCapacityError Name of a member past its Slots.
const slotsCapacity = "fleet:slots"

// slots is the boxes the member runs at once: MemberConfig.Slots, and 1
// for none (as a Manager reads a hello's).
func (m *Member) slots() int { return max(m.cfg.Slots, 1) }

func (h sessionHost) List(ctx context.Context, opts isolation.ListOptions) ([]isolation.BoxInfo, error) {
	if err := h.ceil(ctx, isolation.Access{Op: "host.list"}); err != nil {
		return nil, err
	}
	all, err := h.m.host.List(ctx, opts)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(b isolation.BoxInfo) bool { return !h.mine(b.ID) }), nil
}

func (h sessionHost) Open(ctx context.Context, id string) (isolation.Box, error) {
	if !h.mine(id) {
		return nil, notFound(id)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "host.open", Box: id, Target: id}); err != nil {
		return nil, err
	}
	return h.m.host.Open(ctx, id)
}

func (h sessionHost) Release(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error) {
	if !h.mine(id) {
		return isolation.CleanupReport{}, notFound(id)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "host.release", Box: id, Target: id}); err != nil {
		return isolation.CleanupReport{}, err
	}
	return h.m.host.Release(ctx, id, opts)
}

// Root is the member's root box: a host admin's only, asked of the
// Ceiling as OpRootExec.
func (h sessionHost) Root(ctx context.Context) (isolation.Box, error) {
	if !h.ms.l.cfg.HostAdmin {
		return nil, fmt.Errorf("fleet: member: the root box: %v: %w", errNotAdmin, isolation.ErrDenied)
	}
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpRootExec, Box: "root", Sideways: true}); err != nil {
		return nil, err
	}
	return h.m.host.Root(ctx)
}

// MCP is the member's ROOT box's server name (Host.MCP is root-scoped): a
// process the member's person configured, unconfined on the machine, as
// the root box is. So it is a host admin's only, as Root is, and capped by
// the Ceiling. Before, only the Ceiling was asked and the member's host
// then decided with ManagerDecides (it allows), so a manager without
// HostAdmin reached the member's root servers. A box's own servers (a box
// this session acquired, opened through its handle: mcp.* inside the
// box's scope) are not this call and are not gated here.
func (h sessionHost) MCP(ctx context.Context, name string) (isolation.MCPConn, error) {
	if !h.ms.l.cfg.HostAdmin {
		return isolation.MCPConn{}, fmt.Errorf("fleet: member: root MCP server %s: %v: %w", name, errNotAdmin, isolation.ErrDenied)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "mcp.open", Box: "root", Target: name}); err != nil {
		return isolation.MCPConn{}, err
	}
	return h.m.host.MCP(ctx, name)
}

// MCPList is the root box's servers: a host admin's only, as MCP is (the
// names are the person's configuration).
func (h sessionHost) MCPList(ctx context.Context) ([]isolation.MCPEntry, error) {
	if !h.ms.l.cfg.HostAdmin {
		return nil, fmt.Errorf("fleet: member: host.mcp-list: %v: %w", errNotAdmin, isolation.ErrDenied)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "host.mcp-list"}); err != nil {
		return nil, err
	}
	return h.m.host.MCPList(ctx)
}

// Drain is host.drain: an admin's drains the member (no session takes a
// box), anyone else's only this session; host.drained when the drained
// scope has no box.
func (h sessionHost) Drain(ctx context.Context) error {
	if err := h.ceil(ctx, isolation.Access{Op: "host.drain"}); err != nil {
		return err
	}
	h.m.mu.Lock()
	h.ms.draining, h.ms.drained = true, false
	if h.ms.l.cfg.HostAdmin {
		h.m.adminDrain = h.ms
	}
	h.m.mu.Unlock()
	signal(h.ms.load) // wakes the sender, which checks drained
	return nil
}

// undrain is member.undrain: the session (and an admin's member-wide
// drain) takes boxes again.
func (m *Member) undrain(ms *msession) {
	m.mu.Lock()
	ms.draining, ms.drained = false, false
	if m.adminDrain == ms {
		m.adminDrain = nil
	}
	m.mu.Unlock()
}

func (h sessionHost) Authorizer() isolation.Authorizer {
	inner := ManagerDecides
	if a, ok := h.m.host.(isolation.AuthorizerSource); ok && a.Authorizer() != nil {
		inner = a.Authorizer()
	}
	if h.m.cfg.Ceiling == nil {
		return inner
	}
	return func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		dec, err := inner(ctx, a)
		if err != nil || dec.Verdict == isolation.Deny {
			return dec, err
		}
		if a.Via == (isolation.Identity{}) {
			a.Via = h.ms.l.id
		}
		if cerr := h.m.cfg.Ceiling(ctx, ceilingAccess(a)); cerr != nil {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "the member's Ceiling: " + cerr.Error()}, nil
		}
		return dec, nil
	}
}

func (h sessionHost) Decisions() *isolation.Decisions {
	if d, ok := h.m.host.(isolation.DecisionsSource); ok {
		return d.Decisions()
	}
	return nil
}

type taints interface {
	Taints(context.Context) ([]isolation.Taint, error)
	ClearTaint(context.Context, string) error
}

// linksTaint reports whether taint t is this session's LINK's to read and
// clear without host admin: its box still runs for a session on this
// link's key (any instance: a handover's successor shares the key), or it
// was acquired through this link (Taint.Via, persisted with the taint by
// the member's host). Scoped by the link, never the instance and never
// member memory alone: after a member restart (a TaintStore reloaded) or
// a handover (a new instance), a non-admin manager still sees and clears
// its own box's taint, where an in-memory per-instance scope left the
// host refusing every box until a person came.
func (h sessionHost) linksTaint(t isolation.Taint) bool {
	if t.Via != "" && t.Via == h.ms.l.id.ID {
		return true
	}
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	o, ok := h.m.owners[t.Box]
	return ok && o.key == h.ms.l.key
}

// Taints is a host admin's every taint; anyone else's, its link's boxes'.
func (h sessionHost) Taints(ctx context.Context) ([]isolation.Taint, error) {
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpTaintRead, Target: isolation.TaintReadAll}); err != nil {
		return nil, err
	}
	t, ok := h.m.host.(taints)
	if !ok {
		return nil, nil
	}
	all, err := t.Taints(ctx)
	if err != nil || h.ms.l.cfg.HostAdmin {
		return all, err
	}
	return slices.DeleteFunc(all, func(x isolation.Taint) bool { return !h.linksTaint(x) }), nil
}

// ClearTaint is a host admin's on any box; anyone else's on its link's.
func (h sessionHost) ClearTaint(ctx context.Context, box string) error {
	t, ok := h.m.host.(taints)
	if !ok {
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	if !h.ms.l.cfg.HostAdmin {
		all, err := t.Taints(ctx)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(all, func(x isolation.Taint) bool { return x.Box == box && h.linksTaint(x) }) {
			return fmt.Errorf("fleet: member: taint %s: %w", box, isolation.ErrNotFound)
		}
	}
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpTaintClear, Box: box, Target: box}); err != nil {
		return err
	}
	return t.ClearTaint(ctx, box)
}

// ReprobeContext is host.reprobe (isolation.ContextReprober): a host
// admin's only (it starts throwaway processes on the machine), and asked
// of the Ceiling as every other call is.
func (h sessionHost) ReprobeContext(ctx context.Context) ([]isolation.Probe, error) {
	if !h.ms.l.cfg.HostAdmin {
		return nil, fmt.Errorf("fleet: member: host.reprobe: %v: %w", errNotAdmin, isolation.ErrDenied)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "host.reprobe"}); err != nil {
		return nil, err
	}
	r, ok := h.m.host.(interface{ Reprobe() []isolation.Probe })
	if !ok {
		return nil, fmt.Errorf("fleet: member: host.reprobe: %w", isolation.ErrNotImplemented)
	}
	return r.Reprobe(), nil
}

// Close is nothing: the member's host outlives every session (Run's
// caller closes it).
func (h sessionHost) Close() error { return nil }

var _ isolation.Host = sessionHost{}

// Run serves h to every manager until ctx ends: per link it dials, starts
// a session, says hello, keeps it (resuming its transport), and dials
// again (jittered backoff, up to 30 s) once the link has no session left.
// It returns ctx's error, or ErrUpgradeRestart after an upgrade through
// UpgradePolicy.Restart. An upgrade's exec in place never returns.
func (m *Member) Run(ctx context.Context, h isolation.Host) error {
	m.mu.Lock()
	m.host = h
	owed := m.owed
	m.mu.Unlock()
	if m.cfg.Preempt != nil {
		go m.watchPreempt(ctx)
	}
	if owed != nil && !owed.comeBackBy.IsZero() {
		go m.comebackWatch(ctx, owed)
	}
	for {
		rctx, rcancel := context.WithCancel(ctx)
		wg := &sync.WaitGroup{}
		m.mu.Lock()
		m.runCtx, m.runCancel, m.rwg = rctx, rcancel, wg
		for _, l := range m.links {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m.runner(rctx, l, false)
			}()
		}
		m.mu.Unlock()
		var req *restartReq
		select {
		case <-ctx.Done():
		case req = <-m.restartCh:
		}
		m.mu.Lock()
		rcancel() // under m.mu: a member.redial adds to wg only before it
		ss := slices.Clone(m.sessions)
		m.mu.Unlock()
		why := errors.New("fleet: the member stopped")
		if req != nil {
			why = errors.New("fleet: the member restarts (an upgrade)")
		}
		for _, ms := range ss {
			ms.s.Close(why)
		}
		wg.Wait()
		if req == nil {
			return ctx.Err()
		}
		err := m.restart(req)
		if req.watchdog != nil {
			go func() { _, _ = req.watchdog.Wait() }()
		}
		if err != nil {
			return err
		}
		m.logf("fleet member: serving again after an upgrade that did not restart the process")
	}
}

// errDuplicate is a hello the manager answered as a duplicate of a live
// session to the same instance: the new session is dropped.
var errDuplicate = errors.New("fleet: the manager has a live session of this member already")

// redialTries bounds a member.redial's attempts: the session it came on
// still serves, so a successor that never binds costs nothing but these.
const redialTries = 8

// runner keeps sessions on l: it opens one, keeps it until it ends, and
// opens another only when l has no live session left. extra is a
// member.redial's runner: it gives up after redialTries failures, and
// stops at a duplicate.
func (m *Member) runner(ctx context.Context, l *mlink, extra bool) {
	delay := 100 * time.Millisecond
	tries := 0
	for ctx.Err() == nil {
		ms, err := m.open(ctx, l)
		if err != nil {
			if errors.Is(err, errDuplicate) && m.liveOn(l) > 0 {
				m.logf("fleet member: %s: %v: dropped the new session", l.id.ID, err)
				return
			}
			tries++
			if extra && tries >= redialTries {
				m.logf("fleet member: %s: member.redial: %v (gave up)", l.id.ID, err)
				return
			}
			m.logf("fleet member: %s: %v (again in %s)", l.id.ID, err, delay)
			t := time.NewTimer(delay + jitter(delay))
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			delay = min(delay*2, 30*time.Second)
			continue
		}
		delay, tries, extra = 100*time.Millisecond, 0, false
		m.keep(ctx, ms)
		m.end(ms)
		if m.liveOn(l) > 0 {
			return // another session (a handover's successor) serves l
		}
	}
}

// liveOn is l's welcomed sessions.
func (m *Member) liveOn(l *mlink) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, ms := range m.sessions {
		if ms.l == l {
			n++
		}
	}
	return n
}

func (m *Member) dial(ctx context.Context, addr string) (net.Conn, error) {
	if m.cfg.Dial != nil {
		return m.cfg.Dial(ctx, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// open dials l, starts a new session on it and says hello.
func (m *Member) open(ctx context.Context, l *mlink) (*msession, error) {
	c, err := m.dial(ctx, l.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial the manager: %w", err)
	}
	ms := &msession{l: l, load: make(chan struct{}, 1), flush: make(chan struct{}, 1), detach: make(chan struct{}, 1)}
	var stream io.ReadWriteCloser
	cl := &securelink.ResumeClient{Prologue: Prologue, Static: m.cfg.Key, PeerStatic: l.cfg.Key,
		OnSession: func(s *securelink.Session) {
			// Before the session reads: no drop goes unseen.
			stream = s.Stream()
			s.OnDetach = func(error) { signal(ms.detach) }
		}}
	ms.cl = cl
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	s, _, err := cl.Connect(hctx, securelink.FrameConn(c))
	cancel()
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("handshake with the manager: %w", err)
	}
	ms.s = s
	ms.peer = isolation.ServeHost(stream, l.id, sessionHost{m: m, ms: ms},
		isolation.ServeHostConfig{Forwarded: true, Link: m.cfg.Link, Calls: m.calls(ms)})
	if err := m.hello(ctx, ms); err != nil {
		s.Close(err)
		m.end(ms)
		return nil, err
	}
	m.mu.Lock()
	dl := m.preempted
	m.mu.Unlock()
	if !dl.IsZero() {
		go m.tellPreempt(ms, dl)
	}
	go m.sender(ms)
	signal(ms.flush)
	return ms, nil
}

// hello says member.hello on ms; the manager's member.welcome, before the
// reply, names the instance (calls).
func (m *Member) hello(ctx context.Context, ms *msession) error {
	hctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	hello := isolation.MemberHello{Pool: m.cfg.Pool, Slots: m.cfg.Slots, Declared: m.cfg.Declared, HostAdmin: ms.l.cfg.HostAdmin,
		Version: m.version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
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
	// Held is counted for an instance that is not known yet: every live
	// scope's box is another's until member.welcome; member.load corrects
	// it after.
	m.mu.Lock()
	hello.Held = m.heldOthersLocked(owner{key: ms.l.key})
	owed := m.owed
	if owed != nil && owed.key == ms.l.key {
		u := owed.u
		hello.Upgrade = &u
	} else {
		owed = nil
	}
	ack := m.toldAck
	if ack != nil && ack.key == ms.l.key {
		hello.Told = ack.id
	} else {
		ack = nil
	}
	m.mu.Unlock()
	var w memberWelcome
	if err := ms.peer.Call(hctx, "member.hello", hello, &w); err != nil {
		return fmt.Errorf("the manager refused member.hello: %w", err)
	}
	if w.Duplicate {
		return errDuplicate
	}
	m.mu.Lock()
	ok := ms.instance != "" && ms.instance == w.Instance
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("fleet: the manager's hello reply names instance %q, its member.welcome %q", w.Instance, ms.instance)
	}
	m.logf("fleet member: enrolled as %s in pool %s on %s (instance %s)", w.Member, w.Pool, ms.l.id.ID, w.Instance)
	if ack != nil {
		m.acked(ack) // this hello carried it
	}
	if owed != nil {
		m.told(owed) // the manager has the upgrade's outcome
		// The cleanup has run: the manager's Upgrade returns on this, so
		// an Upgrade that returned finds nothing of this one on disk and
		// no outcome owed (a next upgrade is not refused busy).
		m.mu.Lock()
		ack = m.toldAck
		m.mu.Unlock()
		if ack != nil && ack.key == ms.l.key {
			if err := ms.peer.Call(hctx, "member.upgrade-told", upgradeTold{ID: ack.id}, nil); err == nil {
				m.acked(ack)
			}
		}
	}
	signal(ms.load)
	return nil
}

// welcome is member.welcome: ms's instance, once. A session to the same
// (key, instance) still here is pinged first (member.ping to its
// manager): one that answers is a LIVE claimant of that Instance (two
// Manager processes given one, or a duplicate this manager did not
// catch), so the new session is refused and the old keeps its boxes;
// only a dead one (no answer within PingTimeout, no transport attached,
// or an answer that it was replaced) is closed, and its boxes are this
// one's (member.replace). Never last-one-wins.
//
// The claim is recorded (m.claims) before the ping and held until it is
// decided: two new sessions claiming one Instance while its old session
// is silent each pinged it, each found it dead, and both became live
// owners of its boxes. The second claimant meanwhile is refused at once,
// as it would be by a live session; its member redials, and by then it
// meets the winner, which answers.
func (m *Member) welcome(ms *msession, w memberWelcome) error {
	if w.Instance == "" {
		return errors.New("fleet: member.welcome names no instance")
	}
	m.mu.Lock()
	if ms.instance != "" {
		m.mu.Unlock()
		if ms.instance == w.Instance {
			return nil
		}
		return fmt.Errorf("%w: member.welcome again, for another instance", isolation.ErrDenied)
	}
	scope := owner{key: ms.l.key, instance: w.Instance}
	if c := m.claims[scope]; c != nil {
		m.mu.Unlock()
		m.logf("fleet member: member.refuse: a new session to %s claims instance %s, which another new session is claiming now", ms.l.id.ID, w.Instance)
		return fmt.Errorf("%w: instance %s is being claimed on this member by another session (its old session's ping is pending): refused, not raced", isolation.ErrDenied, w.Instance)
	}
	m.claims[scope] = ms
	var old []*msession
	for _, o := range m.sessions {
		if o.l.key == ms.l.key && o.instance == w.Instance {
			old = append(old, o)
		}
	}
	m.mu.Unlock()
	for _, o := range old {
		if m.answers(o) {
			m.mu.Lock()
			delete(m.claims, scope)
			m.mu.Unlock()
			m.logf("fleet member: member.refuse: a new session to %s claims instance %s, whose session here still answers member.ping", ms.l.id.ID, w.Instance)
			return fmt.Errorf("%w: instance %s has a live session on this member (it answers member.ping): refused, not replaced", isolation.ErrDenied, w.Instance)
		}
	}
	m.mu.Lock()
	delete(m.claims, scope)
	ms.instance = w.Instance
	ms.cert, ms.certSig = slices.Clone(w.Cert), slices.Clone(w.CertSig)
	ms.live = true
	m.sessions = append(m.sessions, ms)
	close(m.ready)
	m.ready = make(chan struct{})
	others := slices.Clone(m.sessions)
	m.mu.Unlock()
	for _, o := range others {
		signal(o.load) // this scope's boxes hold slots for them again
	}
	for _, o := range old {
		m.logf("fleet member: member.replace: a new session to %s instance %s replaces a dead one", ms.l.id.ID, ms.instance)
		o.s.Close(errors.New("fleet: replaced by a new session to the same manager instance"))
	}
	return nil
}

// answers reports whether o's manager answers member.ping now: a session
// with no transport attached does not (it cannot), nor does one whose
// manager says it was replaced or closed (an error reply).
func (m *Member) answers(o *msession) bool {
	if f := m.claimPing.Load(); f != nil {
		if alive, ok := (*f)(o); ok {
			return alive
		}
	}
	if !o.s.Attached() {
		return false
	}
	t := m.cfg.PingTimeout
	if t <= 0 {
		t = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	return o.peer.Call(ctx, "member.ping", struct{}{}, nil) == nil
}

// calls is the manager's fleet calls on ms (ServeHostConfig.Calls).
func (m *Member) calls(ms *msession) map[string]func(context.Context, json.RawMessage) (any, error) {
	return map[string]func(context.Context, json.RawMessage) (any, error){
		"member.welcome": func(_ context.Context, raw json.RawMessage) (any, error) {
			var w memberWelcome
			if err := json.Unmarshal(raw, &w); err != nil {
				return nil, err
			}
			if err := m.welcome(ms, w); err != nil {
				return nil, err
			}
			// The identity this link's own calls act as here: a box the
			// manager acquired for no forwarded caller is owned by it.
			return memberWelcomed{Link: ms.l.id.ID}, nil
		},
		"member.ping": func(ctx context.Context, _ json.RawMessage) (any, error) {
			// No lock: an answer must not wait behind whatever holds m.mu
			// (a bye releasing boxes, a flush), or a busy member reads as a
			// dead link.
			if hold := m.pingHold.Load(); hold != nil {
				select {
				case <-*hold:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return struct{}{}, nil
		},
		"member.box-report": func(ctx context.Context, raw json.RawMessage) (any, error) {
			var in boxReportReq
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return m.boxReport(ctx, ms, in.Box), nil
		},
		"member.redial": func(context.Context, json.RawMessage) (any, error) {
			m.mu.Lock()
			ctx, wg := m.runCtx, m.rwg
			if ctx == nil || ctx.Err() != nil {
				m.mu.Unlock()
				return nil, isolation.ErrClosed
			}
			wg.Add(1)
			m.mu.Unlock()
			go func() {
				defer wg.Done()
				m.runner(ctx, ms.l, true)
			}()
			return nil, nil
		},
		"member.upgrade": func(ctx context.Context, raw json.RawMessage) (any, error) {
			return m.upgradeCall(ctx, ms, raw)
		},
		"member.bye": func(ctx context.Context, _ json.RawMessage) (any, error) {
			return nil, m.bye(ctx, ms)
		},
		"member.undrain": func(context.Context, json.RawMessage) (any, error) {
			m.undrain(ms)
			return nil, nil
		},
	}
}

// boxReportReq is member.box-report's ask, and boxReport its answer.
type boxReportReq struct {
	Box string `json:"box"`
}

type boxReport struct {
	Found  bool                    `json:"found"`
	Why    string                  `json:"why,omitempty"`
	Report isolation.CleanupReport `json:"report"`
}

// boxReport is member.box-report: box's final report, for a manager that
// ended it as unknown (it never heard the end) and asks now that the
// member is back. It is the session's link's box only (or any, for a host
// admin): the report kept at its end (ends), else the taint its end left
// (the host's TaintStore outlives a member restart, which ends does not).
// Found false is "the member does not know either": the end stays
// unknown.
func (m *Member) boxReport(ctx context.Context, ms *msession, box string) boxReport {
	m.mu.Lock()
	k, ok := m.ends[box]
	h := m.host
	m.mu.Unlock()
	if ok && (k.key == ms.l.key || ms.l.cfg.HostAdmin) {
		return boxReport{Found: true, Why: k.end.Why, Report: k.end.Report}
	}
	sh := sessionHost{m: m, ms: ms}
	if t, ok := h.(taints); ok {
		all, _ := t.Taints(ctx)
		for _, x := range all {
			if x.Box == box && (ms.l.cfg.HostAdmin || sh.linksTaint(x)) {
				return boxReport{Found: true, Why: "its cleanup left a taint", Report: x.Report}
			}
		}
	}
	return boxReport{}
}

// bye is member.bye: the manager is closing, so nobody can Apply this
// instance's pushed trees or Release its boxes any more: each is released
// here (Discard), and its slot is free for the other sessions.
func (m *Member) bye(ctx context.Context, ms *msession) error {
	m.mu.Lock()
	var ids []string
	for id, o := range m.owners {
		if ms.instance != "" && o == ms.owner() {
			ids = append(ids, id)
		}
	}
	h := m.host
	m.mu.Unlock()
	octx := isolation.WithIdentity(ctx, ms.l.id)
	var errs []error
	for _, id := range ids {
		if _, err := h.Release(octx, id, isolation.ReleaseOptions{Discard: true}); err != nil && !errors.Is(err, isolation.ErrNotFound) {
			errs = append(errs, fmt.Errorf("release %s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// keep holds ms until its session ends or ctx does: it redials ms's link
// after each transport drop and resumes the session (securelink). A
// redial that reaches a manager that does not know the session (a
// successor on the same address) gets a new session from securelink,
// which closes this one: the runner then opens a session with a hello of
// its own.
func (m *Member) keep(ctx context.Context, ms *msession) {
	delay := 100 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			ms.s.Close(errors.New("fleet: the member stopped"))
			return
		case <-ms.s.Done():
			return
		case <-ms.peer.Done():
			ms.s.Close(errors.New("fleet: the member's link ended"))
			return
		case <-ms.detach:
		}
		for !ms.s.Attached() {
			if closed, _ := ms.s.Closed(); closed || ctx.Err() != nil {
				break
			}
			c, err := m.dial(ctx, ms.l.cfg.Addr)
			if err == nil {
				hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				var s *securelink.Session
				var resumed bool
				s, resumed, err = ms.cl.Connect(hctx, securelink.FrameConn(c))
				cancel()
				if err == nil && !resumed {
					// Not ours: a new session securelink made (and the old
					// one it closed). It is never served; the runner opens
					// one with a hello.
					s.Close(errors.New("fleet: the manager lost the session"))
					return
				}
				if err != nil {
					_ = c.Close()
				}
			}
			if err == nil {
				delay = 100 * time.Millisecond
				break
			}
			m.logf("fleet member: %s: resume: %v (again in %s)", ms.l.id.ID, err, delay)
			t := time.NewTimer(delay + jitter(delay))
			select {
			case <-ctx.Done():
				t.Stop()
			case <-ms.s.Done():
				t.Stop()
			case <-t.C:
			}
			delay = min(delay*2, 30*time.Second)
		}
	}
}

// end takes a session out: its scope's boxes stay (the host's orphan
// bound decides them), and its drains end with it.
func (m *Member) end(ms *msession) {
	ms.s.Close(errors.New("fleet: the session ended"))
	m.mu.Lock()
	ms.live = false
	m.sessions = slices.DeleteFunc(m.sessions, func(x *msession) bool { return x == ms })
	if m.adminDrain == ms {
		m.adminDrain = nil
	}
	others := slices.Clone(m.sessions)
	close(m.ready)
	m.ready = make(chan struct{})
	m.mu.Unlock()
	for _, o := range others {
		signal(o.load) // its boxes stop holding their slots
	}
}

// watchPreempt tells the managers each interruption notice: host.preempt
// with its deadline, on every session.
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
		ss := slices.Clone(m.sessions)
		m.mu.Unlock()
		for _, ms := range ss {
			m.tellPreempt(ms, dl)
		}
	}
}

// tellPreempt is host.preempt on ms.
func (m *Member) tellPreempt(ms *msession, dl time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := ms.peer.Call(ctx, "host.preempt", preemptNotice{Deadline: dl}, nil); err != nil {
		m.logf("fleet member: host.preempt: %v", err)
	}
}

// jitter is up to a fifth of d, added (as isolation's redial does).
func jitter(d time.Duration) time.Duration {
	return time.Duration(time.Now().UnixNano() % (int64(d)/5 + 1))
}
