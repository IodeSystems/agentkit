package fleet

// The Manager: enrollment, the member links, and the Host methods that are
// not placement (place.go) or a box's (box.go).
//
// One link per member, per Manager instance. The member dials out over TCP and securelink
// (ResumeClient, the manager's key pinned); the Manager is the
// ResumeServer, so a transport that drops for a moment resumes under the
// isolation link without either end noticing. On the session the member
// SERVES isolation.ServeHost (with ServeHostConfig.Forwarded) and the
// Manager holds an isolation.RemoteHost over it (NoRedial: the member
// redials, one layer per link; Forward: every call names its original
// caller). The member's own calls (member.hello, member.box-ended,
// host.drained, host.preempt) arrive through RemoteHostOptions.Calls.
//
// Enrollment is the pool's: member.hello must name a recorded Pool, and
// that pool's Attestor must verify the session's static key and the
// hello's evidence. Nothing is trusted on first use: a refused member is
// told why (member.refuse) and its session is closed.
//
// A machine has one session per Manager instance (Config.Instance). A
// second session for a member this Manager has a session for already is
// a REPLACEMENT only when the old one does not answer member.ping: a live
// one is kept and the new one is answered as a duplicate (member.refuse);
// a dead one is closed (member.replace). A member's own boxes are what it
// lists to this instance: they are adopted at hello, whatever the session.
// The member applies the same rule across processes (member.go, welcome):
// a second Manager PROCESS claiming a live one's Instance is refused there.
//
// Ending a Manager is one of two acts. Close is "stop and release": every
// member is told member.bye and releases this instance's boxes. Detach is
// "stop, keep the boxes" (a daemon's upgrade restart: SIGTERM, a clean
// exit): no bye, the links close, and to each member that is the session
// gone, as after a crash: the boxes are orphans on the member host's
// orphan timer, the jobs of a box without Spec.Reattach are killed at that
// drop (isolation's "Drop and close"), and a new Manager with the same
// key and the same Instance within the orphan bound adopts them at hello.
//
// Admission before hello is bounded (Config.MaxPending, and per source
// address MaxPendingPerSource), and a Paired pool's key is checked in the
// handshake, so a stranger's connections cannot hold the Manager's hello
// slots.
//
// Wire (member → manager, on the member's link):
//
//	member.hello      isolation.MemberHello → {"member": id, "pool": name,
//	                  "instance": id, "duplicate": bool}
//	member.box-ended  {"box", "why", "report"}: a box ended at the member
//	                  (released, orphaned, its main job exited), queued by
//	                  the member until a link takes it
//	member.load       {"held"}: the slots the member's other sessions hold
//	host.drained      {}: the member's last box is released after a drain
//	host.preempt      {"deadline"}: the machine goes away at deadline
//	member.ping       {} → {}: the member's liveness check of this session,
//	                  before a second process's welcome with this Instance
//	                  may replace it (member.go, welcome)
//
// (manager → member: every host.* call of isolation's, with "via",
// host.drain, and the member.* calls of member.go: welcome, ping, redial,
// bye, undrain.)

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// Prologue binds a fleet link's handshake to this protocol.
const Prologue = "agentkit-fleet/1"

type memberWelcome struct {
	Member   string `json:"member"`
	Pool     string `json:"pool"`
	Instance string `json:"instance"`
	// Duplicate: this Manager has a live session for the member already;
	// the new one is not used.
	Duplicate bool `json:"duplicate,omitempty"`
	// Cert and CertSig are the Manager's certificate (Config.Cert), on
	// member.welcome only: a signed member's upgrades need it.
	Cert    []byte `json:"cert,omitempty"`
	CertSig []byte `json:"cert_sig,omitempty"`
}

type memberLoad struct {
	Held int `json:"held"`
}

type boxEnded struct {
	Box    string                  `json:"box"`
	Why    string                  `json:"why,omitempty"`
	Report isolation.CleanupReport `json:"report"`
}

type preemptNotice struct {
	Deadline time.Time `json:"deadline"`
}

// Manager is a fleet as an isolation.Host.
type Manager struct {
	cfg      Config
	instance string
	ctx      context.Context
	stop     context.CancelFunc
	srv      *securelink.ResumeServer
	pools    map[string]*pool
	order    []string // pool names, as configured
	wg       sync.WaitGroup

	mu      sync.Mutex
	members map[string]*member
	seq     int
	records map[string]*MachineRecord
	boxes   map[string]*placed
	// unresolved is the boxes ended as unknown (endedUnknown) whose final
	// report may still come (lateReport), oldest first in unresolvedOrder.
	unresolved      map[string]*placed
	unresolvedOrder []string
	changed         chan struct{} // closed and replaced at every change a waiter may want
	closed          bool
	// handover: Handover ran; no new Acquire, the boxes run on.
	handover bool
	// unsaved is the taints whose save failed, by machine, until a retry
	// lands them (record.go: taintLocked, unsavedSaver); unsavedKick wakes
	// that retry.
	unsaved     map[string][]isolation.Taint
	unsavedKick chan struct{}
	// pending counts connections before their hello, in all, by source, and
	// those from sources no member enrolled from (strangers).
	pending   int
	strangers int
	bySource  map[string]int
	// knownSources is every source address a member enrolled from, and
	// knownKeys every member key that enrolled (KeyID): the admission
	// reserve is theirs (admit).
	knownSources map[string]bool
	knownKeys    map[string]bool
	prehello     map[*securelink.Session]chan struct{} // closed when its hello is decided
	// afterSweep, when set (tests), is called after each reconcile sweep.
	afterSweep func()
	// afterPing, when set (tests; before any member enrolls), is told each
	// pinger check's misses in a row for member.
	afterPing func(member string, misses int)
	// closedA mirrors closed for the lock-free member.ping handler.
	closedA atomic.Bool
	// upgrades is each upgrade in flight's waiter for the member's hello
	// that reports it (upgrade.go), by upgrade id.
	upgrades map[string]chan upgradeBack
}

type pool struct {
	Pool
	desired int
	waiting int
}

type member struct {
	id, pool string
	seq      int
	key      []byte
	rh       *isolation.RemoteHost
	sess     *securelink.Session
	hello    isolation.MemberHello
	att      Attested
	caps     isolation.Capacity // sanitized: no self-attested or unrecorded declared claim
	slots    int
	used     int // boxes placed (and placements in flight)
	draining bool
	drained  bool
	// upOutcome is an upgrade's outcome a hello reported, until the
	// member says its cleanup ran (member.upgrade-told, or a later
	// hello's Told): only then does the Upgrade waiting for it return.
	upOutcome *isolation.MemberUpgrade
	retiring  bool // ends (terminated or recreated) once empty
	// retireStarted: its retirement ran (once per member value).
	retireStarted bool
	gone          bool
	preempt       time.Time
	idle          time.Time // when used last fell to 0
	// diskFull: the member refused an Acquire below a disk floor
	// (isolation's *AtCapacityError "disk:<path>"); no placement until.
	diskFull  time.Time
	subs      map[*func(time.Time)]bool
	hostAdmin bool // the member grants this Manager its host-wide acts
	held      int  // slots the member's other sessions hold (member.load)
	// adopted is the member's boxes this instance found at hello: never
	// released by the reconcile sweep (a restarted Manager's boxes).
	adopted map[string]bool
	// unknown is the boxes the last sweep found that the Manager does not
	// know; a second sighting releases them.
	unknown map[string]bool
	// missing is the placed boxes the last sweep did not find at the
	// member; a second miss ends them (their end was never reported).
	missing  map[string]bool
	inflight int // Acquires in flight to the member
	acquires int // Acquires started, ever: a sweep that saw it move skips
	goneAt   time.Time
	replaced bool // a newer session took its place (member.replace)
	// dead mirrors gone for the lock-free member.ping handler.
	dead atomic.Bool
	// gpus is the cards this Manager's boxes (and placements in flight)
	// hold on the member (gpu.go).
	gpus map[*gpuRes]bool
	// relays is the forwarded host.profile, host.move and host.syscalls
	// calls in flight to the member, by its box id: the asks it may
	// relay (profilemove.go).
	relays map[string][]*relayCall
}

type placed struct {
	id    string // the Manager's: "<member>/<box>"
	m     *member
	gres  *gpuRes // its GPUs on m (nil: none)
	inner string
	owner string
	// unverified: an adopted box whose owner the member named but this
	// Manager's Store never recorded placing (no Tenant with that owner
	// and those labels): owner is "" and the box is Sideways for every
	// caller but the fleet's owner (sidewaysFor), never ownerless-open.
	unverified bool
	labels     map[string]string
	// mgrRefs are the manager SecretRefs the box was started with
	// (resolved here, never sent to the member as refs): what a Sideways
	// mover may carry into a move's new box (acquireAsk). An adopted box's
	// are not known (nil): a Sideways mover carries none.
	mgrRefs []isolation.SecretRef
	after   isolation.AfterPolicy // effective: Ephemeral and KindHost force destroy
	ended   bool
	// releasing: a Release through the Manager is in flight; a
	// member.box-ended meanwhile is kept in endRep and applied by it, so
	// the after-policy never closes the link under the Release's reply.
	releasing int
	endRep    *boxEnded
}

// New starts a Manager: it loads the Store, sets each pool's desired count
// (its provider's count now, clamped to Min..Max) and accepts members on
// cfg.Listen until Close.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Listen == nil {
		return nil, errors.New("fleet: Config.Listen is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("fleet: Config.Store is required: machine history and taints must survive a restart")
	}
	m := &Manager{cfg: cfg, pools: map[string]*pool{}, members: map[string]*member{}, upgrades: map[string]chan upgradeBack{},
		records: map[string]*MachineRecord{}, boxes: map[string]*placed{}, unresolved: map[string]*placed{}, changed: make(chan struct{}),
		unsaved: map[string][]isolation.Taint{}, unsavedKick: make(chan struct{}, 1),
		instance: cfg.Instance, bySource: map[string]int{}, knownSources: map[string]bool{}, knownKeys: map[string]bool{}, prehello: map[*securelink.Session]chan struct{}{}}
	if m.instance == "" {
		m.instance = crand.Text()
	}
	for _, p := range cfg.Pools {
		switch {
		case p.Name == "":
			return nil, errors.New("fleet: a Pool with no Name")
		case m.pools[p.Name] != nil:
			return nil, fmt.Errorf("fleet: pool %s is configured twice", p.Name)
		case p.Attestor == nil:
			return nil, fmt.Errorf("fleet: pool %s has no Attestor: a member is never trusted on first use", p.Name)
		case p.Provider == nil:
			return nil, fmt.Errorf("fleet: pool %s has no Provider (Static for machines that only dial in)", p.Name)
		case p.Min < 0 || p.Max < p.Min:
			return nil, fmt.Errorf("fleet: pool %s: Min %d, Max %d", p.Name, p.Min, p.Max)
		case p.SingleOwner && (staticOf(p.Provider) == nil || !isPaired(p.Attestor)):
			return nil, fmt.Errorf("fleet: pool %s: SingleOwner needs a Static provider and a Paired attestor (one person's own machines)", p.Name)
		}
		m.pools[p.Name] = &pool{Pool: p}
		m.order = append(m.order, p.Name)
	}
	recs, err := cfg.Store.LoadMachines(ctx)
	if err != nil {
		return nil, fmt.Errorf("fleet: load machines: %w", err)
	}
	for _, r := range recs {
		r := r
		m.records[r.Instance] = &r
	}
	for _, name := range m.order {
		p := m.pools[name]
		if staticOf(p.Provider) != nil {
			continue
		}
		ins, err := p.Provider.Instances(ctx)
		if err != nil {
			return nil, fmt.Errorf("fleet: pool %s: instances: %w", name, err)
		}
		p.desired = min(max(len(ins), p.Min), p.Max)
		if p.desired != len(ins) {
			if err := p.Provider.SetDesired(ctx, p.desired); err != nil {
				return nil, fmt.Errorf("fleet: pool %s: set desired %d: %w", name, p.desired, err)
			}
			m.event(Event{Kind: "pool.scale", Pool: name, Desired: p.desired, Reason: "min"})
		}
	}
	m.ctx, m.stop = context.WithCancel(context.Background())
	m.srv = &securelink.ResumeServer{Prologue: Prologue, Static: cfg.Key,
		// Who a key is, and whether it is a member, is the pool's
		// Attestor's at member.hello, with the evidence the hello carries.
		// Only when every pool can tell a key alone (Paired) is a key no
		// pool knows refused here, before it holds a hello slot.
		Verify: func(h securelink.Hello) (securelink.Accepted, error) {
			if !m.mayBeMember(h.Static) {
				err := fmt.Errorf("fleet: key %s is not a paired member of any pool (refused in the handshake)", securelink.KeyID(h.Static))
				m.event(Event{Kind: "member.refuse", Reason: err.Error()})
				return securelink.Accepted{}, err
			}
			return securelink.Accepted{}, nil
		},
		OnSession: m.onSession}
	m.wg.Add(1)
	go m.accept()
	m.wg.Add(1)
	go m.scaler()
	m.wg.Add(1)
	go m.reconciler()
	m.wg.Add(1)
	go m.unsavedSaver()
	return m, nil
}

// Instance is this Manager's instance id (Config.Instance, or the random
// one it made): what its members scope its boxes by.
func (m *Manager) Instance() string { return m.instance }

// mayBeMember is false only when every pool's Attestor knows its keys
// (Paired) and none knows key.
func (m *Manager) mayBeMember(key []byte) bool {
	for _, name := range m.order {
		pa, ok := m.pools[name].Attestor.(pairedAttestor)
		if !ok {
			return true
		}
		if pa.lookup != nil {
			if _, ok := pa.lookup(key); ok {
				return true
			}
		}
	}
	return len(m.order) == 0
}

// accept takes members' connections. Each holds an admission slot from
// its accept until its hello is decided (a resumed transport, until its
// first frame proves it), and the handshake must finish within
// Config.HandshakeTimeout (5 s): a connection that never speaks holds its
// slot that long, not the 30 s it did (then HelloTimeout more). Over
// Config.MaxPending, or MaxPendingPerSource from one address, a connection
// is closed at once; a quarter of MaxPending is held back for sources a
// member has enrolled from (strangers get the rest), and a key that
// enrolled before gives its slot back once its first frame proves it holds
// the key (it waits for its hello on HelloTimeout alone). So a few
// addresses that open connections and say nothing fill the strangers'
// slots, never the known members'.
//
// The handshake alone proves nothing: a Noise IK first message has no
// freshness from this side, so anyone who recorded a member's replays it,
// and it decrypts, names the member's key and passes the Verifier. Only a
// frame under the new keys (securelink.ResumeServer.ServeProof) does. A resumed
// transport that sends none within HandshakeTimeout is closed.
func (m *Manager) accept() {
	defer m.wg.Done()
	for {
		c, err := m.cfg.Listen.Accept()
		if err != nil {
			return
		}
		src := sourceOf(c.RemoteAddr())
		stranger, why := m.admit(src)
		if why != "" {
			_ = c.Close()
			m.event(Event{Kind: "member.refuse", Reason: why + " (from " + src + ")"})
			continue
		}
		go func() {
			var once sync.Once
			release := func() { once.Do(func() { m.unadmit(src, stranger) }) }
			defer release()
			ctx, cancel := context.WithTimeout(m.ctx, m.handshakeTimeout())
			// The slot is given back before the connection closes, whoever
			// closes it: one who sees it closed finds the slot free.
			c = &releasing{Conn: c, release: release}
			s, resumed, proved, err := m.srv.ServeProof(ctx, securelink.FrameConn(c))
			cancel()
			if err != nil || s == nil {
				if err != nil {
					_ = c.Close()
				}
				return
			}
			if resumed {
				// The slot is held until the transport proves itself: a
				// replayed hello resumes too, and freed at once it let a
				// replayer past MaxPending.
				t := time.NewTimer(m.handshakeTimeout())
				defer t.Stop()
				select {
				case <-proved:
				case <-t.C:
					_ = c.Close()
				}
				return
			}
			m.mu.Lock()
			decided := m.prehello[s]
			known := m.knownKeys[securelink.KeyID(s.Peer)]
			m.mu.Unlock()
			if known {
				// A member's own key, not a stranger's, once a frame
				// proves it (a replayed hello names the key too).
				go func() {
					<-proved // closed at the session's end too
					if s.Proven() {
						release()
					}
				}()
			}
			if decided == nil {
				return
			}
			select {
			case <-decided:
			case <-s.Done():
			}
			m.mu.Lock()
			delete(m.prehello, s)
			m.mu.Unlock()
			m.enrolledFrom(s, src)
		}()
	}
}

// releasing is an admitted connection that gives its admission slot back
// as it closes.
type releasing struct {
	net.Conn
	release func()
}

func (r *releasing) Close() error {
	r.release()
	return r.Conn.Close()
}

// enrolledFrom records src as a known source when s enrolled a member.
func (m *Manager) enrolledFrom(s *securelink.Session, src string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mb := range m.members {
		if mb.sess == s && !mb.gone {
			m.knownSources[src] = true
			return
		}
	}
}

func (m *Manager) handshakeTimeout() time.Duration {
	if m.cfg.HandshakeTimeout > 0 {
		return m.cfg.HandshakeTimeout
	}
	return 5 * time.Second
}

// sourceOf is a connection's source for admission: its IP, without the
// port (one machine's connections share it).
func sourceOf(a net.Addr) string {
	if a == nil {
		return ""
	}
	if h, _, err := net.SplitHostPort(a.String()); err == nil {
		return h
	}
	return a.String()
}

// admit takes an admission slot for a connection from src, or says why
// not; stranger is whether it counts against the strangers' share.
func (m *Manager) admit(src string) (stranger bool, why string) {
	total, per := m.cfg.MaxPending, m.cfg.MaxPendingPerSource
	if total == 0 {
		total = 32
	}
	if per == 0 {
		per = 8
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stranger = !m.knownSources[src]
	switch {
	case total > 0 && m.pending >= total:
		return stranger, "too many connections before member.hello"
	case per > 0 && m.bySource[src] >= per:
		return stranger, "too many connections before member.hello from one address"
	case stranger && total > 0 && m.strangers >= total-total/4:
		return stranger, "too many connections before member.hello from addresses no member enrolled from (the rest are held for known members)"
	}
	m.pending++
	m.bySource[src]++
	if stranger {
		m.strangers++
	}
	return stranger, ""
}

func (m *Manager) unadmit(src string, stranger bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending--
	if stranger {
		m.strangers--
	}
	if m.bySource[src]--; m.bySource[src] <= 0 {
		delete(m.bySource, src)
	}
}

func (m *Manager) event(ev Event) {
	if m.cfg.Events == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = clock()
	}
	m.cfg.Events(ev)
}

// notifyLocked wakes every waiting Acquire. m.mu is held.
func (m *Manager) notifyLocked() {
	close(m.changed)
	m.changed = make(chan struct{})
}

// onSession is a new securelink session: a member's, once it says hello.
func (m *Manager) onSession(s *securelink.Session, acc securelink.Accepted) {
	stream := s.Stream()
	decided := make(chan struct{})
	m.mu.Lock()
	m.prehello[s] = decided
	m.mu.Unlock()
	go m.serveMember(s, stream, acc.Static, decided)
}

type helloReq struct {
	hello isolation.MemberHello
	reply chan helloReply
}

type helloReply struct {
	welcome memberWelcome
	err     error
}

// serveMember runs one session: the hello, the enrollment, then the link
// until it drops.
func (m *Manager) serveMember(s *securelink.Session, stream io.ReadWriteCloser, key []byte, decided chan struct{}) {
	var once sync.Once
	decide := func() { once.Do(func() { close(decided) }) }
	defer decide()
	mb := &member{key: key, sess: s, subs: map[*func(time.Time)]bool{}, adopted: map[string]bool{}, unknown: map[string]bool{},
		missing: map[string]bool{}}
	hellos := make(chan helloReq, 1)
	enrolled := make(chan struct{})
	calls := map[string]func(context.Context, json.RawMessage) (any, error){
		"member.hello": func(ctx context.Context, raw json.RawMessage) (any, error) {
			var h isolation.MemberHello
			if err := json.Unmarshal(raw, &h); err != nil {
				return nil, err
			}
			req := helloReq{hello: h, reply: make(chan helloReply, 1)}
			select {
			case hellos <- req:
			default:
				return nil, errors.New("fleet: member.hello was said already on this link")
			}
			select {
			case r := <-req.reply:
				return r.welcome, r.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		"member.box-ended": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: member.box-ended before member.hello: %w", isolation.ErrDenied)
			}
			var in boxEnded
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			m.boxEndedAt(mb, in)
			return nil, nil
		},
		"host.drained": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: host.drained before member.hello: %w", isolation.ErrDenied)
			}
			m.drainedAt(mb)
			return nil, nil
		},
		"host.preempt": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: host.preempt before member.hello: %w", isolation.ErrDenied)
			}
			var in preemptNotice
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			m.preemptAt(mb, in.Deadline)
			return nil, nil
		},
		"member.ping": func(context.Context, json.RawMessage) (any, error) {
			// Live means this session is still this Manager's: one it
			// replaced, or a closed Manager's, says so, and the member
			// takes that as dead. No lock: a liveness answer must not wait
			// behind m.mu (a placement saving to the Store holds it).
			if mb.dead.Load() || m.closedA.Load() {
				return nil, fmt.Errorf("fleet: this session is no longer the manager's: %w", isolation.ErrClosed)
			}
			return struct{}{}, nil
		},
		"member.authorize": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: member.authorize before member.hello: %w", isolation.ErrDenied)
			}
			return m.relayAt(ctx, mb, raw)
		},
		"member.upgrade-told": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: member.upgrade-told before member.hello: %w", isolation.ErrDenied)
			}
			var in upgradeTold
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			m.upgradeTold(mb, in.ID)
			return nil, nil
		},
		"member.load": func(ctx context.Context, raw json.RawMessage) (any, error) {
			if !isClosed(enrolled) {
				return nil, fmt.Errorf("fleet: member.load before member.hello: %w", isolation.ErrDenied)
			}
			var in memberLoad
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			m.loadAt(mb, in.Held)
			return nil, nil
		},
	}
	used := false
	// Until member.hello is decided the far end is any key a non-Paired
	// pool let through the handshake: it may make this Manager buffer
	// preHelloBytes in all, not a MaxFrame per frame for HelloTimeout.
	lim := &helloLimit{ReadWriteCloser: stream, left: preHelloBytes, abort: s.Close}
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		if used {
			return nil, errors.New("fleet: a member link is not redialed: the member dials again")
		}
		used = true
		return lim, nil
	}
	hctx, cancel := context.WithTimeout(m.ctx, m.helloTimeout())
	defer cancel()
	rh, err := isolation.NewRemoteHost(hctx, dial, isolation.RemoteHostOptions{NoRedial: true, Forward: true,
		Calls: calls, Link: m.cfg.Link, Name: "fleet member " + securelink.KeyID(key)})
	if err != nil {
		s.Close(err)
		return
	}
	mb.rh = rh
	var req helloReq
	select {
	case req = <-hellos:
	case <-hctx.Done():
		m.event(Event{Kind: "member.refuse", Reason: "no member.hello before the timeout"})
		rh.Close()
		s.Close(errors.New("fleet: no member.hello"))
		return
	case <-rh.Peer().Done():
		return
	}
	w, err := m.enroll(hctx, mb, req.hello)
	if err == nil {
		lim.lift() // before the welcome: the member speaks as soon as it has it
	}
	decide()
	if errors.Is(err, errLiveSession) {
		// Answered, not refused: the member drops this session and keeps
		// the live one.
		m.event(Event{Kind: "member.refuse", Pool: req.hello.Pool, Member: mb.id, Reason: err.Error()})
		req.reply <- helloReply{welcome: memberWelcome{Member: mb.id, Pool: req.hello.Pool, Instance: m.instance, Duplicate: true}}
		time.AfterFunc(time.Second, func() { rh.Close(); s.Close(err) })
		return
	}
	req.reply <- helloReply{welcome: w, err: err}
	if err != nil {
		m.event(Event{Kind: "member.refuse", Pool: req.hello.Pool, Member: mb.id, Reason: err.Error()})
		// The refusal goes back first: the session closes after it.
		time.AfterFunc(time.Second, func() { rh.Close(); s.Close(err) })
		return
	}
	close(enrolled)
	go m.pinger(mb)
	<-rh.Peer().Done()
	m.dropped(mb)
	s.Close(errors.New("fleet: the member link ended"))
}

// preHelloBytes is the most a member link may send before its member.hello
// is decided: the isolation.hello, the member.hello (capacity, evidence, a
// declaration: a few KiB) and the link's own frames, with room to spare.
const preHelloBytes = 1 << 20

// errPreHelloBytes ends a member link that sent more than preHelloBytes
// before its hello was decided.
var errPreHelloBytes = fmt.Errorf("fleet: a member link sent over %d bytes before its member.hello was decided", preHelloBytes)

// helloLimit is a member link's stream, read at most left bytes until lift.
//
// Past the cap it ends the SESSION (abort) before the link sees the error,
// and so does a Close before lift (the link failed on anything else: its
// own frame cap, the hello timeout, a refusal). A session stream's Close
// flushes: it waits for the far end's acks. Those acks ride in the
// stranger's frames, which sit unread behind this session's reader, itself
// held by the full stream buffer the link stopped reading: the flush
// waited on itself (until securelink's FlushTimeout) while the stranger's
// writes stalled. A stranger over the cap is owed no flush; closed here
// the stream's Close returns at once and the stranger reads why.
type helloLimit struct {
	io.ReadWriteCloser
	mu     sync.Mutex
	left   int
	lifted bool
	abort  func(error)
	once   sync.Once
}

// errPreHelloEnded is the session's end when its link ends before
// member.hello was accepted, for any reason but the byte cap.
var errPreHelloEnded = errors.New("fleet: the member link ended before its member.hello was accepted")

func (l *helloLimit) end(err error) {
	if l.abort != nil {
		l.once.Do(func() { l.abort(err) })
	}
}

// Close before lift ends the session abortively first (see helloLimit).
// Frames already written (a refusal's reply) are on the transport ahead
// of the close frame; only a resend of unacknowledged ones is given up.
func (l *helloLimit) Close() error {
	l.mu.Lock()
	lifted := l.lifted
	l.mu.Unlock()
	if !lifted {
		l.end(errPreHelloEnded)
	}
	return l.ReadWriteCloser.Close()
}

func (l *helloLimit) Read(b []byte) (int, error) {
	l.mu.Lock()
	if l.lifted {
		l.mu.Unlock()
		return l.ReadWriteCloser.Read(b)
	}
	if l.left <= 0 {
		l.mu.Unlock()
		l.end(errPreHelloBytes)
		return 0, errPreHelloBytes
	}
	if len(b) > l.left {
		b = b[:l.left]
	}
	l.mu.Unlock()
	n, err := l.ReadWriteCloser.Read(b)
	l.mu.Lock()
	if !l.lifted {
		l.left -= n
	}
	l.mu.Unlock()
	return n, err
}

func (l *helloLimit) lift() {
	l.mu.Lock()
	l.lifted = true
	l.mu.Unlock()
}

func isClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (m *Manager) helloTimeout() time.Duration {
	if m.cfg.HelloTimeout > 0 {
		return m.cfg.HelloTimeout
	}
	return 30 * time.Second
}

// errLiveSession is a hello for a member whose session here still answers
// member.ping: the new session is a duplicate, not a replacement.
var errLiveSession = errors.New("fleet: the member has a live session here (it answers member.ping)")

// enroll decides a hello: a recorded pool, its Attestor's yes, a recorded
// declaration, a provider pool's own instance. A member with a session
// here already is replaced only when that session does not answer a ping.
// Then the member is told this instance (member.welcome), and its record
// (history, taints) and the boxes it runs for this instance (a manager
// restart with the same Instance, a member's new session) are taken.
func (m *Manager) enroll(ctx context.Context, mb *member, h isolation.MemberHello) (memberWelcome, error) {
	p := m.pools[h.Pool]
	if p == nil {
		return memberWelcome{}, fmt.Errorf("fleet: pool %q is not recorded here: %w", h.Pool, isolation.ErrDenied)
	}
	att, err := p.Attestor.Verify(ctx, mb.key, h)
	if err != nil {
		return memberWelcome{}, fmt.Errorf("fleet: pool %s's Attestor refused the member: %v: %w", h.Pool, err, isolation.ErrDenied)
	}
	if att.Machine == "" || strings.Contains(att.Machine, "/") {
		return memberWelcome{}, fmt.Errorf("fleet: pool %s's Attestor named machine %q (a non-empty id with no /): %w", h.Pool, att.Machine, isolation.ErrDenied)
	}
	if h.Declared != nil && !slices.ContainsFunc(p.Declared, func(d isolation.Declaration) bool { return sameDeclaration(d, *h.Declared) }) {
		return memberWelcome{}, fmt.Errorf("fleet: pool %s does not record the declaration %v by %q: a member never self-labels its guarantees: %w",
			h.Pool, h.Declared.Guarantees, h.Declared.By, isolation.ErrDenied)
	}
	mb.id, mb.pool, mb.hello, mb.att = att.Machine, h.Pool, h, att
	mb.caps = sanitize(h.Capacity, h.Declared)
	mb.slots = h.Slots
	if p.Slots > 0 && (mb.slots <= 0 || mb.slots > p.Slots) {
		mb.slots = p.Slots
	}
	if mb.slots <= 0 {
		mb.slots = 1
	}
	mb.hostAdmin, mb.held = h.HostAdmin, max(h.Held, 0)
	// A provider pool's member must be one of its instances: a machine
	// the provider terminated (or never made) that dials back is refused,
	// and one it lists has a complete history from its launch.
	var launched *Instance
	if staticOf(p.Provider) == nil {
		ins, err := p.Provider.Instances(ctx)
		if err != nil {
			return memberWelcome{}, fmt.Errorf("fleet: pool %s: instances: %w", h.Pool, err)
		}
		for i := range ins {
			if ins[i].ID == mb.id {
				launched = &ins[i]
			}
		}
		if launched == nil {
			return memberWelcome{}, fmt.Errorf("fleet: machine %s is not one of pool %s's instances (terminated, or never made by its provider): %w", mb.id, h.Pool, isolation.ErrDenied)
		}
	}
	// The machine's recorded pool first: a hello that the record refuses
	// (below, under the lock) must not have replaced the live member's
	// session on the way there. A machine is in one pool; a hello naming
	// another is refused with the old session left as it was.
	m.mu.Lock()
	old := m.members[mb.id]
	var recPool string
	if rec := m.records[mb.id]; rec != nil {
		recPool = rec.Pool
	}
	m.mu.Unlock()
	if recPool != "" && recPool != mb.pool {
		return memberWelcome{}, fmt.Errorf("fleet: machine %s is recorded in pool %s, not %s: %w", mb.id, recPool, mb.pool, isolation.ErrDenied)
	}
	replaced := false
	if old != nil && old != mb && !old.gone {
		if m.ping(ctx, old) == nil {
			return memberWelcome{}, errLiveSession
		}
		// The same machine on a new session, the old one silent: it is
		// done, decided HERE, before the member hears of this session (it
		// closes its end of the old one at member.welcome).
		m.mu.Lock()
		if m.members[mb.id] == old {
			old.gone, old.goneAt, old.replaced = true, clock(), true
			old.dead.Store(true)
			delete(m.members, mb.id)
			replaced = true
		}
		m.mu.Unlock()
		if replaced {
			go func() { old.rh.Close(); old.sess.Close(errors.New("fleet: replaced by the member's new session")) }()
		}
	}
	w := memberWelcome{Member: mb.id, Pool: mb.pool, Instance: m.instance}
	var wd memberWelcomed
	ww := w
	ww.Cert, ww.CertSig = m.cfg.Cert, m.cfg.CertSig
	if err := mb.rh.Peer().Call(ctx, "member.welcome", ww, &wd); err != nil {
		return memberWelcome{}, fmt.Errorf("fleet: member.welcome: %w", err)
	}
	octx := own(ctx)
	live, _ := mb.rh.Taints(octx)
	held, err := mb.rh.List(octx, isolation.ListOptions{})
	if err != nil {
		return memberWelcome{}, fmt.Errorf("fleet: list the member's boxes: %w", err)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return memberWelcome{}, isolation.ErrClosed
	}
	if cur := m.members[mb.id]; cur != nil && cur != mb && !cur.gone {
		m.mu.Unlock()
		return memberWelcome{}, errLiveSession // another session won meanwhile
	}
	// The record as stored now, not as this Manager loaded it at New: a
	// Manager sharing the Store (a handover's other half) may have placed
	// or tainted here since.
	if err := m.reloadLocked(ctx, mb.id); err != nil {
		m.mu.Unlock()
		return memberWelcome{}, err
	}
	_, err = m.updateLocked(ctx, mb.id, func(r *MachineRecord) error {
		changed := false
		if r.Instance == "" {
			*r = MachineRecord{Instance: mb.id, Pool: mb.pool, History: isolation.MachineHistory{ID: mb.id, Since: clock()}}
			if launched != nil {
				r.History.Complete = true
				if !launched.Launched.IsZero() {
					r.History.Since = launched.Launched
				}
			}
			changed = true
		} else if r.Pool != mb.pool {
			return fmt.Errorf("fleet: machine %s is recorded in pool %s, not %s: %w", mb.id, r.Pool, mb.pool, isolation.ErrDenied)
		}
		for _, t := range live {
			id := mb.id + "/" + t.Box
			if !slices.ContainsFunc(r.Tainted, func(x isolation.Taint) bool { return x.Box == id }) {
				t.Box, t.Report = id, isolation.CleanupReport{Box: id}
				r.Tainted = append(r.Tainted, t)
				changed = true
			}
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
	if err != nil {
		m.mu.Unlock()
		return memberWelcome{}, err
	}
	m.seq++
	mb.seq = m.seq
	mb.idle = clock()
	m.members[mb.id] = mb
	m.knownKeys[securelink.KeyID(mb.key)] = true
	// Every box placed on this machine is the new session's now, listed or
	// not: one it no longer lists is judged by the sweep (asked for, else
	// ended as unknown), where left on the old session's member it was
	// never judged at all.
	for _, pb := range m.boxes {
		if pb.m.id == mb.id && pb.m != mb && !pb.ended {
			moveGPUsLocked(pb, mb)
			pb.m.used--
			pb.m = mb
			mb.used++
		}
	}
	for _, bi := range held {
		if strings.Contains(bi.ID, "/") {
			continue // not a box id the Manager can name ("<member>/<box>")
		}
		mb.adopted[bi.ID] = true
		id := mb.id + "/" + bi.ID
		if pb := m.boxes[id]; pb != nil && !pb.ended {
			continue // re-homed above
		}
		after := bi.Spec.After
		if p.Ephemeral || bi.Provided.Kind == isolation.KindHost {
			after = isolation.AfterDestroy
		}
		// A box this Manager acquired for no caller is the link's at the
		// member, and nobody's (owner "") here, as Acquire placed it. The
		// owner is the MEMBER's word: it is trusted only when the Store
		// recorded a placement of that owner with those labels here (a
		// Tenant), else a member could plant a box "owned" by anyone, and
		// one it named after the link would be ownerless, which every
		// caller may use as its own.
		boxOwner := bi.Owner
		if boxOwner == wd.Link {
			boxOwner = ""
		}
		unverified := !m.placedHereLocked(mb.id, boxOwner, bi.Spec.Labels)
		if unverified {
			boxOwner = ""
		}
		pb := &placed{id: id, m: mb, inner: bi.ID, owner: boxOwner, unverified: unverified, labels: maps.Clone(bi.Spec.Labels), after: after}
		if len(bi.GPUs) > 0 { // an adopted box holds the cards it reports
			pb.gres = &gpuRes{box: id, holds: slices.Clone(bi.GPUs)}
			if mb.gpus == nil {
				mb.gpus = map[*gpuRes]bool{}
			}
			mb.gpus[pb.gres] = true
		}
		m.boxes[id] = pb
		mb.used++
	}
	// A placed box it no longer lists ended while it was away: its
	// member.box-ended (queued for this instance) follows this hello and
	// ends it with its report; the sweep ends one never reported.
	m.tellStaticLocked(mb.pool)
	m.notifyLocked()
	m.mu.Unlock()
	if replaced {
		m.event(Event{Kind: "member.replace", Pool: mb.pool, Member: mb.id, Reason: "its old session did not answer member.ping"})
	}
	m.event(Event{Kind: "member.enroll", Pool: mb.pool, Member: mb.id})
	if h.Upgrade != nil {
		m.upgradeOutcome(mb, *h.Upgrade)
	}
	if h.Told != "" {
		m.upgradeTold(mb, h.Told)
	}
	go m.askUnresolved(mb)
	return w, nil
}

// placedHereLocked reports whether machine's Store record holds a placement
// of owner's with labels (a Tenant: useLocked saves one before every box it
// places). It is how an adopted box's owner, which only the member states,
// is checked against what this fleet did.
func (m *Manager) placedHereLocked(machine, owner string, labels map[string]string) bool {
	rec := m.records[machine]
	if rec == nil {
		return false
	}
	return slices.ContainsFunc(rec.Tenants, func(t Tenant) bool { return t.Owner == owner && maps.Equal(t.Labels, labels) })
}

// sidewaysFor is the Manager's ownership rule for pb: another owner's box, or
// an adopted one whose owner the Store cannot vouch for, is Sideways for
// who (for the Authorizer), unless who is the fleet's owner.
func sidewaysFor(who isolation.Identity, pb *placed) bool {
	if who.Owner {
		return false
	}
	if pb.unverified {
		return true
	}
	return !(pb.owner == "" || who.ID == pb.owner)
}

// tellStaticLocked gives a static pool's provider its enrolled members.
func (m *Manager) tellStaticLocked(pool string) {
	sp := staticOf(m.pools[pool].Provider)
	if sp == nil {
		return
	}
	var ids []string
	for _, mb := range m.members {
		if mb.pool == pool && !mb.gone {
			ids = append(ids, mb.id)
		}
	}
	sort.Strings(ids)
	sp.enrolled(ids)
}

func sameDeclaration(a, b isolation.Declaration) bool {
	if a.By != b.By || len(a.Guarantees) != len(b.Guarantees) {
		return false
	}
	x, y := slices.Clone(a.Guarantees), slices.Clone(b.Guarantees)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// sanitize drops what a member may not say of itself: an Attested claim
// (only the pool's Attestor attests) and a Declared one its recorded
// declaration does not list. A dropped claim is not met, which fails
// closed.
func sanitize(c isolation.Capacity, decl *isolation.Declaration) isolation.Capacity {
	c.Kinds = slices.Clone(c.Kinds)
	for i, p := range c.Kinds {
		var keep []isolation.Guarantee
		pv := map[isolation.Guarantee]isolation.Provenance{}
		basis := map[isolation.Guarantee]string{}
		for _, g := range p.Guarantees {
			switch prov := p.Provenance[g]; prov {
			case isolation.Attested:
				continue
			case isolation.Declared:
				if decl == nil || !slices.Contains(decl.Guarantees, g) {
					continue
				}
			}
			keep = append(keep, g)
			if prov, ok := p.Provenance[g]; ok {
				pv[g] = prov
			}
			if b, ok := p.Basis[g]; ok {
				basis[g] = b
			}
		}
		p.Guarantees, p.Provenance, p.Basis = keep, pv, basis
		c.Kinds[i] = p
	}
	c.Held = nil
	return c
}

// dropped is a member's link ending: its boxes' handles are gone (the
// member keeps the boxes, per their orphan timers, and reports their ends
// when it is back), and it takes no box until it enrolls again.
func (m *Manager) dropped(mb *member) {
	m.mu.Lock()
	if !mb.gone {
		mb.goneAt = clock()
	}
	if m.members[mb.id] == mb {
		delete(m.members, mb.id)
		mb.gone = true
		mb.dead.Store(true)
		m.tellStaticLocked(mb.pool)
		m.notifyLocked()
	}
	replaced := mb.replaced
	m.mu.Unlock()
	if !replaced { // a replaced session's end is member.replace
		m.event(Event{Kind: "member.drop", Pool: mb.pool, Member: mb.id})
	}
}

// boxEndedAt is a member's report of a box that ended there.
func (m *Manager) boxEndedAt(mb *member, in boxEnded) {
	id := mb.id + "/" + in.Box
	in.Report.Box = id
	m.mu.Lock()
	pb := m.boxes[id]
	if pb == nil || pb.ended {
		u := m.unresolved[id]
		m.mu.Unlock()
		if u != nil {
			m.lateReport(u, in.Report, in.Why) // ended as unknown: here is its end
		}
		return // released through the Manager already, or never placed by it
	}
	// The member that reports it is the box's now: the after-policy runs
	// on the session that is up, not the one the box was placed on (a box
	// that ended while its member was away).
	if pb.m != mb && pb.m.id == mb.id {
		pb.m.used--
		mb.used++
		pb.m = mb
	}
	if pb.releasing > 0 {
		// A Release through the Manager is waiting on its reply: it
		// applies the end, so the after-policy (a retire that closes the
		// link) never runs under that reply.
		pb.endRep = &in
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	m.ended(pb, in.Report, in.Why)
}

// loadAt is a member's member.load: the slots its other sessions hold.
// A retiring member waits for this to read 0 (startRetireLocked): its
// retirement starts here once the other Managers' boxes are gone.
func (m *Manager) loadAt(mb *member, held int) {
	m.mu.Lock()
	mb.held = max(held, 0)
	start := m.startRetireLocked(mb)
	m.notifyLocked()
	m.mu.Unlock()
	m.event(Event{Kind: "member.load", Pool: mb.pool, Member: mb.id, Reason: fmt.Sprintf("%d slots held by its other sessions", held)})
	if start {
		go m.retire(mb, "its other managers' boxes are released")
	}
}

func (m *Manager) drainedAt(mb *member) {
	m.mu.Lock()
	mb.drained = true
	m.notifyLocked() // a retirement waits on it (emptied)
	m.mu.Unlock()
	m.event(Event{Kind: "member.drained", Pool: mb.pool, Member: mb.id})
}

// preemptAt is a member's machine going away: it takes no box, and every
// holder of one of its boxes gets box.preempted with the deadline.
func (m *Manager) preemptAt(mb *member, deadline time.Time) {
	m.mu.Lock()
	mb.preempt = deadline
	mb.draining = true
	subs := make([]func(time.Time), 0, len(mb.subs))
	for f := range mb.subs {
		subs = append(subs, *f)
	}
	m.notifyLocked()
	m.mu.Unlock()
	m.event(Event{Kind: "member.preempt", Pool: mb.pool, Member: mb.id, Reason: "deadline " + deadline.UTC().Format(time.RFC3339)})
	for _, f := range subs {
		f(deadline)
	}
}

// onPreempt calls f with the member's preempt deadline: now, when it was
// told one already, else when it is. The returned func unsubscribes.
func (m *Manager) onPreempt(mb *member, f func(time.Time)) func() {
	m.mu.Lock()
	dl := mb.preempt
	key := &f
	mb.subs[key] = true
	m.mu.Unlock()
	if !dl.IsZero() {
		f(dl)
	}
	return func() {
		m.mu.Lock()
		delete(mb.subs, key)
		m.mu.Unlock()
	}
}

// Members is every enrolled member, with its live Health and Resources
// asked of each member at once, each bounded by Config.MemberTimeout: a
// member that does not answer is listed with Unavailable set, never
// waited on.
func (m *Manager) Members(ctx context.Context) ([]MemberInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	out := make([]MemberInfo, 0, len(ms))
	for _, mb := range ms {
		out = append(out, m.infoLocked(mb))
	}
	m.mu.Unlock()
	errs := m.each(ctx, ms, func(ctx context.Context, i int, mb *member) error {
		hl, err := mb.rh.Health(own(ctx))
		if err != nil {
			return err
		}
		out[i].Health = hl
		out[i].Resources = resourcesOf(ctx, mb.rh)
		return nil
	})
	for i, err := range errs {
		if err != nil {
			out[i].Unavailable = err.Error()
		}
	}
	return out, nil
}

// resourcesOf is the member's resource inventory when its link offers one
// (design §4b's host.resources); nil otherwise. Report only.
func resourcesOf(ctx context.Context, rh *isolation.RemoteHost) []isolation.ResourceInventory {
	ri, ok := any(rh).(interface {
		ResourceInventory(context.Context) ([]isolation.ResourceInventory, error)
	})
	if !ok {
		return nil
	}
	inv, err := ri.ResourceInventory(ctx)
	if err != nil {
		return nil
	}
	return inv
}

// liveLocked is the enrolled members in enrollment order.
func (m *Manager) liveLocked() []*member {
	ms := make([]*member, 0, len(m.members))
	for _, mb := range m.members {
		if !mb.gone {
			ms = append(ms, mb)
		}
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].seq < ms[j].seq })
	return ms
}

func (m *Manager) infoLocked(mb *member) MemberInfo {
	p := m.pools[mb.pool]
	pi := p.Provider.Info()
	rec := m.records[mb.id]
	caps := mb.caps
	caps.Kinds = overlaid(mb)
	mi := MemberInfo{ID: mb.id, Pool: mb.pool, Arch: mb.caps.Arch, Slots: mb.slots, Free: max(mb.slots-mb.used-mb.held, 0),
		Held: mb.held, Provided: bestProvided(mb), ColdStart: pi.ColdStart, CostPerHour: pi.CostPerHour, Preempted: mb.preempt,
		Capacity: caps, HostAdmin: mb.hostAdmin, Version: mb.hello.Version, OS: mb.hello.OS}
	if mi.Arch == "" {
		mi.Arch = mb.hello.Arch
	}
	if rec != nil {
		mi.History = rec.History
	}
	switch {
	case rec != nil && len(rec.Tainted) > 0:
		mi.State = "tainted"
	case mb.draining || mb.retiring:
		mi.State = "draining"
	case mi.Free == 0:
		mi.State = "busy"
	default:
		mi.State = "ready"
	}
	return mi
}

// Pools is every recorded pool's state.
func (m *Manager) Pools(ctx context.Context) ([]PoolInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.liveLocked()
	out := make([]PoolInfo, 0, len(m.order))
	for _, name := range m.order {
		p := m.pools[name]
		pi := p.Provider.Info()
		info := PoolInfo{Name: name, Min: p.Min, Max: p.Max, Desired: p.desired, Arch: pi.Arch,
			ColdStart: pi.ColdStart, CostPerHour: pi.CostPerHour}
		for _, mb := range ms {
			if mb.pool != name {
				continue
			}
			if info.Up == 0 {
				info.Provided = bestProvided(mb)
				if info.Arch == "" {
					info.Arch = mb.caps.Arch
				}
			}
			info.Up++
			if mi := m.infoLocked(mb); mi.State == "ready" || mi.State == "busy" {
				info.Free += mi.Free
			}
		}
		if staticOf(p.Provider) != nil {
			info.Desired = info.Up
		}
		out = append(out, info)
	}
	return out, nil
}

// Drain stops member taking boxes; the ones it has run on until released,
// and then the member says host.drained (member.drained).
func (m *Manager) Drain(ctx context.Context, member string) error {
	m.mu.Lock()
	mb := m.members[member]
	if mb == nil || mb.gone {
		m.mu.Unlock()
		return fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	mb.draining = true
	m.notifyLocked()
	m.mu.Unlock()
	m.event(Event{Kind: "member.drain", Pool: mb.pool, Member: mb.id})
	return mb.rh.Drain(own(ctx))
}

// Undrain undoes Drain: member takes boxes again, here and at the member
// (member.undrain). A member retiring (its after-policy) or preempted
// stays drained: neither is undone by a person's word.
func (m *Manager) Undrain(ctx context.Context, member string) error {
	m.mu.Lock()
	mb := m.members[member]
	if mb == nil || mb.gone {
		m.mu.Unlock()
		return fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	if mb.retiring || !mb.preempt.IsZero() {
		m.mu.Unlock()
		return fmt.Errorf("fleet: member %s is retiring or preempted: it is not undrained", member)
	}
	m.mu.Unlock()
	if err := mb.rh.Peer().Call(ctx, "member.undrain", struct{}{}, nil); err != nil {
		return err
	}
	m.mu.Lock()
	mb.draining, mb.drained = false, false
	m.notifyLocked()
	m.mu.Unlock()
	m.event(Event{Kind: "member.undrain", Pool: mb.pool, Member: mb.id})
	return nil
}

// Clear is a person's act: every taint of member is cleared, the
// member's own (its LocalHost's) and the Manager's record, and it takes
// boxes again. The fleet's owner (Identity.Owner) is never asked; anyone
// else needs the Manager's Authorizer to grant OpTaintClear on EVERY one
// of the member's taints (each asked with its box's Owner and labels, as
// isolation asks), or nothing is cleared. An ownerless taint is the
// owner's only.
func (m *Manager) Clear(ctx context.Context, member string) error {
	// Every taint as stored now (another Manager on the Store may have
	// added one) and every one held here unsaved: what is authorized and
	// cleared is exactly this set. Read straight from the Store, not into
	// the cache: nothing a caller who is then denied asks for may change
	// what this Manager holds (a reload before the authorization was how
	// a denied Clear once dropped a taint whose save had failed).
	stored, ok, err := m.cfg.Store.LoadMachine(ctx, member)
	if err != nil {
		return fmt.Errorf("fleet: reload machine %s: %w", member, err)
	}
	m.mu.Lock()
	mb := m.members[member]
	unsaved := slices.Clone(m.unsaved[member])
	pool := stored.Pool
	if pool == "" && mb != nil {
		pool = mb.pool
	}
	m.mu.Unlock()
	if !ok && len(unsaved) == 0 {
		return fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	taints := slices.Clone(stored.Tainted)
	for _, t := range unsaved {
		if !slices.ContainsFunc(taints, func(x isolation.Taint) bool { return x.Box == t.Box }) {
			taints = append(taints, t)
		}
	}
	var live []isolation.Taint
	if mb != nil && !mb.gone {
		var err error
		if live, err = mb.rh.Taints(own(ctx)); err != nil {
			return err
		}
	}
	if !isolation.IdentityFrom(ctx).Owner {
		all := slices.Clone(taints)
		for _, t := range live {
			t.Box = member + "/" + t.Box
			all = append(all, t)
		}
		if len(all) == 0 {
			all = append(all, isolation.Taint{Box: member + "/"})
		}
		for _, t := range all {
			if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, taintAccess(ctx, isolation.OpTaintClear, t)); err != nil {
				return err
			}
		}
	}
	for _, t := range live {
		if err := mb.rh.ClearTaint(own(ctx), t.Box); err != nil && !errors.Is(err, isolation.ErrNotFound) {
			return err
		}
	}
	// A merge, not the record from memory: the taints it read are removed
	// from the record as stored (reloaded now, after the authorization),
	// and one added since (not authorized here) stays.
	boxes := map[string]bool{}
	for _, t := range taints {
		boxes[t.Box] = true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	restore := m.forgetUnsavedLocked(member, boxes)
	if err := m.reloadLocked(ctx, member); err != nil {
		restore()
		return err
	}
	if _, err := m.updateLocked(ctx, member, removeTaints(boxes)); err != nil {
		restore()
		return fmt.Errorf("fleet: clear %s: %w", member, err)
	}
	m.notifyLocked()
	m.event(Event{Kind: "member.clear", Pool: pool, Member: member, Reason: "by " + isolation.IdentityFrom(ctx).ID})
	return nil
}

// taintAccess is op's Access on taint t for ctx's caller, as isolation's
// taintaccess.go builds it: Sideways for a non-owner, Box, Owner and
// labels the tainted box's, Target "*" for a read.
func taintAccess(ctx context.Context, op string, t isolation.Taint) isolation.Access {
	who := isolation.IdentityFrom(ctx)
	a := isolation.Access{Who: who, Link: isolation.LinkFrom(ctx), Op: op, Box: t.Box, Target: t.Box,
		Owner: t.Owner, TargetLabels: t.Labels, Sideways: !who.Owner}
	if op == isolation.OpTaintRead {
		a.Target = isolation.TaintReadAll
	}
	return a
}

// allTaints is every taint the fleet knows, ids the Manager's
// ("<member>/<box>"): each connected member's own (with their reports,
// asked at once, each bounded by Config.MemberTimeout) and the ones only
// the Manager recorded (a wipe whose cleanup did not check, a member not
// connected now), with no report.
func (m *Manager) allTaints(ctx context.Context) []isolation.Taint {
	m.mu.Lock()
	ms := m.liveLocked()
	recs := make([]MachineRecord, 0, len(m.records))
	for _, r := range m.records {
		recs = append(recs, cloneRecord(*r))
	}
	for id, ts := range m.unsaved { // held here, their save not landed yet
		recs = append(recs, cloneRecord(MachineRecord{Instance: id, Tainted: ts}))
	}
	m.mu.Unlock()
	lives := make([][]isolation.Taint, len(ms))
	m.each(ctx, ms, func(ctx context.Context, i int, mb *member) error {
		live, err := mb.rh.Taints(own(ctx))
		for j := range live {
			live[j].Box = mb.id + "/" + live[j].Box
			live[j].Report.Box = live[j].Box
		}
		lives[i] = live
		return err
	})
	out := []isolation.Taint{}
	seen := map[string]bool{}
	for _, live := range lives {
		for _, t := range live {
			seen[t.Box] = true
			out = append(out, t)
		}
	}
	for _, r := range recs {
		for _, t := range r.Tainted {
			if !seen[t.Box] {
				seen[t.Box] = true
				t.Report = isolation.CleanupReport{Box: t.Box}
				out = append(out, t)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Box < out[j].Box })
	return out
}

// Taints is every member's tainted boxes the caller may read, by
// isolation's rules (taintaccess.go): the fleet's owner (Identity.Owner)
// reads every one whole and is never asked; anyone else, per taint, the
// ones the Manager's Authorizer grants OpTaintClear whole and the ones it
// grants OpTaintRead Redacted. With none listed the read is asked once
// unscoped: [] or its refusal. An ownerless taint is the owner's only.
func (m *Manager) Taints(ctx context.Context) ([]isolation.Taint, error) {
	all := m.allTaints(ctx)
	if isolation.IdentityFrom(ctx).Owner {
		return all, nil
	}
	out := []isolation.Taint{}
	for _, t := range all {
		if peek(ctx, m.cfg.Authorizer, taintAccess(ctx, isolation.OpTaintClear, t)) == isolation.Allow {
			out = append(out, t)
		} else if peek(ctx, m.cfg.Authorizer, taintAccess(ctx, isolation.OpTaintRead, t)) == isolation.Allow {
			t.Report = t.Report.Redacted()
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, taintAccess(ctx, isolation.OpTaintRead, isolation.Taint{})); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ClearTaint clears one box's taint ("<member>/<box>"), at the member and
// in the Manager's record: the fleet owner's, or a caller the Manager's
// Authorizer grants OpTaintClear on that taint (its Owner and labels; an
// untainted box is asked with none, so a refusal looks the same).
// ErrNotFound when neither has it.
func (m *Manager) ClearTaint(ctx context.Context, box string) error {
	member, inner, ok := splitID(box)
	if !ok {
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	if !isolation.IdentityFrom(ctx).Owner {
		t := isolation.Taint{Box: box}
		for _, x := range m.allTaints(ctx) {
			if x.Box == box {
				t = x
			}
		}
		if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, taintAccess(ctx, isolation.OpTaintClear, t)); err != nil {
			return err
		}
	}
	m.mu.Lock()
	mb := m.members[member]
	hasRec := m.records[member] != nil || slices.ContainsFunc(m.unsaved[member], func(t isolation.Taint) bool { return t.Box == box })
	m.mu.Unlock()
	found := false
	if mb != nil && !mb.gone {
		err := mb.rh.ClearTaint(own(ctx), inner)
		switch {
		case err == nil:
			found = true
		case !errors.Is(err, isolation.ErrNotFound):
			return err
		}
	}
	if !hasRec {
		if found {
			return nil
		}
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wasUnsaved := slices.ContainsFunc(m.unsaved[member], func(t isolation.Taint) bool { return t.Box == box })
	restore := m.forgetUnsavedLocked(member, map[string]bool{box: true})
	recorded := false
	next, err := m.updateLocked(ctx, member, func(r *MachineRecord) error {
		recorded = slices.ContainsFunc(r.Tainted, func(t isolation.Taint) bool { return t.Box == box })
		return removeTaints(map[string]bool{box: true})(r)
	})
	if err != nil {
		restore()
		return fmt.Errorf("fleet: clear taint %s: %w", box, err)
	}
	recorded = recorded || wasUnsaved
	if next.Pool == "" && mb != nil {
		next.Pool = mb.pool
	}
	if !recorded {
		if found {
			m.notifyLocked()
			return nil
		}
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	m.notifyLocked()
	m.event(Event{Kind: "member.clear", Pool: next.Pool, Member: member, Box: box, Reason: "by " + isolation.IdentityFrom(ctx).ID})
	return nil
}

// splitID is a Manager id's member and the member's own name: neither
// has a "/" (a member id never does, and a box id or MCP server name with
// one is refused), so "<member>/<a>/<b>" names nothing.
func splitID(id string) (member, inner string, ok bool) {
	member, inner, ok = strings.Cut(id, "/")
	if !ok || member == "" || inner == "" || strings.Contains(inner, "/") {
		return "", "", false
	}
	return member, inner, true
}

// Authorizer is Config.Authorizer (isolation.AuthorizerSource): ServeHost
// gates the Manager's box scopes and taints with it, so a gated call works
// through the Manager as it does through a LocalHost.
func (m *Manager) Authorizer() isolation.Authorizer { return m.cfg.Authorizer }

// Decisions is Config.Decisions (isolation.DecisionsSource).
func (m *Manager) Decisions() *isolation.Decisions { return m.cfg.Decisions }

// Capacity is the fleet's: cores and memory summed over the enrolled
// members, Arch and OS when every member shares one ("" when they differ),
// Kinds each member's probes once per kind (the first member's that has
// it available), Held every box. Every box is the Manager's view: served
// (ServeHost), host.capacity filters Held to the caller's own boxes, as
// host.list does.
func (m *Manager) Capacity(ctx context.Context) (isolation.Capacity, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	var c isolation.Capacity
	kinds := map[isolation.Kind]int{}
	for i, mb := range ms {
		mc := mb.caps
		if i == 0 {
			c.Arch, c.OS, c.Distro = mc.Arch, mc.OS, mc.Distro
		} else {
			if c.Arch != mc.Arch {
				c.Arch = ""
			}
			if c.OS != mc.OS {
				c.OS = ""
			}
			if c.Distro.ID != mc.Distro.ID || c.Distro.Version != mc.Distro.Version {
				c.Distro = isolation.Distro{}
			}
		}
		c.Cores += mc.Cores
		c.MemTotal += mc.MemTotal
		for _, p := range overlaid(mb) {
			j, ok := kinds[p.Kind]
			if !ok {
				kinds[p.Kind] = len(c.Kinds)
				c.Kinds = append(c.Kinds, p)
			} else if !c.Kinds[j].Available && p.Available {
				c.Kinds[j] = p
			}
		}
	}
	held, err := m.List(ctx, isolation.ListOptions{})
	if err != nil {
		return isolation.Capacity{}, err
	}
	c.Held = held
	return c, nil
}

// Health is the fleet's: load and boxes summed, memory available summed,
// pressure the worst member's, Tainted every taint's box id the caller
// may read. Each member is asked at once, bounded by Config.MemberTimeout;
// one that does not answer is left out. Disk paths and warnings are each
// member's, named for it, as the member gave them: a member redacts them
// for a manager link without HostAdmin, and served (ServeHost) a caller
// that is not the Manager's owner gets Health.Redacted.
func (m *Manager) Health(ctx context.Context) (isolation.Health, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	hs := make([]isolation.Health, len(ms))
	errs := m.each(ctx, ms, func(ctx context.Context, i int, mb *member) error {
		var err error
		hs[i], err = mb.rh.Health(own(ctx))
		return err
	})
	var h isolation.Health
	h.MemPressure, h.CPUPressure = -1, -1
	for i, mh := range hs {
		if errs[i] != nil {
			continue
		}
		h.Load1 += mh.Load1
		h.MemAvail += mh.MemAvail
		h.MemPressure = max(h.MemPressure, mh.MemPressure)
		h.CPUPressure = max(h.CPUPressure, mh.CPUPressure)
		h.Boxes += mh.Boxes
		// Each member's disks and warnings, named for it.
		for _, du := range mh.Disk {
			du.Path = ms[i].id + ":" + du.Path
			h.Disk = append(h.Disk, du)
		}
		for _, w := range mh.Warnings {
			h.Warnings = append(h.Warnings, ms[i].id+": "+w)
		}
	}
	ts, _ := m.Taints(ctx)
	for _, t := range ts {
		h.Tainted = append(h.Tainted, t.Box)
	}
	return h, nil
}

// Endpoints is every member's, asked at once (Config.MemberTimeout each).
func (m *Manager) Endpoints(ctx context.Context) ([]isolation.EndpointInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	per := make([][]isolation.EndpointInfo, len(ms))
	m.each(ctx, ms, func(ctx context.Context, i int, mb *member) error {
		var err error
		per[i], err = mb.rh.Endpoints(ctx)
		return err
	})
	var out []isolation.EndpointInfo
	for _, es := range per {
		out = append(out, es...)
	}
	return out, nil
}

// List is every member's boxes this Manager placed (its instance's), ids
// the Manager's, each with its machine's history. It is asked of each
// member at once (Config.MemberTimeout each; one that does not answer is
// left out) as the Manager (its owner), so ServeHost's own filter (a
// session sees its own boxes) decides who sees which.
func (m *Manager) List(ctx context.Context, opts isolation.ListOptions) ([]isolation.BoxInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	mctx := own(ctx)
	per := make([][]isolation.BoxInfo, len(ms))
	m.each(mctx, ms, func(ctx context.Context, i int, mb *member) error {
		bs, err := mb.rh.List(ctx, opts)
		for _, bi := range bs {
			if !strings.Contains(bi.ID, "/") {
				per[i] = append(per[i], m.boxInfo(mb, bi))
			}
		}
		return err
	})
	var out []isolation.BoxInfo
	for _, bs := range per {
		out = append(out, bs...)
	}
	return out, nil
}

// boxInfo is a member's BoxInfo as the Manager's: its id, its machine's
// history, and the Attestor's guarantees in Provided.
func (m *Manager) boxInfo(mb *member, bi isolation.BoxInfo) isolation.BoxInfo {
	bi.ID = mb.id + "/" + bi.ID
	m.mu.Lock()
	if rec := m.records[mb.id]; rec != nil {
		bi.Machine = rec.History
	}
	// The owner is the Manager's record, not the member's word (a member
	// could name anyone): "" for a box it did not place or cannot vouch
	// for, which host.list then shows to the fleet's owner only.
	bi.Owner = ""
	if pb := m.boxes[bi.ID]; pb != nil && !pb.unverified {
		bi.Owner = pb.owner
	}
	m.mu.Unlock()
	bi.Provided = attest(bi.Provided, mb.att)
	return bi
}

// own is ctx as the Manager's own call to a member (its link's owner), not
// a forwarded caller's.
func own(ctx context.Context) context.Context {
	return isolation.WithIdentity(ctx, isolation.Identity{})
}

// Root is the root box of the fleet's one SingleOwner member: a person's
// own machines (Pool.SingleOwner: Static + Paired) have no other owner for
// unconfined exec to cross into. It is gated as OpRootExec by the
// Manager's Authorizer (the fleet's owner is never asked), opened at the
// member as the caller, and capped there by the member's Ceiling and its
// HostAdmin grant. Anywhere else it is refused (ErrNotImplemented): a
// member's root box is unconfined exec on a machine other owners' boxes
// share, which is what Reuse exists to keep apart. A member's MCP servers
// are reached through MCP, by "<member>/<server>".
func (m *Manager) Root(ctx context.Context) (isolation.Box, error) {
	m.mu.Lock()
	var only []*member
	for _, mb := range m.liveLocked() {
		if m.pools[mb.pool].SingleOwner {
			only = append(only, mb)
		}
	}
	m.mu.Unlock()
	if len(only) != 1 {
		return nil, fmt.Errorf("fleet: a fleet's root box is its one SingleOwner member's (%d are up; RootOf names one) (a member's MCP servers are MCP(\"<member>/<server>\")): %w", len(only), isolation.ErrNotImplemented)
	}
	return m.RootOf(ctx, only[0].id)
}

// RootOf is member's root box: only a SingleOwner pool's (Root's rules).
func (m *Manager) RootOf(ctx context.Context, member string) (isolation.Box, error) {
	mb := m.member(member)
	if mb == nil {
		return nil, fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	if !m.pools[mb.pool].SingleOwner {
		return nil, fmt.Errorf("fleet: member %s's pool %s is not SingleOwner: its root box is unconfined exec on a shared machine: %w", member, mb.pool, isolation.ErrNotImplemented)
	}
	who := isolation.IdentityFrom(ctx)
	if !who.Owner {
		if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: isolation.LinkFrom(ctx),
			Op: isolation.OpRootExec, Box: member + "/root", Sideways: true}); err != nil {
			return nil, err
		}
	}
	b, err := mb.rh.Root(ctx)
	if err != nil {
		return nil, err
	}
	return &rootBox{Box: b, id: member + "/root"}, nil
}

// rootBox is a member's root box under the Manager's name for it.
type rootBox struct {
	isolation.Box
	id string
}

func (b *rootBox) ID() string { return b.id }

// Drop forwards a drop to the member (isolation.Dropper), as fleetBox's.
func (b *rootBox) Drop() error { return isolation.DropBox(b.Box) }

// mcpAccess is mcp.open's Access for server on member's root box, as a
// LocalHost builds it: Sideways for every identity but the owner.
func mcpAccess(ctx context.Context, member, server string) isolation.Access {
	who := isolation.IdentityFrom(ctx)
	return isolation.Access{Who: who, Link: isolation.LinkFrom(ctx), Op: "mcp.open", Box: member + "/root",
		Target: server, Sideways: !who.Owner}
}

// MCP opens a member's root box server, named "<member>/<server>": gated
// by the Manager's Authorizer as mcp.open on that member's root box (a
// non-owner is Sideways), then opened at the member for the caller.
func (m *Manager) MCP(ctx context.Context, name string) (isolation.MCPConn, error) {
	member, server, ok := splitID(name)
	if !ok {
		return isolation.MCPConn{}, fmt.Errorf("fleet: MCP server %q: a fleet's are named <member>/<server> (no / in either): %w", name, isolation.ErrNotFound)
	}
	if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, mcpAccess(ctx, member, server)); err != nil {
		return isolation.MCPConn{}, err
	}
	mb := m.member(member)
	if mb == nil {
		return isolation.MCPConn{}, fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	return mb.rh.MCP(ctx, server)
}

// MCPList is every member's root box servers the caller may open, named
// "<member>/<server>", each asked of the Manager's gate (a Pending is
// listed Askable; nobody is asked). Members are asked at once
// (Config.MemberTimeout each); a server name with a "/" is left out (it
// could not be opened by name).
func (m *Manager) MCPList(ctx context.Context) ([]isolation.MCPEntry, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	per := make([][]isolation.MCPEntry, len(ms))
	m.each(ctx, ms, func(ctx context.Context, i int, mb *member) error {
		var err error
		per[i], err = mb.rh.MCPList(own(ctx))
		return err
	})
	out := []isolation.MCPEntry{}
	for i, list := range per {
		mb := ms[i]
		for _, e := range list {
			if strings.Contains(e.Name, "/") {
				continue
			}
			switch peek(ctx, m.cfg.Authorizer, mcpAccess(ctx, mb.id, e.Name)) {
			case isolation.Allow:
				e.Name, e.Askable = mb.id+"/"+e.Name, false
				out = append(out, e)
			case isolation.Pending:
				e.Name, e.Askable = mb.id+"/"+e.Name, true
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func (m *Manager) member(id string) *member {
	m.mu.Lock()
	defer m.mu.Unlock()
	mb := m.members[id]
	if mb == nil || mb.gone {
		return nil
	}
	return mb
}

// Close is "stop and release": it stops accepting members, tells each
// member this instance is done (member.bye: the member releases this
// instance's boxes, discarding any pushed tree, and their slots are free
// for its other sessions), and ends every member link. A box's
// after-policy does not run for a Close: this Manager is going away. A
// Manager that must get its boxes back after a restart calls Detach.
func (m *Manager) Close() error {
	return m.end(context.Background(), true)
}

// Detach is "stop, keep the boxes": what a daemon calls on an upgrade
// restart (SIGTERM, a clean exit), where Close is only for "stop and
// release". It stops accepting members, closes every member link WITHOUT
// member.bye, releasing no box, and ends the Manager (every Host call is
// then ErrClosed, as after Close; Close after it does nothing).
//
// Each member takes it as that instance's session gone, the same as a
// crash: its boxes become orphans on the member host's orphan timer
// (Spec.Orphan, the host's default), and the jobs of a box without
// Spec.Reattach are killed at that drop, if a caller still held the box
// open (a handle Closed before is a close: isolation's "Drop and close").
// A new Manager with the same key and the SAME Instance, within the
// orphan bound, adopts them at hello as after a crash; the default
// Instance is random per process, so persist it (Config.Instance) or the
// successor is a stranger to them. No wire of its own: the absence of
// member.bye is the whole message.
//
// ctx bounds the wait for the links' goroutines to end; the links are
// closed whatever ctx does. It returns ctx's error if it ended first.
func (m *Manager) Detach(ctx context.Context) error {
	return m.end(ctx, false)
}

// end is Close (bye) and Detach (no bye).
func (m *Manager) end(ctx context.Context, bye bool) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.closedA.Store(true)
	ms := m.liveLocked()
	m.notifyLocked()
	m.mu.Unlock()
	err := m.cfg.Listen.Close()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	if bye {
		byeCtx, cancel := context.WithTimeout(ctx, max(m.memberTimeout(), byeTimeout))
		var wg sync.WaitGroup
		for _, mb := range ms {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = mb.rh.Peer().Call(byeCtx, "member.bye", struct{}{}, nil)
			}()
		}
		wg.Wait()
		cancel()
	}
	m.stop()
	why := errors.New("fleet: the manager closed")
	if !bye {
		why = errors.New("fleet: the manager detached (its boxes stay, for the same Instance)")
	}
	// Each link's Close flushes what is unacked first, bounded here by
	// MemberTimeout: a member that closed its end on the bye can lose its
	// close frame to a TCP reset (it closed with unread bytes), and the
	// flush then waited for the session's Linger (minutes), holding Close.
	var cwg sync.WaitGroup
	for _, mb := range ms {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			flushed := make(chan struct{})
			go func() {
				_ = mb.rh.Close()
				close(flushed)
			}()
			select {
			case <-flushed:
			case <-time.After(m.memberTimeout()):
			}
			mb.sess.Close(why) // ends a flush still waiting, too
		}()
	}
	cwg.Wait()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
	return err
}

// byeTimeout bounds Close's member.bye: a member releases boxes in it.
const byeTimeout = 30 * time.Second

var _ isolation.Host = (*Manager)(nil)
var _ isolation.AuthorizerSource = (*Manager)(nil)
var _ isolation.DecisionsSource = (*Manager)(nil)
