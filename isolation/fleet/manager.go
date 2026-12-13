package fleet

// The Manager: enrollment, the member links, and the Host methods that are
// not placement (place.go) or a box's (box.go).
//
// One link per member. The member dials out over TCP and securelink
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
// Wire (member → manager, on the member's link):
//
//	member.hello      isolation.MemberHello → {"member": id, "pool": name}
//	member.box-ended  {"box", "why", "report"}: a box ended at the member
//	                  (released, orphaned, its main job exited), queued by
//	                  the member until a link takes it
//	host.drained      {}: the member's last box is released after a drain
//	host.preempt      {"deadline"}: the machine goes away at deadline
//
// (manager → member: every host.* call of isolation's, with "via", and
// host.drain.)

import (
	"context"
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
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// Prologue binds a fleet link's handshake to this protocol.
const Prologue = "agentkit-fleet/1"

type memberWelcome struct {
	Member string `json:"member"`
	Pool   string `json:"pool"`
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
	cfg   Config
	ctx   context.Context
	stop  context.CancelFunc
	srv   *securelink.ResumeServer
	pools map[string]*pool
	order []string // pool names, as configured
	wg    sync.WaitGroup

	mu      sync.Mutex
	members map[string]*member
	seq     int
	records map[string]*MachineRecord
	boxes   map[string]*placed
	changed chan struct{} // closed and replaced at every change a waiter may want
	closed  bool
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
	retiring bool // ends (terminated or recreated) once empty
	// retireStarted: its retirement ran (once per member value).
	retireStarted bool
	gone          bool
	preempt       time.Time
	idle          time.Time // when used last fell to 0
	// diskFull: the member refused an Acquire below a disk floor
	// (isolation's *AtCapacityError "disk:<path>"); no placement until.
	diskFull time.Time
	subs     map[*func(time.Time)]bool
}

type placed struct {
	id     string // the Manager's: "<member>/<box>"
	m      *member
	inner  string
	owner  string
	labels map[string]string
	after  isolation.AfterPolicy // effective: Ephemeral and KindHost force destroy
	ended  bool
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
	m := &Manager{cfg: cfg, pools: map[string]*pool{}, members: map[string]*member{},
		records: map[string]*MachineRecord{}, boxes: map[string]*placed{}, changed: make(chan struct{})}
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
		// Every key completes the handshake: who it is, and whether it is
		// a member, is the pool's Attestor's at member.hello, with the
		// evidence the hello carries. The key is proven by the handshake.
		Verify:    func(securelink.Hello) (securelink.Accepted, error) { return securelink.Accepted{}, nil },
		OnSession: m.onSession}
	m.wg.Add(1)
	go m.accept()
	m.wg.Add(1)
	go m.scaler()
	return m, nil
}

func (m *Manager) accept() {
	defer m.wg.Done()
	for {
		c, err := m.cfg.Listen.Accept()
		if err != nil {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
			defer cancel()
			_, _, _ = m.srv.Serve(ctx, securelink.FrameConn(c))
		}()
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
	go m.serveMember(s, stream, acc.Static)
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
func (m *Manager) serveMember(s *securelink.Session, stream io.ReadWriteCloser, key []byte) {
	mb := &member{key: key, sess: s, subs: map[*func(time.Time)]bool{}}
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
	}
	used := false
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		if used {
			return nil, errors.New("fleet: a member link is not redialed: the member dials again")
		}
		used = true
		return stream, nil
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
	req.reply <- helloReply{welcome: w, err: err}
	if err != nil {
		m.event(Event{Kind: "member.refuse", Pool: req.hello.Pool, Member: mb.id, Reason: err.Error()})
		// The refusal goes back first: the session closes after it.
		time.AfterFunc(time.Second, func() { rh.Close(); s.Close(err) })
		return
	}
	close(enrolled)
	<-rh.Peer().Done()
	m.dropped(mb)
	s.Close(errors.New("fleet: the member link ended"))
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

// enroll decides a hello: a recorded pool, its Attestor's yes, a recorded
// declaration. Then the machine's record (history, taints) and the boxes
// it still runs (a manager restart, a member's new session).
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
	// Made by the provider (listed with its launch): a complete history.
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
	}
	live, _ := mb.rh.Taints(ctx)
	held, err := mb.rh.List(ctx, isolation.ListOptions{})
	if err != nil {
		return memberWelcome{}, fmt.Errorf("fleet: list the member's boxes: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return memberWelcome{}, isolation.ErrClosed
	}
	rec := m.records[mb.id]
	fresh := rec == nil
	if fresh {
		now := clock()
		rec = &MachineRecord{Instance: mb.id, Pool: mb.pool, History: isolation.MachineHistory{ID: mb.id, Since: now}}
		if launched != nil {
			rec.History.Complete = true
			if !launched.Launched.IsZero() {
				rec.History.Since = launched.Launched
			}
		}
	} else if rec.Pool != mb.pool {
		return memberWelcome{}, fmt.Errorf("fleet: machine %s is recorded in pool %s, not %s: %w", mb.id, rec.Pool, mb.pool, isolation.ErrDenied)
	}
	next := cloneRecord(*rec)
	for _, t := range live {
		if id := mb.id + "/" + t.Box; !slices.Contains(next.Tainted, id) {
			next.Tainted = append(next.Tainted, id)
		}
	}
	if fresh || !slices.Equal(next.Tainted, rec.Tainted) {
		if err := m.cfg.Store.SaveMachine(ctx, next); err != nil {
			return memberWelcome{}, fmt.Errorf("fleet: save machine %s: %w", mb.id, err)
		}
	}
	m.records[mb.id] = &next
	if old := m.members[mb.id]; old != nil && old != mb {
		// The same machine on a new session: the old link is done.
		old.gone = true
		go old.rh.Close()
	}
	m.seq++
	mb.seq = m.seq
	mb.idle = clock()
	m.members[mb.id] = mb
	for _, bi := range held {
		id := mb.id + "/" + bi.ID
		if pb := m.boxes[id]; pb != nil && !pb.ended {
			pb.m = mb
			mb.used++
			continue
		}
		after := bi.Spec.After
		if p.Ephemeral || bi.Provided.Kind == isolation.KindHost {
			after = isolation.AfterDestroy
		}
		m.boxes[id] = &placed{id: id, m: mb, inner: bi.ID, owner: bi.Owner, labels: maps.Clone(bi.Spec.Labels), after: after}
		mb.used++
	}
	m.tellStaticLocked(mb.pool)
	m.notifyLocked()
	m.event(Event{Kind: "member.enroll", Pool: mb.pool, Member: mb.id})
	return memberWelcome{Member: mb.id, Pool: mb.pool}, nil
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

func cloneRecord(r MachineRecord) MachineRecord {
	r.Tainted = slices.Clone(r.Tainted)
	r.Tenants = slices.Clone(r.Tenants)
	for i := range r.Tenants {
		r.Tenants[i].Labels = maps.Clone(r.Tenants[i].Labels)
	}
	return r
}

// dropped is a member's link ending: its boxes' handles are gone (the
// member keeps the boxes, per their orphan timers, and reports their ends
// when it is back), and it takes no box until it enrolls again.
func (m *Manager) dropped(mb *member) {
	m.mu.Lock()
	if m.members[mb.id] == mb {
		delete(m.members, mb.id)
		mb.gone = true
		m.tellStaticLocked(mb.pool)
		m.notifyLocked()
	}
	m.mu.Unlock()
	m.event(Event{Kind: "member.drop", Pool: mb.pool, Member: mb.id})
}

// boxEndedAt is a member's report of a box that ended there.
func (m *Manager) boxEndedAt(mb *member, in boxEnded) {
	id := mb.id + "/" + in.Box
	m.mu.Lock()
	pb := m.boxes[id]
	m.mu.Unlock()
	if pb == nil {
		return // released through the Manager already, or never placed by it
	}
	in.Report.Box = id
	m.ended(pb, in.Report, in.Why)
}

func (m *Manager) drainedAt(mb *member) {
	m.mu.Lock()
	mb.drained = true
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

// Members is every enrolled member.
func (m *Manager) Members(ctx context.Context) ([]MemberInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	out := make([]MemberInfo, 0, len(ms))
	for _, mb := range ms {
		out = append(out, m.infoLocked(mb))
	}
	m.mu.Unlock()
	for i, mb := range ms {
		out[i].Resources = resourcesOf(ctx, mb.rh)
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
	mi := MemberInfo{ID: mb.id, Pool: mb.pool, Arch: mb.caps.Arch, Slots: mb.slots, Free: max(mb.slots-mb.used, 0),
		Provided: bestProvided(mb), ColdStart: pi.ColdStart, CostPerHour: pi.CostPerHour, Preempted: mb.preempt}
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
	return mb.rh.Drain(ctx)
}

// Clear is a person's act: every taint of member is cleared, the
// member's own (its LocalHost's) and the Manager's record, and it takes
// boxes again.
func (m *Manager) Clear(ctx context.Context, member string) error {
	m.mu.Lock()
	mb := m.members[member]
	rec := m.records[member]
	m.mu.Unlock()
	if rec == nil {
		return fmt.Errorf("fleet: member %s: %w", member, isolation.ErrNotFound)
	}
	if mb != nil && !mb.gone {
		live, err := mb.rh.Taints(ctx)
		if err != nil {
			return err
		}
		for _, t := range live {
			if err := mb.rh.ClearTaint(ctx, t.Box); err != nil && !errors.Is(err, isolation.ErrNotFound) {
				return err
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := cloneRecord(*m.records[member])
	next.Tainted = nil
	if err := m.cfg.Store.SaveMachine(ctx, next); err != nil {
		return fmt.Errorf("fleet: clear %s: save: %w", member, err)
	}
	m.records[member] = &next
	m.notifyLocked()
	m.event(Event{Kind: "member.clear", Pool: next.Pool, Member: member, Reason: "by " + isolation.IdentityFrom(ctx).ID})
	return nil
}

// Taints is every member's tainted boxes, ids the Manager's
// ("<member>/<box>"): the member's own (with their reports) and the ones
// only the Manager recorded (a wipe whose cleanup did not check, a member
// that is not connected now), with no report.
func (m *Manager) Taints(ctx context.Context) ([]isolation.Taint, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	recs := make([]MachineRecord, 0, len(m.records))
	for _, r := range m.records {
		recs = append(recs, cloneRecord(*r))
	}
	m.mu.Unlock()
	out := []isolation.Taint{}
	seen := map[string]bool{}
	for _, mb := range ms {
		live, err := mb.rh.Taints(ctx)
		if err != nil {
			continue
		}
		for _, t := range live {
			t.Box = mb.id + "/" + t.Box
			t.Report.Box = t.Box
			seen[t.Box] = true
			out = append(out, t)
		}
	}
	for _, r := range recs {
		for _, id := range r.Tainted {
			if !seen[id] {
				out = append(out, isolation.Taint{Box: id, Report: isolation.CleanupReport{Box: id}})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Box < out[j].Box })
	return out, nil
}

// ClearTaint clears one box's taint ("<member>/<box>"), at the member and
// in the Manager's record. ErrNotFound when neither has it.
func (m *Manager) ClearTaint(ctx context.Context, box string) error {
	member, inner, ok := splitID(box)
	if !ok {
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	m.mu.Lock()
	mb := m.members[member]
	rec := m.records[member]
	m.mu.Unlock()
	found := false
	if mb != nil && !mb.gone {
		err := mb.rh.ClearTaint(ctx, inner)
		switch {
		case err == nil:
			found = true
		case !errors.Is(err, isolation.ErrNotFound):
			return err
		}
	}
	if rec == nil {
		if found {
			return nil
		}
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := cloneRecord(*m.records[member])
	i := slices.Index(next.Tainted, box)
	if i < 0 {
		if found {
			m.notifyLocked()
			return nil
		}
		return fmt.Errorf("fleet: taint %s: %w", box, isolation.ErrNotFound)
	}
	next.Tainted = slices.Delete(next.Tainted, i, i+1)
	if err := m.cfg.Store.SaveMachine(ctx, next); err != nil {
		return fmt.Errorf("fleet: clear taint %s: save: %w", box, err)
	}
	m.records[member] = &next
	m.notifyLocked()
	m.event(Event{Kind: "member.clear", Pool: next.Pool, Member: member, Box: box, Reason: "by " + isolation.IdentityFrom(ctx).ID})
	return nil
}

// splitID is a Manager box id's member and the member's own box id.
func splitID(id string) (member, inner string, ok bool) {
	i := strings.LastIndex(id, "/")
	if i <= 0 || i == len(id)-1 {
		return "", "", false
	}
	return id[:i], id[i+1:], true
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
// it available), Held every box.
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
// pressure the worst member's, Tainted every taint's box id.
func (m *Manager) Health(ctx context.Context) (isolation.Health, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	var h isolation.Health
	h.MemPressure, h.CPUPressure = -1, -1
	for _, mb := range ms {
		mh, err := mb.rh.Health(ctx)
		if err != nil {
			continue
		}
		h.Load1 += mh.Load1
		h.MemAvail += mh.MemAvail
		h.MemPressure = max(h.MemPressure, mh.MemPressure)
		h.CPUPressure = max(h.CPUPressure, mh.CPUPressure)
		h.Boxes += mh.Boxes
		// Each member's disks and warnings, named for it.
		for _, du := range mh.Disk {
			du.Path = mb.id + ":" + du.Path
			h.Disk = append(h.Disk, du)
		}
		for _, w := range mh.Warnings {
			h.Warnings = append(h.Warnings, mb.id+": "+w)
		}
	}
	ts, _ := m.Taints(ctx)
	for _, t := range ts {
		h.Tainted = append(h.Tainted, t.Box)
	}
	return h, nil
}

// Endpoints is every member's.
func (m *Manager) Endpoints(ctx context.Context) ([]isolation.EndpointInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	var out []isolation.EndpointInfo
	for _, mb := range ms {
		es, err := mb.rh.Endpoints(ctx)
		if err != nil {
			continue
		}
		out = append(out, es...)
	}
	return out, nil
}

// List is every member's boxes, ids the Manager's, each with its machine's
// history. It is asked of each member as the Manager (its owner), so
// ServeHost's own filter (a session sees its own boxes) decides who sees
// which.
func (m *Manager) List(ctx context.Context, opts isolation.ListOptions) ([]isolation.BoxInfo, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	mctx := own(ctx)
	var out []isolation.BoxInfo
	for _, mb := range ms {
		bs, err := mb.rh.List(mctx, opts)
		if err != nil {
			continue
		}
		for _, bi := range bs {
			out = append(out, m.boxInfo(mb, bi))
		}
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
	m.mu.Unlock()
	bi.Provided = attest(bi.Provided, mb.att)
	return bi
}

// own is ctx as the Manager's own call to a member (its link's owner), not
// a forwarded caller's.
func own(ctx context.Context) context.Context {
	return isolation.WithIdentity(ctx, isolation.Identity{})
}

// Root is refused: a fleet has no machine of its own to be, and a member's
// root box is unconfined exec on a machine other owners' boxes share,
// which is what Reuse exists to keep apart. A member's MCP servers are
// reached through MCP, by "<member>/<server>".
func (m *Manager) Root(ctx context.Context) (isolation.Box, error) {
	return nil, fmt.Errorf("fleet: a fleet has no root box (a member's MCP servers are MCP(\"<member>/<server>\")): %w", isolation.ErrNotImplemented)
}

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
		return isolation.MCPConn{}, fmt.Errorf("fleet: MCP server %q: a fleet's are named <member>/<server>: %w", name, isolation.ErrNotFound)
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
// listed Askable; nobody is asked).
func (m *Manager) MCPList(ctx context.Context) ([]isolation.MCPEntry, error) {
	m.mu.Lock()
	ms := m.liveLocked()
	m.mu.Unlock()
	out := []isolation.MCPEntry{}
	for _, mb := range ms {
		list, err := mb.rh.MCPList(own(ctx))
		if err != nil {
			continue
		}
		for _, e := range list {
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

// Close stops accepting members and ends every member link. The members'
// boxes are not released: each member keeps them, per their orphan
// timers, and a Manager started again (the same Store) finds them when
// the members dial back.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	ms := m.liveLocked()
	m.notifyLocked()
	m.mu.Unlock()
	m.stop()
	err := m.cfg.Listen.Close()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	for _, mb := range ms {
		_ = mb.rh.Close()
		mb.sess.Close(errors.New("fleet: the manager closed"))
	}
	m.wg.Wait()
	return err
}

var _ isolation.Host = (*Manager)(nil)
var _ isolation.AuthorizerSource = (*Manager)(nil)
var _ isolation.DecisionsSource = (*Manager)(nil)
