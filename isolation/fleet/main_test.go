package fleet

// The test harness: a Manager and its members in one process, over
// net.Pipe (a listener that hands out pipe ends) and securelink, no
// network and no cloud. Each member is a real LocalHost whose boxes are
// KindHost ones (the test binary as their box agent, as isolation's own
// tests do), so a box really starts, execs and is released.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// TestMain lets the test binary be the box agent: KindHost runs
// `<agent> box`, and the members pass this executable as the agent.
//
// The upgrade tests (upgrade_test.go) also run it as a member process
// (FLEETTEST_MEMBER) and as a release's binary: a copy of it with a
// trailer naming its version and behavior, answering upgrade-check and
// upgrade-watch through isolation.MaybeServeBoxAgent as any embedder's
// binary does.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "upgrade-check" {
		isolation.BuildVersion, _ = trailer()
	}
	isolation.MaybeServeBoxAgent() // box, dns, upgrade-check, upgrade-watch: serves and exits
	if cfg := os.Getenv(memberEnv); cfg != "" {
		os.Exit(memberMain(cfg))
	}
	os.Exit(m.Run())
}

// wait is how long a test waits for something that happens at once: a
// bound for a hang, not a schedule.
const wait = 20 * time.Second

// pipeListener is a net.Listener whose connections are net.Pipe ends.
type pipeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.ch <- b:
		return a, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// memStore is an in-memory Store.
type memStore struct {
	mu        sync.Mutex
	recs      map[string]MachineRecord
	saves     int
	conflicts int
}

func newMemStore() *memStore { return &memStore{recs: map[string]MachineRecord{}} }

func (s *memStore) LoadMachines(context.Context) ([]MachineRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Values(s.recs)), nil
}

func (s *memStore) LoadMachine(_ context.Context, id string) (MachineRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.recs[id]
	return cloneRecord(r), ok, nil
}

// SaveMachine is the Store's compare-and-swap: r lands only on top of the
// version it was read at.
func (s *memStore) SaveMachine(_ context.Context, r MachineRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recs[r.Instance].Version != r.Version {
		s.conflicts++
		return fmt.Errorf("memStore: %s is at version %d, the save was made from %d: %w", r.Instance, s.recs[r.Instance].Version, r.Version, ErrConflict)
	}
	r = cloneRecord(r)
	r.Version++
	s.recs[r.Instance] = r
	s.saves++
	return nil
}

func (s *memStore) get(id string) MachineRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recs[id]
}

// events records a Manager's events and lets a test wait for one.
type events struct {
	mu   sync.Mutex
	list []Event
	ch   chan struct{}
}

func newEvents() *events { return &events{ch: make(chan struct{})} }

func (e *events) add(ev Event) {
	e.mu.Lock()
	e.list = append(e.list, ev)
	close(e.ch)
	e.ch = make(chan struct{})
	e.mu.Unlock()
}

// waitFor is the first event (from index from) of kind about member ("":
// any), and its index.
func (e *events) waitFor(t *testing.T, from int, kind, member string) (Event, int) {
	t.Helper()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		e.mu.Lock()
		for i := from; i < len(e.list); i++ {
			if ev := e.list[i]; ev.Kind == kind && (member == "" || ev.Member == member) {
				e.mu.Unlock()
				return ev, i
			}
		}
		ch := e.ch
		e.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			e.mu.Lock()
			defer e.mu.Unlock()
			t.Fatalf("no %s event for %q; events: %+v", kind, member, e.list)
		}
	}
}

func (e *events) count(kind string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ev := range e.list {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

// fixture is a Manager with its listener, key, store and events.
type fixture struct {
	t     *testing.T
	m     *Manager
	ln    *pipeListener
	key   securelink.Keypair
	store *memStore
	ev    *events
	cfg   Config // as New was given it, for restart

	// dialMu guards ln for the members' dials: restart swaps it, as a
	// manager that comes back on the same address does.
	dialMu sync.Mutex

	mu      sync.Mutex
	members map[string]*testMember // by machine id
}

func newFixture(t *testing.T, pools []Pool, mod func(*Config)) *fixture {
	t.Helper()
	kp, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ln: newPipeListener(), key: kp, store: newMemStore(), ev: newEvents(), members: map[string]*testMember{}}
	cfg := Config{Listen: f.ln, Key: kp, Pools: pools, Store: f.store, Events: f.ev.add}
	if mod != nil {
		mod(&cfg)
	}
	f.cfg = cfg
	m, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	t.Cleanup(func() { f.manager().Close() })
	return f
}

func (f *fixture) manager() *Manager {
	f.dialMu.Lock()
	defer f.dialMu.Unlock()
	return f.m
}

// dial is a member's dial: to the fixture's listener now.
func (f *fixture) dial(ctx context.Context, _ string) (net.Conn, error) {
	f.dialMu.Lock()
	ln := f.ln
	f.dialMu.Unlock()
	return ln.dial(ctx)
}

// restart is the Manager dying (no Close: crash) and a new one starting
// with the same key, store and pools, and instance as its Instance, on a
// new listener the members' dials now reach.
func (f *fixture) restart(instance string) *Manager {
	f.t.Helper()
	return f.successor(instance, (*Manager).crash)
}

// successor is restart with the old Manager ended by stop (crash, or a
// Detach) before the new one starts.
func (f *fixture) successor(instance string, stop func(*Manager)) *Manager {
	f.t.Helper()
	stop(f.manager())
	cfg := f.cfg
	ln := newPipeListener()
	cfg.Listen, cfg.Instance = ln, instance
	m, err := New(f.t.Context(), cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	f.dialMu.Lock()
	f.ln, f.m = ln, m
	f.dialMu.Unlock()
	return m
}

// crash ends the Manager as a process that died would: every link drops,
// nothing is said to the members, nothing is released.
func (m *Manager) crash() {
	m.mu.Lock()
	m.closed = true
	m.closedA.Store(true)
	ms := m.liveLocked()
	m.notifyLocked()
	m.mu.Unlock()
	_ = m.cfg.Listen.Close()
	m.stop()
	for _, mb := range ms {
		_ = mb.rh.Close()
		mb.sess.Close(errors.New("fleet: the manager died"))
	}
	m.wg.Wait()
}

// ownerCtx is the fleet's owner calling in process: a person's acts
// (Clear, ClearTaint, Taints) pass without the Authorizer.
func ownerCtx(t *testing.T) context.Context {
	return isolation.WithIdentity(t.Context(), isolation.Identity{ID: "person", Owner: true})
}

// keyed is an Attestor over a fixed key → machine map (a test pairing
// store, a fake cloud's identity check), with attested guarantees.
type keyed struct {
	mu   sync.Mutex
	keys map[string]string // KeyID → machine
	gs   map[isolation.Guarantee]string
}

func (k *keyed) add(key []byte, machine string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.keys == nil {
		k.keys = map[string]string{}
	}
	k.keys[securelink.KeyID(key)] = machine
}

func (k *keyed) lookup(key []byte) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	m, ok := k.keys[securelink.KeyID(key)]
	return m, ok
}

func (k *keyed) Verify(ctx context.Context, key []byte, h isolation.MemberHello) (Attested, error) {
	m, ok := k.lookup(key)
	if !ok {
		return Attested{}, errors.New("unknown key")
	}
	return Attested{Machine: m, Guarantees: maps.Clone(k.gs)}, nil
}

// memberOpt is a test member's shape.
type memberOpt struct {
	// disk is the member host's DiskPolicy (a floor it cannot meet).
	disk     isolation.DiskPolicy
	pool     string
	slots    int
	key      *securelink.Keypair
	declared *isolation.Declaration
	secrets  isolation.SecretResolver
	taints   isolation.TaintStore
	// fake makes the member report its KindHost probe as this kind (a
	// walled kind the test binary cannot really run), with what it
	// claims, so a box is not forced to After destroy.
	fake      isolation.Kind
	fakeClaim []isolation.Guarantee
	// dirty makes every release report something left (a process), on
	// Release and in the host's box.release event alike.
	dirty   bool
	preempt func(ctx context.Context) (time.Time, error)
	onEvent func(isolation.Event)
	// wrap, when set, is what the member serves in place of each box its
	// host hands out (a box that records the calls that reach it).
	wrap func(isolation.Box) isolation.Box
	// links replaces the member's one manager link (HostAdmin) to f.
	links []ManagerLink
	// nonAdmin: the links a helper makes grant no host admin.
	nonAdmin bool
	// dial replaces the member's dial (f.dial).
	dial    func(ctx context.Context, addr string) (net.Conn, error)
	ceiling func(ctx context.Context, a isolation.Access) error
	// served wraps the member's served host (a test's fault).
	served func(isolation.Host) isolation.Host
	// upgrade and version are the member's MemberConfig.Upgrade and
	// Version.
	upgrade *UpgradePolicy
	version string
	// policy is the member host's HostPolicy (its MinimumProfiles).
	policy isolation.HostPolicy
}

// testMember is one running member.
type testMember struct {
	mem    *Member
	host   *isolation.LocalHost
	key    securelink.Keypair
	cancel context.CancelFunc
	done   chan error
	events *events // its host's events, as isolation.Event kinds
	hostEv []isolation.Event
	mu     sync.Mutex
}

func (tm *testMember) hostEvents() []isolation.Event {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return slices.Clone(tm.hostEv)
}

// dropSession ends the member's sessions: what a recreate, or a link that
// never came back, looks like to the Manager. The member dials again.
func (tm *testMember) dropSession() {
	tm.mem.mu.Lock()
	ss := slices.Clone(tm.mem.sessions)
	tm.mem.mu.Unlock()
	for _, ms := range ss {
		ms.s.Close(errors.New("test: the session dropped"))
	}
}

// sessions is the member's welcomed sessions' instances, oldest first.
func (tm *testMember) sessions() []string {
	tm.mem.mu.Lock()
	defer tm.mem.mu.Unlock()
	var out []string
	for _, ms := range tm.mem.sessions {
		out = append(out, ms.instance)
	}
	return out
}

// draining reports a member-wide (an admin's) drain.
func (tm *testMember) draining() bool {
	tm.mem.mu.Lock()
	defer tm.mem.mu.Unlock()
	return tm.mem.adminDrain != nil
}

func dirtied(rep isolation.CleanupReport) isolation.CleanupReport {
	rep.Clean = false
	rep.ProcessesLeft = append(rep.ProcessesLeft, isolation.LeftProcess{PID: 4242, Argv: []string{"left-behind"}})
	rep.Left.Processes++
	return rep
}

// testHost is the member's served host when a test fakes its kind or its
// cleanup.
type testHost struct {
	*isolation.LocalHost
	o memberOpt
}

func (h testHost) Capacity(ctx context.Context) (isolation.Capacity, error) {
	c, err := h.LocalHost.Capacity(ctx)
	if err != nil || h.o.fake == "" {
		return c, err
	}
	var kinds []isolation.Probe
	for _, p := range c.Kinds {
		if p.Kind == isolation.KindHost {
			p.Kind = h.o.fake
			p.Guarantees = slices.Clone(h.o.fakeClaim)
			p.Provenance = map[isolation.Guarantee]isolation.Provenance{}
			for _, g := range p.Guarantees {
				p.Provenance[g] = isolation.Probed
			}
			kinds = append(kinds, p)
		}
	}
	c.Kinds = kinds
	return c, nil
}

func (h testHost) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	if h.o.fake != "" && spec.Kind == h.o.fake {
		spec.Kind, spec.Policy = isolation.KindHost, nil
		spec.Env = testEnv
	}
	b, res, err := h.LocalHost.Acquire(ctx, spec)
	if err == nil && h.o.wrap != nil {
		b = h.o.wrap(b)
	}
	return b, res, err
}

// MoveWorkspace is the faked kind's move: the new box is a KindHost one,
// as Acquire's, and the old box's release report is the fake's.
func (h testHost) MoveWorkspace(ctx context.Context, from isolation.WorkspaceRef, spec isolation.Spec, opts isolation.MoveOptions) (isolation.Box, isolation.MoveReport, error) {
	if h.o.fake != "" && spec.Kind == h.o.fake {
		spec.Kind, spec.Policy = isolation.KindHost, nil
		spec.Env = testEnv
	}
	b, rep, err := h.LocalHost.MoveWorkspace(ctx, from, spec, opts)
	if b != nil && h.o.wrap != nil {
		b = h.o.wrap(b)
	}
	if rep.Released != nil {
		r := h.o.report(*rep.Released)
		rep.Released = &r
	}
	return b, rep, err
}

func (h testHost) Release(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error) {
	rep, err := h.LocalHost.Release(ctx, id, opts)
	if rep.Box != "" {
		rep = h.o.report(rep)
		if h.o.dirty {
			err = errors.Join(err, isolation.ErrDirty)
		}
	}
	return rep, err
}

// report is rep as the fake member reports it: dirty, or for a faked
// walled kind a clean report whose checks all ran (KindHost's run none).
func (o memberOpt) report(rep isolation.CleanupReport) isolation.CleanupReport {
	if o.fake != "" {
		rep.Clean, rep.NotChecked = true, nil
		rep.Reaped, rep.ScratchRemoved, rep.CgroupRemoved = true, true, true
	}
	if o.dirty {
		rep = dirtied(rep)
	}
	return rep
}

// startMember runs a member of o.pool against f's manager.
func (f *fixture) startMember(o memberOpt) *testMember {
	f.t.Helper()
	tm := &testMember{done: make(chan error, 1)}
	if o.key != nil {
		tm.key = *o.key
	} else {
		kp, err := securelink.GenerateKeypair()
		if err != nil {
			f.t.Fatal(err)
		}
		tm.key = kp
	}
	if o.slots == 0 {
		o.slots = 2
	}
	links := o.links
	if links == nil {
		links = []ManagerLink{{Addr: "pipe", Key: f.key.Public, HostAdmin: true}}
	}
	dial := o.dial
	if dial == nil {
		dial = f.dial
	}
	mem, err := NewMember(MemberConfig{Managers: links, Dial: dial, Key: tm.key, Pool: o.pool,
		Slots: o.slots, Declared: o.declared, Preempt: o.preempt, Ceiling: o.ceiling, Upgrade: o.upgrade, Version: o.version})
	if err != nil {
		f.t.Fatal(err)
	}
	tm.mem = mem
	self, err := os.Executable() // absolute: a box agent path must be
	if err != nil {
		f.t.Fatal(err)
	}
	h, err := isolation.NewLocalHost(isolation.LocalHostConfig{AgentPath: self, Authorizer: ManagerDecides,
		Declared: o.declared, Secrets: o.secrets, Taints: o.taints, Disk: o.disk, Policy: o.policy,
		// The member's scratch (and its reaper and disk floor) is the
		// test's, never the user's real cache dir.
		ScratchDir: f.t.TempDir(),
		OnEvent: func(ev isolation.Event) {
			tm.mu.Lock()
			tm.hostEv = append(tm.hostEv, ev)
			tm.mu.Unlock()
			if o.onEvent != nil {
				o.onEvent(ev)
			}
			if ev.Kind == "box.release" && ev.Cleanup != nil {
				rep := o.report(*ev.Cleanup)
				ev.Cleanup = &rep
			}
			mem.HostEvent(ev)
		}})
	if err != nil {
		f.t.Fatal(err)
	}
	tm.host = h
	var served isolation.Host = h
	if o.fake != "" || o.dirty || o.wrap != nil {
		served = testHost{LocalHost: h, o: o}
	}
	if o.served != nil {
		served = o.served(served)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tm.cancel = cancel
	go func() { tm.done <- mem.Run(ctx, served) }()
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-tm.done:
		case <-time.After(wait):
			f.t.Error("a member did not stop")
		}
		h.Close()
	})
	return tm
}

// enroll starts a member of pool paired as machine (through att) and
// waits for its enrollment.
func (f *fixture) enroll(att *keyed, machine string, o memberOpt) *testMember {
	f.t.Helper()
	kp, err := securelink.GenerateKeypair()
	if err != nil {
		f.t.Fatal(err)
	}
	att.add(kp.Public, machine)
	o.key = &kp
	_, from := f.ev.last()
	tm := f.startMember(o)
	f.ev.waitFor(f.t, from, "member.enroll", machine)
	f.mu.Lock()
	f.members[machine] = tm
	f.mu.Unlock()
	return tm
}

// last is the event count now, as waitFor's from.
func (e *events) last() (Event, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.list) == 0 {
		return Event{}, 0
	}
	return e.list[len(e.list)-1], len(e.list)
}

// recreate is a Static pool's recreate in these tests: the member's
// session ends and it dials in again, as a restarted container would.
func (f *fixture) recreate(ctx context.Context, member string) error {
	f.mu.Lock()
	tm := f.members[member]
	f.mu.Unlock()
	if tm == nil {
		return fmt.Errorf("no member %s", member)
	}
	tm.dropSession()
	return nil
}

// as is ctx acting as the non-owner id (an in-process call carrying a
// served link's identity).
func as(ctx context.Context, id string) context.Context {
	return isolation.WithIdentity(ctx, isolation.Identity{ID: id, Kind: isolation.SecureKey})
}

// testEnv is a box's base env: KindHost passes nothing else, not PATH.
var testEnv = []string{"PATH=/usr/bin:/bin"}

// hostSpec is a KindHost box with Labels.
func hostSpec(labels map[string]string) isolation.Spec {
	return isolation.Spec{Kind: isolation.KindHost, Labels: labels, Orphan: -1, Env: testEnv}
}

// run execs argv in sc and returns its exit code and stdout.
func run(t *testing.T, ctx context.Context, sc isolation.Scope, spec isolation.ExecSpec) (int, string) {
	t.Helper()
	var out strings.Builder
	spec.Stdout = &out
	p, err := sc.Exec(ctx, spec)
	if err != nil {
		t.Fatalf("exec %v: %v", spec.Argv, err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatalf("wait %v: %v", spec.Argv, err)
	}
	return st.Code, out.String()
}
