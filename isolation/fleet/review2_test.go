package fleet

// secreview-2's fleet findings (H4, H5, M5, M6, M7), each a PoC turned
// into the regression it guards: every test here fails with its fix
// reverted.

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
)

// pair is a handover's overlap on a Static pool "s": two Managers (old,
// the fixture's; new, succ) on one key and one Store, each member served
// to both.
type pair struct {
	f    *fixture
	succ *Manager
	ev2  *events
	att  *keyed
	ln2  *pipeListener
}

// newPair makes the pair; recreate, when set, is the pool's Static
// recreate (given the pair, so it can reach the fixture's members).
func newPair(t *testing.T, recreate func(p *pair, ctx context.Context, member string) error, mod func(*Config)) *pair {
	t.Helper()
	p := &pair{att: &keyed{}, ev2: newEvents(), ln2: newPipeListener()}
	var rf func(ctx context.Context, member string) error
	if recreate != nil {
		rf = func(ctx context.Context, member string) error { return recreate(p, ctx, member) }
	}
	p.f = newFixture(t, []Pool{{Name: "s", Provider: Static(rf), Attestor: p.att}}, func(c *Config) {
		c.Instance = "old"
		if mod != nil {
			mod(c)
		}
	})
	cfg := p.f.cfg
	cfg.Listen, cfg.Instance, cfg.Events = p.ln2, "new", p.ev2.add
	succ, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { succ.Close() })
	p.succ = succ
	return p
}

// enroll starts machine id with a host-admin link to each Manager and
// waits until both enrolled it.
func (p *pair) enroll(t *testing.T, id string, o memberOpt) *testMember {
	t.Helper()
	o.links = []ManagerLink{{Addr: "old", Key: p.f.key.Public, Name: "old", HostAdmin: true}, {Addr: "new", Key: p.f.key.Public, Name: "new", HostAdmin: true}}
	o.dial = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "new" {
			return p.ln2.dial(ctx)
		}
		return p.f.dial(ctx, addr)
	}
	_, from := p.ev2.last()
	tm := p.f.enroll(p.att, id, o)
	p.ev2.waitFor(t, from, "member.enroll", id)
	return tm
}

// waitReason is the first event (from index from) of kind about member
// whose Reason contains want.
func (e *events) waitReason(t *testing.T, from int, kind, member, want string) (Event, int) {
	t.Helper()
	for {
		ev, i := e.waitFor(t, from, kind, member)
		if strings.Contains(ev.Reason, want) {
			return ev, i
		}
		from = i + 1
	}
}

// has reports whether an event of kind about member is recorded.
func (e *events) has(kind, member string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list {
		if ev.Kind == kind && (member == "" || ev.Member == member) {
			return true
		}
	}
	return false
}

// firstOf waits for an event of kind about member on any of evs and
// returns which one has it, or -1 when none has within wait. It may run
// off the test's goroutine: it never fails the test itself.
func firstOf(evs []*events, kind, member string) int {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		chs := make([]chan struct{}, len(evs))
		for i, e := range evs {
			e.mu.Lock()
			chs[i] = e.ch
			e.mu.Unlock()
			if e.has(kind, member) {
				return i
			}
		}
		select {
		case <-chs[0]:
		case <-chs[1]:
		case <-deadline.C:
			return -1
		}
	}
}

// liveOn is the boxes member's host runs now, whoever acquired them.
func (p *pair) liveOn(t *testing.T, member string) int {
	p.f.mu.Lock()
	tm := p.f.members[member]
	p.f.mu.Unlock()
	bs, err := tm.host.List(ownerCtx(t), isolation.ListOptions{})
	if err != nil {
		t.Errorf("list %s: %v", member, err)
	}
	return len(bs)
}

// H4: a destroy box is never placed on a machine where another
// Manager's session holds a slot: the destroy after it would end that
// box with the machine. Only this Manager's own boxes (mb.used) were
// looked at.
func TestADestroyPlacementIsRefusedWhileAnotherManagersBoxRunsThere(t *testing.T) {
	p := newPair(t, func(p *pair, ctx context.Context, m string) error { return p.f.recreate(ctx, m) }, nil)
	p.enroll(t, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2})
	alice := as(t.Context(), "alice")
	_, from := p.f.ev.last()
	b2, _, err := p.succ.Acquire(alice, wipeSpec("member:s-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	p.f.ev.waitReason(t, from, "member.load", "s-1", "1 slots held")
	spec := wipeSpec("member:s-1")
	spec.After = isolation.AfterDestroy
	b1, _, err := p.f.m.Acquire(alice, spec)
	if err == nil {
		b1.Close()
		t.Fatalf("the old Manager placed a destroy box on s-1 while the successor's box %s runs there", b2.ID())
	}
	if !strings.Contains(err.Error(), "other managers' sessions: After destroy would end them") {
		t.Fatalf("refused for another reason: %v", err)
	}
}

// H4: a destroy box's end does not retire its machine while another
// Manager's box runs there: the retirement waits for the member.load that
// says it is gone, and only then recreates.
func TestARetireWaitsWhileAnotherManagersBoxRunsOnTheMachine(t *testing.T) {
	recreated := make(chan int, 4)
	p := newPair(t, func(p *pair, ctx context.Context, m string) error {
		recreated <- p.liveOn(t, m)
		return p.f.recreate(ctx, m)
	}, nil)
	p.enroll(t, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2})
	alice := as(t.Context(), "alice")
	spec := wipeSpec("member:s-1")
	spec.After = isolation.AfterDestroy
	b1, _, err := p.f.m.Acquire(alice, spec)
	if err != nil {
		t.Fatal(err)
	}
	b1.Close()
	_, from := p.f.ev.last()
	b2, _, err := p.succ.Acquire(alice, wipeSpec("member:s-1"))
	if err != nil {
		t.Fatal(err)
	}
	b2.Close()
	p.f.ev.waitReason(t, from, "member.load", "s-1", "1 slots held")
	if _, err := p.f.m.Release(alice, b1.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	mb := p.f.m.memberFor(t, "s-1")
	p.f.m.mu.Lock()
	started, retiring := mb.retireStarted, mb.retiring
	p.f.m.mu.Unlock()
	if started {
		t.Errorf("the old Manager started retiring s-1 while the successor's box %s runs there", b2.ID())
	}
	if !retiring {
		t.Errorf("s-1 is not retiring after its destroy box ended")
	}
	select {
	case n := <-recreated:
		t.Fatalf("s-1 was recreated with %d boxes on it while the successor's box ran", n)
	default:
	}
	releaseRacingTheRecreate(t, p.succ, alice, b2.ID())
	select {
	case n := <-recreated:
		if n != 0 {
			t.Errorf("s-1 was recreated with %d boxes on it", n)
		}
	case <-time.After(wait):
		t.Fatal("s-1 was never recreated once the successor's box was released")
	}
}

// H4: the retirement ends the machine on the MEMBER's word that its
// drain holds no box, not on the held hint, which trails another
// Manager's Acquire: here the retirement starts on held 0, and the
// successor places a box before its drain reaches the member (held back
// at the member's Ceiling).
func TestARetireWaitsForTheMembersDrainedNotAStaleHeldHint(t *testing.T) {
	recreated := make(chan int, 4)
	p := newPair(t, func(p *pair, ctx context.Context, m string) error {
		recreated <- p.liveOn(t, m)
		return p.f.recreate(ctx, m)
	}, nil)
	drainGate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(drainGate) }) }
	t.Cleanup(open)
	p.enroll(t, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2,
		ceiling: func(ctx context.Context, a isolation.Access) error {
			if a.Op == "host.drain" {
				select {
				case <-drainGate:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		}})
	alice := as(t.Context(), "alice")
	spec := wipeSpec("member:s-1")
	spec.After = isolation.AfterDestroy
	b1, _, err := p.f.m.Acquire(alice, spec)
	if err != nil {
		t.Fatal(err)
	}
	b1.Close()
	_, from := p.f.ev.last()
	if _, err := p.f.m.Release(alice, b1.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	p.f.ev.waitFor(t, from, "member.drain", "s-1") // the retirement started: nothing else ran there
	b2, _, err := p.succ.Acquire(alice, wipeSpec("member:s-1"))
	if err != nil {
		t.Fatal(err)
	}
	b2.Close()
	_, from = p.f.ev.last()
	open()
	// The drain makes the member say its load: the successor's box.
	p.f.ev.waitReason(t, from, "member.load", "s-1", "1 slots held")
	select {
	case n := <-recreated:
		t.Fatalf("s-1 was recreated with %d boxes on it while the successor's box ran", n)
	default:
	}
	releaseRacingTheRecreate(t, p.succ, alice, b2.ID())
	select {
	case n := <-recreated:
		if n != 0 {
			t.Errorf("s-1 was recreated with %d boxes on it while the successor's box ran", n)
		}
	case <-time.After(wait):
		t.Fatal("s-1 was never recreated once the successor's box was released")
	}
}

// releaseRacingTheRecreate releases id through m. The release empties
// the machine, so the old Manager recreates it at once, and that drops
// the member's sessions, maybe before this Release's reply is back: its
// link down is the box released, not a failure (the recreate's count of
// live boxes is what the test checks).
func releaseRacingTheRecreate(t *testing.T, m *Manager, ctx context.Context, id string) {
	t.Helper()
	var hu *mcpmgr.HostUnavailableError
	if _, err := m.Release(ctx, id, isolation.ReleaseOptions{Discard: true}); err != nil && !errors.As(err, &hu) {
		t.Fatal(err)
	}
}

// flakyTaintStore refuses every save of a record with a taint while fail.
type flakyTaintStore struct {
	*memStore
	fail atomic.Bool
}

func (s *flakyTaintStore) SaveMachine(ctx context.Context, r MachineRecord) error {
	if s.fail.Load() && len(r.Tainted) > 0 {
		return errors.New("store briefly unavailable")
	}
	return s.memStore.SaveMachine(ctx, r)
}

// dirtyUnsaved is s-1 with a dirty box's taint the Store refused.
func dirtyUnsaved(t *testing.T) (*fixture, *flakyTaintStore, *testMember, string) {
	t.Helper()
	var fs *flakyTaintStore
	f, att := staticFixture(t, func(c *Config) {
		fs = &flakyTaintStore{memStore: c.Store.(*memStore)}
		c.Store = fs
	})
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2, dirty: true})
	alice := as(t.Context(), "alice")
	b, _, err := f.m.Acquire(alice, wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	fs.fail.Store(true)
	_, from := f.ev.last()
	_, _ = f.m.Release(alice, b.ID(), isolation.ReleaseOptions{Discard: true})
	f.ev.waitReason(t, from, "member.taint", "s-1", "NOT saved yet")
	if _, _, err := f.m.Acquire(alice, wipeSpec("")); err == nil || !strings.Contains(err.Error(), "tainted by "+b.ID()) {
		t.Fatalf("the unsaved taint does not keep s-1 out of placement: %v", err)
	}
	return f, fs, tm, b.ID()
}

// H5: a taint whose save failed survives a Clear its caller is denied
// (which reloaded the record before it authorized, dropping the taint
// held only in that cache) and the member's reconnect (whose enroll
// reloads it too). A person still clears it.
func TestAnUnsavedTaintSurvivesADeniedClearAndAReconnect(t *testing.T) {
	f, _, tm, box := dirtyUnsaved(t)
	alice := as(t.Context(), "alice")
	if err := f.m.Clear(as(t.Context(), "bob"), "s-1"); !errors.Is(err, isolation.ErrDenied) {
		t.Fatalf("bob's Clear with no grant: %v", err)
	}
	if nb, _, err := f.m.Acquire(alice, wipeSpec("")); err == nil {
		nb.Close()
		t.Fatalf("after a denied Clear the dirty machine takes a box again (%s): the taint of %s is lost", nb.ID(), box)
	}
	_, from := f.ev.last()
	tm.dropSession()
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if nb, _, err := f.m.Acquire(alice, wipeSpec("")); err == nil {
		nb.Close()
		t.Fatalf("after the member reconnected the dirty machine takes a box again (%s): the taint of %s is lost", nb.ID(), box)
	}
	ts, err := f.m.Taints(ownerCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(taintIDs(ts), box) {
		t.Errorf("Taints does not list the unsaved taint %s: %v", box, ts)
	}
	if err := f.m.Clear(ownerCtx(t), "s-1"); err != nil {
		t.Fatalf("the owner's Clear: %v", err)
	}
	nb, _, err := f.m.Acquire(alice, wipeSpec(""))
	if err != nil {
		t.Fatalf("after the owner's Clear: %v", err)
	}
	nb.Close()
}

// H5: a taint whose save failed is saved once the Store takes it again,
// so the next Manager on the Store (a restart) keeps the machine out too.
func TestAnUnsavedTaintIsSavedOnceTheStoreTakesItAgain(t *testing.T) {
	f, fs, _, box := dirtyUnsaved(t)
	_, from := f.ev.last()
	fs.fail.Store(false)
	f.ev.waitFor(t, from, "member.taint-saved", "s-1")
	if rec := fs.get("s-1"); !strings.Contains(taintIDs(rec.Tainted), box) {
		t.Fatalf("the Store's record has no taint %s: %+v", box, rec.Tainted)
	}
	_, from = f.ev.last()
	m2 := f.restart("two")
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if nb, _, err := m2.Acquire(as(t.Context(), "alice"), wipeSpec("")); err == nil {
		nb.Close()
		t.Fatalf("a restarted Manager placed %s on the machine %s tainted", nb.ID(), box)
	}
}

// M5: a recreate that fails leaves the machine as it was, so its record
// keeps the tenants and history (it was reset before the recreate ran,
// and stayed reset), and the machine is tainted for a person: a restart
// does not place on it.
func TestAFailedRecreateKeepsTheTenantsAndTaintsTheMachine(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "s", Provider: Static(func(ctx context.Context, m string) error {
		return errors.New("compose down failed")
	}), Attestor: att}}, func(c *Config) { c.Instance = "one" })
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2})
	alice := as(t.Context(), "alice")
	spec := wipeSpec("")
	spec.After = isolation.AfterDestroy
	b, _, err := f.m.Acquire(alice, spec)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	if _, err := f.m.Release(alice, b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	f.ev.waitFor(t, from, "member.recreate", "s-1")
	f.ev.waitReason(t, from, "member.taint", "s-1", "its recreate failed")
	rec := f.store.get("s-1")
	if rec.History.Uses != 1 || len(rec.Tenants) != 1 || rec.Tenants[0].Owner != "alice" {
		t.Errorf("a recreate that failed reset the record: uses %d, tenants %+v", rec.History.Uses, rec.Tenants)
	}
	var tainted bool
	for _, tt := range rec.Tainted {
		if tt.Box == "s-1/"+recreateTaint && tt.Via == "recreate-failed" {
			tainted = true
		}
	}
	if !tainted {
		t.Errorf("a recreate that failed left no recreate-failed taint: %+v", rec.Tainted)
	}
	_, from = f.ev.last()
	m2 := f.restart("two")
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	for _, who := range []string{"bob", "alice"} {
		if nb, _, err := m2.Acquire(as(t.Context(), who), wipeSpec("")); err == nil {
			nb.Close()
			t.Errorf("%s's box %s was placed on the machine whose recreate failed", who, nb.ID())
		} else if !strings.Contains(err.Error(), "tainted by s-1/"+recreateTaint) {
			t.Errorf("%s refused for another reason: %v", who, err)
		}
	}
}

// M5: the reset after a recreate that succeeded never erases a tenant of
// a box placed on the recreated machine before the reset landed: the
// machine is tainted for the recreate, so no box is placed there until
// its record starts again.
func TestNoBoxIsPlacedOnAMachineBeingRecreated(t *testing.T) {
	att := &keyed{}
	var f *fixture
	during := make(chan error, 1)
	f = newFixture(t, []Pool{{Name: "s", Attestor: att, Provider: Static(func(ctx context.Context, m string) error {
		_, from := f.ev.last()
		if err := f.recreate(ctx, m); err != nil {
			return err
		}
		// The machine is back (it enrolls again) before the recreate
		// returns, and bob asks for a box there now.
		deadline := time.NewTimer(wait)
		defer deadline.Stop()
		for !f.ev.hasFrom(from, "member.enroll", m) {
			f.ev.mu.Lock()
			ch := f.ev.ch
			f.ev.mu.Unlock()
			select {
			case <-ch:
			case <-deadline.C:
				during <- errors.New("the recreated machine never enrolled")
				return nil
			}
		}
		nb, _, err := f.m.Acquire(as(context.Background(), "bob"), wipeSpec("member:"+m))
		if err == nil {
			nb.Close()
			during <- errors.New("bob's box " + nb.ID() + " was placed on the machine being recreated")
			return nil
		}
		during <- err
		return nil
	})}}, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2})
	alice := as(t.Context(), "alice")
	spec := wipeSpec("")
	spec.After = isolation.AfterDestroy
	b, _, err := f.m.Acquire(alice, spec)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	if _, err := f.m.Release(alice, b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	f.ev.waitFor(t, from, "member.recreate", "s-1")
	if err := <-during; err == nil || !strings.Contains(err.Error(), "tainted by s-1/"+recreateTaint) {
		t.Fatalf("bob's Acquire during the recreate: %v", err)
	}
	rec := f.store.get("s-1")
	if rec.History.Uses != 0 || len(rec.Tenants) != 0 || len(rec.Tainted) != 0 {
		t.Fatalf("after the recreate the record did not start again: %+v", rec)
	}
	nb, _, err := f.m.Acquire(as(t.Context(), "bob"), wipeSpec("member:s-1"))
	if err != nil {
		t.Fatalf("bob's box after the recreate: %v", err)
	}
	nb.Close()
}

// hasFrom reports whether an event of kind about member is recorded at
// index from or after.
func (e *events) hasFrom(from int, kind, member string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := from; i < len(e.list); i++ {
		if ev := e.list[i]; ev.Kind == kind && (member == "" || ev.Member == member) {
			return true
		}
	}
	return false
}

// gatedAcquire holds every Acquire at the member's host until release,
// saying so on arrived.
type gatedAcquire struct {
	isolation.Host
	arrived chan struct{}
	release chan struct{}
}

func (h gatedAcquire) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	h.arrived <- struct{}{}
	select {
	case <-h.release:
	case <-ctx.Done():
		return nil, isolation.Resolution{}, ctx.Err()
	}
	return h.Host.Acquire(ctx, spec)
}

type acquireResult struct {
	b   isolation.Box
	err error
}

// M6: two Managers placing on a 1-slot member at once never both start a
// box there: the member refuses past its Slots, counting the Acquire
// still starting, and the Manager it refused places the box elsewhere.
// Slots across Managers were only member.load's hint, which trails.
func TestTwoManagersNeverOverfillAOneSlotMember(t *testing.T) {
	p := newPair(t, nil, nil)
	gate := gatedAcquire{arrived: make(chan struct{}, 4), release: make(chan struct{})}
	var once sync.Once
	open := func() { once.Do(func() { close(gate.release) }) }
	t.Cleanup(open)
	p.enroll(t, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 1,
		served: func(h isolation.Host) isolation.Host { g := gate; g.Host = h; return g }})
	p.enroll(t, "s-2", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 1})
	alice := as(t.Context(), "alice")
	resA, resB := make(chan acquireResult, 1), make(chan acquireResult, 1)
	go func() {
		b, _, err := p.f.m.Acquire(alice, wipeSpec("member:s-1"))
		resA <- acquireResult{b, err}
	}()
	select {
	case <-gate.arrived:
	case <-time.After(wait):
		t.Fatal("the old Manager's Acquire never reached s-1")
	}
	// The successor's hint says s-1 is free (the first box is still
	// starting, so no member.load told it), and s-1 is first in its order.
	go func() {
		b, _, err := p.succ.Acquire(alice, wipeSpec(""))
		resB <- acquireResult{b, err}
	}()
	var b acquireResult
	gotB := false
	select {
	case <-gate.arrived:
		t.Error("a second Acquire reached the 1-slot member s-1's host while the first was starting there")
	case b = <-resB:
		gotB = true
	case <-time.After(wait):
		t.Fatal("the successor's Acquire neither reached s-1 nor returned")
	}
	open()
	a := <-resA
	if !gotB {
		b = <-resB
	}
	for _, r := range []acquireResult{a, b} {
		if r.b != nil {
			defer r.b.Close()
		}
	}
	if a.err != nil {
		t.Fatalf("the old Manager's box on s-1: %v", a.err)
	}
	if b.err != nil {
		t.Fatalf("the successor's box was not placed elsewhere: %v", b.err)
	}
	if !strings.HasPrefix(b.b.ID(), "s-2/") {
		t.Errorf("the successor's box is %s, want one on s-2", b.b.ID())
	}
	if n := p.liveOn(t, "s-1"); n > 1 {
		t.Errorf("the 1-slot member s-1 runs %d boxes", n)
	}
}

// M7: two new sessions claiming one Instance while its old session is
// silent never both adopt its boxes. welcome looked for the old session,
// unlocked, pinged it and only then took the claim: both claimants pinged
// the silent one, both found it dead, both became live owners. The claim
// is recorded before the ping now, and the second is refused meanwhile.
func TestTwoNewSessionsClaimingOneSilentInstanceAdoptItsBoxesOnce(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "dup" })
	mk := func() (*Manager, *pipeListener, *events) {
		cfg := f.cfg
		ln := newPipeListener()
		ev := newEvents()
		cfg.Listen, cfg.Events = ln, ev.add
		m, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		return m, ln, ev
	}
	m1, ln1, ev1 := mk()
	m2, ln2, ev2 := mk()
	gate := make(chan struct{})
	o := memberOpt{pool: "s", fake: isolation.KindLandlock}
	o.links = []ManagerLink{
		{Addr: "a", Key: f.key.Public, Name: "a", HostAdmin: true},
		{Addr: "b", Key: f.key.Public, Name: "b", HostAdmin: true},
		{Addr: "c", Key: f.key.Public, Name: "c", HostAdmin: true},
	}
	o.dial = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "a" {
			return f.dial(ctx, addr)
		}
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if addr == "b" {
			return ln1.dial(ctx)
		}
		return ln2.dial(ctx)
	}
	tm := f.enroll(att, "s-1", o)
	b, _, err := f.m.Acquire(as(t.Context(), "alice"), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	tm.mem.mu.Lock()
	orig := tm.mem.sessions[0]
	tm.mem.mu.Unlock()
	// The first session goes silent: a claimant's ping of it waits here,
	// then finds it dead.
	pings := make(chan struct{}, 4)
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	hook := func(s *msession) (bool, bool) {
		if s != orig {
			return false, false
		}
		pings <- struct{}{}
		<-release
		return false, true
	}
	tm.mem.claimPing.Store(&hook)
	close(gate) // two more processes with Instance "dup" arrive at once
	select {
	case <-pings:
	case <-time.After(wait):
		t.Fatal("no claimant pinged the silent session")
	}
	refused := make(chan int, 1)
	go func() { refused <- firstOf([]*events{ev1, ev2}, "member.refuse", "s-1") }()
	select {
	case <-pings:
		t.Error("a second claimant pinged the silent session while the first's claim was pending")
	case i := <-refused:
		if i < 0 {
			t.Fatal("the second claimant was neither refused nor pinging")
		}
	case <-time.After(wait):
		t.Fatal("the second claimant was neither refused nor pinging")
	}
	once.Do(func() { close(release) })
	won := firstOf([]*events{ev1, ev2}, "member.enroll", "s-1")
	if won < 0 {
		t.Fatal("neither claimant enrolled s-1")
	}
	evs, ms := []*events{ev1, ev2}, []*Manager{m1, m2}
	lost := 1 - won
	if evs[lost].has("member.enroll", "s-1") {
		t.Errorf("both Managers enrolled s-1 as instance dup")
	}
	if l, _ := ms[won].List(ownerCtx(t), isolation.ListOptions{}); len(l) != 1 {
		t.Errorf("the winner lists %d boxes, want the adopted %s", len(l), b.ID())
	}
	if l, _ := ms[lost].List(ownerCtx(t), isolation.ListOptions{}); len(l) != 0 {
		t.Errorf("the refused claimant lists %d boxes: it adopted %s too", len(l), b.ID())
	}
}
