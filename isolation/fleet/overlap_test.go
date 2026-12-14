package fleet

// aw4's review of 844612b: the handover overlap (N1, N2, the non-admin
// handover), the lost box's unknown end (N3), the slots a crashed
// instance's boxes still hold (a). Each test fails with its fix reverted.

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// twoOnOneStore is a daemon handover's overlap: two Managers on ONE key
// and ONE Store, both serving the same member at once (it dials each on
// its own link), each placing boxes.
func twoOnOneStore(t *testing.T, o memberOpt) (*fixture, *Manager, *events, *testMember) {
	t.Helper()
	f, att := staticFixture(t, func(c *Config) { c.Instance = "old" })
	ev2 := newEvents()
	cfg := f.cfg
	ln2 := newPipeListener()
	cfg.Listen, cfg.Instance, cfg.Events = ln2, "new", ev2.add
	succ, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { succ.Close() })
	admin := !o.nonAdmin
	o.links = []ManagerLink{{Addr: "old", Key: f.key.Public, Name: "old", HostAdmin: admin}, {Addr: "new", Key: f.key.Public, Name: "new", HostAdmin: admin}}
	o.dial = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "new" {
			return ln2.dial(ctx)
		}
		return f.dial(ctx, addr)
	}
	tm := f.enroll(att, "s-1", o)
	ev2.waitFor(t, 0, "member.enroll", "s-1")
	return f, succ, ev2, tm
}

// N1: two Managers on one Store, overlapping, each place a box and each
// taint the member. Every use, tenant and taint survives in the Store:
// each change is a merge saved by compare-and-swap, where a whole record
// saved from each Manager's memory lost the other's (and a lost taint is a
// machine back in placement that should not be).
func TestTwoManagersOnOneStoreKeepEachOthersUsesTenantsAndTaints(t *testing.T) {
	f, succ, _, _ := twoOnOneStore(t, memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2, dirty: true})
	old := f.m
	alice := as(t.Context(), "alice")
	s1, s2 := wipeSpec(""), wipeSpec("")
	s1.Labels, s2.Labels = map[string]string{"p": "1"}, map[string]string{"p": "2"}
	b1, _, err := old.Acquire(alice, s1)
	if err != nil {
		t.Fatal(err)
	}
	b1.Close()
	b2, _, err := succ.Acquire(alice, s2) // its record is the one it read at enroll
	if err != nil {
		t.Fatal(err)
	}
	b2.Close()
	if _, err := old.Release(alice, b1.ID(), isolation.ReleaseOptions{Discard: true}); !errors.Is(err, isolation.ErrDirty) {
		t.Fatalf("old's release: %v", err)
	}
	if _, err := succ.Release(alice, b2.ID(), isolation.ReleaseOptions{Discard: true}); !errors.Is(err, isolation.ErrDirty) {
		t.Fatalf("new's release: %v", err)
	}
	rec := f.store.get("s-1")
	if rec.History.Uses != 2 || len(rec.Tenants) != 2 {
		t.Errorf("uses %d, tenants %+v: want both Managers' (2 and 2)", rec.History.Uses, rec.Tenants)
	}
	var boxes []string
	for _, x := range rec.Tainted {
		boxes = append(boxes, x.Box)
	}
	slices.Sort(boxes)
	want := []string{b1.ID(), b2.ID()}
	slices.Sort(want)
	if !slices.Equal(boxes, want) {
		t.Errorf("taints in the Store %v, want both %v", boxes, want)
	}
	// A third Manager that starts from the Store refuses the machine.
	m3 := f.restart("third")
	_, from := f.ev.last()
	_ = m3
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if _, _, err := f.manager().Acquire(alice, wipeSpec("member:s-1")); err == nil || !strings.Contains(err.Error(), "tainted") {
		t.Errorf("a restarted Manager placed on the machine both taints are on: %v", err)
	}
}

// N1, the placement half: a Manager whose cached record is stale (the
// other Manager tainted the machine after it last read it) does not place
// there: the use's compare-and-swap conflicts, the record is read again,
// and the placement is decided on it.
func TestAStaleRecordIsDecidedAgainNotPlacedOn(t *testing.T) {
	f, succ, _, _ := twoOnOneStore(t, memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2, dirty: true})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}) // tainted, in the Store
	_, _, err = succ.Acquire(t.Context(), wipeSpec(""))
	if err == nil || !strings.Contains(err.Error(), "tainted by "+b.ID()) {
		t.Fatalf("the Manager with a stale record placed on a tainted machine: %v", err)
	}
}

// N2: a member's taints are scoped to the manager LINK (its key's
// identity, persisted with the taint as Taint.Via), not to one manager
// instance in the member's memory. After a member restart with a
// persisted TaintStore, a non-admin manager still reads and clears its own
// box's taint (the host refuses every box until someone does), and still
// does not see another link's.
func TestANonAdminManagerSeesAndClearsItsOwnTaintAfterAMemberRestart(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "after-restart" })
	link := securelink.KeyID(f.key.Public)
	store := &memTaints{ts: []isolation.Taint{
		{Box: "box-mine", Owner: "alice", Via: link, Report: isolation.CleanupReport{Box: "box-mine", Left: isolation.LeftCounts{Processes: 1}}},
		{Box: "box-other", Owner: "bob", Via: "another-link", Report: isolation.CleanupReport{Box: "box-other", Left: isolation.LeftCounts{Processes: 1}}},
	}}
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", taints: store, links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	ts, err := f.m.Taints(ownerCtx(t))
	if err != nil || len(ts) != 1 || ts[0].Box != "s-1/box-mine" {
		t.Fatalf("the non-admin manager's taints: %+v %v, want only s-1/box-mine", ts, err)
	}
	if _, _, err := f.m.Acquire(t.Context(), hostSpec(nil)); err == nil || !strings.Contains(err.Error(), "tainted by s-1/box-mine") {
		t.Errorf("placed on a member tainted by this link's box: %v", err)
	}
	if err := f.m.ClearTaint(ownerCtx(t), "s-1/box-other"); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the non-admin manager cleared another link's taint: %v", err)
	}
	if err := f.m.ClearTaint(ownerCtx(t), "s-1/box-mine"); err != nil {
		t.Fatalf("the non-admin manager's clear of its own taint: %v", err)
	}
	left, _ := tm.host.Taints(t.Context())
	if len(left) != 1 || left[0].Box != "box-other" {
		t.Errorf("the member's taints after the clear: %+v, want box-other only", left)
	}
}

// N2 across a handover: the old instance's box left a taint at the
// member; the successor (the same key, another instance, no host admin)
// reads and clears it. It is the link's, not the instance's.
func TestASuccessorOnTheSameKeyClearsTheOldInstancesTaint(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "old" })
	link := securelink.KeyID(f.key.Public)
	store := &memTaints{}
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, taints: store, links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	// The box's end left something on the machine: the member's host taints
	// itself (as a dirty release does), with the box's link.
	if err := store.Save(t.Context(), []isolation.Taint{{Box: inner(t, b.ID()), Via: link}}); err != nil {
		t.Fatal(err)
	}
	ev2 := newEvents()
	cfg := f.cfg
	ln2 := newPipeListener()
	cfg.Listen, cfg.Instance, cfg.Events = ln2, "new", ev2.add
	succ, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer succ.Close()
	// The member restarts (its host reloads the TaintStore), now on the
	// successor's address.
	f.dialMu.Lock()
	f.ln = ln2
	f.dialMu.Unlock()
	tm.cancel()
	stopped := <-tm.done
	tm.done <- stopped // for its cleanup's wait
	tm2 := f.startMember(memberOpt{pool: "s", key: &tm.key, fake: isolation.KindLandlock, taints: store, links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	ev2.waitFor(t, 0, "member.enroll", "s-1")
	if ts, _ := succ.Taints(ownerCtx(t)); len(ts) != 1 || ts[0].Box != b.ID() {
		t.Fatalf("the successor's taints: %+v, want the old instance's %s", ts, b.ID())
	}
	if err := succ.ClearTaint(ownerCtx(t), b.ID()); err != nil {
		t.Fatalf("the successor's clear: %v", err)
	}
	if left, _ := tm2.host.Taints(t.Context()); len(left) != 0 {
		t.Errorf("the member's taint after the successor cleared it: %+v", left)
	}
}

// (a) A crashed instance's boxes still hold their slots at the member
// until they are reaped or adopted: the successor of a 1-slot member is
// told Held 1 and places nothing there, where counting only live
// sessions' boxes let it run a second box on one slot.
func TestACrashedInstancesBoxStillHoldsItsSlot(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "old" })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 1})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec("")) // Orphan -1: it runs until released
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	m2 := f.restart("new") // a crash: no bye, the box stays
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if _, _, err := m2.Acquire(t.Context(), wipeSpec("member:s-1")); err == nil || !strings.Contains(err.Error(), "held by its other managers' sessions") {
		t.Fatalf("a successor placed on a 1-slot member the crashed instance's box still runs on: %v", err)
	}
	// The box is reaped (the orphan bound, here a person): the slot is back.
	_, from = f.ev.last()
	if _, err := tm.host.Release(ownerCtx(t), inner(t, b.ID()), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	for {
		ev, i := f.ev.waitFor(t, from, "member.load", "s-1")
		from = i + 1
		if strings.HasPrefix(ev.Reason, "0 ") {
			break
		}
	}
	nb, _, err := m2.Acquire(t.Context(), wipeSpec("member:s-1"))
	if err != nil {
		t.Fatalf("the slot after the reap: %v", err)
	}
	nb.Close()
}

// (a) A handover with NO host admin (both handover tests before used
// HostAdmin): the member serves both instances on one non-admin key, the
// old exec completes, each Manager sees only its own boxes, the old box's
// slot counts against the successor, neither may destroy the machine, and
// the old one's drain is its own session's.
func TestANonAdminHandoverKeepsEachInstanceToItsOwn(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "old" })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2, links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	old := f.m
	ba, _, err := old.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer ba.Close()
	stdin, done := catExec(t, ba)
	ev2 := newEvents()
	cfg := f.cfg
	ln2 := newPipeListener()
	cfg.Listen, cfg.Instance, cfg.Events = ln2, "new", ev2.add
	succ, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer succ.Close()
	f.dialMu.Lock()
	f.ln = ln2
	f.dialMu.Unlock()
	if err := old.Handover(t.Context()); err != nil {
		t.Fatal(err)
	}
	ev2.waitFor(t, 0, "member.enroll", "s-1")
	waitSessions(t, tm, "old", "new")
	stdin.Write([]byte("across\n"))
	stdin.Close()
	if got := recv(t, done, "the old exec"); got != "across\n" {
		t.Errorf("the old exec across a non-admin handover: %q", got)
	}
	ms, _ := succ.Members(t.Context())
	if len(ms) != 1 || ms[0].Held != 1 || ms[0].Free != 1 || ms[0].HostAdmin {
		t.Errorf("the successor's view: %+v", ms)
	}
	d := wipeSpec("")
	d.After = isolation.AfterDestroy
	if _, _, err := succ.Acquire(t.Context(), d); err == nil || !strings.Contains(err.Error(), "host admin") {
		t.Errorf("a non-admin successor placed a destroy box: %v", err)
	}
	bn, _, err := succ.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer bn.Close()
	octx := own(t.Context())
	ro, rn := old.memberFor(t, "s-1").rh, succ.memberFor(t, "s-1").rh
	if _, err := ro.Open(octx, inner(t, bn.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the old instance opened the successor's box: %v", err)
	}
	if _, err := rn.Release(octx, inner(t, ba.ID()), isolation.ReleaseOptions{Discard: true}); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the successor released the old instance's box: %v", err)
	}
	if err := old.Drain(t.Context(), "s-1"); err != nil {
		t.Fatal(err)
	}
	if tm.draining() {
		t.Error("a non-admin's drain drained the whole member")
	}
	if code, _ := run(t, t.Context(), bn, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Errorf("the successor's box after the old one drained: %d", code)
	}
}

// (b) The host-wide acts are refused to a non-admin link AT THE MEMBER,
// whatever its manager asks: the root box and Reprobe.
func TestANonAdminLinkIsRefusedRootAndReprobeAtTheMember(t *testing.T) {
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s", links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	rh := f.m.memberFor(t, "s-1").rh
	if b, err := rh.Root(own(t.Context())); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "host admin") {
		if b != nil {
			b.Close()
		}
		t.Errorf("a non-admin link's Root at the member: %v", err)
	}
	if ps, err := rh.Reprobe(own(t.Context())); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "host admin") {
		t.Errorf("a non-admin link's Reprobe at the member: %+v %v", ps, err)
	}
}

// N4: Reprobe asks the member's Ceiling (as host.reprobe, with Via), even
// for its host admin.
func TestTheCeilingIsAskedOnReprobe(t *testing.T) {
	f, att := staticFixture(t, nil)
	var asked []isolation.Access
	ceiling := func(_ context.Context, a isolation.Access) error {
		if a.Op == "host.reprobe" {
			asked = append(asked, a)
			return errors.New("no reprobe here")
		}
		return nil
	}
	f.enroll(att, "s-1", memberOpt{pool: "s", ceiling: ceiling})
	if _, err := f.m.memberFor(t, "s-1").rh.Reprobe(own(t.Context())); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "no reprobe here") {
		t.Errorf("Reprobe past the Ceiling: %v", err)
	}
	if len(asked) != 1 || asked[0].Via.ID == "" {
		t.Errorf("the Ceiling's asks: %+v", asked)
	}
}

// noEvent checks that no event of kind (about member; "" any) came from
// index from: called only after a later event the same act produces.
func noEvent(t *testing.T, e *events, from int, kind, member string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list[from:] {
		if ev.Kind == kind && (member == "" || ev.Member == member) {
			t.Errorf("an unwanted %s: %+v", kind, ev)
		}
	}
}

// restartMember stops tm (as a member process exits) and starts it again
// with the same key: a new host (its boxes gone) over o's TaintStore.
func (f *fixture) restartMember(tm *testMember, o memberOpt) *testMember {
	f.t.Helper()
	tm.cancel()
	stopped := <-tm.done
	tm.done <- stopped // for its cleanup's wait
	o.key = &tm.key
	return f.startMember(o)
}

// N3: a member restart that loses its boxes ends each as UNKNOWN (no
// report ever came): box.unknown for a person, the slot back, and no
// taint, where the empty report under After wipe tainted the static host
// at every such restart.
func TestABoxAMemberRestartLostEndsUnknownWithoutATaint(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval = 5 * time.Millisecond })
	o := memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 1}
	tm := f.enroll(att, "s-1", o)
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	f.restartMember(tm, o)
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	ev, _ := f.ev.waitFor(t, from, "box.unknown", "s-1")
	if ev.Box != b.ID() {
		t.Errorf("box.unknown for %s, want %s", ev.Box, b.ID())
	}
	noEvent(t, f.ev, from, "member.taint", "s-1")
	nb, _, err := f.m.Acquire(t.Context(), wipeSpec("member:s-1"))
	if err != nil {
		t.Fatalf("the member after a restart lost its box: %v", err)
	}
	nb.Close()
}

// N3: a box ended as unknown because its member stayed away past
// LostAfter gets its REAL final report when the member is back (here the
// member's queued member.box-ended, a dirty one): the report is applied
// then (box.report), and it taints the member as it would have at the end.
func TestALostBoxsLateReportIsAppliedWhenItsMemberIsBack(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval, c.LostAfter = 5*time.Millisecond, 20*time.Millisecond })
	released := make(chan struct{})
	unknown := make(chan struct{})
	var once sync.Once
	var amu sync.Mutex
	away := false
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, dirty: true, onEvent: func(ev isolation.Event) {
		if ev.Kind == "box.release" {
			once.Do(func() { close(released) })
		}
	}, dial: func(ctx context.Context, a string) (net.Conn, error) {
		amu.Lock()
		w := away
		amu.Unlock()
		if w { // back only once the box ended there AND the Manager gave it up
			for _, c := range []chan struct{}{released, unknown} {
				select {
				case <-c:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		return f.dial(ctx, a)
	}})
	spec := wipeSpec("")
	spec.Orphan = time.Millisecond // ends at the member once its link drops
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, from := f.ev.last()
	amu.Lock()
	away = true
	amu.Unlock()
	tm.dropSession()
	ev, _ := f.ev.waitFor(t, from, "box.unknown", "s-1")
	if ev.Box != b.ID() || !strings.HasPrefix(ev.Reason, "lost") {
		t.Errorf("box.unknown %+v", ev)
	}
	close(unknown)
	ev, _ = f.ev.waitFor(t, from, "box.report", "s-1")
	if ev.Box != b.ID() {
		t.Errorf("box.report for %s, want %s", ev.Box, b.ID())
	}
	if ev, _ := f.ev.waitFor(t, from, "member.taint", "s-1"); ev.Box != b.ID() {
		t.Errorf("member.taint %+v, want %s's late dirty report", ev, b.ID())
	}
	if _, _, err := f.m.Acquire(t.Context(), wipeSpec("member:s-1")); err == nil || !strings.Contains(err.Error(), "tainted by "+b.ID()) {
		t.Errorf("placed on a member whose lost box's late report was dirty: %v", err)
	}
}

// N3: when the member that comes back has no queue (it restarted), the
// Manager ASKS it (member.box-report) for each box it ended as unknown;
// the member answers from the taint the box's end left in its persisted
// TaintStore, and that report is applied.
func TestTheManagerAsksABackMemberForALostBoxsReport(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval, c.LostAfter = 5*time.Millisecond, 20*time.Millisecond })
	store := &memTaints{}
	o := memberOpt{pool: "s", fake: isolation.KindLandlock, taints: store}
	tm := f.enroll(att, "s-1", o)
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	tm.cancel() // the member process dies; the Manager gives the box up
	f.ev.waitFor(t, from, "box.unknown", "s-1")
	// What its end left, as the member's host persisted it before dying.
	dirty := dirtied(isolation.CleanupReport{Box: inner(t, b.ID())})
	if err := store.Save(t.Context(), []isolation.Taint{{Box: inner(t, b.ID()), Via: securelink.KeyID(f.key.Public), Report: dirty}}); err != nil {
		t.Fatal(err)
	}
	f.restartMember(tm, o)
	ev, _ := f.ev.waitFor(t, from, "box.report", "s-1")
	if ev.Box != b.ID() {
		t.Errorf("box.report for %s, want %s", ev.Box, b.ID())
	}
}

// N3: a box a connected member no longer runs (twice at the sweep) is
// asked for before it is ended: the member's answer (its persisted taint
// after a restart) ends it with its real report, not as unknown.
func TestAMissingBoxIsAskedForBeforeItEndsUnknown(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval = 5 * time.Millisecond })
	store := &memTaints{}
	o := memberOpt{pool: "s", fake: isolation.KindLandlock, taints: store}
	tm := f.enroll(att, "s-1", o)
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	if err := store.Save(t.Context(), []isolation.Taint{{Box: inner(t, b.ID()), Via: securelink.KeyID(f.key.Public), Report: dirtied(isolation.CleanupReport{Box: inner(t, b.ID())})}}); err != nil {
		t.Fatal(err)
	}
	f.restartMember(tm, o)
	ev, _ := f.ev.waitFor(t, from, "box.release", "s-1")
	if ev.Box != b.ID() || !strings.Contains(ev.Reason, "asked") {
		t.Errorf("box.release %+v, want %s ended with its asked-for report", ev, b.ID())
	}
	noEvent(t, f.ev, from, "box.unknown", "s-1")
}

// N2, a live box's taint (its resources' cleanup failed while it runs) is
// the LINK's too: on one non-admin key, the handover's successor reads the
// old instance's, where the scope was the instance.
func TestALiveBoxsTaintIsItsLinksAcrossInstances(t *testing.T) {
	var hostTaints []isolation.Taint
	var tmu sync.Mutex
	f, succ, _, _ := twoOnOneStore(t, memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2, nonAdmin: true,
		served: func(h isolation.Host) isolation.Host {
			return hookHost{Host: h, taints: func() []isolation.Taint {
				tmu.Lock()
				defer tmu.Unlock()
				return slices.Clone(hostTaints)
			}}
		}})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	tmu.Lock()
	hostTaints = []isolation.Taint{{Box: inner(t, b.ID())}} // no Via: only the live box names its link
	tmu.Unlock()
	if ts, _ := succ.memberFor(t, "s-1").rh.Taints(own(t.Context())); len(ts) != 1 || ts[0].Box != inner(t, b.ID()) {
		t.Errorf("the successor on the same key reads %+v, want the old instance's live box's taint", ts)
	}
}

// (c) The Ceiling never decides on the manager's word: on a Host call and
// on a box handle's call alike it gets Who and Link zeroed, and the
// forwarded caller only as Access.Claimed, beside Via (the link the
// member proved).
func TestTheCeilingGetsTheForwardedCallerOnlyAsAClaim(t *testing.T) {
	f, att := staticFixture(t, nil)
	var mu sync.Mutex
	var seen []isolation.Access
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, ceiling: func(_ context.Context, a isolation.Access) error {
		mu.Lock()
		seen = append(seen, a)
		mu.Unlock()
		return nil
	}})
	alice := as(t.Context(), "alice")
	b, _, err := f.m.Acquire(alice, wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if code, _ := run(t, alice, b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("exec: %d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	ops := map[string]bool{}
	for _, a := range seen {
		if a.Who != (isolation.Identity{}) || a.Link != (isolation.Identity{}) {
			t.Errorf("%s reached the Ceiling with Who %+v, Link %+v: the manager's claim as if proved", a.Op, a.Who, a.Link)
		}
		if a.Via.ID == "" {
			t.Errorf("%s reached the Ceiling with no Via", a.Op)
		}
		if a.Op == isolation.OpAcquire || a.Op == "exec.start" {
			ops[a.Op] = true
			if a.Claimed == nil || a.Claimed.Who.ID != "alice" {
				t.Errorf("%s: Claimed %+v, want alice", a.Op, a.Claimed)
			}
		}
	}
	if !ops[isolation.OpAcquire] || !ops["exec.start"] {
		t.Errorf("the Ceiling was not asked about both the acquire and the exec: %v", ops)
	}
}
