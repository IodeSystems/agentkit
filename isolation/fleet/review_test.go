package fleet

// aw4's review of the fleet (H) and dun's four additions: several managers
// on one member, handover, liveness, the canceled Acquire, gated taints,
// the Ceiling, Root on a SingleOwner pool, and the two race-run flakes'
// causes, each made deterministic.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
	"github.com/iodesystems/agentkit/securelink"
)

// hookHost is a member's served host with test faults on some calls.
type hookHost struct {
	isolation.Host
	acquire func(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error)
	health  func(ctx context.Context) (isolation.Health, error)
	release func(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error)
	// taints, when set, is the host's taints (cleared ones are told to
	// cleared).
	taints  func() []isolation.Taint
	cleared func(box string)
}

func (h hookHost) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	if h.acquire != nil {
		return h.acquire(ctx, spec)
	}
	return h.Host.Acquire(ctx, spec)
}

func (h hookHost) Health(ctx context.Context) (isolation.Health, error) {
	if h.health != nil {
		return h.health(ctx)
	}
	return h.Host.Health(ctx)
}

func (h hookHost) Release(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error) {
	if h.release != nil {
		return h.release(ctx, id, opts)
	}
	return h.Host.Release(ctx, id, opts)
}

func (h hookHost) Taints(ctx context.Context) ([]isolation.Taint, error) {
	if h.taints != nil {
		return h.taints(), nil
	}
	if t, ok := h.Host.(taints); ok {
		return t.Taints(ctx)
	}
	return nil, nil
}

func (h hookHost) ClearTaint(ctx context.Context, box string) error {
	if h.cleared != nil {
		h.cleared(box)
		return nil
	}
	if t, ok := h.Host.(taints); ok {
		return t.ClearTaint(ctx, box)
	}
	return isolation.ErrNotFound
}

// wipeSpec is a box the member keeps its slot for after (a faked walled
// kind, wipe), with no orphan timer.
func wipeSpec(target string) isolation.Spec {
	return isolation.Spec{Kind: isolation.KindLandlock, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Target: target, Orphan: -1}
}

func staticFixture(t *testing.T, mod func(*Config)) (*fixture, *keyed) {
	att := &keyed{}
	return newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, mod), att
}

// memberOf is the Manager's live member id (its link), for the tests that
// call the member's ServeHost directly, as a Manager would.
func (m *Manager) memberFor(t *testing.T, id string) *member {
	t.Helper()
	mb := m.member(id)
	if mb == nil {
		t.Fatalf("no member %s on this manager", id)
	}
	return mb
}

// inner is a Manager box id's member-side id.
func inner(t *testing.T, id string) string {
	_, in, ok := splitID(id)
	if !ok {
		t.Fatalf("not a fleet box id: %s", id)
	}
	return in
}

// catExec starts `cat` on b with a stdin the test writes, and returns the
// writer and a channel with its exit and output.
func catExec(t *testing.T, b isolation.Scope) (*io.PipeWriter, chan string) {
	t.Helper()
	pr, pw := io.Pipe()
	var out strings.Builder
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: []string{"cat"}, Stdin: pr, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		st, err := p.Wait()
		if err != nil {
			done <- "error: " + err.Error()
			return
		}
		if st.Code != 0 {
			done <- fmt.Sprintf("exit %d", st.Code)
			return
		}
		done <- out.String()
	}()
	return pw, done
}

// waitSessions waits until the member's sessions are want (instances,
// oldest first).
func waitSessions(t *testing.T, tm *testMember, want ...string) {
	t.Helper()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		tm.mem.mu.Lock()
		ch := tm.mem.ready
		tm.mem.mu.Unlock()
		if got := tm.sessions(); slices.Equal(got, want) {
			return
		}
		select {
		case <-ch:
		case <-deadline.C:
			t.Fatalf("member sessions %v, want %v", tm.sessions(), want)
		}
	}
}

func recv[T any](t *testing.T, c chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(wait):
		t.Fatalf("no %s", what)
	}
	var zero T
	return zero
}

// A transport that drops under a session resumes it (securelink): the
// box handle and the link above it never notice, the member is not
// dropped or re-enrolled, and the box execs again.
func TestATransportDropResumesUnderTheLinkWithoutADrop(t *testing.T) {
	f, att := staticFixture(t, nil)
	var mu sync.Mutex
	var conns []net.Conn
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, dial: func(ctx context.Context, a string) (net.Conn, error) {
		c, err := f.dial(ctx, a)
		if err == nil {
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
		return c, err
	}})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_, from := f.ev.last()
	mu.Lock()
	first := conns[len(conns)-1]
	mu.Unlock()
	first.Close() // the transport, not the session
	if code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("exec after the transport dropped: %d", code)
	}
	mu.Lock()
	n := len(conns)
	mu.Unlock()
	if n < 2 {
		t.Errorf("no redial happened (%d dials): the exec did not cross a resumed transport", n)
	}
	if c := f.ev.count("member.drop"); c != 0 {
		t.Errorf("a resumed transport dropped the member (%d member.drop)", c)
	}
	_ = from
}

// A session that drops while an exec runs fails the exec (it does not
// hang) with a *mcpmgr.HostUnavailableError (a caller tells a lost
// host from the command's own failure by type, not by text), and the
// member's box lives on (its orphan timer is off): the member enrolls
// again and the same box is opened and execs.
func TestADropMidExecFailsTheExecAndTheBoxComesBack(t *testing.T) {
	f, att := staticFixture(t, nil)
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: []string{"cat"}, Stdin: pr, Stdout: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.Wait()
		done <- err
	}()
	_, from := f.ev.last()
	tm.dropSession()
	var hu *mcpmgr.HostUnavailableError
	if err := recv(t, done, "end of the exec"); !errors.As(err, &hu) {
		t.Errorf("an exec whose link dropped: %v (%T), want a *mcpmgr.HostUnavailableError", err, err)
	} else if hu.Host == "" {
		t.Error("the HostUnavailableError names no host")
	}
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	nb, err := f.m.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the box after its member came back: %v", err)
	}
	defer nb.Close()
	if code, _ := run(t, t.Context(), nb, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("exec on the reopened box: %d", code)
	}
}

// An Acquire whose caller gives up while the member is still starting the
// box returns at once; the box, once the member has it, is released there
// (box.reap), and the slot is free again: nothing is left on the member.
// The slot is free BY the box.reap, not some time after it: the reap was
// sent before the slot was given back, so an Acquire made on the event
// found the member full (about 3 in 40 under -race). What the member
// counts is read inside the event's delivery, so the order is pinned, not
// sampled.
func TestACanceledAcquireLeavesNoBoxOnTheMember(t *testing.T) {
	var mgr *Manager
	var mmu sync.Mutex
	atReap := make(chan [2]int, 1) // used, inflight as box.reap is delivered
	f, att := staticFixture(t, func(c *Config) {
		events := c.Events
		c.Events = func(ev Event) {
			mmu.Lock()
			m := mgr
			mmu.Unlock()
			if ev.Kind == "box.reap" && m != nil {
				if mb := m.member(ev.Member); mb != nil {
					m.mu.Lock()
					n := [2]int{mb.used, mb.inflight}
					m.mu.Unlock()
					select {
					case atReap <- n:
					default:
					}
				}
			}
			events(ev)
		}
	})
	mmu.Lock()
	mgr = f.m
	mmu.Unlock()
	started, gate := make(chan struct{}), make(chan struct{})
	var tm *testMember
	tm = f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 1, served: func(h isolation.Host) isolation.Host {
		var first sync.Once
		return hookHost{Host: h, acquire: func(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
			first.Do(func() { // the first acquire only: the member is slow to start it
				close(started)
				<-gate
			})
			return h.Acquire(ctx, spec)
		}}
	}})
	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, _, err := f.m.Acquire(ctx, wipeSpec(""))
		errc <- err
	}()
	recv(t, started, "acquire at the member")
	_, from := f.ev.last()
	cancel()
	if err := recv(t, errc, "the canceled Acquire's return"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Acquire: %v", err)
	}
	close(gate) // the member finishes starting the box now
	f.ev.waitFor(t, from, "box.reap", "s-1")
	if n := recv(t, atReap, "the member's count at box.reap"); n != [2]int{0, 0} {
		t.Errorf("at box.reap the member still counted the box: used %d, inflight %d", n[0], n[1])
	}
	if bs, _ := tm.host.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("a canceled Acquire left a box on the member: %+v", bs)
	}
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatalf("the slot was not given back: %v", err)
	}
	b.Close()
}

// The reconcile sweep releases a box the member runs for this Manager
// that the Manager does not know (here: forgotten), on its second
// sighting; and never one it adopted at hello.
func TestTheSweepReleasesABoxTheManagerDoesNotKnow(t *testing.T) {
	sweeps := make(chan struct{}, 64)
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval = 5 * time.Millisecond })
	f.m.mu.Lock()
	f.m.afterSweep = func() { signal(sweeps) }
	f.m.mu.Unlock()
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	f.m.mu.Lock()
	delete(f.m.boxes, b.ID()) // the Manager lost it: what a leak looks like
	f.m.mu.Unlock()
	f.ev.waitFor(t, from, "box.reap", "s-1")
	if bs, _ := tm.host.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("the sweep left an unknown box: %+v", bs)
	}
}

// A Manager restarted with the SAME Instance (the old one died: no Close)
// gets its box back from the member: by Open and List, and it execs. The
// sweep never releases a box it adopted at hello.
func TestARestartedManagerWithTheSameInstanceGetsItsBoxesBack(t *testing.T) {
	sweeps := make(chan struct{}, 64)
	f, att := staticFixture(t, func(c *Config) { c.Instance, c.ReconcileInterval = "dun-1", 5*time.Millisecond })
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	m2 := f.restart("dun-1")
	m2.mu.Lock()
	m2.afterSweep = func() { signal(sweeps) }
	m2.mu.Unlock()
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	for range 3 { // three sweeps after the adoption: it stays
		recv(t, sweeps, "a sweep")
	}
	nb, err := m2.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the restarted Manager's box: %v", err)
	}
	defer nb.Close()
	if code, _ := run(t, t.Context(), nb, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("exec on the adopted box: %d", code)
	}
	if bs, _ := m2.List(t.Context(), isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != b.ID() {
		t.Errorf("List after the restart: %+v", bs)
	}
	if c := f.ev.count("box.reap"); c != 0 {
		t.Errorf("the sweep released an adopted box (%d box.reap)", c)
	}
}

// A Manager that comes back with ANOTHER Instance is a stranger to the
// old one's boxes: it neither lists nor opens them.
func TestARestartWithANewInstanceDoesNotGetTheOldBoxes(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "one" })
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	m2 := f.restart("two")
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if _, err := m2.Open(t.Context(), b.ID()); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("another instance opened the old one's box: %v", err)
	}
	if bs, _ := m2.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("another instance lists the old one's boxes: %+v", bs)
	}
	if _, err := m2.memberFor(t, "s-1").rh.Open(own(t.Context()), inner(t, b.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the member let another instance open the box: %v", err)
	}
}

// Two sessions for one machine at one Manager: one that would replace a
// session that still answers member.ping is refused (and the member
// drops it); one that replaces a silent session is taken (member.replace),
// and the member's box is still the Manager's.
func TestASecondSessionReplacesOnlyADeadOne(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.PingInterval, c.PingTimeout = -1, 100*time.Millisecond })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	redial := func() {
		if err := f.m.memberFor(t, "s-1").rh.Peer().Call(t.Context(), "member.redial", struct{}{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	redial()
	ev, _ := f.ev.waitFor(t, from, "member.refuse", "s-1")
	if !strings.Contains(ev.Reason, "live session") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	if ss := tm.sessions(); len(ss) != 1 {
		t.Errorf("the member kept a duplicate session: %v", ss)
	}
	if c := f.ev.count("member.replace"); c != 0 {
		t.Errorf("a live session was replaced (%d member.replace)", c)
	}

	hold := make(chan struct{})
	tm.mem.pingHold.Store(&hold) // the old session goes silent
	_, from = f.ev.last()
	redial()
	f.ev.waitFor(t, from, "member.replace", "s-1")
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	close(hold)
	waitSessions(t, tm, f.m.Instance())
	nb, err := f.m.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the box after the replacement: %v", err)
	}
	nb.Close()
}

// A member that does not answer does not stall a fan-out: Members, List,
// Health and Taints return while its Health call still hangs, and
// Members says which member was unavailable.
func TestASilentMemberDoesNotStallAFanOut(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.MemberTimeout = 100 * time.Millisecond })
	hang := make(chan struct{})
	defer close(hang)
	f.enroll(att, "slow", memberOpt{pool: "s", served: func(h isolation.Host) isolation.Host {
		return hookHost{Host: h, health: func(ctx context.Context) (isolation.Health, error) {
			<-hang // ignores ctx: a member whose host hangs
			return isolation.Health{}, nil
		}}
	}})
	f.enroll(att, "quick", memberOpt{pool: "s"})
	done := make(chan []MemberInfo, 1)
	go func() {
		ms, _ := f.m.Members(t.Context())
		_, _ = f.m.Health(ownerCtx(t))
		done <- ms
	}()
	ms := recv(t, done, "Members and Health while a member hangs")
	for _, mi := range ms {
		switch mi.ID {
		case "slow":
			if mi.Unavailable == "" {
				t.Errorf("the hanging member is not marked unavailable: %+v", mi)
			}
		case "quick":
			if mi.Unavailable != "" {
				t.Errorf("the answering member: %+v", mi)
			}
		}
	}
}

// Two managers (two keys) on one member: each lists, opens and releases
// only its own boxes, reads and clears only its own boxes' taints (B is
// no host admin), drains only its own session, may not destroy the
// machine, and closing one leaves the other's box running.
func TestTwoManagersOnOneMemberNeverReachEachOthersBoxes(t *testing.T) {
	att := &keyed{}
	fa := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, nil)
	fb := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, nil)
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "b" {
			return fb.dial(ctx, addr)
		}
		return fa.dial(ctx, addr)
	}
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "s-1")
	_, fromA := fa.ev.last()
	var tmu sync.Mutex
	var hostTaints []isolation.Taint
	var cleared []string
	tm := fa.startMember(memberOpt{pool: "s", key: &kp, fake: isolation.KindLandlock, slots: 3, dial: dial,
		links: []ManagerLink{{Addr: "a", Key: fa.key.Public, HostAdmin: true}, {Addr: "b", Key: fb.key.Public}},
		served: func(h isolation.Host) isolation.Host {
			return hookHost{Host: h, taints: func() []isolation.Taint {
				tmu.Lock()
				defer tmu.Unlock()
				return slices.Clone(hostTaints)
			}, cleared: func(box string) {
				tmu.Lock()
				defer tmu.Unlock()
				cleared = append(cleared, box)
			}}
		}})
	fa.ev.waitFor(t, fromA, "member.enroll", "s-1")
	fb.ev.waitFor(t, 0, "member.enroll", "s-1")

	ba, _, err := fa.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer ba.Close()
	bb, _, err := fb.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	bb.Close()
	ra, rb := fa.m.memberFor(t, "s-1").rh, fb.m.memberFor(t, "s-1").rh
	octx := own(t.Context())
	if bs, _ := rb.List(octx, isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != inner(t, bb.ID()) {
		t.Errorf("B lists %+v, want only its own box", bs)
	}
	if _, err := rb.Open(octx, inner(t, ba.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("B opened A's box: %v", err)
	}
	if _, err := rb.Release(octx, inner(t, ba.ID()), isolation.ReleaseOptions{Discard: true}); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("B released A's box: %v", err)
	}
	if _, err := ra.Open(octx, inner(t, bb.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("A opened B's box: %v", err)
	}
	// B may not destroy a machine A shares: a destroy placement is refused.
	d := wipeSpec("")
	d.After = isolation.AfterDestroy
	if _, _, err := fb.m.Acquire(t.Context(), d); err == nil || !strings.Contains(err.Error(), "host admin") {
		t.Errorf("a non-admin manager placed a destroy box: %v", err)
	}
	// Both boxes are tainted at the member: A (the host admin) reads both;
	// B reads and clears only its own.
	tmu.Lock()
	hostTaints = []isolation.Taint{{Box: inner(t, ba.ID())}, {Box: inner(t, bb.ID())}}
	tmu.Unlock()
	if ts, _ := ra.Taints(octx); len(ts) != 2 {
		t.Errorf("the host admin's taints at the member: %+v", ts)
	}
	if ts, _ := rb.Taints(octx); len(ts) != 1 || ts[0].Box != inner(t, bb.ID()) {
		t.Errorf("B reads %+v, want its own taint only", ts)
	}
	if err := rb.ClearTaint(octx, inner(t, ba.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("B cleared A's taint: %v", err)
	}
	if err := rb.ClearTaint(octx, inner(t, bb.ID())); err != nil {
		t.Errorf("B's clear of its own taint: %v", err)
	}
	tmu.Lock()
	if !slices.Equal(cleared, []string{inner(t, bb.ID())}) {
		t.Errorf("cleared at the host: %v", cleared)
	}
	hostTaints = nil
	tmu.Unlock()
	// B's drain is its own session's: A still places.
	if err := fb.m.Drain(t.Context(), "s-1"); err != nil {
		t.Fatal(err)
	}
	if tm.draining() {
		t.Error("a non-admin's drain drained the whole member")
	}
	// Closing B leaves A's box running.
	fb.m.Close()
	if code, _ := run(t, t.Context(), ba, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("A's box after B closed: %d", code)
	}
	if bs, _ := tm.host.List(t.Context(), isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != inner(t, ba.ID()) {
		t.Errorf("after B closed the member runs %+v, want A's box only (B's released by its Close)", bs)
	}
}

// The member's Ceiling caps every call whatever the manager decided: an
// acquire of a kind it forbids, an exec it forbids in a box, and the MCP
// servers it allows through one manager link only (by Via, the link the
// member proved, never the forwarded Who).
func TestTheCeilingCapsEveryCallWhateverTheManagerDecided(t *testing.T) {
	att := &keyed{}
	fa := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, nil)
	fb := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, nil)
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "b" {
			return fb.dial(ctx, addr)
		}
		return fa.dial(ctx, addr)
	}
	var mu sync.Mutex
	var vias []string
	ceiling := func(_ context.Context, a isolation.Access) error {
		mu.Lock()
		vias = append(vias, a.Via.ID)
		mu.Unlock()
		switch {
		case a.Op == isolation.OpAcquire && a.Spec != nil && a.Spec.Labels["forbid"] == "yes":
			return errors.New("no forbidden boxes here")
		case a.Op == "exec.start" && a.Target == "false":
			return errors.New("no false here")
		case a.Op == "mcp.open" && a.Via.ID != "mgr-a":
			return errors.New("MCP only through mgr-a")
		}
		return nil
	}
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "s-1")
	fa.startMember(memberOpt{pool: "s", key: &kp, fake: isolation.KindLandlock, dial: dial, ceiling: ceiling,
		// Both host admins: the root box's MCP servers are an admin's only
		// (TestAManagerWithoutHostAdminCannotReachTheMembersRootMCP), and
		// this is the Ceiling's call to make between two that may.
		links: []ManagerLink{{Addr: "a", Key: fa.key.Public, Name: "mgr-a", HostAdmin: true}, {Addr: "b", Key: fb.key.Public, Name: "mgr-b", HostAdmin: true}}})
	fa.ev.waitFor(t, 0, "member.enroll", "s-1")
	fb.ev.waitFor(t, 0, "member.enroll", "s-1")

	spec := wipeSpec("")
	spec.Labels = map[string]string{"forbid": "yes"}
	if _, _, err := fa.m.Acquire(t.Context(), spec); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "no forbidden boxes") {
		t.Errorf("an acquire the Ceiling forbids: %v", err)
	}
	b, _, err := fa.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: []string{"false"}}); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("an exec the Ceiling forbids: %v", err)
	}
	if code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Errorf("an exec the Ceiling allows: %d", code)
	}
	_, err = fb.m.MCP(ownerCtx(t), "s-1/srv")
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "only through mgr-a") {
		t.Errorf("MCP through mgr-b: %v, want the Ceiling's refusal", err)
	}
	_, err = fa.m.MCP(ownerCtx(t), "s-1/srv")
	if errors.Is(err, isolation.ErrDenied) {
		t.Errorf("MCP through mgr-a was refused: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(vias, "") {
		t.Errorf("a Ceiling call named no Via: %v", vias)
	}
}

// A handover over the same key, on the same address: the successor binds
// beside the old Manager (the test's pipe address moves to it), the old
// one hands over (its listener closed first, then member.redial), and
// the member holds a session on each instance. The old exec completes;
// neither Manager lists, opens or releases the other's boxes; the old
// one's slot counts against the successor until the old one's Close frees
// it; and a duplicate session to the successor's instance is dropped.
func TestAHandoverOnOneKeyAndAddressMovesEveryMember(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "old" })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2})
	old := f.m
	ba, _, err := old.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer ba.Close()
	stdin, done := catExec(t, ba)

	// The successor: the same key and store, its own instance and events.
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
	f.ln = ln2 // both listen; the address now reaches the successor
	f.dialMu.Unlock()
	if err := old.Handover(t.Context()); err != nil {
		t.Fatal(err)
	}
	ev2.waitFor(t, 0, "member.enroll", "s-1")
	waitSessions(t, tm, "old", "new")
	if _, _, err := old.Acquire(t.Context(), wipeSpec("")); !errors.Is(err, isolation.ErrDraining) {
		t.Errorf("a handed-over Manager took a box: %v", err)
	}
	// The old exec runs to completion on the old session.
	stdin.Write([]byte("still here\n"))
	stdin.Close()
	if got := recv(t, done, "the old exec"); got != "still here\n" {
		t.Errorf("the old exec across the handover: %q", got)
	}
	// The old box holds a slot the successor must count.
	ms, _ := succ.Members(t.Context())
	if len(ms) != 1 || ms[0].Free != 1 || ms[0].Held != 1 {
		t.Errorf("the successor's view during the overlap: %+v", ms)
	}
	bn, _, err := succ.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	bn.Close()
	ro, rn := old.memberFor(t, "s-1").rh, succ.memberFor(t, "s-1").rh
	octx := own(t.Context())
	if _, err := ro.Open(octx, inner(t, bn.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the old Manager opened the successor's box: %v", err)
	}
	if _, err := ro.Release(octx, inner(t, bn.ID()), isolation.ReleaseOptions{Discard: true}); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the old Manager released the successor's box: %v", err)
	}
	if _, err := rn.Open(octx, inner(t, ba.ID())); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("the successor opened the old Manager's box: %v", err)
	}
	if bs, _ := old.List(t.Context(), isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != ba.ID() {
		t.Errorf("the old Manager lists %+v", bs)
	}
	if bs, _ := succ.List(t.Context(), isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != bn.ID() {
		t.Errorf("the successor lists %+v", bs)
	}
	// A duplicate session to the successor's instance is dropped.
	_, from := ev2.last()
	if err := rn.Peer().Call(t.Context(), "member.redial", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	ev2.waitFor(t, from, "member.refuse", "s-1")
	// The old Manager's Close releases its box: the successor's slot is
	// back.
	_, from = ev2.last()
	old.Close()
	for {
		ev, i := ev2.waitFor(t, from, "member.load", "s-1")
		from = i + 1
		if strings.HasPrefix(ev.Reason, "0 ") {
			break
		}
	}
	ms, _ = succ.Members(t.Context())
	if len(ms) != 1 || ms[0].Free != 1 || ms[0].Held != 0 {
		t.Errorf("after the old Manager closed: %+v (want its slot freed)", ms)
	}
	waitSessions(t, tm, "new")
}

// Taints through the Manager are gated as isolation gates them: a
// non-owner reads and clears only what the Authorizer grants, per taint,
// scoped by the taint's Owner; the owner is never asked; Clear(member)
// needs a grant on every one of the member's taints.
func TestManagerTaintsAreGatedPerTaintByOwner(t *testing.T) {
	az := func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
		if (a.Op == isolation.OpTaintClear || a.Op == isolation.OpTaintRead) && a.Owner != "" && a.Owner == a.Who.ID {
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
		if a.Op == isolation.OpTaintRead && a.Box == "" {
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
		if a.Sideways {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "not yours"}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	f, att := staticFixture(t, func(c *Config) { c.Authorizer = az })
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, dirty: true})
	actx := as(t.Context(), "alice")
	b, _, err := f.m.Acquire(actx, wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	f.m.Release(actx, b.ID(), isolation.ReleaseOptions{Discard: true})
	bob := as(t.Context(), "bob")
	if ts, err := f.m.Taints(bob); err != nil || len(ts) != 0 {
		t.Errorf("bob reads %+v %v, want nothing of alice's", ts, err)
	}
	if err := f.m.ClearTaint(bob, b.ID()); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("bob cleared alice's taint: %v", err)
	}
	if err := f.m.Clear(bob, "s-1"); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("bob cleared alice's member: %v", err)
	}
	if ts, err := f.m.Taints(actx); err != nil || len(ts) != 1 || ts[0].Owner != "alice" {
		t.Errorf("alice reads %+v %v", ts, err)
	}
	if err := f.m.ClearTaint(actx, b.ID()); err != nil {
		t.Errorf("alice's clear of her own taint: %v", err)
	}
}

// With no Authorizer every non-owner taint act is refused and the owner's
// pass: the fail-closed default.
func TestManagerTaintsFailClosedWithNoAuthorizer(t *testing.T) {
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, dirty: true})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true})
	if _, err := f.m.Taints(t.Context()); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("an unnamed caller read the taints: %v", err)
	}
	if err := f.m.ClearTaint(t.Context(), b.ID()); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("an unnamed caller cleared a taint: %v", err)
	}
	if err := f.m.ClearTaint(ownerCtx(t), b.ID()); err != nil {
		t.Errorf("the owner's clear: %v", err)
	}
}

// Root through the Manager is a SingleOwner pool's only (Static + Paired:
// a config error elsewhere), gated as OpRootExec (the owner is not asked)
// and capped by the member's Ceiling.
func TestRootIsASingleOwnerPoolsOnly(t *testing.T) {
	if _, err := New(t.Context(), Config{Listen: newPipeListener(), Store: newMemStore(),
		Pools: []Pool{{Name: "x", Provider: Static(nil), Attestor: &keyed{}, SingleOwner: true}}}); err == nil {
		t.Error("SingleOwner without Paired was taken")
	}
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s"})
	if _, err := f.m.Root(ownerCtx(t)); !errors.Is(err, isolation.ErrNotImplemented) {
		t.Errorf("Root on a shared fleet: %v", err)
	}

	pairs := map[string]string{}
	var pmu sync.Mutex
	paired := Paired(func(key []byte) (string, bool) {
		pmu.Lock()
		defer pmu.Unlock()
		m, ok := pairs[securelink.KeyID(key)]
		return m, ok
	})
	denyRoot := false
	g := newFixture(t, []Pool{{Name: "mine", Provider: Static(nil), Attestor: paired, SingleOwner: true}}, nil)
	kp, _ := securelink.GenerateKeypair()
	pmu.Lock()
	pairs[securelink.KeyID(kp.Public)] = "laptop"
	pmu.Unlock()
	var cmu sync.Mutex
	g.startMember(memberOpt{pool: "mine", key: &kp, ceiling: func(_ context.Context, a isolation.Access) error {
		cmu.Lock()
		defer cmu.Unlock()
		if denyRoot && a.Op == isolation.OpRootExec {
			return errors.New("no root here")
		}
		return nil
	}})
	g.ev.waitFor(t, 0, "member.enroll", "laptop")
	r, err := g.m.Root(ownerCtx(t))
	if err != nil {
		t.Fatalf("the owner's Root on a SingleOwner pool: %v", err)
	}
	if r.ID() != "laptop/root" {
		t.Errorf("root id %s", r.ID())
	}
	if code, _ := run(t, t.Context(), r, isolation.ExecSpec{Argv: []string{"/bin/sh", "-c", "exit 0"}}); code != 0 {
		t.Errorf("exec in the root box: %d", code)
	}
	r.Close()
	if _, err := g.m.Root(as(t.Context(), "alice")); !errors.Is(err, isolation.ErrDenied) {
		t.Errorf("a non-owner's Root with no Authorizer: %v", err)
	}
	cmu.Lock()
	denyRoot = true
	cmu.Unlock()
	if _, err := g.m.Root(ownerCtx(t)); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "no root here") {
		t.Errorf("Root past the member's Ceiling: %v", err)
	}
}

// A provider pool takes only machines its provider lists: a terminated
// one that dials back is refused.
func TestAProviderPoolRefusesAMachineItDoesNotList(t *testing.T) {
	att := &keyed{}
	prov := &fakeProvider{}
	f := newFixture(t, []Pool{{Name: "cloud", Provider: prov, Attestor: att, Max: 2}}, nil)
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "i-gone")
	f.startMember(memberOpt{pool: "cloud", key: &kp})
	ev, _ := f.ev.waitFor(t, 0, "member.refuse", "i-gone")
	if !strings.Contains(ev.Reason, "not one of pool cloud's instances") {
		t.Errorf("refusal: %q", ev.Reason)
	}
}

// Connections that never say hello are bounded: past MaxPending a new
// one is closed at once, so strangers cannot hold every hello slot.
func TestConnectionsBeforeHelloAreBounded(t *testing.T) {
	f, _ := staticFixture(t, func(c *Config) { c.MaxPending = 1 })
	idle, err := f.ln.dial(t.Context()) // connects, never handshakes
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	second, err := f.ln.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	ev, _ := f.ev.waitFor(t, 0, "member.refuse", "")
	if !strings.Contains(ev.Reason, "too many connections before member.hello") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Error("the connection past MaxPending was not closed")
	}
}

// A box id or MCP server name with a "/" names nothing: "<member>/a/b"
// is refused without reaching a member.
func TestANameWithASlashIsRefused(t *testing.T) {
	if _, _, ok := splitID("m/a/b"); ok {
		t.Error("m/a/b split")
	}
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s"})
	if _, err := f.m.MCP(t.Context(), "s-1/a/b"); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("MCP s-1/a/b: %v", err)
	}
	if _, err := f.m.Open(t.Context(), "s-1/a/b"); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("Open s-1/a/b: %v", err)
	}
}

// A box whose member never comes back is ended after LostAfter (reason
// lost): m.boxes does not keep it, nor its slot, forever.
func TestABoxOfAMemberThatNeverReturnsIsEndedAsLost(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.ReconcileInterval, c.LostAfter = 5*time.Millisecond, 20*time.Millisecond })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	tm.cancel() // the member stops and never dials again
	f.ev.waitFor(t, from, "member.drop", "s-1")
	ev, _ := f.ev.waitFor(t, from, "box.release", "s-1")
	if ev.Box != b.ID() || !strings.HasPrefix(ev.Reason, "lost") {
		t.Errorf("box.release %+v, want %s lost", ev, b.ID())
	}
	if _, err := f.m.Open(t.Context(), b.ID()); !errors.Is(err, isolation.ErrNotFound) {
		t.Errorf("a lost box still opens: %v", err)
	}
}

// Undrain gives a drained member back to placement, and Members carries
// each member's live Health and Capacity.
func TestUndrainTakesBoxesAgainAndMembersCarryLoad(t *testing.T) {
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	if err := f.m.Drain(t.Context(), "s-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.m.Acquire(t.Context(), wipeSpec("member:s-1")); !errors.Is(err, isolation.ErrDraining) {
		t.Fatalf("drained: %v", err)
	}
	if err := f.m.Undrain(t.Context(), "s-1"); err != nil {
		t.Fatal(err)
	}
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatalf("after Undrain: %v", err)
	}
	b.Close()
	ms, _ := f.m.Members(t.Context())
	if len(ms) != 1 || ms[0].Unavailable != "" || ms[0].Capacity.Cores == 0 || !ms[0].HostAdmin {
		t.Errorf("members: %+v", ms)
	}
}

// The ScaleUp flake's cause, made deterministic: the member reports the
// box's end (member.box-ended) before the Release's reply reaches the
// Manager; that report runs the after-policy, whose retire terminates the
// machine and closes the link under the Release still waiting on it
// (bare "isolation: closed"). The Release owns the end: the early report
// is kept and applied after the reply.
func TestAReleaseIsNotCutByTheRetireItsOwnReportStarts(t *testing.T) {
	att := &keyed{}
	prov := &fakeProvider{}
	f := newFixture(t, []Pool{{Name: "cloud", Provider: prov, Attestor: att, Max: 1}}, nil)
	prov.launch("i-1")
	var tm *testMember
	tm = f.enroll(att, "i-1", memberOpt{pool: "cloud", served: func(h isolation.Host) isolation.Host {
		return hookHost{Host: h, release: func(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error) {
			rep, err := h.Release(ctx, id, opts)
			// The box's end reaches the Manager BEFORE this reply.
			tm.mem.mu.Lock()
			ss := slices.Clone(tm.mem.sessions)
			tm.mem.mu.Unlock()
			for _, ms := range ss {
				tm.mem.flushEnds(ms)
			}
			f.m.mu.Lock()
			_, still := f.m.boxes[f.m.members["i-1"].id+"/"+id]
			f.m.mu.Unlock()
			if !still {
				// The report ended the box: its retire is closing the link.
				for _, ms := range ss {
					<-ms.peer.Done()
				}
			}
			return rep, err
		}}
	}})
	b, _, err := f.m.Acquire(t.Context(), hostSpec(nil))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	_, from := f.ev.last()
	if _, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatalf("Release: %v", err)
	}
	f.ev.waitFor(t, from, "member.terminate", "i-1")
}

// The member-drop flake's cause, made deterministic: a box that ends
// (its orphan timer) while its member is away is reported on the member's
// NEW session; its after-policy must run on that session's member, not
// the dropped one (which can never retire), so the static machine is
// still recreated.
func TestABoxThatEndsWhileItsMemberIsAwayStillRetiresTheMachine(t *testing.T) {
	att := &keyed{}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}}, nil)
	released := make(chan struct{})
	var once sync.Once
	away := false
	var amu sync.Mutex
	tm := f.enroll(att, "c-1", memberOpt{pool: "c", onEvent: func(ev isolation.Event) {
		if ev.Kind == "box.release" {
			once.Do(func() { close(released) })
		}
	}, dial: func(ctx context.Context, a string) (net.Conn, error) {
		amu.Lock()
		w := away
		amu.Unlock()
		if w { // back only once the box ended at the member
			select {
			case <-released:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return f.dial(ctx, a)
	}})
	spec := hostSpec(nil)
	spec.Reuse, spec.Orphan = isolation.ReuseOwner, time.Millisecond
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, from := f.ev.last()
	amu.Lock()
	away = true
	amu.Unlock()
	tm.dropSession()
	f.ev.waitFor(t, from, "member.enroll", "c-1")
	ev, _ := f.ev.waitFor(t, from, "box.release", "c-1")
	if ev.Box != b.ID() {
		t.Errorf("released %s, want %s", ev.Box, b.ID())
	}
	f.ev.waitFor(t, from, "member.recreate", "c-1")
}
