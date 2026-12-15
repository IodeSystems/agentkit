package fleet

// host.syscalls through a Manager (syscalls.go): forwarded to the box's
// member, judged there, a loosening asked of the fleet's Authorizer
// (relayed), refused at the fleet for a caller it does not let near the
// box, and an approver's typed denial carried back across both links.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// filteredBox is a bwrap box with a balanced system-call filter on f,
// acquired as ctx's caller, or the test skipped where none can be made.
func filteredBox(t *testing.T, f *fixture, ctx context.Context) isolation.Box {
	t.Helper()
	spec := bwrapSpec()
	spec.Syscalls = &isolation.SyscallPolicy{Preset: isolation.SysPresetBalanced}
	b, _, err := f.m.Acquire(ctx, spec)
	if err != nil {
		var pe *PlacementError
		if errors.As(err, &pe) || errors.Is(err, isolation.ErrUnavailable) {
			t.Skipf("no filtered bwrap box (seccomp) here: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func sysEvents(tm *testMember, op string) int {
	n := 0
	for _, ev := range tm.hostEvents() {
		if ev.Kind == "box.syscalls" && ev.Access != nil && ev.Access.Op == op {
			n++
		}
	}
	return n
}

// A filter update through the Manager reaches the box's member (before,
// the Manager had no UpdateSyscalls and a served one answered
// ErrNotImplemented). A tightening needs only the box: the fleet's
// Authorizer is not asked a loosening. A loosening is the fleet's to
// decide, as the caller, Sideways, with the update (relayed: before, the
// member's ManagerDecides allowed it and the fleet was never asked), and
// the member's Ceiling is asked it once.
func TestASyscallsUpdateThroughTheManagerReachesTheMemberAndItsLooseningIsAskedOfTheFleet(t *testing.T) {
	var fleetLog, ceilLog accessLog
	var mu sync.Mutex
	allowLoosen := false
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
			fleetLog.add(a)
			mu.Lock()
			ok := allowLoosen
			mu.Unlock()
			if a.Op == isolation.OpSyscallsLoosen && !ok {
				return isolation.Decision{Verdict: isolation.Deny, Reason: "not this loosening"}, nil
			}
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	ctx := as(t.Context(), "alice")
	b := filteredBox(t, f, ctx)

	tight := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "no getppid here", Add: isolation.SyscallSet{Deny: []string{"getppid"}}}}}
	if err := f.m.UpdateSyscalls(ctx, b.ID(), tight); err != nil {
		t.Fatalf("a tightening through the Manager: %v", err)
	}
	if n := sysEvents(tm, "box.syscalls"); n != 1 {
		t.Fatalf("the member's host made %d tightenings: %+v", n, tm.hostEvents())
	}
	if hs := ceilLog.of("host.syscalls"); len(hs) != 1 || hs[0].Syscalls == nil {
		t.Errorf("the member's Ceiling asked host.syscalls: %+v", ceilLog.all)
	}
	if n := len(fleetLog.of(isolation.OpSyscallsLoosen)); n != 0 {
		t.Errorf("a tightening was asked of the fleet as a loosening %d times", n)
	}

	loose := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "a profiler", Override: isolation.SyscallSet{Allow: []string{"perf_event_open"}}}}}
	err := f.m.UpdateSyscalls(ctx, b.ID(), loose)
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "not this loosening") {
		t.Fatalf("a loosening the fleet refuses: %v", err)
	}
	ls := fleetLog.of(isolation.OpSyscallsLoosen)
	if len(ls) != 1 || !ls[0].Sideways || ls[0].Who.ID != "alice" || ls[0].Box != b.ID() || ls[0].Target != b.ID() ||
		ls[0].Syscalls == nil || ls[0].Instance != f.m.Instance() {
		t.Fatalf("the loosening's ask of the fleet: %+v", ls)
	}
	if n := sysEvents(tm, isolation.OpSyscallsLoosen); n != 0 {
		t.Fatalf("the refused loosening reached the box (%d events)", n)
	}
	mu.Lock()
	allowLoosen = true
	mu.Unlock()
	if err := f.m.UpdateSyscalls(ctx, b.ID(), loose); err != nil {
		t.Fatalf("a loosening the fleet allows: %v", err)
	}
	if n := sysEvents(tm, isolation.OpSyscallsLoosen); n != 1 {
		t.Fatalf("the allowed loosening made %d loosenings at the member", n)
	}
	if n := len(ceilLog.of(isolation.OpSyscallsLoosen)); n != 2 {
		t.Errorf("the member's Ceiling was asked the two loosenings %d times (once each)", n)
	}
}

// A caller the fleet does not let near the box (another owner's, with no
// Authorizer to allow it Sideways) is refused at the Manager: the member
// is never asked.
func TestASyscallsUpdateOfAnotherOwnersBoxIsRefusedAtTheFleet(t *testing.T) {
	var ceilLog accessLog
	f, att := staticFixture(t, nil)
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	b, _, err := f.m.Acquire(as(t.Context(), "alice"), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	tight := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "x", Add: isolation.SyscallSet{Deny: []string{"getppid"}}}}}
	err = f.m.UpdateSyscalls(as(t.Context(), "mallory"), b.ID(), tight)
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), isolation.OpSideways) {
		t.Fatalf("another owner's syscalls update: %v", err)
	}
	if n := len(ceilLog.of("host.syscalls")) + len(ceilLog.of(isolation.OpSyscallsLoosen)); n != 0 {
		t.Errorf("the refused call reached the member (%d Ceiling asks)", n)
	}
	for _, ev := range tm.hostEvents() {
		if ev.Kind == "box.syscalls" {
			t.Errorf("the member's host saw %s", ev.Kind)
		}
	}
}

// The fleet approver's typed denial (an *ApprovalDeniedError: refine and
// resubmit, with the request to name) reaches the caller typed, in
// process and over a link to a served Manager: it crosses the relay
// (member.authorize's Denied), the member's link and the caller's.
// Before, the relay carried the reason's text only.
func TestTheFleetApproversTypedDenialOfASyscallsLooseningCrossesALink(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
			if a.Op == isolation.OpSyscallsLoosen {
				return isolation.Decision{Verdict: isolation.Deny, Reason: "narrow it", Err: &isolation.ApprovalDeniedError{
					Op: a.Op, Box: a.Box, Request: "req-7", Resubmit: true, Reason: "name one call"}}, nil
			}
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s"})
	ctx := as(t.Context(), "alice")
	b := filteredBox(t, f, ctx)
	loose := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "a profiler", Override: isolation.SyscallSet{Allow: []string{"perf_event_open"}}}}}
	check := func(where string, err error) {
		t.Helper()
		var ad *isolation.ApprovalDeniedError
		if !errors.As(err, &ad) || !errors.Is(err, isolation.ErrDenied) || ad.Request != "req-7" || !ad.Resubmit ||
			ad.Box != b.ID() || ad.Reason != "name one call" {
			t.Fatalf("%s: the approver's denial: %v (%+v)", where, err, ad)
		}
	}
	check("in process", f.m.UpdateSyscalls(ctx, b.ID(), loose))
	rh := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	check("over a link to the Manager", rh.UpdateSyscalls(t.Context(), b.ID(), loose))
}
