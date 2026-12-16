package fleet

// The v0.51 security review's fleet findings: a Sideways mover's manager
// secret (M1), a refinement's link to its denial across the relay (L2),
// and the relay bound to the kind of call forwarded (L3).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// A mover Sideways to the box (allowed by the fleet's Authorizer, which
// would also let it use a manager ref of its own) cannot put a manager
// secret the old box did not carry into the new box, which is the owner's:
// the manager ref is resolved at the Manager and stripped before the move
// is forwarded, so the member's own check never saw it, and B started with
// it. A ref A carried still moves with it, asked Sideways with the owner;
// the owner may still give its own box a new one.
func TestASidewaysMoverCannotGiveTheOwnersNewBoxAManagerSecretTheOldOneLacked(t *testing.T) {
	var fleetLog, ceilLog accessLog
	mgr := &staticSecrets{vals: map[string]string{"op://mgr/x": "owners", "op://mgr/y": "movers"}}
	f, att := staticFixture(t, func(c *Config) {
		c.Secrets = mgr
		c.Authorizer = func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
			fleetLog.add(a)
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	alice, mallory := as(t.Context(), "alice"), as(t.Context(), "mallory")
	spec := wipeSpec("")
	spec.SecretRefs = []isolation.SecretRef{{Ref: "op://mgr/x", Env: "X"}}
	a, _, err := f.m.Acquire(alice, spec)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	inject := wipeSpec("")
	inject.SecretRefs = []isolation.SecretRef{{Ref: "op://mgr/x", Env: "X"}, {Ref: "op://mgr/y", Env: "Y"}}
	_, _, err = f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: a.ID()}, inject, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}})
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "op://mgr/y") || strings.Contains(err.Error(), "op://mgr/x,") {
		t.Fatalf("a Sideways mover's injected manager ref: %v", err)
	}
	if n := len(ceilLog.of(isolation.OpMove)); n != 0 {
		t.Fatalf("the refused move reached the member (%d box.move asks)", n)
	}
	for _, s := range fleetLog.of(isolation.OpSecretUse) {
		if s.Who.ID == "mallory" && s.Target == "op://mgr/y" {
			t.Errorf("the injected ref was asked of the approver before the refusal: %+v", s)
		}
	}

	// The ref A carried passes the check, asked Sideways as the owner's,
	// and the move completes: placement judges ReuseOwner by the new box's
	// owner (alice, whose box the member ran), not the mover's tenancy.
	// A member the owner could not use is refused to the mover too: with
	// another owner's box in the member's record, alice's ReuseOwner fails
	// there, and so does mallory's move of her box.
	_, mb := fleetBoxFor(t, f, a.ID())
	f.m.mu.Lock()
	rec := f.m.records[mb.id]
	kept := rec.Tenants
	rec.Tenants = append(slices.Clone(kept), Tenant{Owner: "bob"})
	f.m.mu.Unlock()
	carry := wipeSpec("")
	carry.SecretRefs = []isolation.SecretRef{{Ref: "op://mgr/x", Env: "X"}}
	_, _, err = f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: a.ID()}, carry, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}})
	var pe *PlacementError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "another owner's box") {
		t.Fatalf("a Sideways move onto a member the owner's ReuseOwner cannot use: %v", err)
	}
	f.m.mu.Lock()
	f.m.records[mb.id].Tenants = kept
	f.m.mu.Unlock()
	suBefore, acqBefore := len(fleetLog.of(isolation.OpSecretUse)), len(fleetLog.of(isolation.OpAcquire))

	b, _, err := f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: a.ID()}, carry, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("a Sideways move with ReuseOwner carrying the old box's own ref: %v", err)
	}
	defer b.Close()
	var su, acq []isolation.Access
	for _, s := range fleetLog.of(isolation.OpSecretUse)[suBefore:] {
		if s.Who.ID == "mallory" {
			su = append(su, s)
		}
	}
	for _, s := range fleetLog.of(isolation.OpAcquire)[acqBefore:] {
		if s.Who.ID == "mallory" {
			acq = append(acq, s)
		}
	}
	if len(su) != 1 || !su[0].Sideways || su[0].Owner != "alice" || su[0].Target != "op://mgr/x" {
		t.Errorf("the carried ref's ask: %+v", su)
	}
	if len(acq) != 1 || !acq[0].Sideways || acq[0].Owner != "alice" {
		t.Errorf("the new box's acquire ask: %+v", acq)
	}
	pb, bmb := fleetBoxFor(t, f, b.ID())
	if pb.owner != "alice" || bmb.id != mb.id {
		t.Errorf("the moved box is %s's on member %s, want alice's on %s", pb.owner, bmb.id, mb.id)
	}
	if len(pb.mgrRefs) != 1 || pb.mgrRefs[0].Ref != "op://mgr/x" {
		t.Errorf("the moved box's manager refs: %+v, want only the old box's op://mgr/x", pb.mgrRefs)
	}
	f.m.mu.Lock()
	for _, tn := range f.m.records[mb.id].Tenants {
		if tn.Owner != "alice" {
			t.Errorf("the member's record names tenant %s after the Sideways move, want alice only", tn.Owner)
		}
	}
	f.m.mu.Unlock()
	if code, _ := run(t, alice, b, isolation.ExecSpec{Argv: []string{"sh", "-c", `test "$X" = owners && test -z "$Y"`}, Env: testEnv}); code != 0 {
		t.Errorf("the Sideways mover's new box did not get the carried secret (or got another): exit %d", code)
	}

	// The new box records the ref it carried: a Sideways mover may carry
	// it on, not add to it; the owner may (and the value reaches the box).
	if _, _, err := f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: b.ID()}, inject, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}}); !errors.Is(err, isolation.ErrDenied) {
		t.Fatalf("a Sideways mover's injected ref, from the moved box: %v", err)
	}
	c, _, err := f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: b.ID()}, carry, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("a Sideways mover carrying the moved box's ref: %v", err)
	}
	defer c.Close()
	d, _, err := f.m.MoveWorkspace(alice, isolation.WorkspaceRef{Box: c.ID()}, inject, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("the owner's own move with a new ref: %v", err)
	}
	defer d.Close()
	if code, _ := run(t, alice, d, isolation.ExecSpec{Argv: []string{"sh", "-c", `test "$X" = owners && test "$Y" = movers`}, Env: testEnv}); code != 0 {
		t.Errorf("the owner's moved box did not get its secrets: exit %d", code)
	}
}

// relayAsk is member.authorize's request as the member sends it.
func relayAsk(t *testing.T, from string, a isolation.Access) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(relayReq{From: from, Access: a})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// fleetBoxFor is the Manager's record and member of a box it placed.
func fleetBoxFor(t *testing.T, f *fixture, id string) (*placed, *member) {
	t.Helper()
	pb, err := f.m.placedOf(id)
	if err != nil {
		t.Fatal(err)
	}
	mb := f.m.memberOf(pb)
	if mb == nil {
		t.Fatalf("box %s has no member", id)
	}
	return pb, mb
}

// A relayed ask is answered only when the forwarded call in flight can
// produce its op: a member (compromised) relaying a move-loosen while the
// caller's host.syscalls runs is refused, and the approver never sees it
// attributed to that caller. A refinement of a denial reaches the approver
// with the request it refines (resubmit_of), from the Manager's record of
// the call: before, the relayed ask opened a fresh request.
func TestARelayedAskIsBoundToTheForwardedCallsKindAndCarriesItsResubmission(t *testing.T) {
	var mu sync.Mutex
	var seen []isolation.Access
	var resub []string
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
			mu.Lock()
			seen = append(seen, a)
			resub = append(resub, isolation.ResubmitOf(ctx))
			mu.Unlock()
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	alice := as(t.Context(), "alice")
	b, _, err := f.m.Acquire(alice, wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	pb, mb := fleetBoxFor(t, f, b.ID())
	reset := func() {
		mu.Lock()
		seen, resub = nil, nil
		mu.Unlock()
	}

	end := f.m.relayBegin(isolation.Resubmitting(alice, "req-9"), mb, pb, relaySyscalls)
	reset()
	for _, op := range []string{isolation.OpMoveLoosen, "box.profile", isolation.OpRaiseLimits, isolation.OpSecretsLoosen} {
		if _, err := f.m.relayAt(t.Context(), mb, relayAsk(t, pb.inner, isolation.Access{Op: op})); !errors.Is(err, isolation.ErrDenied) {
			t.Errorf("%s relayed during a host.syscalls: %v", op, err)
		}
	}
	mu.Lock()
	if len(seen) != 0 {
		t.Errorf("the approver was asked a mismatched relayed op: %+v", seen)
	}
	mu.Unlock()
	resp, err := f.m.relayAt(t.Context(), mb, relayAsk(t, pb.inner, isolation.Access{Op: isolation.OpSyscallsLoosen}))
	if err != nil || resp.Verdict != isolation.Allow {
		t.Fatalf("the syscalls loosening relayed during a host.syscalls: %+v, %v", resp, err)
	}
	mu.Lock()
	if len(seen) != 1 || seen[0].Who.ID != "alice" || resub[0] != "req-9" {
		t.Errorf("the relayed ask reached the approver as %+v, resubmit_of %q, want alice's, refining req-9", seen, resub)
	}
	mu.Unlock()
	end()

	// A move's call relays a move-loosen, never a box.profile; a profile
	// update's a box.profile, never a move-loosen.
	for _, c := range []struct {
		kind    relayKind
		ok, bad string
	}{{relayMove, isolation.OpMoveLoosen, "box.profile"}, {relayProfile, "box.profile", isolation.OpMoveLoosen}} {
		end := f.m.relayBegin(alice, mb, pb, c.kind)
		if _, err := f.m.relayAt(t.Context(), mb, relayAsk(t, pb.inner, isolation.Access{Op: c.bad})); !errors.Is(err, isolation.ErrDenied) {
			t.Errorf("%s relayed during a %s call: %v", c.bad, c.kind, err)
		}
		reset()
		if resp, err := f.m.relayAt(t.Context(), mb, relayAsk(t, pb.inner, isolation.Access{Op: c.ok})); err != nil || resp.Verdict != isolation.Allow {
			t.Errorf("%s relayed during a %s call: %+v, %v", c.ok, c.kind, resp, err)
		}
		mu.Lock()
		if len(resub) != 1 || resub[0] != "" {
			t.Errorf("a call that refines nothing relayed resubmit_of %q", resub)
		}
		mu.Unlock()
		end()
	}
}

// End to end: a syscalls loosening the approver denied for refining, made
// again under Resubmitting through the Manager (in process, and over a
// link to it), reaches the approver's relayed ask naming the denied
// request: the trust request it refines, not a fresh one.
func TestAResubmissionThroughTheFleetReachesTheApproverWithItsResubmitOf(t *testing.T) {
	var mu sync.Mutex
	var resub []string
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
			if a.Op == isolation.OpSyscallsLoosen {
				mu.Lock()
				resub = append(resub, isolation.ResubmitOf(ctx))
				mu.Unlock()
			}
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s"})
	ctx := as(t.Context(), "alice")
	b := filteredBox(t, f, ctx)
	loose := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "a profiler", Override: isolation.SyscallSet{Allow: []string{"perf_event_open"}}}}}
	if err := f.m.UpdateSyscalls(isolation.Resubmitting(ctx, "req-7"), b.ID(), loose); err != nil {
		t.Fatalf("in process: %v", err)
	}
	rh := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	loose.Layers[0].Override.Allow = []string{"bpf"}
	if err := rh.UpdateSyscalls(isolation.Resubmitting(t.Context(), "req-8"), b.ID(), loose); err != nil {
		t.Fatalf("over a link: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(resub) != 2 || resub[0] != "req-7" || resub[1] != "req-8" {
		t.Fatalf("the relayed loosenings' resubmit_of: %q, want [req-7 req-8]", resub)
	}
}
