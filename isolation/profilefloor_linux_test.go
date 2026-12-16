//go:build linux

package isolation

// The host's minimum profile (profilefloor.go) on a real LocalHost
// (bwrap, seccomp): refused at Acquire, at UpdateProfile (the host
// owner's own and an approved grant's), at UpdateSyscalls and at a move
// into a looser box; and a box at or above it, or loosened within it,
// goes through.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var hostOwner = Identity{ID: "person", Owner: true}

func floorHost(t *testing.T, min string, az Authorizer) (*LocalHost, *hostEvents) {
	t.Helper()
	return newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Authorizer: az,
		Policy: HostPolicy{MinimumProfiles: []string{min}, VerifyGrant: func(ProfileGrant, ProfileLayer) error { return nil }}})
}

func floorErr(t *testing.T, err error, dims ...string) *ProfileFloorError {
	t.Helper()
	var fe *ProfileFloorError
	if !errors.As(err, &fe) || !errors.Is(err, ErrDenied) {
		t.Fatalf("want a *ProfileFloorError (ErrDenied): %v", err)
	}
	for _, d := range dims {
		if !slices.Contains(fe.LoosenedDimensions(), d) {
			t.Errorf("the refusal does not name %s: %v", d, err)
		}
	}
	return fe
}

func bpfGrant(labels map[string]string) ProfileLayer {
	g := layer(SourceGrant, "approved by carl: bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})
	g.Grant = &ProfileGrant{ID: "g-1", Scope: "label:project=" + labels["project"], Expires: time.Now().Add(time.Hour), Diff: g.DiffHash()}
	return g
}

func TestTheMinimumProfileRefusesALooserBoxAtAcquire(t *testing.T) {
	needSeccomp(t)
	h, _ := floorHost(t, ProfileBalanced, nil)
	ctx := WithIdentity(t.Context(), hostOwner)
	env := []string{"PATH=/usr/bin:/bin"}
	try := func(spec Spec) error {
		spec.Kind, spec.Env = KindBwrap, env
		b, _, err := h.Acquire(ctx, spec)
		if err == nil {
			b.Close()
		}
		return err
	}
	// A weaker profile, named.
	fe := floorErr(t, try(Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileOpen}}), DimKinds, DimNetwork, DimSyscalls)
	if m := fe.Minimums(); len(m) != 1 || m[0].Name != ProfileBalanced || fe.Profile.Name != ProfileOpen || !strings.Contains(fe.Error(), "MinimumProfiles") {
		t.Errorf("the refusal: %v", fe)
	}
	// The minimum's own name, loosened by the Spec's reason (a spec-layer
	// loosening): the box's resolution is what is compared.
	floorErr(t, try(Spec{Limits: capped, Network: NetFull, Profile: &ProfileSpec{Name: ProfileBalanced, Reason: "the LAN printer"}}), DimNetwork)
	// No profile at all: the loosest (CompareProfiles' zero stamp), below
	// every dimension of balanced.
	if fe := floorErr(t, try(Spec{Limits: capped}), ProfileDimensions...); fe.Profile != (ProfileStamp{}) {
		t.Errorf("a profileless Spec: %+v", fe)
	}
	// An approved grant cannot pass it either.
	labels := map[string]string{"project": "p"}
	floorErr(t, try(Spec{Limits: capped, Labels: labels, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{bpfGrant(labels)}}}), DimSyscalls)
	// Resolve says the same.
	if _, err := h.Resolve(ctx, Spec{Kind: KindBwrap, Env: env, Limits: capped, Profile: &ProfileSpec{Name: ProfileOpen}}); !errors.As(err, new(*ProfileFloorError)) {
		t.Errorf("Resolve of a looser box: %v", err)
	}
	// At or above the minimum, an older revision of it included.
	for _, ok := range []Spec{
		{Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}},
		{Limits: capped, Profile: &ProfileSpec{Name: "balanced@v0.50"}},
		{Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileSecure}},
	} {
		if err := try(ok); err != nil {
			t.Errorf("%s: %v", ok.Profile.Name, err)
		}
	}
}

func TestUpdateProfileNeverTakesABoxBelowTheMinimumWhoeverApproves(t *testing.T) {
	needSeccomp(t)
	var log profileAccessLog
	h, _ := floorHost(t, ProfileBalanced, log.authz(func(Access) bool { return true }))
	labels := map[string]string{"project": "p"}
	b := acquire(t, h, Spec{Limits: capped, Labels: labels, Profile: &ProfileSpec{Name: ProfileBalanced}})
	bpf := layer(SourceUser, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})

	// The host owner's own loosening: no op is asked of the owner, and the
	// floor still refuses it.
	err := h.UpdateProfile(WithIdentity(t.Context(), hostOwner), b.ID(), ProfileUpdate{Layers: []ProfileLayer{bpf}})
	if fe := floorErr(t, err, DimSyscalls); !slices.Contains(fe.Breaches[0].Dimensions[0].Loosened, "bpf") {
		t.Errorf("the refusal's items: %+v", fe.Breaches)
	}
	// A session's, with an approver that allows everything, and an
	// honoured grant: refused before the loosening's op is asked (nobody
	// is asked to approve what the floor refuses).
	ctx := WithIdentity(t.Context(), me)
	for _, l := range []ProfileLayer{bpf, bpfGrant(labels)} {
		floorErr(t, h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{l}}), DimSyscalls)
	}
	if n := len(log.of(OpSyscallsLoosen)); n != 0 {
		t.Errorf("a loosening below the floor was put to the approver %d times", n)
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 0 {
		t.Errorf("a refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}
	// A tightening passes.
	tight := layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"uname"}}})
	if err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{tight}}); err != nil {
		t.Errorf("a tightening: %v", err)
	}
}

// The floor is the minimum's tables, not "no loosening": a secure box may
// loosen down to balanced, never past it.
func TestALooseningWithinTheMinimumGoesThrough(t *testing.T) {
	needSeccomp(t)
	h, _ := floorHost(t, ProfileBalanced, nil)
	b := acquire(t, h, Spec{Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileSecure}})
	ctx := WithIdentity(t.Context(), hostOwner)
	env := layer(SourceUser, "the CLI reads its token from env", ProfileSet{Secrets: ProfileItems{Allow: []string{itemSecretEnv}}}, ProfileSet{})
	if err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{env}}); err != nil {
		t.Fatalf("secure loosened to balanced's secrets: %v", err)
	}
}

func TestUpdateSyscallsNeverTakesABoxBelowTheMinimum(t *testing.T) {
	needSeccomp(t)
	h, _ := floorHost(t, ProfileBalanced, func(context.Context, Access) (Decision, error) { return Decision{Verdict: Allow}, nil })
	b := acquire(t, h, Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}})
	for _, who := range []Identity{hostOwner, me} {
		ctx := WithIdentity(t.Context(), who)
		err := h.UpdateSyscalls(ctx, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "bpftrace", Override: SyscallSet{Allow: []string{"bpf"}}}}})
		if fe := floorErr(t, err, DimSyscalls); fe.Where != "UpdateSyscalls" || !slices.Equal(fe.Breaches[0].Dimensions[0].Loosened, []string{"bpf"}) {
			t.Errorf("%s: %+v", who.ID, fe)
		}
		if err := h.UpdateSyscalls(ctx, b.ID(), SyscallUpdate{Mode: SysObserve}); !errors.As(err, new(*ProfileFloorError)) {
			t.Errorf("%s: observe under the floor: %v", who.ID, err)
		}
	}
	// Under a weaker floor the same loosening is the approver's to decide.
	h2, _ := floorHost(t, ProfileLoose, nil)
	b2 := acquire(t, h2, Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}})
	err := h2.UpdateSyscalls(WithIdentity(t.Context(), hostOwner), b2.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "bpftrace", Override: SyscallSet{Allow: []string{"bpf"}}}}})
	if err != nil {
		t.Errorf("bpf under a loose floor: %v", err)
	}
}

func TestAMoveIntoABoxBelowTheMinimumIsRefusedAndTheOldBoxRunsOn(t *testing.T) {
	needSeccomp(t)
	az := &recordingAuthorizer{allow: map[string]bool{OpMoveLoosen: true}}
	h, _ := floorHost(t, ProfileBalanced, az.authorize)
	ctx := WithIdentity(t.Context(), me)
	env := []string{"PATH=/usr/bin:/bin"}
	a, _, err := h.Acquire(ctx, Spec{Kind: KindBwrap, Env: env, Limits: capped, Workspace: &WorkspaceSpec{Name: "w", Owner: "o"},
		Profile: &ProfileSpec{Name: ProfileBalanced}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	runIn(t, mustWS(t, a, "w"), "echo kept > k.txt")
	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"},
		Spec{Kind: KindBwrap, Env: env, Limits: capped, Profile: &ProfileSpec{Name: ProfileOpen}}, MoveOptions{Release: ReleaseOptions{Discard: true}})
	floorErr(t, err, DimKinds)
	if rep.To != "" {
		t.Errorf("a new box %s for a refused move", rep.To)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes: %v", got)
	}
	if out := runIn(t, mustWS(t, a, "w"), "cat k.txt"); out != "kept\n" {
		t.Errorf("A after the refusal: %q", out)
	}
}
