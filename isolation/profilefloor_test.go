package isolation

// HostPolicy.MinimumProfiles as data (profilefloor.go): a ref that names
// nothing fails NewLocalHost, every entry binds, and the floor compares a
// resolution, layers included. The live paths are
// profilefloor_linux_test.go's.

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestAMinimumProfileThatNamesNothingFailsTheHostsPolicy(t *testing.T) {
	for ref, want := range map[string]error{"lax": ErrUnknownProfile, "balanced@v0.1": ErrUnknownProfileRevision} {
		err := checkHostPolicy(HostPolicy{MinimumProfiles: []string{ProfileBalanced, ref}})
		if !errors.Is(err, want) || !strings.Contains(err.Error(), "MinimumProfiles[1]") {
			t.Errorf("%q: %v, want %v at [1]", ref, err, want)
		}
	}
	for _, refs := range [][]string{nil, {ProfileBalanced}, {"balanced@v0.50", ProfileSecure}} {
		if err := checkHostPolicy(HostPolicy{MinimumProfiles: refs}); err != nil {
			t.Errorf("%q: %v", refs, err)
		}
	}
	if (HostPolicy{MinimumProfiles: []string{ProfileBalanced}}).IsZero() {
		t.Error("a policy with only a minimum is zero")
	}
}

func mustFloors(t *testing.T, refs ...string) profileFloors {
	t.Helper()
	fs, err := floorsOf(refs)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestTheFloorComparesTheResolutionNotTheName(t *testing.T) {
	f := mustFloors(t, ProfileBalanced)
	if err := profileFloors(nil).check(nil, "x"); err != nil {
		t.Errorf("no floor refused: %v", err)
	}
	if err := f.check(profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{}), "x"); err != nil {
		t.Errorf("balanced under balanced: %v", err)
	}
	// A host layer is the box's resolution too: the owner's two rules
	// contradicting each other are refused, not reconciled.
	host := ProfileLayer{Source: SourceHost, Layer: Layer[ProfileSet]{Reason: "the LAN printer", Override: ProfileSet{Network: ProfileItems{Allow: []string{itemNetHostPorts}}}}}
	pa := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{Host: []ProfileLayer{host}})
	var fe *ProfileFloorError
	if err := f.check(pa, "x"); !errors.As(err, &fe) || !slices.Equal(fe.LoosenedDimensions(), []string{DimNetwork}) {
		t.Errorf("a host layer below the floor: %v", err)
	}
	// No profile breaks every minimum, on every dimension of balanced.
	if err := f.check(nil, "x"); !errors.As(err, &fe) || fe.Profile != (ProfileStamp{}) || !slices.Equal(fe.LoosenedDimensions(), ProfileDimensions) {
		t.Errorf("no profile under balanced: %v", err)
	}
}

// Every minimum binds, and the refusal names each one broken, in the
// list's order, with its own dimensions.
func TestEveryMinimumBindsAndTheRefusalNamesEachBroken(t *testing.T) {
	fs := mustFloors(t, ProfileBalanced, ProfileSecure)
	bal := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{})
	var fe *ProfileFloorError
	if err := fs.check(bal, "x"); !errors.As(err, &fe) || len(fe.Breaches) != 1 || fe.Breaches[0].Minimum.Name != ProfileSecure {
		t.Fatalf("balanced under [balanced, secure]: %v", err)
	}
	open := profiled(t, Spec{Kind: KindBwrap}, ProfileOpen, ProfileOptions{})
	if err := fs.check(open, "x"); !errors.As(err, &fe) || len(fe.Breaches) != 2 ||
		fe.Minimums()[0].Name != ProfileBalanced || fe.Minimums()[1].Name != ProfileSecure {
		t.Fatalf("open under [balanced, secure]: %v", err)
	}
	if !strings.Contains(fe.Error(), "balanced@"+ProfileRevision) || !strings.Contains(fe.Error(), "secure@"+ProfileRevision) {
		t.Errorf("the refusal does not name both minimums: %v", fe)
	}
	if err := fs.check(profiled(t, Spec{Kind: KindBwrap, Limits: capped, ScratchMax: 1 << 30}, ProfileSecure, ProfileOptions{ScratchMax: 1 << 30}), "x"); err != nil {
		t.Errorf("secure under [balanced, secure]: %v", err)
	}
}

// Two minimums neither of which is stricter (here each a resolution with a
// host layer that loosens it on a dimension the other denies): a box at
// either one's level breaks the other, so no single profile could stand
// for the list.
func TestTwoUnorderedMinimumsEachBind(t *testing.T) {
	why := func(dim string, items ...string) ProfileLayer {
		var set ProfileSet
		*set.items(dim) = ProfileItems{Allow: items}
		return ProfileLayer{Source: SourceHost, Layer: Layer[ProfileSet]{Reason: "the host's own", Override: set}}
	}
	// A: balanced, its host ports allowed. B: secure, its GPU profiling
	// allowed (only a host layer may: secure locks it).
	a := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{Host: []ProfileLayer{why(DimNetwork, itemNetHostPorts)}})
	b := profiled(t, Spec{Kind: KindBwrap, Limits: capped, ScratchMax: 1 << 30}, ProfileSecure,
		ProfileOptions{ScratchMax: 1 << 30, Host: []ProfileLayer{why(DimGPUs, itemGPUProfiling)}})
	ab, ba := compareViews(appliedView(a), appliedView(b)), compareViews(appliedView(b), appliedView(a))
	if !ab.Loosens || !ba.Loosens {
		t.Fatalf("A and B are ordered: A→B loosens %v, B→A loosens %v", ab.LoosenedDimensions(), ba.LoosenedDimensions())
	}
	fs := profileFloors{{stamp: a.st.stamp, view: appliedView(a)}, {stamp: b.st.stamp, view: appliedView(b)}}
	var fe *ProfileFloorError
	if err := fs.check(a, "x"); !errors.As(err, &fe) || len(fe.Breaches) != 1 || fe.Breaches[0].Minimum.Name != ProfileSecure {
		t.Errorf("A's level under [A, B]: %v", err)
	}
	if err := fs.check(b, "x"); !errors.As(err, &fe) || len(fe.Breaches) != 1 || fe.Breaches[0].Minimum.Name != ProfileBalanced ||
		!slices.Equal(fe.LoosenedDimensions(), []string{DimGPUs}) {
		t.Errorf("B's level under [A, B]: %v", err)
	}
}
