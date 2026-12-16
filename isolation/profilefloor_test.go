package isolation

// HostPolicy.MinimumProfile as data (profilefloor.go): a ref that names
// nothing fails NewLocalHost, and the floor compares a resolution, layers
// included. The live paths are profilefloor_linux_test.go's.

import (
	"errors"
	"testing"
)

func TestAMinimumProfileThatNamesNothingFailsTheHostsPolicy(t *testing.T) {
	for ref, want := range map[string]error{"lax": ErrUnknownProfile, "balanced@v0.1": ErrUnknownProfileRevision} {
		if err := checkHostPolicy(HostPolicy{MinimumProfile: ref}); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", ref, err, want)
		}
	}
	for _, ref := range []string{"", ProfileBalanced, "balanced@v0.50"} {
		if err := checkHostPolicy(HostPolicy{MinimumProfile: ref}); err != nil {
			t.Errorf("%q: %v", ref, err)
		}
	}
	if (HostPolicy{MinimumProfile: ProfileBalanced}).IsZero() {
		t.Error("a policy with only a minimum is zero")
	}
}

func TestTheFloorComparesTheResolutionNotTheName(t *testing.T) {
	f, err := floorOf(ProfileBalanced)
	if err != nil {
		t.Fatal(err)
	}
	var none *profileFloor
	if err := none.check(nil, "x"); err != nil {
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
	if err := f.check(pa, "x"); !errors.As(err, &fe) || len(fe.Dimensions) != 1 || fe.Dimensions[0].Dimension != DimNetwork {
		t.Errorf("a host layer below the floor: %v", err)
	}
}
