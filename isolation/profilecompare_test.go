package isolation

// CompareProfiles (profilecompare.go): by content, across revisions,
// symmetric, and refusing a stamp it cannot verify.

import (
	"errors"
	"slices"
	"testing"
)

func allStamps(t *testing.T) []ProfileStamp {
	t.Helper()
	var out []ProfileStamp
	for _, rev := range ProfileRevisions() {
		for _, name := range ProfileNames {
			st, err := LookupProfile(name + "@" + rev)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, st)
		}
	}
	return out
}

func mustCompare(t *testing.T, a, b ProfileStamp) ProfileComparison {
	t.Helper()
	c, err := CompareProfiles(a, b)
	if err != nil {
		t.Fatalf("%s → %s: %v", a.Ref(), b.Ref(), err)
	}
	return c
}

// A move between two revisions of one name is judged by their tables:
// v0.51's balanced is v0.50's plus an item every profile allows, so the
// move changes nothing, either way, although the stamps (and hashes)
// differ. A ladder-index comparison cannot say this; dun had to treat it
// as a loosening.
func TestARevisionMoveOfOneNameIsJudgedByContent(t *testing.T) {
	for _, name := range ProfileNames {
		old, _ := LookupProfile(name + "@v0.50")
		nw, _ := LookupProfile(name + "@v0.51")
		if old.Hash == nw.Hash {
			t.Fatalf("%s: the revisions share a hash", name)
		}
		for _, c := range []ProfileComparison{mustCompare(t, old, nw), mustCompare(t, nw, old)} {
			if c.Loosens || c.Tightens {
				t.Errorf("%s → %s: %+v", c.From.Ref(), c.To.Ref(), c)
			}
			if len(c.Dimensions) != len(ProfileDimensions) {
				t.Errorf("%d dimensions", len(c.Dimensions))
			}
			for _, d := range c.Dimensions {
				if d.Direction != DirectionSame {
					t.Errorf("%s → %s: %s is %s", c.From.Ref(), c.To.Ref(), d.Dimension, d.Direction)
				}
			}
		}
	}
	// Across revisions AND names: balanced@v0.50 → secure@v0.51 tightens
	// network (egress) and loosens nothing.
	a, _ := LookupProfile("balanced@v0.50")
	b, _ := LookupProfile("secure@v0.51")
	c := mustCompare(t, a, b)
	if c.Loosens || !c.Tightens || !slices.Contains(c.Dimension(DimNetwork).Tightened, itemNetEgress) {
		t.Errorf("balanced@v0.50 → secure@v0.51: %+v", c)
	}
}

// What To loosens past From is exactly what From tightens past To, for
// every pair of every revision, and a stamp compared with itself is the
// same on every dimension.
func TestACompareIsSymmetricConsistent(t *testing.T) {
	all := append(allStamps(t), ProfileStamp{}) // no profile among them
	for _, a := range all {
		for _, b := range all {
			ab, ba := mustCompare(t, a, b), mustCompare(t, b, a)
			if ab.Loosens != ba.Tightens || ab.Tightens != ba.Loosens {
				t.Errorf("%s ↔ %s: loosens %v/%v tightens %v/%v", a.Ref(), b.Ref(), ab.Loosens, ba.Loosens, ab.Tightens, ba.Tightens)
			}
			for i, d := range ab.Dimensions {
				r := ba.Dimensions[i]
				if d.Dimension != r.Dimension || !slices.Equal(d.Loosened, r.Tightened) || !slices.Equal(d.Tightened, r.Loosened) {
					t.Errorf("%s ↔ %s %s: %+v / %+v", a.Ref(), b.Ref(), d.Dimension, d, r)
				}
			}
			if a == b && (ab.Loosens || ab.Tightens) {
				t.Errorf("%s against itself: %+v", a.Ref(), ab)
			}
		}
	}
}

// The ladder, as content: a stronger profile never loosens a weaker one,
// and a weaker one loosens every stronger one on some dimension, the
// syscalls among them (each preset denies more).
func TestTheLadderIsWhatTheContentSays(t *testing.T) {
	for i, wn := range ProfileNames {
		for _, sn := range ProfileNames[i+1:] {
			w, _ := LookupProfile(wn)
			s, _ := LookupProfile(sn)
			up, down := mustCompare(t, w, s), mustCompare(t, s, w)
			if up.Loosens || !up.Tightens {
				t.Errorf("%s → %s loosens: %v", wn, sn, up.LoosenedDimensions())
			}
			if !down.Loosens || !slices.Contains(down.LoosenedDimensions(), DimSyscalls) {
				t.Errorf("%s → %s: loosened %v", sn, wn, down.LoosenedDimensions())
			}
		}
	}
	// balanced → open names its items.
	b, _ := LookupProfile(ProfileBalanced)
	o, _ := LookupProfile(ProfileOpen)
	c := mustCompare(t, b, o)
	if got := c.Dimension(DimNetwork).Loosened; !slices.Equal(got, []string{itemNetFull, itemNetHostPorts}) {
		t.Errorf("balanced → open network loosens %v", got)
	}
	if got := c.Dimension(DimKinds).Loosened; !slices.Contains(got, string(KindHost)) {
		t.Errorf("balanced → open kinds loosens %v", got)
	}
	if !slices.Contains(c.Dimension(DimSyscalls).Loosened, "bpf") {
		t.Errorf("balanced → open syscalls loosens %v", c.Dimension(DimSyscalls).Loosened)
	}
}

func TestACompareOfAStampItCannotVerifyIsAnError(t *testing.T) {
	good, _ := LookupProfile(ProfileBalanced)
	for _, c := range []struct {
		st   ProfileStamp
		want error
	}{
		{ProfileStamp{Name: "lax", Revision: ProfileRevision, Hash: good.Hash}, ErrUnknownProfile},
		{ProfileStamp{Name: ProfileBalanced, Revision: "v9.9", Hash: good.Hash}, ErrUnknownProfileRevision},
		{ProfileStamp{Name: ProfileBalanced, Revision: ProfileRevision, Hash: "0123456789abcdef"}, ErrProfileHashMismatch},
	} {
		if _, err := CompareProfiles(good, c.st); !errors.Is(err, c.want) {
			t.Errorf("to %+v: %v, want %v", c.st, err, c.want)
		}
		if _, err := CompareProfiles(c.st, good); !errors.Is(err, c.want) {
			t.Errorf("from %+v: %v, want %v", c.st, err, c.want)
		}
	}
}

// A box's resolution against a profile's tables reads its layers, its
// filter's weaker preset and observe: what the floor compares.
func TestAResolutionsLayersAndObserveAreWhatAViewCompares(t *testing.T) {
	floor, err := stampView(mustLookup(t, ProfileBalanced))
	if err != nil {
		t.Fatal(err)
	}
	plain := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{})
	if c := compareViews(floor, appliedView(plain)); c.Loosens {
		t.Errorf("balanced against itself: %v", c.LoosenedDimensions())
	}
	bpf := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{},
		layer(SourceUser, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{}))
	if c := compareViews(floor, appliedView(bpf)); !slices.Equal(c.Dimension(DimSyscalls).Loosened, []string{"bpf"}) {
		t.Errorf("a layer allowing bpf: %+v", c.Dimension(DimSyscalls))
	}
	obs := Spec{Kind: KindBwrap, Limits: capped, Syscalls: &SyscallPolicy{Mode: SysObserve}}
	spec := obs
	spec.Profile = &ProfileSpec{Name: ProfileSecure, Reason: "observe a run"}
	pa, err := applyProfile(spec, ProfileOptions{ScratchMax: 1 << 30})
	if err != nil || len(pa.refused) > 0 {
		t.Fatal(err, pa.refused)
	}
	if c := compareViews(floor, appliedView(pa)); !slices.Contains(c.Dimension(DimSyscalls).Loosened, itemSysObserve) {
		t.Errorf("secure observing against balanced: %+v", c.Dimension(DimSyscalls))
	}
}

func mustLookup(t *testing.T, ref string) ProfileStamp {
	t.Helper()
	st, err := LookupProfile(ref)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The zero stamp is no profile: what a Spec with no Profile resolves to,
// the loosest there is. Moving to it loosens every dimension a profile
// denies something in, plus the never-negotiable rules (no profile has
// them); moving from it loosens nothing. A stamp only partly set is not it.
func TestTheZeroStampIsNoProfileTheLoosest(t *testing.T) {
	none := ProfileStamp{}
	for _, s := range allStamps(t) {
		from := mustCompare(t, none, s)
		if from.Loosens || !from.Tightens {
			t.Errorf("none → %s: loosens %v", s.Ref(), from.LoosenedDimensions())
		}
		to := mustCompare(t, s, none)
		for _, dim := range []string{DimFilesystem, DimSyscalls, DimSecrets} {
			for never := range neverItems[dim] {
				if !slices.Contains(to.Dimension(dim).Loosened, never) {
					t.Errorf("%s → none: %s does not loosen %s: %v", s.Ref(), dim, never, to.Dimension(dim).Loosened)
				}
			}
		}
	}
	// From balanced (and up) every dimension loosens.
	for _, name := range []string{ProfileBalanced, ProfileSecure, ProfileParanoid} {
		if got := mustCompare(t, mustLookup(t, name), none).LoosenedDimensions(); !slices.Equal(got, ProfileDimensions) {
			t.Errorf("%s → none loosens %v, want every dimension", name, got)
		}
	}
	// From open only the never-negotiable rules' dimensions: open's tables
	// deny nothing else.
	if got := mustCompare(t, mustLookup(t, ProfileOpen), none).LoosenedDimensions(); !slices.Equal(got, []string{DimFilesystem, DimSyscalls, DimSecrets}) {
		t.Errorf("open → none loosens %v", got)
	}
	if c := mustCompare(t, none, none); c.Loosens || c.Tightens {
		t.Errorf("none → none: %+v", c)
	}
	// Partly set: refused, as VerifyStamp refuses it.
	b := mustLookup(t, ProfileBalanced)
	for st, want := range map[ProfileStamp]error{
		{Name: ProfileBalanced}:                       ErrUnknownProfileRevision,
		{Name: ProfileBalanced, Revision: b.Revision}: ErrProfileHashMismatch,
		{Hash: b.Hash}:                                ErrUnknownProfileRevision,
		{Revision: b.Revision, Hash: b.Hash}:          ErrUnknownProfile,
	} {
		if _, err := CompareProfiles(st, b); !errors.Is(err, want) {
			t.Errorf("%+v: %v, want %v", st, err, want)
		}
	}
}
