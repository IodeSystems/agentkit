package isolation

// Comparing two profiles, per dimension (dun, 2026-12-16: "is moving this
// session from one stamp to another a loosening?").
//
// The ladder (ProfileNames, weakest first) orders the NAMES of one
// revision. It says nothing about two revisions of one name
// (balanced@v0.50 and balanced@v0.51: v0.51 added the network item
// unbrokered and the guarantee net.broker), and nothing a host could not
// get wrong by comparing indexes. CompareProfiles reads the profiles'
// resolved CONTENT instead: every item's verdict over both revisions'
// vocabularies (an item a revision lacks is allowed there: a revision
// older than an item never denied it), the composed syscall filters by
// call and argument rule, and paranoid's tight bounds. It is the same
// per-item judgement a live update is labelled with (profiledirection.go:
// itemDirection, itemChanges, syscallChanges), not a second copy of it.
//
// It is symmetric by construction: what To loosens past From is exactly
// what From tightens past To. A dimension's loosenings are the items its
// To allows that its From denies; its tightenings are From's loosenings
// past To, computed the same way the other way round. A syscall whose
// errno alone differs (denied either way) is neither. The Direction of a
// dimension is loosen when anything in it loosens (as the update labels:
// a dimension that loosens one item and tightens another is a
// loosening), tighten when only tightenings, else same.
//
// The zero ProfileStamp is NO PROFILE, the loosest there is (dun,
// 2026-12-16: every consumer special-cased it). That is what a Spec with no
// Profile resolves to: not a host default (there is none; HostPolicy.Floor,
// MaxLimits and the Filter bind every box, profiled or not, so they are no
// difference between the two), but the Spec's own fields, judged by no
// table. So none allows every item of every dimension (open's tables, which
// deny nothing) AND is not bound by the never-negotiable rules (profile.go:
// neverItems), which bind every profiled box, open's included: a .git entry
// or an escaping link through Apply (filesystem), a non-native ABI, which
// means no filter at all and so also the host, landlock and seatbelt kinds
// open cannot run on (syscalls), a secret in argv (secrets). Moving to none
// loosens every dimension From denies something in, plus those three, by
// name; moving from none loosens nothing, and tightens to To by exactly the
// same items (symmetric, as above). From open, then, kinds, network,
// caches, limits, accept and gpus are "same": open already allows all of
// them, and content says so. A stamp that is only partly set (a name with
// no revision, a hash alone) is not none: it is refused, as any stamp
// VerifyStamp refuses.
//
// The same comparison of a box's resolution (its layers, its spec-layer
// loosenings and its filter's mode included) against a profile's tables is
// the host's floor (profilefloor.go: HostPolicy.MinimumProfiles).

import (
	"slices"
	"sort"
)

// ProfileComparison is To judged against From, per dimension.
type ProfileComparison struct {
	From ProfileStamp `json:"from"`
	To   ProfileStamp `json:"to"`
	// Dimensions is every dimension, in ProfileDimensions' order.
	Dimensions []ProfileDimensionChange `json:"dimensions"`
	// Loosens: To loosens From on at least one dimension. Moving a box
	// from From to To is a loosening, whatever the ladder says.
	Loosens bool `json:"loosens"`
	// Tightens: To tightens From on at least one dimension.
	Tightens bool `json:"tightens"`
}

// ProfileDimensionChange is one dimension of a ProfileComparison.
type ProfileDimensionChange struct {
	Dimension string `json:"dimension"`
	// Direction is DirectionLoosen, DirectionTighten or DirectionSame.
	Direction string `json:"direction"`
	// Loosened are the items To allows that From denies (for syscalls: the
	// calls, by name, any of whose decisions To allows where From denies;
	// "default" for the decision of every call neither names (paranoid's
	// allowlist); "observe" for a filter that denies nothing; for limits "over-tight"
	// also when To's tight bound is wider), sorted. Tightened is the same
	// the other way round.
	Loosened  []string `json:"loosened,omitempty"`
	Tightened []string `json:"tightened,omitempty"`
}

// Dimension is c's change of dim (the zero value for a name that is not a
// dimension).
func (c ProfileComparison) Dimension(dim string) ProfileDimensionChange {
	for _, d := range c.Dimensions {
		if d.Dimension == dim {
			return d
		}
	}
	return ProfileDimensionChange{}
}

// LoosenedDimensions is the dimensions To loosens, in ProfileDimensions'
// order.
func (c ProfileComparison) LoosenedDimensions() []string {
	var out []string
	for _, d := range c.Dimensions {
		if d.Direction == DirectionLoosen {
			out = append(out, d.Dimension)
		}
	}
	return out
}

// CompareProfiles judges b against a, per dimension, by the profiles'
// content at their revisions (this file's doc). The zero stamp is no
// profile (the loosest: this file's doc). Any other stamp is verified
// first (VerifyStamp): an unknown name or revision, or a hash that is not
// its revision's here, is an error, never a guess.
func CompareProfiles(a, b ProfileStamp) (ProfileComparison, error) {
	va, err := stampView(a)
	if err != nil {
		return ProfileComparison{}, err
	}
	vb, err := stampView(b)
	if err != nil {
		return ProfileComparison{}, err
	}
	c := compareViews(va, vb)
	c.From, c.To = a, b
	return c, nil
}

// profileView is what a comparison reads of a profile: its resolution (the
// items' verdicts, the composed filter, the revision's tables), whether
// its filter runs in observe (it denies nothing), and whether it is no
// profile at all (none: open's tables, and no never-negotiable rule).
type profileView struct {
	st      *profileState
	observe bool
	none    bool
}

// noneView is no profile's view (this file's doc).
func noneView() profileView {
	st, err := resolveProfile(&ProfileSpec{Name: ProfileOpen}, ProfileOptions{}, nil)
	if err == nil {
		err = st.composeSyscalls(nil, "")
	}
	if err != nil {
		panic(err) // this release's open resolves, or nothing does
	}
	return profileView{st: st, none: true}
}

// stampView is s's tables, verified, as a view: no layer, no Spec. The
// zero stamp is no profile.
func stampView(s ProfileStamp) (profileView, error) {
	if s == (ProfileStamp{}) {
		return noneView(), nil
	}
	if err := VerifyStamp(s); err != nil {
		return profileView{}, err
	}
	st, err := resolveProfile(&ProfileSpec{Name: s.Ref()}, ProfileOptions{}, nil)
	if err == nil {
		err = st.composeSyscalls(nil, "")
	}
	if err != nil {
		return profileView{}, err
	}
	return profileView{st: st}, nil
}

// appliedView is a box's resolution as a view.
func appliedView(pa *profileApplied) profileView {
	return profileView{st: pa.st, observe: pa.spec.Syscalls != nil && pa.spec.Syscalls.mode() == SysObserve}
}

// compareViews is b judged against a (no stamps set).
func compareViews(a, b profileView) ProfileComparison {
	loose, tight := loosenedPast(a, b), loosenedPast(b, a)
	var c ProfileComparison
	for _, dim := range ProfileDimensions {
		d := ProfileDimensionChange{Dimension: dim, Direction: DirectionSame, Loosened: loose[dim], Tightened: tight[dim]}
		switch {
		case len(d.Loosened) > 0:
			d.Direction = DirectionLoosen
			c.Loosens = true
		case len(d.Tightened) > 0:
			d.Direction = DirectionTighten
		}
		c.Tightens = c.Tightens || len(d.Tightened) > 0
		c.Dimensions = append(c.Dimensions, d)
	}
	return c
}

// loosenedPast is, per dimension, what b allows that a denies, sorted:
// the items by itemChanges, the calls by syscallChanges (its loosenings
// only: its tightenings include an errno change among denials, which is
// no loosening either way round), observe, and a wider tight bound.
func loosenedPast(a, b profileView) map[string][]string {
	out := map[string][]string{}
	for dim, items := range itemChanges(a.st, b.st) {
		for it, dir := range items {
			if dir == dirLoosen {
				out[dim] = append(out[dim], it)
			}
		}
	}
	for n, dir := range syscallChanges(a.st.sysR, b.st.sysR) {
		if dir == dirLoosen {
			out[DimSyscalls] = append(out[DimSyscalls], n)
		}
	}
	if b.none && !a.none {
		// The rules every profiled box has and no profile does.
		for dim, never := range neverItems {
			for it := range never {
				out[dim] = append(out[dim], it)
			}
		}
	}
	if b.observe && !a.observe && filterDenies(a.st.sysR) {
		out[DimSyscalls] = append(out[DimSyscalls], itemSysObserve)
	}
	if a.st.verdictOf(DimLimits, itemLimOverTight) == verdictDeny && b.st.verdictOf(DimLimits, itemLimOverTight) == verdictDeny &&
		tightWider(a.st.def.Tight, b.st.def.Tight) && !slices.Contains(out[DimLimits], itemLimOverTight) {
		out[DimLimits] = append(out[DimLimits], itemLimOverTight)
	}
	for _, its := range out {
		sort.Strings(its)
	}
	return out
}

// tightWider reports whether b's tight bounds let a box above a's: a field
// a bounds that b leaves unbounded (0) or bounds higher.
func tightWider(a, b Limits) bool {
	wider := func(x, y int64) bool { return x > 0 && (y == 0 || y > x) }
	return wider(a.MemoryMax, b.MemoryMax) || wider(a.Pids, b.Pids)
}

// filterDenies reports whether r denies any call (its default, a call, or
// an argument rule): observe loosens only a filter that denies something.
func filterDenies(r *sysResolved) bool {
	if r == nil {
		return false
	}
	if r.def.denies() {
		return true
	}
	for _, b := range r.names {
		if b.base.denies() {
			return true
		}
		for _, ru := range b.rules {
			if verdictOf(ru.Action, ru.Errno).denies() {
				return true
			}
		}
	}
	return false
}
