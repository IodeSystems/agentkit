package isolation

// Which way a live profile update moves each dimension (design §20,
// "Direction"; dun, 2026-12-13: a session tightens its own box).
//
// LocalHost.UpdateProfile was gated as "box.profile" BEFORE the new
// resolution was known, so an Authorizer saw only "this caller changes
// this box's profile" and could not tell a tightening from a loosening.
// dun lets a session tighten its own box, and relied on the per-op
// re-asks (OpSyscallsLoosen, OpRaiseLimits, OpSecretsLoosen) for the
// rest. Those stay, as defense in depth, and the Access now carries the
// direction itself, as §16a's limits.<field> labels do for SetLimits:
//
//	profile.<dim>        = "tighten" | "loosen" | "same"   (every dimension)
//	profile.<dim>.<item> = "tighten" | "loosen"            (each changed item)
//
// <dim> is a ProfileDimensions name; <item> a profileItems name, or for
// syscalls the call's name (its base verdict or any of its argument
// rules: loosen when one of them allowed what was denied). A dimension is
// "loosen" when any item loosens, else "tighten" when any changes, else
// "same". An item a new layer allows that the box's profile denied is
// "loosen" even when another layer's deny hides it from the net result
// (layerLoosens): when that deny goes, the allow decides. The box's own
// labels under "profile." are dropped from that
// Access first: they are the acquirer's words and must not pre-answer
// the direction. So a host Policy can allow box.profile to a session
// when no label says loosen.
//
// The direction of an item. Every item of every dimension was audited
// (2026-12-13) for the sense of its verdicts: allow is always the looser
// one. The items a Spec field asks for (a kind, network full, a writable
// mount, a GPU, an env secret, …) are refused when denied; the property
// items (filesystem host-data and git-writable, limits unmeasured) and the
// required caps (an unset memory_max, pids, cpu_weight, memory_high,
// scratch_max) are a guarantee or a cap REQUIRED when denied; over-tight
// is paranoid's bounds held at SetLimits when denied. No item is the
// inverse ("required" allowed = tighter), and the ladder test
// (TestEachDimensionOfAStrongerProfileDeniesEveryItemAWeakerOneDenies)
// would see one: a stronger profile would allow it. itemDirection is the
// one place that sense lives, so an item with the other sense changes it
// here, never in each caller.

import (
	"slices"
	"strings"
)

// The directions: a profile update's labels and a ProfileComparison's
// ProfileDimensionChange.Direction.
const (
	DirectionTighten = "tighten"
	DirectionLoosen  = "loosen"
	DirectionSame    = "same"

	dirTighten = DirectionTighten
	dirLoosen  = DirectionLoosen
	dirSame    = DirectionSame
)

// profileLabelPrefix is the TargetLabels namespace of a profile update.
const profileLabelPrefix = "profile."

// itemDirection is the way a verdict change of dim/item moves the box:
// "" when it does not change.
func itemDirection(dim, item, was, now string) string {
	if was == now {
		return ""
	}
	if now == verdictAllow {
		return dirLoosen
	}
	return dirTighten
}

// profileDelta is what an update changes: per dimension, each changed
// item's direction.
type profileDelta map[string]map[string]string

// profileChanges is the delta from old's resolution to nw's: the items by
// verdict, the syscalls by their composed filters (each call's base
// verdict and its argument rules).
func profileChanges(old, nw *profileApplied) profileDelta {
	d := itemChanges(old.st, nw.st)
	for n, dir := range syscallChanges(old.st.sysR, nw.st.sysR) {
		d[DimSyscalls][n] = dir
	}
	return d
}

// itemChanges is every dimension's changed items from a to b (syscalls
// left empty: its items are calls, syscallChanges'), over both
// revisions' vocabularies: an item one revision lacks is allowed there
// (profileState.verdictOf), so a move between revisions of one name
// (balanced@v0.50 to @v0.51) is judged by content, never by the stamp.
// A live update has one stamp (judgeProfileUpdate refuses a changed
// one), so there the two vocabularies are one.
func itemChanges(a, b *profileState) profileDelta {
	d := profileDelta{}
	for _, dim := range ProfileDimensions {
		d[dim] = map[string]string{}
		if dim == DimSyscalls {
			continue
		}
		for _, it := range unionItems(a.def.items(dim), b.def.items(dim)) {
			if dir := itemDirection(dim, it, a.verdictOf(dim, it), b.verdictOf(dim, it)); dir != "" {
				d[dim][it] = dir
			}
		}
	}
	return d
}

// unionItems is a's items, then b's that a lacks.
func unionItems(a, b []string) []string {
	out := slices.Clone(a)
	for _, it := range b {
		if !slices.Contains(out, it) {
			out = append(out, it)
		}
	}
	return out
}

// layerLoosens marks in d every item one of layers allows that old (the
// box's profile before the update) denies, as a loosening, whatever the
// net result: the direction is each layer's, not only the sum's. An
// allow hidden by another layer's deny is still a loosening the box now
// carries: when that deny goes (a grant's pin expires, a host layer
// changes), the allow decides, and nobody was asked about it. A rule that
// allows is a loosening of its call the same way. The live dimensions
// only (limits, secrets, syscalls): the others are fixed at Acquire, and
// an update that changes one is refused on the net result.
func layerLoosens(d profileDelta, old *profileApplied, layers []ProfileLayer) {
	for _, l := range layers {
		for _, set := range []ProfileSet{l.Override, l.Add} {
			for _, dim := range []string{DimLimits, DimSecrets} {
				it := set.items(dim)
				if it == nil {
					continue
				}
				for _, item := range it.Allow {
					if old.st.items[dim][item].Verdict != verdictAllow {
						d[dim][item] = dirLoosen
					}
				}
			}
			sys := set.Syscalls
			for _, n := range sys.Allow {
				if v, _, _ := old.st.sysR.decisionOf(n); v.denies() {
					d[DimSyscalls][n] = dirLoosen
				}
			}
			for _, ru := range sys.Rules {
				if ru.Action == SysAllow {
					d[DimSyscalls][ru.Name] = dirLoosen
				}
			}
		}
	}
}

// sysDefaultItem is syscallChanges' name for the filters' default: the
// decision of every call neither names. No system call has that name.
const sysDefaultItem = "default"

// syscallChanges is each call whose decision differs between two filters,
// by name: loosen when its base or any of its argument rules allowed what
// was denied, else tighten; and sysDefaultItem when their defaults differ.
// An errno change among denials is a tighten: the call is denied either
// way.
func syscallChanges(a, b *sysResolved) map[string]string {
	out := map[string]string{}
	if a == nil || b == nil {
		return out
	}
	mark := func(n string, was, now sysVerdict) {
		if was == now {
			return
		}
		if was.denies() && !now.denies() {
			out[n] = dirLoosen
		} else if out[n] == "" {
			out[n] = dirTighten
		}
	}
	// The default decides every call neither filter names: two presets'
	// (paranoid's allowlist against secure's denials) differ there and
	// nowhere else. A live update never changes it (a layer names calls).
	mark(sysDefaultItem, a.def, b.def)
	names := map[string]bool{}
	for n := range a.names {
		names[n] = true
	}
	for n := range b.names {
		names[n] = true
	}
	ruleOf := func(r *sysResolved, n string, x sysRuleR) (sysVerdict, bool) {
		if bn := r.names[n]; bn != nil {
			for _, y := range bn.rules {
				if y.Arg == x.Arg && y.MaskSet == x.MaskSet {
					return verdictOf(y.Action, y.Errno), true
				}
			}
		}
		return sysVerdict{}, false
	}
	for n := range names {
		wa, _, _ := a.decisionOf(n)
		wb, _, _ := b.decisionOf(n)
		mark(n, wa, wb)
		// A rule present on one side only is measured against the other
		// side's base: those calls were decided by it there.
		if bn := b.names[n]; bn != nil {
			for _, ru := range bn.rules {
				was, ok := ruleOf(a, n, ru)
				if !ok {
					was = wa
				}
				mark(n, was, verdictOf(ru.Action, ru.Errno))
			}
		}
		if an := a.names[n]; an != nil {
			for _, ru := range an.rules {
				if _, ok := ruleOf(b, n, ru); !ok {
					mark(n, verdictOf(ru.Action, ru.Errno), wb)
				}
			}
		}
	}
	return out
}

// dim is dimension dim's direction.
func (d profileDelta) dim(dim string) string {
	out := dirSame
	for _, dir := range d[dim] {
		if dir == dirLoosen {
			return dirLoosen
		}
		out = dirTighten
	}
	return out
}

// loosens reports whether the update loosens dim.
func (d profileDelta) loosens(dim string) bool { return d.dim(dim) == dirLoosen }

// labels is box's labels with the update's direction labels, box's own
// "profile." labels dropped (a nil delta: dropped, and no direction).
func (d profileDelta) labels(box map[string]string) map[string]string {
	out := make(map[string]string, len(box)+len(ProfileDimensions))
	for k, v := range box {
		if !strings.HasPrefix(k, profileLabelPrefix) {
			out[k] = v
		}
	}
	if d == nil {
		return out // the direction is not known yet
	}
	for _, dim := range ProfileDimensions {
		out[profileLabelPrefix+dim] = d.dim(dim)
		for it, dir := range d[dim] {
			out[profileLabelPrefix+dim+"."+it] = dir
		}
	}
	return out
}
