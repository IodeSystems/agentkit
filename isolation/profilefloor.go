package isolation

// The host owner's minimum profiles (HostPolicy.MinimumProfiles; dun,
// 2026-12-16: "a host that requires at least balanced", and then "a system
// minimum and a host minimum, neither stricter than the other").
//
// A host could already pin what a box must DELIVER (HostPolicy.Floor: its
// guarantees) and narrow what a profile ALLOWS (HostPolicy.Profiles: host
// layers, a ceiling per name). Neither said "no box here is looser than
// balanced": a Spec naming open, or naming balanced and loosening it with
// a reason, a trusted project or a grant, got exactly that. A minimum is
// that rule. Each is a profile ref ("balanced", or "balanced@v0.50" to pin
// a revision), resolved once at NewLocalHost to its tables, and every box
// is compared with EACH on CONTENT (profilecompare.go's compareViews, the
// same comparison CompareProfiles makes): the box's whole resolution, its
// host, grant, user, project and spec layers and its filter's preset and
// mode included, against that minimum's tables.
//
// There is a list, not one ref, because two minimums need not be ordered:
// one may loosen the other on some dimension (a revision pinned by one
// side, a host's own layer of a name), so no single stricter profile
// exists to stand for both. A box must be at least as tight as every
// entry, item by item. Looser than any is refused, *ProfileFloorError
// (ErrDenied) naming each minimum it broke (Breaches, in the list's order)
// with the dimensions and items it is looser on.
//
// Where it binds, each place a box's profile is decided or changed:
//
//   - Resolve and Acquire (applySpecProfile), so a MoveWorkspace's new
//     box (which is an Acquire) and a fleet member's boxes (the member's
//     LocalHost) too. A Spec that names no profile is the loosest
//     (CompareProfiles' zero stamp: no never-negotiable rule binds it), so
//     it breaks every minimum.
//   - UpdateProfile: the new resolution, judged with the update
//     (judgeProfileUpdate's bad, asked after box.profile as a fixed
//     dimension's change is), and again on an approver's answer
//     (Decision.Layers), which is judged the same way. The host owner's
//     own update included: the minimum is the host's floor, not the
//     box owner's, and no approval, grant or owner op lifts it. A fleet's
//     forwarded update runs here, on the member, so it binds there too.
//   - UpdateSyscalls (a filter changed directly, not through the
//     profile): a loosening that allows a call a minimum denies, beyond
//     what the box's own profile runs, or observe, is refused, checked on
//     the policy as asked and on the policy that would be stored (after
//     an approver's answer).
//
// An exec's layers and a grant's expiry only tighten, so they need no
// check. The host's own layers (HostPolicy.Profiles) are part of the
// box's resolution: a host layer that loosens a profile below a minimum
// makes every box of that profile refused, which is the owner's two rules
// contradicting each other, said in the refusal. An empty list is no
// floor, as before.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ProfileFloorError is a box whose profile is looser than one or more of
// the host's minimums (HostPolicy.MinimumProfiles). Profile is the box's
// stamp (zero: the Spec names no profile); Breaches are the minimums it
// broke, in the list's order, each with the dimensions it is looser on
// and their items. It wraps ErrDenied: no approval lifts it.
type ProfileFloorError struct {
	Profile  ProfileStamp         `json:"profile"`
	Breaches []ProfileFloorBreach `json:"breaches"`
	// Where is what was refused ("the Spec", "box box-1: UpdateProfile",
	// "UpdateSyscalls").
	Where string `json:"where,omitempty"`
}

// ProfileFloorBreach is one minimum a box broke: the minimum, and the
// dimensions the box is looser on (Direction loosen, Loosened the items).
type ProfileFloorBreach struct {
	Minimum    ProfileStamp             `json:"minimum"`
	Dimensions []ProfileDimensionChange `json:"dimensions"`
}

func (e *ProfileFloorError) Error() string {
	where := e.Where
	if where == "" {
		where = "the box"
	}
	box := e.Profile.Ref()
	if e.Profile == (ProfileStamp{}) {
		box = "no profile (the loosest)"
	}
	var parts []string
	for _, b := range e.Breaches {
		var dims []string
		for _, d := range b.Dimensions {
			dims = append(dims, d.Dimension+" ("+strings.Join(d.Loosened, ", ")+")")
		}
		parts = append(parts, b.Minimum.Ref()+" on "+strings.Join(dims, "; "))
	}
	return fmt.Sprintf("isolation: %s: %s would be looser than the host's minimum %s (HostPolicy.MinimumProfiles): the minimum is the host's, no approval lifts it",
		where, box, strings.Join(parts, ", and than "))
}

func (e *ProfileFloorError) Unwrap() error { return ErrDenied }

// Minimums is the minimums e's box broke, in the list's order.
func (e *ProfileFloorError) Minimums() []ProfileStamp {
	out := make([]ProfileStamp, 0, len(e.Breaches))
	for _, b := range e.Breaches {
		out = append(out, b.Minimum)
	}
	return out
}

// LoosenedDimensions is every dimension a breach names, in
// ProfileDimensions' order.
func (e *ProfileFloorError) LoosenedDimensions() []string {
	var out []string
	for _, dim := range ProfileDimensions {
		for _, b := range e.Breaches {
			if slices.ContainsFunc(b.Dimensions, func(d ProfileDimensionChange) bool { return d.Dimension == dim }) {
				out = append(out, dim)
				break
			}
		}
	}
	return out
}

// profileFloor is one minimum, resolved: its stamp and its tables.
type profileFloor struct {
	stamp ProfileStamp
	view  profileView
}

// profileFloors is a host's minimums, in HostPolicy.MinimumProfiles'
// order (none: no floor).
type profileFloors []profileFloor

// floorsOf is refs' floors. A ref that names nothing is an error naming
// its index.
func floorsOf(refs []string) (profileFloors, error) {
	var out profileFloors
	for i, ref := range refs {
		st, err := LookupProfile(ref)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		v, err := stampView(st)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		out = append(out, profileFloor{stamp: st, view: v})
	}
	return out, nil
}

// check refuses pa (a box's resolution; nil: no profile) looser than any
// of fs.
func (fs profileFloors) check(pa *profileApplied, where string) error {
	if len(fs) == 0 {
		return nil
	}
	v, stamp := noneView(), ProfileStamp{}
	if pa != nil {
		v, stamp = appliedView(pa), pa.st.stamp
	}
	e := &ProfileFloorError{Profile: stamp, Where: where}
	for _, f := range fs {
		c := compareViews(f.view, v)
		if !c.Loosens {
			continue
		}
		b := ProfileFloorBreach{Minimum: f.stamp}
		for _, d := range c.Dimensions {
			if d.Direction == DirectionLoosen {
				b.Dimensions = append(b.Dimensions, d)
			}
		}
		e.Breaches = append(e.Breaches, b)
	}
	if len(e.Breaches) == 0 {
		return nil
	}
	return e
}

// checkSyscalls refuses next (a filter UpdateSyscalls would store on a box
// whose profile runs run: nil for none) when it allows a call a minimum
// denies that run does not already allow, or observes where a minimum
// denies anything. A call run allows was judged with the box's profile (at
// Acquire or by UpdateProfile), and the host's own additions to it (a
// GPU's perf_event_open) are the profile's gpus dimension's.
func (fs profileFloors) checkSyscalls(stamp ProfileStamp, run *sysResolved, next SyscallPolicy) error {
	if len(fs) == 0 {
		return nil
	}
	nr, _, err := next.resolve()
	if err != nil {
		return err
	}
	beyond := map[string]bool{}
	if run != nil {
		for n, dir := range syscallChanges(run, nr) {
			beyond[n] = dir == dirLoosen
		}
	}
	e := &ProfileFloorError{Profile: stamp, Where: "UpdateSyscalls"}
	for _, f := range fs {
		var items []string
		for n, dir := range syscallChanges(f.view.st.sysR, nr) {
			if dir == dirLoosen && (run == nil || beyond[n]) {
				items = append(items, n)
			}
		}
		if next.mode() == SysObserve && filterDenies(f.view.st.sysR) {
			items = append(items, itemSysObserve)
		}
		if len(items) == 0 {
			continue
		}
		sort.Strings(items)
		e.Breaches = append(e.Breaches, ProfileFloorBreach{Minimum: f.stamp,
			Dimensions: []ProfileDimensionChange{{Dimension: DimSyscalls, Direction: DirectionLoosen, Loosened: items}}})
	}
	if len(e.Breaches) == 0 {
		return nil
	}
	return e
}
