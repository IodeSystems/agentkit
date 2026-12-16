package isolation

// The host owner's minimum profile (HostPolicy.MinimumProfile; dun,
// 2026-12-16: "a host that requires at least balanced").
//
// A host could already pin what a box must DELIVER (HostPolicy.Floor: its
// guarantees) and narrow what a profile ALLOWS (HostPolicy.Profiles: host
// layers, a ceiling per name). Neither said "no box here is looser than
// balanced": a Spec naming open, or naming balanced and loosening it with
// a reason, a trusted project or a grant, got exactly that. The minimum is
// that rule. It is a profile ref ("balanced", or "balanced@v0.50" to pin a
// revision), resolved once at NewLocalHost to its tables, and every box
// is compared with it on CONTENT (profilecompare.go's compareViews, the
// same comparison CompareProfiles makes): the box's whole resolution, its
// host, grant, user, project and spec layers and its filter's preset and
// mode included, against the minimum's tables. Looser on any item of any
// dimension is refused, *ProfileFloorError (ErrDenied) naming the
// dimensions and the items.
//
// Where it binds, each place a box's profile is decided or changed:
//
//   - Resolve and Acquire (applySpecProfile), so a MoveWorkspace's new
//     box (which is an Acquire) and a fleet member's boxes (the member's
//     LocalHost) too. A Spec that names no profile is refused: it has
//     none of the minimum's rules.
//   - UpdateProfile: the new resolution, judged with the update
//     (judgeProfileUpdate's bad, asked after box.profile as a fixed
//     dimension's change is), and again on an approver's answer
//     (Decision.Layers), which is judged the same way. The host owner's
//     own update included: the minimum is the host's floor, not the
//     box owner's, and no approval, grant or owner op lifts it. A fleet's
//     forwarded update runs here, on the member, so it binds there too.
//   - UpdateSyscalls (a filter changed directly, not through the
//     profile): a loosening that allows a call the minimum denies, beyond
//     what the box's own profile runs, or observe, is refused, checked on
//     the policy that would be stored (after an approver's answer).
//
// An exec's layers and a grant's expiry only tighten, so they need no
// check. The host's own layers (HostPolicy.Profiles) are part of the
// box's resolution: a host layer that loosens a profile below the minimum
// makes every box of that profile refused, which is the owner's two rules
// contradicting each other, said in the refusal. Unset ("") is no floor,
// as before.

import (
	"fmt"
	"sort"
	"strings"
)

// ProfileFloorError is a box whose profile is looser than the host's
// minimum (HostPolicy.MinimumProfile). Profile is the box's stamp (zero:
// the Spec names no profile); Dimensions are the dimensions it loosens
// past the minimum, each with the items. It wraps ErrDenied: no approval
// lifts it.
type ProfileFloorError struct {
	Minimum    ProfileStamp             `json:"minimum"`
	Profile    ProfileStamp             `json:"profile"`
	Dimensions []ProfileDimensionChange `json:"dimensions,omitempty"`
	// Where is what was refused ("Spec.Profile", "UpdateProfile",
	// "UpdateSyscalls").
	Where string `json:"where,omitempty"`
}

func (e *ProfileFloorError) Error() string {
	where := e.Where
	if where == "" {
		where = "the box"
	}
	if e.Profile.Name == "" {
		return fmt.Sprintf("isolation: %s names no profile, and the host's minimum is %s (HostPolicy.MinimumProfile): name one at least as strict", where, e.Minimum.Ref())
	}
	var parts []string
	for _, d := range e.Dimensions {
		parts = append(parts, d.Dimension+" ("+strings.Join(d.Loosened, ", ")+")")
	}
	return fmt.Sprintf("isolation: %s: %s would be looser than the host's minimum %s (HostPolicy.MinimumProfile) on %s: the minimum is the host's, no approval lifts it",
		where, e.Profile.Ref(), e.Minimum.Ref(), strings.Join(parts, "; "))
}

func (e *ProfileFloorError) Unwrap() error { return ErrDenied }

// LoosenedDimensions is the names of e's dimensions.
func (e *ProfileFloorError) LoosenedDimensions() []string {
	out := make([]string, 0, len(e.Dimensions))
	for _, d := range e.Dimensions {
		out = append(out, d.Dimension)
	}
	return out
}

// profileFloor is a host's minimum, resolved: its stamp and its tables.
type profileFloor struct {
	stamp ProfileStamp
	view  profileView
}

// floorOf is ref's floor, nil for "".
func floorOf(ref string) (*profileFloor, error) {
	if ref == "" {
		return nil, nil
	}
	st, err := LookupProfile(ref)
	if err != nil {
		return nil, err
	}
	v, err := stampView(st)
	if err != nil {
		return nil, err
	}
	return &profileFloor{stamp: st, view: v}, nil
}

// check refuses pa (a box's resolution; nil: no profile) looser than f.
// A nil f is no floor.
func (f *profileFloor) check(pa *profileApplied, where string) error {
	if f == nil {
		return nil
	}
	v, stamp := noneView(), ProfileStamp{}
	if pa != nil {
		v, stamp = appliedView(pa), pa.st.stamp
	}
	c := compareViews(f.view, v)
	if !c.Loosens {
		return nil
	}
	e := &ProfileFloorError{Minimum: f.stamp, Profile: stamp, Where: where}
	for _, d := range c.Dimensions {
		if d.Direction == DirectionLoosen {
			e.Dimensions = append(e.Dimensions, d)
		}
	}
	return e
}

// checkSyscalls refuses next (a filter UpdateSyscalls would store on a box
// whose profile runs run: nil for none) when it allows a call f denies
// that run does not already allow, or observes where f denies anything.
// A call run allows was judged with the box's profile (at Acquire or by
// UpdateProfile), and the host's own additions to it (a GPU's
// perf_event_open) are the profile's gpus dimension's.
func (f *profileFloor) checkSyscalls(stamp ProfileStamp, run *sysResolved, next SyscallPolicy) error {
	if f == nil {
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
		return nil
	}
	sort.Strings(items)
	return &ProfileFloorError{Minimum: f.stamp, Profile: stamp, Where: "UpdateSyscalls",
		Dimensions: []ProfileDimensionChange{{Dimension: DimSyscalls, Direction: DirectionLoosen, Loosened: items}}}
}
