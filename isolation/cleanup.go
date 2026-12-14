package isolation

// The cleanup report (design §2; aw4 5e, and the fleet's taint). Release
// used to say only "error or not", so a box whose child escaped its process
// group, or whose scratch could not be removed, looked like any other: the
// next box on that machine inherited what was left. Release now says what
// it checked and what it found. A FAILED check taints the host: it refuses
// new boxes (a fleet member stops taking work) until a person clears it.
//
// "Not checked" is a third state, neither clean nor dirty: a driver (or a
// remote, a Lima guest) that cannot run a check says so instead of
// guessing. It never taints and never returns ErrDirty, and under a fleet it
// never allows a wipe-reuse (only a Clean report does).
//
// The bwrap driver runs every check (reap.go): processes left in what the
// box owns (its process group, its pid and user namespaces, its own
// cgroup), its scratch and cgroup directory still on disk, and what a
// process left still listens on. A LocalHost taints itself on a dirty
// report (host.go: Taints, ClearTaint, AllowWhenTainted, TaintStore).

import (
	"context"
	"errors"
	"slices"
	"time"
)

// ErrDirty is a Release whose cleanup check RAN and failed: something the
// box ran or made is still there. A report with checks NotChecked is never
// ErrDirty. A tainted LocalHost's Acquire refusal wraps it too (a box here
// did not clean up), naming the boxes; it crosses a link as itself.
var ErrDirty = errors.New("isolation: the box did not clean up")

// The checks a CleanupReport runs, as NotChecked names them.
const (
	CheckReaped    = "reaped"
	CheckScratch   = "scratch"
	CheckCgroup    = "cgroup"
	CheckListeners = "listeners"
)

// AllChecks is every check, in report order.
var AllChecks = []string{CheckReaped, CheckScratch, CheckCgroup, CheckListeners}

// CleanupReport is what Release checked and found.
type CleanupReport struct {
	Box string `json:"box"`
	// Clean is true only when NotChecked is empty and every check held.
	Clean  bool `json:"clean"`
	Killed int  `json:"killed"` // processes signalled
	// Reaped: the box's pid namespace (or process group, or container) is
	// empty. Judged by what the box OWNS, never by a borrowed Spec.Cgroup,
	// which still holds the caller's own processes.
	Reaped         bool `json:"reaped"`
	ScratchRemoved bool `json:"scratch_removed"`
	// ScratchBytes is the box's on-disk scratch (bwrap: its /tmp and
	// overlay uppers) measured at release, before it was removed. 0 for a
	// kind whose scratch is a tmpfs (docker) or a guest's (lima): gone
	// with the box, never measured on the host.
	ScratchBytes int64 `json:"scratch_bytes,omitempty"`
	// CgroupRemoved is only for a cgroup the box owns (made under a
	// CgroupParent); it is not part of Clean for a borrowed Spec.Cgroup, or
	// for a box with no cgroup, where it stays false. An owned cgroup that
	// could not be removed is in PathsLeft.
	CgroupRemoved bool `json:"cgroup_removed"`
	// NotChecked names checks this report did not run (AllChecks' names).
	NotChecked []string `json:"not_checked,omitempty"`
	// Left counts ProcessesLeft, PathsLeft and ListenersLeft. It is filled
	// on every report and survives Redacted, so a session that is not the
	// owner can say "1 process left" without parsing an error's text.
	Left LeftCounts `json:"left"`
	// ProcessesLeft, PathsLeft and ListenersLeft are what is still there,
	// to act on. They are the OWNER's: a non-owner gets the report
	// Redacted (Clean, Left and the errors stay).
	ProcessesLeft []LeftProcess `json:"processes_left,omitempty"`
	PathsLeft     []string      `json:"paths_left,omitempty"` // scratch or mounts not removed
	ListenersLeft []Listener    `json:"listeners_left,omitempty"`
	// Resources is each box resource's release (resource.go), and
	// ResourcesLeft what Destroy could not remove (sidecars, volumes).
	Resources     []ResourceRelease `json:"resources,omitempty"`
	ResourcesLeft []string          `json:"resources_left,omitempty"`
	Errors        []string          `json:"errors,omitempty"`
	// Refused is every entry of the pushed trees' changes the host
	// dropped before Apply saw it: under a profile, .git entries, links
	// out of the tree or into a .git, and .git deletions (each with its
	// tree in Where). The same entries ride with each tree's changes to
	// Apply (RefusedOf), so an ApplyChangesWith reports them to its
	// OnRefused or as a *RefusedChangesError; this is the record of them
	// for an Apply that does neither. Tree-relative, box-authored names:
	// kept by Redacted.
	Refused []RefusedChange `json:"refused,omitempty"`
	// ChangesLost names each pushed tree (its dir, and why) whose changes
	// could not be read out of the box at a Release with Apply: the read
	// failed or missed ReleaseOptions.ApplyTimeout (a box that stopped its
	// agent, a link gone). The box was released anyway and Apply never saw
	// those changes. Not a leftover: Clean does not read it.
	ChangesLost []string `json:"changes_lost,omitempty"`
}

// LeftCounts is how much of each list a release left: the part of what is
// left that names nothing (no pid, argv, path or address), so it is safe
// for any session to see.
type LeftCounts struct {
	Processes int `json:"processes"`
	Paths     int `json:"paths"`
	Listeners int `json:"listeners"`
}

// counted is r with Left filled from its lists, when it has any. A count
// kept by hand beside the list it counts drifts from it, so every report
// is counted where it is made (the driver, LocalHost, the wire) and again
// at Redacted. A report with no lists keeps the Left it has: one that was
// already redacted upstream (a host relayed over a link) must not lose its
// counts by being counted again.
func (r CleanupReport) counted() CleanupReport {
	if len(r.ProcessesLeft) > 0 || len(r.PathsLeft) > 0 || len(r.ListenersLeft) > 0 {
		r.Left = LeftCounts{Processes: len(r.ProcessesLeft), Paths: len(r.PathsLeft), Listeners: len(r.ListenersLeft)}
	}
	return r
}

// LeftProcess is a process still running after Release.
type LeftProcess struct {
	PID    int      `json:"pid"`
	Argv   []string `json:"argv,omitempty"`
	Cgroup string   `json:"cgroup,omitempty"`
}

// ResourceRelease is one box resource's outcome at Release.
type ResourceRelease struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Dirty reports whether a check that RAN failed: what taints a host. A
// NotChecked report is not dirty, whatever its booleans say. Left counts
// as much as the lists it counts: a Redacted report (a non-owner's, or one
// relayed over a link) has no lists, and one whose only leftover was a
// path (ScratchRemoved still true: the scratch went, a mount did not)
// would otherwise read clean to everyone but the owner.
func (r CleanupReport) Dirty() bool {
	if len(r.ProcessesLeft) > 0 || len(r.PathsLeft) > 0 || len(r.ListenersLeft) > 0 || len(r.ResourcesLeft) > 0 {
		return true
	}
	if r.Left.Processes > 0 || r.Left.Paths > 0 || r.Left.Listeners > 0 {
		return true
	}
	for _, rr := range r.Resources {
		if !rr.OK {
			return true
		}
	}
	ran := func(c string) bool { return !slices.Contains(r.NotChecked, c) }
	return (ran(CheckReaped) && !r.Reaped) || (ran(CheckScratch) && !r.ScratchRemoved)
}

// Redacted is r as a non-owner sees it: what is left emptied, so the
// owner's paths, argv and addresses do not reach another session. Clean,
// Left and the errors stay. It counts first: a report nobody counted (a
// Host outside this package) would otherwise reach the non-owner saying
// nothing was left, once the lists that said otherwise are gone.
func (r CleanupReport) Redacted() CleanupReport {
	r = r.counted()
	r.ProcessesLeft, r.PathsLeft, r.ListenersLeft, r.ResourcesLeft = nil, nil, nil, nil
	return r
}

// notChecked is the report of a release that ran no check: neither clean
// nor dirty (wave 1, and a driver that cannot check).
func notChecked(box string) CleanupReport {
	return CleanupReport{Box: box, NotChecked: slices.Clone(AllChecks)}
}

// Taint is a box whose cleanup failed, kept with its report until a
// person clears it.
type Taint struct {
	Box string `json:"box"`
	// Owner and Labels are the box's, as Acquire took them (BoxInfo.Owner,
	// Spec.Labels): a grant on taints is scoped by them (Access.Owner,
	// Access.TargetLabels), so two daemons sharing a host each read and
	// clear their own boxes' taints and not each other's. They are kept
	// with the taint, and persisted by a TaintStore, because the box itself
	// is gone by the time anyone asks: a restarted host must scope a taint
	// it has no box for. A taint with no Owner (one a TaintStore persisted
	// before Owner existed, or a box acquired with no identity) matches no
	// owner-scoped grant: only the host owner, who is never asked, can read
	// it whole or clear it. That is the safe reading of "nobody's".
	Owner string `json:"owner,omitempty"`
	// Via is the fleet manager link the box was acquired through
	// (Access.Via's ID: the link's Name, else its key's KeyID), "" for a
	// box no fleet link acquired. It is persisted with the taint for the
	// same reason as Owner: a fleet member scopes a taint to the manager
	// link that owned the box (fleet.Member), and after a member restart
	// or a manager handover nothing else remembers which link that was. A
	// resource taint found by the reap of an earlier host's state has none
	// (the state file records no link): only a host admin link sees it.
	Via    string            `json:"via,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	At     time.Time         `json:"at"`
	Report CleanupReport     `json:"report"`
}

// TaintStore persists a host's taints across restarts, in agent.Store's
// pattern: the library calls it, the host implements it. nil keeps them in
// memory (a restart forgets them).
type TaintStore interface {
	Load(ctx context.Context) ([]Taint, error)
	// Save writes the whole set: after every taint and every clear.
	Save(ctx context.Context, taints []Taint) error
}
