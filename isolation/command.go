package isolation

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"time"
)

// OneShot is one exec in a box of its own, as an *exec.Cmd.
type OneShot struct {
	Cmd *exec.Cmd
	// Resolution is how the provider was picked: its Hints say what a
	// Prefer miss would need. Provided is what the box delivers.
	Resolution Resolution
	Provided   Provided
	// Bootstrap, read after Cmd has exited, is nil when the box ran the
	// command, and a *BootstrapError when the box itself failed to start
	// (bwrap or pasta exiting before the command ran: a user namespace
	// refused after a kernel upgrade, a mount, a missing cwd or binary in the
	// box). That nonzero exit is an ENVIRONMENT GAP, not the command
	// failing: aw4 maps it to sandbox.Unavailable, never to a failed check.
	// No stderr parsing: bwrap reports the command's own exit on a status
	// fd only once it ran.
	Bootstrap func() error
	// Release reads the usage of the box's cgroup (when Limits or
	// CgroupParent made one), kills anything left in it (cgroup.kill: a
	// process that escaped the group with setsid), removes it and the box's
	// scratch. It is safe whether or not Cmd ever started, and idempotent:
	// defer it right after Command returns. It owns the cgroup directory's
	// FD, open from Command until Release, so it must not run before
	// Cmd.Start. A started Cmd that never ran in the cgroup is
	// ErrCgroupUnused. The CleanupReport says what the cleanup checked
	// (cleanup.go); its error wraps ErrDirty only when a check ran and
	// failed. A command still running at Release is killed first (its
	// group; the box's pid namespace takes the rest), then checked.
	Release func() (Usage, CleanupReport, error)
	// Kill ends the box now: its process group, then its cgroup (cgroup.kill,
	// which reaches a process that left the group with setsid). It is what
	// Cmd.Cancel is set to; a caller that installs its own Cancel (aw4's
	// proc.Run) calls Kill from it, or a cancel kills only the outer process
	// and the box is reparented to init.
	Kill func() error
}

// Command is the one-shot path, for a caller whose contract is *exec.Cmd
// (aw4's sandbox.Command: 13 call sites set Stdout/Stderr themselves and
// run it through proc, which adds Setpgid, a group SIGKILL Cancel,
// WaitDelay, nice and the OOM preference).
//
// For KindBwrap it is pasta → bwrap → argv with no box agent, so behaviour
// and start time are today's. The namespace dies with the command (bwrap
// --unshare-pid: pid 1 exits; --die-with-parent; --new-session). The caller
// owns everything os/exec owns: streams, Cancel, WaitDelay, Run. ex's
// streams, Timeout and grace fields are ignored here: they are the caller's
// exec.Cmd settings. ex.Argv, Dir, Env and Secrets apply.
//
// The provider is spec.Kind, else Resolve(spec.Policy) over the cached
// probes (one of them is required); either way the chosen provider is PROBED AGAIN
// now and the Require checked against that: the cache never grants one.
//
// With a cgroup, Cmd.SysProcAttr carries UseCgroupFD and CgroupFD. A caller
// that REPLACES SysProcAttr (aw4's proc.Run sets Setpgid on a new one)
// silently runs the box outside its cgroup: merge into it instead.
//
// Command does not look argv[0] up on the host (aw4's adapter does, to keep
// its *exec.Error shape).
func Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error) {
	if len(spec.Resources) > 0 {
		// For good, not only until §4b: there is no box agent to run or
		// remove one.
		return nil, errors.New("isolation: Command refuses Spec.Resources: a one-shot has no box agent to run or remove a resource (Host.Acquire them)")
	}
	if spec.Workspace != nil {
		return nil, fmt.Errorf("isolation: Command: workspaces: %w", ErrNotImplemented)
	}
	if err := unbuiltSpec(spec); err != nil {
		return nil, err
	}
	if err := unbuiltExec(ex); err != nil {
		return nil, err
	}
	res, fresh, err := pick(spec)
	if err != nil {
		return nil, err
	}
	spec.Kind = res.Kind
	one, err := driverOf(res.Kind).Command(ctx, spec, ex)
	if err != nil {
		return nil, err
	}
	one.Resolution = res
	one.Provided = provided(fresh)
	return one, nil
}

// Reprober is optional: a driver whose full Probe starts something (bwrap's
// throwaway user namespace) offers a cheaper one for box start, where the
// box's own start makes that check and fails closed on it.
type Reprober interface {
	Reprobe() Probe
}

// pick resolves spec's provider and re-probes it: what Create and Command
// share. When nothing here meets spec, the probe cache may be stale (bwrap
// installed after the host agent started: dun-agent lives for days), so
// it is cleared and the pick retried once, at most once a minute
// (autoReprobe): a host that keeps asking for what it lacks does not
// re-probe every time.
func pick(spec Spec) (Resolution, Probe, error) {
	res, p, err := pickOnce(spec)
	var ue *UnavailableError
	var me *UnmetError
	if (errors.As(err, &ue) || errors.As(err, &me)) && autoReprobe() {
		clearProbes()
		return pickOnce(spec)
	}
	return res, p, err
}

var (
	autoMu   sync.Mutex
	lastAuto time.Time
	// clock is time.Now; a test moves it.
	clock = time.Now
)

// autoReprobeEvery is how often a miss may clear the probe cache.
const autoReprobeEvery = time.Minute

func autoReprobe() bool {
	autoMu.Lock()
	defer autoMu.Unlock()
	now := clock()
	if !lastAuto.IsZero() && now.Sub(lastAuto) < autoReprobeEvery {
		return false
	}
	lastAuto = now
	return true
}

func pickOnce(spec Spec) (Resolution, Probe, error) {
	var pol Policy
	switch {
	case spec.Policy != nil:
		pol = *spec.Policy
	case spec.Kind == "":
		return Resolution{}, Probe{}, errors.New("isolation: a spec needs a Kind or a Policy (there is no default policy)")
	}
	var res Resolution
	if spec.Kind != "" {
		if driverOf(spec.Kind) == nil {
			return Resolution{}, Probe{}, &UnavailableError{Kind: spec.Kind, Reason: "no such provider"}
		}
		if p := probeOf(spec.Kind); !p.Available {
			return Resolution{}, Probe{}, &UnavailableError{Kind: spec.Kind, Reason: p.Reason}
		}
		// An explicit kind is the policy's only provider.
		pol.Providers = []Kind{spec.Kind}
	}
	probes := probesFor(pol)
	for i := range probes {
		probes[i] = forSpec(probes[i], spec)
	}
	res, err := Resolve(pol, probes, hostDistro())
	if err != nil {
		return Resolution{}, Probe{}, err
	}
	d := driverOf(res.Kind)
	var fresh Probe
	if r, ok := d.(Reprober); ok {
		fresh = r.Reprobe()
	} else {
		fresh = d.Probe()
	}
	fresh.Kind = res.Kind
	fresh = forSpec(fresh, spec)
	if !fresh.Available {
		return Resolution{}, Probe{}, &UnavailableError{Kind: res.Kind, Reason: fresh.Reason}
	}
	var missing []Guarantee
	for _, g := range pol.Require {
		if !fresh.MeetsAccepting(g, pol.Accept) {
			missing = append(missing, g)
		}
	}
	if missing != nil {
		return Resolution{}, Probe{}, &UnmetError{Require: pol.Require, Closest: res.Kind, Missing: missing}
	}
	res.Delivered = slices.Clone(fresh.Guarantees)
	return res, fresh, nil
}

var hostDistro = sync.OnceValue(HostDistro)

// provided is what a box with probe p is delivered: each guarantee with
// its provenance, and only those that have one (a claim without a
// provenance is not made).
func provided(p Probe) Provided {
	pv := Provided{Kind: p.Kind, Version: p.Version, Arch: runtime.GOARCH}
	for _, g := range p.Guarantees {
		if prov := p.Provenance[g]; prov != "" {
			pv.Guarantees = append(pv.Guarantees, g)
			if pv.Provenance == nil {
				pv.Provenance = map[Guarantee]Provenance{}
			}
			pv.Provenance[g] = prov
			if b := p.Basis[g]; b != "" {
				if pv.Basis == nil {
					pv.Basis = map[Guarantee]string{}
				}
				pv.Basis[g] = b
			}
		}
	}
	return pv
}

// probeOf is kind's cached probe.
func probeOf(k Kind) Probe { return probeKind(k) }
