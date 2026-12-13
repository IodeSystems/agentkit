package isolation

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strings"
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
	if len(spec.Named) > 0 {
		// For good: a name means what a host owner's policy says, and a
		// one-shot has no host.
		return nil, errors.New("isolation: Command refuses Spec.Named: named mounts are a host owner's (HostPolicy.Mounts, Host.Acquire)")
	}
	if err := unbuiltSpec(spec); err != nil {
		return nil, err
	}
	if len(spec.GPUs) > 0 {
		// A one-shot has no box agent to run the box's GPU check in
		// (dev.gpu is measured per box) and no host to hold the card.
		return nil, errors.New("isolation: Command refuses Spec.GPUs: a one-shot has no box agent to check its GPUs in, nor a host to hold them (Host.Acquire them)")
	}
	if err := unbuiltExec(ex); err != nil {
		return nil, err
	}
	res, fresh, err := pick(spec, nil)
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

// hostRules is what a host owner adds to a pick (design §6, §7): the
// Floor, what KindHost may claim, and the Verified statements of the
// Spec's named mounts (by Mounts index: narrow). nil, for Command: no host,
// no rules, and KindHost claims only what it measures.
type hostRules struct {
	floor    Policy
	declared *Declaration
	verified map[int]string
	// drivers are the host's own drivers, by kind, in place of the
	// registered ones: a driver configured per host (its docker, by
	// LocalHostConfig.Docker) probes and starts with that host's config.
	drivers map[Kind]Driver
}

// driver is k's driver for this pick: the host's own, else the registered.
func (hr *hostRules) driver(k Kind) Driver {
	if d := hr.drivers[k]; d != nil {
		return d
	}
	return driverOf(k)
}

// probe is k's cached probe for this pick: a host driver keeps its own
// cache (its config is the host's, not the process's).
func (hr *hostRules) probe(k Kind) Probe {
	if c, ok := hr.drivers[k].(cachedProber); ok {
		p := c.cachedProbe()
		p.Kind = k
		return p
	}
	return probeKind(k)
}

// cachedProber is a host's own driver, which caches its probe itself.
type cachedProber interface{ cachedProbe() Probe }

// boxNarrower is a driver that narrows a probe further for one box, by
// facts only it knows (docker: an Image is required, net.policy only for
// the network mode its probe measured). narrow (narrow.go) runs first.
type boxNarrower interface {
	narrowBox(p Probe, spec Spec) Probe
}

// forBox is p as a box with spec gets it from d: the shared narrowing,
// the image rule (Spec.Image is docker's alone), then d's own.
func forBox(d Driver, p Probe, spec Spec, hr *hostRules) Probe {
	p = gpuRule(imageRule(narrow(declare(p, hr.declared), spec, hr.verified), spec), spec)
	if bn, ok := d.(boxNarrower); ok {
		p = bn.narrowBox(p, spec)
	}
	return p
}

// pick resolves spec's provider and re-probes it: what Create and Command
// share. When nothing here meets spec, the probe cache may be stale (bwrap
// installed after the host agent started: dun-agent lives for days), so
// it is cleared and the pick retried once, at most once a minute
// (autoReprobe): a host that keeps asking for what it lacks does not
// re-probe every time. A host policy's refusal is not retried: no probe
// changes it.
func pick(spec Spec, hr *hostRules) (Resolution, Probe, error) {
	res, p, err := pickOnce(spec, hr)
	var ue *UnavailableError
	var me *UnmetError
	if (errors.As(err, &ue) || errors.As(err, &me)) && autoReprobe() {
		clearProbes()
		if hr != nil {
			for _, d := range hr.drivers {
				if c, ok := d.(interface{ clearProbe() }); ok {
					c.clearProbe()
				}
			}
		}
		return pickOnce(spec, hr)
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

// pickOnce is one pick. The caller's Require is met under the caller's
// Accept and the floor's under the floor's (guarantee.go: need), so a
// caller that accepts declared claims never makes one meet the owner's
// floor. Floor.Providers is the only kinds a box may be: a Spec's Kind or
// Providers outside it is refused, naming the rule; within it, the Spec's
// order wins. Every candidate is seen as THIS box gets it: the host's
// declaration (KindHost), then the Spec's narrowing.
func pickOnce(spec Spec, hr *hostRules) (Resolution, Probe, error) {
	if hr == nil {
		hr = &hostRules{}
	}
	var pol Policy
	switch {
	case spec.Policy != nil:
		pol = *spec.Policy
	case spec.Kind == "" && !hr.floor.binds():
		return Resolution{}, Probe{}, errors.New("isolation: a spec needs a Kind or a Policy (there is no default policy)")
	}
	if err := checkPolicy(pol); err != nil {
		return Resolution{}, Probe{}, err
	}
	providers := pol.Providers
	if spec.Kind != "" {
		if hr.driver(spec.Kind) == nil {
			return Resolution{}, Probe{}, &UnavailableError{Kind: spec.Kind, Reason: "no such provider"}
		}
		// An explicit kind is the policy's only provider.
		providers = []Kind{spec.Kind}
	}
	if fl := hr.floor.Providers; len(fl) > 0 {
		if len(providers) == 0 {
			providers = fl
		} else {
			asked := providers
			providers = slices.DeleteFunc(slices.Clone(providers), func(k Kind) bool { return !slices.Contains(fl, k) })
			if len(providers) == 0 {
				return Resolution{}, Probe{}, &HostPolicyError{Rule: "Floor.Providers",
					Reason: fmt.Sprintf("the host takes only %s; the spec asks for %s", joinK(fl), joinK(asked))}
			}
		}
	}
	if spec.Kind != "" {
		if p := hr.probe(spec.Kind); !p.Available {
			return Resolution{}, Probe{}, &UnavailableError{Kind: spec.Kind, Reason: p.Reason}
		}
	}
	a := ask{
		require:   append(needsOf(pol.Require, pol.Accept, false), needsOf(hr.floor.Require, hr.floor.Accept, true)...),
		prefer:    append(needsOf(pol.Prefer, pol.Accept, false), needsOf(hr.floor.Prefer, hr.floor.Accept, true)...),
		providers: providers,
	}
	// Only the providers named, when they are (probesFor); each as the
	// host's own driver probes it.
	kinds := providers
	if len(kinds) == 0 {
		kinds = registeredKinds()
	}
	probes := make([]Probe, 0, len(kinds))
	for _, k := range kinds {
		p := forBox(hr.driver(k), hr.probe(k), spec, hr)
		if k == spec.Kind && !p.Available {
			// The kind is here, but not for this box (narrowBox, imageRule):
			// say why, not "nothing meets the policy".
			return Resolution{}, Probe{}, &UnavailableError{Kind: k, Reason: p.Reason}
		}
		probes = append(probes, p)
	}
	res, err := resolve(a, probes, hostDistro(), InstallSteps)
	if err != nil {
		return Resolution{}, Probe{}, err
	}
	d := hr.driver(res.Kind)
	var fresh Probe
	if r, ok := d.(Reprober); ok {
		fresh = r.Reprobe()
	} else {
		fresh = d.Probe()
	}
	fresh.Kind = res.Kind
	fresh = forBox(d, fresh, spec, hr)
	if !fresh.Available {
		return Resolution{}, Probe{}, &UnavailableError{Kind: res.Kind, Reason: fresh.Reason}
	}
	if missing, floor, unacc := unmet(fresh, a.require); missing != nil {
		return Resolution{}, Probe{}, &UnmetError{Require: uniqueG(a.require), Closest: res.Kind, Missing: missing, Floor: floor, Unaccepted: unacc}
	}
	res.Delivered = slices.Clone(fresh.Guarantees)
	return res, fresh, nil
}

func joinK(ks []Kind) string {
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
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
