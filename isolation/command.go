package isolation

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OneShot is one exec in a box of its own, as an *exec.Cmd.
type OneShot struct {
	// Cmd is the box's outer process. Run runs it and says, in its error,
	// whether the box ever started the command. A caller that runs Cmd
	// itself (Start/Wait, its own process runner: aw4's proc.Run) gets
	// os/exec's error instead, which cannot tell a box that never started
	// the command from the command failing: it MUST read Bootstrap after
	// Cmd has exited, and TimedOut for whether ExecSpec.Timeout ended it.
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
	// fd only once it ran. errors.Is(err, ErrBootstrap) matches its error;
	// Run returns the same one. A failure also drops the provider's reused
	// probe (CommandOptions.ProbeMaxAge): the box's own start is the check
	// a reused probe skipped.
	Bootstrap func() error
	// TimedOut, read after Cmd has exited, reports whether ExecSpec.Timeout
	// ended the box (ExitStatus.TimedOut, as Box.Exec reports it); false
	// with no Timeout, and for a box the caller's ctx or Kill ended first.
	TimedOut func() bool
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

	// kind is the provider, for a probe a failed start drops; stop ends
	// the Timeout's timer; unstarted removes what waits on disk for a
	// start that did not happen (bwrap's secretArgsFile), at once.
	kind      Kind
	stop      context.CancelFunc
	unstarted func()
}

// Command is the one-shot path, for a caller whose contract is *exec.Cmd
// (aw4's sandbox.Command: 13 call sites set Stdout/Stderr themselves and
// run it through proc, which adds Setpgid, a group SIGKILL Cancel,
// WaitDelay, nice and the OOM preference).
//
// For KindBwrap it is pasta → bwrap → argv with no box agent, so behaviour
// and start time are today's. The namespace dies with the command (bwrap
// --unshare-pid: pid 1 exits; --die-with-parent; --new-session). The caller
// owns everything os/exec owns: streams, Cancel, WaitDelay. ex's streams
// and grace fields are ignored here: they are the caller's exec.Cmd
// settings. ex.Argv, Dir, Env, Secrets and Timeout apply.
//
// ex.Timeout bounds the box from Command's return (not from Cmd.Start: a
// Cmd started after it ran out fails to start): on expiry the whole box is
// killed by Cmd.Cancel, the same kill as a canceled ctx (process group,
// then cgroup.kill), and TimedOut reports it. KillGrace is not applied: a
// one-shot's kill is SIGKILL at once, Box.Exec's KillGrace 0.
//
// The provider is spec.Kind, else Resolve(spec.Policy) over the cached
// probes (one of them is required); either way the chosen provider is PROBED AGAIN
// now and the Require checked against that: the cache never grants one.
// CommandOptions.ProbeMaxAge relaxes "now" to "at most that long ago".
//
// One failure channel: an error that matches ErrUnavailable (from Command:
// no provider here, or none meets the policy, or the host could not set
// the box up: its scratch file system below the disk floor, which ALSO
// matches ErrAtCapacity and carries the *AtCapacityError's RetryAfter, or
// a scratch, cgroup or resolver file it could not write; from Run: the
// provider's binary failed to start) or ErrBootstrap (from Run or
// Bootstrap: the box never started the command) is an environment gap,
// never the command's failure. A command that ran and exited nonzero is
// its ExitStatus. Any other error from Command is the caller's (a Spec or
// ExecSpec it refuses, ErrNotImplemented for what a one-shot cannot do).
//
// With a cgroup, Cmd.SysProcAttr carries UseCgroupFD and CgroupFD. A caller
// that REPLACES SysProcAttr (aw4's proc.Run sets Setpgid on a new one)
// silently runs the box outside its cgroup: merge into it instead.
//
// Command does not look argv[0] up on the host (aw4's adapter does, to keep
// its *exec.Error shape).
func Command(ctx context.Context, spec Spec, ex ExecSpec, opts ...CommandOptions) (*OneShot, error) {
	if len(opts) > 1 {
		// Two option sets is a caller's mistake, not a merge to guess at.
		return nil, errors.New("isolation: Command takes at most one CommandOptions")
	}
	var opt CommandOptions
	if len(opts) == 1 {
		opt = opts[0]
	}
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
	if len(spec.Broker) > 0 {
		// A one-shot has no box agent to listen, nor a host to call.
		return nil, errors.New("isolation: Command refuses Spec.Broker: the egress broker is a host's (LocalHostConfig.Broker, Host.Acquire)")
	}
	if err := unbuiltSpec(spec); err != nil {
		return nil, err
	}
	if len(spec.GPUs) > 0 {
		// A one-shot has no box agent to run the box's GPU check in
		// (dev.gpu is measured per box) and no host to hold the card.
		return nil, errors.New("isolation: Command refuses Spec.GPUs: a one-shot has no box agent to check its GPUs in, nor a host to hold them (Host.Acquire them)")
	}
	if spec.Syscalls != nil || len(ex.Syscalls) > 0 {
		// The filter is installed and answered by a box agent.
		return nil, errors.New("isolation: Command refuses Spec.Syscalls and ExecSpec.Syscalls: a one-shot has no box agent to install the filter and answer it (Host.Acquire a box)")
	}
	if spec.Profile != nil || len(ex.Profile) > 0 {
		// A profile always carries a filter, and grades a box's host-side
		// decisions: a one-shot has neither.
		return nil, errors.New("isolation: Command refuses Spec.Profile and ExecSpec.Profile: a profile's filter needs a box agent and its decisions a host (Host.Acquire a box)")
	}
	if err := unbuiltExec(ex); err != nil {
		return nil, err
	}
	var hr *hostRules
	if opt.ProbeMaxAge > 0 {
		hr = &hostRules{probeMaxAge: opt.ProbeMaxAge}
	}
	res, fresh, err := pick(spec, hr)
	if err != nil {
		return nil, err
	}
	spec.Kind = res.Kind
	if err := opt.Admission.check(); err != nil {
		return nil, fmt.Errorf("isolation: CommandOptions.Admission: %w", err)
	}
	hd := processHolder()
	if len(ex.Argv) > 0 {
		hd.Argv = ex.Argv
	}
	if ex.Dir != "" {
		hd.Cwd = ex.Dir
	}
	hd.Kind = res.Kind
	slot, err := opt.Admission.admit(ctx, hd)
	if err != nil {
		var ac *AtCapacityError
		if errors.As(err, &ac) {
			err = &UnavailableError{Kind: res.Kind, Err: ac}
		}
		return nil, err
	}
	keptSlot := false
	defer func() {
		if !keptSlot {
			_ = slot.Release()
		}
	}()
	// A bwrap one-shot's scratch is on disk: below the floor of its file
	// system it is refused, statfs only (diskhost.go). The refusal is an
	// environment gap like any other here, so it is an *UnavailableError
	// wrapping the *AtCapacityError: it matches ErrUnavailable (the test
	// Command's doc tells a caller to make) AND ErrAtCapacity (the
	// RetryAfter is still there for one that waits).
	if err := oneShotDiskCheck(res.Kind, spec); err != nil {
		var ac *AtCapacityError
		if errors.As(err, &ac) && !errors.Is(err, ErrUnavailable) {
			err = &UnavailableError{Kind: res.Kind, Err: ac}
		}
		return nil, err
	}
	runCtx, stop := ctx, context.CancelFunc(func() {})
	if ex.Timeout > 0 {
		runCtx, stop = context.WithTimeoutCause(ctx, ex.Timeout, errOneShotTimeout)
	}
	one, err := driverOf(res.Kind).Command(runCtx, spec, ex)
	if err != nil {
		stop()
		if errors.Is(err, ErrUnavailable) {
			// The driver found the host short of what the probe said (bwrap
			// or pasta gone since): a reused probe must not say so again.
			dropProbe(res.Kind)
		}
		return nil, err
	}
	one.Resolution = res
	one.Provided = provided(fresh)
	one.kind = res.Kind
	wrapOneShot(one, runCtx, stop)
	if slot != nil && opt.Admission.forBox() {
		keptSlot = true
		rel := one.Release
		one.Release = func() (Usage, CleanupReport, error) {
			defer slot.Release()
			if rel == nil {
				return Usage{}, CleanupReport{}, nil
			}
			return rel()
		}
	}
	return one, nil
}

// errOneShotTimeout is the cause of a one-shot's ctx when ex.Timeout, not
// the caller, ended it.
var errOneShotTimeout = errors.New("isolation: the one-shot's ExecSpec.Timeout ran out")

// wrapOneShot adds what every driver's one-shot shares: TimedOut (a kill
// is the timeout's when the run ctx's cause is it at the moment of the
// kill: Cancel or, for a caller that installs its own Cancel, Kill), the
// timer's stop at Release, and the reused probe's drop at a failed start.
func wrapOneShot(one *OneShot, runCtx context.Context, stop context.CancelFunc) {
	var timedOut atomic.Bool
	mark := func() {
		if context.Cause(runCtx) == errOneShotTimeout {
			timedOut.Store(true)
		}
	}
	one.stop = stop
	if cancel := one.Cmd.Cancel; cancel != nil {
		one.Cmd.Cancel = func() error { mark(); return cancel() }
	}
	if kill := one.Kill; kill != nil {
		one.Kill = func() error { mark(); return kill() }
	}
	one.TimedOut = timedOut.Load
	if boot := one.Bootstrap; boot != nil {
		one.Bootstrap = func() error {
			err := boot()
			if err != nil && errors.Is(err, ErrBootstrap) {
				dropProbe(one.kind)
			}
			return err
		}
	}
	if rel := one.Release; rel != nil {
		one.Release = func() (Usage, CleanupReport, error) {
			defer stop()
			return rel()
		}
	}
}

// Run starts Cmd, waits for it, and reports how it ended the way
// Process.Wait does: a command that ran is its ExitStatus (Code, Signal,
// TimedOut, Usage from the outer process, Provided) and a nil error,
// whatever its exit code. The error is for a run that is not the
// command's:
//
//   - ErrUnavailable (an *UnavailableError): Cmd did not start (the
//     provider's binary gone or not executable since the probe). The
//     reused probe is dropped.
//   - ErrBootstrap (Bootstrap's *BootstrapError): the box started and
//     never ran the command. The status is ExitBootstrap with Bootstrap set.
//   - the caller's ctx error when it, not Timeout, ended the run (the
//     status says how the box died); os/exec's error for its own failures
//     (a stream copy, WaitDelay).
//
// Run does not release the box: Release is still the caller's, deferred
// right after Command. A caller that runs Cmd itself must read Bootstrap
// (and TimedOut) after it exits: Run is that sequence, not a different box.
func (o *OneShot) Run() (ExitStatus, error) {
	start := time.Now()
	if err := o.Cmd.Start(); err != nil {
		if o.stop != nil {
			o.stop()
		}
		if o.unstarted != nil {
			o.unstarted()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return ExitStatus{}, err
		}
		dropProbe(o.kind)
		return ExitStatus{}, &UnavailableError{Kind: o.kind, Reason: "the box's process did not start: " + err.Error()}
	}
	werr := o.Cmd.Wait()
	if o.stop != nil {
		o.stop() // after the exit: a late timer must not read as a timeout
	}
	ps := o.Cmd.ProcessState
	if ps == nil {
		return ExitStatus{}, werr
	}
	if o.Bootstrap != nil {
		if berr := o.Bootstrap(); berr != nil {
			return ExitStatus{Code: ExitBootstrap, Bootstrap: true, Reason: berr.Error(), Provided: o.Provided}, berr
		}
	}
	st := statusOf(ps, nil)
	st.Usage.WallMS = time.Since(start).Milliseconds()
	st.Provided = o.Provided
	if o.TimedOut != nil {
		st.TimedOut = o.TimedOut()
	}
	var ee *exec.ExitError
	switch {
	case werr == nil, errors.As(werr, &ee):
		return st, nil
	case st.TimedOut && errors.Is(werr, context.DeadlineExceeded):
		return st, nil
	}
	return st, werr
}

// CommandOptions tune Command for a caller that makes many one-shots.
//
// ProbeMaxAge > 0 reuses the provider's box-start probe (the re-probe
// Command runs on every call, below the process-wide probe cache) when it
// was measured no longer ago than that, per provider kind, process-wide.
// What a reused probe skips is that re-measurement, for bwrap: the lookup
// of bwrap, pasta and nft on PATH, the stat of /dev/net/tun and of cgroup
// v2, and so which guarantees (net.policy, limits.cgroup) are claimed; for
// a driver with no cheaper Reprobe, its whole Probe. Nothing else is
// skipped: the policy is still resolved and checked against the probe, and
// the box's start still finds bwrap and pasta on PATH itself (a miss there
// is ErrUnavailable from Command) and still makes the user namespace (a
// refusal is ErrBootstrap). One claim is checked again at every reuse,
// because a box would run without it rather than fail: a kept net.policy
// for an egress box looks nft up again, and its absence measures afresh
// (the box then gets no net.policy, and a Require of it is refused).
//
// Measured on a 24-thread Linux host: a `true` one-shot is ~20 ms with
// network none and ~90-100 ms with egress, and the box-start re-probe
// this skips is ~0.05-0.15 ms of it (most of a pick is the Spec's
// narrowing, which is not skipped): the window buys little for bwrap,
// more for a driver whose probe asks a daemon.
//
// The tradeoff: a host change inside the window is not seen. A bwrap
// upgrade, nft installed, /dev/net/tun or cgroup v2 appearing or going can
// be served the old probe (Provided names the old version and claims;
// a box with Limits whose cgroup v2 went fails at its own start) until the
// window ends or a failed start drops it. Only a probe that was measured
// AVAILABLE is kept: a provider found unavailable is measured again at the
// next call, and nothing is granted that was not measured. The kept probe
// is dropped by a start that shows it stale (an ErrUnavailable from the
// driver, a Cmd that did not start, a Bootstrap failure), by
// LocalHost.Reprobe, and by the pick's own re-probe on a miss, so a cached
// "available" outlives what it measured by at most one failed start. 0,
// the default, re-probes at every call, as before.
type CommandOptions struct {
	ProbeMaxAge time.Duration
	// Admission takes a slot of a machine-wide budget (slots.go) after
	// the pick and before the box is set up, the holder's record the
	// ExecSpec's argv and dir. Hold box (the default): kept until
	// OneShot.Release (the caller's, after Run); Hold start: freed when Command
	// returns. A full budget waits (Wait, bounded by ctx) or is an
	// *UnavailableError wrapping the *AtCapacityError, so it matches
	// ErrUnavailable and ErrAtCapacity (with RetryAfter), as the disk
	// floor's refusal does. nil: none.
	Admission *Admission
}

// reusedProbe is one kind's kept box-start probe and when it was measured.
type reusedProbe struct {
	p  Probe
	at time.Time
}

var (
	reuseMu sync.Mutex
	// reused is keyed by Kind: bounded by the registered drivers, and an
	// entry is replaced, never added beside.
	reused = map[Kind]reusedProbe{}
	// reuseClock is time.Now; a test moves it (under reuseMu).
	reuseClock = time.Now
)

// freshProbe is the box-start probe of k by d: d's Reprobe (else Probe),
// or, under a probe max age and for a registered driver (a host's own
// keeps its own cache), the kept one when it is young enough. The
// measurement's start time is its age, so a slow probe is not younger
// than what it saw.
func (hr *hostRules) freshProbe(k Kind, d Driver, spec Spec) Probe {
	measure := func() Probe {
		var p Probe
		if r, ok := d.(Reprober); ok {
			p = r.Reprobe()
		} else {
			p = d.Probe()
		}
		p.Kind = k
		return p
	}
	if hr.probeMaxAge <= 0 || hr.drivers[k] != nil {
		return measure()
	}
	reuseMu.Lock()
	now := reuseClock()
	rp, ok := reused[k]
	reuseMu.Unlock()
	// Only an available probe is ever kept (below), so what is here was
	// measured available.
	if ok && now.Sub(rp.at) <= hr.probeMaxAge && now.Sub(rp.at) >= 0 {
		rc, can := d.(rechecker)
		if !can || rc.recheck(spec, rp.p) {
			return cloneProbe(rp.p)
		}
		// A claim this box would rest on no longer holds: measure.
	}
	p := measure()
	reuseMu.Lock()
	if p.Available {
		reused[k] = reusedProbe{p: cloneProbe(p), at: now}
	} else {
		delete(reused, k)
	}
	reuseMu.Unlock()
	return p
}

// rechecker is a driver whose kept probe claims something the box's own
// start does not check again: recheck reports whether p's claims still
// hold for a box with spec (bwrap: net.policy needs nft, and an egress
// box whose nft is gone runs WITHOUT the firewall, not failing). It must
// be cheap (a lookup, a stat): it runs at every reuse.
type rechecker interface {
	recheck(spec Spec, p Probe) bool
}

// dropProbe forgets k's probes, the kept box-start one and the
// process-wide one: a start showed them stale.
func dropProbe(k Kind) {
	if k == "" {
		return
	}
	reuseMu.Lock()
	delete(reused, k)
	reuseMu.Unlock()
	probeMu.Lock()
	delete(probed, k)
	probeMu.Unlock()
}

// clearReused forgets every kept box-start probe (clearProbes).
func clearReused() {
	reuseMu.Lock()
	reused = map[Kind]reusedProbe{}
	reuseMu.Unlock()
}

// cloneProbe is p with its own slices and maps: forBox narrows what it is
// given, and a kept probe is shared across calls.
func cloneProbe(p Probe) Probe {
	p.Missing = slices.Clone(p.Missing)
	p.Guarantees = slices.Clone(p.Guarantees)
	p.Provenance = maps.Clone(p.Provenance)
	p.Basis = maps.Clone(p.Basis)
	p.Detail = maps.Clone(p.Detail)
	return p
}

// Reprober is optional: a driver whose full Probe starts something (bwrap's
// throwaway user namespace) offers a cheaper one for box start, where the
// box's own start makes that check and fails closed on it.
type Reprober interface {
	Reprobe() Probe
}

// hostRules is what a host owner adds to a pick (design §6, §7): the
// Floor, what KindHost may claim, and the Spec's read-write named mounts
// with their Verified statements (by Mounts index: narrow). nil, for Command: no host,
// no rules, and KindHost claims only what it measures.
type hostRules struct {
	floor    Policy
	declared *Declaration
	verified map[int]namedRW
	// drivers are the host's own drivers, by kind, in place of the
	// registered ones: a driver configured per host (its docker, by
	// LocalHostConfig.Docker) probes and starts with that host's config.
	drivers map[Kind]Driver
	// probeMaxAge is CommandOptions.ProbeMaxAge: 0 re-probes every pick.
	probeMaxAge time.Duration
	// prof is the Spec's profile applied (profilehost.go): the kinds it
	// allows, and the dimension an unmet pick names. nil: no profile.
	prof *profileApplied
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
	p = brokerRule(sysRule(gpuRule(imageRule(narrow(declare(p, hr.declared), spec, hr.verified), spec), spec), spec), spec)
	if bn, ok := d.(boxNarrower); ok {
		p = bn.narrowBox(p, spec)
	}
	// Last: net.broker rests on the net.policy the box keeps after every
	// narrowing (docker's per mode included).
	return brokerClaim(p, spec)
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
	if hr.prof != nil {
		raw := make([]Probe, len(kinds))
		for i, k := range kinds {
			raw[i] = hr.probe(k)
		}
		probes = hr.prof.filterKinds(probes)
		if err := hr.prof.unmetKinds(raw, probes); err != nil {
			return Resolution{}, Probe{}, err
		}
	}
	res, err := resolve(a, probes, hostDistro(), InstallSteps)
	if err != nil {
		return Resolution{}, Probe{}, hr.prof.unmetErr(err)
	}
	d := hr.driver(res.Kind)
	fresh := forBox(d, hr.freshProbe(res.Kind, d, spec), spec, hr)
	if !fresh.Available {
		return Resolution{}, Probe{}, &UnavailableError{Kind: res.Kind, Reason: fresh.Reason}
	}
	if missing, floor, unacc := unmet(fresh, a.require); missing != nil {
		return Resolution{}, Probe{}, hr.prof.unmetErr(&UnmetError{Require: uniqueG(a.require), Closest: res.Kind, Missing: missing, Floor: floor, Unaccepted: unacc, Narrowed: narrowedFor(fresh, missing)})
	}
	res.Delivered = slices.Clone(fresh.Guarantees)
	res.Warnings = RuleWarnings(spec.Rules)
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
