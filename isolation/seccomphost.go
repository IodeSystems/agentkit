package isolation

// The host's side of a box's system-call filter (design §18): which kinds
// take one (sysRule), the Spec's check, the box's policy sent to its agent
// and measured there before the box is handed out (startSyscalls: the
// canary), the guarantee it earns, the barrier that puts a denial on
// OnEvent before the exec's Wait returns, and the owner's update of a
// live box's policy.
//
// The policy is fixed at Acquire. After that, anyone with exec may tighten
// one exec (ExecSpec.Syscalls, checked in the box); only an update that
// tightens may be made by whoever holds the box, and one that loosens
// (an override toward allow, an addition allowing what the default denies,
// observe after enforce) is the box's owner's op: OpSyscallsLoosen, asked
// of the Authorizer (and a fleet member's Ceiling) for anyone else. A
// running process keeps the filter it started with either way: seccomp
// filters stack and are never removed, so a box's own processes can
// never loosen theirs, by construction.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// gpuProfilingReason is the layer a GPUProfiling box's policy gets.
const gpuProfilingReason = "Spec.GPUProfiling: nsys and ncu read the card's counters through perf_event_open"

// sysBarrierTimeout bounds how long an exec's Wait waits for its denials
// to reach OnEvent (the host's watch of the box's record): what a wedged
// watch costs one Wait.
const sysBarrierTimeout = 2 * time.Second

// effectiveSyscalls is the policy a box with spec runs: spec's, plus,
// with GPUProfiling, a layer allowing perf_event_open (an override where
// a preset denies it, an addition under paranoid's default; nothing where
// it is allowed already). nil stays nil: no filter.
func effectiveSyscalls(p *SyscallPolicy, spec Spec) (*SyscallPolicy, error) {
	if p == nil {
		return nil, nil
	}
	r, _, err := p.resolve()
	if err != nil {
		return nil, err
	}
	out := *p
	out.Layers = append([]SyscallLayer(nil), p.Layers...)
	if spec.GPUProfiling {
		if v, _, explicit := r.decisionOf("perf_event_open"); v.denies() {
			l := SyscallLayer{Reason: gpuProfilingReason}
			if explicit {
				l.Override.Allow = []string{"perf_event_open"}
			} else {
				l.Add.Allow = []string{"perf_event_open"}
			}
			out.Layers = append(out.Layers, l)
			if _, err := out.Check(); err != nil {
				return nil, fmt.Errorf("isolation: Spec.Syscalls with GPUProfiling: %w", err)
			}
		}
	}
	return &out, nil
}

// EffectiveSyscalls is the policy a box acquired with spec runs (Explain
// it to see what the box gets), nil when spec has none.
func EffectiveSyscalls(spec Spec) (*SyscallPolicy, error) {
	return effectiveSyscalls(spec.Syscalls, spec)
}

// checkSpecSyscalls is Acquire's check of Spec.Syscalls: a policy that is
// not one is the caller's error, said before anything is probed.
func checkSpecSyscalls(spec Spec) error {
	if spec.Syscalls == nil {
		return nil
	}
	_, err := effectiveSyscalls(spec.Syscalls, spec)
	return err
}

// sysKinds are the kinds whose box agent stands between the box's
// processes and the host: where a filter can be installed and listened to.
var sysKinds = []Kind{KindBwrap, KindDocker, KindLima}

// sysProbeOnce is this machine's filter support, read once.
var sysProbeOnce = sync.OnceValue(sysSupportHere)

// withSyscallProbe adds this kernel's filter support to a bwrap or docker
// probe (both box kinds run on this kernel; a lima guest's bwrap probe
// adds its own guest's: limaguest.go): Detail["seccomp"], and
// proc.syscalls Probed when filters are available, a claim a box makes
// only after its own canary. Idempotent.
func withSyscallProbe(p Probe) Probe {
	if (p.Kind != KindBwrap && p.Kind != KindDocker) || !p.Available {
		return p
	}
	s := sysProbeOnce()
	p.Detail = maps.Clone(p.Detail)
	if p.Detail == nil {
		p.Detail = map[string]string{}
	}
	p.Detail["seccomp"] = s.detail()
	if !s.Seccomp || slices.Contains(p.Guarantees, GProcSyscalls) {
		return p
	}
	p.Guarantees = append(slices.Clone(p.Guarantees), GProcSyscalls)
	p.Provenance = maps.Clone(p.Provenance)
	if p.Provenance == nil {
		p.Provenance = map[Guarantee]Provenance{}
	}
	p.Provenance[GProcSyscalls] = Probed
	p.Basis = maps.Clone(p.Basis)
	if p.Basis == nil {
		p.Basis = map[Guarantee]string{}
	}
	p.Basis[GProcSyscalls] = "this kernel takes seccomp filters (" + s.detail() + "); a box claims it only after its canary"
	return p
}

// sysRule is p for a box with spec as far as its filter goes (forBox): no
// policy, no claim; a policy on a kind with no box agent boundary (host,
// landlock, seatbelt) or a kernel without filters makes the kind
// unavailable for it; observe where user notification with continue is
// missing too (it would deny what it means to report); and observe or
// open never claim proc.syscalls (neither denies a native call).
func sysRule(p Probe, spec Spec) Probe {
	p = withSyscallProbe(p)
	drop := func() {
		if !slices.Contains(p.Guarantees, GProcSyscalls) {
			return
		}
		p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return g == GProcSyscalls })
		p.Provenance = maps2Drop(p.Provenance, []Guarantee{GProcSyscalls})
		p.Basis = maps2Drop(p.Basis, []Guarantee{GProcSyscalls})
	}
	if !p.Available {
		return p
	}
	sp := spec.Syscalls
	if sp == nil {
		drop()
		return p
	}
	if !slices.Contains(sysKinds, p.Kind) {
		p.Available = false
		p.Reason = fmt.Sprintf("Spec.Syscalls: a %s box has no box agent between its processes and the host to install and answer a filter (bwrap, docker and lima do)", p.Kind)
		return p
	}
	det := p.Detail["seccomp"]
	if p.Kind != KindLima && !strings.HasPrefix(det, "filters available") {
		p.Available = false
		p.Reason = "Spec.Syscalls: " + cmpOr(det, "this kernel's seccomp support is unknown")
		return p
	}
	if sp.mode() == SysObserve && det != "" && !strings.Contains(det, "user-notify available") {
		p.Available = false
		p.Reason = "Spec.Syscalls: observe needs seccomp user notification with continue (Linux 5.5+): " + det
		return p
	}
	if sp.mode() == SysObserve || sp.Preset == SysPresetOpen {
		drop()
	}
	return p
}

// hostSys is a box's filter at its host: the policy it runs, and how far
// the host's watch of the box's record has read (the barrier).
type hostSys struct {
	mu     sync.Mutex
	policy SyscallPolicy
	// unknown: policy is the Spec's, not the box's live one (a handover
	// that carried none: BoxHandover.Syscalls), or a live one looser than
	// the Spec's from a predecessor that carried no approval ends
	// (BoxHandover.SysExpiriesCarried). The barrier works on it; an update
	// is refused (UpdateSyscalls).
	unknown bool
	// expiries is every approval with a Decision.Until not yet ended
	// (sysExpiry): changed under the box's syscall lock, read under mu.
	expiries []sysExpiry
	seen     int64         // the newest record seq the watch handed on
	wake     chan struct{} // closed (and replaced) at each
}

func newHostSys(p SyscallPolicy) *hostSys { return &hostSys{policy: p, wake: make(chan struct{})} }

// sysWatched is the box's watch at each event of its record: a sys.*
// event goes to OnEvent with the box's id, and the barrier moves.
func (b *localBox) sysWatched(ev Event) {
	if strings.HasPrefix(ev.Kind, "sys.") {
		if hk := sysTestHooks.Load(); hk != nil && hk.watch != nil {
			hk.watch()
		}
		if ev.Access == nil {
			ev.Access = &Access{Box: b.id}
		}
		b.h.event(ev)
	}
	hs := b.sys.Load()
	if hs == nil {
		return
	}
	hs.mu.Lock()
	if ev.Seq > hs.seen {
		hs.seen = ev.Seq
		close(hs.wake)
		hs.wake = make(chan struct{})
	}
	hs.mu.Unlock()
}

// waitSeen returns once the watch handed on seq, or after the bound.
func (hs *hostSys) waitSeen(seq int64) {
	t := time.NewTimer(sysBarrierTimeout)
	defer t.Stop()
	for {
		hs.mu.Lock()
		if hs.seen >= seq {
			hs.mu.Unlock()
			return
		}
		w := hs.wake
		hs.mu.Unlock()
		if hk := sysTestHooks.Load(); hk != nil && hk.waiting != nil {
			hk.waiting()
		}
		select {
		case <-w:
		case <-t.C:
			return
		}
	}
}

// sysTestHooks lets a test hold the watch's hand-on of a sys.* event
// (watch) until the barrier is waiting (waiting), so a Wait that skips the
// barrier is seen, not raced.
var sysTestHooks atomic.Pointer[struct{ watch, waiting func() }]

// sysMeasureHook lets a test fail an update AFTER the box's agent took
// its policy and measured it: the undo path, deterministic.
var sysMeasureHook atomic.Pointer[func(box string) error]

// sysFlushProc is an exec of a filtered box whose Wait returns once its
// denials (ExitStatus.Syscalls) reached OnEvent.
type sysFlushProc struct {
	Process
	hs *hostSys
}

func (p sysFlushProc) Wait() (ExitStatus, error) {
	st, err := p.Process.Wait()
	var seq int64
	for _, e := range st.Syscalls {
		seq = max(seq, e.RecordSeq)
	}
	if seq > 0 {
		p.hs.waitSeen(seq)
	}
	return st, err
}

// sysOnWait wraps p when b has a filter.
func (b *localBox) sysOnWait(p Process) Process {
	hs := b.sys.Load()
	if hs == nil || p == nil {
		return p
	}
	return sysFlushProc{Process: p, hs: hs}
}

// sysFlush is the release's: every listener's unrecorded denials into the
// record, and to OnEvent, while the agent lives.
func (b *localBox) sysFlush() {
	hs := b.sys.Load()
	if hs == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out struct {
		Seq int64 `json:"seq"`
	}
	if b.scope.Peer().Call(ctx, "box.syscalls-flush", struct{}{}, &out) == nil && out.Seq > 0 {
		hs.waitSeen(out.Seq)
	}
}

// sysMeasure sends p to the box's agent and measures it there: the
// canaries pass, or proc.syscalls is not claimed. It returns the claim's
// basis ("" when not claimed) and why not.
func sysMeasure(ctx context.Context, sc *RemoteScope, kind Kind, p *SyscallPolicy) (basis, why string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var res boxSyscallsResult
	if err := sc.Peer().Call(ctx, "box.syscalls", boxSyscallsParams{Policy: p, Canary: true}, &res); err != nil {
		return "", "", fmt.Errorf("isolation: box.syscalls: %w", err)
	}
	basis, why = sysJudge(kind, p, res)
	return basis, why, nil
}

// sysOuterKinds are the kinds where a canary's call denied AHEAD of the
// policy counts toward the claim: docker, whose default profile answers
// first where both deny (its ERRNO outranks our user notification). In
// a bwrap box (a lima guest's included) no filter is ours to expect
// above the policy's, so the claim rests on what the listener SAW: an
// unreported denial there is a filter we did not install, or a canary
// that was not ours (secreview-3 C1: a planted trampoline answered every
// canary itself), and it never stands in for the listener's report.
var sysOuterKinds = []Kind{KindDocker}

// sysJudge is the claim from what a box of kind measured: a basis, or why
// not.
func sysJudge(kind Kind, p *SyscallPolicy, res boxSyscallsResult) (basis, why string) {
	facts := fmt.Sprintf("%s; arch %s; %s", p.Label(), res.Support.Arch, res.Support.detail())
	if len(res.NotOnArch) > 0 {
		facts += "; named but not on " + res.Support.Arch + ": " + strings.Join(res.NotOnArch, ", ")
	}
	facts += "; listener: the box agent (its death is the box's; a lost listener fails trapped calls with ENOSYS)"
	switch {
	case p.mode() == SysObserve:
		return "", "observe denies nothing: " + facts
	case p.Preset == SysPresetOpen && len(res.Canaries) == 0:
		return "", "open denies no native call (the arch check only): " + facts
	case len(res.Canaries) == 0:
		return "", "no canary: the policy denies none of the calls a canary may make: " + facts
	}
	var seen []string
	installed := false
	outerOK := slices.Contains(sysOuterKinds, kind)
	reported := false
	for _, c := range res.Canaries {
		if c.Installed {
			if c.OK {
				installed = true
				seen = append(seen, fmt.Sprintf("Seccomp_filters %d against %d unfiltered", c.Got, c.Baseline))
			} else {
				seen = append(seen, "Seccomp_filters not shown: "+c.Why)
			}
			continue
		}
		if !c.OK {
			return "", fmt.Sprintf("the canary %s failed: %s; %s", c.Name, c.Why, facts)
		}
		w := c.Name
		if c.Flag != "" {
			w += "(" + c.Flag + ")"
		}
		reported = reported || c.Reported
		if !outerOK && !c.Reported && c.Flag != "" {
			return "", fmt.Sprintf("the canary %s was denied and the listener never saw it: a %s box claims only what its listener reported; %s", w, kind, facts)
		}
		how := "reported by the listener"
		switch {
		case c.Outer:
			how = "denied ahead of the policy by a filter the box runs under: its errno, not the policy's " + errnoName(c.Want)
		case !c.Reported:
			how = fmt.Sprintf("unfiltered %s", errnoName(c.Baseline))
		}
		// Installed: the listener saw it, or (no user notification) it
		// answered other than the unfiltered call does.
		installed = installed || c.Reported || (!c.Outer && c.Got != c.Baseline)
		seen = append(seen, fmt.Sprintf("%s returned %s (%s)", w, errnoName(c.Got), how))
	}
	if !outerOK && !reported {
		return "", fmt.Sprintf("no canary call reached the listener: a %s box claims only what its listener reported (%s); %s", kind, strings.Join(seen, ", "), facts)
	}
	if !installed {
		return "", "the canary's calls were denied, and nothing showed this policy's filter installed (no call reached the listener, no Seccomp_filters count): " + strings.Join(seen, ", ") + "; " + facts
	}
	tramp, ok := sysTrampolineBasis(res.Trampoline, res.Support.Yama)
	if !ok {
		return "", tramp + "; " + facts
	}
	return "canary " + strings.Join(seen, ", ") + "; " + facts + "; " + tramp, ""
}

// sysTrampolineBasis is the claim's part that rests on the trampoline's
// window (secreview-4 M8): between its execve and its filter's install
// the trampoline runs unfiltered, and a box process that can attach to
// it then (ptrace, process_vm_writev, a write to /proc/<pid>/mem,
// pidfd_getfd of the listener before it is handed over) makes it skip the
// install, or answer the trapped calls itself, while the box still claims
// proc.syscalls. Attaching needs the target dumpable (or CAP_SYS_PTRACE,
// which no box process holds) and, under Yama ptrace_scope 1 or more,
// to be its ancestor: the agent is the trampoline's parent, never a box
// process. So: a trampoline born non-dumpable (the execute-only copy,
// measured by every trampoline) closes the window; else Yama 1..3 does;
// else (0, no Yama, unread) there is no claim. The policy's own verdict
// on ptrace does not stand in: a write to /proc/<pid>/mem is open and
// write, which no filter can deny a box. false: why there is no claim.
func sysTrampolineBasis(tramp, yama string) (string, bool) {
	switch {
	case tramp == sysTrampNonDumpable:
		return "trampoline non-dumpable from its execve (an execute-only copy of the agent): no box process attaches to it before the install", true
	case yama == "1" || yama == "2" || yama == "3":
		return "trampoline dumpable until its install (" + cmpOr(tramp, "not reported") + "); Yama ptrace_scope " + yama + " keeps box processes (never its ancestors) from attaching to it", true
	}
	return fmt.Sprintf("the trampoline is dumpable between its execve and its filter's install (%s) and Yama's ptrace_scope is %s: a process in the box could attach to it (ptrace, /proc/<pid>/mem) and skip the install", cmpOr(tramp, "not reported"), cmpOr(yama, "unread")), false
}

// startSyscalls is Acquire's step, after the box's agent answered and
// before box.init: the effective policy sent and measured, pv's
// proc.syscalls set to what the canary saw, and a required claim it did
// not see refused (fail closed). nil hostSys: the box has no filter.
func startSyscalls(ctx context.Context, sc *RemoteScope, spec Spec, floor Policy, pv Provided) (Provided, *hostSys, error) {
	p, err := effectiveSyscalls(spec.Syscalls, spec)
	if err != nil || p == nil {
		pv = withSysClaim(pv, "")
		return pv, nil, err
	}
	basis, why, err := sysMeasure(ctx, sc, pv.Kind, p)
	if err != nil {
		return pv, nil, err
	}
	pv = withSysClaim(pv, basis)
	if basis == "" && requiresSyscalls(spec, floor) {
		return pv, nil, fmt.Errorf("isolation: %s is required and the box's own canary did not measure it: %s", GProcSyscalls, why)
	}
	return pv, newHostSys(*p), nil
}

// withSysClaim is pv with proc.syscalls claimed Probed on basis, or
// dropped for "".
func withSysClaim(pv Provided, basis string) Provided {
	pv.Guarantees = slices.DeleteFunc(slices.Clone(pv.Guarantees), func(g Guarantee) bool { return g == GProcSyscalls })
	pv.Provenance = maps2Drop(pv.Provenance, []Guarantee{GProcSyscalls})
	pv.Basis = maps2Drop(pv.Basis, []Guarantee{GProcSyscalls})
	if basis == "" {
		return pv
	}
	pv.Guarantees = append(pv.Guarantees, GProcSyscalls)
	if pv.Provenance == nil {
		pv.Provenance = map[Guarantee]Provenance{}
	}
	pv.Provenance[GProcSyscalls] = Probed
	if pv.Basis == nil {
		pv.Basis = map[Guarantee]string{}
	}
	pv.Basis[GProcSyscalls] = basis
	return pv
}

func requiresSyscalls(spec Spec, floor Policy) bool {
	if spec.Policy != nil && slices.Contains(spec.Policy.Require, GProcSyscalls) {
		return true
	}
	return slices.Contains(floor.Require, GProcSyscalls)
}

// SyscallUpdate is a live box's policy change (Host.UpdateSyscalls):
// layers appended to its policy (a box with none starts from open), and
// a mode ("" keeps it). It applies to execs started after it.
type SyscallUpdate struct {
	Layers []SyscallLayer `json:"layers,omitempty"`
	Mode   SyscallMode    `json:"mode,omitempty"`
}

// empty: u changes nothing (no layer, no mode).
func (u SyscallUpdate) empty() bool { return len(u.Layers) == 0 && u.Mode == "" }

// apply is u on p: the new policy, and whether it loosens.
func (u SyscallUpdate) apply(p *SyscallPolicy) (SyscallPolicy, bool, error) {
	out := syscallsWith(p, u.Layers)
	before := SysEnforce
	if p != nil {
		before = p.mode()
	}
	if u.Mode != "" {
		out.Mode = u.Mode
	}
	ck, err := out.Check()
	if err != nil {
		return SyscallPolicy{}, false, err
	}
	first := len(out.Layers) - len(u.Layers)
	loosens := before == SysEnforce && out.mode() == SysObserve
	for _, e := range ck.Entries {
		loosens = loosens || (e.Layer >= first && e.Loosens)
	}
	if p == nil && len(u.Layers) == 0 {
		return SyscallPolicy{}, false, errors.New("isolation: an update of a box with no filter needs layers")
	}
	return out, loosens, nil
}

// UpdateSyscalls changes a live box's filter for the execs started after
// it (a running process keeps its own: a filter is never removed). One
// that tightens needs only the box (the same gate as an exec in it); one
// that loosens is OpSyscallsLoosen, the owner's, or a grant's. The new
// policy is measured in the box like Acquire's; a box that claims
// proc.syscalls keeps the claim or the update is refused and undone. The
// box's Provided is its Acquire's record; the update is a
// "box.syscalls" event to OnEvent (who, the op, the new policy's Label).
func (h *LocalHost) UpdateSyscalls(ctx context.Context, box string, u SyscallUpdate) error {
	b := h.box(box)
	if b == nil {
		return fmt.Errorf("isolation: box %s: %w", box, ErrNotFound)
	}
	if err := h.owns(ctx, b, "syscalls"); err != nil {
		return err
	}
	// One update at a time per box, from its read of the policy to its
	// store (secreview-3 M5): two that both read the same policy would
	// each measure and store their own layers on it, and the first's
	// tightening would be gone from the second's store while the agent
	// runs the second's. The measure is inside it: the agent's policy and
	// this record change together. A profile's update (UpdateProfile, a
	// grant's expiry) holds the same lock across its own read of the
	// policy and calls updateSyscallsLocked; a handover holds it from
	// before it freezes the box's link to its end (handover.go).
	b.sysMu.Lock()
	defer b.sysMu.Unlock()
	return h.updateSyscallsLocked(ctx, b, u)
}

// updateSyscallsLocked is UpdateSyscalls on b with b.sysMu held, the box's
// gate passed.
func (h *LocalHost) updateSyscallsLocked(ctx context.Context, b *localBox, u SyscallUpdate) error {
	var cur *SyscallPolicy
	hs := b.sys.Load()
	if hs != nil {
		hs.mu.Lock()
		c := hs.policy
		unknown := hs.unknown
		hs.mu.Unlock()
		if unknown {
			return fmt.Errorf("isolation: box %s: its live system-call policy is not known to this host (it was handed over without one): an update would be made on the Spec's, which may be looser than what the box runs; release the box", b.id)
		}
		cur = &c
	}
	next, loosens, err := u.apply(cur)
	if err != nil {
		return err
	}
	// The host's minimum (profilefloor.go), on the policy as asked (so a
	// person is not asked to approve what the floor refuses) and again on
	// the policy this update stores (an approver's answer). UpdateProfile's
	// own step was judged with the profile already (profileAuthorized),
	// and a tightening cannot pass it.
	floorCheck := func(pol SyscallPolicy) error {
		if !loosens || len(h.floor) == 0 || profileAuthorized(ctx) {
			return nil
		}
		pa, err := b.profileOf(ctx)
		if err != nil {
			return err
		}
		var run *sysResolved
		var stamp ProfileStamp
		if pa != nil {
			if run, err = runsSyscalls(pa); err != nil {
				return err
			}
			stamp = pa.st.stamp
		}
		if err := h.floor.checkSyscalls(stamp, run, pol); err != nil {
			return fmt.Errorf("isolation: box %s: %w", b.id, err)
		}
		return nil
	}
	if err := floorCheck(next); err != nil {
		return err
	}
	who := IdentityFrom(ctx)
	var until time.Time
	if loosens && !who.Owner && !profileAuthorized(ctx) {
		asked := u
		dec, err := authorizeDecision(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpSyscallsLoosen,
			Box: b.id, Target: b.id, Owner: b.owner, Sideways: true, TargetLabels: b.spec.Labels, TargetProvided: b.provided(), Syscalls: &asked})
		if err != nil {
			return err
		}
		if dec.Syscalls != nil {
			// The approver's answer in place of the ask: no call allowed
			// that the ask did not allow.
			got, _, err := dec.Syscalls.apply(cur)
			if err != nil {
				return fmt.Errorf("isolation: box %s: the approver's answer: %w", b.id, err)
			}
			if err := syscallsWithin(next, got); err != nil {
				return fmt.Errorf("isolation: box %s: the approver's answer: %w: %w", b.id, err, ErrDenied)
			}
			next = got
		}
		until = dec.Until
	}
	if err := floorCheck(next); err != nil {
		return err
	}
	var before *sysResolved
	if !until.IsZero() && cur != nil {
		if before, _, err = cur.resolve(); err != nil {
			return err
		}
	}
	basis, why, err := sysMeasure(ctx, b.scope, b.pv.Kind, &next)
	if hk := sysMeasureHook.Load(); hk != nil && err == nil {
		err = (*hk)(b.id)
	}
	if err == nil && basis == "" && slices.Contains(b.pv.Guarantees, GProcSyscalls) {
		err = fmt.Errorf("isolation: box %s claims %s and the updated policy would not: %s", b.id, GProcSyscalls, why)
	}
	if err != nil {
		if cur == nil {
			// The box had no filter. An undo would be box.syscalls with no
			// policy, which turns the agent's filter OFF for every exec
			// after it: never sent (secreview-3 M1). The agent keeps what
			// the update set, if it set anything, and this record says the
			// update's policy, the tighter of the two the box can be
			// running, so a later update starts from it.
			b.sys.Store(newHostSys(next))
			return err
		}
		// Undo in the box: the old policy for the next exec.
		uctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = b.scope.Peer().Call(uctx, "box.syscalls", boxSyscallsParams{Policy: cur}, nil)
		cancel()
		return err
	}
	if hs == nil {
		b.sys.Store(newHostSys(next))
	} else {
		hs.mu.Lock()
		hs.policy = next
		hs.mu.Unlock()
	}
	op := "box.syscalls"
	if loosens {
		op = OpSyscallsLoosen
	}
	h.event(Event{Kind: "box.syscalls", Access: &Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: op, Box: b.id, Target: next.Label()}})
	if before != nil {
		b.armSyscallsUntil(until, before, next)
	}
	return nil
}

// syscallsWithin refuses got (an approver's answer) when it allows a call
// that asked (the update as asked) does not: by name, by an argument rule
// (syscallChanges, the check approvedWithin makes on a profile's answer:
// an answer that overrides secure's unshare(CLONE_NEWUSER) deny is wider
// though every call's base verdict is the ask's), or by switching the
// filter to observe (which denies nothing) where the ask kept enforce.
func syscallsWithin(asked, got SyscallPolicy) error {
	ra, _, err := asked.resolve()
	if err != nil {
		return err
	}
	rg, _, err := got.resolve()
	if err != nil {
		return err
	}
	if got.mode() == SysObserve && asked.mode() != SysObserve {
		return errors.New("it switches the filter to observe (it denies nothing then), which the update did not ask")
	}
	var wider []string
	for n, dir := range syscallChanges(ra, rg) {
		if dir == dirLoosen {
			wider = append(wider, n)
		}
	}
	if len(wider) > 0 {
		slices.Sort(wider)
		return fmt.Errorf("it allows the system call %s, which the update did not ask (by name or by an argument rule on it)", wider[0])
	}
	return nil
}

// sysExpiry is one UpdateSyscalls approval's end (Decision.Until) on a
// live box: the filter the update replaced (Before), the calls it
// loosened there (Names: by name OR by an argument rule, syscallChanges),
// and whether it switched enforce to observe (Mode). It is the box's
// record (hostSys.expiries), not only a timer: a keep-boxes handover
// carries it (BoxHandover.SysExpiries) and the successor sets it again,
// and every exec checks it first (expireSysApprovals), so an approval
// never outlives its Until because a timer was in a process that is gone.
type sysExpiry struct {
	Until  time.Time     `json:"until"`
	Before SyscallPolicy `json:"before"`
	Names  []string      `json:"names,omitempty"`
	Mode   bool          `json:"mode,omitempty"`
}

// sysExpiryOf is the expiry of an approval that took before to granted:
// false when it loosened nothing (no timer).
func sysExpiryOf(until time.Time, before *sysResolved, granted SyscallPolicy) (sysExpiry, bool) {
	gr, _, err := granted.resolve()
	if err != nil {
		return sysExpiry{}, false
	}
	e := sysExpiry{Until: until, Before: before.policy}
	e.Before.Layers = slices.Clone(e.Before.Layers)
	for n, dir := range syscallChanges(before, gr) {
		if dir == dirLoosen {
			e.Names = append(e.Names, n)
		}
	}
	slices.Sort(e.Names)
	e.Mode = before.policy.mode() == SysEnforce && granted.mode() == SysObserve
	return e, len(e.Names) > 0 || e.Mode
}

// what is e's Event.Target: the calls, and "mode" for an observe.
func (e sysExpiry) what() string {
	w := slices.Clone(e.Names)
	if e.Mode {
		w = append(w, "mode="+string(SysEnforce))
	}
	return strings.Join(w, ",")
}

// armSyscallsUntil ends an UpdateSyscalls approval at until: what it
// loosened from before (the filter the update replaced) to granted (what
// it applied), by name, by argument rule, and enforce to observe, is
// recorded on the box (hostSys.expiries) and a timer set for it.
func (b *localBox) armSyscallsUntil(until time.Time, before *sysResolved, granted SyscallPolicy) {
	e, ok := sysExpiryOf(until, before, granted)
	if !ok {
		return
	}
	if hs := b.sys.Load(); hs != nil {
		hs.mu.Lock()
		hs.expiries = append(hs.expiries, e)
		hs.mu.Unlock()
	}
	b.armSysExpiry(until)
}

// armSysExpiry runs the box's due approval ends at at (the host's clock;
// at once when it is past: an adopted box's overdue one).
func (b *localBox) armSysExpiry(at time.Time) {
	d := at.Sub(b.h.clk.Now())
	if d < 0 {
		d = 0
	}
	b.afterFunc(d, func() {
		h := b.h
		if h.box(b.id) != b {
			return
		}
		if h.clk.Now().Before(at) {
			b.armSysExpiry(at) // the wall clock is behind the timer's
			return
		}
		b.sysMu.Lock()
		defer b.sysMu.Unlock()
		if h.box(b.id) != b {
			return
		}
		_ = b.expireSysLocked(context.Background())
	})
}

// rearmSysExpiries sets a timer for each approval end the box carries:
// an adopted box's, once it is the host's (h.boxes), so a timer that fires
// at once finds it.
func (b *localBox) rearmSysExpiries() {
	hs := b.sys.Load()
	if hs == nil {
		return
	}
	hs.mu.Lock()
	ats := make([]time.Time, 0, len(hs.expiries))
	for _, e := range hs.expiries {
		ats = append(ats, e.Until)
	}
	hs.mu.Unlock()
	for _, at := range ats {
		b.armSysExpiry(at)
	}
}

// expireSysApprovals is the exec's check: every approval end that is due
// is applied before the exec starts (its error refuses the exec: the box
// would run it under a filter looser than what is approved now). A timer
// does the same at its time; this is what holds when no timer fired (a
// clock that jumped, a successor that adopted it overdue).
func (b *localBox) expireSysApprovals(ctx context.Context) error {
	hs := b.sys.Load()
	if hs == nil {
		return nil
	}
	now := b.h.clk.Now()
	hs.mu.Lock()
	due := slices.ContainsFunc(hs.expiries, func(e sysExpiry) bool { return !e.Until.After(now) })
	hs.mu.Unlock()
	if !due {
		return nil
	}
	b.sysMu.Lock()
	defer b.sysMu.Unlock()
	return b.expireSysLocked(ctx)
}

// expireSysLocked applies, with b.sysMu held, every approval end that is
// due: for each, as the box's owner, the calls it loosened get their
// verdicts AND argument rules from before back, and observe goes back to
// enforce, wherever the box's filter is still looser there than before
// was (syscallDelta, tighten only: a later update's own tightening stays;
// a call a later update allowed on its own is denied again only if the
// approval had loosened it too). A "box.syscalls-expired" event each
// (Target what it named, Denied why it could not be). One that fails stays
// recorded, so the next exec tries again (and is refused until it holds).
func (b *localBox) expireSysLocked(ctx context.Context) error {
	hs := b.sys.Load()
	if hs == nil {
		return nil
	}
	now := b.h.clk.Now()
	hs.mu.Lock()
	var due, keep []sysExpiry
	for _, e := range hs.expiries {
		if e.Until.After(now) {
			keep = append(keep, e)
		} else {
			due = append(due, e)
		}
	}
	hs.expiries = keep
	hs.mu.Unlock()
	slices.SortStableFunc(due, func(x, y sysExpiry) int { return x.Until.Compare(y.Until) })
	var first error
	for _, e := range due {
		ev := Event{Kind: "box.syscalls-expired", Access: &Access{Who: Identity{ID: b.owner, Owner: true}, Op: "box.syscalls", Box: b.id, Target: e.what()}}
		if err := b.restoreSysLocked(ctx, hs, e); err != nil {
			ev.Denied = err.Error()
			hs.mu.Lock()
			hs.expiries = append(hs.expiries, e)
			hs.mu.Unlock()
			if first == nil {
				first = fmt.Errorf("isolation: box %s: an approval that ended at %s could not be undone: %w", b.id, e.Until.UTC().Format(time.RFC3339), err)
			}
		}
		b.h.event(ev)
	}
	return first
}

// restoreSysLocked is one approval end: the update that takes the box's
// filter back to e.Before for e's calls and mode.
func (b *localBox) restoreSysLocked(ctx context.Context, hs *hostSys, e sysExpiry) error {
	hs.mu.Lock()
	cur := hs.policy
	hs.mu.Unlock()
	cr, _, err := cur.resolve()
	if err != nil {
		return err
	}
	br, _, err := e.Before.resolve()
	if err != nil {
		return err
	}
	want := cr.clone()
	for _, n := range e.Names {
		if bn := br.names[n]; bn != nil {
			x := *bn
			x.rules = slices.Clone(bn.rules)
			want.names[n] = &x
		} else {
			delete(want.names, n)
		}
	}
	if e.Mode {
		want.policy.Mode = SysEnforce
	}
	u, err := syscallDelta(cur, want, true)
	if err != nil || u.empty() {
		return err
	}
	for i := range u.Layers {
		u.Layers[i].Reason = "an approval ended at " + e.Until.UTC().Format(time.RFC3339) + ": " + u.Layers[i].Reason
	}
	return b.h.updateSyscallsLocked(WithIdentity(ctx, Identity{ID: b.owner, Owner: true}), b, u)
}

// profileAuthorizedKey marks an UpdateProfile's own syscall step: its
// OpSyscallsLoosen was asked with the whole update (Access.Profile).
type profileAuthorizedKey struct{}

func withProfileAuthorized(ctx context.Context) context.Context {
	return context.WithValue(ctx, profileAuthorizedKey{}, true)
}

func profileAuthorized(ctx context.Context) bool {
	v, _ := ctx.Value(profileAuthorizedKey{}).(bool)
	return v
}

// syscallsHost is a Host that updates a live box's filter (LocalHost, a
// fleet member's session, RemoteHost).
type syscallsHost interface {
	UpdateSyscalls(ctx context.Context, box string, u SyscallUpdate) error
}

// UpdateSyscalls is host.syscalls: LocalHost.UpdateSyscalls at the far
// end, as this link's caller.
func (rh *RemoteHost) UpdateSyscalls(ctx context.Context, box string, u SyscallUpdate) error {
	in := rh.params(ctx)
	in.ID, in.Syscalls = box, &u
	return rh.call(ctx, "host.syscalls", in, nil)
}

// SyscallsUpdateLoosens reports whether u would loosen box's filter: what
// a fleet member's Ceiling is asked as OpSyscallsLoosen before the update
// reaches this host's own gate.
func (h *LocalHost) SyscallsUpdateLoosens(box string, u SyscallUpdate) (bool, error) {
	b := h.box(box)
	if b == nil {
		return false, fmt.Errorf("isolation: box %s: %w", box, ErrNotFound)
	}
	var cur *SyscallPolicy
	if hs := b.sys.Load(); hs != nil {
		hs.mu.Lock()
		c := hs.policy
		hs.mu.Unlock()
		cur = &c
	}
	_, loosens, err := u.apply(cur)
	return loosens, err
}
