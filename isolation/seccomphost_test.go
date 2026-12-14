//go:build linux

package isolation

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// seccompHoldArg: make one call, print its errno, then hold until stdin
// closes (a background job that was denied and lives on).
const seccompHoldArg = "seccomp-hold"

func init() {
	if len(os.Args) == 3 && os.Args[1] == seccompHoldArg {
		nr, _ := strconv.Atoi(os.Args[2])
		_, _, e := syscall.RawSyscall6(uintptr(nr), 0, 0, 0, 0, 0, 0)
		os.Stdout.WriteString(strconv.Itoa(int(e)) + "\n")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}

func needSeccomp(t *testing.T) {
	t.Helper()
	if s := sysSupportHere(); !s.Seccomp || !s.observable() {
		t.Skip("no seccomp with user notification here: " + s.detail())
	}
}

func nrHere(t *testing.T, name string) string {
	return strconv.Itoa(int(nrOf(t, sysArchOf(goarchHere()), name)))
}

func TestSyscallBoxClaimsProcSyscallsOnlyAfterItsCanary(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	info, _ := b.Info(t.Context())
	pv := info.Provided
	if !slices0(pv.Guarantees, GProcSyscalls) || pv.Provenance[GProcSyscalls] != Probed {
		t.Fatalf("secure enforce: proc.syscalls not claimed: %+v", pv)
	}
	basis := pv.Basis[GProcSyscalls]
	want := (&SyscallPolicy{Preset: SysPresetSecure}).Label()
	for _, w := range []string{want, "canary", "unshare(CLONE_NEWUSER) returned EPERM (reported by the listener)", "listener: the box agent"} {
		if !strings.Contains(basis, w) {
			t.Errorf("basis lacks %q: %s", w, basis)
		}
	}
	// Observe and open never claim it, and nothing claims it without a
	// policy.
	for _, sp := range []*SyscallPolicy{{Preset: SysPresetBalanced, Mode: SysObserve}, {Preset: SysPresetOpen}, nil} {
		b := acquire(t, h, Spec{Syscalls: sp})
		info, _ := b.Info(t.Context())
		if slices0(info.Provided.Guarantees, GProcSyscalls) {
			t.Errorf("%+v claimed proc.syscalls", sp)
		}
	}
}

func TestSyscallRequireFailsClosedWithoutAnEnforcedFilter(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	req := &Policy{Require: []Guarantee{GProcSyscalls}, Providers: []Kind{KindBwrap}}
	for _, sp := range []*SyscallPolicy{nil, {Preset: SysPresetLoose, Mode: SysObserve}} {
		_, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Policy: req, Env: []string{"PATH=/usr/bin:/bin"}, Syscalls: sp})
		var ue *UnmetError
		if !errors.As(err, &ue) {
			t.Fatalf("Require proc.syscalls with %+v: %v", sp, err)
		}
	}
	if _, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Policy: req, Env: []string{"PATH=/usr/bin:/bin"},
		Syscalls: &SyscallPolicy{Preset: SysPresetLoose}}); err != nil {
		t.Fatalf("Require proc.syscalls with loose enforced: %v", err)
	}
}

func TestSyscallDenialReachesOnEventBeforeWaitReturns(t *testing.T) {
	needSeccomp(t)
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetBalanced}})
	// Hold the watch's hand-on of the denial until Wait's barrier waits:
	// a Wait without the barrier returns first, and is caught below.
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	sysTestHooks.Store(&struct{ watch, waiting func() }{watch: func() { <-gate }, waiting: release})
	t.Cleanup(func() { release(); sysTestHooks.Store(nil) })
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{agentInBox, sysCanaryArg, nrHere(t, "io_uring_setup"), "0"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != strconv.Itoa(linuxENOSYS) || len(st.Syscalls) != 1 || st.Syscalls[0].Argv0 != agentInBox {
		t.Fatalf("in the box: %q %+v", out.String(), st.Syscalls)
	}
	// No wait here: the Wait's barrier already put it on OnEvent.
	if !evs.has("sys.denied", b.ID()) {
		t.Fatal("Wait returned before its denial reached OnEvent")
	}
	release()
	ev := evs.waitFor(t, "sys.denied", b.ID())
	if ev.Syscall == nil || ev.Syscall.Syscall != "io_uring_setup" || ev.Syscall.Exec == "" || ev.Syscall.PID <= 0 {
		t.Fatalf("the event: %+v", ev.Syscall)
	}
}

func TestSyscallReleaseFlushesALiveJobsDenials(t *testing.T) {
	needSeccomp(t)
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetBalanced}})
	pr, pw := io.Pipe()
	_, err := b.Exec(t.Context(), ExecSpec{Argv: []string{agentInBox, seccompHoldArg, nrHere(t, "bpf")}, Background: true, Name: "hold", Stdout: pw})
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != strconv.Itoa(linuxEPERM) {
		t.Fatalf("the job: %q %v", line, err)
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	if _, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	if !evs.has("sys.denied", b.ID()) {
		t.Fatal("a live job's denial never reached OnEvent: the release did not flush it")
	}
}

func TestSyscallUpdateLoosenIsTheOwnersAndTightenIsTheHolders(t *testing.T) {
	needSeccomp(t)
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetBalanced}})
	holder := WithIdentity(t.Context(), me)
	tight := SyscallUpdate{Layers: []SyscallLayer{{Reason: "no keyrings here either", Add: SyscallSet{Deny: []string{"getppid"}}}}}
	if err := h.UpdateSyscalls(holder, b.ID(), tight); err != nil {
		t.Fatalf("the holder's tightening: %v", err)
	}
	loose := SyscallUpdate{Layers: []SyscallLayer{{Reason: "a profiler", Override: SyscallSet{Allow: []string{"perf_event_open"}}}}}
	if err := h.UpdateSyscalls(holder, b.ID(), loose); !errors.Is(err, ErrDenied) {
		t.Fatalf("a non-owner loosened a live box: %v", err)
	}
	if err := h.UpdateSyscalls(holder, b.ID(), SyscallUpdate{Mode: SysObserve}); !errors.Is(err, ErrDenied) {
		t.Fatalf("a non-owner switched a live box to observe: %v", err)
	}
	owner := WithIdentity(t.Context(), Identity{ID: "owner", Owner: true})
	if err := h.UpdateSyscalls(owner, b.ID(), loose); err != nil {
		t.Fatalf("the owner's loosening: %v", err)
	}
	if ev := evs.waitFor(t, "box.syscalls", b.ID()); ev.Access.Op != "box.syscalls" {
		t.Fatalf("the tightening's event: %+v", ev.Access)
	}
	var out syncBuf
	p, _ := b.Exec(t.Context(), ExecSpec{Argv: []string{agentInBox, sysCanaryArg, nrHere(t, "getppid"), "0"}, Stdout: &out})
	if st, _ := p.Wait(); strings.TrimSpace(out.String()) != strconv.Itoa(linuxEPERM) {
		t.Fatalf("after the updates, getppid: %q %+v", out.String(), st.Syscalls)
	}
}

func TestSyscallKindsWithoutABoxAgentRefuseAPolicy(t *testing.T) {
	sp := &SyscallPolicy{Preset: SysPresetBalanced}
	for _, k := range []Kind{KindHost, KindLandlock, KindSeatbelt} {
		if p := sysRule(Probe{Kind: k, Available: true}, Spec{Syscalls: sp}); p.Available {
			t.Errorf("%s took Spec.Syscalls", k)
		}
	}
	p := sysRule(Probe{Kind: KindLima, Available: true, Guarantees: []Guarantee{GProcSyscalls}, Provenance: map[Guarantee]Provenance{GProcSyscalls: Probed},
		Detail: map[string]string{"seccomp": "filters available; user-notify without continue (Linux < 5.5: observe is refused); arch aarch64; kernel 5.4"}},
		Spec{Syscalls: &SyscallPolicy{Preset: SysPresetBalanced, Mode: SysObserve}})
	if p.Available {
		t.Error("a lima guest without notify-continue took observe")
	}
}

func slices0(gs []Guarantee, g Guarantee) bool {
	for _, x := range gs {
		if x == g {
			return true
		}
	}
	return false
}

// In docker the box runs under docker's own default profile too, outside
// the policy: its ERRNO outranks the policy's user notification, so a
// call both deny is docker's (io_uring_setup EPERM, not the policy's
// ENOSYS) and never reaches the listener. The claim then rests on the
// filter count, and the basis says whose errno it was.
func TestSyscallDockerBoxClaimsOnlyWithItsFilterStackedAndSaysWhoDenied(t *testing.T) {
	needSeccomp(t)
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	spec := dockerSpec(NetNone)
	spec.Syscalls = &SyscallPolicy{Preset: SysPresetSecure}
	spec.Policy = &Policy{Require: []Guarantee{GProcSyscalls}}
	b := acquireDocker(t, h, spec)
	info, _ := b.Info(t.Context())
	basis := info.Provided.Basis[GProcSyscalls]
	if !slices0(info.Provided.Guarantees, GProcSyscalls) || !strings.Contains(basis, "Seccomp_filters") {
		t.Fatalf("a docker box with secure enforced: %+v", info.Provided)
	}
	// A call docker allows and an exec layer denies: the policy's own
	// filter, its errno, its report.
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{dockerAgentInBox, sysCanaryArg, nrHere(t, "getppid"), "0"}, Stdout: &out,
		Syscalls: []SyscallLayer{{Reason: "the test's", Add: SyscallSet{Deny: []string{"getppid"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := p.Wait()
	if strings.TrimSpace(out.String()) != strconv.Itoa(linuxEPERM) || !hasDenial(st.Syscalls, "getppid") {
		t.Fatalf("getppid denied by an exec layer in a docker box: %q %+v", out.String(), st.Syscalls)
	}
}

func TestSyscallClaimNeedsEveryCanaryAndTheFilterShownInstalled(t *testing.T) {
	p := &SyscallPolicy{Preset: SysPresetSecure}
	sup := sysSupport{Seccomp: true, Notify: true, Continue: true, Arch: "x86_64"}
	rep := sysCanaryCheck{Name: "io_uring_setup", Want: linuxENOSYS, Got: linuxENOSYS, Baseline: linuxEFAULT, Reported: true, OK: true}
	outer := sysCanaryCheck{Name: "io_uring_setup", Want: linuxENOSYS, Got: linuxEPERM, Baseline: linuxEPERM, Outer: true, OK: true}
	bad := sysCanaryCheck{Name: "unshare", Flag: "CLONE_NEWUSER", Want: linuxEPERM, Got: 0, Baseline: 0, Why: "returned 0"}
	inst := sysCanaryCheck{Name: "Seccomp_filters", Installed: true, Got: 3, Baseline: 2, OK: true}
	noInst := sysCanaryCheck{Name: "Seccomp_filters", Installed: true, Got: -1, Baseline: -1, Why: "no count"}
	for _, c := range []struct {
		name  string
		p     *SyscallPolicy
		chks  []sysCanaryCheck
		claim bool
	}{
		{"reported", p, []sysCanaryCheck{rep, noInst}, true},
		{"outer and the count", p, []sysCanaryCheck{outer, inst}, true},
		{"outer only: maybe no filter of ours at all", p, []sysCanaryCheck{outer, noInst}, false},
		{"one canary failed", p, []sysCanaryCheck{rep, bad, inst}, false},
		{"no canary", p, nil, false},
		{"observe", &SyscallPolicy{Preset: SysPresetSecure, Mode: SysObserve}, []sysCanaryCheck{rep, inst}, false},
	} {
		basis, why := sysJudge(KindDocker, c.p, boxSyscallsResult{Support: sup, Trampoline: sysTrampNonDumpable, Canaries: c.chks})
		if (basis != "") != c.claim {
			t.Errorf("%s: basis %q why %q", c.name, basis, why)
		}
		if c.claim && !strings.Contains(basis, c.p.Label()) {
			t.Errorf("%s: the basis does not name the profile: %s", c.name, basis)
		}
	}
}

// A bwrap or lima box claims proc.syscalls only on calls its listener
// SAW: a canary denied ahead of the policy (Outer) and a filter count are
// what a planted trampoline answering every canary itself shows too
// (secreview-3 C1), and no outer filter is expected there. Docker keeps
// the outer path: its own profile answers first.
func TestSyscallBwrapAndLimaRefuseAClaimTheListenerNeverSaw(t *testing.T) {
	p := &SyscallPolicy{Preset: SysPresetSecure}
	sup := sysSupport{Seccomp: true, Notify: true, Continue: true, Arch: "x86_64"}
	rep := sysCanaryCheck{Name: "io_uring_setup", Want: linuxENOSYS, Got: linuxENOSYS, Baseline: linuxEFAULT, Reported: true, OK: true}
	outer := sysCanaryCheck{Name: "io_uring_setup", Want: linuxENOSYS, Got: linuxEPERM, Baseline: linuxEPERM, Outer: true, OK: true}
	ruleRep := sysCanaryCheck{Name: "unshare", Flag: "CLONE_NEWUSER", Want: linuxEPERM, Got: linuxEPERM, Baseline: 0, Reported: true, OK: true}
	ruleOuter := sysCanaryCheck{Name: "unshare", Flag: "CLONE_NEWUSER", Want: linuxEPERM, Got: linuxEPERM, Baseline: linuxEPERM, Outer: true, OK: true}
	inst := sysCanaryCheck{Name: "Seccomp_filters", Installed: true, Got: 3, Baseline: 2, OK: true}
	for _, k := range []Kind{KindBwrap, KindLima} {
		for _, c := range []struct {
			name  string
			chks  []sysCanaryCheck
			claim bool
		}{
			{"reported", []sysCanaryCheck{rep, ruleRep, inst}, true},
			{"outer then reported", []sysCanaryCheck{outer, rep, ruleRep, inst}, true},
			{"outer and the count: nothing reported", []sysCanaryCheck{outer, inst}, false},
			{"the rule unreported", []sysCanaryCheck{rep, ruleOuter, inst}, false},
		} {
			basis, why := sysJudge(k, p, boxSyscallsResult{Support: sup, Trampoline: sysTrampNonDumpable, Canaries: c.chks})
			if (basis != "") != c.claim {
				t.Errorf("%s %s: basis %q why %q", k, c.name, basis, why)
			}
		}
	}
	if basis, why := sysJudge(KindDocker, p, boxSyscallsResult{Support: sup, Trampoline: sysTrampNonDumpable, Canaries: []sysCanaryCheck{outer, ruleOuter, inst}}); basis == "" {
		t.Errorf("docker: outer denials and the count no longer claim: %s", why)
	}
}

// The claim rests on the trampoline's window too (secreview-4 M8): a
// trampoline born dumpable is one a box process may attach to between
// its execve and its filter's install, so with Yama ptrace_scope 0 (or no
// Yama, or one not read) the box does not claim proc.syscalls, whatever
// the policy says of ptrace (a /proc/<pid>/mem write is open and write).
// Born non-dumpable, or Yama 1..3: the claim stands, and its basis says
// which.
func TestSyscallClaimRestsOnTheTrampolineBeingUnattachable(t *testing.T) {
	p := &SyscallPolicy{Preset: SysPresetSecure}
	rep := sysCanaryCheck{Name: "io_uring_setup", Want: linuxENOSYS, Got: linuxENOSYS, Baseline: linuxEFAULT, Reported: true, OK: true}
	ruleRep := sysCanaryCheck{Name: "unshare", Flag: "CLONE_NEWUSER", Want: linuxEPERM, Got: linuxEPERM, Baseline: 0, Reported: true, OK: true}
	inst := sysCanaryCheck{Name: "Seccomp_filters", Installed: true, Got: 3, Baseline: 2, OK: true}
	for _, c := range []struct {
		tramp, yama string
		claim       bool
		says        string
	}{
		{sysTrampNonDumpable, "0", true, "non-dumpable"},
		{sysTrampNonDumpable, sysYamaAbsent, true, "non-dumpable"},
		{sysTrampDumpable, "1", true, "ptrace_scope 1"},
		{sysTrampDumpable, "3", true, "ptrace_scope 3"},
		{"", "2", true, "ptrace_scope 2"},
		{sysTrampDumpable, "0", false, "ptrace_scope is 0"},
		{sysTrampDumpable, sysYamaAbsent, false, "ptrace_scope is absent"},
		{sysTrampDumpable, "", false, "unread"},
		{"", "0", false, "not reported"},
	} {
		sup := sysSupport{Seccomp: true, Notify: true, Continue: true, Arch: "x86_64", Yama: c.yama}
		for _, k := range []Kind{KindBwrap, KindDocker} {
			basis, why := sysJudge(k, p, boxSyscallsResult{Support: sup, Trampoline: c.tramp, Canaries: []sysCanaryCheck{rep, ruleRep, inst}})
			if (basis != "") != c.claim || !strings.Contains(basis+why, c.says) {
				t.Errorf("%s trampoline %q yama %q: basis %q why %q", k, c.tramp, c.yama, basis, why)
			}
		}
	}
}
