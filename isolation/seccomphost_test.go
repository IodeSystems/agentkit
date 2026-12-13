//go:build linux

package isolation

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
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
