//go:build linux

package isolation

// secreview-4 H5, H6, M8 in a real box: an approval's Until takes back an
// argument-rule loosening and a switch to observe; it survives a
// keep-boxes handover; the trampoline is born non-dumpable.

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// untilAuthorizer allows every op; an OpSyscallsLoosen until at().
func untilAuthorizer(at func() time.Time) Authorizer {
	return func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == OpSyscallsLoosen {
			return Decision{Verdict: Allow, Until: at()}, nil
		}
		return Decision{Verdict: Allow}, nil
	}
}

// H5: the Until compared base verdicts by name, so a time-boxed approval
// of unshare(CLONE_NEWUSER) (an argument rule) or of observe held for
// the box's life. At its time, the rule's deny is back and so is enforce,
// and the box's filter is no looser than before the approval anywhere.
func TestSyscallUntilTakesBackARuleAndObserveAtItsTime(t *testing.T) {
	needSeccomp(t)
	clk := newFakeClock()
	h, evs := newTestHost(t, LocalHostConfig{Authorizer: untilAuthorizer(func() time.Time { return clk.Now().Add(time.Hour) })})
	h.clk = clk
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	lb := h.box(b.ID())
	holder := WithIdentity(t.Context(), me)
	newUser := func() string {
		return strings.TrimSpace(runIn(t, b, `unshare -U true 2>/dev/null && echo NEWUSER-OK || echo NEWUSER-DENIED`))
	}
	before := mustResolve(t, lb.sys.Load().policy)
	rule := SyscallUpdate{Layers: []SyscallLayer{{Reason: "podman for an hour", Override: SyscallSet{Rules: []SyscallRule{allowUnshareNewUser}}}}}
	if err := h.UpdateSyscalls(holder, b.ID(), rule); err != nil {
		t.Fatalf("the approved rule: %v", err)
	}
	if got := newUser(); got != "NEWUSER-OK" {
		t.Fatalf("during the approval: %q", got)
	}
	clk.advance(2 * time.Hour)
	if ev := evs.waitFor(t, "box.syscalls-expired", b.ID()); ev.Denied != "" || ev.Access.Target != "unshare" {
		t.Fatalf("the expiry: %+v %+v", ev, ev.Access)
	}
	if got := newUser(); got != "NEWUSER-DENIED" {
		t.Fatalf("unshare(CLONE_NEWUSER) after the approval's Until: %q", got)
	}
	after := mustResolve(t, lb.sys.Load().policy)
	for n, dir := range syscallChanges(before, after) {
		if dir == dirLoosen {
			t.Errorf("after the expiry the filter is looser than before the approval at %s", n)
		}
	}
	// Observe, approved for an hour: enforce again at its time. A box that
	// claims proc.syscalls refuses observe (it would lose the claim), so
	// this one stands for a box that does not claim it (a host whose
	// trampolines have no basis, say).
	lb.mu.Lock()
	lb.pv = withSysClaim(lb.pv, "")
	lb.mu.Unlock()
	if err := h.UpdateSyscalls(holder, b.ID(), SyscallUpdate{Mode: SysObserve}); err != nil {
		t.Fatalf("the approved observe: %v", err)
	}
	if got := canaryIn(t, b, "io_uring_setup"); got == strconv.Itoa(linuxENOSYS) {
		t.Fatalf("observe denied io_uring_setup: %s", got)
	}
	clk.advance(2 * time.Hour)
	if got := canaryIn(t, b, "io_uring_setup"); got != strconv.Itoa(linuxENOSYS) {
		t.Fatalf("io_uring_setup after the observe approval's Until: errno %s (want ENOSYS: enforce again)", got)
	}
	if m := lb.sys.Load().policy.mode(); m != SysEnforce {
		t.Fatalf("the host's record says %s after the expiry", m)
	}
	if n := len(lb.sys.Load().expiries); n != 0 {
		t.Fatalf("%d approval ends left after both expired", n)
	}
}

// H6: the Until was a timer in the process that approved it, and the
// handover carried nothing of it: in the successor the approval held for
// the box's life. Now the handover carries it, and the successor ends it
// at an exec after its time (a fake clock: no timer of the successor's
// is on it) and, overdue, at once by its own timer.
func TestSyscallUntilSurvivesAKeepBoxesHandover(t *testing.T) {
	needSeccomp(t)
	for _, overdue := range []bool{false, true} {
		t.Run(map[bool]string{false: "at-an-exec", true: "overdue-at-adopt"}[overdue], func(t *testing.T) {
			clk := newFakeClock()
			// A year past the real clock: the successor's timers (on the
			// real clock until h2.clk is set) never fire on their own, so
			// at-an-exec measures the exec's check, whatever the time of day.
			clk.now = time.Now().Add(365 * 24 * time.Hour)
			az := untilAuthorizer(func() time.Time { return clk.Now().Add(time.Hour) })
			evs := newHostEvents()
			cfg := LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Orphan: time.Hour, ScratchDir: t.TempDir(), Authorizer: az}
			needBwrap(t, NetEgress)
			h, err := NewLocalHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			h.clk = clk
			l := serveHostLink(t, h)
			rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
			b, _, err := rh.Acquire(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
			if err != nil {
				t.Fatal(err)
			}
			id := b.ID()
			u := SyscallUpdate{Layers: []SyscallLayer{{Reason: "approved for an hour", Override: SyscallSet{Allow: []string{"io_uring_setup"}}}}}
			if err := h.UpdateSyscalls(WithIdentity(t.Context(), me), id, u); err != nil {
				t.Fatalf("update: %v", err)
			}
			if got := canaryIn(t, b, "io_uring_setup"); got == strconv.Itoa(linuxENOSYS) {
				t.Fatalf("approved, io_uring_setup is still denied")
			}
			ho := handOver(t, h, l)
			if len(ho.Boxes) != 1 || len(ho.Boxes[0].SysExpiries) != 1 || !ho.Boxes[0].SysExpiriesCarried {
				t.Fatalf("the handover carries no approval end: %+v", ho.Boxes)
			}
			if overdue {
				// The successor comes up after the Until (real time: its
				// own clock).
				ho.Boxes[0].SysExpiries[0].Until = time.Now().Add(-time.Second)
			}
			h2 := adoptHere(t, h, ho, cfg)
			if overdue {
				if ev := evs.waitFor(t, "box.syscalls-expired", id); ev.Denied != "" {
					t.Fatalf("the overdue expiry: %s", ev.Denied)
				}
			} else {
				if n := len(h2.box(id).sys.Load().expiries); n != 1 {
					t.Fatalf("the successor records %d approval ends, want 1", n)
				}
				h2.clk = clk
				clk.advance(2 * time.Hour)
			}
			l2 := serveHostLink(t, h2)
			rh2 := remoteHost(t, l2, RemoteHostOptions{As: "session-a"})
			b2, err := rh2.Open(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if got := canaryIn(t, b2, "io_uring_setup"); got != strconv.Itoa(linuxENOSYS) {
				t.Fatalf("after the handover and the Until: io_uring_setup errno %s (want ENOSYS)", got)
			}
			_, _ = rh2.Release(t.Context(), id, ReleaseOptions{Discard: true})
		})
	}
}

// sysDumpableArg: print this process's PR_GET_DUMPABLE and exit.
const sysDumpableArg = "seccomp-dumpable"

func init() {
	if len(os.Args) == 2 && os.Args[1] == sysDumpableArg {
		d, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
		os.Stdout.WriteString(strconv.Itoa(int(d)) + "\n")
		os.Exit(0)
	}
}

// M8: the trampoline was exec'd from a readable file, so it was dumpable
// from its execve to its filter's install: with Yama ptrace_scope 0 a box
// process could attach to it and skip the install while the box claimed
// proc.syscalls. A process exec'd from the execute-only copy is born
// non-dumpable (here, outside a box: an LSM may refuse a memfd's exec in
// one, and then the agent falls back, measured).
func TestSyscallExecOnlyCopyIsBornNonDumpable(t *testing.T) {
	if b, _ := os.ReadFile("/proc/sys/fs/suid_dumpable"); strings.TrimSpace(string(b)) == "1" {
		t.Skip("fs.suid_dumpable is 1: an unreadable executable's process stays dumpable here")
	}
	self, err := sysOpenSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	born := func(f *os.File) string {
		t.Helper()
		c := exec.Command("/proc/self/fd/3", sysDumpableArg)
		c.ExtraFiles = []*os.File{f}
		out, err := c.Output()
		if err != nil {
			t.Fatalf("exec: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := born(self); got != "1" {
		t.Fatalf("from the readable executable: dumpable %s, want 1 (the control)", got)
	}
	f, err := sysExecOnly(self)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := born(f); got == "1" {
		t.Fatalf("exec'd from the execute-only copy, the process is dumpable")
	}
	if _, err := os.Open("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))); err == nil {
		t.Fatal("the execute-only copy opens for reading")
	}
}

// In a box, the claim names the trampoline's window, and it is the one
// the trampolines measured: non-dumpable, or dumpable with Yama 1..3.
func TestSyscallClaimNamesTheTrampolinesWindow(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	info, _ := b.Info(t.Context())
	basis := info.Provided.Basis[GProcSyscalls]
	var res boxSyscallsResult
	lb := h.box(b.ID())
	pol := lb.sys.Load().policy
	if err := lb.scope.Peer().Call(t.Context(), "box.syscalls", boxSyscallsParams{Policy: &pol}, &res); err != nil {
		t.Fatal(err)
	}
	want, ok := sysTrampolineBasis(res.Trampoline, res.Support.Yama)
	if res.Trampoline == "" || (ok && !strings.Contains(basis, want)) || (!ok && basis != "") {
		t.Fatalf("trampoline %q yama %q: basis %q", res.Trampoline, res.Support.Yama, basis)
	}
	t.Logf("trampoline %s, yama %s", res.Trampoline, res.Support.Yama)
}
