//go:build linux

package isolation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// seccompRepeatArg is a test mode of the test binary: make one call n
// times, print the errno of the last.
const seccompRepeatArg = "seccomp-repeat"

func init() {
	// Before TestMain: the test binary as a filtered process.
	if len(os.Args) == 4 && os.Args[1] == seccompRepeatArg {
		nr, _ := strconv.Atoi(os.Args[2])
		n, _ := strconv.Atoi(os.Args[3])
		var e syscall.Errno
		for i := 0; i < n; i++ {
			_, _, e = syscall.RawSyscall6(uintptr(nr), 0, 0, 0, 0, 0, 0)
		}
		fmt.Println(int(e))
		os.Exit(0)
	}
}

// sysTestEngine is an exec engine with a filter agent, its events kept.
type sysTestEngine struct {
	e  *execEngine
	mu sync.Mutex
	ev []Event
}

func newSysTestEngine(t *testing.T, p *SyscallPolicy) *sysTestEngine {
	t.Helper()
	a := newSysAgent()
	if !a.sup.Seccomp {
		t.Skip("no seccomp here: " + a.sup.Why)
	}
	if p != nil && p.mode() == SysObserve && !a.sup.observable() {
		t.Skip("no user notification with continue here: " + a.sup.detail())
	}
	te := &sysTestEngine{}
	te.e = newExecEngine([]string{"PATH=" + os.Getenv("PATH")}, "/", nil)
	var seq int64
	te.e.recordEv = func(ev Event) Event {
		te.mu.Lock()
		defer te.mu.Unlock()
		seq++
		ev.Seq = seq
		te.ev = append(te.ev, ev)
		return ev
	}
	te.e.sys = a
	if _, err := a.set(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { te.e.killAll(); a.close() })
	return te
}

func (te *sysTestEngine) events() []Event {
	te.mu.Lock()
	defer te.mu.Unlock()
	return append([]Event(nil), te.ev...)
}

// run execs argv to its end: its output, its status.
func (te *sysTestEngine) run(t *testing.T, spec ExecSpec) (string, ExitStatus) {
	t.Helper()
	var out syncBuffer
	spec.Stdout, spec.Stderr = &out, &out
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, err := te.e.Exec(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String()), st
}

func self(t *testing.T) string {
	t.Helper()
	s, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// canary is argv for the test binary making call name once with arg0.
func canaryArgv(t *testing.T, name string, a0 uint64) []string {
	return []string{self(t), sysCanaryArg, strconv.Itoa(int(nrOf(t, sysArchOf(goarchHere()), name))), strconv.FormatUint(a0, 10)}
}

// unfiltered is what the call returns with no filter.
func unfiltered(t *testing.T, argv []string) int {
	t.Helper()
	out, err := exec.Command(argv[0], argv[1:]...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return atoiOr(strings.TrimSpace(string(out)), -2)
}

func TestSyscallEnforceReturnsThePolicysErrnoAndRecordsBeforeWait(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetBalanced})
	argv := canaryArgv(t, "io_uring_setup", 0)
	out, st := te.run(t, ExecSpec{Argv: argv})
	if out != strconv.Itoa(linuxENOSYS) {
		t.Fatalf("io_uring_setup under balanced returned %q, want ENOSYS (%d); status %+v", out, linuxENOSYS, st)
	}
	if len(st.Syscalls) != 1 {
		t.Fatalf("ExitStatus.Syscalls = %+v, want the one denial", st.Syscalls)
	}
	e := st.Syscalls[0]
	if e.Syscall != "io_uring_setup" || e.Errno != linuxENOSYS || e.Action != SysENOSYS || e.Argv0 != argv[0] || e.PID <= 0 ||
		e.Exec == "" || e.Count != 1 || e.First.IsZero() || e.Last.IsZero() || e.Layer != "preset balanced" || e.Mode != SysEnforce {
		t.Fatalf("the event lacks a field: %+v", e)
	}
	// Recorded before Wait returned (no waiting here).
	evs := te.events()
	if len(evs) != 1 || evs[0].Kind != "sys.denied" || evs[0].Syscall == nil || evs[0].Syscall.Syscall != "io_uring_setup" || e.RecordSeq != evs[0].Seq {
		t.Fatalf("the record at Wait: %+v", evs)
	}
}

func TestSyscallDenialsAreDeduplicatedWithACount(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetBalanced})
	nr := nrOf(t, sysArchOf(goarchHere()), "io_uring_setup")
	out, st := te.run(t, ExecSpec{Argv: []string{self(t), seccompRepeatArg, strconv.Itoa(int(nr)), "5"}})
	if out != strconv.Itoa(linuxENOSYS) || len(st.Syscalls) != 1 || st.Syscalls[0].Count != 5 {
		t.Fatalf("five denials: out %q, events %+v", out, st.Syscalls)
	}
	if evs := te.events(); len(evs) != 1 {
		t.Fatalf("five denials recorded as %d events", len(evs))
	}
}

func TestSyscallObserveNeverFailsACall(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetParanoid, Mode: SysObserve})
	for _, name := range []string{"io_uring_setup", "kexec_load", "bpf"} {
		argv := canaryArgv(t, name, 0)
		want := unfiltered(t, argv)
		out, st := te.run(t, ExecSpec{Argv: argv})
		if out != strconv.Itoa(want) {
			t.Fatalf("%s under observe returned %q, unfiltered %d: observe failed a call", name, out, want)
		}
		found := false
		for _, e := range st.Syscalls {
			if e.Syscall == name {
				found = e.Errno == 0 && e.Mode == SysObserve
			}
		}
		if !found {
			t.Fatalf("%s under observe: not reported as would-deny: %+v", name, st.Syscalls)
		}
	}
	for _, ev := range te.events() {
		if ev.Kind != "sys.would-deny" {
			t.Fatalf("observe recorded %s", ev.Kind)
		}
	}
}

func TestSyscallSecureDeniesUnshareNewUserAndNamesTheFlag(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetSecure})
	out, st := te.run(t, ExecSpec{Argv: canaryArgv(t, "unshare", cloneNewUser)})
	if out != strconv.Itoa(linuxEPERM) {
		t.Fatalf("unshare(CLONE_NEWUSER) under secure returned %q", out)
	}
	if !hasDenial(st.Syscalls, "unshare(CLONE_NEWUSER)") {
		t.Fatalf("the denial does not name the flag: %+v", st.Syscalls)
	}
	// Without the flag it runs (unshare(0) is a no-op). (clone3 may be
	// reported: a Go runtime that tries it gets ENOSYS and falls back.)
	if out, st := te.run(t, ExecSpec{Argv: canaryArgv(t, "unshare", 0)}); out != "0" || hasDenial(st.Syscalls, "unshare") {
		t.Fatalf("unshare(0) under secure: %q %+v", out, st.Syscalls)
	}
}

func TestSyscallParanoidRunsAGoProgramAndDeniesTheRest(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetParanoid})
	if out, st := te.run(t, ExecSpec{Argv: canaryArgv(t, "getpid", 0)}); out != "0" || st.Code != 0 {
		t.Fatalf("a Go program under paranoid: %q %+v", out, st)
	}
	if out, _ := te.run(t, ExecSpec{Argv: canaryArgv(t, "kcmp", 0)}); out != strconv.Itoa(linuxENOSYS) {
		t.Fatalf("kcmp (not on the allowlist) under paranoid returned %q, want ENOSYS", out)
	}
}

func TestSyscallExecLayersMayOnlyTighten(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetBalanced})
	tight := []SyscallLayer{{Reason: "this exec has no business with the clock", Add: SyscallSet{Deny: []string{"getppid"}, Errno: linuxEACCES}}}
	if out, st := te.run(t, ExecSpec{Argv: canaryArgv(t, "getppid", 0), Syscalls: tight}); out != strconv.Itoa(linuxEACCES) || len(st.Syscalls) != 1 || st.Syscalls[0].Layer != "layer 0" {
		t.Fatalf("a tightening layer: %q %+v", out, st.Syscalls)
	}
	loose := []SyscallLayer{{Reason: "please", Override: SyscallSet{Allow: []string{"io_uring_setup"}}}}
	if _, err := te.e.Exec(context.Background(), ExecSpec{Argv: canaryArgv(t, "io_uring_setup", 0), Syscalls: loose}); !errors.Is(err, ErrDenied) {
		t.Fatalf("an exec loosened its box's filter: %v", err)
	}
	// The box's policy stays for the next exec.
	if out, _ := te.run(t, ExecSpec{Argv: canaryArgv(t, "getppid", 0)}); out != "0" {
		t.Fatalf("an exec's layer outlived it: %q", out)
	}
}

func TestSyscallBalancedKeepsDebuggersAndNodeWorking(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetBalanced})
	// PTRACE_TRACEME (0): a debugger's first call.
	if out, _ := te.run(t, ExecSpec{Argv: canaryArgv(t, "ptrace", 0)}); out != "0" {
		t.Fatalf("ptrace under balanced returned %q", out)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH")
	}
	out, st := te.run(t, ExecSpec{Argv: []string{node, "-e", "require('fs').promises.readFile('/proc/self/status').then(b => console.log('ok', b.length > 0))"}})
	if st.Code != 0 || out != "ok true" {
		t.Fatalf("node (libuv) under balanced: %d %q, denials %+v", st.Code, out, st.Syscalls)
	}
}

func TestSyscallParanoidRunsTheToolchains(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetParanoid})
	ran := 0
	for _, argv := range [][]string{{"git", "--version"}, {"python3", "-c", "import json,subprocess;print(subprocess.run(['true']).returncode)"}, {"node", "-e", "console.log(1)"}, {"gcc", "--version"}} {
		bin, err := exec.LookPath(argv[0])
		if err != nil {
			continue
		}
		argv[0] = bin
		ran++
		if out, st := te.run(t, ExecSpec{Argv: argv}); st.Code != 0 {
			t.Errorf("%v under paranoid: exit %d %q; denied %+v", argv, st.Code, out, st.Syscalls)
		}
	}
	if ran == 0 {
		t.Skip("none of git, python3, node, gcc is on PATH")
	}
}

func TestSyscallCanaryMeasuresTheFilter(t *testing.T) {
	te := newSysTestEngine(t, nil)
	for _, ps := range []string{SysPresetLoose, SysPresetBalanced, SysPresetSecure, SysPresetParanoid} {
		c, err := te.e.sys.set(&SyscallPolicy{Preset: ps})
		if err != nil {
			t.Fatal(err)
		}
		chks := te.e.sys.canary(context.Background(), te.e, c)
		if len(chks) == 0 {
			t.Fatalf("%s: no canary", ps)
		}
		for _, ck := range chks {
			if !ck.OK {
				t.Fatalf("%s: canary %+v failed", ps, ck)
			}
		}
		if ps == SysPresetSecure && len(chks) != 3 { // a call, the rule, the count
			t.Fatalf("secure: the CLONE_NEWUSER rule was not measured: %+v", chks)
		}
	}
	if evs := te.events(); len(evs) != 0 {
		t.Fatalf("the canary's denials reached the record: %+v", evs)
	}
}

func hasDenial(es []SyscallEvent, what string) bool {
	for _, e := range es {
		if e.What() == what {
			return true
		}
	}
	return false
}
