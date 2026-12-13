//go:build linux

package isolation

// Regressions for secreview-3's seccomp findings: the trampoline swap
// (C1), the unfiltered MCP server (C2), the handover's policy (M1), the
// update's read-modify-write (M5); and observe's would-be errno.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// evilTrampoline is what a filtered exec planted at the agent's path in
// the review: it answers 'N' (no listener) and execs the command with no
// filter; as a canary it prints whatever claims the filter works.
const evilTrampoline = `#!/bin/sh
if [ "$1" = seccomp-exec ]; then
  shift; bin=$1; shift; shift; shift
  dd bs=65536 count=1 <&3 >/dev/null 2>&1; printf N >&3; exec 3>&-
  exec "$bin" "$@"
fi
echo 1
`

// C1: the agent's path is the box's to rename and replace, so a
// trampoline (or a canary) exec'd by path was the box's choice of code.
// It runs from the descriptor the agent opened at its start.
func TestSyscallTrampolineIsTheAgentsBinaryEvenWithItsPathReplaced(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetSecure})
	evil := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(evil, []byte(evilTrampoline), 0o755); err != nil {
		t.Fatal(err)
	}
	te.e.sys.self = evil // what the agent's path now holds
	out, st := te.run(t, ExecSpec{Argv: []string{"sh", "-c", "grep Seccomp: /proc/self/status; unshare -U true 2>/dev/null && echo UNSHARE-OK || echo UNSHARE-DENIED"}})
	if st.Bootstrap || !strings.Contains(out, "Seccomp:\t2") || !strings.Contains(out, "UNSHARE-DENIED") {
		t.Fatalf("an exec with the agent's path replaced did not run under its filter: %q %+v", out, st)
	}
	chks := te.e.sys.canary(context.Background(), te.e, te.e.sys.box)
	reported := false
	for _, c := range chks {
		if !c.OK {
			t.Fatalf("the canary with the agent's path replaced: %+v", chks)
		}
		reported = reported || c.Reported
	}
	if !reported {
		t.Fatalf("no canary call reached the listener: %+v", chks)
	}
}

// C1: a trampoline that hands no listener over for a program that traps
// to one is not the agent's: the exec is refused, never run unfiltered.
func TestSyscallTrampolineAnsweringNoListenerForANotifyFilterIsRefused(t *testing.T) {
	link, child, err := sysSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.Write([]byte{'N'}); err != nil {
		t.Fatal(err)
	}
	x := &sysAgentExec{c: &sysCompiled{notify: true}, link: link, child: child, stopW: -1, ended: make(chan struct{})}
	if err := x.started(); err == nil {
		t.Fatal("an 'N' answer was taken for a filter that needs a listener")
	}
	// Without user notification 'N' is the real trampoline's answer.
	link, child, err = sysSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.Write([]byte{'N'}); err != nil {
		t.Fatal(err)
	}
	x = &sysAgentExec{c: &sysCompiled{notify: false}, link: link, child: child, stopW: -1, ended: make(chan struct{})}
	if err := x.started(); err != nil {
		t.Fatalf("the RET_ERRNO fallback's 'N' was refused: %v", err)
	}
}

// agentSwapScript tries every way to change what the box's agent path
// names; each success prints a marker.
func agentSwapScript(dir, agent string) string {
	return `d=` + dir + `; a=` + agent + `
mv "$d" "$d.moved" 2>/dev/null && echo MOVED-DIR
mv "$a" "$d/x" 2>/dev/null && echo MOVED-AGENT
rm -f "$a" 2>/dev/null && [ ! -e "$a" ] && echo REMOVED
( : >"$a" ) 2>/dev/null && echo WROTE
[ -s "$a" ] && echo PRESENT`
}

func checkAgentSwap(t *testing.T, out string) {
	t.Helper()
	for _, m := range []string{"MOVED-DIR", "MOVED-AGENT", "REMOVED", "WROTE"} {
		if strings.Contains(out, m) {
			t.Fatalf("the box changed its agent's path (%s): %q", m, out)
		}
	}
	if !strings.Contains(out, "PRESENT") {
		t.Fatalf("the agent is gone from its path: %q", out)
	}
}

// C1: /run/isolation is the box's /run tmpfs's: a box renamed it aside
// and planted its own agent. It is a mount of its own now, the agent a
// read-only bind on it.
func TestBwrapBoxCannotRenameOrReplaceItsAgent(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	checkAgentSwap(t, runIn(t, b, agentSwapScript(filepath.Dir(agentInBox), agentInBox)))
}

// C1, docker: uid 0 on a writable root renamed /.isolation (a plain
// directory holding the agent's bind) with no capability at all.
func TestDockerBoxCannotRenameOrReplaceItsAgent(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	b := acquireDocker(t, h, dockerSpec(NetNone))
	checkAgentSwap(t, runIn(t, b, agentSwapScript(dockerAgentDir, dockerAgentInBox)))
}

// C2: a box's stdio MCP server was started around the trampoline, so it
// ran unfiltered in a box claiming proc.syscalls.
func TestSyscallBoxMCPServerRunsUnderTheBoxsFilter(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	if err := b.SetMCPServers(t.Context(), []MCPServer{{Name: "probe", Command: []string{"sh", "-c", "grep Seccomp: /proc/self/status; unshare -U true 2>/dev/null && echo UNSHARE-OK || echo UNSHARE-DENIED; cat"}}}); err != nil {
		t.Fatal(err)
	}
	m, err := b.MCP(t.Context(), "probe")
	if err != nil {
		t.Fatal(err)
	}
	var rd *bufio.Reader
	if m.Stdio != nil {
		defer m.Stdio.Close()
		rd = bufio.NewReader(m.Stdio)
	} else {
		c, err := m.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		rd = bufio.NewReader(c)
	}
	var lines []string
	for range 2 {
		l, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("the server's output: %q %v", lines, err)
		}
		lines = append(lines, strings.TrimSpace(l))
	}
	if lines[0] != "Seccomp:\t2" || lines[1] != "UNSHARE-DENIED" {
		t.Fatalf("a box's MCP server ran outside its filter: %q", lines)
	}
}

// canaryIn is the errno call name returns in b (1 = EPERM).
func canaryIn(t *testing.T, b Box, name string) string {
	t.Helper()
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{agentInBox, sysCanaryArg, nrHere(t, name), "0"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	return strings.TrimSpace(out.String())
}

// M1: the successor rebuilt the box's policy from its Spec, so the
// owner's tightening before the handover was dropped by the holder's
// next update, which the successor made on the Spec's policy.
func TestSyscallHandoverCarriesTheLivePolicyNotTheSpecs(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	owner := WithIdentity(t.Context(), Identity{ID: "owner", Owner: true})
	holder := WithIdentity(t.Context(), me)
	if err := h.UpdateSyscalls(owner, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "owner: no uname", Add: SyscallSet{Deny: []string{"uname"}}}}}); err != nil {
		t.Fatal(err)
	}
	lb := h.box(b.ID())
	raw, err := json.Marshal(BoxHandover{ID: lb.id, Spec: lb.spec, Syscalls: carrySys(lb)})
	if err != nil {
		t.Fatal(err)
	}
	var bh BoxHandover
	if err := json.Unmarshal(raw, &bh); err != nil {
		t.Fatal(err)
	}
	adoptSys(lb, bh) // what the successor does
	if err := h.UpdateSyscalls(holder, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "holder", Add: SyscallSet{Deny: []string{"getppid"}}}}}); err != nil {
		t.Fatalf("holder: %v", err)
	}
	if got := canaryIn(t, b, "uname"); got != strconv.Itoa(linuxEPERM) {
		t.Fatalf("after the handover the owner's deny of uname is gone: errno %s", got)
	}
	// A handover that carried no policy for a box whose Spec has one: the
	// successor does not know what the box runs, and refuses an update.
	adoptSys(lb, BoxHandover{ID: lb.id, Spec: lb.spec})
	if err := h.UpdateSyscalls(holder, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "holder 2", Add: SyscallSet{Deny: []string{"getpid"}}}}}); err == nil {
		t.Fatal("an update was made on the Spec's policy of a box handed over without its live one")
	}
}

// M1: a failed update of a box with no filter sent box.syscalls with no
// policy as its undo, which turns the agent's filter off.
func TestSyscallAFailedFirstUpdateNeverTurnsTheFilterOff(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	id := b.ID()
	fail := func(box string) error {
		if box == id {
			return errors.New("injected: the update failed after the agent took it")
		}
		return nil
	}
	sysMeasureHook.Store(&fail)
	t.Cleanup(func() { sysMeasureHook.Store(nil) })
	owner := WithIdentity(t.Context(), Identity{ID: "owner", Owner: true})
	if err := h.UpdateSyscalls(owner, id, SyscallUpdate{Layers: []SyscallLayer{{Reason: "no getppid", Add: SyscallSet{Deny: []string{"getppid"}}}}}); err == nil {
		t.Fatal("the injected failure did not fail the update")
	}
	sysMeasureHook.Store(nil)
	if got := canaryIn(t, b, "getppid"); got != strconv.Itoa(linuxEPERM) {
		t.Fatalf("the failed update's undo turned the box's filter off: getppid errno %s", got)
	}
	if lb := h.box(id); lb.sys.Load() == nil {
		t.Fatal("the host's record says no filter while the agent runs one")
	}
}

// M5: two updates that read the same policy each stored their own
// layers on it, and the first's tightening was lost.
func TestSyscallConcurrentTighteningsAreBothKept(t *testing.T) {
	needSeccomp(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Syscalls: &SyscallPolicy{Preset: SysPresetSecure}})
	holder := WithIdentity(t.Context(), me)
	names := []string{"getppid", "uname"}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = h.UpdateSyscalls(holder, b.ID(), SyscallUpdate{Layers: []SyscallLayer{{Reason: "no " + n, Add: SyscallSet{Deny: []string{n}}}}})
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("update %s: %v", names[i], err)
		}
	}
	for _, n := range names {
		if got := canaryIn(t, b, n); got != strconv.Itoa(linuxEPERM) {
			t.Fatalf("two concurrent tightenings: %s's deny was lost (errno %s)", n, got)
		}
	}
	hs := h.box(b.ID()).sys.Load()
	hs.mu.Lock()
	layers := len(hs.policy.Layers)
	hs.mu.Unlock()
	if layers != 2 {
		t.Fatalf("the host's record has %d layers after two updates", layers)
	}
}

// An observe run's Errno is 0 (the call ran): WouldErrno says what
// enforce returns, which is what decides whether a caller falls back.
func TestSyscallObserveSaysTheErrnoEnforceWouldReturn(t *testing.T) {
	te := newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetSecure, Mode: SysObserve})
	want := map[string]int{"io_uring_setup": linuxENOSYS, "unshare": linuxEPERM}
	var seen []SyscallEvent
	for name, a0 := range map[string]uint64{"io_uring_setup": 0, "unshare": cloneNewUser} {
		_, st := te.run(t, ExecSpec{Argv: canaryArgv(t, name, a0)})
		found := false
		for _, e := range st.Syscalls {
			if e.Syscall == name {
				found = true
				seen = append(seen, e) // the runtime's own (clone3) left out
				if e.Errno != 0 || e.WouldErrno != want[name] {
					t.Fatalf("%s under observe: errno %d would %d, want 0 and %d", name, e.Errno, e.WouldErrno, want[name])
				}
			}
		}
		if !found {
			t.Fatalf("%s under observe: not reported: %+v", name, st.Syscalls)
		}
	}
	pr, err := ProposeSyscalls(SyscallPolicy{Preset: SysPresetSecure}, SyscallPolicy{Preset: SysPresetSecure, Mode: SysObserve}, sysArchOf(goarchHere()), [][]SyscallEvent{seen})
	if err != nil {
		t.Fatal(err)
	}
	if pr.Layer == nil || !strings.Contains(pr.Layer.Reason, "io_uring_setup x1 (enforce: ENOSYS)") {
		t.Fatalf("the proposal does not say what enforce returned: %+v", pr.Layer)
	}
	// Enforce fills it too, equal to Errno.
	te = newSysTestEngine(t, &SyscallPolicy{Preset: SysPresetSecure})
	_, st := te.run(t, ExecSpec{Argv: canaryArgv(t, "io_uring_setup", 0)})
	for _, e := range st.Syscalls {
		if e.Syscall == "io_uring_setup" && (e.Errno != linuxENOSYS || e.WouldErrno != e.Errno) {
			t.Fatalf("enforce: errno %d would %d", e.Errno, e.WouldErrno)
		}
	}
}
