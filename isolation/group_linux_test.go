package isolation

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// sentSignal is one kill(2) a release asked for.
type sentSignal struct {
	pid int
	sig syscall.Signal
}

// recordKills routes every signal through killHook (still delivered) and
// returns what was sent so far. Other tests' boxes may signal meanwhile:
// assertions filter by pid.
func recordKills(t *testing.T) func() []sentSignal {
	t.Helper()
	var mu sync.Mutex
	var got []sentSignal
	f := func(pid int, sig syscall.Signal) error {
		mu.Lock()
		got = append(got, sentSignal{pid, sig})
		mu.Unlock()
		return syscall.Kill(pid, sig)
	}
	killHook.Store(&f)
	t.Cleanup(func() { killHook.Store(nil) })
	return func() []sentSignal {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

func signalled(sent []sentSignal, pid int) bool {
	return slices.ContainsFunc(sent, func(s sentSignal) bool { return s.pid == pid })
}

// startGroup starts argv as a group leader with stdin and stdout piped.
func startGroup(t *testing.T, argv ...string) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, in, bufio.NewReader(out)
}

func readPID(t *testing.T, r *bufio.Reader) int {
	t.Helper()
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("not a pid: %q", line)
	}
	return pid
}

// killLater SIGKILLs pid at cleanup if it is still the process started
// now (same start time), so a failing test leaks nothing and kills no
// stranger.
func killLater(t *testing.T, pid int) {
	st, ok := readStat(pid)
	if !ok {
		return
	}
	t.Cleanup(func() {
		if now, ok := readStat(pid); ok && now.start == st.start {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
}

func alive(pid int) bool {
	st, ok := readStat(pid)
	return ok && st.state != 'Z' && st.state != 'X'
}

func TestGroupSignalSafeOnlyWhileTheLeaderOrARecordedMemberHoldsTheID(t *testing.T) {
	for _, c := range []struct {
		reaped bool
		live   int
		want   bool
	}{
		{false, 0, true}, // the unreaped leader holds the id
		{false, 2, true},
		{true, 1, true},  // a recorded member holds it
		{true, 0, false}, // nothing holds it: the id may be anyone's
	} {
		if got := groupSignalSafe(c.reaped, c.live); got != c.want {
			t.Errorf("groupSignalSafe(reaped=%v, live=%d) = %v, want %v", c.reaped, c.live, got, c.want)
		}
	}
}

// aw4's bug: a one-shot released after the host's Wait signalled
// -(old leader pid) whatever it named by then. With no recorded member to
// hold the id, the release must send nothing to it at all.
func TestAOneShotReleasedAfterItsWaitSendsNoGroupSignal(t *testing.T) {
	needBwrap(t, NetNone)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	pid := one.Cmd.Process.Pid
	sent := recordKills(t)
	_, rep, err := one.Release()
	if err != nil {
		t.Fatalf("release: %v (%+v)", err, rep)
	}
	if signalled(sent(), -pid) {
		t.Errorf("the release signalled the reaped leader's group id %d: %v", pid, sent())
	}
	if !rep.Clean || len(rep.ProcessesLeft) != 0 {
		t.Errorf("report %+v", rep)
	}
}

// The reuse itself cannot be made on demand, so it is staged: a stranger
// leads a group whose id is the box's leader's pid, as a process that took
// the reaped leader's pid would. A release must neither signal it nor
// report it; the same stranger with the leader unreaped IS the box's
// group, which shows the stage would be caught. A recorded member of the
// box's own (in no group of the box's) keeps the release scanning /proc,
// so the pgid rule is what is judged, not the no-scan shortcut.
func TestAReapedLeadersReusedPidIsNeitherSignalledNorReported(t *testing.T) {
	for _, reaped := range []bool{true, false} {
		stranger, in, _ := startGroup(t, "sh", "-c", "read _")
		s := stranger.Process.Pid
		t.Cleanup(func() { in.Close(); _ = stranger.Process.Kill(); _ = stranger.Wait() })

		b := &prepared{scratch: filepath.Join(t.TempDir(), "box"), marks: newBoxMarks()}
		if err := os.Mkdir(b.scratch, 0o700); err != nil {
			t.Fatal(err)
		}
		b.marks.setLeader(&leader{pid: s, gone: reaped})
		if reaped {
			member, min, _ := startGroup(t, "sh", "-c", "read _")
			t.Cleanup(func() { min.Close(); _ = member.Process.Kill(); _ = member.Wait() })
			st, _ := readStat(member.Process.Pid)
			b.marks.recorded[st.pid] = recordedProc{start: st.start, own: true}
		}
		sent := recordKills(t)
		_, rep, _ := b.release(true)
		isLeft := slices.ContainsFunc(rep.ProcessesLeft, func(p LeftProcess) bool { return p.PID == s })
		if reaped {
			if signalled(sent(), -s) || signalled(sent(), s) {
				t.Errorf("a reaped leader's reused pid %d was signalled: %v", s, sent())
			}
			if isLeft || rep.Killed != 1 || !rep.Clean { // the recorded member only
				t.Errorf("a reaped leader's reused pid was counted as the box's: %+v", rep)
			}
			if !alive(s) {
				t.Error("the stranger was killed")
			}
			continue
		}
		if !slices.Contains(sent(), sentSignal{-s, syscall.SIGKILL}) || rep.Killed != 1 || !rep.Clean {
			t.Errorf("an unreaped leader's group was not killed: %v, %+v", sent(), rep)
		}
	}
}

// The positive case: members found while the leader lived (one still in
// its group, one setsid'd out of it) outlive the leader's reap. They are
// the box's by record, and the release kills each by pid, never by the
// group id.
func TestAMemberRecordedBeforeTheLeadersReapIsStillKilledAfterIt(t *testing.T) {
	cmd, in, out := startGroup(t, "sh", "-c",
		`sleep 600 </dev/null >/dev/null 2>&1 & echo $!; setsid sleep 600 </dev/null >/dev/null 2>&1 & echo $!; read _`)
	l := cmd.Process.Pid
	inGroup, setsid := readPID(t, out), readPID(t, out)
	killLater(t, inGroup)
	killLater(t, setsid)

	b := &prepared{scratch: filepath.Join(t.TempDir(), "box"), marks: newBoxMarks()}
	if err := os.Mkdir(b.scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	lead := ownedLeader(l)
	b.marks.setLeader(lead)
	if m := b.marks.members(); !slices.Contains(m, inGroup) || !slices.Contains(m, setsid) {
		t.Fatalf("members %v lack %d or %d", m, inGroup, setsid)
	}
	in.Close()
	_ = lead.reap(nil, cmd.Wait)
	if !alive(inGroup) || !alive(setsid) {
		t.Fatal("the members did not outlive the leader")
	}

	sent := recordKills(t)
	_, rep, err := b.release(true)
	if err != nil {
		t.Fatalf("release: %v (%+v)", err, rep)
	}
	for _, s := range sent() {
		if s.pid == -l && s.sig != 0 {
			t.Errorf("the reaped leader's group id was signalled: %v", sent())
		}
	}
	for _, pid := range []int{inGroup, setsid} {
		if !slices.Contains(sent(), sentSignal{pid, syscall.SIGKILL}) {
			t.Errorf("recorded member %d was not killed by pid: %v", pid, sent())
		}
		if alive(pid) {
			t.Errorf("recorded member %d outlived the release", pid)
		}
	}
	if !rep.Clean || rep.Killed != 2 { // the two members; the leader is gone
		t.Errorf("report %+v", rep)
	}
}

// leader.reap is what lets localexec kill a foreground exec's group at its
// exit and nothing after: the at-exit kill lands while the zombie holds
// the id, and once reap returns no group signal is sent.
func TestReapKillsTheGroupAtTheExitAndNeverAfter(t *testing.T) {
	cmd, in, out := startGroup(t, "sh", "-c", `sleep 600 </dev/null >/dev/null 2>&1 & echo $!; read _`)
	child := readPID(t, out)
	killLater(t, child)
	lead := ownedLeader(cmd.Process.Pid)
	sent := recordKills(t)
	in.Close()
	_ = lead.reap(func() syscall.Signal { return syscall.SIGKILL }, cmd.Wait)
	if !slices.Contains(sent(), sentSignal{-cmd.Process.Pid, syscall.SIGKILL}) {
		t.Errorf("no at-exit group kill: %v", sent())
	}
	if !diesWithin(t, child, emptyWait) {
		t.Error("the group's member outlived the at-exit kill")
	}
	before := len(sent())
	if ok, err := lead.signalGroup(syscall.SIGKILL); ok || err != nil || len(sent()) != before {
		t.Errorf("a group signal after the reap: sent=%v err=%v %v", ok, err, sent()[before:])
	}
}
