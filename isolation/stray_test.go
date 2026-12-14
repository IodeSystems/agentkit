package isolation

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// sentSignal is one kill(2) the code under test asked for.
type sentSignal struct {
	pid int
	sig syscall.Signal
}

// strayKills routes every signal through killHook (still delivered) and
// returns what was sent so far. The same seam as group_linux_test.go's
// recordKills, on every platform the stray code runs on.
func strayKills(t *testing.T) func() []sentSignal {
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

// inTime runs f and fails the test if it does not return within d.
func inTime(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: not within %v", what, d)
	}
}

// until polls cond (a ticker, not a sleep) and fails the test past d.
func until(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.Now().Add(d); !cond(); <-tick.C {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %v", what, d)
		}
	}
}

// keepExec runs script with KeepBackground and returns once its foreground
// is done. OutputGrace is negative (wait forever): an exit that waited on
// the strays' pipes would never return, and inTime fails instead.
func keepExec(t *testing.T, e *execEngine, dir, script string, extra ...func(*ExecSpec)) (*localProc, ExitStatus, string) {
	t.Helper()
	var out syncBuf
	spec := ExecSpec{Argv: []string{"sh", "-c", script}, Dir: dir, KeepBackground: true, OutputGrace: -1, Stdout: &out}
	for _, f := range extra {
		f(&spec)
	}
	p, err := e.Exec(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var st ExitStatus
	inTime(t, 10*time.Second, "the KeepBackground exec's Wait", func() { st, _ = p.Wait() })
	return p.(*localProc), st, out.String()
}

func strayJobs(t *testing.T, e *execEngine, from string) []JobInfo {
	t.Helper()
	js, err := e.Jobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []JobInfo
	for _, j := range js {
		if j.Kind == "stray" && j.From == from {
			out = append(out, j)
		}
	}
	return out
}

func strayAlive(pid int) bool {
	c, ok := procInfo(pid)
	return ok && !c.zombie
}

// groupSent reports a kill(-pgid) for any of pgids.
func groupSent(sent []sentSignal, pgids ...int) bool {
	return slices.ContainsFunc(sent, func(s sentSignal) bool { return s.pid < 0 && slices.Contains(pgids, -s.pid) })
}

// `server &` outlives its exec: the exec returns at once, the sleep is a
// stray job (listed, with its pid, its argv, the exec it came from), and
// Signal ends it by pid, never by group.
func TestKeepBackgroundAdoptsTheLeftoverAsAStrayJobThatSignalKillsByPid(t *testing.T) {
	sent := strayKills(t)
	e := engine()
	t.Cleanup(e.killAll)
	p, st, out := keepExec(t, e, "/", "sleep 600 & echo $!; echo started")
	if st.Code != 0 || !strings.Contains(out, "started") {
		t.Fatalf("%+v %q", st, out)
	}
	pid, _ := strconv.Atoi(strings.Fields(out)[0])
	js := strayJobs(t, e, p.ID())
	if len(js) != 1 {
		t.Fatalf("stray jobs %+v", js)
	}
	j := js[0]
	if !slices.Equal(j.PIDs, []int{pid}) || !slices.Equal(j.Argv, []string{"sleep", "600"}) || j.Exit != nil {
		t.Fatalf("stray job %+v, want the sleep %d running", j, pid)
	}
	if !strayAlive(pid) {
		t.Fatal("the kept sleep died at its exec's exit")
	}
	h, err := e.Job(t.Context(), j.ID, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !diesWithin(t, pid, 5*time.Second) {
		t.Fatal("Signal did not end the stray")
	}
	var jst ExitStatus
	inTime(t, 10*time.Second, "the stray job's Wait", func() { jst, _ = h.Wait() })
	if !jst.Unknown || jst.Code != -1 {
		t.Errorf("a stray whose leader this agent did not reap: %+v, want Unknown", jst)
	}
	if !slices.Contains(sent(), sentSignal{pid, syscall.SIGTERM}) {
		t.Errorf("no SIGTERM to pid %d in %v", pid, sent())
	}
	if groupSent(sent(), p.lead.pid) {
		t.Errorf("a group signal reached the stray's group %d: %v", p.lead.pid, sent())
	}
	if js := strayJobs(t, e, p.ID()); len(js) != 1 || js[0].Exit == nil || len(js[0].PIDs) != 0 {
		t.Errorf("the ended stray is listed as %+v", js)
	}
}

// KeepBackground false is the old exit exactly: the leftover is killed,
// and no stray job appears.
func TestWithoutKeepBackgroundTheLeftoverIsKilledAtTheExit(t *testing.T) {
	e := engine()
	st, out, _ := run(t, e, ExecSpec{Argv: []string{"sh", "-c", "sleep 600 & echo $!"}})
	pid, _ := strconv.Atoi(strings.TrimSpace(out))
	if st.Code != 0 || pid == 0 {
		t.Fatalf("%+v %q", st, out)
	}
	if !diesWithin(t, pid, 5*time.Second) {
		t.Errorf("the backgrounded child %d outlived its exec", pid)
	}
	if js, _ := e.Jobs(t.Context()); len(js) != 0 {
		t.Errorf("jobs %+v: a stray was adopted without KeepBackground", js)
	}
}

// A worker a stray forks AFTER the adoption is not a recorded member; the
// walk down from a member reaches it, so Signal still ends it.
func TestAWorkerAStrayForksAfterAdoptionIsStillKilled(t *testing.T) {
	sent := strayKills(t)
	e := engine()
	t.Cleanup(e.killAll)
	dir := t.TempDir()
	p, _, _ := keepExec(t, e, dir, `( while [ ! -e GO ]; do sleep 0.01; done; sh -c 'echo $$ > WPID.tmp; mv WPID.tmp WPID; exec sleep 600'; true ) & echo started`)
	js := strayJobs(t, e, p.ID())
	sub := 0
	if len(js) == 1 {
		for _, pid := range js[0].PIDs { // the subshell, and maybe its sleep 0.01
			if a := procArgv(pid); len(a) > 0 && a[0] == "sh" {
				sub = pid
			}
		}
	}
	if sub == 0 {
		t.Fatalf("stray jobs %+v, want the waiting subshell", js)
	}
	if err := os.WriteFile(filepath.Join(dir, "GO"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var worker int
	until(t, 10*time.Second, "the worker's pid", func() bool {
		b, err := os.ReadFile(filepath.Join(dir, "WPID"))
		worker, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return err == nil && worker != 0
	})
	if w, ok := procInfo(worker); ok {
		t.Cleanup(func() { // a failed walk leaves it: never leak it past the test
			if c, ok := procInfo(worker); ok && c.start == w.start {
				_ = syscall.Kill(worker, syscall.SIGKILL)
			}
		})
	}
	h, err := e.Job(t.Context(), js[0].ID, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if !diesWithin(t, worker, 5*time.Second) {
		t.Error("the worker forked after adoption outlived its stray job's Signal")
	}
	if !diesWithin(t, sub, 5*time.Second) {
		t.Error("the stray outlived its Signal")
	}
	if groupSent(sent(), p.lead.pid) {
		t.Errorf("a group signal reached the stray's group: %v", sent())
	}
}

// A stray keeps writing after its exec returned: its pipe is drained into
// the ring (not closed: no SIGPIPE; not left to fill: no block), masked as
// any job's output, and replayable.
func TestAStrayWritingAfterItsExecReturnedStaysAliveAndReplays(t *testing.T) {
	e := engine()
	t.Cleanup(e.killAll)
	dir := t.TempDir()
	// ~1 KB a line, 100 lines a second: far past a pipe's 64 KB in the
	// lines the test waits for.
	p, _, _ := keepExec(t, e, dir, `pad=$(printf '%0900d' 0)
( i=0; while :; do
	if [ -e GO ]; then [ $i -lt 0 ] || echo "sec=$TOK"; echo "after-$i-$pad"; else echo "tick-$i"; fi
	i=$((i+1)); sleep 0.01
done ) & echo started`, func(s *ExecSpec) { s.Secrets = []string{"TOK=s3cr3t-value"} })
	js := strayJobs(t, e, p.ID())
	if len(js) != 1 {
		t.Fatalf("stray jobs %+v", js)
	}
	writer := js[0].PIDs[0]
	if err := os.WriteFile(filepath.Join(dir, "GO"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var ring syncBuf
	h, err := e.Job(t.Context(), js[0].ID, 0, &ring)
	if err != nil {
		t.Fatal(err)
	}
	until(t, 30*time.Second, "200 lines after the exec returned", func() bool {
		return strings.Count(ring.String(), "after-") >= 200
	})
	if !strayAlive(writer) {
		t.Fatal("the writing stray died after its exec returned")
	}
	got := ring.String()
	if strings.Contains(got, "s3cr3t-value") || !strings.Contains(got, "sec="+maskWith) {
		t.Errorf("the stray's ring is not masked: %.300q", got)
	}
	if j := strayJobs(t, e, p.ID()); len(j) != 1 || j[0].Exit != nil || j[0].RingEnd < 200*900 {
		t.Errorf("the job %+v", j)
	}
	if err := h.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if !diesWithin(t, writer, 5*time.Second) {
		t.Error("the stray outlived its Signal")
	}
	inTime(t, 10*time.Second, "the stray job's viewer", func() { _, _ = h.Wait() })
}

// A setsid'd child is a stray job of its own (its own group, the leader's
// argv), and the box's end (killAll) takes both jobs by pid: no kill(-pgid)
// reaches either group, though each one's id was the box's once.
func TestASetsidChildIsItsOwnStrayJobAndTheBoxsEndNeverSignalsAGroup(t *testing.T) {
	sent := strayKills(t)
	e := engine()
	dir := t.TempDir()
	// The foreground exits only once perl has left the group (it touches S
	// after setsid), so the exit sees two groups.
	p, _, _ := keepExec(t, e, dir, `( perl -e 'use POSIX; POSIX::setsid() or die; open(F, ">S") or die; close F; exec @ARGV' sleep 600; true ) &
while [ ! -e S ]; do sleep 0.01; done; echo started`)
	js := strayJobs(t, e, p.ID())
	if len(js) != 2 {
		t.Fatalf("stray jobs %+v, want the subshell's group and the setsid'd sleep's", js)
	}
	slices.SortFunc(js, func(a, b JobInfo) int { return strings.Compare(a.Argv[0], b.Argv[0]) }) // sh, sleep
	var pids, pgids []int
	for _, j := range js {
		for _, pid := range j.PIDs {
			c, _ := procInfo(pid)
			pids, pgids = append(pids, pid), append(pgids, c.pgid)
		}
	}
	if len(pids) != 2 || js[0].Argv[0] != "sh" || !slices.Equal(js[1].Argv, []string{"sleep", "600"}) ||
		pgids[0] != p.lead.pid || pgids[1] != pids[1] {
		t.Fatalf("members %v in groups %v (exec group %d), jobs %+v", pids, pgids, p.lead.pid, js)
	}
	inTime(t, 10*time.Second, "the box's end", e.killAll)
	for _, pid := range pids {
		if !diesWithin(t, pid, 5*time.Second) {
			t.Errorf("stray %d outlived the box's end: %v", pid, sent())
		}
	}
	// The sleep has no reason to exit, so it must have been signalled by
	// pid. The subshell may not be: its only child is that sleep, so once
	// the sleep is killed it runs `true` and exits on its own, and killAll
	// can find it already gone. Its death is the guarantee, not a signal.
	if !slices.ContainsFunc(sent(), func(s sentSignal) bool { return s.pid == pids[1] }) {
		t.Errorf("the setsid'd sleep %d was not ended by pid: %v", pids[1], sent())
	}
	if groupSent(sent(), pgids...) {
		t.Errorf("a group signal reached a stray group %v: %v", pgids, sent())
	}
}

// dun saw it once in a real run: a `&` child adopted before it exec's is
// still the forked shell, so a name read once at adoption names the shell
// for the job's whole life. The name follows the exec.
func TestAStrayAdoptedBeforeItExecsIsRenamedWhenItDoes(t *testing.T) {
	e := engine()
	dir := t.TempDir()
	p, _, _ := keepExec(t, e, dir, `mkfifo F; ( read x < F; exec sleep 600 ) & echo started`)
	js := strayJobs(t, e, p.ID())
	if len(js) != 1 || js[0].Argv[0] == "sleep" {
		t.Fatalf("stray jobs %+v: want one, not yet exec'd", js)
	}
	id := js[0].ID
	defer e.killAll()
	f, err := os.OpenFile(filepath.Join(dir, "F"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("go\n")
	_ = f.Close()
	until(t, 10*time.Second, "the stray's name to follow its exec", func() bool {
		for _, j := range strayJobs(t, e, p.ID()) {
			if j.ID == id && slices.Equal(j.Argv, []string{"sleep", "600"}) {
				return true
			}
		}
		return false
	})
}

func TestKeepBackgroundWithAPtyIsRefused(t *testing.T) {
	_, err := engine().Exec(t.Context(), ExecSpec{Argv: []string{"true"}, KeepBackground: true, Pty: &PtySize{Rows: 24, Cols: 80}})
	if err == nil {
		t.Fatal("KeepBackground with a pty ran")
	}
}

// A setsid'd child of the leader itself is reparented away at the
// leader's exit, before the zombie can be read: only the poll made while
// the exec ran links it to the exec, and it is adopted through that.
func TestASetsidChildOfTheLeaderIsAdoptedThroughThePollWhileItRan(t *testing.T) {
	e := engine()
	t.Cleanup(e.killAll)
	dir := t.TempDir()
	// The foreground outlives a few polls after the setsid (strayWatchEvery
	// is 250 ms), then exits, orphaning the sleep.
	p, _, _ := keepExec(t, e, dir, `perl -e 'use POSIX; POSIX::setsid() or die; open(F, ">S") or die; close F; exec @ARGV' sleep 600 &
while [ ! -e S ]; do sleep 0.01; done; sleep 1.5; echo started`)
	js := strayJobs(t, e, p.ID())
	if len(js) != 1 || !slices.Equal(js[0].Argv, []string{"sleep", "600"}) || len(js[0].PIDs) != 1 {
		t.Fatalf("stray jobs %+v, want the orphaned setsid'd sleep", js)
	}
	pid := js[0].PIDs[0]
	if c, _ := procInfo(pid); c.pgid != pid || c.ppid == os.Getpid() {
		t.Fatalf("the sleep %+v is not a setsid'd orphan", c)
	}
	inTime(t, 10*time.Second, "the box's end", e.killAll)
	if !diesWithin(t, pid, 5*time.Second) {
		t.Error("the adopted orphan outlived the box's end")
	}
}

// Over the wire, in a bwrap box: exec.start carries KeepBackground, the
// stray is in exec.jobs, and the box's release ends it and is clean (the
// stray is the box's own, not a leftover).
func TestAStrayInABwrapBoxIsListedOverTheWireAndReleasedClean(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	m := marker(t)
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `sh -c 'sleep 600; : ` + m + `' & echo started`},
		KeepBackground: true, OutputGrace: -1, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	inTime(t, 10*time.Second, "the exec's Wait over the wire", func() { _, _ = p.Wait() })
	js, err := b.Jobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(js) != 1 || js[0].Kind != "stray" || js[0].From != p.ID() || len(js[0].PIDs) == 0 || js[0].Exit != nil {
		t.Fatalf("jobs over the wire %+v", js)
	}
	if !hostHasProcess(m) {
		t.Fatal("the kept process is not running")
	}
	rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{})
	if err != nil || !rep.Clean || rep.Dirty() {
		t.Fatalf("release %v: %+v", err, rep)
	}
	if hostHasProcess(m) {
		t.Error("the stray outlived its box's release")
	}
}

// Over the wire on any platform (a LocalScope served on a pipe): the spec
// field reaches the engine, exec.jobs carries kind, from and pids, a
// signal through exec.job's handle ends the stray by pid, and the scope's
// Close (its box's release) ends what is still kept.
func TestAStrayOverTheWireIsListedSignalledAndEndedWithItsScope(t *testing.T) {
	l := newTreeLink(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}))
	var out syncBuf
	p, err := l.r.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "sleep 600 & echo $!; sleep 600 & echo $!"},
		KeepBackground: true, OutputGrace: -1, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	inTime(t, 10*time.Second, "the exec's Wait over the wire", func() { _, _ = p.Wait() })
	var pids []int
	for _, f := range strings.Fields(out.String()) {
		n, _ := strconv.Atoi(f)
		pids = append(pids, n)
	}
	slices.Sort(pids)
	js, err := l.r.Jobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(js) != 1 || js[0].Kind != "stray" || js[0].From != p.ID() || !slices.Equal(js[0].PIDs, pids) {
		t.Fatalf("jobs over the wire %+v, want one stray of %s with %v", js, p.ID(), pids)
	}
	h, err := l.r.Job(t.Context(), js[0].ID, 0, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Signal(syscall.SIGSTOP); err != nil { // stopped, not ended: still the job's
		t.Fatal(err)
	}
	if err := l.local.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pid := range pids {
		if !diesWithin(t, pid, 5*time.Second) {
			t.Errorf("the stray %d outlived its scope", pid)
		}
	}
}

// A far end that does not offer "keep-background" would drop the field
// and kill what the caller asked to keep: the client refuses first.
func TestKeepBackgroundToAFarEndWithoutItIsRefused(t *testing.T) {
	l := newTreeLink(t, legacyConfig(), newPeerConfig(LinkOptions{}))
	_, err := l.r.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, KeepBackground: true})
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "KeepBackground") {
		t.Fatalf("err %v, want ErrNotImplemented naming KeepBackground", err)
	}
}
