package isolation

// The cleanup report made real (design §2): what a release checks, what a
// dirty one does to the host, and what crosses the link.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// memTaints is a TaintStore in memory that counts its saves; err fails
// every Save.
type memTaints struct {
	mu    sync.Mutex
	saved [][]Taint
	load  []Taint
	err   error
}

func (m *memTaints) Load(context.Context) ([]Taint, error) { return m.load, nil }
func (m *memTaints) Save(_ context.Context, ts []Taint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.saved = append(m.saved, slices.Clone(ts))
	return nil
}

func (m *memTaints) last() []Taint {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.saved) == 0 {
		return nil
	}
	return m.saved[len(m.saved)-1]
}

type failingLoad struct{ memTaints }

func (*failingLoad) Load(context.Context) ([]Taint, error) { return nil, errors.New("disk gone") }

// hostPID is the host pid of the process whose argv holds marker, waiting
// (bounded) for it to appear.
func hostPID(t *testing.T, marker string) int {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.Now().Add(10 * time.Second); ; <-tick.C {
		ds, _ := os.ReadDir("/proc")
		for _, d := range ds {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			b, err := os.ReadFile(filepath.Join("/proc", d.Name(), "cmdline"))
			// The box's sh, not a grep or the escapee that names it.
			if err == nil && strings.HasPrefix(string(b), "sh\x00") && strings.Contains(string(b), marker) {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no process holds %s", marker)
		}
	}
}

// escape starts, from OUTSIDE the box, a process in the user and network
// namespaces of the box process pid (nsenter), listening on loopback
// there: what no kill of the box's own reaches, since it is in none of
// the box's pid namespaces, and what a release must find. It ends when the
// test does (its stdin closes).
func escape(t *testing.T, pid int) (*exec.Cmd, int) {
	t.Helper()
	nsenter, err := exec.LookPath("nsenter")
	if err != nil {
		t.Skip("no nsenter")
	}
	c := exec.Command(nsenter, "-U", "-n", "--preserve-credentials", "-t", strconv.Itoa(pid), "--", agentPath(t), "listen")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Skipf("nsenter: %v", err)
	}
	t.Cleanup(func() { in.Close(); _ = c.Process.Kill(); _ = c.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Skipf("nsenter could not enter the box's namespaces here: %v", err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("listen said %q", line)
	}
	return c, port
}

// A process the box's kills do not reach (it entered the box's
// namespaces from outside, on a host with no cgroup to kill it by) is
// left after Release: the release is dirty, says what was left (the
// process, its listener), taints the host (persisted), and the host
// refuses new boxes until a person clears it. Inside a bwrap box a setsid
// child cannot leave the pid namespace (TestACleanReleaseSaysSo), so this
// is the leftover a real release can meet.
func TestAReleaseThatLeavesAProcessIsDirtyAndTaintsTheHost(t *testing.T) {
	store := &memTaints{}
	h, evs := newTestHost(t, LocalHostConfig{Taints: store})
	b := acquire(t, h, Spec{})
	m := marker(t)
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "sleep 600; : " + m}, Background: true, Name: "job"}); err != nil {
		t.Fatal(err)
	}
	esc, port := escape(t, hostPID(t, m))
	owner := WithIdentity(t.Context(), me)

	rep, err := h.Release(owner, b.ID(), ReleaseOptions{})
	if !errors.Is(err, ErrDirty) {
		t.Fatalf("release: %v, want ErrDirty", err)
	}
	if rep.Clean || !rep.Dirty() || rep.Reaped || len(rep.NotChecked) != 0 {
		t.Errorf("report %+v", rep)
	}
	if !slices.ContainsFunc(rep.ProcessesLeft, func(p LeftProcess) bool {
		return p.PID == esc.Process.Pid && len(p.Argv) > 0 && p.Argv[len(p.Argv)-1] == "listen"
	}) {
		t.Errorf("the leftover is not named: %+v", rep.ProcessesLeft)
	}
	if !slices.ContainsFunc(rep.ListenersLeft, func(l Listener) bool { return l.Port == port && l.Proto == "tcp" }) {
		t.Errorf("its listener on %d is not named: %+v", port, rep.ListenersLeft)
	}
	if rep.Left.Processes != len(rep.ProcessesLeft) || rep.Left.Paths != len(rep.PathsLeft) || rep.Left.Listeners != len(rep.ListenersLeft) || rep.Left.Processes == 0 {
		t.Errorf("Left %+v does not count the lists", rep.Left)
	}
	if !rep.ScratchRemoved {
		t.Error("the scratch was not removed")
	}
	if strings.Contains(err.Error(), strconv.Itoa(esc.Process.Pid)) {
		t.Errorf("the error names what is left (it reaches a non-owner): %v", err)
	}
	if ev := evs.waitFor(t, "box.release", b.ID()); ev.Cleanup == nil || !ev.Cleanup.Dirty() {
		t.Errorf("the box.release event lost the report: %+v", ev.Cleanup)
	}

	hl, _ := h.Health(t.Context())
	if !slices.Equal(hl.Tainted, []string{b.ID()}) {
		t.Errorf("health tainted %v", hl.Tainted)
	}
	if ts := store.last(); len(ts) != 1 || ts[0].Box != b.ID() || len(ts[0].Report.ProcessesLeft) == 0 {
		t.Errorf("the taint was not saved with its report: %+v", ts)
	}
	if _, _, err := h.Acquire(owner, Spec{Kind: KindBwrap}); !errors.Is(err, ErrDirty) || !strings.Contains(err.Error(), b.ID()) {
		t.Fatalf("a tainted host took a box: %v", err)
	}

	if err := h.ClearTaint(owner, b.ID()); err != nil {
		t.Fatal(err)
	}
	if ts := store.last(); len(ts) != 0 {
		t.Errorf("the clear was not written through: %+v", ts)
	}
	if !evs.has("host.taint-cleared", b.ID()) {
		t.Error("no host.taint-cleared event")
	}
	h.root.rec.mu.Lock()
	inRoot := slices.ContainsFunc(h.root.rec.ring, func(ev Event) bool {
		return ev.Kind == "host.taint-cleared" && ev.Access != nil && ev.Access.Box == b.ID() && ev.Access.Who.ID == me.ID
	})
	h.root.rec.mu.Unlock()
	if !inRoot {
		t.Error("the clear is not in the root box's record, with who")
	}
	b2 := acquire(t, h, Spec{})
	if _, err := h.Release(owner, b2.ID(), ReleaseOptions{}); err != nil {
		t.Errorf("after the clear: %v", err)
	}

	// With no pasta the outer bwrap shares the host's namespaces: the
	// box's own are found through its child, and the leftover still is.
	hn, _ := newTestHost(t, LocalHostConfig{AllowWhenTainted: true})
	bn := acquire(t, hn, Spec{Network: NetNone})
	mn := marker(t)
	if _, err := bn.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "sleep 600; : " + mn}, Background: true, Name: "job"}); err != nil {
		t.Fatal(err)
	}
	escN, portN := escape(t, hostPID(t, mn))
	rep, err = hn.Release(owner, bn.ID(), ReleaseOptions{})
	if !errors.Is(err, ErrDirty) || !slices.ContainsFunc(rep.ProcessesLeft, func(p LeftProcess) bool { return p.PID == escN.Process.Pid }) ||
		!slices.ContainsFunc(rep.ListenersLeft, func(l Listener) bool { return l.Port == portN }) {
		t.Errorf("a NetNone box's leftover: %+v, %v", rep, err)
	}
}

// A release with nothing left says so: every check ran and held. The
// box's own escapes (a background job, a setsid child) end with its pid
// namespace, and that is a clean release, not a dirty one.
func TestACleanReleaseSaysSo(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	m := marker(t)
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "exec sleep 600"}, Background: true, Name: "job"}); err != nil {
		t.Fatal(err)
	}
	out := runIn(t, b, `setsid sh -c 'touch /tmp/escaped; sleep 600; : `+m+`' </dev/null >/dev/null 2>&1 &
		while [ ! -e /tmp/escaped ]; do :; done; echo started`)
	if !strings.Contains(out, "started") {
		t.Fatal(out)
	}
	rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Clean || rep.Dirty() || !rep.Reaped || !rep.ScratchRemoved || len(rep.NotChecked) != 0 || rep.Box != b.ID() {
		t.Fatalf("report %+v", rep)
	}
	if rep.Killed < 3 { // pasta, the outer bwrap, the inner, the agent, the jobs
		t.Errorf("killed %d: the count is not what the kill ended", rep.Killed)
	}
	if rep.CgroupRemoved {
		t.Error("a box with no cgroup says it removed one")
	}
	if hostHasProcess(m) {
		t.Error("the setsid child outlived a clean release")
	}
	if hl, _ := h.Health(t.Context()); len(hl.Tainted) != 0 {
		t.Errorf("a clean release tainted the host: %v", hl.Tainted)
	}
	if ev := evs.waitFor(t, "box.release", b.ID()); ev.Cleanup == nil || !ev.Cleanup.Clean {
		t.Errorf("the box.release event: %+v", ev.Cleanup)
	}
}

// A box in a cgroup of its own (CgroupParent) is clean only when that
// cgroup is gone.
func TestACleanReleaseRemovesTheBoxsOwnCgroup(t *testing.T) {
	parent := cgroupParent(t)
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: parent})
	b := acquire(t, h, Spec{})
	runIn(t, b, "true")
	rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Clean || !rep.CgroupRemoved {
		t.Fatalf("report %+v", rep)
	}
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("left %s", e.Name())
		}
	}
}

// Spec.Cgroup is the caller's: its own processes live there. The release
// neither kills them (a cgroup.kill would) nor judges the box by them
// (they are still running, and the box is clean).
func TestABorrowedCgroupNeverDecidesClean(t *testing.T) {
	cg := populatedCgroup(t)
	callers := strings.Fields(string(must(os.ReadFile(filepath.Join(cg, "cgroup.procs")))))
	if len(callers) == 0 {
		t.Fatal("the borrowed cgroup holds nothing")
	}
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Cgroup: cg})
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sleep", "600"}, Background: true, Name: "job"}); err != nil {
		t.Fatal(err)
	}
	rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{})
	if err != nil {
		t.Fatalf("release: %v (%+v)", err, rep)
	}
	if !rep.Clean || rep.CgroupRemoved {
		t.Errorf("report %+v", rep)
	}
	for _, p := range callers {
		// Not kill(pid, 0): the caller's process is this test's child, and
		// a killed one stays a zombie, which kill(0) still finds.
		pid, _ := strconv.Atoi(p)
		if st, ok := readStat(pid); !ok || st.state == 'Z' {
			t.Errorf("the release killed the caller's process %d in its own cgroup", pid)
		}
	}
	if _, err := os.Stat(cg); err != nil {
		t.Error("the release removed the caller's cgroup")
	}
}

// aw4 adopts a cgroup that holds more than the one-shot: its other
// processes are the caller's, not leftovers, so they neither dirty the
// report nor get killed.
func TestAOneShotInABorrowedCgroupIsNotDirtiedByTheCgroupsOtherProcesses(t *testing.T) {
	needBwrap(t, NetEgress)
	cg := populatedCgroup(t)
	callers := strings.Fields(string(must(os.ReadFile(filepath.Join(cg, "cgroup.procs")))))
	if len(callers) == 0 {
		t.Fatal("the borrowed cgroup holds nothing")
	}
	one, err := Command(t.Context(), Spec{Kind: KindBwrap, Cgroup: cg, Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	_, rep, err := one.Release()
	if err != nil || !rep.Clean || len(rep.ProcessesLeft) != 0 || rep.CgroupRemoved {
		t.Fatalf("report %+v, %v", rep, err)
	}
	for _, p := range callers {
		pid, _ := strconv.Atoi(p)
		if st, ok := readStat(pid); !ok || st.state == 'Z' {
			t.Errorf("the release killed the caller's process %d in its own cgroup", pid)
		}
	}
}

// A one-shot reports the same checks, and one released while its command
// still runs is ended, not left running.
func TestAOneShotReleaseChecksAndEndsARunningCommand(t *testing.T) {
	needBwrap(t, NetEgress)
	one, err := Command(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	_, rep, err := one.Release()
	if err != nil || !rep.Clean || len(rep.NotChecked) != 0 {
		t.Fatalf("report %+v, %v", rep, err)
	}
	for _, g := range one.Provided.Guarantees {
		if one.Provided.Provenance[g] != Probed {
			t.Errorf("%s delivered with provenance %q", g, one.Provided.Provenance[g])
		}
	}

	m := marker(t)
	run, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"sh", "-c", "echo up; sleep 600; : " + m}, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := run.Cmd.StdoutPipe()
	if err := run.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- run.Cmd.Wait() }()
	// A broken release must not hang the test: end the group directly.
	defer func() { _ = syscall.Kill(-run.Cmd.Process.Pid, syscall.SIGKILL); <-waited }()
	_, rep, err = run.Release()
	if err != nil || !rep.Clean || rep.Killed == 0 {
		t.Fatalf("release of a running one-shot: %+v, %v", rep, err)
	}
	if hostHasProcess(m) {
		t.Error("the command outlived its release")
	}
}

// A tainted host refuses Acquire by default, naming the box, before it
// starts anything; taints survive a restart through the TaintStore; a
// store that cannot load stops the host; AllowWhenTainted opts out; and a
// clear whose save fails clears nothing.
func TestATaintedHostRefusesAcquireByDefault(t *testing.T) {
	old := Taint{Box: "box-7", At: time.Now(), Report: CleanupReport{Box: "box-7", ProcessesLeft: []LeftProcess{{PID: 42}}}}
	store := &memTaints{load: []Taint{old}}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent/agent", Taints: store})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	_, _, err = h.Acquire(t.Context(), Spec{Kind: Kind("no-such-kind")})
	if !errors.Is(err, ErrDirty) || !strings.Contains(err.Error(), "box-7") {
		t.Fatalf("got %v, want the taint refusal naming box-7", err)
	}
	if hl, _ := h.Health(t.Context()); !slices.Equal(hl.Tainted, []string{"box-7"}) {
		t.Errorf("health %v", hl.Tainted)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 1 || ts[0].Report.ProcessesLeft[0].PID != 42 {
		t.Errorf("taints %+v", ts)
	}

	store.err = errors.New("disk full")
	if err := h.ClearTaint(t.Context(), "box-7"); err == nil {
		t.Fatal("a clear whose save failed succeeded")
	}
	if hl, _ := h.Health(t.Context()); len(hl.Tainted) != 1 {
		t.Error("a clear whose save failed cleared the taint")
	}
	store.err = nil
	if err := h.ClearTaint(t.Context(), "box-7"); err != nil {
		t.Fatal(err)
	}
	if err := h.ClearTaint(t.Context(), "box-7"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second clear: %v", err)
	}
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: Kind("no-such-kind")}); errors.Is(err, ErrDirty) {
		t.Errorf("refused after the clear: %v", err)
	}

	allow, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent/agent", AllowWhenTainted: true, Taints: &memTaints{load: []Taint{old}}})
	if err != nil {
		t.Fatal(err)
	}
	defer allow.Close()
	if _, _, err := allow.Acquire(t.Context(), Spec{Kind: Kind("no-such-kind")}); errors.Is(err, ErrDirty) {
		t.Errorf("AllowWhenTainted still refused: %v", err)
	}

	if _, err := NewLocalHost(LocalHostConfig{Taints: &failingLoad{}}); err == nil {
		t.Error("a host whose taints could not be loaded started")
	}
}

// A report whose checks did not run never taints, and a dirty one taints
// even when the driver forgot to say ErrDirty.
func TestANotCheckedReleaseNeverTaints(t *testing.T) {
	store := &memTaints{}
	h, err := NewLocalHost(LocalHostConfig{Taints: store})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rep, err := h.checked(Taint{Box: "box-1"}, &Started{Release: func() (CleanupReport, error) { return notChecked(""), nil }})
	if err != nil || rep.Box != "box-1" || rep.Clean {
		t.Fatalf("%+v %v", rep, err)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Fatalf("a NotChecked report tainted the host: %+v", ts)
	}
	_, err = h.checked(Taint{Box: "box-2", Owner: "session:d1", Labels: map[string]string{"project": "p"}}, &Started{Release: func() (CleanupReport, error) {
		return CleanupReport{Reaped: true, ScratchRemoved: true, PathsLeft: []string{"/x"}}, nil
	}})
	if !errors.Is(err, ErrDirty) {
		t.Errorf("a dirty report without ErrDirty passed quietly: %v", err)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 1 || ts[0].Box != "box-2" {
		t.Errorf("taints %+v", ts)
	}
}

// A taint keeps the box's owner and labels, in memory and through the
// TaintStore's serialized form: the box is gone when a grant scoped by
// them is asked, so a taint that dropped them could only be scoped by
// its id (or, after a restart, not at all).
func TestATaintLosesItsBoxOwnerAndLabelsOnTheWayToTheStore(t *testing.T) {
	store := &memTaints{}
	h, err := NewLocalHost(LocalHostConfig{Taints: store})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	labels := map[string]string{"project": "p"}
	_, _ = h.checked(Taint{Box: "box-2", Owner: "session:d1", Labels: labels}, &Started{Release: func() (CleanupReport, error) {
		return CleanupReport{Reaped: true, ScratchRemoved: true, PathsLeft: []string{"/x"}}, nil
	}})
	labels["project"] = "changed after" // the taint holds its own copy
	ts, _ := h.Taints(t.Context())
	if len(ts) != 1 || ts[0].Owner != "session:d1" || ts[0].Labels["project"] != "p" {
		t.Fatalf("the taint in memory: %+v", ts)
	}
	saved := store.last()
	if len(saved) != 1 {
		t.Fatalf("saved %+v", saved)
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	var back []Taint
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if len(back) != 1 || back[0].Owner != "session:d1" || back[0].Labels["project"] != "p" {
		t.Errorf("the taint after a JSON round trip: %s", raw)
	}
	// And a restart that loads it scopes it the same.
	h2, err := NewLocalHost(LocalHostConfig{Taints: &memTaints{load: back}})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if ts, _ := h2.Taints(t.Context()); len(ts) != 1 || ts[0].Owner != "session:d1" {
		t.Errorf("after a restart: %+v", ts)
	}
}

// Dirty counts Left as well as the lists: a Redacted report has no lists,
// and one whose only leftover was a path (ScratchRemoved true) read clean
// to every non-owner.
func TestARedactedReportWhoseOnlyLeftoverIsAPathReadsClean(t *testing.T) {
	rep := CleanupReport{Box: "b", Reaped: true, ScratchRemoved: true, PathsLeft: []string{"/mnt/x"}}.Redacted()
	if len(rep.PathsLeft) != 0 || rep.Left.Paths != 1 {
		t.Fatalf("the redaction: %+v", rep)
	}
	if !rep.Dirty() {
		t.Errorf("a redacted paths-only report read as not dirty: %+v", rep)
	}
	for name, r := range map[string]CleanupReport{
		"processes": {Reaped: true, ScratchRemoved: true, Left: LeftCounts{Processes: 1}},
		"listeners": {Reaped: true, ScratchRemoved: true, Left: LeftCounts{Listeners: 1}},
	} {
		if !r.Dirty() {
			t.Errorf("a report left with %s (counted only) read as not dirty", name)
		}
	}
	clean := CleanupReport{Box: "b", Clean: true, Reaped: true, ScratchRemoved: true}.Redacted()
	if clean.Dirty() {
		t.Errorf("a clean redacted report read dirty: %+v", clean)
	}
}

// dirtyHost is a Host whose Release is dirty and whose Acquire is a
// tainted host's refusal: the wire's half of the report, without a box.
type dirtyHost struct{ Host }

func (dirtyHost) Release(ctx context.Context, id string, _ ReleaseOptions) (CleanupReport, error) {
	if id == "busy" {
		return CleanupReport{}, ErrBusy
	}
	rep := CleanupReport{Box: id, Killed: 3, Reaped: false, ScratchRemoved: true,
		ProcessesLeft: []LeftProcess{{PID: 42, Argv: []string{"/home/me/secret-tool"}}}, Errors: []string{"e"}}
	return rep, dirtyError(rep)
}

func (dirtyHost) Acquire(ctx context.Context, spec Spec) (Box, Resolution, error) {
	return nil, Resolution{}, (&LocalHost{taints: []Taint{{Box: "box-3"}}}).refuseTainted()
}

// A dirty release keeps its report over the link (the error frame has no
// result, so it rides beside it), ErrDirty survives, and a non-owner gets
// the report without what was left.
// (Short name: macOS caps a socket path, and t.TempDir holds the name.)
func TestDirtyKeepsItsReport(t *testing.T) {
	rh := remoteHost(t, serveHostLink(t, dirtyHost{}), RemoteHostOptions{})
	rep, err := rh.Release(t.Context(), "box-1", ReleaseOptions{})
	if !errors.Is(err, ErrDirty) {
		t.Fatalf("got %v, want ErrDirty", err)
	}
	if rep.Box != "box-1" || len(rep.ProcessesLeft) != 1 || rep.ProcessesLeft[0].PID != 42 || rep.Killed != 3 {
		t.Fatalf("the owner's report was lost: %+v", rep)
	}
	rep, err = rh.Release(WithSession(t.Context(), "s1"), "box-1", ReleaseOptions{})
	if !errors.Is(err, ErrDirty) {
		t.Fatalf("session: %v", err)
	}
	if rep.Box != "box-1" || rep.ProcessesLeft != nil || rep.Killed != 3 || rep.Reaped || len(rep.Errors) != 1 {
		t.Errorf("a session saw what was left, or lost the counts: %+v", rep)
	}
	if strings.Contains(err.Error(), "secret-tool") {
		t.Errorf("the error names what was left: %v", err)
	}
	if _, err := rh.Release(t.Context(), "busy", ReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Errorf("a release that never ran: %v", err)
	}
	if _, _, err := rh.Acquire(t.Context(), Spec{}); !errors.Is(err, ErrDirty) || !strings.Contains(err.Error(), "box-3") {
		t.Errorf("the taint refusal over the link: %v", err)
	}
}

// A box acquired through a fleet manager's link keeps that link (Via) on
// its taint, persisted: a fleet member scopes the taint to the link that
// owned the box, and after a member restart or a manager handover the
// taint itself is the only record of which link that was.
func TestATaintKeepsTheFleetLinkItsBoxCameThrough(t *testing.T) {
	store := &memTaints{}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), Taints: store})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	link := Identity{ID: "mgr-a", Kind: SecureKey}
	ctx := withVia(withLink(WithIdentity(t.Context(), Identity{ID: "alice", Kind: SecureKey}), link), link)
	b, _, err := h.Acquire(ctx, Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	lb := h.box(b.ID())
	orig := lb.st.Release
	lb.st.Release = func() (CleanupReport, error) { // the box left a path behind
		rep, err := orig()
		rep.PathsLeft = append(rep.PathsLeft, "/left")
		return rep, err
	}
	b.Close()
	if _, err := h.Release(WithIdentity(t.Context(), Identity{ID: "person", Owner: true}), b.ID(), ReleaseOptions{}); !errors.Is(err, ErrDirty) {
		t.Fatalf("release: %v, want ErrDirty", err)
	}
	ts := store.last()
	if len(ts) != 1 || ts[0].Via != "mgr-a" || ts[0].Owner != "alice" {
		t.Fatalf("the saved taint: %+v, want Via mgr-a", ts)
	}
	h2, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), Taints: &memTaints{load: ts}})
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if back, _ := h2.Taints(t.Context()); len(back) != 1 || back[0].Via != "mgr-a" {
		t.Errorf("after a restart: %+v", back)
	}
}
