package fleet

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// lineBuf is a writer a test waits on.
type lineBuf struct {
	mu   sync.Mutex
	b    bytes.Buffer
	cond *sync.Cond
}

func (s *lineBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	n, err := s.b.Write(p)
	s.cond.Broadcast()
	return n, err
}

func (s *lineBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// waitLine waits until counter's line n is written (the test's timeout
// bounds it).
func (s *lineBuf) waitLine(n int) {
	sub := " " + strconv.Itoa(n) + "\n"
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	for !strings.Contains(s.b.String(), sub) {
		s.cond.Wait()
	}
}

// counter keeps producing output: "<its pid> <n>", n = 1, 2, ... every
// 10 ms, so a replay shows the same process (one pid) and no loss (no gap
// in n).
var counter = []string{"sh", "-c", `i=0; while :; do i=$((i+1)); echo "$$ $i"; sleep 0.01; done`}

// counted checks out is counter's output from line 1 (one pid, 1..n with
// no gap) and returns the pid and n.
func counted(t *testing.T, out string) (string, int) {
	t.Helper()
	lines := strings.Split(out, "\n")
	lines = lines[:len(lines)-1] // the last is "" or a line still being written
	pid := ""
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) != 2 {
			t.Fatalf("line %d %q", i+1, l)
		}
		if pid == "" {
			pid = f[0]
		}
		if f[0] != pid {
			t.Fatalf("line %d: pid %s, want %s: another process", i+1, f[0], pid)
		}
		if n, _ := strconv.Atoi(f[1]); n != i+1 {
			t.Fatalf("line %d is %q: output was lost", i+1, l)
		}
	}
	return pid, len(lines)
}

// hostWait waits on a member host's events.
type hostWait struct {
	mu   sync.Mutex
	cond *sync.Cond
	evs  []isolation.Event
}

func newHostWait() *hostWait {
	w := &hostWait{}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *hostWait) add(ev isolation.Event) {
	w.mu.Lock()
	w.evs = append(w.evs, ev)
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *hostWait) has(kind, box string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hasLocked(kind, box)
}

func (w *hostWait) hasLocked(kind, box string) bool {
	for _, ev := range w.evs {
		if ev.Kind == kind && ev.Access != nil && ev.Access.Box == box {
			return true
		}
	}
	return false
}

func (w *hostWait) waitFor(t *testing.T, kind, box string) {
	t.Helper()
	timer := time.AfterFunc(wait, func() { w.mu.Lock(); w.cond.Broadcast(); w.mu.Unlock() })
	defer timer.Stop()
	start := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	for !w.hasLocked(kind, box) {
		if time.Since(start) > wait {
			t.Fatalf("no %s for %s at the member's host", kind, box)
		}
		w.cond.Wait()
	}
}

func detach(t *testing.T) func(*Manager) {
	return func(m *Manager) {
		if err := m.Detach(t.Context()); err != nil {
			t.Fatalf("Detach: %v", err)
		}
	}
}

// detachSetup is a member with one box from a Manager with Instance
// "daemon-1", the box running counter (and, held open across the Detach,
// so the Detach drops it).
func detachSetup(t *testing.T, spec isolation.Spec) (*fixture, *hostWait, isolation.Box, isolation.Process, *lineBuf) {
	t.Helper()
	f, att := staticFixture(t, func(c *Config) { c.Instance = "daemon-1" })
	hw := newHostWait()
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, onEvent: hw.add})
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var out lineBuf
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitLine(5)
	return f, hw, b, p, &out
}

// The consumer's ask (dun's upgrade restart): a Reattach box's background
// job, still producing output, outlives the Manager's Detach; a NEW
// Manager with the same key and Instance adopts the box, finds the SAME
// job (its id, and its pid in every line) still running, and Job replays
// its output across the gap with nothing lost; then Close releases it.
func TestADetachedManagersSuccessorAdoptsTheBoxWithItsJobStillRunning(t *testing.T) {
	spec := wipeSpec("")
	spec.Reattach, spec.Orphan = true, time.Hour
	f, hw, b, p, out := detachSetup(t, spec)
	pid, seen := counted(t, out.String())
	in := inner(t, b.ID())

	_, from := f.ev.last()
	m2 := f.successor("daemon-1", detach(t))
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	if hw.has("box.release", in) || hw.has("job.drop-kill", in) {
		t.Fatal("Detach released the box or killed its job")
	}
	nb, err := m2.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the successor's box: %v", err)
	}
	js, err := nb.Jobs(t.Context())
	if err != nil || len(js) != 1 || js[0].ID != p.ID() || js[0].Exit != nil {
		t.Fatalf("the job after the Detach: %+v %v", js, err)
	}
	var again lineBuf
	jp, err := nb.Job(t.Context(), p.ID(), 0, &again)
	if err != nil {
		t.Fatal(err)
	}
	again.waitLine(seen + 20) // across the gap and into what runs live
	jp.Detach()
	if gotPid, n := counted(t, again.String()); gotPid != pid || n < seen+20 {
		t.Errorf("replay: pid %s (was %s), %d lines (want >= %d)", gotPid, pid, n, seen+20)
	}
	nb.Close()
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	hw.waitFor(t, "box.release", in)
}

// Detach and nobody comes back: the box is an orphan at the member and
// its orphan bound ends it, Reattach or not.
func TestADetachedBoxWithNoSuccessorEndsOnItsOrphanBound(t *testing.T) {
	spec := wipeSpec("")
	spec.Reattach, spec.Orphan = true, 100*time.Millisecond
	f, hw, b, _, _ := detachSetup(t, spec)
	if err := f.m.Detach(t.Context()); err != nil {
		t.Fatal(err)
	}
	hw.waitFor(t, "box.orphan", inner(t, b.ID()))
	hw.waitFor(t, "box.release", inner(t, b.ID()))
}

// A box WITHOUT Reattach under Detach: its jobs end at the drop (the
// design's default), but the box itself stays, and the successor adopts
// it: Job is ErrGone, and the box execs.
func TestADetachKillsTheJobsOfABoxWithoutReattachButTheBoxIsAdopted(t *testing.T) {
	spec := wipeSpec("")
	spec.Orphan = time.Hour
	f, hw, b, p, _ := detachSetup(t, spec)
	in := inner(t, b.ID())
	_, from := f.ev.last()
	m2 := f.successor("daemon-1", detach(t))
	f.ev.waitFor(t, from, "member.enroll", "s-1")
	hw.waitFor(t, "job.drop-kill", in)
	nb, err := m2.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the box was not adopted: %v", err)
	}
	defer nb.Close()
	if js, _ := nb.Jobs(t.Context()); len(js) != 1 || js[0].Exit == nil {
		t.Errorf("the job after the drop: %+v", js)
	}
	if _, err := nb.Job(t.Context(), p.ID(), 0, nil); !errors.Is(err, isolation.ErrGone) {
		t.Errorf("Job after a drop kill: %v, want ErrGone", err)
	}
	if code, _ := run(t, t.Context(), nb, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Errorf("exec on the adopted box: %d", code)
	}
	if hw.has("box.release", in) {
		t.Error("the drop released the box")
	}
}

// Two LIVE Manager processes given one Instance (and one key, on one
// address: the second listens where the first does, as a reuseport
// successor would) are never last-one-wins: the second is refused at the
// member while the first's session answers member.ping, and the first
// keeps its box. Once the first is dead, the second is taken, and the box
// is its.
func TestASecondLiveManagerWithTheSameInstanceIsRefusedAtTheMember(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.Instance = "daemon-1" })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	cfg := f.cfg
	ln2 := newPipeListener()
	ev2 := newEvents()
	cfg.Listen, cfg.Events = ln2, ev2.add
	m2, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m2.Close() })
	first := f.manager()
	f.dialMu.Lock()
	f.ln = ln2 // the address now lands on the second process
	f.dialMu.Unlock()

	// The member dials the address again (as a handover's redial would)
	// and reaches the second, live claimant of the first's Instance.
	if err := first.memberFor(t, "s-1").rh.Peer().Call(t.Context(), "member.redial", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	ev, _ := ev2.waitFor(t, 0, "member.refuse", "s-1")
	if !strings.Contains(ev.Reason, "live session") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	if c := ev2.count("member.replace") + f.ev.count("member.replace") + ev2.count("member.enroll"); c != 0 {
		t.Errorf("a live session was replaced (%d member.replace or enroll)", c)
	}
	if ss := tm.sessions(); len(ss) != 1 {
		t.Errorf("member sessions %v, want the first's only", ss)
	}
	if bs, _ := first.List(t.Context(), isolation.ListOptions{}); len(bs) != 1 || bs[0].ID != b.ID() {
		t.Errorf("the first lost its box: %+v", bs)
	}
	if code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Errorf("the first's box after the refusal: %d", code)
	}
	if bs, _ := m2.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("the refused second lists the first's boxes: %+v", bs)
	}

	// The first dies: the member dials the address again, and now the
	// second is taken, and the box is its.
	_, from := ev2.last()
	first.crash()
	ev2.waitFor(t, from, "member.enroll", "s-1")
	nb, err := m2.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("the second, once the first is dead: %v", err)
	}
	nb.Close()
}
