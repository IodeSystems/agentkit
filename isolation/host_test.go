package isolation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// hostEvents collects a LocalHost's events for a test to wait on.
type hostEvents struct {
	mu   sync.Mutex
	cond *sync.Cond
	evs  []Event
}

func newHostEvents() *hostEvents {
	e := &hostEvents{}
	e.cond = sync.NewCond(&e.mu)
	return e
}

func (e *hostEvents) add(ev Event) {
	e.mu.Lock()
	e.evs = append(e.evs, ev)
	e.cond.Broadcast()
	e.mu.Unlock()
}

// waitFor returns the first event of kind for box (any box when ""), or
// fails the test after a bound.
func (e *hostEvents) waitFor(t *testing.T, kind, box string) Event {
	t.Helper()
	deadline := time.AfterFunc(20*time.Second, func() { e.mu.Lock(); e.cond.Broadcast(); e.mu.Unlock() })
	defer deadline.Stop()
	start := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		for _, ev := range e.evs {
			if ev.Kind == kind && (box == "" || (ev.Access != nil && ev.Access.Box == box)) {
				return ev
			}
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("no %s event for %q", kind, box)
		}
		e.cond.Wait()
	}
}

func (e *hostEvents) has(kind, box string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.ContainsFunc(e.evs, func(ev Event) bool { return ev.Kind == kind && ev.Access != nil && ev.Access.Box == box })
}

func newTestHost(t *testing.T, cfg LocalHostConfig) (*LocalHost, *hostEvents) {
	t.Helper()
	needBwrap(t, NetEgress)
	evs := newHostEvents()
	cfg.AgentPath = agentPath(t)
	cfg.OnEvent = evs.add
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

var me = Identity{ID: "session-a"}

func acquire(t *testing.T, h *LocalHost, spec Spec) Box {
	t.Helper()
	if spec.Kind == "" {
		spec.Kind = KindBwrap
	}
	if spec.Env == nil {
		spec.Env = []string{"PATH=/usr/bin:/bin"}
	}
	b, _, err := h.Acquire(WithIdentity(t.Context(), me), spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runIn(t *testing.T, s Scope, script string) string {
	t.Helper()
	var out, errb syncBuf
	p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	return out.String() + errb.String()
}

// hostHasProcess reports whether a process whose argv holds marker runs
// anywhere on the host (box pids are namespaced; the host sees them all).
func hostHasProcess(marker string) bool {
	ds, _ := os.ReadDir("/proc")
	for _, d := range ds {
		b, err := os.ReadFile(filepath.Join("/proc", d.Name(), "cmdline"))
		if err == nil && bytes.Contains(b, []byte(marker)) {
			return true
		}
	}
	return false
}

func marker(t *testing.T) string {
	b := make([]byte, 6)
	rand.Read(b)
	return "isolation-escapee-" + hex.EncodeToString(b)
}

// Release kills everything the box ran (proc.reap): a running background
// job, and a process that left its job's group with setsid.
func TestReleaseReapsARunningJobAndASetsidEscapee(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	m := marker(t)
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "exec sleep 600"}, Background: true, Name: "job"}); err != nil {
		t.Fatal(err)
	}
	// The marker is in the script, so the escapee's own sh holds it in its
	// argv (dash has no exec -a; "; :" keeps sh from exec'ing sleep).
	// The foreground waits until the escapee has left its group (it writes
	// the ready file after setsid), or the group kill at the foreground's
	// exit could beat the escape.
	out := runIn(t, b, `setsid sh -c 'touch /tmp/escaped; sleep 600; : `+m+`' </dev/null >/dev/null 2>&1 &
		while [ ! -e /tmp/escaped ]; do :; done; echo started`)
	if !strings.Contains(out, "started") {
		t.Fatal(out)
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.Now().Add(10 * time.Second); !hostHasProcess(m); <-tick.C {
		if time.Now().After(deadline) {
			t.Fatal("the escapee never showed up on the host")
		}
	}
	if _, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if hostHasProcess(m) {
		t.Error("the setsid escapee outlived Release")
	}
	if ls, _ := h.List(t.Context(), ListOptions{}); len(ls) != 0 {
		t.Errorf("listed after release: %+v", ls)
	}
}

// dun's session shape: the main job is a long-lived pty process with HOME
// in a leased dir; when it exits the box is released.
func TestTheMainJobsExitReleasesItsBox(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	home := t.TempDir()
	b := acquire(t, h, Spec{Mounts: []Mount{{Src: home, RW: true}}, Env: []string{"PATH=/usr/bin:/bin", "HOME=" + home}})
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo "home=$HOME"; touch "$HOME/was-here"; read x`},
		Main: true, Name: "session", Pty: &PtySize{Rows: 24, Cols: 80}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("home=" + home)
	io.WriteString(p.Stdin(), "\n") // the session ends
	evs.waitFor(t, "job.main-exit", b.ID())
	evs.waitFor(t, "box.release", b.ID())
	if _, err := os.Stat(filepath.Join(home, "was-here")); err != nil {
		t.Errorf("the session's HOME write did not land: %v", err)
	}
	if ls, _ := h.List(t.Context(), ListOptions{}); len(ls) != 0 {
		t.Errorf("listed after the main job exited: %+v", ls)
	}
}

// The invariant: nothing in a box reaches its host agent's link. The box
// agent is the parent of every exec; its /proc fds and environ are closed
// to them (PR_SET_DUMPABLE 0), for a main job too.
func TestABoxProcessCannotReachTheAgentsLink(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	probe := `ls /proc/$PPID/fd >/dev/null 2>&1 && echo FD-LISTED
		cat /proc/$PPID/fd/0 </dev/null >/dev/null 2>&1 && echo FD-OPENED
		cat /proc/$PPID/environ >/dev/null 2>&1 && echo ENV-READ
		echo end`
	if out := runIn(t, b, probe); out != "end\n" {
		t.Errorf("exec reached the agent:\n%s", out)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", probe}, Main: true, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if out.String() != "end\n" {
		t.Errorf("the main job reached the agent:\n%s", out.String())
	}
}

// dund's restart: its link (a handle) drops, it comes back with Open, and
// the main job never stopped.
func TestDroppingAClientAndReopeningKeepsTheMainJobRunning(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	b := acquire(t, h, Spec{})
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; read x; echo bye"}, Main: true, Name: "session", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("up")
	id, job := b.ID(), p.ID()
	b.Close() // dund goes away
	evs.waitFor(t, "box.orphan", id)
	if ls, _ := h.List(t.Context(), ListOptions{}); len(ls) != 1 || ls[0].Attached {
		t.Fatalf("want one detached box: %+v", ls)
	}
	b2, err := h.Open(WithIdentity(t.Context(), me), id) // the new dund
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	js, err := b2.Jobs(t.Context())
	if err != nil || len(js) != 1 || js[0].ID != job || js[0].Exit != nil {
		t.Fatalf("the main job after reopen: %+v %v", js, err)
	}
	var again syncBuf
	jp, err := b2.Job(t.Context(), job, 0, &again)
	if err != nil {
		t.Fatal(err)
	}
	again.waitFor("up")
	io.WriteString(jp.Stdin(), "\n")
	again.waitFor("bye")
	evs.waitFor(t, "box.release", id)
}

// The orphan timer starts only when the LAST handle closes, and releases
// the box when nobody comes back.
func TestTheOrphanTimerStartsAtTheLastDetachAndReleases(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Orphan: 50 * time.Millisecond})
	b2, err := h.Open(WithIdentity(t.Context(), me), b.ID())
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if info, _ := b2.Info(t.Context()); !info.Attached || evs.has("box.orphan", b.ID()) {
		t.Fatalf("one handle closed of two, and the box is orphaned: %+v", info)
	}
	b2.Close()
	evs.waitFor(t, "box.orphan", b.ID())
	evs.waitFor(t, "box.release", b.ID())
	if _, err := h.Open(WithIdentity(t.Context(), me), b.ID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("opened a released box: %v", err)
	}
}

// A box is found again by its Labels (the recovery key) and reopened.
func TestABoxIsRecoveredByItsLabels(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	b := acquire(t, h, Spec{Labels: map[string]string{"session": "s-42", "project": "dun"}})
	b.Close()
	ls, _ := h.List(t.Context(), ListOptions{})
	i := slices.IndexFunc(ls, func(bi BoxInfo) bool { return bi.Spec.Labels["session"] == "s-42" })
	if i < 0 {
		t.Fatalf("not listed by label: %+v", ls)
	}
	b2, err := h.Open(WithIdentity(t.Context(), me), ls[i].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if out := runIn(t, b2, "echo alive"); out != "alive\n" {
		t.Errorf("%q", out)
	}
}

// Another session's box is sideways: with no Authorizer, it cannot be
// opened or released.
func TestAnotherSessionCannotOpenOrReleaseTheBox(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	defer b.Close()
	other := WithIdentity(t.Context(), Identity{ID: "session-b"})
	if _, err := h.Open(other, b.ID()); !errors.Is(err, ErrDenied) {
		t.Errorf("open: %v", err)
	}
	if _, err := h.Release(other, b.ID(), ReleaseOptions{Discard: true}); !errors.Is(err, ErrDenied) {
		t.Errorf("release: %v", err)
	}
	// The person who owns the host may.
	if _, err := h.Open(WithIdentity(t.Context(), Identity{ID: "carl", Owner: true}), b.ID()); err != nil {
		t.Errorf("owner: %v", err)
	}
	if _, err := h.Root(other); !errors.Is(err, ErrDenied) {
		t.Errorf("root: %v", err)
	}
}

// A pushed tree's changes are never lost by omission: Release refuses
// without Apply or Discard, and Apply gets the tar and the deletions.
func TestReleaseOfAPushedTreeWantsApplyOrDiscard(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	work := t.TempDir()
	b := acquire(t, h, Spec{Mounts: []Mount{{Src: work, RW: true}}})
	dir := filepath.Join(work, "tree")
	if err := b.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1", "b": "2"}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, b, "echo changed > "+dir+"/a; rm "+dir+"/b")
	ctx := WithIdentity(t.Context(), me)
	if _, err := h.Release(ctx, b.ID(), ReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("want a refusal: %v", err)
	}
	var gotTar int64
	var gotDeleted []string
	_, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: func(_ TreeRef, tar io.Reader, deleted []string) error {
		gotTar, _ = io.Copy(io.Discard, tar)
		gotDeleted = deleted
		return nil
	}})
	if err != nil || gotTar == 0 || !slices.Equal(gotDeleted, []string{"b"}) {
		t.Errorf("%v tar=%d deleted=%v", err, gotTar, gotDeleted)
	}
}

func TestTheRootBoxIsTheOwnersAndUnconfined(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{Root: LocalConfig{Env: []string{"PATH=" + os.Getenv("PATH")}, Dir: t.TempDir()}})
	r, err := h.Root(WithIdentity(context.Background(), Identity{ID: "carl", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if out := runIn(t, r, "ls -A "+home+" | wc -l"); strings.TrimSpace(out) == "0" {
		t.Errorf("the root box does not see the host's home: %q", out)
	}
}
