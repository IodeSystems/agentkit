package isolation

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// counter is a job that keeps producing output: "<its pid> <n>" for
// n = 1, 2, ... every 10 ms, so a replay shows both that it is the same
// process (the pid never changes) and that nothing was lost (n has no
// gap).
var counter = []string{"sh", "-c", `i=0; while :; do i=$((i+1)); echo "$$ $i"; sleep 0.01; done`}

// counted checks out is counter's output from its first line: one pid,
// 1..n with no gap. It returns the pid and n.
func counted(t *testing.T, out string) (string, int) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if !strings.HasSuffix(out, "\n") {
		lines = lines[:len(lines)-1] // a line still being written
	}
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

// waitLines waits until out holds line n of counter's output.
func waitLines(out *syncBuf, n int) { out.waitFor(" " + strconv.Itoa(n) + "\n") }

// dropSetup is a box acquired over a link that is then DROPPED (the
// host closes the client's link, as when dund dies: no box.close), with
// a counter job and, without Reattach, a main job and a workspace job
// too. It returns the host, its events, the link and the box's id and
// job id, after the box's orphan timer started.
func dropSetup(t *testing.T, spec Spec) (*LocalHost, *hostEvents, *hostLink, string, string, int) {
	t.Helper()
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	waitLines(&out, 5)
	_, seen := counted(t, out.String())
	l.drop()
	evs.waitFor(t, "box.orphan", b.ID())
	return h, evs, l, b.ID(), p.ID(), seen
}

// The design's default (aw4): the last handle DROPPED with its link kills
// every job in the box, a main job and a workspace's included; Job on one
// is ErrGone; the box itself waits (a main job killed so does not release
// it) and a new handle execs in it. With Reattach the job runs on, the
// SAME process (its pid in every line), and Job replays everything from
// the ring with nothing lost across the gap.
func TestADroppedLinkKillsJobsUnlessReattach(t *testing.T) {
	t.Run("no reattach", func(t *testing.T) {
		h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
		var dmu sync.Mutex
		decided := map[string]bool{} // box → its main exit released it
		h.mainExitHook = func(box string, release bool) {
			dmu.Lock()
			decided[box] = release
			dmu.Unlock()
		}
		l := serveHostLink(t, h)
		rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
		b, _, err := rh.Acquire(t.Context(), boxSpec)
		if err != nil {
			t.Fatal(err)
		}
		var out, mout, wout syncBuf
		p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		mp, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Main: true, Stdout: &mout})
		if err != nil {
			t.Fatal(err)
		}
		w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: me.ID})
		if err != nil {
			t.Fatal(err)
		}
		wp, err := w.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Background: true, Stdout: &wout})
		if err != nil {
			t.Fatal(err)
		}
		waitLines(&out, 3)
		mout.waitFor("up")
		wout.waitFor("up")
		id := b.ID()
		l.drop()
		evs.waitFor(t, "box.orphan", id)
		evs.waitFor(t, "job.main-exit", id)
		// The decision is made before that event: deterministic, where a
		// box.release check here would race the release it starts.
		dmu.Lock()
		release, ok := decided[id]
		dmu.Unlock()
		if !ok || release {
			t.Errorf("the main job's drop kill released the box (decided %v, %v)", release, ok)
		}

		rh2 := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
		b2, err := rh2.Open(t.Context(), id) // waits for the kill to finish
		if err != nil {
			t.Fatalf("the box after the drop: %v", err)
		}
		defer b2.Close()
		js, err := b2.Jobs(t.Context())
		if err != nil || len(js) != 2 {
			t.Fatalf("jobs after the drop: %+v %v", js, err)
		}
		for _, j := range js {
			if j.Exit == nil {
				t.Errorf("job %s still runs after its box's last link dropped", j.ID)
			}
		}
		for _, job := range []string{p.ID(), mp.ID()} {
			if _, err := b2.Job(t.Context(), job, 0, nil); !errors.Is(err, ErrGone) {
				t.Errorf("Job %s after a drop kill: %v, want ErrGone", job, err)
			}
		}
		w2, err := b2.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: me.ID})
		if err != nil {
			t.Fatal(err)
		}
		if wj, _ := w2.Jobs(t.Context()); len(wj) != 1 || wj[0].Exit == nil {
			t.Errorf("the workspace's job after the drop: %+v", wj)
		}
		if _, err := w2.Job(t.Context(), wp.ID(), 0, nil); !errors.Is(err, ErrGone) {
			t.Errorf("a workspace Job after a drop kill: %v, want ErrGone", err)
		}
		if out := runIn(t, b2, "echo still-here"); out != "still-here\n" {
			t.Errorf("exec in the box after the drop: %q", out)
		}
	})
	t.Run("reattach", func(t *testing.T) {
		spec := boxSpec
		spec.Reattach = true
		_, evs, l, id, job, seen := dropSetup(t, spec)
		rh2 := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
		b2, err := rh2.Open(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		defer b2.Close()
		js, err := b2.Jobs(t.Context())
		if err != nil || len(js) != 1 || js[0].ID != job || js[0].Exit != nil {
			t.Fatalf("the job after the drop: %+v %v", js, err)
		}
		var again syncBuf
		jp, err := b2.Job(t.Context(), job, 0, &again)
		if err != nil {
			t.Fatal(err)
		}
		defer jp.Detach()
		waitLines(&again, seen+20) // past the gap, into what runs live
		if _, n := counted(t, again.String()); n < seen+20 {
			t.Errorf("replayed %d lines, want at least %d", n, seen+20)
		}
		if evs.has("job.drop-kill", id) {
			t.Error("a Reattach box's job was killed at the drop")
		}
	})
}

// Reattach never outlasts the orphan bound: nobody comes back, and the
// timer releases the box, its running job with it.
func TestAReattachBoxStillEndsOnItsOrphanTimer(t *testing.T) {
	spec := boxSpec
	spec.Reattach, spec.Orphan = true, 100*time.Millisecond
	h, evs, _, id, _, _ := dropSetup(t, spec)
	evs.waitFor(t, "box.release", id)
	if _, err := h.Open(WithIdentity(t.Context(), person), id); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open after the orphan bound: %v", err)
	}
	if evs.has("job.drop-kill", id) {
		t.Error("the job was killed at the drop, not by the release")
	}
}

// A CLOSE is not a drop: a handle's own Box.Close (box.close) leaves the
// jobs running even without Reattach, as before Reattach existed.
func TestAClosedHandleKeepsItsJobsWithoutReattach(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	waitLines(&out, 3)
	id := b.ID()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	evs.waitFor(t, "box.orphan", id)
	l.drop() // the link ends after: no handle is left on it to drop
	b2, err := h.Open(WithIdentity(t.Context(), person), id)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if js, _ := b2.Jobs(t.Context()); len(js) != 1 || js[0].ID != p.ID() || js[0].Exit != nil {
		t.Errorf("a close killed the job: %+v", js)
	}
	if evs.has("job.drop-kill", id) {
		t.Error("a close was taken for a drop")
	}
}

// Only the LAST handle's drop counts: a drop that leaves another handle
// open kills nothing.
func TestADropThatLeavesAHandleOpenKillsNothing(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	waitLines(&out, 3)
	local, err := h.Open(WithIdentity(t.Context(), person), b.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	l.drop()
	// The drop's handle is gone once the host's link is: a call there
	// fails. Then the box is still attached, its job running.
	pollUntil(t, func() bool {
		info, _ := local.Info(t.Context())
		js, _ := local.Jobs(t.Context())
		return info.Attached && len(js) == 1 && js[0].Exit == nil && hostHandles(h, b.ID()) == 1
	}, "the box to keep one handle and its job")
	if evs.has("job.drop-kill", b.ID()) || evs.has("box.orphan", b.ID()) {
		t.Error("a drop that left a handle open killed or orphaned the box")
	}
}

// person is the host's owner in process: it may open a box a link's
// session acquired.
var person = Identity{ID: "person", Owner: true}

// hostHandles is box id's open handle count at h.
func hostHandles(h *LocalHost, id string) int {
	b := h.box(id)
	if b == nil {
		return -1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.handles
}

// pollUntil polls cond on a ticker (bounded), for a state with no event
// of its own (a handle count going down).
func pollUntil(t *testing.T, cond func() bool, what string) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	for !cond() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}
