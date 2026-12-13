package isolation

// A box's release runs once and every caller gets its report (release.go).
// These run on a test-proc box whose driver hands back a fixed report, and
// hold the release in flight with LocalHost.releaseHook: no sleeps.

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

// reportDriver is a test-proc box whose Release says rep (the proc box
// checks nothing of its own), and counts how often it was asked.
type reportDriver struct {
	procDriver
	rep      CleanupReport
	releases *atomic.Int32
}

func (d reportDriver) Start(ctx context.Context, spec Spec, agent string) (*Started, error) {
	st, err := d.procDriver.Start(ctx, spec, agent)
	if err != nil {
		return nil, err
	}
	inner := st.Release
	st.Release = func() (CleanupReport, error) {
		d.releases.Add(1)
		_, err := inner() // its scratch
		return d.rep, err
	}
	return st, nil
}

// dirtyLeft is a report a check ran and failed: one process left, named.
var dirtyLeft = CleanupReport{Reaped: true, ScratchRemoved: true,
	ProcessesLeft: []LeftProcess{{PID: 42, Argv: []string{"/home/me/secret-tool"}}}}

func registerReporting(t *testing.T, rep CleanupReport) reportDriver {
	t.Helper()
	k := Kind("test-proc-report")
	d := reportDriver{procDriver: procDriver{kind: k, starts: &atomic.Int32{}, mu: &sync.Mutex{}, last: &Spec{}, scratches: &[]string{}},
		rep: rep, releases: &atomic.Int32{}}
	Register(d)
	clearProbes()
	t.Cleanup(func() {
		driversMu.Lock()
		delete(drivers, k)
		driversMu.Unlock()
		clearProbes()
	})
	return d
}

// releaseHold holds a box's release in flight: started gets the why of
// each run that began, waiting a signal per caller (of why "released") that
// began to wait on it, and the run goes on once proceed is closed.
type releaseHold struct {
	started chan string
	waiting chan struct{}
	proceed chan struct{}
	onWait  func() // called as a "released" caller begins to wait
	runs    atomic.Int32
}

func holdReleases(h *LocalHost) *releaseHold {
	r := &releaseHold{started: make(chan string, 4), waiting: make(chan struct{}, 4), proceed: make(chan struct{})}
	h.releaseHook = func(box, why string, first bool) {
		if first {
			r.started <- why
			if r.runs.Add(1) == 1 {
				<-r.proceed // only the first run is held: a second is the bug
			}
			return
		}
		if why != "released" {
			return // the box's own "ended" watch, which waits too
		}
		if r.onWait != nil {
			r.onWait()
		}
		r.waiting <- struct{}{}
	}
	return r
}

// awaitWaiter returns once a caller waits on the run in flight, and fails
// at once if that caller started a second run instead.
func (r *releaseHold) awaitWaiter(t *testing.T) {
	t.Helper()
	select {
	case <-r.waiting:
	case why := <-r.started:
		close(r.proceed) // let both runs end, so the test can
		t.Fatalf("a second release ran (%q) while the first was in flight", why)
	}
}

func reportHost(t *testing.T, rep CleanupReport) (*LocalHost, reportDriver, *hostEvents) {
	t.Helper()
	d := registerReporting(t, rep)
	evs := newHostEvents()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, d, evs
}

func acquireReporting(t *testing.T, h *LocalHost, d reportDriver) Box {
	t.Helper()
	b, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type released struct {
	rep CleanupReport
	err error
}

// The bug: the second of two Releases got an all-NotChecked report and no
// error while the first's check was still running.
func TestTwoConcurrentReleasesGetOneReportAndTheLateOneIsGone(t *testing.T) {
	h, d, _ := reportHost(t, dirtyLeft)
	hold := holdReleases(h)
	b := acquireReporting(t, h, d)
	ctx := WithIdentity(t.Context(), me)
	first, late := make(chan released, 1), make(chan released, 1)
	go func() {
		rep, err := h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
		first <- released{rep, err}
	}()
	if why := <-hold.started; why != "released" {
		t.Fatalf("the run began as %q", why)
	}
	go func() {
		rep, err := h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
		late <- released{rep, err}
	}()
	hold.awaitWaiter(t) // the second is waiting on the first, in flight
	close(hold.proceed)
	a, z := <-first, <-late
	if !errors.Is(a.err, ErrDirty) || errors.Is(a.err, ErrGone) {
		t.Errorf("the caller that ran the release: %v", a.err)
	}
	if !errors.Is(z.err, ErrGone) || !errors.Is(z.err, ErrNotFound) {
		t.Errorf("the late caller was not told it did not run the release: %v", z.err)
	}
	if len(z.rep.NotChecked) != 0 || z.rep.Box != b.ID() || len(z.rep.ProcessesLeft) != 1 {
		t.Errorf("the late caller's report is not the check's: %+v", z.rep)
	}
	if !reflect.DeepEqual(a.rep, z.rep) {
		t.Errorf("two reports for one release:\n%+v\n%+v", a.rep, z.rep)
	}
	if n := d.releases.Load(); n != 1 {
		t.Errorf("the release ran %d times", n)
	}
	// After it finished: the same report, still ErrGone.
	rep, err := h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrGone) || !reflect.DeepEqual(rep, a.rep) {
		t.Errorf("after the release: %+v %v", rep, err)
	}
	if _, err := h.Release(ctx, "box-never", ReleaseOptions{Discard: true}); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrGone) {
		t.Errorf("a box never known: %v", err)
	}
}

// dun's case: the main job exited and the host is releasing the box when
// the engine's own Release arrives. It gets the real check, not NotChecked.
func TestAReleaseRacingTheMainJobsExitGetsTheRealReport(t *testing.T) {
	h, d, evs := reportHost(t, dirtyLeft)
	hold := holdReleases(h)
	b := acquireReporting(t, h, d)
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "exit 0"}, Main: true, Name: "session"}); err != nil {
		t.Fatal(err)
	}
	if why := <-hold.started; why != "main exited" {
		t.Fatalf("the run began as %q", why)
	}
	evs.waitFor(t, "job.main-exit", b.ID())
	late := make(chan released, 1)
	go func() {
		rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true})
		late <- released{rep, err}
	}()
	hold.awaitWaiter(t)
	close(hold.proceed)
	z := <-late
	if !errors.Is(z.err, ErrGone) {
		t.Errorf("the engine's Release: %v", z.err)
	}
	ev := evs.waitFor(t, "box.release", b.ID())
	if len(z.rep.NotChecked) != 0 || !z.rep.Dirty() || !reflect.DeepEqual(z.rep, *ev.Cleanup) {
		t.Errorf("the engine got %+v, the release found %+v", z.rep, *ev.Cleanup)
	}
	if n := d.releases.Load(); n != 1 {
		t.Errorf("the release ran %d times", n)
	}
}

// Over a link the late caller's report rides beside its ErrGone, and a
// session (not the host's owner) gets it redacted exactly as it would have
// got its own: the counts, not the owner's pids and argv.
func TestALateRemoteReleaseGetsTheReportRedactedForASession(t *testing.T) {
	h, d, _ := reportHost(t, dirtyLeft)
	hold := holdReleases(h)
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{})
	sess := WithSession(t.Context(), "s1")
	b, _, err := rh.Acquire(sess, Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	first := make(chan released, 1)
	go func() {
		rep, err := h.Release(WithIdentity(t.Context(), Identity{ID: "owner", Owner: true}), id, ReleaseOptions{Discard: true})
		first <- released{rep, err}
	}()
	<-hold.started
	late := make(chan released, 1)
	go func() {
		rep, err := rh.Release(sess, id, ReleaseOptions{Discard: true})
		late <- released{rep, err}
	}()
	hold.awaitWaiter(t)
	close(hold.proceed)
	a, z := <-first, <-late
	if !errors.Is(a.err, ErrDirty) {
		t.Fatalf("the first: %v", a.err)
	}
	if !errors.Is(z.err, ErrGone) || !errors.Is(z.err, ErrNotFound) {
		t.Errorf("the session over the link: %v", z.err)
	}
	if !reflect.DeepEqual(z.rep, a.rep.Redacted()) || z.rep.ProcessesLeft != nil || z.rep.Left.Processes != 1 {
		t.Errorf("the session got %+v, want the redacted %+v", z.rep, a.rep.Redacted())
	}
	// The owner, late, over the link: the whole report.
	rep, err := rh.Release(t.Context(), id, ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrGone) || !reflect.DeepEqual(rep, a.rep) {
		t.Errorf("the owner late over the link: %+v %v", rep, err)
	}
	if _, err := rh.Release(t.Context(), "box-never", ReleaseOptions{Discard: true}); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrGone) {
		t.Errorf("a box never known, over the link: %v", err)
	}
}

// A caller whose ctx ends while it waits gets ctx.Err(), never a report it
// did not see finish; once it has, a new Release gets the report.
func TestAWaitingReleaseWhoseCtxEndsGetsCtxErr(t *testing.T) {
	h, d, _ := reportHost(t, CleanupReport{Clean: true, Reaped: true, ScratchRemoved: true})
	hold := holdReleases(h)
	b := acquireReporting(t, h, d)
	first := make(chan released, 1)
	go func() {
		rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true})
		first <- released{rep, err}
	}()
	<-hold.started
	wctx, cancel := context.WithCancel(WithIdentity(t.Context(), me))
	hold.onWait = cancel // the waiter's ctx ends as it begins to wait
	rep, err := h.Release(wctx, b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(rep, CleanupReport{}) {
		t.Errorf("a waiter whose ctx ended: %+v %v", rep, err)
	}
	close(hold.proceed)
	a := <-first
	if a.err != nil || !a.rep.Clean {
		t.Fatalf("the first: %+v %v", a.rep, a.err)
	}
	rep, err = h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrGone) || !reflect.DeepEqual(rep, a.rep) {
		t.Errorf("after: %+v %v", rep, err)
	}
}

// The host remembers a bounded number of released boxes: the oldest past
// releasedKept is ErrNotFound again, not held forever.
func TestReleasedBoxesAreRememberedUpToABound(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for i := range releasedKept + 1 {
		r := &releaseRun{done: make(chan struct{}), ran: true, rep: CleanupReport{Box: fmt.Sprint("box-", i)}}
		close(r.done)
		h.forget(&localBox{id: fmt.Sprint("box-", i)}, r)
	}
	if len(h.released) != releasedKept {
		t.Errorf("remembers %d", len(h.released))
	}
	ctx := WithIdentity(t.Context(), Identity{Owner: true})
	if _, err := h.Release(ctx, "box-0", ReleaseOptions{}); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrGone) {
		t.Errorf("the oldest: %v", err)
	}
	if rep, err := h.Release(ctx, "box-1", ReleaseOptions{}); !errors.Is(err, ErrGone) || rep.Box != "box-1" {
		t.Errorf("the next: %+v %v", rep, err)
	}
}
