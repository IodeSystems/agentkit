package isolation

// The answers given to aw4 about a resource's queue, its expiry and what
// reclaims it, each pinned by a test (design §4b), and TTL and NoWait as
// AcquireResource ARGUMENTS across a RemoteHost link: a ctx value would
// cross only if every hop re-serialized it. Time is a fakeClock; nothing
// here sleeps.

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// wireBox is a box of h's acquired over a ServeHost link, as session s.
func wireBox(t *testing.T, h *LocalHost, d procDriver, s string) Box {
	t.Helper()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	b, _, err := rh.Acquire(WithSession(t.Context(), s), Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A TTL asked over a link is the host's: the expiry it records (and
// lists) is the asked TTL from the acquire, and at it the host releases
// the resource. A registration with no DefaultTTL would otherwise keep it
// for the box's life, so a TTL lost on the way shows.
func TestATTLAskedOverTheLinkIsTheExpiryTheHostRecordsAndKeeps(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{})
	h.cfg.ResourceSample = 10000 * time.Hour
	b := wireBox(t, h, d, "s1")
	sess := WithSession(t.Context(), "s1")
	start := clk.Now()
	f, err := b.AcquireResource(sess, "db", ResourceAcquireOptions{TTL: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if want := start.Add(30 * time.Minute); f.TTL != 30*time.Minute || !f.Expires.Equal(want) {
		t.Fatalf("facts: ttl %s expires %s, want 30m at %s", f.TTL, f.Expires, want)
	}
	lb := h.box(b.ID())
	if lb == nil {
		t.Fatalf("the host has no box %s", b.ID())
	}
	if held := h.heldResources(lb); len(held) != 1 || !held[0].Expires.Equal(f.Expires) {
		t.Fatalf("the host's record: %+v", held)
	}
	clk.advance(30 * time.Minute)
	evs.waitFor(t, "resource.release", b.ID())
	if p.count("release") != 1 {
		t.Fatalf("calls %v", p.Calls())
	}
}

// NoWait asked over a link answers *AtCapacityError at once: the acquire
// never joins the queue (no resource.queued) and returns before its ctx
// ends. Lost on the way, it would wait for the slot.
func TestNoWaitAskedOverTheLinkFailsAtOnceInsteadOfQueueing(t *testing.T) {
	p := newFakeRes("db")
	p.slots, p.retry = 1, 7*time.Second
	h, d, evs := resHost(t, reg(p), nil)
	a := procBox(t, h, d, Spec{})
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	b := wireBox(t, h, d, "s2")
	ctx, cancel := context.WithTimeout(WithSession(t.Context(), "s2"), 10*time.Second)
	defer cancel()
	_, err := b.AcquireResource(ctx, "db", ResourceAcquireOptions{NoWait: true})
	var ac *AtCapacityError
	if !errors.As(err, &ac) || ac.RetryAfter != 7*time.Second || ctx.Err() != nil {
		t.Fatalf("got %v (ctx %v), want *AtCapacityError at once", err, ctx.Err())
	}
	if evs.has("resource.queued", b.ID()) {
		t.Error("a NoWait acquire joined the queue")
	}
}

// --- the queue -------------------------------------------------------------

// A queued acquire whose ctx ends leaves at once and holds no place: the
// one behind it is next (its Position, read live, moves up) and it is the
// one a freed slot goes to.
func TestACanceledWaiterLeavesAndTheNextOneAdvances(t *testing.T) {
	p := newFakeRes("db")
	p.slots = 1
	h, d, evs := resHost(t, reg(p), nil)
	a, b, c := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	bctx, cancel := context.WithCancel(mine(t))
	bDone := acquireAsync(bctx, b, "db")
	evs.waitFor(t, "resource.queued", b.ID())
	cDone := acquireAsync(mine(t), c, "db")
	if ev := evs.waitFor(t, "resource.queued", c.ID()); ev.Resource.Position != 2 {
		t.Fatalf("c queued at %d", ev.Resource.Position)
	}
	cancel()
	if err := waitErr(t, bDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("b: %v", err)
	}
	held, _ := c.Resources(mine(t))
	if len(held) != 1 || held[0].State != ResourcePending || held[0].Position != 1 {
		t.Fatalf("c after b left: %+v, want pending at 1", held)
	}
	if err := a.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, cDone); err != nil {
		t.Fatalf("c: %v", err)
	}
	if held, _ := b.Resources(mine(t)); len(held) != 0 {
		t.Errorf("b kept something: %+v", held)
	}
}

// --- expiry ----------------------------------------------------------------

// An Extend that lands once the expiry has begun (here: while the
// provider's Release runs) is ErrGone, never a success the expiry then
// undoes; a heartbeat is told the same.
func TestAnExtendAfterTheExpiryBeganIsGoneNotASuccess(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute})
	h.cfg.ResourceSample = 10000 * time.Hour
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	inRelease, unblock := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.mu.Lock()
	p.relHook = func() { once.Do(func() { close(inRelease); <-unblock }) }
	p.mu.Unlock()
	clk.advance(10 * time.Minute)
	select {
	case <-inRelease:
	case <-time.After(20 * time.Second):
		t.Fatal("the expiry never released")
	}
	_, xerr := b.ExtendResource(mine(t), "db", time.Hour)
	herr := b.HeartbeatResources(mine(t))
	close(unblock)
	if !errors.Is(xerr, ErrGone) {
		t.Errorf("extend during the expiry: %v, want ErrGone", xerr)
	}
	if !errors.Is(herr, ErrGone) {
		t.Errorf("heartbeat during the expiry: %v, want ErrGone", herr)
	}
	waitReason(t, evs, b.ID(), "released")
	if held, _ := b.Resources(mine(t)); len(held) != 0 {
		t.Errorf("still held: %+v", held)
	}
}

// An Extend that lands first wins outright: the expiry it moved does
// nothing, and the resource lives to the expiry Extend returned.
func TestAnExtendBeforeTheExpiryKeepsTheResourceToTheNewExpiry(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute})
	h.cfg.ResourceSample = 10000 * time.Hour
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	clk.advance(10*time.Minute - time.Second)
	at, err := b.ExtendResource(mine(t), "db", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clk.advance(time.Second)
	if p.count("release") != 0 || evs.has("resource.expired", b.ID()) {
		t.Fatalf("expired at the old expiry: %v", p.Calls())
	}
	clk.advance(at.Sub(clk.Now()))
	waitReason(t, evs, b.ID(), "released")
}

// A prestart resource's expiry names the action that ran, as a runtime
// one's does: "killed" (the box released at once) or "tainted".
func TestAPrestartExpiryNamesTheOnExpireActionThatRan(t *testing.T) {
	for _, c := range []struct{ onExpire, reason string }{{OnExpireKill, "killed"}, {OnExpireTaint, "tainted"}} {
		h, d, evs, _, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute, OnExpire: c.onExpire, Grace: time.Minute})
		h.cfg.ResourceSample = 10000 * time.Hour
		b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db", Phase: PhasePrestart}}})
		clk.advance(10 * time.Minute)
		waitReason(t, evs, b.ID(), c.reason)
		if c.onExpire == OnExpireTaint {
			clk.advance(time.Minute)
		}
		evs.waitFor(t, "box.release", b.ID())
	}
}

// --- reclaim ---------------------------------------------------------------

// A box whose agent dies with a resource held gives it back at once,
// while the host lives: the box's end releases it, with no TTL (it has
// none) and no host restart.
func TestABoxWhoseAgentDiesReleasesItsResourcesAtOnce(t *testing.T) {
	h, d, evs, p, _ := ttlHost(t, ResourceRegistration{})
	h.cfg.ResourceSample = 10000 * time.Hour
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	if p.inUse() != 1 {
		t.Fatal("not held")
	}
	// The box agent is the exec's parent: kill it, as a crash would. The
	// Exec's own reply races the agent's death ("isolation: closed"), so
	// its error says nothing: the box.release below is the check.
	_, _ = b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "kill -9 $PPID"}, Background: true})
	ev := evs.waitFor(t, "box.release", b.ID())
	if ev.Access.Target != "ended" {
		t.Errorf("box.release: %q, want the box's own end", ev.Access.Target)
	}
	if p.inUse() != 0 || p.count("release")+p.count("destroy") == 0 {
		t.Fatalf("still held after the box died: %v", p.Calls())
	}
	if ev.Cleanup == nil || len(ev.Cleanup.Resources) != 1 || ev.Cleanup.Resources[0].Name != "db" {
		t.Errorf("the report does not name it: %+v", ev.Cleanup)
	}
}

// --- the facts directory ---------------------------------------------------

// ISOLATION_RESOURCES is in a box's env only when the box can take a
// resource: its kind has a facts directory of its own and the host has a
// registration (or the Spec names a resource). A host with none gives
// boxes the env they had before resources existed (docker's env.clean
// claim is checked against exactly that).
func TestABoxOnAHostWithNoResourcesHasNoFactsDirInItsEnv(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	b := procBox(t, h, d, Spec{})
	if out := runIn(t, b, `echo "[$ISOLATION_RESOURCES]"`); out != "[]\n" {
		t.Errorf("a box on a host with no resources: %q", out)
	}
	h2, d2, _ := resHost(t, reg(newFakeRes("db")), nil)
	b2 := procBox(t, h2, d2, Spec{})
	if out := runIn(t, b2, `echo "[$ISOLATION_RESOURCES]"`); out == "[]\n" {
		t.Error("a box on a host with a registration has no facts directory")
	}
}

// A kind with no facts directory of its own (KindHost: its /run is the
// host's, shared by every box) takes no resource, said plainly: a Spec
// naming one is refused before anything is acquired, a runtime acquire
// before the provider runs, and its env does not advertise a directory.
func TestAKindWithNoFactsDirOfItsOwnRefusesResources(t *testing.T) {
	p := newFakeRes("db")
	h, _, _ := resHost(t, reg(p), nil)
	_, _, err := h.Acquire(mine(t), Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}, Resources: []Resource{{Name: "db"}}})
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "facts directory") {
		t.Fatalf("Spec.Resources on a host box: %v", err)
	}
	b, _, err := h.Acquire(mine(t), Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("runtime acquire on a host box: %v", err)
	}
	if out := runIn(t, b, `echo "[$ISOLATION_RESOURCES]"`); out != "[]\n" {
		t.Errorf("a host box advertises a facts directory: %q", out)
	}
	if n := p.count("acquire"); n != 0 {
		t.Errorf("the provider ran %d times for a box that cannot take it", n)
	}
}
