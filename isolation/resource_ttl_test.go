package isolation

// Capacity, queueing and TTL (design §4b, "Pre-start, capacity and TTL").
// Time is a fakeClock moved by hand: nothing here sleeps.

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// acquireAsync runs b's AcquireResource in the background.
func acquireAsync(ctx context.Context, b Box, name string) <-chan error {
	ch := make(chan error, 1)
	go func() {
		_, err := b.AcquireResource(ctx, name, ResourceAcquireOptions{})
		ch <- err
	}()
	return ch
}

func waitErr(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the acquire never returned")
		return nil
	}
}

func notYet(t *testing.T, ch <-chan error, what string) {
	t.Helper()
	select {
	case err := <-ch:
		t.Fatalf("%s returned early: %v", what, err)
	default:
	}
}

func TestAtCapacityQueuesFIFOAndStartsOnRelease(t *testing.T) {
	p := newFakeRes("db")
	p.slots = 1
	h, d, evs := resHost(t, reg(p), nil)
	a, b, c := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	bDone := acquireAsync(mine(t), b, "db")
	if ev := evs.waitFor(t, "resource.queued", b.ID()); ev.Resource.Position != 1 {
		t.Fatalf("b queued at %d", ev.Resource.Position)
	}
	cDone := acquireAsync(mine(t), c, "db")
	if ev := evs.waitFor(t, "resource.queued", c.ID()); ev.Resource.Position != 2 {
		t.Fatalf("c queued at %d", ev.Resource.Position)
	}
	notYet(t, bDone, "b")
	if err := a.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, bDone); err != nil {
		t.Fatalf("b after a's release: %v", err)
	}
	evs.waitFor(t, "resource.started", b.ID())
	notYet(t, cDone, "c (b holds the slot)")
	held, _ := c.Resources(mine(t))
	if len(held) != 1 || held[0].State != ResourcePending || held[0].Position != 1 {
		t.Fatalf("c's listing: %+v", held)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := waitErr(t, cDone); err != nil {
		t.Fatalf("c: %v", err)
	}
	if ev := evs.waitFor(t, "resource.dequeued", c.ID()); ev.Resource.Reason != "granted" {
		t.Errorf("dequeued: %+v", ev.Resource)
	}
}

func TestAtCapacityRetriesAtRetryAfter(t *testing.T) {
	p := newFakeRes("db")
	p.slots, p.retry = 1, 30*time.Second
	p.live["someone-else"] = true // a holder this host does not know
	clk := newFakeClock()
	h, d, evs := resHost(t, reg(p), nil)
	h.clk = clk
	b := procBox(t, h, d, Spec{})
	done := acquireAsync(mine(t), b, "db")
	if ev := evs.waitFor(t, "resource.queued", b.ID()); ev.Resource.EstWait != 30*time.Second {
		t.Fatalf("est wait %s", ev.Resource.EstWait)
	}
	p.mu.Lock()
	delete(p.live, "someone-else")
	p.mu.Unlock()
	clk.advance(29 * time.Second)
	notYet(t, done, "the acquire before RetryAfter")
	if n := p.count("acquire"); n != 1 {
		t.Fatalf("asked %d times before RetryAfter", n)
	}
	clk.advance(time.Second)
	if err := waitErr(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestNoWaitReturnsAtCapacity(t *testing.T) {
	p := newFakeRes("db")
	p.slots, p.retry = 1, 10*time.Second
	h, d, _ := resHost(t, reg(p), nil)
	a, b := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{NoWait: true})
	var ac *AtCapacityError
	if !errors.Is(err, ErrAtCapacity) || !errors.As(err, &ac) || ac.RetryAfter != 10*time.Second || ac.Name != "db" {
		t.Fatalf("got %v", err)
	}
	// In a Spec too: the box is not handed out.
	_, _, err = h.Acquire(mine(t), Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}, Resources: []Resource{{Name: "db", NoWait: true}}})
	if !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("Spec NoWait: %v", err)
	}
}

func TestTheQueueGivesUpWithTheCtx(t *testing.T) {
	p := newFakeRes("db")
	p.slots = 1
	h, d, evs := resHost(t, reg(p), nil)
	a, b := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(mine(t))
	done := acquireAsync(ctx, b, "db")
	evs.waitFor(t, "resource.queued", b.ID())
	cancel()
	if err := waitErr(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if ev := evs.waitFor(t, "resource.dequeued", b.ID()); ev.Resource.Reason != "ctx" {
		t.Errorf("dequeued: %+v", ev.Resource)
	}
	inv, _ := h.ResourceInventory(t.Context())
	if inv[0].Queued != 0 {
		t.Errorf("still queued: %+v", inv)
	}
	if held, _ := b.Resources(mine(t)); len(held) != 0 {
		t.Errorf("still pending: %+v", held)
	}
}

func TestInventoryCountsFreeInUseQueued(t *testing.T) {
	p := capFake{newFakeRes("db")}
	p.slots = 2
	plain := newFakeRes("cache")
	clk := newFakeClock()
	h, d, evs := resHost(t, map[string]ResourceRegistration{"db": {Provider: p}, "cache": {Provider: plain}}, nil)
	h.clk = clk
	a, b, c := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	for _, x := range []Box{a, b} {
		if _, err := x.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	done := acquireAsync(mine(t), c, "db")
	evs.waitFor(t, "resource.queued", c.ID())
	clk.advance(time.Minute)
	inv, err := h.ResourceInventory(t.Context())
	if err != nil || len(inv) != 2 {
		t.Fatalf("%+v %v", inv, err)
	}
	if got := inv[0]; got.Name != "cache" || got.Free != -1 || got.InUse != -1 || got.Queued != 0 {
		t.Errorf("cache: %+v", got)
	}
	if got := inv[1]; got.Name != "db" || got.Free != 0 || got.InUse != 2 || got.Queued != 1 || got.OldestWait != time.Minute {
		t.Errorf("db: %+v", got)
	}
	_ = a.ReleaseResource(mine(t), "db", ResourceReleaseOptions{})
	if err := waitErr(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestAPendingAcquireShowsPositionAndEstimatedWait(t *testing.T) {
	p := newFakeRes("db")
	p.slots = 1
	clk := newFakeClock()
	h, d, evs := resHost(t, reg(p), nil)
	h.clk = clk
	a, b, c := procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{}), procBox(t, h, d, Spec{})
	// One hold of 3 minutes, for the estimate.
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	clk.advance(3 * time.Minute)
	if err := a.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	bDone := acquireAsync(mine(t), b, "db")
	evs.waitFor(t, "resource.queued", b.ID())
	cDone := acquireAsync(mine(t), c, "db")
	evs.waitFor(t, "resource.queued", c.ID())
	for i, x := range []Box{b, c} {
		held, err := x.Resources(mine(t))
		if err != nil || len(held) != 1 {
			t.Fatalf("%+v %v", held, err)
		}
		if g := held[0]; g.State != ResourcePending || g.Position != i+1 || g.EstWait != 3*time.Minute {
			t.Errorf("box %d: %+v", i, g)
		}
	}
	_ = a.ReleaseResource(mine(t), "db", ResourceReleaseOptions{})
	_ = waitErr(t, bDone)
	_ = b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{})
	_ = waitErr(t, cDone)
}

// --- TTL ------------------------------------------------------------------

func ttlHost(t *testing.T, r ResourceRegistration) (*LocalHost, procDriver, *hostEvents, *fakeRes, *fakeClock) {
	t.Helper()
	p := newFakeRes("db")
	r.Provider = p
	h, d, evs := resHost(t, map[string]ResourceRegistration{"db": r}, nil)
	clk := newFakeClock()
	h.clk = clk
	return h, d, evs, p, clk
}

func TestTheTTLIsCappedAtMax(t *testing.T) {
	h, d, _, _, clk := ttlHost(t, ResourceRegistration{MaxTTL: time.Hour})
	b := procBox(t, h, d, Spec{})
	f, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{TTL: 2 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if f.TTL != time.Hour || !f.Expires.Equal(clk.Now().Add(time.Hour)) {
		t.Fatalf("facts: ttl %s expires %s", f.TTL, f.Expires)
	}
	held, _ := b.Resources(mine(t))
	if !held[0].Expires.Equal(f.Expires) {
		t.Errorf("listed expiry %s", held[0].Expires)
	}
}

func TestExtendIsCapped(t *testing.T) {
	h, d, _, _, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 30 * time.Minute, MaxTTL: time.Hour})
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	start := clk.Now()
	at, err := b.ExtendResource(mine(t), "db", 10*time.Minute)
	if err != nil || !at.Equal(start.Add(40*time.Minute)) {
		t.Fatalf("extend 10m: %s %v", at, err)
	}
	at, err = b.ExtendResource(mine(t), "db", 2*time.Hour)
	if err != nil || !at.Equal(start.Add(time.Hour)) {
		t.Fatalf("extend 2h: %s %v, want capped at now + MaxTTL", at, err)
	}
	// The expiry moved: nothing happens at the old one.
	clk.advance(45 * time.Minute)
	if held, _ := b.Resources(mine(t)); len(held) != 1 {
		t.Fatal("released at the expiry an extension moved")
	}
}

func TestNoDefaultTTLLivesAsLongAsTheBox(t *testing.T) {
	h, d, _, p, clk := ttlHost(t, ResourceRegistration{})
	h.cfg.ResourceSample = 10000 * time.Hour // no samples to wade through
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	held, _ := b.Resources(mine(t))
	if !held[0].Expires.IsZero() || held[0].Facts.TTL != 0 {
		t.Fatalf("a resource with no TTL expires: %+v", held[0])
	}
	clk.advance(1000 * time.Hour)
	if held, _ := b.Resources(mine(t)); len(held) != 1 || p.count("release") != 0 {
		t.Fatalf("released with no TTL: %+v", p.Calls())
	}
	if _, err := b.ExtendResource(mine(t), "db", time.Minute); err == nil {
		t.Error("extended a resource with no TTL")
	}
}

func TestRequireTTLRefusesAnAcquireWithout(t *testing.T) {
	h, d, _, p, _ := ttlHost(t, ResourceRegistration{RequireTTL: true})
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "TTL") {
		t.Fatalf("runtime: %v", err)
	}
	if _, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "db"}}}); !errors.Is(err, ErrDenied) {
		t.Fatalf("Spec: %v", err)
	}
	if p.count("acquire") != 0 {
		t.Fatal("the provider ran")
	}
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{TTL: time.Hour}); err != nil {
		t.Fatalf("with a TTL: %v", err)
	}
}

func TestAHeartbeatExtendsUpToTheCap(t *testing.T) {
	h, d, _, _, clk := ttlHost(t, ResourceRegistration{DefaultTTL: time.Hour, MaxTTL: time.Hour})
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	start := clk.Now()
	clk.advance(30 * time.Minute)
	if err := b.HeartbeatResources(mine(t)); err != nil {
		t.Fatal(err)
	}
	held, _ := b.Resources(mine(t))
	if want := start.Add(90 * time.Minute); !held[0].Expires.Equal(want) {
		t.Fatalf("after a heartbeat at 30m: %s, want %s", held[0].Expires, want)
	}
	clk.advance(40 * time.Minute) // at 70m: past the first expiry, before the renewed one
	if held, _ := b.Resources(mine(t)); len(held) != 1 {
		t.Fatal("released at the expiry the heartbeat moved")
	}
}

func TestExpiryWithNoExecsReleases(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute})
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	clk.advance(10 * time.Minute)
	evs.waitFor(t, "resource.release", b.ID())
	if p.count("release") != 1 || p.count("destroy") != 0 {
		t.Fatalf("calls %v", p.Calls())
	}
	if held, _ := b.Resources(mine(t)); len(held) != 0 {
		t.Errorf("still held: %+v", held)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Errorf("a clean expiry tainted: %v", ts)
	}
}

func TestExpiryWithAnExecTaintsThenDestroysAfterGrace(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute, Grace: time.Minute})
	h.cfg.AllowWhenTainted = true
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	j, _ := job(t, b, "exec sleep 600")
	clk.advance(10 * time.Minute)
	waitReason(t, evs, b.ID(), "tainted")
	if ts, _ := h.Taints(t.Context()); len(ts) != 1 || ts[0].Box != b.ID() {
		t.Fatalf("taints: %+v", ts)
	}
	if p.inUse() != 1 {
		t.Fatal("destroyed before the grace")
	}
	clk.advance(time.Minute)
	waitReason(t, evs, b.ID(), "destroyed")
	if p.inUse() != 0 || p.count("destroy") != 1 {
		t.Fatalf("after the grace: %v", p.Calls())
	}
	if st, _ := j.Wait(); st.Signal == "" {
		t.Errorf("the dependent job outlived the forced destroy: %+v", st)
	}
}

func TestOnExpireKillKillsThenReleases(t *testing.T) {
	h, d, evs, p, clk := ttlHost(t, ResourceRegistration{DefaultTTL: 10 * time.Minute, OnExpire: OnExpireKill})
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	j, _ := job(t, b, "exec sleep 600")
	clk.advance(10 * time.Minute)
	waitReason(t, evs, b.ID(), "killed")
	if st, _ := j.Wait(); st.Signal == "" {
		t.Fatalf("the job was not killed: %+v", st)
	}
	if p.count("release") != 1 || p.count("destroy") != 0 {
		t.Errorf("calls %v", p.Calls())
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Errorf("kill tainted: %v", ts)
	}
}

func waitReason(t *testing.T, evs *hostEvents, box, reason string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	// The cond is woken at the deadline too: an event that never comes
	// fails the test, not hangs it.
	wake := time.AfterFunc(20*time.Second, func() { evs.mu.Lock(); evs.cond.Broadcast(); evs.mu.Unlock() })
	defer wake.Stop()
	for time.Now().Before(deadline) {
		evs.mu.Lock()
		for _, e := range evs.evs {
			if e.Kind == "resource.expired" && e.Access.Box == box && e.Resource.Reason == reason {
				evs.mu.Unlock()
				return
			}
		}
		evs.cond.Wait()
		evs.mu.Unlock()
	}
	t.Fatalf("no resource.expired %s for %s", reason, box)
}

func TestExpiringIsAnnouncedAtTheShorterOf10PctOr5Min(t *testing.T) {
	for _, tc := range []struct {
		ttl, lead time.Duration
	}{{time.Hour, 5 * time.Minute}, {10 * time.Minute, time.Minute}} {
		h, d, evs, _, clk := ttlHost(t, ResourceRegistration{DefaultTTL: tc.ttl})
		b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
		expires := clk.Now().Add(tc.ttl)
		count := func() int {
			evs.mu.Lock()
			defer evs.mu.Unlock()
			n := 0
			for _, e := range evs.evs {
				if e.Kind == "resource.expiring" && e.Access.Box == b.ID() {
					n++
					if !e.Resource.At.Equal(expires) {
						t.Errorf("expiring at %s, want %s", e.Resource.At, expires)
					}
				}
			}
			return n
		}
		clk.advance(tc.ttl - tc.lead - time.Second)
		if n := count(); n != 0 {
			t.Fatalf("ttl %s: announced %s early", tc.ttl, time.Second)
		}
		clk.advance(time.Second)
		if n := count(); n != 1 {
			t.Fatalf("ttl %s: %d announcements at %s before expiry", tc.ttl, n, tc.lead)
		}
	}
}

// --- over the wire ----------------------------------------------------------

func TestTheResourceCallsCrossTheWire(t *testing.T) {
	p := newFakeRes("db")
	p.slots, p.retry = 1, 7*time.Second
	secret := "pw-" + genSecret(t)
	h, d, _ := resHost(t, map[string]ResourceRegistration{"db": {Provider: p, DefaultTTL: time.Hour}}, nil)
	// A secret needs a tmpfs for its file; without one (macOS) the rest
	// still crosses.
	secrets := isTmpfs(os.Getenv(testResourcesDirEnv))
	p.facts = func(req ResourceRequest) ResourceFacts {
		f := ResourceFacts{Env: map[string]string{"PGUSER": "u"}}
		if secrets {
			f.Secrets = map[string]string{"PGPASSWORD": secret}
		}
		return f
	}
	var wire wireBuf
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return wireTap{Conn: b, buf: &wire}, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	sess := WithSession(t.Context(), "s1")
	b, _, err := rh.Acquire(sess, Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := b.AcquireResource(sess, "db", ResourceAcquireOptions{})
	if err != nil || f.Env["PGUSER"] != "u" || f.Expires.IsZero() {
		t.Fatalf("acquire: %+v %v", f, err)
	}
	if out := runIn(t, b, `echo "$PGPASSWORD"`); secrets && (strings.Contains(out, secret) || !strings.Contains(out, "***")) {
		t.Fatalf("over the wire, the exec's output: %q", out)
	}
	held, err := b.Resources(sess)
	if err != nil || len(held) != 1 || held[0].Name != "db" {
		t.Fatalf("resources: %+v %v", held, err)
	}
	if at, err := b.ExtendResource(sess, "db", time.Minute); err != nil || !at.After(f.Expires) {
		t.Fatalf("extend: %s %v", at, err)
	}
	if err := b.HeartbeatResources(sess); err != nil {
		t.Fatal(err)
	}
	inv, err := rh.ResourceInventory(sess)
	if err != nil || len(inv) != 1 || inv[0].Name != "db" {
		t.Fatalf("inventory: %+v %v", inv, err)
	}
	// Another session's box: at capacity, the typed error crosses.
	b2, _, err := rh.Acquire(WithSession(t.Context(), "s2"), Spec{Kind: d.kind})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b2.AcquireResource(WithSession(t.Context(), "s2"), "db", ResourceAcquireOptions{NoWait: true})
	var ac *AtCapacityError
	if !errors.As(err, &ac) || !errors.Is(err, ErrAtCapacity) || ac.RetryAfter != 7*time.Second {
		t.Fatalf("at capacity over the wire: %v", err)
	}
	// s2 on s1's box is Sideways.
	if _, err := b.AcquireResource(WithSession(t.Context(), "s2"), "db", ResourceAcquireOptions{}); err != nil {
		// b is s1's handle: the call is decided as its opener, s1.
		t.Fatalf("a handle's call is its opener's: %v", err)
	}
	j, _ := job(t, b, "exec sleep 600")
	if err := b.ReleaseResource(sess, "db", ResourceReleaseOptions{}); !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), j.ID()) {
		t.Fatalf("busy over the wire: %v", err)
	}
	if err := b.ReleaseResource(sess, "db", ResourceReleaseOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(wire.String(), secret) {
		t.Error("a resource's secret crossed the link to the client")
	}
}

func TestASessionCannotUseAnotherSessionsBoxForAResource(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	b, _, err := rh.Acquire(WithSession(t.Context(), "s1"), Spec{Kind: d.kind})
	if err != nil {
		t.Fatal(err)
	}
	// s2 opens s1's box (the owner's link may name any session; the open
	// itself is Sideways and denied without an Authorizer).
	if _, err := rh.Open(WithSession(t.Context(), "s2"), b.ID()); !errors.Is(err, ErrDenied) {
		t.Fatalf("open: %v", err)
	}
	if p.count("acquire") != 0 {
		t.Error("the provider ran")
	}
}

// wireTap keeps what the client read off the link.
type wireTap struct {
	net.Conn
	buf *wireBuf
}

type wireBuf struct{ syncBuf }

func (c wireTap) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.buf.Write(b[:n])
	return n, err
}

func TestTheFactsFileOfAWorkspaceExecCountsAsAUser(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	w, err := b.Workspace(mine(t), WorkspaceSpec{Name: "w1", Owner: me.ID})
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, w, `echo "[$DB_NAME]"`); out == "[]\n" {
		t.Fatalf("a workspace exec did not get the resource")
	}
	flag := filepath.Join(t.TempDir(), "go")
	j, _ := job(t, w, flagWait(flag))
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("a workspace job did not hold the resource: %v", err)
	}
	os.WriteFile(flag, nil, 0o600)
	j.Wait()
}
