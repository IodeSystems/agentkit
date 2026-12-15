package isolation

import (
	"testing"
	"time"
)

// liveTimers is the clock's timers not yet stopped or fired.
func (c *fakeClock) liveTimers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, t := range c.timers {
		if !t.stopped {
			n++
		}
	}
	return n
}

// A released box's expiry timers (an approval's Until, a grant layer's
// Expires) were left armed until their time: held for up to the
// approval's whole window by a box that was gone. The release stops
// them, none fires after it, and one armed after the release (a re-arm
// racing it) is never left armed.
func TestNoExpiryTimerOfAReleasedBoxIsLeftToFire(t *testing.T) {
	h, evs := plainHost(t)
	clk := newFakeClock()
	h.clk = clk
	ctx := WithIdentity(t.Context(), me)
	b, _, err := h.Acquire(ctx, plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	lb := h.box(b.ID())
	base := clk.liveTimers()
	lb.armSysExpiry(clk.Now().Add(time.Hour))
	lb.armGrantExpiry(clk.Now().Add(2 * time.Hour))
	if got := clk.liveTimers() - base; got != 2 {
		t.Fatalf("%d timers armed, want 2", got)
	}
	if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	if got := clk.liveTimers(); got != 0 {
		t.Fatalf("%d timers still armed after the release", got)
	}
	lb.armSysExpiry(clk.Now().Add(time.Hour)) // a late re-arm
	if got := clk.liveTimers(); got != 0 {
		t.Fatalf("a timer armed after the release is live (%d)", got)
	}
	fired := 0
	clk.mu.Lock()
	for _, ft := range clk.timers {
		f := ft.f
		ft.f = func() { fired++; f() }
	}
	clk.mu.Unlock()
	clk.advance(3 * time.Hour)
	if fired != 0 || evs.has("box.grant-expired", b.ID()) || evs.has("box.syscalls-expired", b.ID()) {
		t.Fatalf("%d timers fired after the release", fired)
	}
}

// A timer that fires leaves the box's set: a live box re-armed many
// times does not hold every past timer until its release.
func TestAFiredExpiryTimerLeavesTheBoxsSet(t *testing.T) {
	h, _ := plainHost(t)
	clk := newFakeClock()
	h.clk = clk
	ctx := WithIdentity(t.Context(), me)
	b, _, err := h.Acquire(ctx, plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	lb := h.box(b.ID())
	lb.armGrantExpiry(clk.Now().Add(time.Minute))
	clk.advance(2 * time.Minute)
	lb.tmu.Lock()
	n := len(lb.timers)
	lb.tmu.Unlock()
	if n != 0 {
		t.Fatalf("%d fired timers still in the box's set", n)
	}
}
