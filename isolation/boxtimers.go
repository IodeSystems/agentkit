package isolation

// A box's expiry timers (a Decision.Until approval end, seccomphost.go,
// and a grant layer's Expires, profilehost.go) are the box's, and its
// release stops them. Before, each was a bare clock.AfterFunc whose stop
// was dropped: a released box's timer was held until it fired (a trust
// grant's window, up to Hooks.MaxGrantTTL, 24h by default) and then found
// the box gone. Box ids are never reused within an instance, so a late one
// could never act on another box; the cost was memory, a closure per
// approval held for its whole window by a host that acquires and releases
// boxes with timed grants.
//
// Each armed timer is in the box's set until it fires (it takes itself
// out) or the release stops it. A timer armed after the release (a
// re-arm racing it: the wall clock behind the timer's) is stopped at once.
// A handover does not stop them: an exec ends the process and its timers
// with it, the successor sets them again from the record (BoxHandover's
// SysExpiries and the Spec's grant layers), and a thaw keeps them running.

import "time"

// boxTimer is one armed expiry timer of a box.
type boxTimer struct{ stop func() bool }

// afterFunc is the host clock's AfterFunc, held in b's set until it fires
// or b's release stops it.
func (b *localBox) afterFunc(d time.Duration, f func()) {
	t := &boxTimer{}
	b.tmu.Lock()
	if b.timersStopped {
		b.tmu.Unlock()
		return // released: nothing to expire
	}
	if b.timers == nil {
		b.timers = map[*boxTimer]struct{}{}
	}
	b.timers[t] = struct{}{}
	b.tmu.Unlock()
	stop := b.h.clk.AfterFunc(d, func() {
		b.tmu.Lock()
		delete(b.timers, t)
		b.tmu.Unlock()
		f()
	})
	b.tmu.Lock()
	t.stop = stop
	late := b.timersStopped // the release came between the two locks
	b.tmu.Unlock()
	if late {
		stop()
	}
}

// stopTimers stops every expiry timer of b, and every one armed after:
// its release.
func (b *localBox) stopTimers() {
	b.tmu.Lock()
	b.timersStopped = true
	ts := b.timers
	b.timers = nil
	b.tmu.Unlock()
	for t := range ts {
		if t.stop != nil { // nil: its arm sees timersStopped and stops it
			t.stop()
		}
	}
}
