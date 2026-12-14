package fleet

// Liveness and reach (aw4's review): what keeps one silent member from
// stalling the fleet, a silent link from lingering, and a box from leaking.
//
//   - Fan-out reads (Members, Taints, Health, List, Capacity, Endpoints,
//     MCPList) ask every member AT ONCE, each bounded by
//     Config.MemberTimeout: a member that does not answer in time is left
//     out (Members lists it with Unavailable), never waited on.
//   - member.ping, every Config.PingInterval, bounded by PingTimeout: a
//     link that does not answer is detached (member.detach), so a
//     half-open connection (a NAT that forgot it) does not hold a member's
//     slots for the transport's ~2.5 min plus securelink's Linger.
//   - The reconcile sweep, every Config.ReconcileInterval: a box the
//     member runs for this instance that the Manager does not know (an
//     Acquire whose own cleanup could not run) is released on its second
//     sighting; a box adopted at hello (a restarted Manager's) never is.
//     A placed box whose member has not come back within Config.LostAfter
//     is ended with no report (box.release, reason lost), and one a
//     connected member does not run on two sweeps in a row is ended too
//     (its end was never reported), so m.boxes does not keep either
//     forever.
//   - Handover: the old Manager closes its listener FIRST, then asks each
//     member to dial again (member.redial). With a successor listening on
//     the same address (an inherited fd, SO_REUSEPORT: the host's, the
//     library sets no socket option), the redials can only land there.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
)

func (m *Manager) memberTimeout() time.Duration {
	if m.cfg.MemberTimeout > 0 {
		return m.cfg.MemberTimeout
	}
	return 5 * time.Second
}

// each runs f on every member at once, each with its own ctx bounded by
// Config.MemberTimeout, and returns each one's error (by index).
func (m *Manager) each(ctx context.Context, ms []*member, f func(ctx context.Context, i int, mb *member) error) []error {
	errs := make([]error, len(ms))
	var wg sync.WaitGroup
	for i, mb := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, m.memberTimeout())
			defer cancel()
			errs[i] = f(c, i, mb)
			if errs[i] != nil && c.Err() != nil && ctx.Err() == nil {
				errs[i] = fmt.Errorf("fleet: member %s did not answer within %s: %w", mb.id, m.memberTimeout(), mcpmgr.ErrHostUnavailable)
			}
		}()
	}
	wg.Wait()
	return errs
}

// ping is one member.ping, bounded by Config.PingTimeout.
func (m *Manager) ping(ctx context.Context, mb *member) error {
	t := m.cfg.PingTimeout
	if t <= 0 {
		t = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	return mb.rh.Peer().Call(ctx, "member.ping", struct{}{}, nil)
}

// pingMisses is how many member.pings in a row may go unanswered, with
// no frame from the member meanwhile, before its link is detached.
const pingMisses = 3

// pinger checks mb's link every Config.PingInterval until it ends. Any
// frame from the member counts as liveness (securelink's LastRecv: data,
// and the acks of what this side sends), so a link that carries traffic
// is never pinged: on a slow link (aw4's mac relay, ~0.7 MB/s) a ping
// sent behind a tree push waits for the push, and timing it out there
// detached a link that was working. Only an idle one is pinged; a ping
// that fails while a frame did arrive is no miss (the link is slow, not
// dead), and the link is detached (member.detach; the member dials
// again) after pingMisses misses in a row, not one.
func (m *Manager) pinger(mb *member) {
	iv := m.cfg.PingInterval
	if iv < 0 {
		return
	}
	if iv == 0 {
		iv = 15 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	done := mb.rh.Peer().Done()
	misses := 0
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-done:
			return
		case <-t.C:
		}
		if time.Since(mb.sess.LastRecv()) < iv {
			misses = 0 // it spoke within the interval: nothing to ask
			if m.afterPing != nil {
				m.afterPing(mb.id, 0)
			}
			continue
		}
		start := time.Now()
		err := m.ping(m.ctx, mb)
		select {
		case <-done:
			return // the link ended on its own
		default:
		}
		if m.ctx.Err() != nil {
			return
		}
		switch {
		case err == nil, mb.sess.LastRecv().After(start):
			misses = 0
		default:
			misses++
		}
		if m.afterPing != nil {
			m.afterPing(mb.id, misses)
		}
		if misses < pingMisses {
			continue
		}
		m.event(Event{Kind: "member.detach", Pool: mb.pool, Member: mb.id, Reason: fmt.Sprintf("member.ping: %d unanswered, nothing heard from the member meanwhile: %v", misses, err)})
		_ = mb.rh.Close()
		mb.sess.Close(errors.New("fleet: the member did not answer member.ping"))
		return
	}
}

// Handover is the old Manager's half of a daemon handover (aw4): it
// closes Config.Listen FIRST (so a successor listening on the same
// address is the only one left to land on), stops taking new boxes
// (Acquire is ErrDraining; the boxes it placed run on, and Open, Release
// and exec on them work), and asks every member to dial again
// (member.redial) WITHOUT dropping its session here. A member that reaches
// a successor (another Instance) holds a second session there; its boxes
// here stay this Manager's until Close (member.bye releases them) or a
// drop (the member's orphan bound reaps them). The error joins the
// members that could not be asked.
func (m *Manager) Handover(ctx context.Context) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return isolation.ErrClosed
	}
	m.handover = true
	ms := m.liveLocked()
	m.notifyLocked()
	m.mu.Unlock()
	var errs []error
	if err := m.cfg.Listen.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		errs = append(errs, fmt.Errorf("fleet: close the listener: %w", err))
	}
	m.event(Event{Kind: "manager.handover", Reason: fmt.Sprintf("%d members asked to redial", len(ms))})
	for i, err := range m.each(ctx, ms, func(ctx context.Context, _ int, mb *member) error {
		return mb.rh.Peer().Call(ctx, "member.redial", struct{}{}, nil)
	}) {
		if err != nil {
			errs = append(errs, fmt.Errorf("fleet: member.redial to %s: %w", ms[i].id, err))
		}
	}
	return errors.Join(errs...)
}

// releaseUnknown releases a box the Manager does not hold at mb (a
// sweep's find) and sends its box.reap.
func (m *Manager) releaseUnknown(mb *member, inner, why string) {
	m.event(m.releaseAt(mb, inner, why))
}

// releaseAt releases a box the Manager does not hold at mb (an Acquire
// whose caller left, a sweep's find), bounded on its own ctx: the caller's
// is done, or never was. It returns the box.reap without sending it: a
// caller that also gives a slot back sends it after, so whoever acts on
// box.reap finds the slot free.
func (m *Manager) releaseAt(mb *member, inner, why string) Event {
	ctx, cancel := context.WithTimeout(context.Background(), releaseBound)
	defer cancel()
	_, err := mb.rh.Release(own(ctx), inner, isolation.ReleaseOptions{Discard: true})
	reason := why
	if err != nil && !errors.Is(err, isolation.ErrNotFound) {
		reason += ": the release failed: " + err.Error()
	}
	return Event{Kind: "box.reap", Pool: mb.pool, Member: mb.id, Box: mb.id + "/" + inner, Reason: reason}
}

// releaseBound bounds a release the Manager makes on its own.
const releaseBound = 2 * time.Minute

// acquireBound bounds a member's acquire the Manager waits on for its
// own cleanup after the caller left (a box start can pull an image).
const acquireBound = 10 * time.Minute

func (m *Manager) reconciler() {
	defer m.wg.Done()
	iv := m.cfg.ReconcileInterval
	if iv < 0 {
		return
	}
	if iv == 0 {
		iv = time.Minute
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		m.sweep()
	}
}

// sweep is one reconcile pass: lost boxes ended, unknown boxes released.
func (m *Manager) sweep() {
	m.sweepLost()
	m.mu.Lock()
	ms := m.liveLocked()
	starts := make([]int, len(ms))
	for i, mb := range ms {
		starts[i] = mb.acquires
	}
	m.mu.Unlock()
	lists := make([][]isolation.BoxInfo, len(ms))
	errs := m.each(m.ctx, ms, func(ctx context.Context, i int, mb *member) error {
		var err error
		lists[i], err = mb.rh.List(own(ctx), isolation.ListOptions{})
		return err
	})
	type reap struct {
		mb    *member
		inner string
	}
	var reaps []reap
	var missed []*placed
	m.mu.Lock()
	for i, mb := range ms {
		// An Acquire in flight (or one that started meanwhile) has a box
		// the Manager is about to know: this pass does not judge it.
		if errs[i] != nil || mb.gone || mb.inflight > 0 || mb.acquires != starts[i] {
			continue
		}
		now := map[string]bool{}
		for _, bi := range lists[i] {
			if mb.adopted[bi.ID] {
				continue
			}
			if pb := m.boxes[mb.id+"/"+bi.ID]; pb != nil {
				continue
			}
			now[bi.ID] = true
			if mb.unknown[bi.ID] {
				reaps = append(reaps, reap{mb, bi.ID})
				delete(now, bi.ID)
			}
		}
		mb.unknown = now
		// A box placed here that the member does not run, twice: its end
		// was never reported (a member that restarted lost its queue).
		listed := map[string]bool{}
		for _, bi := range lists[i] {
			listed[bi.ID] = true
		}
		miss := map[string]bool{}
		for _, pb := range m.boxes {
			if pb.m != mb || pb.ended || pb.releasing > 0 || listed[pb.inner] {
				continue
			}
			if mb.missing[pb.inner] {
				missed = append(missed, pb)
			} else {
				miss[pb.inner] = true
			}
		}
		mb.missing = miss
	}
	m.mu.Unlock()
	for _, r := range reaps {
		m.releaseUnknown(r.mb, r.inner, "the member runs it for this Manager, which does not know it")
	}
	for _, pb := range missed {
		// Asked first: the member may hold the end it never sent (a lost
		// box-ended), or a taint its end left.
		if r, ok := m.askReport(m.ctx, pb.m, pb); ok {
			r.Report.Box = pb.id
			m.ended(pb, r.Report, "gone: its member no longer runs it and never reported its end; its final report, asked: "+r.Why)
			continue
		}
		m.endedUnknown(pb, "gone: its member no longer runs it, and never reported its end")
	}
	if m.afterSweep != nil {
		m.afterSweep()
	}
}

// sweepLost ends every placed box whose member has been gone longer than
// Config.LostAfter: its end is never coming (the machine is gone), so its
// slot, its record and its after-policy are not held for it forever.
func (m *Manager) sweepLost() {
	after := m.cfg.LostAfter
	if after < 0 {
		return
	}
	if after == 0 {
		after = 15 * time.Minute
	}
	now := clock()
	var lost []*placed
	m.mu.Lock()
	for _, pb := range m.boxes {
		if pb.ended || pb.releasing > 0 || !pb.m.gone || pb.m.goneAt.IsZero() || now.Sub(pb.m.goneAt) < after {
			continue
		}
		if cur := m.members[pb.m.id]; cur != nil && !cur.gone {
			continue // its member is back: enroll decided it
		}
		lost = append(lost, pb)
	}
	m.mu.Unlock()
	for _, pb := range lost {
		m.endedUnknown(pb, fmt.Sprintf("lost: its member did not come back within %s", after))
	}
}
