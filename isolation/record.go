package isolation

// A box's event record: what happened in it, numbered, kept in a bounded
// ring and streamed to subscribers. An engine resumes from the last Seq it
// saw; one that fell further behind than the ring sees the gap as a jump
// in Seq.

import (
	"context"
	"sync"
	"time"
)

// recordKeep is how many events a box keeps for replay.
const recordKeep = 4096

type record struct {
	// secrets is every value delivered in the box (mask.go): each event
	// is masked with them before it is kept, so neither a replay nor a
	// subscriber ever sees one.
	secrets secretSet

	mu   sync.Mutex
	seq  int64
	ring []Event
	subs map[chan struct{}]struct{}
}

func newRecord() *record { return &record{subs: map[chan struct{}]struct{}{}} }

// add numbers ev and keeps it.
func (r *record) add(ev Event) Event {
	ev = maskEvent(r.secrets.masker(), ev)
	r.mu.Lock()
	r.seq++
	ev.Seq = r.seq
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	r.ring = append(r.ring, ev)
	if len(r.ring) > recordKeep {
		r.ring = append([]Event(nil), r.ring[len(r.ring)-recordKeep:]...)
	}
	for ch := range r.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	r.mu.Unlock()
	return ev
}

// events replays from Seq from, then streams until ctx is done.
func (r *record) events(ctx context.Context, from int64, fn func(Event)) error {
	wake := make(chan struct{}, 1)
	r.mu.Lock()
	r.subs[wake] = struct{}{}
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.subs, wake); r.mu.Unlock() }()
	next := from
	for {
		r.mu.Lock()
		var batch []Event
		for _, ev := range r.ring {
			if ev.Seq >= next {
				batch = append(batch, ev)
			}
		}
		r.mu.Unlock()
		for _, ev := range batch {
			fn(ev)
			next = ev.Seq + 1
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		}
	}
}
