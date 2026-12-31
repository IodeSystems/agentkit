package trust

// iodesystems/trust's embedding problems, round 2: one test each.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// deleteCounter counts DeleteMany calls and the ids each one names.
type deleteCounter struct {
	*MemStore
	mu    sync.Mutex
	calls [][]string
}

func (c *deleteCounter) DeleteMany(ctx context.Context, ids []string) error {
	c.mu.Lock()
	c.calls = append(c.calls, slices.Clone(ids))
	c.mu.Unlock()
	return c.MemStore.DeleteMany(ctx, ids)
}

// deniedForRefining files a run and has it denied for refining.
func deniedForRefining(t *testing.T, w *world) Request {
	t.Helper()
	who := HostRequester(w.h2)
	orig, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), orig.ID, Decision{Verdict: Resubmit, Reason: "use v2"}); err != nil {
		t.Fatal(err)
	}
	return orig
}

// A final refinement still names its original: deleting the original by
// age alone (the refinement ended later, inside keep) left resubmit_of
// pointing at nothing. The chain goes together, once all of it is old.
func TestSweepNeverDeletesTheOriginalOfAFinalRefinementStillInsideKeep(t *testing.T) {
	cs := &deleteCounter{MemStore: NewMemStore()}
	w := newHookedWorld(t, func(h *Hooks) { h.Store = cs })
	w.store = cs.MemStore
	orig := deniedForRefining(t, w)
	w.clk.add(3 * time.Hour)
	refined, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "deploy", Script: "v2", ResubmitOf: orig.ID})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), refined.ID, Decision{Verdict: Deny}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Sweep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{orig.ID, refined.ID} {
		if _, err := cs.Get(t.Context(), id); err != nil {
			t.Fatalf("%s swept while its chain is inside keep: %v", id, err)
		}
	}
	w.clk.add(2 * time.Hour)
	if err := w.a.Sweep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{orig.ID, refined.ID} {
		if _, err := cs.Get(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s kept once its whole chain is past keep: %v", id, err)
		}
	}
	if len(cs.calls) != 1 || len(cs.calls[0]) != 2 {
		t.Fatalf("Sweep must delete in one DeleteMany call: %v", cs.calls)
	}
}

// Sweep lists, then deletes: a refinement filed in between is one it
// never saw. The store refuses the batch rather than orphan it.
func TestDeleteManyRefusesToOrphanARefinementFiledAfterTheSweepListed(t *testing.T) {
	m := NewMemStore()
	ctx := t.Context()
	for _, r := range []Request{{ID: "a", State: StateResubmit}, {ID: "b", State: StatePending, ResubmitOf: "a"}, {ID: "c", State: StateExpired}} {
		if err := m.CreateIf(ctx, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.DeleteMany(ctx, []string{"a", "c"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting a refinement's original: %v", err)
	}
	for _, id := range []string{"a", "c"} {
		if _, err := m.Get(ctx, id); err != nil {
			t.Fatalf("a refused batch deleted %s", id)
		}
	}
	if err := m.DeleteMany(ctx, []string{"a", "b", "c", "absent"}); err != nil {
		t.Fatalf("a whole chain, and an absent id: %v", err)
	}
	if rs, _ := m.List(ctx, Filter{}); len(rs) != 0 {
		t.Fatalf("left: %+v", rs)
	}
}

type overallLimit struct {
	*policy
	n int
}

func (p overallLimit) MaxWaitingOverall(context.Context) int { return p.n }

// A per-requester limit does not bound N cheap requesters: the overall
// limit does, inside the same atomic CreateIf check.
func TestTheOverallWaitingLimitHoldsAcrossRequestersAndUnderConcurrentAsks(t *testing.T) {
	const limit = 5
	w := newHookedWorld(t, func(h *Hooks) { h.Policy = overallLimit{h.Policy.(*policy), limit} })
	go func() {
		for range w.notes {
		}
	}()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, tooMany := 0, 0
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			who, err := TokenRequester(ViaSocket, strings.Repeat("u", i+1), "user")
			if err != nil {
				t.Error(err)
				return
			}
			_, err = w.a.RequestRun(context.Background(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: strings.Repeat("x", i+1)})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTooMany):
				tooMany++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != limit || tooMany != 30-limit {
		t.Fatalf("%d asks got a slot (%d refused), the overall limit is %d", ok, tooMany, limit)
	}
	// A merge adds no request: an identical run still joins at the limit.
	waiting, err := w.store.List(t.Context(), Filter{State: StatePending})
	if err != nil || len(waiting) == 0 {
		t.Fatal(waiting, err)
	}
	same := LiftAsk{Host: "hz", RunAs: "deploy", Script: waiting[0].Run.Script}
	if _, merged, err := w.a.RequestRunMerged(t.Context(), HostRequester(w.h), same); err != nil || !merged {
		t.Fatalf("a merge at the overall limit: merged %v, %v", merged, err)
	}
}

type failingPut struct{ Hosts }

func (failingPut) Put(context.Context, HostRecord) error { return errors.New("disk full") }

// An enrollment runs nothing: its refusal is its own field, not a run's
// result with exit code -1.
func TestARefusedEnrollmentSaysWhyInRefusalNotInARunResult(t *testing.T) {
	w := newHookedWorld(t, func(h *Hooks) { h.Hosts = failingPut{h.Hosts} })
	x := hostRec(t, "build1")
	r, err := w.a.Enroll(t.Context(), x.Pub, x.Name, nil, false, 0, ExecInfo{})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err == nil {
		t.Fatal("an enrollment that was not stored was approved quietly")
	}
	got := mustGet(t, w, r.ID)
	if got.State != StateError || got.Result != nil || !strings.Contains(got.Refusal, "not enrolled: disk full") {
		t.Fatalf("state %s, result %+v, refusal %q", got.State, got.Result, got.Refusal)
	}
	if v := w.a.View(t.Context(), got); v.Refusal != got.Refusal || v.Result != nil {
		t.Fatalf("view: refusal %q, result %+v", v.Refusal, v.Result)
	}
}
