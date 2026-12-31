package trust

// iodesystems/trust's embedding problems, round 3: one test each.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// drain answers the approver's notes so asks past the world's 64-note
// buffer do not block.
func drain(w *world) {
	go func() {
		for range w.notes {
		}
	}()
}

// fillRuns files n waiting runs, each from its own token requester.
func fillRuns(t *testing.T, w *world, n int) error {
	t.Helper()
	for i := range n {
		who := tokenReq(t, ViaSocket, strings.Repeat("u", i+1), "user")
		if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: strings.Repeat("x", i+1)}); err != nil {
			return err
		}
	}
	return nil
}

// The overall cap counted enrollments with the runs: 16 waiting runs made
// a new host's enrollment ErrTooMany, though enrollments have their own
// cap of 3 and none was waiting.
func TestAnEnrollmentStillFilesWhenTheOverallCapIsFullOfRuns(t *testing.T) {
	const limit = 4
	w := newHookedWorld(t, func(h *Hooks) { h.Policy = overallLimit{h.Policy.(*policy), limit} })
	drain(w)
	if err := fillRuns(t, w, limit); err != nil {
		t.Fatal(err)
	}
	if err := fillRuns(t, w, limit+1); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a run past the overall cap: %v", err)
	}
	nk := hostRec(t, "laptop")
	if r, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nk.Names, false, 0, ExecInfo{}); err != nil || r.State != StatePending {
		t.Fatalf("an enrollment with the overall cap full of runs: %+v, %v", r, err)
	}
	// And a waiting enrollment does not take a run's slot either.
	waiting, _ := w.store.List(t.Context(), Filter{State: StatePending, Kind: KindRun})
	if len(waiting) != limit {
		t.Fatalf("%d runs waiting, want %d", len(waiting), limit)
	}
	if err := w.a.Decide(t.Context(), waiting[0].ID, Decision{Verdict: Deny}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "deploy", Script: "freed"}); err != nil {
		t.Fatalf("a run in the slot a denied run freed, with an enrollment waiting: %v", err)
	}
}

// A chain was kept whole while any member was live, so a requester who
// refined daily kept every version forever. Now a live head keeps its
// immediate predecessor only; that predecessor's own link to the swept
// one is cleared first, so DeleteMany's orphan rule passes and nothing a
// View shows names a deleted request.
func TestSweepKeepsOnlyALiveRefinementsImmediatePredecessorAndClearsItsLink(t *testing.T) {
	cs := &deleteCounter{MemStore: NewMemStore()}
	w := newHookedWorld(t, func(h *Hooks) { h.Store = cs })
	w.store = cs.MemStore
	who := HostRequester(w.h2)
	a := deniedForRefining(t, w)
	refine := func(prev Request, script string) Request {
		t.Helper()
		r, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: script, ResubmitOf: prev.ID})
		if err != nil {
			t.Fatal(err)
		}
		w.note(t)
		return r
	}
	b := refine(a, "v2")
	if err := w.a.Decide(t.Context(), b.ID, Decision{Verdict: Resubmit, Reason: "use v3"}); err != nil {
		t.Fatal(err)
	}
	c := refine(b, "v3")
	if err := w.a.Decide(t.Context(), c.ID, Decision{Verdict: Resubmit, Reason: "use v4"}); err != nil {
		t.Fatal(err)
	}
	w.clk.add(3 * time.Hour)
	d := refine(c, "v4") // live
	if err := w.a.Sweep(t.Context(), time.Hour); err != nil {
		t.Fatalf("sweeping A and B under D's live chain: %v", err)
	}
	for _, id := range []string{a.ID, b.ID} {
		if _, err := cs.Get(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s kept: older than a live head's immediate predecessor: %v", id, err)
		}
	}
	if len(cs.calls) != 1 || !slices.Equal(sorted(cs.calls[0]), sorted([]string{a.ID, b.ID})) {
		t.Fatalf("DeleteMany calls %v, want one with A and B", cs.calls)
	}
	gotD, gotC := mustGet(t, w, d.ID), mustGet(t, w, c.ID)
	if gotD.ResubmitOf != c.ID || gotD.State != StatePending {
		t.Fatalf("D lost its predecessor: %+v", gotD)
	}
	if gotC.ResubmitOf != "" || !gotC.OriginalRemoved {
		t.Fatalf("C still names the swept B (or does not say its original is gone): %q %v", gotC.ResubmitOf, gotC.OriginalRemoved)
	}
	if v := w.a.View(t.Context(), gotC); v.ResubmitOf != "" || !v.OriginalRemoved {
		t.Fatalf("C's view: resubmit_of %q, original_removed %v", v.ResubmitOf, v.OriginalRemoved)
	}
	// Nothing left names a request that is gone.
	rs, _ := cs.List(t.Context(), Filter{})
	for _, r := range rs {
		if r.ResubmitOf != "" {
			if _, err := cs.Get(t.Context(), r.ResubmitOf); err != nil {
				t.Fatalf("%s names %s, which is gone", r.ID, r.ResubmitOf)
			}
		}
	}
}

func sorted(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

type perRequesterLimit struct {
	*policy
	n int
}

func (p perRequesterLimit) MaxWaiting(context.Context, Requester) int { return p.n }

// MaxWaitingOverall 0 (a field nobody set) switched the overall cap OFF,
// where the per-requester limit read 0 as its default. Both read 0 as the
// default now (no OverallWaitingLimiter at all is the default too), and
// only a negative is no cap.
func TestAnOverallLimitOfZeroIsTheDefaultCapNotNone(t *testing.T) {
	for name, pol := range map[string]func(*policy) Policy{
		"zero":    func(p *policy) Policy { return overallLimit{p, 0} },
		"no hook": func(p *policy) Policy { return p },
	} {
		w := newHookedWorld(t, func(h *Hooks) { h.Policy = pol(h.Policy.(*policy)) })
		drain(w)
		if err := fillRuns(t, w, DefaultMaxWaitingOverall); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := fillRuns(t, w, DefaultMaxWaitingOverall+1); !errors.Is(err, ErrTooMany) {
			t.Fatalf("%s: run %d of everyone's: %v", name, DefaultMaxWaitingOverall+1, err)
		}
	}
	w := newHookedWorld(t, func(h *Hooks) { h.Policy = overallLimit{h.Policy.(*policy), -1} })
	drain(w)
	if err := fillRuns(t, w, DefaultMaxWaitingOverall+8); err != nil {
		t.Fatalf("a negative overall limit is no cap: %v", err)
	}
}

// The per-requester limit follows the same convention: 0 its default, a
// negative no cap (it was the default too, so "none" could not be said).
func TestAPerRequesterLimitIsDefaultAtZeroAndNoneWhenNegative(t *testing.T) {
	who := HostRequester(HostRecord{Name: "hz"})
	ask := func(w *world, n int) error {
		for i := range n {
			if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: strings.Repeat("y", i+1)}); err != nil {
				return err
			}
		}
		return nil
	}
	w := newHookedWorld(t, func(h *Hooks) { h.Policy = perRequesterLimit{h.Policy.(*policy), 0} })
	drain(w)
	if err := ask(w, MaxWaitingPerHost+1); !errors.Is(err, ErrTooMany) {
		t.Fatalf("0 is MaxWaitingPerHost: %v", err)
	}
	w = newHookedWorld(t, func(h *Hooks) { h.Policy = perRequesterLimit{h.Policy.(*policy), -1} })
	drain(w)
	if err := ask(w, MaxWaitingPerHost*3); err != nil {
		t.Fatalf("a negative per-requester limit is no cap: %v", err)
	}
}

// A negative pending wait, GrantTTL or MaxWait was taken as the default
// with no word; a lifetime has no "none", so NewAuthority refuses it.
func TestANegativeLifetimeIsRefusedNotTakenAsTheDefault(t *testing.T) {
	full := newWorld(t).a.Hooks()
	for name, set := range map[string]func(*Hooks){
		"PendingTTLFor": func(h *Hooks) {
			h.PendingTTLFor = func(Kind) (time.Duration, time.Duration) { return -time.Second, 0 }
		},
		"GrantTTL": func(h *Hooks) { h.GrantTTL = -time.Second },
		"MaxWait":  func(h *Hooks) { h.MaxWait = -time.Second },
	} {
		h := full
		set(&h)
		if _, err := NewAuthority(h); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s negative: %v", name, err)
		}
	}
	if _, err := NewAuthority(full); err != nil {
		t.Fatalf("zero lifetimes are the defaults: %v", err)
	}
}
