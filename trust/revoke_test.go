package trust

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func (w *world) approvedRunOf(t *testing.T, script string) Request {
	t.Helper()
	r, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: script, Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestARevokeAfterTheApprovalStopsTheClaim(t *testing.T) {
	w := newWorld(t)
	r := w.approvedRunOf(t, "echo hi\n")
	if err := w.a.Revoke(t.Context(), r.ID, "carl"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); !errors.Is(err, ErrGone) {
		t.Fatalf("a claim after the revoke: %v", err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	if got.State != StateRevoked || got.RevokedBy != "carl" || w.a.View(t.Context(), got).RevokedBy != "carl" {
		t.Fatalf("%s %q", got.State, got.RevokedBy)
	}
	if !strings.Contains(strings.Join(w.audit.actions(), " "), "run:revoke") {
		t.Fatal(w.audit.actions())
	}
	if err := w.a.Revoke(t.Context(), r.ID, "carl"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second revoke: %v", err)
	}
}

func TestARevokeAfterTheClaimIsTooLateAndAPendingOneIsDecides(t *testing.T) {
	w := newWorld(t)
	r := w.approvedRunOf(t, "echo hi\n")
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Revoke(t.Context(), r.ID, "carl"); !errors.Is(err, ErrTooLate) {
		t.Fatalf("a revoke after the claim: %v", err)
	}
	p, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "echo pending\n", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Revoke(t.Context(), p.ID, "carl"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("a revoke of a pending run: %v", err)
	}
}

func TestAConcurrentRevokeAndClaimLetExactlyOneWin(t *testing.T) {
	w := newWorld(t)
	for i := range 20 {
		r := w.approvedRunOf(t, "echo "+strings.Repeat("x", i+1)+"\n")
		var wg sync.WaitGroup
		var rerr, cerr error
		wg.Add(2)
		go func() { defer wg.Done(); rerr = w.a.Revoke(t.Context(), r.ID, "carl") }()
		go func() { defer wg.Done(); _, cerr = w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}) }()
		wg.Wait()
		switch {
		case rerr == nil && errors.Is(cerr, ErrGone):
		case cerr == nil && errors.Is(rerr, ErrTooLate):
		default:
			t.Fatalf("round %d: revoke %v, claim %v", i, rerr, cerr)
		}
	}
}

func TestARevokedSecretIsNotHandedOut(t *testing.T) {
	w := newWorld(t)
	who := HostRequester(w.h)
	q := SecretAsk{Ref: "GITHUB", Ctx: ctxBox}
	_, p, err := w.a.AskSecret(t.Context(), who, q, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Revoke(t.Context(), p.ID, "carl"); err != nil {
		t.Fatal(err)
	}
	if s, _, err := w.a.AskSecret(t.Context(), who, q, p.ID); !errors.Is(err, ErrGone) || len(s.Values) > 0 {
		t.Fatalf("the follow-up after a revoke: %v %v", s.Values, err)
	}
}

func TestWithdrawIsTheRequestersOwnBeforeTheClaim(t *testing.T) {
	w := newWorld(t)
	me, other := HostRequester(w.h), HostRequester(w.h2)
	r, err := w.a.RequestRun(t.Context(), me, LiftAsk{Host: "hz", RunAs: "root", Script: "echo w\n", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Withdraw(t.Context(), other, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another requester's withdraw: %v", err)
	}
	if err := w.a.Withdraw(t.Context(), me, r.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != StateWithdrawn {
		t.Fatalf("%s", got.State)
	}
	if !strings.Contains(strings.Join(w.audit.actions(), " "), "run:withdraw") {
		t.Fatal(w.audit.actions())
	}
	// Approved and unclaimed: withdrawn, and the claim is gone.
	a := w.approvedRunOf(t, "echo a\n")
	if err := w.a.Withdraw(t.Context(), me, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, a.ID, ClaimOptions{}); !errors.Is(err, ErrGone) {
		t.Fatalf("a claim after the withdraw: %v", err)
	}
	// Claimed: too late.
	c := w.approvedRunOf(t, "echo c\n")
	if _, err := w.a.ClaimRun(t.Context(), w.h, c.ID, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Withdraw(t.Context(), me, c.ID); !errors.Is(err, ErrTooLate) {
		t.Fatalf("a withdraw after the claim: %v", err)
	}
}

func TestAMergedRunIsNotWithdrawnFromUnderItsOtherAskers(t *testing.T) {
	w := newWorld(t)
	me, other := HostRequester(w.h), HostRequester(w.h2)
	ask := LiftAsk{Host: "hz", RunAs: "root", Script: "echo shared\n", Ctx: ctxBox}
	r, err := w.a.RequestRun(t.Context(), me, ask)
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if _, merged, err := w.a.RequestRunMerged(t.Context(), other, ask); err != nil || !merged {
		t.Fatal(merged, err)
	}
	if err := w.a.Withdraw(t.Context(), me, r.ID); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "shared") {
		t.Fatalf("the first requester's withdraw of a shared run: %v", err)
	}
	if err := w.a.Withdraw(t.Context(), other, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a joined asker's withdraw: %v", err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != StatePending {
		t.Fatalf("%s", got.State)
	}
}

// raceStore runs before once, just ahead of the next Update it is armed
// for, outside the store's lock: the other side of a race lands between
// a call's read and its compare-and-swap, every time.
type raceStore struct {
	Store
	mu     sync.Mutex
	before func()
}

func (s *raceStore) Update(ctx context.Context, id string, f func(*Request) error) error {
	s.mu.Lock()
	b := s.before
	s.before = nil
	s.mu.Unlock()
	if b != nil {
		b()
	}
	return s.Store.Update(ctx, id, f)
}

func TestARevokeLandingInsideAClaimsReadAndWriteWinsAndTheClaimIsRefused(t *testing.T) {
	w := newWorld(t)
	rs := &raceStore{Store: w.store}
	h := w.a.Hooks()
	h.Store = rs
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	r := w.approvedRunOf(t, "echo race\n")
	var rerr error
	rs.mu.Lock()
	rs.before = func() { rerr = w.a.Revoke(t.Context(), r.ID, "carl") }
	rs.mu.Unlock()
	_, cerr := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}) // its read saw approved; the revoke lands before its write
	if rerr != nil || !errors.Is(cerr, ErrGone) {
		t.Fatalf("revoke %v, claim %v", rerr, cerr)
	}
	// The other order: a claim lands inside a revoke.
	r2 := w.approvedRunOf(t, "echo race 2\n")
	rs.mu.Lock()
	rs.before = func() { _, cerr = w.a.ClaimRun(t.Context(), w.h, r2.ID, ClaimOptions{}) }
	rs.mu.Unlock()
	rerr = w.a.Revoke(t.Context(), r2.ID, "carl")
	if cerr != nil || !errors.Is(rerr, ErrTooLate) {
		t.Fatalf("claim %v, revoke %v", cerr, rerr)
	}
}
