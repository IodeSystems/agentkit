package trust

// ClaimRunVouched, the cut-over claim for hz's old exec: every check
// ClaimRun makes, no key, no secret values, and a marker on the record.

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const how = "ed25519 host key (cut-over)"

// noSecrets is a SecretStore that cannot supply anything and counts the
// asks: a vouched claim must never reach it.
type noSecrets struct{ calls atomic.Int32 }

func (s *noSecrets) Get(context.Context, string, Requester, string) (map[string]string, time.Time, error) {
	s.calls.Add(1)
	return nil, time.Time{}, errors.New("this store supplies nothing")
}

// vouchedWorld is newWorld with Secrets replaced by a store that refuses
// every ask.
func vouchedWorld(t *testing.T) (*world, *noSecrets) {
	t.Helper()
	w := newWorld(t)
	sec := &noSecrets{}
	h := w.a.Hooks()
	h.Secrets = sec
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w, sec
}

// approvedRun files a run on host "hz" asked by box7 (w.h2) with secret
// TOKEN, and approves it.
func approvedRun(t *testing.T, w *world) Request {
	t.Helper()
	r, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Secrets: []string{"TOKEN"}, Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAVouchedClaimOfAnotherHostsRunIsRefused(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	if _, err := w.a.ClaimRunVouched(t.Context(), "box7", []string{"web", "db"}, how, r.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a vouched claim by a host the run is not for: %v", err)
	}
	if got := mustGet(t, w, r.ID); got.State != StateApproved || got.ClaimedBy != "" {
		t.Fatalf("a refused claim changed the run: %+v", got)
	}
	// An alias answers, as in ClaimRun.
	if _, err := w.a.ClaimRunVouched(t.Context(), "hz-old", []string{"hz"}, how, r.ID); err != nil {
		t.Fatalf("a vouched claim by an alias of the run's host: %v", err)
	}
}

func TestAVouchedRunIsClaimedOnceWhicheverPathComesSecond(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	if _, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID); !errors.Is(err, ErrClaimed) {
		t.Fatalf("a second vouched claim: %v", err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); !errors.Is(err, ErrClaimed) {
		t.Fatalf("a securelink claim after a vouched one: %v", err)
	}
}

func TestAVouchedClaimCarriesNoSecretValuesAndNeverAsksTheSecretStore(t *testing.T) {
	w, sec := vouchedWorld(t)
	r := approvedRun(t, w)
	c, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID)
	if err != nil {
		t.Fatalf("a SecretStore that cannot supply TOKEN blocked a vouched claim: %v", err)
	}
	if c.Secrets != nil || !c.SecretsOutOfBand || c.ResultToken == "" || c.Grant == "" {
		t.Fatalf("%+v", c)
	}
	if n := sec.calls.Load(); n != 0 {
		t.Fatalf("the SecretStore was asked %d times", n)
	}
	// The contrast: a securelink claim of the same kind of run still
	// refuses a grant whose secrets the store cannot supply.
	r2 := approvedRun(t, w)
	if _, err := w.a.ClaimRun(t.Context(), w.h, r2.ID, ClaimOptions{}); err == nil || sec.calls.Load() == 0 {
		t.Fatalf("ClaimRun claimed a run whose secrets the store cannot supply: %v", err)
	}
	if mustGet(t, w, r2.ID).State != StateApproved {
		t.Fatal("a ClaimRun that could not have its secrets claimed the run")
	}
}

func TestAVouchedClaimIsAuditedAsVouchedWithNoHostKey(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	c, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.ReportRunVouched(t.Context(), "hz", how, r.ID, c.ResultToken, LiftResult{}); err != nil {
		t.Fatal(err)
	}
	got := mustGet(t, w, r.ID)
	if got.ClaimedBy != "hz" || got.Vouched != "vouched: "+how || w.a.View(t.Context(), got).ClaimVouched != got.Vouched {
		t.Fatalf("%+v", got)
	}
	var zero [32]byte
	seen := map[string]bool{}
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	for _, e := range w.audit.es {
		if e.RequestID != r.ID {
			continue
		}
		seen[e.Action] = true
		if (e.Action == "claimed" || e.Action == "finished") && e.Vouched != "vouched: "+how {
			t.Fatalf("the %s event does not carry the marker: %+v", e.Action, e)
		}
		// The only key in the run's events is the asker's: none was made
		// up for the claimer.
		if e.Requester.Host != nil && (e.Requester.Host.Pub == zero || e.Requester.Host.Pub != w.h2.Pub) {
			t.Fatalf("an event names a key that is not the asker's: %+v", e.Requester.Host)
		}
	}
	if !seen["claimed"] || !seen["finished"] {
		t.Fatalf("events: %v", seen)
	}
}

func TestAVouchedClaimsReportLandsOnlyWithItsNameTokenAndHow(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	c, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		name, how, token string
	}{
		{"hz", how, "not-the-token"},
		{"box7", how, c.ResultToken},
		{"hz", "something else", c.ResultToken},
	} {
		if err := w.a.ReportRunVouched(t.Context(), bad.name, bad.how, r.ID, bad.token, LiftResult{}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	if err := w.a.ReportRunVouched(t.Context(), "hz", how, r.ID, c.ResultToken, LiftResult{Stdout: "hi\n"}); err != nil {
		t.Fatal(err)
	}
	if got := mustGet(t, w, r.ID); got.State != StateOK || got.Result.Stdout != "hi\n" {
		t.Fatalf("%+v", got)
	}

	// ReportRun, keyed on the claimer's name and the token, takes a
	// vouched claim's result too.
	r2 := approvedRun(t, w)
	c2, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, how, r2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.ReportRun(t.Context(), w.h, r2.ID, c2.ResultToken, LiftResult{ExitCode: 1}); err != nil {
		t.Fatal(err)
	}
	if mustGet(t, w, r2.ID).State != StateFailed {
		t.Fatal("ReportRun's result for a vouched claim did not land")
	}
}

func TestReportRunVouchedRefusesASecurelinkClaim(t *testing.T) {
	w := newWorld(t)
	r := approvedRun(t, w)
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.ReportRunVouched(t.Context(), "hz", how, r.ID, c.ResultToken, LiftResult{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a vouched report of a securelink claim: %v", err)
	}
}

func TestClaimRunVouchedRefusesAMissingOrOverlongHowAndClaimsNothing(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	for _, h := range []string{"", strings.Repeat("x", MaxVouchHow+1), "ed25519\nclaimed: by someone else"} {
		if _, err := w.a.ClaimRunVouched(t.Context(), "hz", nil, h, r.ID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("how %q: %v", h, err)
		}
	}
	if _, err := w.a.ClaimRunVouched(t.Context(), "Not A Host", nil, how, r.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad host name: %v", err)
	}
	if mustGet(t, w, r.ID).State != StateApproved {
		t.Fatal("a refused vouched claim claimed the run")
	}
}

// staleGet is a Store whose Get answers from a snapshot: the read every
// claim makes first is then always stale, so only the Update's own check
// stands between a second claim and the run.
type staleGet struct {
	Store
	snap map[string]Request
}

func (s *staleGet) Get(ctx context.Context, id string) (Request, error) {
	if r, ok := s.snap[id]; ok {
		return r, nil
	}
	return s.Store.Get(ctx, id)
}

func TestAVouchedSecondClaimOnAStaleReadIsStillRefusedByTheUpdate(t *testing.T) {
	w, _ := vouchedWorld(t)
	r := approvedRun(t, w)
	st := &staleGet{Store: w.store, snap: map[string]Request{r.ID: mustGet(t, w, r.ID)}}
	h := w.a.Hooks()
	h.Store = st
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ClaimRunVouched(t.Context(), "hz", nil, how, r.ID); !errors.Is(err, ErrClaimed) {
		t.Fatalf("a second claim that read the run as still approved: %v", err)
	}
}
