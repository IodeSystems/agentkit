package trust

// The product-signing fixes iodesystems/trust needed to embed this
// package: sign requests as their own waiting pool (and a per-kind
// limit), an optional version, the requester's file SHA-256 and size
// (shown, not trusted), the stored signature as the outcome (ClaimSign),
// ErrKeyRotated apart from ErrConflict, and Check's sentinels passed
// through to the link's status.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type kindLimit struct {
	*policy
	overall int
	kinds   map[Kind]int
}

func (p kindLimit) MaxWaiting(context.Context, Requester) int { return -1 }
func (p kindLimit) MaxWaitingOverall(context.Context) int     { return p.overall }
func (p kindLimit) MaxWaitingForKind(_ context.Context, k Kind) int {
	return p.kinds[k]
}
func (p kindLimit) MaxWaitingFor(context.Context, Requester, Kind) int { return -1 }

// signHooked is a sign world whose Policy is pol(the world's policy).
func signHooked(t *testing.T, pol func(*policy) Policy) (*world, *fakeSigners) {
	t.Helper()
	f := &fakeSigners{keyID: "ABC123"}
	w := newHookedWorld(t, func(h *Hooks) {
		h.Signers = f
		if pol != nil {
			h.Policy = pol(h.Policy.(*policy))
		}
	})
	return w, f
}

// signAskN is signAsk for the n-th artifact: no two merge.
func signAskN(n int) SignAsk {
	q := signAsk()
	q.Prehash = fmt.Sprintf("%0128x", n+1)
	return q
}

// 16 waiting runs under an overall cap of 16 refused every release
// signature: sign requests were in the overall count.
func TestASignAskFilesWhenTheOverallCapIsFullOfRunsAndSignsTakeNoRunSlot(t *testing.T) {
	w, _ := signHooked(t, func(p *policy) Policy { return kindLimit{policy: p, overall: 2} })
	drain(w)
	if err := fillRuns(t, w, 2); err != nil {
		t.Fatal(err)
	}
	if err := fillRuns(t, w, 3); !errors.Is(err, ErrTooMany) {
		t.Fatalf("the overall cap of 2 did not hold for runs: %v", err)
	}
	if _, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), ""); err != nil || p.ID == "" {
		t.Fatalf("a sign ask with the overall cap full of runs: %v %v", p, err)
	}
	// And the other way: waiting signs take no run's slot.
	w, _ = signHooked(t, func(p *policy) Policy { return kindLimit{policy: p, overall: 2} })
	drain(w)
	for i := range 3 {
		if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAskN(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := fillRuns(t, w, 2); err != nil {
		t.Fatalf("waiting signs took the runs' slots: %v", err)
	}
}

func TestTheDefaultSignPoolIsDefaultMaxWaitingSignAndANegativeKindLimitIsNone(t *testing.T) {
	for name, kinds := range map[string]map[Kind]int{"no answer": nil, "zero": {KindSign: 0}} {
		w, _ := signHooked(t, func(p *policy) Policy { return kindLimit{policy: p, kinds: kinds} })
		drain(w)
		for i := range DefaultMaxWaitingSign {
			if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAskN(i), ""); err != nil {
				t.Fatalf("%s: sign %d: %v", name, i+1, err)
			}
		}
		if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAskN(DefaultMaxWaitingSign), ""); !errors.Is(err, ErrTooMany) {
			t.Fatalf("%s: sign %d: %v", name, DefaultMaxWaitingSign+1, err)
		}
	}
	w, _ := signHooked(t, func(p *policy) Policy { return kindLimit{policy: p, kinds: map[Kind]int{KindSign: -1}} })
	drain(w)
	for i := range DefaultMaxWaitingSign + 4 {
		if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAskN(i), ""); err != nil {
			t.Fatalf("a negative sign limit is no cap: sign %d: %v", i+1, err)
		}
	}
}

// The per-kind limit is in the same CreateIf check: racing asks cannot
// both slip under it, and it binds only its own kind.
func TestAKindLimitHoldsUnderConcurrentAsksAndBindsOnlyItsKind(t *testing.T) {
	const limit = 3
	w, _ := signHooked(t, func(p *policy) Policy {
		return kindLimit{policy: p, kinds: map[Kind]int{KindSign: limit, KindSecret: 1}}
	})
	drain(w)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, tooMany := 0, 0
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			who := tokenReq(t, ViaSocket, strings.Repeat("u", i+1), "user")
			_, _, err := w.a.AskSign(context.Background(), who, signAskN(i), "")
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
	if ok != limit || tooMany != 20-limit {
		t.Fatalf("%d sign asks got a slot (%d refused), the sign limit is %d", ok, tooMany, limit)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, ""); err != nil {
		t.Fatalf("the sign limit bound a secret: %v", err)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h2), SecretAsk{Ref: "TOKEN", Ctx: ctxBox}, ""); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a secret limit of 1, another requester's second secret: %v", err)
	}
	if err := fillRuns(t, w, 4); err != nil {
		t.Fatalf("runs have no per-kind cap here: %v", err)
	}
}

func TestASignAskWithNoVersionIsFiledAndShownAsADash(t *testing.T) {
	w, _ := signWorld(t)
	q := signAsk()
	q.Version = ""
	if _, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, ""); err != nil || p.ID == "" {
		t.Fatalf("no version: %v %v", p, err)
	}
	r := w.note(t)
	if r.Sign.Version != "" || !strings.Contains(strings.Join(Explain(r), "\n"), "SIGN dun - (dun.tgz)") {
		t.Fatalf("version %q, explained %q", r.Sign.Version, Explain(r))
	}
}

func TestTheFilesSHA256AndSizeAreShownCheckedForShapeAndNeverTrusted(t *testing.T) {
	w, f := signWorld(t)
	sha := strings.Repeat("ab", 32)
	q := signAsk()
	q.FileSHA256, q.FileSize = sha, 1234
	_, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	r := w.note(t)
	v := w.a.View(t.Context(), r)
	if v.Sign.FileSHA256 != sha || v.Sign.FileSize != 1234 {
		t.Fatalf("the view: %+v", v.Sign)
	}
	if ex := strings.Join(v.Warnings, "\n"); !strings.Contains(ex, sha) || !strings.Contains(ex, "1234 bytes") || !strings.Contains(ex, "NOT checked") {
		t.Fatalf("explained %q", ex)
	}
	// Another stated hash is another request, not a merge into this one.
	q2 := q
	q2.FileSHA256 = strings.Repeat("cd", 32)
	if _, p2, err := w.a.AskSign(t.Context(), HostRequester(w.h), q2, ""); err != nil || p2.ID == p.ID {
		t.Fatalf("another stated hash merged: %v %v", p2, err)
	}
	w.note(t)
	// The signer signs the prehash, whatever the stated hash says.
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if len(f.seen) != 1 || len(f.seen[0]) != 64 || f.seen[0][0] != 0x0a {
		t.Fatalf("the signer saw %x", f.seen)
	}
	got, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, p.ID)
	if err != nil || got.FileSHA256 != sha || got.FileSize != 1234 {
		t.Fatalf("the claim: %+v %v", got, err)
	}
	for name, mut := range map[string]func(*SignAsk){
		"63 hex digits":   func(q *SignAsk) { q.FileSHA256 = sha[:63] },
		"65 hex digits":   func(q *SignAsk) { q.FileSHA256 = sha + "a" },
		"upper case":      func(q *SignAsk) { q.FileSHA256 = strings.ToUpper(sha) },
		"not hex":         func(q *SignAsk) { q.FileSHA256 = strings.Repeat("zz", 32) },
		"a negative size": func(q *SignAsk) { q.FileSize = -1 },
	} {
		q := signAskN(9)
		mut(&q)
		if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// approvedSign files and approves a sign ask for who: its id.
func approvedSign(t *testing.T, w *world, who Requester, q SignAsk) string {
	t.Helper()
	_, p, err := w.a.AskSign(t.Context(), who, q, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	return p.ID
}

// An approved sign request turned "expired" ClaimWindow after the
// approval, though its signature was stored: the person had signed, and
// the asker that reconnected late got nothing.
func TestAStoredSignatureIsTheOutcomeClaimableAgainUntilSwept(t *testing.T) {
	w, _ := signWorld(t)
	who := HostRequester(w.h)
	id := approvedSign(t, w, who, signAsk())
	unclaimed := approvedSign(t, w, who, signAskN(5))
	w.clk.add(ClaimWindow + time.Hour)
	if err := w.a.Sweep(t.Context(), DefaultRetention); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{id, unclaimed} {
		r, err := w.a.Get(t.Context(), x)
		if err != nil || r.State != StateApproved {
			t.Fatalf("%s past the claim window: %s %v", x, r.State, err)
		}
		if v := w.a.View(t.Context(), r); v.State == StateExpired || v.Sign == nil || !v.Sign.Signed || v.Decision != "approved" {
			t.Fatalf("the view says %s, signed %v, decision %q", v.State, v.Sign != nil && v.Sign.Signed, v.Decision)
		}
		if !r.deadline().IsZero() {
			t.Fatalf("a held signature has a deadline: %v", r.deadline())
		}
	}
	first, err := w.a.ClaimSign(t.Context(), who, id)
	if err != nil || first.Request != id || string(first.Signature) != "sig of 0a0a0a0a dun v1\tlinux" || first.KeyID != "ABC123" {
		t.Fatalf("the late claim: %+v %v", first, err)
	}
	again, err := w.a.ClaimSign(t.Context(), who, id)
	if err != nil || string(again.Signature) != string(first.Signature) {
		t.Fatalf("a repeated claim: %+v %v", again, err)
	}
	if got, p, err := w.a.AskSign(t.Context(), who, signAsk(), id); err != nil || p.ID != "" || string(got.Signature) != string(first.Signature) {
		t.Fatalf("the ask's follow-up after a claim: %+v %v %v", got, p, err)
	}
	if r, _ := w.a.Get(t.Context(), id); r.State != StateClaimed {
		t.Fatalf("claimed: %s", r.State)
	}
	if _, err := w.a.ClaimSign(t.Context(), HostRequester(w.h2), id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another requester's claim: %v", err)
	}
	// Sweep's keep applies to both, claimed or not.
	w.clk.add(DefaultRetention + time.Minute)
	if err := w.a.Sweep(t.Context(), DefaultRetention); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{id, unclaimed} {
		if _, err := w.a.Get(t.Context(), x); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s kept past keep: %v", x, err)
		}
	}
	if _, err := w.a.ClaimSign(t.Context(), who, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a swept request claimed: %v", err)
	}
}

func TestClaimSignSaysPendingDeniedExpiredAndRefusesAnotherKind(t *testing.T) {
	w, _ := signWorld(t)
	who := HostRequester(w.h)
	_, p, _ := w.a.AskSign(t.Context(), who, signAsk(), "")
	w.note(t)
	if _, err := w.a.ClaimSign(t.Context(), who, p.ID); !errors.Is(err, ErrNotYet) {
		t.Fatalf("pending: %v", err)
	}
	w.a.Decide(t.Context(), p.ID, Decision{Verdict: Resubmit, Reason: "say linux/amd64"})
	var d *Denied
	if _, err := w.a.ClaimSign(t.Context(), who, p.ID); !errors.As(err, &d) || !d.Resubmit || d.Reason != "say linux/amd64" {
		t.Fatalf("denied for refining: %v", err)
	}
	_, p2, _ := w.a.AskSign(t.Context(), who, signAskN(2), "")
	w.note(t)
	w.clk.add(SignPendingTTL + time.Minute) // a sign request waits 7 days by default
	if _, err := w.a.ClaimSign(t.Context(), who, p2.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired undecided: %v", err)
	}
	_, p3, _ := w.a.AskSecret(t.Context(), who, SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if _, err := w.a.ClaimSign(t.Context(), who, p3.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a secret request: %v", err)
	}
	if _, err := w.a.ClaimSign(t.Context(), HostRequester(w.h2), p3.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another requester's secret: %v", err)
	}
}

func TestClaimSignOverTheLinkWaitsThenReturnsTheSameSignature(t *testing.T) {
	l := newLinked(t, false)
	f := &fakeSigners{keyID: "ABC123"}
	h := l.a.Hooks()
	h.Signers = f
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	l.a = a
	c := l.dialUnix(t, l.hk)
	_, p, err := a.AskSign(t.Context(), HostRequester(l.h), signAsk(), "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	l.note(t)
	if _, err := c.ClaimSign(t.Context(), p.ID); !errors.Is(err, ErrNotYet) {
		t.Fatalf("pending over the link: %v", err)
	}
	if err := a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	l.clk.add(ClaimWindow * 3)
	for range 2 {
		got, err := c.ClaimSign(t.Context(), p.ID)
		if err != nil || got.Request != p.ID || string(got.Signature) != "sig of 0a0a0a0a dun v1\tlinux" {
			t.Fatalf("the claim over the link: %+v %v", got, err)
		}
	}
	other := l.dialUnix(t, l.h2)
	if _, err := other.ClaimSign(t.Context(), p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another host's claim over the link: %v", err)
	}
}

func TestErrKeyRotatedHasItsOwnWireKindApartFromConflictAndCarriesItsFields(t *testing.T) {
	err := fmt.Errorf("trust: signing dun: %w", rotated(SignSpec{Product: "dun", KeyID: "A"}, "B"))
	var kr *KeyRotatedError
	if !errors.As(err, &kr) || *kr != (KeyRotatedError{Product: "dun", Was: "A", Now: "B"}) || !errors.Is(err, ErrKeyRotated) {
		t.Fatalf("locally: %v", err)
	}
	if kr.Error() != "product dun's key changed (was A, now B): ask again" {
		t.Fatalf("its text: %q", kr.Error())
	}
	// Through JSON, as the link carries it.
	b, _ := json.Marshal(toRPCError(err))
	var e rpcError
	if json.Unmarshal(b, &e) != nil || e.Kind != "key_rotated" || e.Code != 409 {
		t.Fatalf("on the wire: %s", b)
	}
	back := fromRPCError(&e)
	var got *KeyRotatedError
	if !errors.Is(back, ErrKeyRotated) || errors.Is(back, ErrConflict) || !errors.As(back, &got) || *got != *kr || back.Error() != err.Error() {
		t.Fatalf("back from the wire: %v (%+v)", back, got)
	}
}

// A Check that refused with ErrInvalid (the comment's shape), ErrForbidden
// or ErrConflict became a *Denied: a 403 "denied" for a malformed ask.
func TestChecksSentinelsPassThroughToTheLinksStatusWithOnlyTheHooksWords(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{fmt.Errorf("%w: the comment names no platform", ErrInvalid), 400},
		{fmt.Errorf("%w: dun is frozen for the release", ErrForbidden), 403},
		{fmt.Errorf("%w: dun's key is being rotated", ErrConflict), 409},
	} {
		w, f := signWorld(t)
		f.checkErr = c.err
		_, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
		var d *Denied
		if errors.As(err, &d) || !errors.Is(err, c.err) {
			t.Fatalf("%v: became %v", c.err, err)
		}
		e := toRPCError(err)
		if e.Code != c.code || e.Message != c.err.Error() {
			t.Fatalf("%v: on the wire %+v", c.err, e)
		}
	}
	// Any other error is a *Denied naming the product and nothing of the
	// hook's words (secreview-4: a key path in a plain error reached the
	// requester); the words are in the Audit.
	w, f := signWorld(t)
	f.checkErr = errors.New("open /etc/trust/products/dun.key: permission denied")
	_, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	var d *Denied
	if !errors.As(err, &d) || !strings.HasPrefix(d.Reason, "product dun: ") || strings.Contains(err.Error(), "dun.key") {
		t.Fatalf("a plain refusal: %v", err)
	}
	if !w.audit.has("internal_error", "/etc/trust/products/dun.key") {
		t.Fatalf("the hook's words are not in the audit: %v", w.audit.actions())
	}
	select {
	case r := <-w.notes:
		t.Fatalf("a person was shown a refused ask: %+v", r)
	default:
	}
}

type requesterKinds struct {
	*policy
	total int
	kinds map[Kind]int
}

func (p requesterKinds) MaxWaiting(context.Context, Requester) int { return p.total }
func (p requesterKinds) MaxWaitingFor(_ context.Context, _ Requester, k Kind) int {
	return p.kinds[k]
}

// One socket requester holding 16 runs and 16 signs needed a total of
// 32 (which let it hold 32 runs): signs counted in the per-requester total.
func TestARequestersSignsAreAPoolOfTheirOwnOutsideItsTotal(t *testing.T) {
	who := tokenReq(t, ViaSocket, "uid-1000", "carl")
	signs := func(w *world, n int) error {
		for i := range n {
			if _, _, err := w.a.AskSign(t.Context(), who, signAskN(i), ""); err != nil {
				return fmt.Errorf("sign %d: %w", i+1, err)
			}
		}
		return nil
	}
	runs := func(w *world, n int) error {
		for i := range n {
			if _, err := w.a.RequestRun(t.Context(), who, LiftAsk{Host: "hz", RunAs: "deploy", Script: strings.Repeat("r", i+1)}); err != nil {
				return fmt.Errorf("run %d: %w", i+1, err)
			}
		}
		return nil
	}
	// The default: MaxWaitingPerHost signs, beside a full total of runs.
	w, _ := signHooked(t, func(p *policy) Policy { return requesterKinds{policy: p, total: 2} })
	drain(w)
	if err := runs(w, 2); err != nil {
		t.Fatal(err)
	}
	if err := runs(w, 3); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a total of 2: %v", err)
	}
	if err := signs(w, MaxWaitingPerHost); err != nil {
		t.Fatalf("signs with the total full of runs: %v", err)
	}
	if _, _, err := w.a.AskSign(t.Context(), who, signAskN(MaxWaitingPerHost), ""); !errors.Is(err, ErrTooMany) {
		t.Fatalf("sign %d of one requester's: %v", MaxWaitingPerHost+1, err)
	}
	// Signs first: they take no run's slot.
	w, _ = signHooked(t, func(p *policy) Policy { return requesterKinds{policy: p, total: 2} })
	drain(w)
	if err := signs(w, 4); err != nil {
		t.Fatal(err)
	}
	if err := runs(w, 2); err != nil {
		t.Fatalf("waiting signs took the requester's run slots: %v", err)
	}
	// 16 and 16, as trust's socket requester needs.
	w, _ = signHooked(t, func(p *policy) Policy {
		return requesterKinds{policy: p, total: 16, kinds: map[Kind]int{KindSign: 16}}
	})
	drain(w)
	if err := runs(w, 16); err != nil {
		t.Fatal(err)
	}
	if err := signs(w, 16); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.a.AskSign(t.Context(), who, signAskN(16), ""); !errors.Is(err, ErrTooMany) {
		t.Fatalf("sign 17 under a KindSign limit of 16: %v", err)
	}
	// Another kind's limit is a cap within the total, for that requester only.
	w, _ = signHooked(t, func(p *policy) Policy {
		return requesterKinds{policy: p, total: 8, kinds: map[Kind]int{KindSecret: 1, KindSign: -1}}
	})
	drain(w)
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "TOKEN", Ctx: ctxBox}, ""); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a second secret under a per-requester secret limit of 1: %v", err)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h2), SecretAsk{Ref: "TOKEN", Ctx: ctxBox}, ""); err != nil {
		t.Fatalf("another requester's secret: %v", err)
	}
	if err := signs(w, MaxWaitingPerHost+2); err != nil {
		t.Fatalf("a negative KindSign limit is none: %v", err)
	}
}

// A pending request filed before FileSHA256/FileSize existed did not
// merge with the identical new ask: zero is "unknown", and matches.
func TestUnknownFileFieldsMatchAndAMergeKeepsTheKnownValue(t *testing.T) {
	w, _ := signWorld(t)
	who := HostRequester(w.h)
	sha := strings.Repeat("ab", 32)
	old := signAsk() // no file fields: from before the upgrade
	_, p, err := w.a.AskSign(t.Context(), who, old, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	known := signAsk()
	known.FileSHA256, known.FileSize = sha, 10
	if _, p2, err := w.a.AskSign(t.Context(), who, known, ""); err != nil || p2.ID != p.ID {
		t.Fatalf("the new ask did not merge into the old request: %v %v", p2, err)
	}
	if r, _ := w.a.Get(t.Context(), p.ID); r.Sign.FileSHA256 != sha || r.Sign.FileSize != 10 {
		t.Fatalf("the merge did not keep the known values: %+v", r.Sign)
	}
	// An unknown ask merges with the known one, and changes nothing.
	if _, p3, err := w.a.AskSign(t.Context(), who, old, ""); err != nil || p3.ID != p.ID {
		t.Fatalf("an unknown ask: %v %v", p3, err)
	}
	if r, _ := w.a.Get(t.Context(), p.ID); r.Sign.FileSHA256 != sha || r.Sign.FileSize != 10 {
		t.Fatalf("an unknown ask erased a known value: %+v", r.Sign)
	}
	// Two known values that differ are two requests.
	other := known
	other.FileSize = 11
	if _, p4, err := w.a.AskSign(t.Context(), who, other, ""); err != nil || p4.ID == p.ID {
		t.Fatalf("a different known size merged: %v %v", p4, err)
	}
	w.note(t)
	// A follow-up that does not restate them claims.
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if got, _, err := w.a.AskSign(t.Context(), who, old, p.ID); err != nil || got.FileSHA256 != sha {
		t.Fatalf("the unknown follow-up's claim: %+v %v", got, err)
	}
}
