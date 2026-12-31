package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// extWorld is a world whose run-grant key is external: the authority
// holds only its public half, and dev (the person's device) signs.
func extWorld(t *testing.T) (*world, ed25519.PrivateKey) {
	t.Helper()
	w := newWorld(t)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	w.keys.g = ExternalSigner(dev.Public().(ed25519.PublicKey))
	h := w.a.Hooks()
	h.Keys = w.keys
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w, dev
}

func (w *world) askRun(t *testing.T) Request {
	t.Helper()
	r, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Args: []string{"a"}, Secrets: []string{"TOKEN"}, Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	return r
}

// grantBytes is Draft's canon for a run.
func (w *world) grantBytes(ctx context.Context, id string, d Decision) ([]byte, error) {
	dr, err := w.a.Draft(ctx, id, d)
	return dr.Canon, err
}

func devSign(dev ed25519.PrivateKey, domain string, canon []byte) []byte {
	return ed25519.Sign(dev, append([]byte(domain), canon...))
}

func TestGrantedWithAGoodSignatureOverTheStoredCanonApprovesExactlyOnce(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	approve := Decision{Verdict: Approve, By: "carl", Fresh: true}
	canon, err := w.grantBytes(t.Context(), r.ID, approve)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	if !bytes.Equal(got.GrantCanon, canon) || !bytes.Equal(w.a.View(t.Context(), got).GrantDraft, canon) || got.State != StatePending {
		t.Fatalf("the drafted bytes are not stored and shown: %q", got.GrantCanon)
	}
	again, _ := w.grantBytes(t.Context(), r.ID, approve)
	if !bytes.Equal(again, canon) {
		t.Fatal("GrantBytes is not deterministic for one decision")
	}
	sig := devSign(dev, DomainGrant, canon)
	if err := w.a.ApproveSigned(t.Context(), r.ID, approve, canon, sig); err != nil {
		t.Fatal(err)
	}
	got, _ = w.a.Get(t.Context(), r.ID)
	if got.State != StateApproved || !bytes.Equal(got.GrantCanon, canon) || !bytes.Equal(got.GrantSig, sig) || w.a.View(t.Context(), got).GrantDraft != nil {
		t.Fatalf("%s %q", got.State, got.GrantCanon)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, approve, canon, sig); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second Granted: %v", err)
	}
	if n := strings.Count(strings.Join(w.audit.actions(), " "), "run:decided"); n != 1 {
		t.Fatalf("decided %d times", n)
	}
	// What the target receives is the stored canon, byte for byte, and it
	// parses under the grant key.
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gc, _ := base64.StdEncoding.DecodeString(c.Grant)
	gs, _ := base64.StdEncoding.DecodeString(c.Signature)
	if !bytes.Equal(gc, canon) || !bytes.Equal(gs, sig) {
		t.Fatal("the claim's grant is not the bytes signed")
	}
	g, err := ParseRunGrant(pinAll(w.keys.gPub()), gc, gs)
	if err != nil || g.ID != r.ID || g.Host != "hz" || g.RunAs != "root" {
		t.Fatalf("%+v %v", g, err)
	}
	nb, _ := time.Parse(time.RFC3339, g.NotBefore)
	na, _ := time.Parse(time.RFC3339, g.NotAfter)
	if na.Sub(nb) != GrantTTL || !got.GrantExpires.Equal(got.GrantFrom.Add(GrantTTL)) {
		t.Fatalf("window %s..%s, expires %v", g.NotBefore, g.NotAfter, got.GrantExpires)
	}
}

func TestGrantedRefusesOtherBytesTheWrongKeyOrDomainAndTheRunStaysPending(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	d := Decision{Verdict: Approve, By: "carl"}
	canon, err := w.grantBytes(t.Context(), r.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Replace(canon, []byte(`"run_as":"root"`), []byte(`"run_as":"carl"`), 1)
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name       string
		canon, sig []byte
		want       error
	}{
		{"a signature over different bytes", canon, devSign(dev, DomainGrant, other), ErrBadSignature},
		{"different bytes, signed", other, devSign(dev, DomainGrant, other), ErrDraftStale},
		{"the wrong key", canon, devSign(wrong, DomainGrant, canon), ErrBadSignature},
		{"the permit key", canon, devSign(w.keys.s, DomainGrant, canon), ErrBadSignature},
		{"another domain", canon, devSign(dev, DomainPermit, canon), ErrBadSignature},
		{"no domain", canon, ed25519.Sign(dev, canon), ErrBadSignature},
		{"a short signature", canon, devSign(dev, DomainGrant, canon)[:63], ErrBadSignature},
	}
	for _, c := range cases {
		if err := w.a.ApproveSigned(t.Context(), r.ID, d, c.canon, c.sig); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
		if got, _ := w.a.Get(t.Context(), r.ID); got.State != StatePending || got.GrantSig != nil {
			t.Fatalf("%s: the run is %s", c.name, got.State)
		}
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, d, canon, devSign(dev, DomainGrant, canon)); err != nil {
		t.Fatalf("the good signature after the bad ones: %v", err)
	}
}

func TestGrantedBeforeAnyDraftIsStale(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	g, err := w.a.grantAt(t.Context(), r, w.clk.now(), randomHex(16), GrantTTL, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Approve}, g.canon, devSign(dev, DomainGrant, g.canon)); !errors.Is(err, ErrDraftStale) {
		t.Fatalf("bytes nobody drafted: %v", err)
	}
}

func TestDecideApproveUnderAnExternalGrantKeyIsErrExternalButDenyWorks(t *testing.T) {
	w, _ := extWorld(t)
	r := w.askRun(t)
	err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl"})
	if !errors.Is(err, ErrExternal) || !strings.Contains(err.Error(), "ApproveSigned") {
		t.Fatalf("%v", err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != StatePending {
		t.Fatalf("%s", got.State)
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Reason: "no", By: "carl"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := w.a.Get(t.Context(), r.ID); got.State != StateRejected {
		t.Fatalf("%s", got.State)
	}
	r2 := w.askRun(t)
	if err := w.a.Decide(t.Context(), r2.ID, Decision{Verdict: Resubmit, Reason: "narrower", By: "carl"}); err != nil {
		t.Fatal(err)
	}
}

func TestANarrowedDecisionsGrantBytesAreWhatGrantedAccepts(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	asked := Decision{Verdict: Approve, By: "carl"}
	narrow := Decision{Verdict: Approve, By: "carl", Narrowed: []Change{{Dimension: "ttl", Kind: Duration, Ask: GrantTTL.String(), Approved: "2m0s"}}}
	full, err := w.grantBytes(t.Context(), r.ID, asked)
	if err != nil {
		t.Fatal(err)
	}
	short, err := w.grantBytes(t.Context(), r.ID, narrow)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(full, short) {
		t.Fatal("a narrowed decision drafted the same grant")
	}
	if again, _ := w.grantBytes(t.Context(), r.ID, asked); !bytes.Equal(again, full) {
		t.Fatal("drafting another decision moved this one's bytes")
	}
	wide := narrow
	wide.Narrowed = []Change{{Dimension: "ttl", Kind: Duration, Ask: GrantTTL.String(), Approved: "1h"}}
	if _, err := w.grantBytes(t.Context(), r.ID, wide); !errors.Is(err, ErrWidening) {
		t.Fatalf("a widening: %v", err)
	}
	sig := devSign(dev, DomainGrant, short)
	if err := w.a.ApproveSigned(t.Context(), r.ID, asked, short, sig); !errors.Is(err, ErrDraftStale) {
		t.Fatalf("the narrowed bytes under the as-asked decision: %v", err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, narrow, short, sig); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	g, err := ParseRunGrant(pinAll(w.keys.gPub()), got.GrantCanon, got.GrantSig)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := time.Parse(time.RFC3339, g.NotBefore)
	na, _ := time.Parse(time.RFC3339, g.NotAfter)
	if na.Sub(nb) != 2*time.Minute || !got.GrantExpires.Equal(got.GrantFrom.Add(2*time.Minute)) {
		t.Fatalf("window %v, expires %v", na.Sub(nb), got.GrantExpires)
	}
	if len(got.Granted) != 1 || got.Granted[0].Approved != "2m0s" {
		t.Fatalf("%+v", got.Granted)
	}
}

func TestAClosedDraftWindowMovesAndItsOldBytesAreStale(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	d := Decision{Verdict: Approve}
	old, _ := w.grantBytes(t.Context(), r.ID, d)
	w.clk.add(GrantTTL)
	if err := w.a.ApproveSigned(t.Context(), r.ID, d, old, devSign(dev, DomainGrant, old)); !errors.Is(err, ErrDraftStale) {
		t.Fatalf("a closed window: %v", err)
	}
	fresh, _ := w.grantBytes(t.Context(), r.ID, d)
	if bytes.Equal(fresh, old) {
		t.Fatal("the window did not move")
	}
	pre, _ := w.a.Get(t.Context(), r.ID)
	if !pre.GrantFrom.Equal(w.clk.now()) {
		t.Fatalf("from %v", pre.GrantFrom)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, d, fresh, devSign(dev, DomainGrant, fresh)); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentGrantedCallsAreDecideOnce(t *testing.T) {
	w, dev := extWorld(t)
	r := w.askRun(t)
	d := Decision{Verdict: Approve, By: "carl"}
	canon, _ := w.grantBytes(t.Context(), r.ID, d)
	sig := devSign(dev, DomainGrant, canon)
	const n = 16
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- w.a.ApproveSigned(t.Context(), r.ID, d, canon, sig) }()
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrConflict):
			t.Fatalf("%v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d approvals", ok)
	}
}

func TestOneKeyListedTwiceIsRefusedEvenBehindAnExternalSigner(t *testing.T) {
	w := newWorld(t)
	h := w.a.Hooks()
	k := w.keys
	k.g = k.s
	h.Keys = k
	if _, err := NewAuthority(h); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "listed twice") {
		t.Fatalf("%v", err)
	}
	// The same public key behind an external signer is the same key.
	k.g = ExternalSigner(k.s.Public().(ed25519.PublicKey))
	h.Keys = k
	if _, err := NewAuthority(h); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	h.Keys = StaticKeys(w.keys.x)
	if _, err := NewAuthority(h); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("no signing key: %v", err)
	}
}

func TestAStandingApprovalOfARunUnderAnExternalKeyWaitsForAPerson(t *testing.T) {
	w, _ := extWorld(t)
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve, By: "standing"}, true }
	r := w.askRun(t) // askRun waits for the approver's note
	if r.State != StatePending {
		t.Fatalf("%s", r.State)
	}
	// A standing Deny still holds.
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Deny, Reason: "never", By: "standing"}, true }
	r2, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "echo other\n", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	if r2.State != StateRejected {
		t.Fatalf("%s", r2.State)
	}
}

func TestAWholeGrantKeySignsTheBytesTheApproverWasShown(t *testing.T) {
	w := newWorld(t)
	r := w.askRun(t)
	d := Decision{Verdict: Approve, By: "carl"}
	shown, err := w.grantBytes(t.Context(), r.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	w.clk.add(time.Minute)
	if err := w.a.Decide(t.Context(), r.ID, d); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), r.ID)
	if !bytes.Equal(got.GrantCanon, shown) {
		t.Fatalf("signed %q, shown %q", got.GrantCanon, shown)
	}
	if _, err := ParseRunGrant(pinAll(w.keys.grantPriv().Public().(ed25519.PublicKey)), got.GrantCanon, got.GrantSig); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRunGrant(pinAll(w.keys.sPub()), got.GrantCanon, got.GrantSig); err == nil {
		t.Fatal("a run grant verifies under the permit key")
	}
}
