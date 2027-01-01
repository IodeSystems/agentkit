package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
)

// twoDevices is a world whose runs two external keys both cover (two
// devices, each its own key), listed devA first.
func twoDevices(t *testing.T) (w *world, devA, devB ed25519.PrivateKey) {
	t.Helper()
	w = newWorld(t)
	devA, devB = newKey(t), newKey(t)
	h := w.a.Hooks()
	h.Keys = StaticKeys(w.keys.x,
		SigningKey{Signer: ExternalSigner(pubOf(devA)), Scope: KindScope(ScopeRun)},
		SigningKey{Signer: ExternalSigner(pubOf(devB)), Scope: KindScope(ScopeRun)},
		SigningKey{Signer: w.keys.s, Scope: KindScope(ScopePermit, ScopeProfile, ScopeProposal)})
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w, devA, devB
}

func TestDecisionKeyChoosesBetweenTwoExternalKeysAndTheSameDecisionGivesTheSameBytes(t *testing.T) {
	w, devA, devB := twoDevices(t)
	r := w.askRun(t)
	idA, idB := KeyID(pubOf(devA)), KeyID(pubOf(devB))

	def, err := w.a.Draft(t.Context(), r.ID, Decision{Verdict: Approve})
	if err != nil || def.Key != idA {
		t.Fatalf("no Key: trust's pick is the first covering key: %+v %v", def, err)
	}
	withB := Decision{Verdict: Approve, Key: idB, Fresh: true}
	dB, err := w.a.Draft(t.Context(), r.ID, withB)
	if err != nil || dB.Key != idB || keyOf(dB.Canon) != idB {
		t.Fatalf("Key B: %+v %v", dB, err)
	}
	if again, _ := w.a.Draft(t.Context(), r.ID, withB); !bytes.Equal(again.Canon, dB.Canon) {
		t.Fatal("the same Decision gave other bytes")
	}
	if bytes.Equal(def.Canon, dB.Canon) {
		t.Fatal("two keys, one canon: the canon must name its key")
	}
	// B's bytes, approved with a Decision naming A (or none): stale.
	sigB := devSign(devB, DomainGrant, dB.Canon)
	for _, d := range []Decision{{Verdict: Approve, Key: idA, Fresh: true}, {Verdict: Approve, Fresh: true}} {
		if err := w.a.ApproveSigned(t.Context(), r.ID, d, dB.Canon, sigB); !errors.Is(err, ErrDraftStale) {
			t.Fatalf("B's draft approved with Key %q: %v", d.Key, err)
		}
	}
	// B's bytes signed by A: a bad signature.
	if err := w.a.ApproveSigned(t.Context(), r.ID, withB, dB.Canon, devSign(devA, DomainGrant, dB.Canon)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("A signed B's draft: %v", err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, withB, dB.Canon, sigB); err != nil {
		t.Fatal(err)
	}
	got := w.state(t, r.ID)
	if got.State != StateApproved || got.Decision.Key != idB {
		t.Fatalf("%s %+v", got.State, got.Decision)
	}
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gc, _ := base64.StdEncoding.DecodeString(c.Grant)
	gs, _ := base64.StdEncoding.DecodeString(c.Signature)
	if g, err := ParseRunGrant(w.a.Pins(), gc, gs); err != nil || g.Key != idB {
		t.Fatalf("the claimed grant: %+v %v", g, err)
	}
}

func TestDecisionKeyThatIsUnlistedOrDoesNotCoverTheAskIsRefused(t *testing.T) {
	w, _, _ := twoDevices(t)
	r := w.askRun(t)
	permitKey := KeyID(w.keys.sPub())
	for name, c := range map[string]struct {
		key  string
		want error
	}{
		"a key trust does not hold":      {KeyID(pubOf(newKey(t))), ErrNoKey},
		"trust's key that signs no runs": {permitKey, ErrNoKey},
		"not a key id at all\n":          {"ed25519:00\n", ErrInvalid},
	} {
		d := Decision{Verdict: Approve, Key: c.key, Fresh: true}
		if _, err := w.a.Draft(t.Context(), r.ID, d); !errors.Is(err, c.want) {
			t.Errorf("Draft, %s: %v", name, err)
		}
		if err := w.a.Decide(t.Context(), r.ID, d); !errors.Is(err, c.want) {
			t.Errorf("Decide, %s: %v", name, err)
		}
	}
	// Only an approval names a key, and only of a run or a proposal.
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Key: permitKey}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a Deny naming a key: %v", err)
	}
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Key: permitKey}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a secret's approval naming a key: %v", err)
	}
	if got := w.state(t, r.ID); got.State != StatePending {
		t.Fatalf("a refused key changed the run: %s", got.State)
	}
}

func TestDecisionKeyOnAProposalMustBeTheKeyFixedAtTheAsk(t *testing.T) {
	w := newWorld(t)
	r := w.propose(t, applyAsk())
	fixed := keyOf(r.Proposal.Canon)
	other := KeyID(w.keys.grantPriv().Public().(ed25519.PublicKey))
	if _, err := w.a.Draft(t.Context(), r.ID, Decision{Verdict: Approve, Key: other}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Draft with another key: %v", err)
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, Key: other}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Decide with another key: %v", err)
	}
	if d, err := w.a.Draft(t.Context(), r.ID, Decision{Verdict: Approve, Key: fixed}); err != nil || d.Key != fixed {
		t.Fatalf("Draft with the fixed key: %+v %v", d, err)
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, Key: fixed}); err != nil {
		t.Fatal(err)
	}
}

// A published list that pins only devA: Key B is refused (every host on
// the list would refuse its signature), for a run and for the next list.
func TestDecisionKeyNotPinnedByThePublishedListIsRefused(t *testing.T) {
	w := newRotWorld(t)
	srv, devA, devB := newKey(t), newKey(t), newKey(t)
	ks := []SigningKey{{Signer: srv, Scope: KindScope(ScopePermit, ScopeProfile, ScopeProposal)},
		{Signer: ExternalSigner(pubOf(devA)), Scope: runKeys}, {Signer: ExternalSigner(pubOf(devB)), Scope: runKeys}}
	a := w.mustStart(t, ks...)
	idA, idB := KeyID(pubOf(devA)), KeyID(pubOf(devB))
	boot := Pins{{Pub: pubOf(srv), Scope: ks[0].Scope}, {Pub: pubOf(devA), Scope: runKeys}, {Pub: pubOf(devB), Scope: runKeys}}
	// Before any list: either device may draft it.
	d, err := a.KeyListDraft(t.Context(), boot[:2], idB)
	if err != nil || d.Key != idB {
		t.Fatalf("signer B, no list yet: %+v %v", d, err)
	}
	if _, err := a.KeyListDraft(t.Context(), boot[:2], KeyID(pubOf(srv))); !errors.Is(err, ErrNoKey) {
		t.Fatalf("signer srv (no keys scope): %v", err)
	}
	if _, err := a.KeyListDraft(t.Context(), boot[:2], KeyID(pubOf(newKey(t)))); !errors.Is(err, ErrNoKey) {
		t.Fatalf("an unknown signer: %v", err)
	}
	if _, err := a.PublishKeyList(t.Context(), d.Canon, ed25519.Sign(devB, append([]byte(d.Domain), d.Canon...)), Override{}); err != nil {
		t.Fatal(err)
	}
	// The list pins srv and devA: B is trust's, but no host takes it.
	if _, err := a.KeyListDraft(t.Context(), boot[:2], idB); !errors.Is(err, ErrNoKey) {
		t.Fatalf("signer B, not on the list: %v", err)
	}
	if d, err := a.KeyListDraft(t.Context(), boot[:2], idA); err != nil || d.Key != idA {
		t.Fatalf("signer A: %+v %v", d, err)
	}
	r, err := a.RequestRun(t.Context(), HostRequester(w.hz), LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Draft(t.Context(), r.ID, Decision{Verdict: Approve, Key: idB}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("a run drafted for B, off the list: %v", err)
	}
	if d, err := a.Draft(t.Context(), r.ID, Decision{Verdict: Approve, Key: idA}); err != nil || d.Key != idA {
		t.Fatalf("a run drafted for A: %+v %v", d, err)
	}
}
