package trust

// Authority.Signed: the external path, where the embedder's own ceremony
// (a split key whose second share is the person's device) makes the
// signature and trust verifies it. The signatures here are real minisign
// files, made with the standard library's Ed25519 in the test (the format
// is four lines; a prehashed one signs the 64-byte prehash the ask names);
// trust/minisign's trust_test.go checks the same path with its keys and a
// file the reference tool made.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust/internal/minisig"
)

type msKey struct {
	id   [8]byte
	priv ed25519.PrivateKey
}

func newMSKey(t *testing.T) msKey {
	t.Helper()
	var k msKey
	if _, err := rand.Read(k.id[:]); err != nil {
		t.Fatal(err)
	}
	_, k.priv, _ = ed25519.GenerateKey(rand.Reader)
	return k
}

func (k msKey) idString() string { return minisig.KeyIDString(k.id) }

// minisigFile is a signature file as minisign writes it: alg over msg,
// then the global signature over signature | trusted.
func minisigFile(k msKey, alg string, msg []byte, trusted string) []byte {
	var sig [64]byte
	copy(sig[:], ed25519.Sign(k.priv, msg))
	global := ed25519.Sign(k.priv, minisig.GlobalMessage(sig, trusted))
	line := append(append([]byte(alg), k.id[:]...), sig[:]...)
	return []byte("untrusted comment: signature from a ceremony\n" + base64.StdEncoding.EncodeToString(line) + "\n" +
		"trusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

func prehashBytes(t *testing.T) []byte {
	b, err := hex.DecodeString(prehashHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// externalWorld: product dun, signed by the embedder's ceremony, with key k.
func externalWorld(t *testing.T) (*world, *fakeSigners, msKey) {
	w, f := signWorld(t)
	k := newMSKey(t)
	f.keyID, f.external, f.pub = k.idString(), true, k.priv.Public().(ed25519.PublicKey)
	return w, f, k
}

func pendingUnsigned(t *testing.T, w *world, id string) {
	t.Helper()
	r, err := w.a.Get(t.Context(), id)
	if err != nil || r.State != StatePending || r.Sign.Signature != nil || r.Decision != nil {
		t.Fatalf("the request is %s, signature %q, decision %+v (%v): want it pending and unsigned", r.State, r.Sign.Signature, r.Decision, err)
	}
}

func TestSignedVerifiesTheCeremonysSignatureApprovesOnceAndTheAskerClaimsIt(t *testing.T) {
	w, f, k := externalWorld(t)
	who := HostRequester(w.h)
	_, p, err := w.a.AskSign(t.Context(), who, signAsk(), "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	if r := w.note(t); r.Sign.KeyID != k.idString() {
		t.Fatalf("shown key %s, want %s", r.Sign.KeyID, k.idString())
	}
	// Decide cannot approve an external product: it names Signed.
	err = w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve})
	if !errors.Is(err, ErrSignExternal) || !strings.Contains(err.Error(), "Signed") {
		t.Fatalf("Decide(Approve) on an external product: %v", err)
	}
	pendingUnsigned(t, w, p.ID)
	sig := minisigFile(k, minisig.AlgPrehashed, prehashBytes(t), signAsk().Comment)
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve, By: "carl (device)"}, sig); err != nil {
		t.Fatal(err)
	}
	r, _ := w.a.Get(t.Context(), p.ID)
	if r.State != StateApproved || !bytes.Equal(r.Sign.Signature, sig) || r.Decision == nil || r.Decision.By != "carl (device)" {
		t.Fatalf("after Signed: %s %q %+v", r.State, r.Sign.Signature, r.Decision)
	}
	// decide-once: a second Signed, or a Decide, is a conflict.
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second Signed: %v", err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Deny}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a Deny after Signed: %v", err)
	}
	got, p2, err := w.a.AskSign(t.Context(), who, signAsk(), p.ID)
	if err != nil || p2.ID != "" || !bytes.Equal(got.Signature, sig) || got.KeyID != k.idString() {
		t.Fatalf("the claim: %+v %v %v", got, p2, err)
	}
	if len(f.seen) != 1 {
		t.Fatalf("SignProduct ran %d times: only the refused Decide calls it", len(f.seen))
	}
}

func TestSignedRefusesASignatureThatDoesNotVerifyAndTheRequestStaysPending(t *testing.T) {
	w, _, k := externalWorld(t)
	_, p, _ := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	w.note(t)
	pre, comment := prehashBytes(t), signAsk().Comment
	other := newMSKey(t)
	otherSameID := newMSKey(t)
	otherSameID.id = k.id
	sameKeyOtherID := k
	sameKeyOtherID.id[0] ^= 1
	good := minisigFile(k, minisig.AlgPrehashed, pre, comment)
	tamperGlobal := func() []byte {
		ls := strings.Split(strings.TrimSuffix(string(good), "\n"), "\n")
		g, _ := base64.StdEncoding.DecodeString(ls[3])
		g[7] ^= 1
		ls[3] = base64.StdEncoding.EncodeToString(g)
		return []byte(strings.Join(ls, "\n") + "\n")
	}
	tamperComment := func() []byte {
		// The comment changed after signing: the global signature no
		// longer covers it.
		return bytes.Replace(good, []byte("trusted comment: "+comment), []byte("trusted comment: dun v2\tlinux"), 1)
	}
	for name, sig := range map[string][]byte{
		"a wrong comment":                {},
		"a wrong prehash":                minisigFile(k, minisig.AlgPrehashed, bytes.Repeat([]byte{0x0b}, 64), comment),
		"a legacy (Ed) signature":        minisigFile(k, minisig.AlgLegacy, pre, comment),
		"another key":                    minisigFile(other, minisig.AlgPrehashed, pre, comment),
		"another key with the same ID":   minisigFile(otherSameID, minisig.AlgPrehashed, pre, comment),
		"the key under another key ID":   minisigFile(sameKeyOtherID, minisig.AlgPrehashed, pre, comment),
		"a tampered global signature":    tamperGlobal(),
		"a comment edited after signing": tamperComment(),
		"trailing data":                  append(bytes.Clone(good), "x"...),
		"a fifth line":                   append(bytes.Clone(good), "\n"...),
		"carriage returns":               bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
		"too large":                      bytes.Repeat([]byte("x"), MaxSignature+1),
	} {
		if name == "a wrong comment" {
			sig = minisigFile(k, minisig.AlgPrehashed, pre, "dun v2\tlinux")
		}
		err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig)
		if !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v, want ErrBadSignature", name, err)
		}
		if name == "too large" && !strings.Contains(err.Error(), "at most 16384") {
			t.Errorf("an oversized file reached the parser: %v", err)
		}
		pendingUnsigned(t, w, p.ID)
	}
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, nil); !errors.Is(err, ErrBadSignature) {
		t.Errorf("no file: %v", err)
	}
	// The ceremony runs again and succeeds.
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, good); err != nil {
		t.Fatalf("a retry with a good signature: %v", err)
	}
}

func TestSignedIsDecidesApprovalFreshByReasonAndNoOtherVerdict(t *testing.T) {
	w, _, k := externalWorld(t)
	_, p, _ := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	w.note(t)
	sig := minisigFile(k, minisig.AlgPrehashed, prehashBytes(t), signAsk().Comment)
	for _, v := range []Verdict{Deny, Resubmit} {
		if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: v, Reason: "no"}, sig); !errors.Is(err, ErrInvalid) {
			t.Errorf("Signed with %s: %v", v, err)
		}
	}
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve, By: "carl‮"}, sig); !errors.Is(err, ErrInvalid) {
		t.Errorf("a bidi approver name: %v", err)
	}
	w.pol.mu.Lock()
	w.pol.fresh = true
	w.pol.mu.Unlock()
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrNeedFresh) {
		t.Errorf("no fresh proof: %v", err)
	}
	pendingUnsigned(t, w, p.ID)
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve, Fresh: true, Fingerprint: p.Fingerprint}, sig); err != nil {
		t.Fatal(err)
	}
}

func TestSignedWithARotatedKeyIsErrKeyRotatedNotAConflictAndADenyStillGoesThroughDecide(t *testing.T) {
	w, f, k := externalWorld(t)
	_, p, _ := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	w.note(t)
	sig := minisigFile(k, minisig.AlgPrehashed, prehashBytes(t), signAsk().Comment)
	// Check names a new key while Public does not: rotated.
	f.mu.Lock()
	f.keyID, f.pubID = "ROTATED", k.idString()
	f.mu.Unlock()
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrKeyRotated) || errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), k.idString()) {
		t.Fatalf("Check rotated: %v", err)
	}
	pendingUnsigned(t, w, p.ID)
	// Public names a new key while Check does not: rotated as well.
	f.mu.Lock()
	f.keyID, f.pubID = k.idString(), "ROTATED"
	f.mu.Unlock()
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrKeyRotated) || errors.Is(err, ErrConflict) {
		t.Fatalf("Public rotated: %v", err)
	}
	pendingUnsigned(t, w, p.ID)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Deny, Reason: "not this one"}); err != nil {
		t.Fatal(err)
	}
	if r, _ := w.a.Get(t.Context(), p.ID); r.State != StateRejected || r.Sign.Signature != nil {
		t.Fatalf("denied: %s %q", r.State, r.Sign.Signature)
	}
	// Decided already: ErrConflict, whatever the key does, never ErrKeyRotated.
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrConflict) || errors.Is(err, ErrKeyRotated) {
		t.Fatalf("Signed on a denied request: %v", err)
	}
}

func TestSignedOnARequestThatIsNotASignIsRefused(t *testing.T) {
	w, _, k := externalWorld(t)
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "db", Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	sig := minisigFile(k, minisig.AlgPrehashed, prehashBytes(t), signAsk().Comment)
	if err := w.a.Signed(t.Context(), p.ID, Decision{Verdict: Approve}, sig); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Signed on a secret request: %v", err)
	}
	if r, _ := w.a.Get(t.Context(), p.ID); r.State != StatePending {
		t.Fatalf("the secret request is %s", r.State)
	}
}
