package trust

// KindSign in this module, with a fake signer: the format and its BLAKE2b
// are the nested module trust/minisign's (its trust_test.go runs the flow
// with real minisign signatures). Here: the shape checks, the flow's
// rules, and what a signer that fails or lies leads to.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeSigners struct {
	mu    sync.Mutex
	keyID string
	err   error
	out   []byte
	seen  [][]byte
	// The external path (productsign_signed_test.go): SignProduct answers
	// ErrSignExternal, and Public is pubID (else keyID) and pub.
	external bool
	pubID    string
	pub      []byte
	// checkErr, set, is Check's answer for every product.
	checkErr error
	// onlyFrom, set, is the one requester ID Check allows; whos is every
	// requester Check was asked for.
	onlyFrom string
	whos     []Requester
}

func (f *fakeSigners) Public(_ context.Context, s SignSpec) (string, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pub == nil {
		return "", nil, errors.New("no public key here")
	}
	if f.pubID != "" {
		return f.pubID, f.pub, nil
	}
	return f.keyID, f.pub, nil
}

func (f *fakeSigners) Check(_ context.Context, who Requester, s SignSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.whos = append(f.whos, who)
	if f.onlyFrom != "" && who.ID != f.onlyFrom {
		return "", fmt.Errorf("%w: product %s is not signed for %s", ErrForbidden, s.Product, who.Label())
	}
	if f.checkErr != nil {
		return "", f.checkErr
	}
	if s.Product != "dun" {
		return "", errors.New("no such product")
	}
	return f.keyID, nil
}

func (f *fakeSigners) SignProduct(_ context.Context, s SignSpec, pre []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen = append(f.seen, pre)
	if f.external {
		return nil, ErrSignExternal
	}
	if f.err != nil {
		return nil, f.err
	}
	if f.out != nil {
		return f.out, nil
	}
	return []byte("sig of " + s.Prehash[:8] + " " + s.Comment), nil
}

func signWorld(t *testing.T) (*world, *fakeSigners) {
	w := newWorld(t)
	f := &fakeSigners{keyID: "ABC123"}
	h := w.a.Hooks()
	h.Signers = f
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w, f
}

var prehashHex = strings.Repeat("0a", 64)

func signAsk() SignAsk {
	return SignAsk{Product: "dun", Version: "v1", File: "dun.tgz", Prehash: prehashHex, Comment: "dun v1\tlinux", Ctx: ctxBox}
}

func TestASignAskIsFiledShownAndSignedOnApprovalOnly(t *testing.T) {
	w, f := signWorld(t)
	who := HostRequester(w.h)
	_, p, err := w.a.AskSign(t.Context(), who, signAsk(), "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	r := w.note(t)
	if r.Sign == nil || r.Sign.KeyID != "ABC123" || len(f.seen) != 0 {
		t.Fatalf("filed %+v, signed %d times before approval", r.Sign, len(f.seen))
	}
	// The same ask again merges, it does not file a second request.
	if _, p2, err := w.a.AskSign(t.Context(), who, signAsk(), ""); err != nil || p2.ID != p.ID {
		t.Fatalf("a repeat ask: %v %v", p2, err)
	}
	// Another requester's identical ask is its own request.
	if _, p3, err := w.a.AskSign(t.Context(), HostRequester(w.h2), signAsk(), ""); err != nil || p3.ID == p.ID {
		t.Fatalf("another requester merged: %v %v", p3, err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if len(f.seen) != 1 || len(f.seen[0]) != 64 || f.seen[0][0] != 0x0a {
		t.Fatalf("the signer saw %x", f.seen)
	}
	// A follow-up for another artifact never claims this approval.
	other := signAsk()
	other.Prehash = strings.Repeat("0b", 64)
	if _, _, err := w.a.AskSign(t.Context(), who, other, p.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("another artifact claimed the approval: %v", err)
	}
	got, p4, err := w.a.AskSign(t.Context(), who, signAsk(), p.ID)
	if err != nil || p4.ID != "" || string(got.Signature) != "sig of 0a0a0a0a dun v1\tlinux" || got.KeyID != "ABC123" || got.Request != p.ID {
		t.Fatalf("%+v %v %v", got, p4, err)
	}
}

func TestASignerThatFailsOrReturnsTooMuchLeavesTheRequestPending(t *testing.T) {
	w, f := signWorld(t)
	_, p, _ := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	w.note(t)
	f.err = errors.New("the device did not answer")
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err == nil || !strings.Contains(err.Error(), "device") {
		t.Fatal(err)
	}
	f.err, f.out = nil, make([]byte, MaxSignature+1)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err == nil {
		t.Fatal("an oversized signature was kept")
	}
	if r, _ := w.a.Get(t.Context(), p.ID); r.State != StatePending || r.Sign.Signature != nil {
		t.Fatalf("%s %q", r.State, r.Sign.Signature)
	}
	f.keyID = "ROTATED"
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrKeyRotated) || errors.Is(err, ErrConflict) {
		t.Fatalf("a rotated key: %v", err)
	}
}

func TestASignAskIsNeverStandingNorNarrowed(t *testing.T) {
	w, _ := signWorld(t)
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve}, true }
	_, p, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), "")
	if err != nil || p.ID == "" {
		t.Fatalf("a standing policy answered a sign ask: %v %v", p, err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: []Change{{Dimension: "comment", Kind: Exact, Ask: "x", Approved: "x"}}}); !errors.Is(err, ErrWidening) {
		t.Fatalf("a narrowed sign: %v", err)
	}
}

func TestASignAskWithNoSignersOrAnUnknownProductIsRefusedUnasked(t *testing.T) {
	w := newWorld(t)
	if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), signAsk(), ""); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	w, _ = signWorld(t)
	q := signAsk()
	q.Product = "aw4"
	var d *Denied
	if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, ""); !errors.As(err, &d) {
		t.Fatal(err)
	}
	select {
	case r := <-w.notes:
		t.Fatalf("shown: %+v", r)
	default:
	}
}

func TestASignAskIsCheckedForShape(t *testing.T) {
	w, _ := signWorld(t)
	for name, mut := range map[string]func(*SignAsk){
		"a product with a slash":    func(q *SignAsk) { q.Product = "dun/x" },
		"a 41-byte product":         func(q *SignAsk) { q.Product = strings.Repeat("d", 41) },
		"a 65-byte version":         func(q *SignAsk) { q.Version = strings.Repeat("v", MaxSignVersion+1) },
		"a two-line version":        func(q *SignAsk) { q.Version = "v1\nv2" },
		"a file with a slash":       func(q *SignAsk) { q.File = "a/b" },
		"a file with a backslash":   func(q *SignAsk) { q.File = `a\b` },
		"a hex prehash of 63 bytes": func(q *SignAsk) { q.Prehash = prehashHex[:126] },
		"a non-hex prehash":         func(q *SignAsk) { q.Prehash = strings.Repeat("zz", 64) },
		"no comment":                func(q *SignAsk) { q.Comment = "" },
		"a carriage return":         func(q *SignAsk) { q.Comment = "dun\rv1" },
		"a bidi control":            func(q *SignAsk) { q.Comment = "dun ‮v1" },
		"an overlong comment":       func(q *SignAsk) { q.Comment = "dun " + strings.Repeat("x", MaxSignComment) },
	} {
		q := signAsk()
		mut(&q)
		if _, _, err := w.a.AskSign(t.Context(), HostRequester(w.h), q, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPolicyFileRefusesAStandingSignRuleAndMatchesRefuseRulesByProduct(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	os.WriteFile(p, []byte(`{"standing":[{"kind":"sign"}]}`), 0o600)
	if _, err := LoadPolicy(p); err == nil || !strings.Contains(err.Error(), "never standing") {
		t.Fatalf("a standing sign rule: %v", err)
	}
	os.WriteFile(p, []byte(`{"refuse":[{"kind":"sign","product":"dun","reason":"dun is frozen"}]}`), 0o600)
	pol, err := LoadPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.Askable(t.Context(), Request{Kind: KindSign, Sign: &SignSpec{Product: "dun"}}); err == nil {
		t.Error("the refuse rule did not match dun")
	}
	if err := pol.Askable(t.Context(), Request{Kind: KindSign, Sign: &SignSpec{Product: "aw4"}}); err != nil {
		t.Error(err)
	}
}
