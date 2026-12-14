package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestAnApprovedGrantIsSignedForItsBoxUnderItsOwnDomain(t *testing.T) {
	w := newWorld(t)
	q := GrantAsk{Diff: []Change{{Dimension: "L0.override.syscalls.allow#0", Kind: Subset, Ask: "acct,swapon"}}, Expiry: time.Hour, Ctx: ctxBox}
	_, p, _ := w.a.AskGrant(t.Context(), HostRequester(w.h), q, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: []Change{{Dimension: "L0.override.syscalls.allow#0", Kind: Subset, Ask: "acct,swapon", Approved: "acct"}}}); err != nil {
		t.Fatal(err)
	}
	g, _, err := w.a.AskGrant(t.Context(), HostRequester(w.h), q, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, exp, err := ParseProfileGrant(pinAll(w.keys.sPub()), g.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if b.ID != p.ID || b.Host != HostRequester(w.h).ID || b.Box != ctxBox.Box || b.For != ctxBox.For || len(b.Changes) != 1 || b.Changes[0].Approved != "acct" || !exp.Equal(g.Expires) {
		t.Fatalf("%+v %s", b, exp)
	}
	// Its signature is not a permit's or a run grant's, nor theirs its.
	c64, s64, _ := strings.Cut(g.Signed, ".")
	if _, err := ParsePermit(pinAll(w.keys.sPub()), g.Signed); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a profile grant read as a permit: %v", err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	perm, _ := SignPermit(k, PermitBody{V: 2, Kind: "permit"})
	if _, _, err := ParseProfileGrant(pinAll(k.Public().(ed25519.PublicKey)), perm); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a permit read as a profile grant: %v", err)
	}
	// Another key, or a changed byte, does not verify.
	if _, _, err := ParseProfileGrant(pinAll(k.Public().(ed25519.PublicKey)), g.Signed); err == nil {
		t.Fatal("verified by another key")
	}
	if _, _, err := ParseProfileGrant(pinAll(w.keys.sPub()), c64+"x."+s64); err == nil {
		t.Fatal("a changed body verified")
	}
	// The local agent's signer signs it.
	if _, err := SignProfileGrant(DomainSigner(k, DomainGrant, DomainPermit), b); err == nil {
		t.Fatal("a signer without the profile domain signed a profile grant")
	}
	if _, err := SignProfileGrant(DomainSigner(k), b); err != nil {
		t.Fatal(err)
	}
}

// A profile grant names the host it was signed for: one trust key serves
// several hosts, and a box id is that host's. A body with no host is not
// a profile grant.
func TestAProfileGrantWithNoHostIsRefused(t *testing.T) {
	pub, k, _ := ed25519.GenerateKey(rand.Reader)
	b := ProfileGrantBody{V: 2, Kind: "profile", ID: "g", Box: "inst/box-1", Changes: []Change{{Dimension: "d", Kind: Exact, Ask: "x", Approved: "x"}},
		NotBefore: "2026-12-13T00:00:00Z", NotAfter: "2026-12-13T01:00:00Z"}
	signed, err := SignProfileGrant(DomainSigner(k), b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseProfileGrant(pinAll(pub), signed); err == nil || !strings.Contains(err.Error(), "no host") {
		t.Fatalf("a grant naming no host: %v", err)
	}
	b.Host = "key:abc"
	if signed, err = SignProfileGrant(DomainSigner(k), b); err != nil {
		t.Fatal(err)
	}
	if got, _, err := ParseProfileGrant(pinAll(pub), signed); err != nil || got.Host != "key:abc" {
		t.Fatalf("%+v %v", got, err)
	}
}
