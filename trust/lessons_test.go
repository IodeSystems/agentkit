package trust

// The lessons iodesystems/trust learned, each pinned (see sign.go and
// docs/trust.md for the ones that are the embedder's job).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestADomainSignerRefusesAMessageThatIsNotItsDomain(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := DomainSigner(k)
	for _, msg := range []string{`{"v":1}`, "trust grant v1", "trust approve v1\nx", "", "xtrust grant v1\n{}"} {
		if _, err := s.Sign(rand.Reader, []byte(msg), crypto.Hash(0)); err == nil {
			t.Errorf("signed %q", msg)
		}
	}
	if _, err := s.Sign(rand.Reader, []byte(DomainGrant+"{}"), crypto.Hash(0)); err != nil {
		t.Fatal(err)
	}
	g := RunGrant{V: 1, Kind: "run", ID: randomHex(16), ScriptSHA256: ScriptSHA256("x"), Host: "hz", RunAs: "root",
		NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T18:10:00Z", Nonce: randomHex(16)}
	c, sig, err := SignRunGrant(s, g)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRunGrant(k.Public().(ed25519.PublicKey), c, sig); err != nil {
		t.Fatal(err)
	}
}

func TestTheWrongSigningKeyIsRefusedBeforeSigningNamingBothKeyIDs(t *testing.T) {
	w := newWorld(t)
	_, pinned, _ := ed25519.GenerateKey(rand.Reader)
	h := w.a.Hooks()
	h.SigningPub = pinned.Public().(ed25519.PublicKey)
	_, err := NewAuthority(h)
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), KeyID(h.SigningPub)) ||
		!strings.Contains(err.Error(), KeyID(w.keys.s.Public().(ed25519.PublicKey))) {
		t.Fatalf("%v", err)
	}
	// A key swapped after NewAuthority (a split key reconfigured) is
	// caught at the signature.
	// The run-grant key's pin (GrantPub) is checked the same way.
	h.SigningPub = w.keys.s.Public().(ed25519.PublicKey)
	h.GrantPub = w.keys.grantPriv().Public().(ed25519.PublicKey)
	sw := &swapKeys{testKeys: w.keys}
	h.Keys = sw
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Ctx: ctxBox})
	w.note(t)
	sw.other = pinned
	if err := a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "key ID") {
		t.Fatalf("%v", err)
	}
	if got, _ := a.Status(t.Context(), HostRequester(w.h), r.ID); got.State != StatePending || got.GrantSig != nil {
		t.Fatalf("a grant was signed with the wrong key: %+v", got.State)
	}
}

type swapKeys struct {
	testKeys
	other ed25519.PrivateKey
}

func (s *swapKeys) GrantSigner() crypto.Signer {
	if s.other != nil {
		return s.other
	}
	return s.g
}

func TestAnApproveNeedsFreshProofWhenPolicySaysButADenyNever(t *testing.T) {
	w := newWorld(t)
	w.pol.fresh = true
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrNeedFresh) {
		t.Fatalf("an approve without fresh proof: %v", err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Fresh: true}); err != nil {
		t.Fatal(err)
	}
	_, p, _ = w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Deny}); err != nil {
		t.Fatalf("a deny needed fresh proof: %v", err)
	}
}

func TestLinksThatCouldLieToThePersonAreRefused(t *testing.T) {
	w := newWorld(t)
	for _, l := range []Link{
		{"aw4", "https://trust.example@evil.example/"},
		{"aw4", "https://a.example/x y"},
		{"aw4", "https://a.example/\\evil"},
		{"aw4", "https://a.example/‮gnp.exe"},
		{"aw4‮", "https://a.example/"},
		{"aw4\n", "https://a.example/"},
		{"aw4", "ftp://a.example/"},
		{"aw4", "https:///nohost"},
		{"aw4", "data:text/html,x"},
	} {
		c := ctxBox
		c.Links = []Link{l}
		if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: c}, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	if got := RenderLink(Link{Label: "aw4 session", URL: "https://aw4.example:8443/s/1"}); got != "aw4 session (aw4.example:8443)" {
		t.Fatal(got)
	}
}

func TestExplainFlagsARunWhoseHostIsNotTheInnermostClaimedHost(t *testing.T) {
	r := Request{Kind: KindRun, Run: &RunSpec{Host: "hz"}, Requester: HostRequester(HostRecord{Name: "laptop"}),
		Ctx: Context{Hosts: []HostRef{{Kind: "host", Name: "laptop"}, {Kind: "box", Name: "box-7"}}}}
	if got := strings.Join(Explain(r), "\n"); !strings.Contains(got, "innermost claimed host is box box-7") {
		t.Fatalf("%q", got)
	}
	r.Ctx.Hosts = []HostRef{{Kind: "host", Name: "hz"}}
	if got := Explain(r); len(got) != 0 {
		t.Fatalf("%q", got)
	}
}

func TestATimeoutIsExpiredNeverDenied(t *testing.T) {
	w := newWorld(t)
	got := make(chan error, 1)
	go func() {
		_, err := w.a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: "GITHUB", Ctx: ctxBox})
		got <- err
	}()
	w.note(t)
	w.clk.add(PendingTTL + time.Second)
	if err := w.a.Sweep(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	err := <-got
	if !errors.Is(err, ErrExpired) || errors.Is(err, ErrDenied) {
		t.Fatalf("a timeout came back as %v", err)
	}
}

func TestADeniedEnrollmentKeepsItsReasonForTheAsker(t *testing.T) {
	w := newWorld(t)
	nk := hostRec(t, "laptop")
	r, _ := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nk.Names, false)
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Reason: "not a host of mine"})
	w.clk.add(48 * time.Hour)
	w.a.Sweep(t.Context(), 0)
	got, err := w.a.Status(t.Context(), HostRequester(nk), r.ID)
	if err != nil || got.State != StateRejected || got.Decision.Reason != "not a host of mine" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestExpiryNeverRemovesWhatALaterFlowRefersTo(t *testing.T) {
	w := newWorld(t)
	ask := LiftAsk{Host: "hz", RunAs: "root", Script: "true\n", Ctx: ctxBox}
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), ask)
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Resubmit, Reason: "add --arg"})
	// Everything that could expire has, and a sweep ran.
	w.clk.add(PendingTTL + ResultWait + 48*time.Hour)
	w.a.Sweep(t.Context(), 0)
	ask.ResubmitOf, ask.Args = r.ID, []string{"x"}
	r2, err := w.a.RequestRun(t.Context(), HostRequester(w.h), ask)
	if err != nil || r2.ResubmitOf != r.ID {
		t.Fatalf("a resubmit after its original's deadlines: %v", err)
	}
	// An expired request is still there to be told about, as expired.
	w.note(t)
	w.clk.add(PendingTTL + time.Second)
	if got, err := w.a.Status(t.Context(), HostRequester(w.h), r2.ID); err != nil || got.State != StateExpired {
		t.Fatalf("%v %v", got.State, err)
	}
}
