package trust

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func applyAsk() ProposalAsk {
	return ProposalAsk{Name: "environments.apply", Args: json.RawMessage(`{"version": "1.4.2", "environment": "prod"}`),
		Summary: "Apply 1.4.2 to prod.\nRollback: apply 1.4.1.", Ctx: ctxBox}
}

// propose files q for w.h and returns the pending request.
func (w *world) propose(t *testing.T, q ProposalAsk) Request {
	t.Helper()
	r, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q)
	if err != nil || r.State != StatePending || r.Kind != KindProposal {
		t.Fatalf("%v %+v", err, r)
	}
	if n := w.note(t); n.ID != r.ID {
		t.Fatalf("told of %s, filed %s", n.ID, r.ID)
	}
	return r
}

// approved files q and approves it.
func (w *world) approved(t *testing.T, q ProposalAsk) Request {
	t.Helper()
	r := w.propose(t, q)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (w *world) link() ProposalLink { return w.a.ProposalLink(HostRequester(w.h)) }

func (w *world) state(t *testing.T, id string) Request {
	t.Helper()
	r, err := w.a.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The validate style end to end: the claim hands back only the verified
// action, the consumer runs it its own way, the plaintext result is
// recorded, and every step is in the Audit.
func TestAClaimedProposalReturnsTheVerifiedActionAndItsResultIsRecorded(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	ad, tok, err := ClaimProposal(t.Context(), w.link(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ad.ID != r.ID || ad.Name != "environments.apply" || string(ad.Args) != `{"environment":"prod","version":"1.4.2"}` ||
		!strings.Contains(ad.Summary, "Rollback") || ad.Proposal.Requester != HostRequester(w.h).ID || tok.ID() != r.ID {
		t.Fatalf("%+v", ad)
	}
	if got := w.state(t, r.ID); got.State != StateRunning || got.Result != nil {
		t.Fatalf("a claim with no report: %s %+v", got.State, got.Result)
	}
	if err := ReportProposal(t.Context(), w.link(), tok, ProposalResult{OK: true, Output: "applied 1.4.2 \x1b[2Kto prod"}); err != nil {
		t.Fatal(err)
	}
	got := w.state(t, r.ID)
	if got.State != StateOK || got.Result.Stdout != "applied 1.4.2 \x1b[2Kto prod" {
		t.Fatalf("%s %+v", got.State, got.Result)
	}
	v := w.a.View(t.Context(), got)
	if v.Proposal.Result == nil || !v.Proposal.Result.OK || strings.Contains(v.Proposal.Result.Output, "\x1b") || !strings.Contains(v.Proposal.Result.Output, "‹U+001B›") {
		t.Fatalf("the shown result is not escaped: %+v", v.Proposal.Result)
	}
	acts := strings.Join(w.audit.actions(), " ")
	for _, a := range []string{"proposal:asked", "proposal:decided", "proposal:claimed", "proposal:finished"} {
		if !strings.Contains(acts, a) {
			t.Errorf("no %s in %s", a, acts)
		}
	}
	// Once.
	if err := ReportProposal(t.Context(), w.link(), tok, ProposalResult{OK: true}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second report: %v", err)
	}
}

// A failure is recorded as the consumer wrote it; a result that would
// not be stored as given is refused.
func TestAFailedResultIsRecordedWithItsError(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	_, tok, err := ClaimProposal(t.Context(), w.link(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i, bad := range []ProposalResult{{OK: true, Error: "but"}, {Output: strings.Repeat("a", MaxOutput+1)}, {Error: strings.Repeat("e", MaxResultError+1)}, {Error: "\xff"}} {
		if err := ReportProposal(t.Context(), w.link(), tok, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d: %v", i, err)
		}
	}
	// The server holds the same shape, for a link that skips the client's check.
	for i, bad := range []LiftResult{{ExitCode: 2}, {Stderr: "x"}, {ExitCode: 0, Error: "e"}, {Stdout: "\xff"}, {Truncated: true}} {
		if err := w.a.ReportProposal(t.Context(), HostRequester(w.h), r.ID, tok.token, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("server %d: %v", i, err)
		}
	}
	if err := ReportProposal(t.Context(), w.link(), tok, ProposalResult{Output: "step 1 ok", Error: "migration 7 failed"}); err != nil {
		t.Fatal(err)
	}
	if got := w.state(t, r.ID); got.State != StateFailed || got.Result.Error != "migration 7 failed" || got.Result.Stdout != "step 1 ok" {
		t.Fatalf("%s %+v", got.State, got.Result)
	}
}

func TestAProposalIsClaimedOnce(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	if _, _, err := ClaimProposal(t.Context(), w.link(), r.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ClaimProposal(t.Context(), w.link(), r.ID); !errors.Is(err, ErrClaimed) {
		t.Fatalf("a second claim: %v", err)
	}
}

// Another requester cannot claim it, nor report for it with a stolen
// token; the filer cannot report with a wrong one.
func TestOnlyTheFilerClaimsAProposal(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	other := w.a.ProposalLink(HostRequester(w.h2))
	if _, _, err := ClaimProposal(t.Context(), other, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another's claim: %v", err)
	}
	_, tok, err := ClaimProposal(t.Context(), w.link(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReportProposal(t.Context(), other, tok, ProposalResult{OK: true}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("another's report: %v", err)
	}
	if err := w.a.ReportProposal(t.Context(), HostRequester(w.h), r.ID, "not-the-token", LiftResult{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a wrong token: %v", err)
	}
	if got := w.state(t, r.ID); got.State != StateRunning {
		t.Fatal(got.State)
	}
}

// liar is a link whose server lies: it claims for real, then hands back
// what mutate makes of the claim. It records the reports it forwards.
type liar struct {
	ProposalLink
	mutate  func(*ProposalClaim)
	reports []LiftResult
	cancel  context.CancelFunc // called once the claim is made, if set
}

func (l *liar) claimProposal(ctx context.Context, id string) (ProposalClaim, error) {
	c, err := l.ProposalLink.claimProposal(ctx, id)
	if err == nil {
		l.mutate(&c)
	}
	if l.cancel != nil {
		l.cancel()
	}
	return c, err
}

func (l *liar) reportProposal(ctx context.Context, id, token string, res LiftResult) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	l.reports = append(l.reports, res)
	return l.ProposalLink.reportProposal(ctx, id, token, res)
}

// resign re-encodes an admission after edit, and, with key, re-signs it
// under domain (else it keeps the old signature).
func resign(adm string, key ed25519.PrivateKey, domain string, edit func(*ProposalBody)) string {
	c64, s64, _ := strings.Cut(adm, ".")
	canon, _ := base64.RawURLEncoding.DecodeString(c64)
	if edit != nil {
		var b ProposalBody
		_ = json.Unmarshal(canon, &b)
		edit(&b)
		canon = b.Canonical()
	}
	if key != nil {
		s64 = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(domain), canon...)))
	}
	return base64.RawURLEncoding.EncodeToString(canon) + "." + s64
}

// What a server could change between the approval and the claim: the
// args (so swapped args can never be claimed), the name, the summary,
// the admission itself. Each is refused before the consumer sees an
// action, and the claim is reported refused.
func TestABadOrForgedAdmissionIsRefusedBeforeAnythingRuns(t *testing.T) {
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]func(t *testing.T, w *world) func(*ProposalClaim){
		"swapped args": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Args = json.RawMessage(`{"environment":"prod","version":"1.4.3"}`) }
		},
		"args not canonical": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Args = json.RawMessage(`{"version":"1.4.2","environment":"prod"}`) }
		},
		"another name": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Name = "environments.destroy" }
		},
		"another summary": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Summary = "harmless" }
		},
		"no admission": func(*testing.T, *world) func(*ProposalClaim) { return func(c *ProposalClaim) { c.Admission = "" } },
		"a stranger's key": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Admission = resign(c.Admission, stranger, DomainProposal, nil) }
		},
		"edited, old signature": func(*testing.T, *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) {
				c.Admission = resign(c.Admission, nil, "", func(b *ProposalBody) { b.ArgsSHA256 = strings.Repeat("0", 64) })
			}
		},
		"the real key under the permit domain": func(_ *testing.T, w *world) func(*ProposalClaim) {
			return func(c *ProposalClaim) { c.Admission = resign(c.Admission, w.keys.s, DomainPermit, nil) }
		},
		"another request's admission": func(t *testing.T, w *world) func(*ProposalClaim) {
			q := applyAsk()
			q.Args = json.RawMessage(`{"version":"9"}`)
			r2 := w.approved(t, q)
			c2 := must(w.a.ClaimProposal(t.Context(), HostRequester(w.h), r2.ID))
			return func(c *ProposalClaim) { c.Admission, c.Args = c2.Admission, c2.Args }
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			r := w.approved(t, applyAsk())
			l := &liar{ProposalLink: w.link(), mutate: mk(t, w)}
			ad, tok, err := ClaimProposal(t.Context(), l, r.ID)
			if !errors.Is(err, ErrNotAdmitted) || ad.Name != "" || ad.Args != nil || tok.ID() != "" {
				t.Fatalf("%+v %v", ad, err)
			}
			got := w.state(t, r.ID)
			if got.State != StateFailed || !strings.HasPrefix(got.Result.Error, "refused: ") || len(l.reports) != 1 {
				t.Fatalf("the refusal was not reported: %s %+v", got.State, got.Result)
			}
		})
	}
}

// The consumer's ctx can end the moment the claim is made: the refusal
// still reaches trust, on a ctx of its own, so the trail is not left
// open.
func TestACanceledCtxAfterTheClaimStillReports(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	ctx, cancel := context.WithCancel(t.Context())
	l := &liar{ProposalLink: w.link(), mutate: func(c *ProposalClaim) { c.Name = "x" }, cancel: cancel}
	if _, _, err := ClaimProposal(ctx, l, r.ID); !errors.Is(err, ErrNotAdmitted) {
		t.Fatal(err)
	}
	if got := w.state(t, r.ID); got.State != StateFailed || len(l.reports) != 1 {
		t.Fatalf("%s %d", got.State, len(l.reports))
	}
}

// A consumer that claimed and crashed is visible: running with no
// result, then, past ReportWithin, "claimed, never reported".
func TestAnUnreportedClaimEndsClaimedNeverReported(t *testing.T) {
	w := newWorld(t)
	q := applyAsk()
	q.ReportWithin = 10 * time.Minute
	r := w.approved(t, q)
	if _, _, err := ClaimProposal(t.Context(), w.link(), r.ID); err != nil {
		t.Fatal(err)
	}
	w.clk.add(9 * time.Minute)
	if got := w.state(t, r.ID); got.State != StateRunning {
		t.Fatal(got.State)
	}
	w.clk.add(2 * time.Minute)
	got := w.state(t, r.ID)
	if got.State != StateError || !strings.Contains(got.Result.Error, "claimed, never reported") {
		t.Fatalf("%s %+v", got.State, got.Result)
	}
	q.ReportWithin = ResultWait + time.Second
	if _, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a report deadline past ResultWait: %v", err)
	}
}

// Revoke (the owner) and Withdraw (the requester) hold until the claim.
func TestRevokeBeforeTheClaimStopsAProposal(t *testing.T) {
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	if err := w.a.Revoke(t.Context(), r.ID, "carl"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ClaimProposal(t.Context(), w.link(), r.ID); !errors.Is(err, ErrGone) {
		t.Fatalf("a revoked proposal's claim: %v", err)
	}
	q := applyAsk()
	q.Args = json.RawMessage(`{"version":"2"}`)
	r2 := w.approved(t, q)
	if _, _, err := ClaimProposal(t.Context(), w.link(), r2.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Revoke(t.Context(), r2.ID, "carl"); !errors.Is(err, ErrTooLate) {
		t.Fatalf("a revoke after the claim: %v", err)
	}
	q.Args = json.RawMessage(`{"version":"3"}`)
	r3 := w.propose(t, q)
	if err := w.a.Withdraw(t.Context(), HostRequester(w.h), r3.ID); err != nil {
		t.Fatal(err)
	}
}

// Over the link: the Client's pinned proposal key is what claims verify
// by, and a Client with none pinned claims nothing.
func TestAProposalOverTheLinkVerifiesByTheClientsPin(t *testing.T) {
	l := newLinked(t, false)
	pin := l.pin()
	pin.Keys = pinAll(l.keys.propPub())
	c, err := Dial(t.Context(), "unix://"+l.sock, l.hk, pin, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.RequestProposal(t.Context(), applyAsk())
	if err != nil || v.State != StatePending || v.Proposal == nil || !strings.Contains(v.Proposal.Args, `"version": "1.4.2"`) {
		t.Fatalf("%+v %v", v, err)
	}
	l.note(t)
	if err := l.a.Decide(t.Context(), v.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	bare, err := Dial(t.Context(), "unix://"+l.sock, l.hk, TrustKeys{X25519: l.keys.x.PublicKey()}, DialOptions{}) // no key pinned
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	if _, _, err := ClaimProposal(t.Context(), bare, v.ID); !errors.Is(err, ErrNoProposalPin) {
		t.Fatalf("a claim with no pin: %v", err)
	}
	if got, _ := l.a.Get(t.Context(), v.ID); got.State != StateApproved {
		t.Fatalf("a claim with no pin claimed: %s", got.State)
	}
	ad, tok, err := ClaimProposal(t.Context(), c, v.ID)
	if err != nil || string(ad.Args) != `{"environment":"prod","version":"1.4.2"}` {
		t.Fatalf("%+v %v", ad, err)
	}
	if err := ReportProposal(t.Context(), c, tok, ProposalResult{OK: true, Output: "done"}); err != nil {
		t.Fatal(err)
	}
	s, err := c.Status(t.Context(), v.ID)
	if err != nil || s.State != StateOK || s.Proposal.Result == nil || s.Proposal.Result.Output != "done" {
		t.Fatalf("%+v %v", s, err)
	}
	// A pin of a key trust does not hold is refused at Dial.
	_, notTrusts, _ := ed25519.GenerateKey(rand.Reader)
	wrong := l.pin()
	wrong.Keys = pinAll(notTrusts.Public().(ed25519.PublicKey))
	if _, err := Dial(t.Context(), "unix://"+l.sock, l.hk, wrong, DialOptions{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a wrong proposal pin: %v", err)
	}
}

// withProposalKey rebuilds w's authority with s as a key of its own for
// proposals (testKeys.p).
func (w *world) withProposalKey(t *testing.T, s crypto.Signer) {
	t.Helper()
	h := w.a.Hooks()
	w.keys.p = s
	h.Keys = w.keys
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
}

func TestNewAuthorityRefusesAProposalKeyThatIsAlreadyListed(t *testing.T) {
	w := newWorld(t)
	for name, k := range map[string]crypto.Signer{"signer": w.keys.s, "grant": w.keys.g, "external signer": ExternalSigner(w.keys.s.Public().(ed25519.PublicKey))} {
		h := w.a.Hooks()
		keys := w.keys
		keys.p = k
		h.Keys = keys
		if _, err := NewAuthority(h); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// With an external admission key, Decide cannot admit: it answers
// ErrExternal, and the ceremony's signature comes in through
// Admit, checked against the canon fixed at the ask and the key. The
// server-held key (Signer) cannot stand in for it.
func TestAnExternalProposalKeyAdmitsOnlyThroughAdmit(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	w.withProposalKey(t, ExternalSigner(dev.Public().(ed25519.PublicKey)))
	r := w.propose(t, applyAsk())
	err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if !errors.Is(err, ErrExternal) || !strings.Contains(err.Error(), "ApproveSigned") {
		t.Fatalf("Decide under an external key: %v", err)
	}
	canon := w.a.View(t.Context(), w.state(t, r.ID)).Proposal.Canon
	good := ed25519.Sign(dev, append([]byte(DomainProposal), canon...))
	other := append([]byte(nil), canon...)
	other[len(other)-3] ^= 1
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Approve}, other, ed25519.Sign(dev, append([]byte(DomainProposal), other...))); !errors.Is(err, ErrDraftStale) {
		t.Errorf("other bytes: %v", err)
	}
	for name, c := range map[string]struct{ canon, sig []byte }{
		"another key":      {canon, ed25519.Sign(stranger, append([]byte(DomainProposal), canon...))},
		"another domain":   {canon, ed25519.Sign(dev, append([]byte(DomainPermit), canon...))},
		"no signature":     {canon, nil},
		"a truncated sig":  {canon, good[:40]},
		"the permit key's": {canon, ed25519.Sign(w.keys.s, append([]byte(DomainProposal), canon...))},
	} {
		if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Approve}, c.canon, c.sig); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := w.state(t, r.ID); got.State != StatePending {
		t.Fatal(got.State)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Deny}, canon, good); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Admit with a deny: %v", err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl+device"}, canon, good); err != nil {
		t.Fatal(err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, Decision{Verdict: Approve}, canon, good); !errors.Is(err, ErrConflict) {
		t.Fatalf("admitted twice: %v", err)
	}
	if !w.keys.propPub().Equal(dev.Public()) {
		t.Fatal("the proposal key")
	}
	if _, _, err := ClaimProposal(t.Context(), w.link(), r.ID); err != nil {
		t.Fatal(err)
	}
}

// An admission is the exact action or nothing.
func TestArgsNarrowingIsRefused(t *testing.T) {
	w := newWorld(t)
	r := w.propose(t, applyAsk())
	for _, n := range [][]Change{
		{{Dimension: "ttl", Kind: Duration, Ask: "10m0s", Approved: "1m0s"}},
		{{Dimension: "args", Kind: Exact, Ask: `{}`, Approved: `{}`}},
	} {
		err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, Narrowed: n})
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no narrowing") {
			t.Errorf("%+v: %v", n, err)
		}
	}
	if got := w.state(t, r.ID); got.State != StatePending {
		t.Fatal(got.State)
	}
}

// Each proposal reaches a person: a standing approval is not taken
// (the embedder's Policy or the PolicyFile), a standing deny is.
func TestAStandingRuleDoesNotApproveAProposal(t *testing.T) {
	w := newWorld(t)
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve, By: "policy"}, true }
	r := w.propose(t, applyAsk()) // fails unless pending and shown
	if r.Decision != nil {
		t.Fatal(r.Decision)
	}
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Deny, Reason: "no applies on friday"}, true }
	q := applyAsk()
	q.Args = json.RawMessage(`{"version":"1.4.9"}`)
	got, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q)
	if err != nil || got.State != StateRejected || got.Decision.Reason != "no applies on friday" {
		t.Fatalf("a standing deny: %v %+v", err, got)
	}
	pf := &PolicyFile{StandingRules: []PolicyRule{{Kind: KindProposal}, {Host: w.h.Name}}}
	if _, ok := pf.Standing(t.Context(), r); ok {
		t.Fatal("a policy file stood for a proposal")
	}
	path := t.TempDir() + "/policy.json"
	if err := os.WriteFile(path, []byte(`{"standing":[{"kind":"proposal"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(path); err == nil {
		t.Fatal("a policy file with a standing proposal rule loaded")
	}
}

// The person's words reach the requester as its note: verbatim, and free
// of anything a terminal would obey (refused at the decision).
func TestTheDenyReasonReachesTheRequester(t *testing.T) {
	w := newWorld(t)
	r := w.propose(t, applyAsk())
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Reason: "x\x1b[2Ky"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an escape sequence in a reason: %v", err)
	}
	why := "1.4.2 breaks the migration —\nuse 1.4.3"
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Deny, Reason: why, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	_, _, err := ClaimProposal(t.Context(), w.link(), r.ID)
	var d *Denied
	if !errors.As(err, &d) || d.Reason != why || d.Resubmit || d.Request != r.ID {
		t.Fatalf("%v", err)
	}
	st, err := w.a.Status(t.Context(), HostRequester(w.h), r.ID)
	if v := w.a.View(t.Context(), st); err != nil || v.DecisionReason != why || v.Decision != "denied" {
		t.Fatalf("%+v %v", v, err)
	}
}

// Two proposals with different args are two requests; only an identical
// one from the same requester joins the waiting one.
func TestDifferentArgsDoNotMerge(t *testing.T) {
	w := newWorld(t)
	r := w.propose(t, applyAsk())
	q2 := applyAsk()
	q2.Args = json.RawMessage(`{"version":"1.4.3","environment":"prod"}`)
	r2 := w.propose(t, q2)
	if r2.ID == r.ID {
		t.Fatal("different args merged")
	}
	q3 := applyAsk()
	q3.Args = json.RawMessage(`{"environment":"prod","version":"1.4.2"}`) // the same args, another encoding
	got, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q3)
	if err != nil || got.ID != r.ID {
		t.Fatalf("an identical ask: %v %s", err, got.ID)
	}
	got, err = w.a.RequestProposal(t.Context(), HostRequester(w.h2), q2)
	if err != nil || got.ID == r2.ID {
		t.Fatalf("another requester's identical ask joined: %v", err)
	}
}

// No signature of one kind verifies as another: the four domains are
// distinct, none a prefix of another, and each parser checks its own.
func TestACrossDomainReplayIsRefused(t *testing.T) {
	doms := []string{DomainGrant, DomainPermit, DomainProfile, DomainProposal}
	for i, a := range doms {
		for j, b := range doms {
			if i != j && strings.HasPrefix(a, b) {
				t.Errorf("%q is a prefix of %q", b, a)
			}
		}
	}
	w := newWorld(t)
	r := w.approved(t, applyAsk())
	c, err := w.a.ClaimProposal(t.Context(), HostRequester(w.h), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	canon64, sig64, _ := strings.Cut(c.Admission, ".")
	canon, sig := must(base64.RawURLEncoding.DecodeString(canon64)), must(base64.RawURLEncoding.DecodeString(sig64))
	pub := w.keys.propPub() // the Signer's here: the replay must fail on the domain alone
	if _, err := ParsePermit(pinAll(pub), c.Admission); err == nil {
		t.Error("an admission read as a permit")
	}
	if _, err := ParseRunGrant(pinAll(pub), canon, sig); err == nil {
		t.Error("an admission read as a run grant")
	}
	if _, _, err := ParseProfileGrant(pinAll(pub), c.Admission); err == nil {
		t.Error("an admission read as a profile grant")
	}
	for _, d := range []string{DomainGrant, DomainPermit, DomainProfile} {
		s := must(w.keys.s.Sign(rand.Reader, append([]byte(d), canon...), crypto.Hash(0)))
		if _, _, err := ParseAdmission(pinAll(pub), canon64+"."+base64.RawURLEncoding.EncodeToString(s)); err == nil {
			t.Errorf("a %q signature read as an admission", d)
		}
	}
	if _, _, err := ParseAdmission(pinAll(pub), c.Admission); err != nil {
		t.Fatal(err)
	}
	if _, err := DomainSigner(w.keys.s, DomainPermit).Sign(rand.Reader, append([]byte(DomainProposal), canon...), crypto.Hash(0)); err == nil {
		t.Error("a permit-only signer signed an admission")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// An ask's fields are held to the rules a person's page needs.
func TestAProposalAskIsCheckedAtTheAsk(t *testing.T) {
	w := newWorld(t)
	for name, f := range map[string]func(*ProposalAsk){
		"no args":            func(q *ProposalAsk) { q.Args = nil },
		"duplicate key":      func(q *ProposalAsk) { q.Args = json.RawMessage(`{"v":1,"v":2}`) },
		"inexact number":     func(q *ProposalAsk) { q.Args = json.RawMessage(`{"n":12345678901234567890}`) },
		"huge args":          func(q *ProposalAsk) { q.Args = json.RawMessage(`"` + strings.Repeat("a", MaxProposalArgs) + `"`) },
		"two-line name":      func(q *ProposalAsk) { q.Name = "a\nb" },
		"empty name":         func(q *ProposalAsk) { q.Name = "" },
		"zero-width in name": func(q *ProposalAsk) { q.Name = "apply​" },
		"bidi in summary":    func(q *ProposalAsk) { q.Summary = "apply ‮2.4.1" },
		"CR in summary":      func(q *ProposalAsk) { q.Summary = "a\r\nb" },
		"long summary":       func(q *ProposalAsk) { q.Summary = strings.Repeat("a", MaxProposalSummary+1) },
		"negative deadline":  func(q *ProposalAsk) { q.ReportWithin = -time.Second },
	} {
		q := applyAsk()
		f(&q)
		if _, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What `trust pending` and a page read: Explain names the action and
// counts the args' unusual characters; the args are shown escaped.
func TestExplainWarnsOfUnusualCharactersInAProposal(t *testing.T) {
	w := newWorld(t)
	q := applyAsk()
	q.Args = json.RawMessage(`{"version":"1.4.2‮"}`)
	v := w.a.View(t.Context(), w.propose(t, q))
	var proposal, unusual bool
	for _, x := range v.Warnings {
		proposal = proposal || strings.HasPrefix(x, "PROPOSAL environments.apply")
		unusual = unusual || strings.Contains(x, "1 unusual character")
	}
	if !proposal || !unusual {
		t.Fatal(v.Warnings)
	}
	if !strings.Contains(v.Proposal.Args, "‹U+202E›") || strings.Contains(v.Proposal.Args, "‮") {
		t.Fatalf("the args are not escaped: %q", v.Proposal.Args)
	}
}
