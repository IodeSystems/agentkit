package trust

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// policyWorld is newWorld with a PolicyFile as its Policy.
func policyWorld(t *testing.T, p *PolicyFile) *world {
	t.Helper()
	w := newWorld(t)
	h := w.a.Hooks()
	h.Policy = p
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w
}

// forceDraws makes drawFingerprint return fps in order, then random ones.
func forceDraws(t *testing.T, fps ...string) {
	t.Helper()
	i := 0
	drawFingerprint = func() string {
		if i < len(fps) {
			i++
			return fps[i-1]
		}
		return newFingerprint()
	}
	t.Cleanup(func() { drawFingerprint = newFingerprint })
}

func TestTheDefaultPolicyNeedsACodeForEveryClassAPersonDecidesAndANilOneToo(t *testing.T) {
	reqs := []Request{
		{Kind: KindRun, Run: &RunSpec{RunAs: "root"}}, {Kind: KindRun, Run: &RunSpec{RunAs: "deploy"}},
		{Kind: KindSecret}, {Kind: KindPermit}, {Kind: KindGrant}, {Kind: KindSign},
		{Kind: KindEnroll}, {Kind: KindReplace}, {Kind: KindProposal},
	}
	var nilPolicy *PolicyFile
	for _, p := range []*PolicyFile{{}, nilPolicy} {
		for _, r := range reqs {
			if !p.NeedsFresh(t.Context(), r) {
				t.Errorf("policy %v: %s (%s) approved with no code by default", p, r.Kind, FreshClass(r))
			}
			if p.CodeOnly(t.Context(), r) {
				t.Errorf("policy %v: %s approved with no fingerprint by default", p, r.Kind)
			}
		}
	}
	if (&PolicyFile{}).NeedsFresh(t.Context(), Request{Kind: KindKeys}) {
		t.Error("a key list is no person's approval, and needs no code")
	}
}

func TestNoCodeOptsOutOneClassAndARootRunIsAClassOfItsOwn(t *testing.T) {
	root, user := Request{Kind: KindRun, Run: &RunSpec{RunAs: "root"}}, Request{Kind: KindRun, Run: &RunSpec{RunAs: "deploy"}}
	p := &PolicyFile{Fresh: FreshPolicy{NoCode: []string{FreshRun, FreshSecret}}}
	if p.NeedsFresh(t.Context(), user) || p.NeedsFresh(t.Context(), Request{Kind: KindSecret}) {
		t.Error("an opted-out class still needs a code")
	}
	if !p.NeedsFresh(t.Context(), root) {
		t.Error(`opting out of "run" let a root run go with no code`)
	}
	if !p.NeedsFresh(t.Context(), Request{Kind: KindPermit}) {
		t.Error("a class not named was opted out")
	}
	p = &PolicyFile{Fresh: FreshPolicy{NoCode: []string{FreshRootRun}}}
	if p.NeedsFresh(t.Context(), root) || !p.NeedsFresh(t.Context(), user) {
		t.Error(`"root_run" is root runs only`)
	}
}

func TestAPolicyFileRefusesANoCodeClassItDoesNotKnow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.json")
	os.WriteFile(path, []byte(`{"fresh":{"no_code":["runs"]}}`), 0o600)
	if _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), "root_run") {
		t.Fatalf("a misspelled class loaded (and would have opted out of nothing, silently): %v", err)
	}
	os.WriteFile(path, []byte(`{"require_totp":true}`), 0o600)
	if _, err := LoadPolicy(path); err == nil {
		t.Fatal("require_totp still loads: it is gone (codes are the default)")
	}
	os.WriteFile(path, []byte(`{"fresh":{"no_code":["secret","run"],"code_only":true}}`), 0o600)
	p, err := LoadPolicy(path)
	if err != nil || !p.Fresh.CodeOnly || len(p.Fresh.NoCode) != 2 {
		t.Fatal(p, err)
	}
}

func TestAFreshApprovalMustNameTheRequestsFingerprint(t *testing.T) {
	w := policyWorld(t, &PolicyFile{})
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	r := w.note(t)
	if len(p.Fingerprint) != FingerprintLen || p.Fingerprint != r.Fingerprint {
		t.Fatalf("the pending answer's fingerprint %q, the request's %q", p.Fingerprint, r.Fingerprint)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrNeedFresh) {
		t.Fatalf("no code: %v", err)
	}
	for _, fp := range []string{"", "AAAAAA", r.Fingerprint[:5]} {
		if fp == r.Fingerprint {
			continue
		}
		if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Fresh: true, Fingerprint: fp}); !errors.Is(err, ErrFingerprint) {
			t.Fatalf("fresh with fingerprint %q: %v", fp, err)
		}
	}
	typed := strings.ToLower(r.Fingerprint[:3]) + "-" + r.Fingerprint[3:]
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Fresh: true, Fingerprint: typed}); err != nil {
		t.Fatalf("the fingerprint as a person types it (%s): %v", typed, err)
	}
}

func TestCodeOnlyApprovesWithTheFreshProofAlone(t *testing.T) {
	w := policyWorld(t, &PolicyFile{Fresh: FreshPolicy{CodeOnly: true}})
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if v := w.a.View(t.Context(), mustGet(t, w, p.ID)); v.Fresh != FreshCodeOnly {
		t.Fatalf("View.Fresh %q under code_only", v.Fresh)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrNeedFresh) {
		t.Fatalf("code_only still needs the code: %v", err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Fresh: true}); err != nil {
		t.Fatal(err)
	}
}

func TestAStandingRuleStillApprovesWithNoCodeUnderTheDefault(t *testing.T) {
	w := policyWorld(t, &PolicyFile{StandingRules: []PolicyRule{{Kind: KindSecret, Ref: "GITHUB*"}}})
	s, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil || s.Values["token"] == "" {
		t.Fatalf("a standing rule needed a code: %v", err)
	}
}

func TestTheViewAndTheAuditCarryTheFingerprint(t *testing.T) {
	w := policyWorld(t, &PolicyFile{})
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	v := w.a.View(t.Context(), mustGet(t, w, p.ID))
	if v.Fingerprint != p.Fingerprint || v.Fresh != FreshCodeAndFingerprint {
		t.Fatalf("view: fingerprint %q fresh %q", v.Fingerprint, v.Fresh)
	}
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	for _, e := range w.audit.es {
		if e.RequestID == p.ID && e.Action == "asked" && e.Fingerprint == p.Fingerprint {
			return
		}
	}
	t.Fatal("no asked event carries the fingerprint")
}

// Two Authorities over one Store: the second's quarantine has never seen
// the first's draw, so only CreateIf's check (under the store's lock)
// keeps them apart.
func TestTwoPendingRequestsNeverShareAFingerprintEvenWhenTheDrawCollides(t *testing.T) {
	w := policyWorld(t, &PolicyFile{})
	other, err := NewAuthority(w.a.Hooks())
	if err != nil {
		t.Fatal(err)
	}
	forceDraws(t, "AAAAAA", "AAAAAA", "AAAAAA", "BBBBBB")
	_, p1, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	_, p2, err := other.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "TOKEN", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	if p1.Fingerprint != "AAAAAA" || p2.Fingerprint != "BBBBBB" {
		t.Fatalf("fingerprints %s and %s: a code for one could approve the other", p1.Fingerprint, p2.Fingerprint)
	}
}

// The grind: an agent holding "481902 AAAAAA" for its own request withdraws
// it and refiles another ask, hoping to draw AAAAAA again.
func TestAWithdrawnRequestsFingerprintIsNotDrawnAgainWithinTheQuarantine(t *testing.T) {
	w := policyWorld(t, &PolicyFile{})
	forceDraws(t, "AAAAAA", "AAAAAA", "AAAAAA", "CCCCCC")
	_, p1, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if err := w.a.Withdraw(t.Context(), HostRequester(w.h), p1.ID); err != nil {
		t.Fatal(err)
	}
	_, p2, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "TOKEN", Ctx: ctxBox}, "")
	w.note(t)
	if p2.Fingerprint == "AAAAAA" {
		t.Fatal("a withdrawn request's fingerprint was drawn again at once")
	}
	w.clk.add(fingerprintQuarantine)
	forceDraws(t, "AAAAAA")
	_, p3, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/user", Ctx: ctxBox}, "")
	w.note(t)
	if p3.Fingerprint != "AAAAAA" {
		t.Fatalf("past the quarantine the draw is free again: %s", p3.Fingerprint)
	}
}

func TestTheFingerprintQuarantineIsBoundedOverallAndPerRequester(t *testing.T) {
	var f fingerprints
	now := time.Unix(1_800_000_000, 0)
	for i := range maxFingerprintsPerRequester {
		fp, err := f.pick(now, "grinder", nil)
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		f.keep(fp, "grinder", now)
	}
	if _, err := f.pick(now, "grinder", nil); !errors.Is(err, ErrTooMany) {
		t.Fatalf("one requester past its share: %v", err)
	}
	if _, err := f.pick(now, "someone else", nil); err != nil {
		t.Fatalf("one requester's loop filled the quarantine for everyone: %v", err)
	}
	for i := maxFingerprintsPerRequester; i < maxRecentFingerprints; i++ {
		who := fmt.Sprint("key-", i%64)
		fp, err := f.pick(now, who, nil)
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		f.keep(fp, who, now)
	}
	if _, err := f.pick(now, "someone else", nil); !errors.Is(err, ErrTooMany) {
		t.Fatalf("past the overall cap: %v", err)
	}
	if _, err := f.pick(now.Add(fingerprintQuarantine), "grinder", nil); err != nil {
		t.Fatalf("after the quarantine: %v", err)
	}
	if len(f.recent) != 0 || len(f.order) != 0 || len(f.per) != 0 {
		t.Fatalf("aged-out filings were kept: %d %d %d", len(f.recent), len(f.order), len(f.per))
	}
}

// Asks that no person is shown (refused by policy, merged into a waiting
// request) must not use up the quarantine: otherwise any peer could fill
// it with bad asks and stop every filing for ten minutes.
func TestAnAskNoPersonIsShownTakesNoQuarantineSlot(t *testing.T) {
	w := policyWorld(t, &PolicyFile{RefuseRules: []PolicyRule{{Kind: KindSecret, Ref: "NOPE"}}})
	for range 3 {
		if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "NOPE", Ctx: ctxBox}, ""); err == nil {
			t.Fatal("a refused ask was filed")
		}
	}
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	w.note(t)
	for range 3 {
		if _, m, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, ""); err != nil || m.ID != p.ID {
			t.Fatalf("not merged: %v %v", m, err)
		}
	}
	w.a.fps.mu.Lock()
	defer w.a.fps.mu.Unlock()
	if n := len(w.a.fps.order); n != 1 {
		t.Fatalf("%d quarantine slots for one filing", n)
	}
}

func TestParseCodeAndFingerprintReadsWhatAPersonPastes(t *testing.T) {
	for in, want := range map[string][2]string{
		"481902 K7Q2AB":       {"481902", "K7Q2AB"},
		"  481 902\tk7q2ab\n": {"481902", "K7Q2AB"},
		"481902K7Q-2AB":       {"481902", "K7Q2AB"},
		"481902":              {"481902", ""},
	} {
		code, fp, err := ParseCodeAndFingerprint(in)
		if err != nil || code != want[0] || fp != want[1] {
			t.Errorf("%q: %q %q %v", in, code, fp, err)
		}
	}
	for _, in := range []string{"", "48190", "K7Q2AB 481902", "481902 K7Q2", "481902 K7Q2ABC"} {
		if _, _, err := ParseCodeAndFingerprint(in); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

// ── the agent ──

func TestACodeGivenWithAnotherRequestsFingerprintIsRefusedBeforeItIsSpent(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	enroll := func(name string) View {
		c, err := aw.dial(t, securelink.Keypair{})
		if err != nil {
			t.Fatal(err)
		}
		v, err := c.Enroll(t.Context(), name, nil, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n := <-aw.notes; n.Fingerprint != v.Fingerprint {
			t.Fatalf("the notification's fingerprint %q, the request's %q", n.Fingerprint, v.Fingerprint)
		}
		return v
	}
	a, b := enroll("laptop"), enroll("desk")
	aw.clk.add(TOTPStep) // the unlock's code is spent
	code := aw.code()
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: a.ID, Verdict: Approve, Code: code, Fingerprint: b.Fingerprint}, nil); !errors.Is(err, ErrFingerprint) {
		t.Fatalf("a code with another request's fingerprint: %v", err)
	}
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: a.ID, Verdict: Approve, Code: code}, nil); !errors.Is(err, ErrFingerprint) {
		t.Fatalf("a code with no fingerprint: %v", err)
	}
	// The refusals spent nothing: the same code approves the request it
	// was given for.
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: a.ID, Verdict: Approve, Code: code, Fingerprint: a.Fingerprint}, nil); err != nil {
		t.Fatal(err)
	}
	// And then it is spent: it approves nothing else.
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: b.ID, Verdict: Approve, Code: code, Fingerprint: b.Fingerprint}, nil); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("a spent code approved a second request: %v", err)
	}
}

// dropSeed removes the unlocked agent's TOTP seed.
func dropSeed(t *testing.T, aw *agentWorld) {
	t.Helper()
	v, err := aw.ag.vaultOf()
	if err != nil {
		t.Fatal(err)
	}
	v.Update(func(d *VaultData) error { d.TOTP = nil; return nil })
}

func TestAnApprovalWithNoSeedEnrolledNamesTotpEnrollAndThePolicyOptOut(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	dropSeed(t, aw)
	c, _ := aw.dial(t, securelink.Keypair{})
	v, err := c.Enroll(t.Context(), "laptop", nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	<-aw.notes
	for _, code := range []string{"", "123456"} {
		err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: v.ID, Verdict: Approve, Code: code, Fingerprint: v.Fingerprint}, nil)
		if code != "" && (!errors.Is(err, ErrNoTOTP) || !strings.Contains(err.Error(), "trust totp enroll") || !strings.Contains(err.Error(), `"no_code": ["enroll"]`)) {
			t.Fatalf("with a code and no seed: %v", err)
		}
		if !errors.Is(err, ErrNeedFresh) {
			t.Fatalf("code %q, no seed: %v", code, err)
		}
	}
}

func TestEnrollingAFirstTOTPSeedNeedsThePassphrase(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	dropSeed(t, aw)
	// The owner's key alone (a same-uid process can read client.key) must
	// not enroll a seed whose codes it would then make itself.
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{}, nil); !errors.Is(err, ErrNeedPassphrase) {
		t.Fatalf("enrolled with the owner key alone: %v", err)
	}
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{Passphrase: "wrong"}, nil); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	var res TOTPEnrollResult
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{Passphrase: agentPass}, &res); err != nil || !strings.HasPrefix(res.URI, "otpauth://") {
		t.Fatal(res, err)
	}
}

// A code pasted into a chat is a current code: with it alone, an agent
// could move the second factor to a seed of its own.
func TestReEnrollingWithACurrentCodeAloneIsRefused(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	aw.clk.add(TOTPStep)
	if err := oc.Call(t.Context(), MTOTPEnroll, TOTPEnrollParams{Code: aw.code()}, nil); !errors.Is(err, ErrNeedPassphrase) {
		t.Fatalf("a re-enrollment with a current code and no passphrase: %v", err)
	}
}

func TestReadingASecretsValueNeedsThePassphraseUnlessSecretsNeedNoCode(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	var s VaultSecret
	if err := oc.Call(t.Context(), MSecretGet, SecretParams{Name: "GITHUB"}, &s); !errors.Is(err, ErrNeedPassphrase) {
		t.Fatalf("a secret's value read with the owner key alone: %v", err)
	}
	if err := oc.Call(t.Context(), MSecretGet, SecretParams{Name: "GITHUB", Passphrase: agentPass}, &s); err != nil || s.Values["token"] == "" {
		t.Fatal(s, err)
	}
	aw2 := newAgentWorld(t, func(a *Agent) { a.Policy = &PolicyFile{Fresh: FreshPolicy{NoCode: []string{FreshSecret}}} })
	oc2, _ := aw2.owner(t)
	if err := oc2.Call(t.Context(), MSecretGet, SecretParams{Name: "GITHUB"}, &s); err != nil {
		t.Fatalf("no_code secret: %v", err)
	}
}

func TestRequesterUIDsLetThoseUIDsThroughAndOpenTheSocketToThem(t *testing.T) {
	me := os.Getuid()
	ag := &Agent{RequesterUIDs: []int{me + 7}}
	for uid, ok := range map[int]bool{me: true, 0: true, me + 7: true, me + 8: false} {
		if err := ag.checkPeerUID(uid); (err == nil) != ok {
			t.Errorf("uid %d: %v", uid, err)
		}
	}
	if ag.SameUser() || !(&Agent{}).SameUser() {
		t.Error("SameUser")
	}
	aw := newAgentWorld(t, func(a *Agent) { a.RequesterUIDs = []int{me + 7} })
	for p, want := range map[string]os.FileMode{filepath.Dir(aw.sock): 0o755, aw.sock: 0o666, aw.sock + ".pub": 0o644} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	if err := CheckSharedDir(filepath.Dir(aw.sock), me); err != nil {
		t.Fatal(err)
	}
	if _, err := aw.dial(t, securelink.Keypair{}); err != nil {
		t.Fatalf("the agent's own uid through a shared socket: %v", err)
	}
}

func TestCheckSharedDirRefusesADirectoryOthersCanWriteOrAnotherUserOwns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	os.Mkdir(dir, 0o755)
	if err := CheckSharedDir(dir, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := CheckSharedDir(dir, os.Getuid()+1); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("another user's directory: %v", err)
	}
	os.Chmod(dir, 0o775)
	if err := CheckSharedDir(dir, os.Getuid()); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a group-writable directory: %v", err)
	}
	link := dir + "-link"
	os.Symlink(dir, link)
	if err := CheckSharedDir(link, os.Getuid()); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("a symlink: %v", err)
	}
}

// A narrowing Decide would refuse, or the wrong method for the kind, is
// refused before the code is spent: a typo must not cost the person a
// code and a 30-second wait.
func TestABadNarrowingOrMethodIsRefusedBeforeTheCodeIsSpent(t *testing.T) {
	aw := newAgentWorld(t, nil)
	oc, _ := aw.owner(t)
	c, _ := aw.dial(t, securelink.Keypair{})
	v, err := c.Enroll(t.Context(), "laptop", nil, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	<-aw.notes
	aw.clk.add(TOTPStep)
	code := aw.code()
	bad := []Change{{Dimension: "nope", Approved: "x"}}
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: v.ID, Verdict: Approve, Narrowed: bad, Code: code, Fingerprint: v.Fingerprint}, nil); err == nil {
		t.Fatal("a narrowing of a dimension the ask does not have")
	}
	if err := oc.Call(t.Context(), MSignSigned, SignedParams{ID: v.ID, Signature: []byte("x"), Code: code, Fingerprint: v.Fingerprint}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign.signed on an enrollment: %v", err)
	}
	if err := oc.Call(t.Context(), MRequestApproveSigned, ApproveSignedParams{ID: v.ID, Canon: []byte("x"), Signature: make([]byte, 64), Code: code, Fingerprint: v.Fingerprint}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("request.approve_signed on an enrollment: %v", err)
	}
	if err := oc.Call(t.Context(), MAgentDecide, DecideParams{ID: v.ID, Verdict: Approve, Code: code, Fingerprint: v.Fingerprint}, nil); err != nil {
		t.Fatalf("the code was spent by a refusal: %v", err)
	}
}

func TestATypedNilPolicyFileIsTheEmptyOne(t *testing.T) {
	var p *PolicyFile
	if _, ok := p.Standing(t.Context(), Request{Kind: KindSecret}); ok {
		t.Fatal("a nil policy stood for a request")
	}
	if err := p.Askable(t.Context(), Request{Kind: KindRun}); err != nil {
		t.Fatal(err)
	}
}

// ctxPolicy is a PolicyFile whose NeedsFresh records the ctx value it saw.
type ctxPolicy struct {
	*PolicyFile
	saw *[]any
}

type ctxKey struct{}

func (p ctxPolicy) NeedsFresh(ctx context.Context, r Request) bool {
	*p.saw = append(*p.saw, ctx.Value(ctxKey{}))
	return p.PolicyFile.NeedsFresh(ctx, r)
}

// View and FreshNeed ask the embedder's Policy under the CALLER's ctx (its
// deadline, its values), never context.Background(): an embedder's hook may
// do I/O (dun asked, v0.55.0-rc.1). FreshNeed says what View.Fresh says.
func TestViewAndFreshNeedAskThePolicyUnderTheCallersCtx(t *testing.T) {
	var saw []any
	w := newWorld(t)
	h := w.a.Hooks()
	h.Policy = ctxPolicy{&PolicyFile{}, &saw}
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	r := mustGet(t, w, p.ID)
	ctx := context.WithValue(t.Context(), ctxKey{}, "caller")
	saw = nil
	v := w.a.View(ctx, r)
	got := w.a.FreshNeed(ctx, r)
	if got != FreshCodeAndFingerprint || v.Fresh != got {
		t.Fatalf("FreshNeed %q, View.Fresh %q", got, v.Fresh)
	}
	if len(saw) != 2 || saw[0] != "caller" || saw[1] != "caller" {
		t.Fatalf("the Policy saw ctx values %v, want the caller's twice", saw)
	}
}
