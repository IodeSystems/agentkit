package trust

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// ── a world of fake hooks ──

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testKeys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
	// g is the run key (scoped to runs); a test may set an external one.
	g crypto.Signer
	// p is an admission key of its own (scoped to proposals): nil, s
	// signs admissions too; a test may set an external one.
	p crypto.Signer
}

func (k testKeys) X25519() securelink.Identity { return k.x }

// Signing is the vault's shape: the run key, then s for permits, profile
// grants and (with no p) proposals, then p for proposals.
func (k testKeys) Signing() []SigningKey {
	if k.p == nil {
		return []SigningKey{{Signer: k.g, Scope: KindScope(ScopeRun)}, {Signer: k.s, Scope: KindScope(ScopePermit, ScopeProfile, ScopeProposal)}}
	}
	return []SigningKey{{Signer: k.g, Scope: KindScope(ScopeRun)}, {Signer: k.s, Scope: KindScope(ScopePermit, ScopeProfile)},
		{Signer: k.p, Scope: KindScope(ScopeProposal)}}
}

// grantPriv is k's run-grant key as a private key (it must be one).
func (k testKeys) grantPriv() ed25519.PrivateKey { return k.g.(ed25519.PrivateKey) }

func (k testKeys) sPub() ed25519.PublicKey { return k.s.Public().(ed25519.PublicKey) }
func (k testKeys) gPub() ed25519.PublicKey { return k.g.Public().(ed25519.PublicKey) }

// propPub is the key admissions are signed by: p, else s.
func (k testKeys) propPub() ed25519.PublicKey {
	if k.p != nil {
		return k.p.Public().(ed25519.PublicKey)
	}
	return k.sPub()
}

// pinAll pins each key with every kind (the scope tests narrow).
func pinAll(pubs ...ed25519.PublicKey) Pins {
	var p Pins
	for _, k := range pubs {
		p = append(p, Pin{Pub: k, Scope: AllScope()})
	}
	return p
}

func newTestKeys(t testing.TB) testKeys {
	x, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	_, g, _ := ed25519.GenerateKey(rand.Reader)
	return testKeys{x: x, s: s, g: g}
}

type policy struct {
	mu       sync.Mutex
	standing func(Request) (Decision, bool)
	askable  func(Request) error
	fresh    bool
}

func (p *policy) NeedsFresh(context.Context, Request) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fresh
}

func (p *policy) Standing(_ context.Context, r Request) (Decision, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.standing == nil {
		return Decision{}, false
	}
	return p.standing(r)
}
func (p *policy) Askable(_ context.Context, r Request) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.askable == nil {
		return nil
	}
	return p.askable(r)
}

type approver struct{ ch chan Request }

func (a approver) Notify(_ context.Context, r Request) error { a.ch <- r; return nil }

type secrets map[string]map[string]string

func (s secrets) Get(_ context.Context, ref string, _ Requester, _ string) (map[string]string, time.Time, error) {
	name, key, _ := strings.Cut(ref, "/")
	v, ok := s[name]
	if !ok {
		return nil, time.Time{}, errors.New("no such secret")
	}
	if key != "" {
		return map[string]string{key: v[key]}, time.Now().Add(time.Hour), nil
	}
	return v, time.Now().Add(time.Hour), nil
}

type runner struct {
	mu   sync.Mutex
	runs []string
}

func (r *runner) Submit(_ context.Context, q Request) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs = append(r.runs, q.ID)
	return "run-" + q.ID, nil
}

type audit struct {
	mu sync.Mutex
	es []Event
}

func (a *audit) Record(_ context.Context, e Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.es = append(a.es, e)
	return nil
}

// has reports whether an event of action holds text in its Reason.
func (a *audit) has(action, text string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.es {
		if e.Action == action && strings.Contains(e.Reason, text) {
			return true
		}
	}
	return false
}

func (a *audit) actions() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.es {
		out = append(out, string(e.Kind)+":"+e.Action)
	}
	return out
}

type world struct {
	a      *Authority
	clk    *clock
	keys   testKeys
	store  *MemStore
	hosts  *MemHosts
	pol    *policy
	notes  chan Request
	audit  *audit
	runner *runner
	sec    secrets
	h, h2  HostRecord
}

func hostRec(t testing.TB, name string) HostRecord {
	k, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return HostRecord{Name: name, Pub: k.PublicKey()}
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{clk: &clock{t: time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)}, keys: newTestKeys(t), store: NewMemStore(),
		pol: &policy{}, notes: make(chan Request, 64), audit: &audit{}, runner: &runner{},
		sec: secrets{"GITHUB": {"token": "ghp-s3cr3t-value-0123456789", "user": "carl"}, "TOKEN": {"TOKEN": "run-s3cr3t-value-9876543210"}}}
	w.h, w.h2 = hostRec(t, "hz"), hostRec(t, "box7")
	w.hosts = NewMemHosts(w.h, w.h2)
	a, err := NewAuthority(Hooks{Keys: w.keys, Hosts: w.hosts, Store: w.store, Policy: w.pol, Approver: approver{w.notes},
		Secrets: w.sec, Runner: w.runner, Audit: w.audit, Clock: w.clk.now, URL: func(id string, _ Kind) string { return "https://trust.example/?r=" + id }})
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w
}

func (w *world) note(t testing.TB) Request {
	t.Helper()
	select {
	case r := <-w.notes:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the approver was never told")
	}
	return Request{}
}

var ctxBox = Context{Name: "agentkit host agent on hz", Box: "box-7a2", For: "carl"}

// ── tests ──

func TestNewAuthorityRefusesEveryNilHook(t *testing.T) {
	w := newWorld(t)
	full := w.a.Hooks()
	for _, name := range []string{"Keys", "Hosts", "Store", "Policy", "Approver", "Secrets", "Runner", "Audit"} {
		h := full
		switch name {
		case "Keys":
			h.Keys = nil
		case "Hosts":
			h.Hosts = nil
		case "Store":
			h.Store = nil
		case "Policy":
			h.Policy = nil
		case "Approver":
			h.Approver = nil
		case "Secrets":
			h.Secrets = nil
		case "Runner":
			h.Runner = nil
		case "Audit":
			h.Audit = nil
		}
		if _, err := NewAuthority(h); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("nil %s: %v", name, err)
		}
	}
}

func TestASecretWaitsForAPersonThenIsClaimedOnce(t *testing.T) {
	w := newWorld(t)
	var pendings []string
	var mu sync.Mutex
	got := make(chan error, 1)
	told := make(chan struct{}, 1)
	var sec Secret
	go func() {
		var err error
		sec, err = w.a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox, OnPending: func(id, url string) {
			mu.Lock()
			pendings = append(pendings, id+" "+url)
			mu.Unlock()
			told <- struct{}{}
		}})
		got <- err
	}()
	r := w.note(t)
	// Decide after the asker heard it is pending: a decision inside the
	// Notify itself is answered with no pending phase at all.
	<-told
	if r.Kind != KindSecret || r.Ref != "GITHUB/token" || r.Ctx.Box != "box-7a2" {
		t.Fatalf("%+v", r)
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl+passkey"}); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	if sec.Values["token"] != w.sec["GITHUB"]["token"] || len(sec.Values) != 1 {
		t.Fatalf("%+v", sec)
	}
	if len(pendings) != 1 || pendings[0] != r.ID+" https://trust.example/?r="+r.ID {
		t.Fatalf("OnPending: %q", pendings)
	}
	// The approval was claimed: a second follow-up is refused.
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, r.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second claim of one approval: %v", err)
	}
}

func TestAFollowUpClaimThatDoesNotMatchTheAskIsAConflict(t *testing.T) {
	w := newWorld(t)
	_, p, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	other := ctxBox
	other.Box = "box-other"
	forOther := ctxBox
	forOther.For = "mallory"
	for name, q := range map[string]SecretAsk{
		"another ref": {Ref: "GITHUB/user", Ctx: ctxBox},
		"another box": {Ref: "GITHUB/token", Ctx: other},
		"another for": {Ref: "GITHUB/token", Ctx: forOther},
		"an exec":     {Ref: "GITHUB/token", Exec: "e1", Ctx: ctxBox},
	} {
		if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), q, p.ID); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h2), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another host's follow-up: %v", err)
	}
	// The real follow-up still works: the mismatches claimed nothing.
	if s, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, p.ID); err != nil || s.Values["token"] == "" {
		t.Fatal(s, err)
	}
}

func TestClaimOnceHoldsUnderConcurrentFollowUps(t *testing.T) {
	w := newWorld(t)
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve})
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := w.a.AskSecret(context.Background(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, p.ID); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d claims of one approval won", wins)
	}
}

func TestARequestIsDecidedOnce(t *testing.T) {
	w := newWorld(t)
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Deny, Reason: "no"}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second decision: %v", err)
	}
	_, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, p.ID)
	var d *Denied
	if !errors.As(err, &d) || d.Resubmit || d.Reason != "no" || !errors.Is(err, ErrDenied) {
		t.Fatalf("%v", err)
	}
}

func TestAResubmitWithoutAReasonIsRefused(t *testing.T) {
	w := newWorld(t)
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Resubmit}); !errors.Is(err, ErrNeedReason) {
		t.Fatalf("a resubmit with no reason: %v", err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Resubmit, Reason: "ask for GITHUB/token only"}); err != nil {
		t.Fatal(err)
	}
	_, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, p.ID)
	var d *Denied
	if !errors.As(err, &d) || !d.Resubmit || d.Reason != "ask for GITHUB/token only" || d.Request != p.ID {
		t.Fatalf("%#v", err)
	}
}

func TestAResubmitOfMustNameARequestOfYoursWaitingToBeRefined(t *testing.T) {
	w := newWorld(t)
	ask := LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: ctxBox}
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), ask)
	w.note(t)
	ask.ResubmitOf = r.ID
	if _, err := w.a.RequestRun(t.Context(), HostRequester(w.h), ask); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resubmit_of a pending request: %v", err)
	}
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Resubmit, Reason: "use --arg"})
	if _, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), ask); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resubmit_of another host's request: %v", err)
	}
	ask.Args = []string{"x"}
	r2, err := w.a.RequestRun(t.Context(), HostRequester(w.h), ask)
	if err != nil || r2.ResubmitOf != r.ID {
		t.Fatal(r2, err)
	}
}

func TestAWideningNarrowingIsRefused(t *testing.T) {
	w := newWorld(t)
	q := PermitAsk{Aud: "https://API.example.com", Method: "GET", Path: "/v1/thing/", TTL: 5 * time.Minute, Ctx: ctxBox}
	_, p, err := w.a.AskPermit(t.Context(), HostRequester(w.h), q, "")
	if err != nil || p.ID == "" {
		t.Fatal(p, err)
	}
	w.note(t)
	for name, n := range map[string][]Change{
		"a wider path":     {{Dimension: "permit.path", Kind: Prefix, Ask: "/v1/thing/", Approved: "/v1/"}},
		"a sibling path":   {{Dimension: "permit.path", Kind: Prefix, Ask: "/v1/thing/", Approved: "/v1/thingx"}},
		"a dotdot path":    {{Dimension: "permit.path", Kind: Prefix, Ask: "/v1/thing/", Approved: "/v1/thing/../admin"}},
		"a longer ttl":     {{Dimension: "ttl", Kind: Duration, Ask: "5m0s", Approved: "10m"}},
		"an unasked dim":   {{Dimension: "net.domains", Kind: Subset, Ask: "", Approved: "evil.example"}},
		"a restated ask":   {{Dimension: "permit.path", Kind: Prefix, Ask: "/", Approved: "/admin"}},
		"another kind":     {{Dimension: "ttl", Kind: Exact, Ask: "5m0s", Approved: "5m0s"}},
		"narrowed twice":   {{Dimension: "ttl", Kind: Duration, Ask: "5m0s", Approved: "1m"}, {Dimension: "ttl", Kind: Duration, Ask: "5m0s", Approved: "1m"}},
		"a zero ttl":       {{Dimension: "ttl", Kind: Duration, Ask: "5m0s", Approved: "0s"}},
		"a non-path entry": {{Dimension: "permit.path", Kind: Prefix, Ask: "/v1/thing/", Approved: "v1/thing/x"}},
	} {
		if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: n}); !errors.Is(err, ErrWidening) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Narrower is fine, and the permit carries what was approved.
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: []Change{
		{Dimension: "permit.path", Kind: Prefix, Ask: "/v1/thing/", Approved: "/v1/thing/42"},
		{Dimension: "ttl", Kind: Duration, Ask: "5m0s", Approved: "1m"},
	}}); err != nil {
		t.Fatal(err)
	}
	pm, _, err := w.a.AskPermit(t.Context(), HostRequester(w.h), q, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pm.Body.Path != "/v1/thing/42" || pm.Body.Aud != "https://api.example.com:443" || pm.Body.NotAfter != "2026-12-13T18:01:00Z" {
		t.Fatalf("%+v", pm.Body)
	}
	seen := map[string]bool{}
	fresh := func(n string, _ time.Time) bool { ok := !seen[n]; seen[n] = true; return ok }
	if _, err := VerifyPermit(pinAll(w.keys.sPub()), pm.Header, "https://api.example.com", "GET", "/v1/thing/42", w.clk.now(), fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPermit(pinAll(w.keys.sPub()), pm.Header, "https://api.example.com", "GET", "/v1/thing/42", w.clk.now(), fresh); err == nil {
		t.Fatal("a permit used twice")
	}
}

func TestChangeWithinIsEnforcedPerKind(t *testing.T) {
	for _, c := range []struct {
		c  Change
		ok bool
	}{
		{Change{"net.domains", Subset, "a.com,b.com", "b.com"}, true},
		{Change{"net.domains", Subset, "a.com,b.com", ""}, true},
		{Change{"net.domains", Subset, "a.com", "a.com,c.com"}, false},
		{Change{"ttl", Duration, "1h", "30m"}, true},
		{Change{"ttl", Duration, "1h", "2h"}, false},
		{Change{"ttl", Duration, "1h", "x"}, false},
		{Change{"mount./src", Access, "rw", "ro"}, true},
		{Change{"mount./src", Access, "ro", "rw"}, false},
		{Change{"mount./src", Access, "ro", "admin"}, false},
		{Change{"permit.path", Prefix, "/a/", "/a/b"}, true},
		{Change{"permit.path", Prefix, "/a", "/a/b"}, false},
		{Change{"permit.path", Prefix, "/a/", "/a/%2e%2e/b"}, false},
		{Change{"gpu", Exact, "1", "1"}, true},
		{Change{"gpu", Exact, "1", "2"}, false},
		{Change{"gpu", "bogus", "1", "1"}, false},
	} {
		if err := c.c.Within(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.c, err)
		}
	}
}

func TestAGrantIsNarrowedPerChangeAndNeverWidened(t *testing.T) {
	w := newWorld(t)
	q := GrantAsk{Diff: []Change{{Dimension: "net.domains", Kind: Subset, Ask: "github.com,pypi.org"}, {Dimension: "mount./src", Kind: Access, Ask: "rw"}},
		Expiry: time.Hour, Ctx: ctxBox}
	_, p, _ := w.a.AskGrant(t.Context(), HostRequester(w.h), q, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: []Change{{Dimension: "net.domains", Kind: Subset, Ask: "github.com,pypi.org", Approved: "github.com,evil.com"}}}); !errors.Is(err, ErrWidening) {
		t.Fatal(err)
	}
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve, Narrowed: []Change{
		{Dimension: "mount./src", Kind: Access, Ask: "rw", Approved: "ro"}, {Dimension: "ttl", Kind: Duration, Ask: "1h0m0s", Approved: "10m"}}}); err != nil {
		t.Fatal(err)
	}
	g, _, err := w.a.AskGrant(t.Context(), HostRequester(w.h), q, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Changes) != 2 || g.Changes[0].Approved != "github.com,pypi.org" || g.Changes[1].Approved != "ro" || !g.Expires.Equal(w.clk.now().Add(10*time.Minute)) {
		t.Fatalf("%+v", g)
	}
}

func TestEveryWaitingStateExpires(t *testing.T) {
	w := newWorld(t)
	// Pending past PendingTTL.
	_, p, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	w.clk.add(PendingTTL + time.Second)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrExpired) {
		t.Fatalf("deciding an expired request: %v", err)
	}
	if r, _ := w.a.Status(t.Context(), HostRequester(w.h), p.ID); r.State != StateExpired {
		t.Fatalf("%s", r.State)
	}
	// Approved but never claimed.
	_, p, _ = w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve})
	w.clk.add(ClaimWindow + time.Second)
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, p.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("claiming an expired approval: %v", err)
	}
	// A run approved and never claimed: its grant expired.
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Ctx: ctxBox})
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	w.clk.add(GrantTTL + time.Second)
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); !errors.Is(err, ErrExpired) {
		t.Fatalf("claiming an expired grant: %v", err)
	}
	// A run claimed and never reported.
	r, _ = w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "true\n", Ctx: ctxBox})
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); err != nil {
		t.Fatal(err)
	}
	w.clk.add(ResultWait + time.Second)
	if err := w.a.Sweep(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if s, _ := w.a.Status(t.Context(), HostRequester(w.h), r.ID); s.State != StateError || s.Result == nil || s.Result.ExitCode != -1 {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(strings.Join(w.audit.actions(), " "), "secret:expired") {
		t.Fatalf("no expiry audited: %v", w.audit.actions())
	}
}

func TestIdenticalRunsMergeAcrossAskersButSecretsNeverMergeAcrossBoxes(t *testing.T) {
	w := newWorld(t)
	ask := LiftAsk{Host: "hz", RunAs: "root", Script: "systemctl restart x\n", Args: []string{"a"}, Ctx: ctxBox}
	r1, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), ask)
	w.note(t)
	r2, err := w.a.RequestRun(t.Context(), HostRequester(w.h2), ask)
	if err != nil || r2.ID != r1.ID || len(r2.Askers) != 2 {
		t.Fatalf("%+v %v", r2, err)
	}
	if _, err := w.a.Status(t.Context(), HostRequester(w.h2), r1.ID); err != nil {
		t.Fatalf("a merged asker cannot see the run: %v", err)
	}
	ask.Args = []string{"b"}
	if r3, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), ask); r3.ID == r1.ID {
		t.Fatal("other args merged")
	}
	w.note(t)
	_, p1, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	_, p2, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	other := ctxBox
	other.Box = "box-9"
	_, p3, _ := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: other}, "")
	w.note(t)
	_, p4, _ := w.a.AskSecret(t.Context(), HostRequester(w.h2), SecretAsk{Ref: "GITHUB", Ctx: ctxBox}, "")
	w.note(t)
	if p1.ID != p2.ID || p3.ID == p1.ID || p4.ID == p1.ID {
		t.Fatalf("%s %s %s %s", p1.ID, p2.ID, p3.ID, p4.ID)
	}
}

func TestAHostHasAtMostEightWaitingRequests(t *testing.T) {
	w := newWorld(t)
	for i := range MaxWaitingPerHost {
		c := ctxBox
		c.Box = "box" + string(rune('a'+i))
		if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: c}, ""); err != nil {
			t.Fatal(err)
		}
		w.note(t)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: Context{Box: "z"}}, ""); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a ninth: %v", err)
	}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h2), SecretAsk{Ref: "GITHUB", Ctx: Context{Box: "z"}}, ""); err != nil {
		t.Fatalf("another host's first: %v", err)
	}
}

func TestAStandingApprovalAnswersWithNoPersonAndAnUnaskableAskIsNeverShown(t *testing.T) {
	w := newWorld(t)
	w.pol.standing = func(r Request) (Decision, bool) {
		return Decision{Verdict: Approve}, r.Kind == KindSecret && r.Ref == "GITHUB/user"
	}
	w.pol.askable = func(r Request) error {
		if r.Ref == "ROOT" {
			return errors.New("ROOT is never askable")
		}
		return nil
	}
	called := false
	s, err := w.a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: "GITHUB/user", Ctx: ctxBox, OnPending: func(string, string) { called = true }})
	if err != nil || s.Values["user"] != "carl" || called {
		t.Fatal(s, err, called)
	}
	if _, err := w.a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: "ROOT", Ctx: ctxBox}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	select {
	case r := <-w.notes:
		t.Fatalf("the approver was shown %+v", r)
	default:
	}
	acts := strings.Join(w.audit.actions(), " ")
	if !strings.Contains(acts, "secret:standing") || !strings.Contains(acts, "secret:refused") {
		t.Fatal(acts)
	}
}

func TestARunIsClaimedByItsHostOnceAndFinishedOnce(t *testing.T) {
	w := newWorld(t)
	done := make(chan error, 1)
	var res LiftResult
	go func() {
		var err error
		res, err = w.a.Host(w.h2).Lift(t.Context(), LiftAsk{Host: "hz", RunAs: "root", Script: "echo \"$1\"\n", Args: []string{"a b"}, Secrets: []string{"TOKEN"}, Ctx: ctxBox})
		done <- err
	}()
	r := w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve, By: "carl"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h2, r.ID, ClaimOptions{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a claim by a host the run is not for: %v", err)
	}
	c, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{})
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := base64.StdEncoding.DecodeString(c.Grant)
	sig, _ := base64.StdEncoding.DecodeString(c.Signature)
	g, err := ParseRunGrant(pinAll(w.keys.gPub()), canon, sig)
	if err != nil || g.ID != r.ID || g.Host != "hz" || g.Args[0] != "a b" || ScriptSHA256(c.Script) != g.ScriptSHA256 {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := w.a.ClaimRun(t.Context(), w.h, r.ID, ClaimOptions{}); !errors.Is(err, ErrClaimed) {
		t.Fatalf("a second claim: %v", err)
	}
	if err := w.a.ReportRun(t.Context(), w.h, r.ID, "not-the-token", LiftResult{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a result without the token: %v", err)
	}
	if err := w.a.ReportRun(t.Context(), w.h2, r.ID, c.ResultToken, LiftResult{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a result from another host: %v", err)
	}
	if err := w.a.ReportRun(t.Context(), w.h, r.ID, c.ResultToken, LiftResult{ExitCode: 3, Stdout: "a b\n"}); err != nil {
		t.Fatal(err)
	}
	if err := w.a.ReportRun(t.Context(), w.h, r.ID, c.ResultToken, LiftResult{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second result: %v", err)
	}
	if err := <-done; err != nil || res.ExitCode != 3 || res.Stdout != "a b\n" {
		t.Fatal(res, err)
	}
	if v := w.a.View(t.Context(), mustGet(t, w, r.ID)); v.State != StateFailed || v.ApprovedBy != "carl" || v.ClaimedFrom != "hz" {
		t.Fatalf("%+v", v)
	}
	if len(w.runner.runs) != 1 {
		t.Fatal("Runner.Submit was not called once")
	}
}

func mustGet(t *testing.T, w *world, id string) Request {
	r, err := w.store.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEnrollmentAndReplacementGoThroughTheApprover(t *testing.T) {
	w := newWorld(t)
	nk := hostRec(t, "laptop")
	r, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nk.Names, false, 0, ExecInfo{})
	if err != nil || r.Kind != KindEnroll || r.State != StatePending {
		t.Fatal(r, err)
	}
	w.note(t)
	if _, err := w.hosts.Lookup(t.Context(), nk.Pub); err == nil {
		t.Fatal("enrolled before approval")
	}
	if err := w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if got, err := w.hosts.Lookup(t.Context(), nk.Pub); err != nil || got.Name != "laptop" {
		t.Fatal(got, err)
	}
	if _, err := w.a.Enroll(t.Context(), nk.Pub, nk.Name, nk.Names, false, 0, ExecInfo{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("an enrolled key again: %v", err)
	}
	nk2 := hostRec(t, "laptop")
	if _, err := w.a.Enroll(t.Context(), nk2.Pub, nk2.Name, nk2.Names, false, 0, ExecInfo{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("an enrolled name with a new key, as an enrollment: %v", err)
	}
	r, err = w.a.Enroll(t.Context(), nk2.Pub, nk2.Name, nk2.Names, true, 0, ExecInfo{})
	if err != nil || r.Kind != KindReplace || r.Enroll.Previous != nk.Fingerprint() {
		t.Fatal(r, err)
	}
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if _, err := w.hosts.Lookup(t.Context(), nk.Pub); err == nil {
		t.Fatal("the replaced key still answers")
	}
	owner := hostRec(t, "sneaky")
	owner.Owner = true
	r, _ = w.a.Enroll(t.Context(), owner.Pub, owner.Name, owner.Names, false, 0, ExecInfo{})
	w.note(t)
	w.a.Decide(t.Context(), r.ID, Decision{Verdict: Approve})
	if got, _ := w.hosts.Lookup(t.Context(), owner.Pub); got.Owner {
		t.Fatal("ownership came in through an enrollment")
	}
}

func TestALinkThatIsNotHTTPIsRefused(t *testing.T) {
	w := newWorld(t)
	c := ctxBox
	c.Links = []Link{{Label: "x", URL: "javascript:alert(1)"}}
	if _, _, err := w.a.AskSecret(t.Context(), HostRequester(w.h), SecretAsk{Ref: "GITHUB", Ctx: c}, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

// recordingStore keeps every request it was ever given, as JSON.
type recordingStore struct {
	*MemStore
	mu  sync.Mutex
	all []string
}

func (s *recordingStore) keep(r Request) {
	b, _ := json.Marshal(r)
	s.mu.Lock()
	s.all = append(s.all, string(b))
	s.mu.Unlock()
}
func (s *recordingStore) CreateIf(ctx context.Context, r Request, check func([]Request) error) error {
	s.keep(r)
	return s.MemStore.CreateIf(ctx, r, check)
}
func (s *recordingStore) Update(ctx context.Context, id string, f func(*Request) error) error {
	return s.MemStore.Update(ctx, id, func(r *Request) error {
		err := f(r)
		s.keep(*r)
		return err
	})
}

func TestNoSecretValueReachesTheStoreOrTheAudit(t *testing.T) {
	w := newWorld(t)
	rs := &recordingStore{MemStore: w.store}
	h := w.a.Hooks()
	h.Store = rs
	a, _ := NewAuthority(h)
	w.pol.standing = func(r Request) (Decision, bool) { return Decision{Verdict: Approve}, r.Ref == "GITHUB/user" }
	for _, ref := range []string{"GITHUB", "GITHUB/token"} {
		go func() {
			r := w.note(t)
			a.Decide(context.Background(), r.ID, Decision{Verdict: Approve})
		}()
		if s, err := a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: ref, Ctx: ctxBox}); err != nil || s.Values["token"] == "" {
			t.Fatal(s, err)
		}
	}
	if _, err := a.Host(w.h).Secret(t.Context(), SecretAsk{Ref: "GITHUB/user", Ctx: ctxBox}); err != nil {
		t.Fatal(err)
	}
	everything := strings.Join(rs.all, "\n")
	ev, _ := json.Marshal(w.audit.es)
	everything += string(ev)
	for _, vals := range w.sec {
		for k, v := range vals {
			if k == "user" {
				continue // "carl" is also a For; not a meaningful probe
			}
			for _, form := range []string{v, base64.StdEncoding.EncodeToString([]byte(v)), base64.RawURLEncoding.EncodeToString([]byte(v))} {
				if strings.Contains(everything, form) {
					t.Fatalf("a secret value (%s) reached the Store or the Audit", k)
				}
			}
		}
	}
	if len(rs.all) == 0 || len(w.audit.es) == 0 {
		t.Fatal("nothing recorded: the probe proves nothing")
	}
}
