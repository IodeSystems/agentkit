package trust

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// rotWorld is a trust whose restarts share one RotationStore: the guard's
// memory of the hosts and of the keys it last started with.
type rotWorld struct {
	clk   *clock
	rot   RotationStore
	audit *audit
	x     securelink.Keypair
	hz    HostRecord
	hosts *MemHosts
	store *MemStore
	// history is Hooks.KeyListHistory (0: the default).
	history int
}

func newRotWorld(t *testing.T) *rotWorld {
	t.Helper()
	x, _ := securelink.GenerateKeypair()
	w := &rotWorld{clk: &clock{t: t0}, rot: NewMemRotation(), audit: &audit{}, x: x, hz: hostRec(t, "hz"), store: NewMemStore()}
	w.hosts = NewMemHosts(w.hz)
	return w
}

func (w *rotWorld) start(override string, ks ...SigningKey) (*Authority, error) {
	return NewAuthority(Hooks{Keys: StaticKeys(w.x, ks...), Hosts: w.hosts, Store: w.store, Policy: &policy{},
		Approver: approver{make(chan Request, 64)}, Secrets: secrets{}, Runner: &runner{}, Audit: w.audit, Clock: w.clk.now,
		Rotation: w.rot, RotationOverride: override, KeyListHistory: w.history})
}

func (w *rotWorld) mustStart(t *testing.T, ks ...SigningKey) *Authority {
	t.Helper()
	a, err := w.start("", ks...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// publish drafts keys and signs the draft with signer (as an external
// ceremony would), then publishes it.
func publish(t *testing.T, a *Authority, signer ed25519.PrivateKey, ov Override, keys Pins) (KeyList, error) {
	t.Helper()
	d, err := a.KeyListDraft(t.Context(), keys, "")
	if err != nil {
		t.Fatal(err)
	}
	return a.PublishKeyList(t.Context(), d.Canon, ed25519.Sign(signer, append([]byte(d.Domain), d.Canon...)), ov)
}

// reportList has hz report the list a published at version v's pins.
func (w *rotWorld) reportPins(t *testing.T, a *Authority, p Pins, version uint64) {
	t.Helper()
	if err := a.ReportPins(t.Context(), w.hz, ReportOf(p, version)); err != nil {
		t.Fatal(err)
	}
}

// held is k1 server-held and k2 a device key of trust's, both run+keys:
// trust holds the key a rotation moves to BEFORE a list drops the old
// one (a list leaving trust with no key of its own is refused outright:
// TestAListLeavingAKindWithNoKeyTrustHoldsIsRefusedWithNoOverride).
func held(k1, k2 ed25519.PrivateKey) []SigningKey {
	return []SigningKey{{Signer: k1, Scope: runKeys}, {Signer: ExternalSigner(pubOf(k2)), Scope: runKeys}}
}

func TestTheGuardRefusesDroppingTheOldKeyUntilRecentHostsReportTheNewOne(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, held(k1, k2)...)
	v1 := Pins{{Pub: pubOf(k1), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, v1); err != nil {
		t.Fatal(err)
	}
	w.reportPins(t, a, v1, 1)
	// Phase (a): an addition goes through though hz is not on it yet.
	v2 := Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, v2); err != nil {
		t.Fatalf("adding a key: %v", err)
	}
	// Phase (b) before hz reports v2: refused, naming hz and the key.
	v3 := Pins{{Pub: pubOf(k2), Scope: runKeys}}
	_, err := publish(t, a, k1, Override{}, v3)
	if !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "hz (on key list version 1") || !strings.Contains(err.Error(), KeyID(pubOf(k2))) {
		t.Fatalf("dropping k1 while hz pins only k1: %v", err)
	}
	// Narrowing k1 (no root runs) is refused the same way.
	narrowed := Pins{{Pub: pubOf(k1), Scope: Scope{Allow: runKeys.Allow, Deny: []Rule{{Kind: ScopeRun, RunAs: []string{"root"}}}}}, {Pub: pubOf(k2), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, narrowed); !errors.Is(err, ErrRotation) {
		t.Fatalf("narrowing k1 while hz pins only k1: %v", err)
	}
	if st, _ := a.KeyStatus(t.Context()); st.Version != 2 {
		t.Fatalf("a refused list was published: %d", st.Version)
	}
	// hz claims under v2 and says so: phase (b) goes through.
	w.reportPins(t, a, v2, 2)
	if st, _ := a.KeyStatus(t.Context()); len(st.Hosts) != 1 || !st.Hosts[0].Current || !st.Hosts[0].Recent {
		t.Fatalf("%+v", st.Hosts)
	}
	if _, err := publish(t, a, k1, Override{}, v3); err != nil {
		t.Fatalf("dropping k1 once hz pins k2: %v", err)
	}
}

func TestAnAddAndDropInOneListIsRefusedAndAHostPastTheWindowDoesNotBlock(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, held(k1, k2)...)
	v1 := Pins{{Pub: pubOf(k1), Scope: runKeys}}
	publish(t, a, k1, Override{}, v1)
	w.reportPins(t, a, v1, 1)
	swap := Pins{{Pub: pubOf(k2), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, swap); !errors.Is(err, ErrRotation) {
		t.Fatalf("one phase: %v", err)
	}
	w.clk.add(DefaultRotationWindow + time.Hour)
	if _, err := publish(t, a, k1, Override{}, swap); err != nil {
		t.Fatalf("hz last claimed past the window: %v", err)
	}
}

func TestARecentHostWithNoPinReportBlocksANarrowingButNotAnAddition(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, held(k1, k2)...)
	publish(t, a, k1, Override{}, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	a.noteClaim(t.Context(), "old-exec")
	if _, err := publish(t, a, k1, Override{}, Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: runKeys}}); err != nil {
		t.Fatalf("an addition: %v", err)
	}
	_, err := publish(t, a, k1, Override{}, Pins{{Pub: pubOf(k2), Scope: runKeys}})
	if !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "old-exec (claimed") || !strings.Contains(err.Error(), "no pin report") {
		t.Fatalf("%v", err)
	}
}

func TestARotationOverrideIsAudited(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, held(k1, k2)...)
	v1 := Pins{{Pub: pubOf(k1), Scope: runKeys}}
	publish(t, a, k1, Override{}, v1)
	w.reportPins(t, a, v1, 1)
	if _, err := publish(t, a, k1, Override{Reason: "break-glass: k1 leaked", By: "carl"}, Pins{{Pub: pubOf(k2), Scope: runKeys}}); err != nil {
		t.Fatal(err)
	}
	if !w.audit.has("rotation.override", "k1 leaked") || !w.audit.has("rotation.override", "hz (on key list version 1") ||
		!w.audit.has("keylist.published", "version 2") {
		t.Fatalf("%v", w.audit.actions())
	}
	for _, e := range w.audit.es {
		if e.Action == "rotation.override" && (e.By != "carl" || e.Kind != KindKeys) {
			t.Fatalf("%+v", e)
		}
	}
	// At start: the override starts trust with keys the guard refuses, and
	// says so in the audit.
	w.reportPins(t, a, Pins{{Pub: pubOf(k1), Scope: KindScope(ScopeRun)}}, 0)
	k3 := newKey(t)
	if _, err := w.start("", SigningKey{Signer: k1, Scope: runKeys}, SigningKey{Signer: k3, Scope: KindScope(ScopeRun)}); !errors.Is(err, ErrRotation) {
		t.Fatalf("a new run key hz does not pin: %v", err)
	}
	if _, err := w.start("device lost", SigningKey{Signer: k1, Scope: runKeys}, SigningKey{Signer: k3, Scope: KindScope(ScopeRun)}); err != nil {
		t.Fatal(err)
	}
	if !w.audit.has("rotation.override", "device lost") || !w.audit.has("rotation.override", KeyID(pubOf(k3))) {
		t.Fatalf("%v", w.audit.actions())
	}
}

// The lockout of 2026-12-14 by a list: trust signs with k1 only, hosts
// pin {k1, k2}, and a list of {k2} would leave trust no key any host
// takes. exec accepts the list before it checks the grant, so the claim
// delivering it is refused, and every one after. The guard passes it (hz
// pins k2); this check refuses it, and no override takes it.
func TestAListLeavingAKindWithNoKeyTrustHoldsIsRefusedWithNoOverride(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
	v1 := Pins{{Pub: pubOf(k1), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, v1); err != nil {
		t.Fatal(err)
	}
	v2 := Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, v2); err != nil {
		t.Fatal(err)
	}
	w.reportPins(t, a, v2, 2)
	v3 := Pins{{Pub: pubOf(k2), Scope: runKeys}}
	// The draft refuses it, and so does a publish of bytes signed without
	// one, override or not.
	if _, err := a.KeyListDraft(t.Context(), v3, ""); !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "no key trust holds that may sign run, keys") {
		t.Fatalf("the draft: %v", err)
	}
	raw := func(keys Pins, ov Override) error {
		canon, sig, err := SignKeyList(k1, NewKeyList(3, keys, w.clk.now()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.PublishKeyList(t.Context(), canon, sig, ov)
		return err
	}
	for _, ov := range []Override{{}, {Reason: "break-glass", By: "carl"}} {
		if err := raw(v3, ov); !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "no key trust holds that may sign run, keys") || !strings.Contains(err.Error(), "No override") {
			t.Fatalf("override %q: %v", ov.Reason, err)
		}
	}
	// Narrowing k1 to keys leaves runs to k2 alone: refused for run.
	keysOnly := Pins{{Pub: pubOf(k1), Scope: KindScope(ScopeKeys)}, {Pub: pubOf(k2), Scope: runKeys}}
	if err := raw(keysOnly, Override{}); !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "may sign run,") {
		t.Fatalf("k1 narrowed to keys: %v", err)
	}
	// So is a list in which k1 has expired already.
	gone := Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: w.clk.now().Add(-time.Hour).UTC().Truncate(time.Second)}, {Pub: pubOf(k2), Scope: runKeys}}
	if err := raw(gone, Override{}); !errors.Is(err, ErrRotation) {
		t.Fatalf("k1 expired in the list: %v", err)
	}
	// A not_after still ahead is a key trust signs with today: allowed
	// (k2 is the keys key that never expires, keylist.go check).
	w.clk.add(time.Minute)
	expiring := Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: w.clk.now().Add(time.Hour).UTC().Truncate(time.Second)}, {Pub: pubOf(k2), Scope: runKeys}}
	if _, err := publish(t, a, k1, Override{}, expiring); err != nil {
		t.Fatalf("k1 expiring in an hour (k2 never does, and trust signs today): %v", err)
	}
	if st, _ := a.KeyStatus(t.Context()); st.Version != 3 {
		t.Fatalf("version %d", st.Version)
	}
	// The first list counts trust's own keys as today's: a first list
	// without trust's run key is refused too.
	w2 := newRotWorld(t)
	srv, dev := newKey(t), newKey(t)
	a2 := w2.mustStart(t, SigningKey{Signer: srv, Scope: KindScope(ScopeRun)}, SigningKey{Signer: ExternalSigner(pubOf(dev)), Scope: KindScope(ScopeKeys)})
	if _, err := a2.KeyListDraft(t.Context(), Pins{{Pub: pubOf(dev), Scope: KindScope(ScopeKeys)}}, ""); !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "may sign run,") {
		t.Fatalf("a first list without the run key: %v", err)
	}
	// The way through: trust starts holding k2 (the start guard: hz pins
	// it for both kinds), and the same list goes through.
	w.reportPins(t, a, Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: runKeys}}, 3)
	a = w.mustStart(t, held(k1, k2)...)
	if _, err := publish(t, a, k1, Override{}, v3); err != nil {
		t.Fatalf("once trust holds k2: %v", err)
	}
}

// The lockout of 2026-12-14 at trust's own level: a restart that adds a
// new run key and denies root to the old one, while hz pins only the old.
func TestStartingWithANewKeyAndTheOldNarrowedIsRefusedWhileAHostPinsOnlyTheOld(t *testing.T) {
	w := newRotWorld(t)
	old, dev := newKey(t), newKey(t)
	noRoot := Scope{Allow: []Rule{{Kind: ScopeRun}}, Deny: []Rule{{Kind: ScopeRun, RunAs: []string{"root"}}}}
	a := w.mustStart(t, SigningKey{Signer: old, Scope: KindScope(ScopeRun)})
	w.reportPins(t, a, Pins{{Pub: pubOf(old), Scope: KindScope(ScopeRun)}}, 0)
	next := []SigningKey{{Signer: ExternalSigner(pubOf(dev)), Scope: KindScope(ScopeRun)}, {Signer: old, Scope: noRoot}}
	_, err := w.start("", next...)
	if !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "hz") || !strings.Contains(err.Error(), KeyID(pubOf(dev))) {
		t.Fatalf("%v", err)
	}
	// A refused start records nothing: the next start compares with the
	// last one that ran.
	if got, _, _ := w.rot.Signing(t.Context()); len(got) != 1 {
		t.Fatalf("the refused start was recorded: %d keys", len(got))
	}
	// Once hz reports the device key (a list adding it reached hz), the
	// same restart goes through.
	w.reportPins(t, a, Pins{{Pub: pubOf(old), Scope: KindScope(ScopeRun)}, {Pub: pubOf(dev), Scope: KindScope(ScopeRun)}}, 1)
	if _, err := w.start("", next...); err != nil {
		t.Fatal(err)
	}
	// A host that verifies no runs is not waited for over a run key.
	w2 := newRotWorld(t)
	a2 := w2.mustStart(t, SigningKey{Signer: old, Scope: KindScope(ScopeRun)})
	w2.reportPins(t, a2, Pins{{Pub: pubOf(dev), Scope: KindScope(ScopePermit)}}, 0)
	if _, err := w2.start("", next...); err != nil {
		t.Fatalf("a permit-only host: %v", err)
	}
}

// The external signer: the draft's bytes, signed by the device, then
// submitted; trust checks them as a host would.
func TestAnExternalKeysKeyDraftsAndTheOwnerSubmitsTheSignature(t *testing.T) {
	w := newRotWorld(t)
	srv, dev := newKey(t), newKey(t)
	a := w.mustStart(t, SigningKey{Signer: DomainSigner(srv, DomainGrant), Scope: KindScope(ScopeRun)},
		SigningKey{Signer: ExternalSigner(pubOf(dev)), Scope: KindScope(ScopeKeys)})
	keys := Pins{{Pub: pubOf(srv), Scope: KindScope(ScopeRun)}, {Pub: pubOf(dev), Scope: KindScope(ScopeKeys)}}
	d, err := a.KeyListDraft(t.Context(), keys, "")
	if err != nil || d.Kind != KindKeys || d.Domain != DomainKeys || d.Key != KeyID(pubOf(dev)) {
		t.Fatalf("%+v %v", d, err)
	}
	// trust cannot sign it itself: the key is external.
	if _, err := a.SignKeyList(t.Context(), d.Canon); !errors.Is(err, ErrExternal) {
		t.Fatalf("%v", err)
	}
	sig := ed25519.Sign(dev, append([]byte(d.Domain), d.Canon...))
	// A wrong signature, and the draft altered, are refused.
	if _, err := a.PublishKeyList(t.Context(), d.Canon, ed25519.Sign(srv, append([]byte(d.Domain), d.Canon...)), Override{}); err == nil {
		t.Fatal("another key's signature")
	}
	altered := []byte(strings.Replace(string(d.Canon), `"version":1`, `"version":2`, 1))
	if _, err := a.PublishKeyList(t.Context(), altered, sig, Override{}); err == nil {
		t.Fatal("altered bytes")
	}
	l, err := a.PublishKeyList(t.Context(), d.Canon, sig, Override{})
	if err != nil || l.Version != 1 {
		t.Fatal(err)
	}
	s, _, ok, _ := a.KeyList(t.Context())
	if !ok || string(s.List) != string(d.Canon) {
		t.Fatal("not served")
	}
	// The served list is one a host pinning the device key takes.
	r := ring(t, Pins{{Pub: pubOf(dev), Scope: KindScope(ScopeKeys)}})
	if took, err := r.Accept(s, t0); !took || err != nil {
		t.Fatal(err)
	}
	// The same bytes again: a rollback.
	if _, err := a.PublishKeyList(t.Context(), d.Canon, sig, Override{}); !errors.Is(err, ErrRollback) {
		t.Fatalf("%v", err)
	}
	// The server-held key may not sign keys, so with no keys key no draft.
	w2 := newRotWorld(t)
	a2 := w2.mustStart(t, SigningKey{Signer: srv, Scope: AllScope()})
	if _, err := a2.KeyListDraft(t.Context(), keys, ""); !errors.Is(err, ErrNoKey) {
		t.Fatalf("%v", err)
	}
}

// Over the link: draft, publish and status are the owner's; trust.keylist
// is any enrolled host's, and a run claim hands the list out.
func TestKeyListsOverTheLinkAreTheOwnersAndEveryClaimCarriesTheList(t *testing.T) {
	l := newLinked(t, false)
	k := newKey(t)
	a, err := NewAuthority(Hooks{Keys: StaticKeys(l.keys.x, SigningKey{Signer: k, Scope: runKeys}), Hosts: l.hosts, Store: l.store,
		Policy: l.pol, Approver: approver{l.notes}, Secrets: l.sec, Runner: l.runner, Audit: l.audit, Clock: l.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	l.world.a = a
	ok, _ := securelink.GenerateKeypair()
	putOver(t, l.hosts, HostRecord{Name: "laptop", Pub: ok.PublicKey(), Owner: true})
	dial := func(me securelink.Identity, r *KeyRing) *Client {
		c, err := Dial(t.Context(), "unix://"+l.sock, me, TrustKeys{X25519: l.keys.x.PublicKey(), Ring: r}, DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	boot := Pins{{Pub: pubOf(k), Scope: runKeys}}
	hz := dial(l.hk, ring(t, boot))
	if _, err := hz.KeyListDraft(t.Context(), boot, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a host drafting: %v", err)
	}
	owner := dial(ok, ring(t, boot))
	if _, err := owner.KeyListDraft(t.Context(), boot, KeyID(pubOf(newKey(t)))); !errors.Is(err, ErrNoKey) {
		t.Fatalf("a signer trust does not hold, over the link: %v", err)
	}
	d, err := owner.KeyListDraft(t.Context(), boot, KeyID(pubOf(k)))
	if err != nil || d.Key != KeyID(pubOf(k)) {
		t.Fatal(d, err)
	}
	if v, err := owner.PublishKeyList(t.Context(), d.Canon, nil, Override{}); err != nil || v != 1 {
		t.Fatalf("published with trust's server-held key: %d %v", v, err)
	}
	r := ring(t, boot)
	hz2 := dial(l.hk, r)
	if took, err := hz2.RefreshKeys(t.Context()); !took || err != nil || r.Version() != 1 {
		t.Fatal(took, err)
	}
	st, err := owner.KeyStatus(t.Context())
	if err != nil || st.Version != 1 {
		t.Fatal(err)
	}
	var hzst *HostStatus
	for i := range st.Hosts {
		if st.Hosts[i].Host == "hz" {
			hzst = &st.Hosts[i]
		}
	}
	// hz reported with the call that fetched the list (version 0), not after.
	if hzst == nil || hzst.Report == nil || hzst.Report.Version != 0 {
		t.Fatalf("%+v", st.Hosts)
	}
	// A run claim carries the list, and its report the ring's pins.
	l.pol.mu.Lock()
	l.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve, By: "test"}, true }
	l.pol.mu.Unlock()
	approved := func() string {
		req, err := a.RequestRun(t.Context(), HostRequester(l.world.h2), LiftAsk{Host: "hz", RunAs: "carl", Script: "true\n", Args: []string{}})
		if err != nil || req.State != StateApproved {
			t.Fatal(req.State, err)
		}
		return req.ID
	}
	// The chain is the lists after the version the claim reports: hz, on
	// its bootstrap pins, gets version 1; hz2, on version 1, gets none.
	c, err := hz.ClaimRun(t.Context(), approved())
	if err != nil || c.KeyLists == nil || len(c.KeyLists.Lists) != 1 || string(c.KeyLists.Lists[0].List) != string(d.Canon) {
		t.Fatalf("%v %+v", err, c.KeyLists)
	}
	if c, err := hz2.ClaimRun(t.Context(), approved()); err != nil || c.KeyLists != nil {
		t.Fatalf("%v %+v", err, c.KeyLists)
	}
	st, _ = owner.KeyStatus(t.Context())
	for _, h := range st.Hosts {
		if h.Host == "hz" && (h.Report.Version != 1 || !h.Current || h.Claimed.IsZero()) {
			t.Fatalf("%+v", h)
		}
	}
}

var keysOnly = KindScope(ScopeKeys)

// chain3 starts a trust holding k1..k3 (keys only) and publishes three
// lists, each signed by a key only the one before pins: v1 {k2} by k1,
// v2 {k3} by k2, v3 {k3, k4 for runs} by k3.
func chain3(t *testing.T, w *rotWorld) (a *Authority, k []ed25519.PrivateKey) {
	t.Helper()
	k = []ed25519.PrivateKey{newKey(t), newKey(t), newKey(t), newKey(t)}
	a = w.mustStart(t, SigningKey{Signer: k[0], Scope: keysOnly}, SigningKey{Signer: k[1], Scope: keysOnly}, SigningKey{Signer: k[2], Scope: keysOnly})
	for i, keys := range []Pins{{{Pub: pubOf(k[1]), Scope: keysOnly}}, {{Pub: pubOf(k[2]), Scope: keysOnly}},
		{{Pub: pubOf(k[2]), Scope: keysOnly}, {Pub: pubOf(k[3]), Scope: KindScope(ScopeRun)}}} {
		if _, err := publish(t, a, k[i], Override{}, keys); err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
	}
	return a, k
}

// A host three versions behind, whose pins do not hold the newest list's
// signer, walks the chain forward: each step is signed by a key the step
// before pins.
func TestAHostThreeVersionsBehindFollowsTheChain(t *testing.T) {
	w := newRotWorld(t)
	a, k := chain3(t, w)
	r := ring(t, Pins{{Pub: pubOf(k[0]), Scope: keysOnly}})
	took, err := RefreshRing(t.Context(), a, r, t0)
	if err != nil || !took || r.Version() != 3 {
		t.Fatalf("%v %v version %d", took, err, r.Version())
	}
	if _, ok := r.Pins(t0).find(KeyID(pubOf(k[3]))); !ok {
		t.Fatal("the newest list's run key is not pinned")
	}
	// The newest alone, as before chains, is refused by these pins.
	s, _, _, _ := a.KeyList(t.Context())
	if _, err := ring(t, Pins{{Pub: pubOf(k[0]), Scope: keysOnly}}).Accept(s, t0); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("the newest list alone: %v", err)
	}
	ch, err := a.KeyLists(t.Context(), 1)
	if err != nil || len(ch.Lists) != 2 || ch.More {
		t.Fatalf("%v %+v", err, ch)
	}
}

type countingSource struct {
	KeySource
	calls int
}

func (c *countingSource) KeyLists(ctx context.Context, after uint64) (KeyChain, error) {
	c.calls++
	return c.KeySource.KeyLists(ctx, after)
}

// Past MaxKeyListChain the answer says More, and RefreshRing asks again
// from the last list it saw.
func TestALongChainComesInBoundedAnswers(t *testing.T) {
	w := newRotWorld(t)
	k := newKey(t)
	a := w.mustStart(t, SigningKey{Signer: k, Scope: keysOnly})
	for range MaxKeyListChain + 6 {
		if _, err := publish(t, a, k, Override{}, Pins{{Pub: pubOf(k), Scope: keysOnly}}); err != nil {
			t.Fatal(err)
		}
	}
	if ch, _ := a.KeyLists(t.Context(), 0); len(ch.Lists) != MaxKeyListChain || !ch.More {
		t.Fatalf("%d %v", len(ch.Lists), ch.More)
	}
	src := &countingSource{KeySource: a}
	r := ring(t, Pins{{Pub: pubOf(k), Scope: keysOnly}})
	if took, err := RefreshRing(t.Context(), src, r, t0); err != nil || !took || r.Version() != MaxKeyListChain+6 || src.calls != 2 {
		t.Fatalf("%v %v version %d calls %d", took, err, r.Version(), src.calls)
	}
}

// A step of the chain signed by a key the step before does not pin is
// refused, and the walk stops there: the lists before it are kept, none
// after it is taken.
func TestAChainStepSignedByAnUnpinnedKeyIsRefusedAndStopsThere(t *testing.T) {
	k1, k2, stranger := newKey(t), newKey(t), newKey(t)
	v1 := signedList(t, k1, 1, Pins{{Pub: pubOf(k1), Scope: keysOnly}, {Pub: pubOf(k2), Scope: keysOnly}})
	v2 := signedList(t, stranger, 2, Pins{{Pub: pubOf(stranger), Scope: runKeys}})
	v3 := signedList(t, k2, 3, Pins{{Pub: pubOf(k2), Scope: runKeys}})
	r := ring(t, Pins{{Pub: pubOf(k1), Scope: keysOnly}})
	n, err := r.AcceptChain([]SignedKeyList{v1, v2, v3}, t0)
	if !errors.Is(err, ErrNotPinned) || errors.Is(err, ErrKeyListGap) || n != 1 || r.Version() != 1 {
		t.Fatalf("%d %v version %d", n, err, r.Version())
	}
	if !strings.Contains(err.Error(), "key list version 2") {
		t.Fatalf("%v", err)
	}
	// Out of order is refused too.
	if _, err := ring(t, Pins{{Pub: pubOf(k1), Scope: keysOnly}}).AcceptChain([]SignedKeyList{v3, v1}, t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
}

// With the history pruned past a host's version, the chain it gets starts
// above it; a host whose pins accept none of it is told to re-pin by hand,
// and one whose pins accept a later list bridges the gap.
func TestAPrunedHistoryGivesTheRePinError(t *testing.T) {
	w := newRotWorld(t)
	w.history = 2
	a, k := chain3(t, w)
	if ch, _ := a.KeyLists(t.Context(), 0); len(ch.Lists) != 2 {
		t.Fatalf("kept %d lists, not 2", len(ch.Lists))
	}
	r := ring(t, Pins{{Pub: pubOf(k[0]), Scope: keysOnly}})
	took, err := RefreshRing(t.Context(), a, r, t0)
	if took || !errors.Is(err, ErrKeyListGap) || !strings.Contains(err.Error(), "re-pin it by hand") || r.Version() != 0 {
		t.Fatalf("%v %v", took, err)
	}
	bridge := ring(t, Pins{{Pub: pubOf(k[1]), Scope: keysOnly}})
	if took, err := RefreshRing(t.Context(), a, bridge, t0); err != nil || !took || bridge.Version() != 3 {
		t.Fatalf("a host pinning v2's signer: %v %v %d", took, err, bridge.Version())
	}
	// Versions are published one at a time, so a gap is pruning's only.
	canon, sig, err := SignKeyList(k[2], NewKeyList(5, Pins{{Pub: pubOf(k[2]), Scope: keysOnly}}, t0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.PublishKeyList(t.Context(), canon, sig, Override{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("version 5 after 3: %v", err)
	}
}

// The signer rule relaxes for a recent host that can walk the chain: hz,
// on its bootstrap pins (k1), does not pin v2's signer, but v1 (signed by
// k1) leads to it. Once the history no longer holds hz's next list, the
// old rule is back: it must pin the signer itself, or the publish is
// refused, so no recent host is left with a chain it cannot follow.
func TestTheGuardLetsARecentHostFollowTheChainButNotPastTheHistory(t *testing.T) {
	w := newRotWorld(t)
	w.history = 2
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: keysOnly}, SigningKey{Signer: k2, Scope: keysOnly})
	boot := Pins{{Pub: pubOf(k1), Scope: keysOnly}}
	w.reportPins(t, a, boot, 0)
	v1 := Pins{{Pub: pubOf(k1), Scope: keysOnly}, {Pub: pubOf(k2), Scope: keysOnly}}
	if _, err := publish(t, a, k1, Override{}, v1); err != nil {
		t.Fatal(err)
	}
	// The same keys, k2 first: trust's drafts name k2 now.
	a = w.mustStart(t, SigningKey{Signer: k2, Scope: keysOnly}, SigningKey{Signer: k1, Scope: keysOnly})
	v2 := append(slicesClone(v1), Pin{Pub: pubOf(k3), Scope: KindScope(ScopeRun)})
	l, err := publish(t, a, k2, Override{}, v2)
	if err != nil || l.Key != KeyID(pubOf(k2)) {
		t.Fatalf("v2 by k2, hz on v0 following v1: %v", err)
	}
	// v3 would prune v1, hz's next: hz could not follow, and pins no k2.
	v3 := append(slicesClone(v2), Pin{Pub: pubOf(newKey(t)), Scope: KindScope(ScopeRun)})
	if _, err := publish(t, a, k2, Override{}, v3); !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "hz (on key list version 0") {
		t.Fatalf("v3 pruning hz's next list: %v", err)
	}
	// hz catches up (its walk), and v3 goes through.
	r := ring(t, boot)
	if _, err := RefreshRing(t.Context(), a, r, t0); err != nil || r.Version() != 2 {
		t.Fatal(err)
	}
	w.reportPins(t, a, r.Pins(t0), 2)
	if _, err := publish(t, a, k2, Override{}, v3); err != nil {
		t.Fatal(err)
	}
}

func slicesClone(p Pins) Pins { return append(Pins{}, p...) }

// askRunAs asks a run as runAs on hz, as hz.
func (w *rotWorld) askRunAs(t *testing.T, a *Authority, runAs string) Request {
	t.Helper()
	r, err := a.RequestRun(t.Context(), HostRequester(w.hz), LiftAsk{Host: "hz", RunAs: runAs, Script: "true\n", Ctx: ctxBox})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// grantKey is the key id the approved run r's stored grant names, after
// checking it verifies under pins.
func grantKey(t *testing.T, a *Authority, r Request, pins Pins) string {
	t.Helper()
	got, err := a.Get(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != StateApproved {
		t.Fatalf("run %s is %s", r.ID, got.State)
	}
	g, err := ParseRunGrant(pins, got.GrantCanon, got.GrantSig)
	if err != nil {
		t.Fatalf("the grant does not verify under the hosts' pins: %v", err)
	}
	return g.Key
}

// The lockout one level below heldCover: trust holds k1 (server) and k2,
// and the published list keeps only k2. A picker blind to the list takes
// k1 (server-held first) and every host on the list refuses the grant. It
// must take k2: server-held, it signs at the approval; a device key, the
// approval goes external (Draft names k2, ApproveSigned takes its
// ceremony's signature).
func TestAfterTheListKeepsOnlyK2RunsAreSignedByK2NotTheUnpinnedK1(t *testing.T) {
	for _, device := range []bool{false, true} {
		t.Run(map[bool]string{false: "k2 server-held", true: "k2 a device key"}[device], func(t *testing.T) {
			w := newRotWorld(t)
			k1, k2 := newKey(t), newKey(t)
			var s2 crypto.Signer = k2
			if device {
				s2 = ExternalSigner(pubOf(k2))
			}
			a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys}, SigningKey{Signer: s2, Scope: runKeys})
			v1 := Pins{{Pub: pubOf(k1), Scope: runKeys}}
			v2 := Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: runKeys}}
			v3 := Pins{{Pub: pubOf(k2), Scope: runKeys}}
			for i, v := range []Pins{v1, v2} {
				if _, err := publish(t, a, k1, Override{}, v); err != nil {
					t.Fatal(err)
				}
				w.reportPins(t, a, v, uint64(i+1))
			}
			// On v2 both are pinned: k1, server-held and first, signs.
			r := w.askRunAs(t, a, "root")
			if err := a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
				t.Fatal(err)
			}
			if got := grantKey(t, a, r, v2); got != KeyID(pubOf(k1)) {
				t.Fatalf("on v2: signed by %s, want k1", got)
			}
			if _, err := publish(t, a, k1, Override{}, v3); err != nil {
				t.Fatal(err)
			}
			r = w.askRunAs(t, a, "root")
			d := Decision{Verdict: Approve, By: "carl"}
			if !device {
				if err := a.Decide(t.Context(), r.ID, d); err != nil {
					t.Fatal(err)
				}
				if got := grantKey(t, a, r, v3); got != KeyID(pubOf(k2)) {
					t.Fatalf("on v3: signed by %s, want k2 (k1 is not pinned)", got)
				}
				return
			}
			if err := a.Decide(t.Context(), r.ID, d); !errors.Is(err, ErrExternal) {
				t.Fatalf("a run only the device key may sign, approved without its ceremony: %v", err)
			}
			dr, err := a.Draft(t.Context(), r.ID, d)
			if err != nil {
				t.Fatal(err)
			}
			if dr.Key != KeyID(pubOf(k2)) {
				t.Fatalf("the draft names %s, want k2", dr.Key)
			}
			if err := a.ApproveSigned(t.Context(), r.ID, d, dr.Canon, ed25519.Sign(k2, append([]byte(dr.Domain), dr.Canon...))); err != nil {
				t.Fatal(err)
			}
			if got := grantKey(t, a, r, v3); got != KeyID(pubOf(k2)) {
				t.Fatalf("on v3: signed by %s, want k2", got)
			}
		})
	}
}

// With no list published the choice is trust's own scopes alone, as
// before key lists: server-held first, the narrowest, ties in order.
func TestWithNoListPublishedThePickIsUnchanged(t *testing.T) {
	w := newRotWorld(t)
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	a := w.mustStart(t, SigningKey{Signer: ExternalSigner(pubOf(k3)), Scope: KindScope(ScopeRun)},
		SigningKey{Signer: k1, Scope: runKeys}, SigningKey{Signer: k2, Scope: KindScope(ScopeRun)})
	r := w.askRunAs(t, a, "root")
	if err := a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if got := grantKey(t, a, r, a.Pins()); got != KeyID(pubOf(k2)) {
		t.Fatalf("signed by %s, want k2 (server-held, narrowest)", got)
	}
}

// A list that pins trust's keys, but none with a scope covering the ask,
// is refused at the pick by name (the kind, the list's version), never
// signed with a key the hosts do not pin for it. heldCover passes such a
// list: it judges kinds, and the list may still sign some runs.
func TestAListPinningNoCoveringKeyRefusesTheSignatureClearly(t *testing.T) {
	w := newRotWorld(t)
	k1 := newKey(t)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
	deployOnly := Scope{Allow: []Rule{{Kind: ScopeRun, RunAs: []string{"deploy"}}, {Kind: ScopeKeys}}}
	v1 := Pins{{Pub: pubOf(k1), Scope: deployOnly}}
	if _, err := publish(t, a, k1, Override{}, v1); err != nil {
		t.Fatal(err)
	}
	r := w.askRunAs(t, a, "root")
	for name, err := range map[string]error{
		"Decide": a.Decide(t.Context(), r.ID, Decision{Verdict: Approve}),
		"Draft": func() error {
			_, err := a.Draft(t.Context(), r.ID, Decision{Verdict: Approve})
			return err
		}(),
	} {
		if !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "run: no key of trust's is pinned by key list version 1") ||
			!strings.Contains(err.Error(), "Refused rather than signed") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got, _ := a.Get(t.Context(), r.ID); got.State != StatePending || got.GrantSig != nil {
		t.Fatalf("the refused run is %s", got.State)
	}
	// A run the list's pin covers is signed as ever.
	ok := w.askRunAs(t, a, "deploy")
	if err := a.Decide(t.Context(), ok.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if got := grantKey(t, a, ok, v1); got != KeyID(pubOf(k1)) {
		t.Fatalf("signed by %s", got)
	}

	// A pin past its not_after is no pin: the hosts drop it at use, and
	// so does the pick.
	w2 := newRotWorld(t)
	kk, kr := newKey(t), newKey(t)
	a2 := w2.mustStart(t, SigningKey{Signer: kk, Scope: runKeys}, SigningKey{Signer: kr, Scope: KindScope(ScopeRun)})
	until := w2.clk.now().Add(time.Hour).UTC().Truncate(time.Second)
	v := Pins{{Pub: pubOf(kk), Scope: KindScope(ScopeKeys)}, {Pub: pubOf(kr), Scope: KindScope(ScopeRun), NotAfter: until}}
	if _, err := publish(t, a2, kk, Override{}, v); err != nil {
		t.Fatal(err)
	}
	r2 := w2.askRunAs(t, a2, "root")
	if err := a2.Decide(t.Context(), r2.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	if got := grantKey(t, a2, r2, v); got != KeyID(pubOf(kr)) {
		t.Fatalf("signed by %s, want the run key", got)
	}
	w2.clk.add(2 * time.Hour)
	r2 = w2.askRunAs(t, a2, "root")
	if err := a2.Decide(t.Context(), r2.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "run: no key of trust's is pinned") {
		t.Fatalf("the run key's pin expired: %v", err)
	}
}

// heldCover counts only keys pick would choose: permits are signed at the
// claim by server-held keys only, so a list that leaves permit to a device
// key leaves trust no permit key, and is refused like a list with none.
func TestAListLeavingPermitToADeviceKeyAloneIsRefused(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	all := KindScope(ScopeRun, ScopePermit, ScopeKeys)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: all}, SigningKey{Signer: ExternalSigner(pubOf(k2)), Scope: all})
	if _, err := publish(t, a, k1, Override{}, Pins{{Pub: pubOf(k1), Scope: all}, {Pub: pubOf(k2), Scope: all}}); err != nil {
		t.Fatal(err)
	}
	_, err := a.KeyListDraft(t.Context(), Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: all}}, "")
	if !errors.Is(err, ErrRotation) || !strings.Contains(err.Error(), "may sign permit,") {
		t.Fatalf("permit left to the device key: %v", err)
	}
}
