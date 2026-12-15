package trust

import (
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
		Rotation: w.rot, RotationOverride: override})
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
	d, err := a.KeyListDraft(t.Context(), keys)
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

func TestTheGuardRefusesDroppingTheOldKeyUntilRecentHostsReportTheNewOne(t *testing.T) {
	w := newRotWorld(t)
	k1, k2 := newKey(t), newKey(t)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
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
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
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
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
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
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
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
	d, err := a.KeyListDraft(t.Context(), keys)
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
	if _, err := a2.KeyListDraft(t.Context(), keys); !errors.Is(err, ErrNoKey) {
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
	if _, err := hz.KeyListDraft(t.Context(), boot); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a host drafting: %v", err)
	}
	owner := dial(ok, ring(t, boot))
	d, err := owner.KeyListDraft(t.Context(), boot)
	if err != nil {
		t.Fatal(err)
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
	req, err := a.RequestRun(t.Context(), HostRequester(l.world.h2), LiftAsk{Host: "hz", RunAs: "carl", Script: "true\n", Args: []string{}})
	if err != nil || req.State != StateApproved {
		t.Fatal(req.State, err)
	}
	c, err := hz2.ClaimRun(t.Context(), req.ID)
	if err != nil || c.KeyList == nil || string(c.KeyList.List) != string(d.Canon) {
		t.Fatalf("%v %+v", err, c.KeyList)
	}
	st, _ = owner.KeyStatus(t.Context())
	for _, h := range st.Hosts {
		if h.Host == "hz" && (h.Report.Version != 1 || !h.Current || h.Claimed.IsZero()) {
			t.Fatalf("%+v", h)
		}
	}
}
