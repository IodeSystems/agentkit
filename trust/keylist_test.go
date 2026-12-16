package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)

func newKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// runKeys is the scope run+keys (an old trust key that may re-pin hosts).
var runKeys = KindScope(ScopeRun, ScopeKeys)

// signedList is version's list of keys, signed by signer.
func signedList(t testing.TB, signer ed25519.PrivateKey, version uint64, keys Pins) SignedKeyList {
	t.Helper()
	canon, sig, err := SignKeyList(signer, NewKeyList(version, keys, t0))
	if err != nil {
		t.Fatal(err)
	}
	return SignedKeyList{List: canon, Signature: sig}
}

func ring(t testing.TB, boot Pins) *KeyRing {
	t.Helper()
	r, err := NewKeyRing(boot, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAnOlderOrEqualKeyListVersionIsRefusedAsARollback(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	r := ring(t, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	v1 := signedList(t, k1, 1, Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: KindScope(ScopeRun)}})
	v2 := signedList(t, k1, 2, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	if took, err := r.Accept(v2, t0); !took || err != nil {
		t.Fatal(took, err)
	}
	// v1 still verifies (k1 signed it and is pinned): only the version
	// keeps it out, and with it k2, which v2 retired.
	if _, err := r.Accept(v1, t0); !errors.Is(err, ErrRollback) {
		t.Fatalf("an older list: %v", err)
	}
	if _, ok := r.Pins(t0).find(KeyID(pubOf(k2))); ok {
		t.Fatal("the replayed list brought back the retired key")
	}
	other := signedList(t, k1, 2, Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: KindScope(ScopeRun)}})
	if _, err := r.Accept(other, t0); !errors.Is(err, ErrRollback) {
		t.Fatalf("a different list under the version held: %v", err)
	}
	if took, err := r.Accept(v2, t0); took || err != nil {
		t.Fatalf("the list held, again, is no change: %v %v", took, err)
	}
	if r.Version() != 2 {
		t.Fatal(r.Version())
	}
}

func TestAKeyListSignedByAPinnedKeyWithoutTheKeysScopeIsRefused(t *testing.T) {
	k1 := newKey(t)
	l := signedList(t, k1, 1, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	for name, sc := range map[string]Scope{
		"runs only":                     KindScope(ScopeRun),
		"* (every kind but keys)":       AllScope(),
		"keys, then denied whole":       {Allow: []Rule{{Kind: ScopeKeys}}, Deny: []Rule{{Kind: ScopeKeys}}},
		"keys, then denied by a deny *": {Allow: []Rule{{Kind: ScopeKeys}}, Deny: []Rule{{Kind: ScopeAny}}},
	} {
		r := ring(t, Pins{{Pub: pubOf(k1), Scope: sc}})
		if _, err := r.Accept(l, t0); !errors.Is(err, ErrOutOfScope) || r.Version() != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same list, by the same key pinned for keys: taken.
	if _, err := ring(t, Pins{{Pub: pubOf(k1), Scope: KindScope(ScopeKeys)}}).Accept(l, t0); err != nil {
		t.Fatal(err)
	}
}

func TestAKeyListSignedByAnUnpinnedKeyIsRefused(t *testing.T) {
	k1, stranger := newKey(t), newKey(t)
	r := ring(t, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	l := signedList(t, stranger, 1, Pins{{Pub: pubOf(stranger), Scope: runKeys}})
	if _, err := r.Accept(l, t0); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("%v", err)
	}
	// A list naming the pinned key but signed by the stranger.
	canon := NewKeyList(1, Pins{{Pub: pubOf(stranger), Scope: runKeys}}, t0)
	canon.Key = KeyID(pubOf(k1))
	b := canon.Canonical()
	forged := SignedKeyList{List: b, Signature: ed25519.Sign(stranger, append([]byte(DomainKeys), b...))}
	if _, err := r.Accept(forged, t0); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a forged signature: %v", err)
	}
	if r.Version() != 0 || len(r.Pins(t0)) != 1 {
		t.Fatal("a refused list changed the pins")
	}
}

func TestAnExpiredKeyIsDroppedFromTheEffectivePinsAtUseTime(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	until := t0.Add(time.Hour)
	r := ring(t, Pins{{Pub: pubOf(k1), Scope: runKeys}})
	l := signedList(t, k1, 1, Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: until}, {Pub: pubOf(k2), Scope: runKeys}})
	if _, err := r.Accept(l, t0); err != nil {
		t.Fatal(err)
	}
	g := RunGrant{V: 2, Kind: "run", ID: "0123456789abcdef", ScriptSHA256: ScriptSHA256("x"), Host: "hz", RunAs: "carl",
		NotBefore: t0.Format(time.RFC3339), NotAfter: t0.Add(2 * time.Hour).Format(time.RFC3339), Nonce: strings.Repeat("ab", 16)}
	canon, sig, _ := SignRunGrant(k1, g)
	if _, err := ParseRunGrant(r.Pins(until.Add(-time.Second)), canon, sig); err != nil {
		t.Fatalf("before not_after: %v", err)
	}
	if _, err := ParseRunGrant(r.Pins(until), canon, sig); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("at not_after the key is not pinned: %v", err)
	}
	// Nor may the expired key sign the next list.
	if _, err := r.Accept(signedList(t, k1, 2, Pins{{Pub: pubOf(k1), Scope: runKeys}}), until); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("a list by an expired key: %v", err)
	}
	if _, err := r.Accept(signedList(t, k2, 2, Pins{{Pub: pubOf(k2), Scope: runKeys}}), until); err != nil {
		t.Fatal(err)
	}
	// The report names the effective pins only.
	if rep := r.Report(until); rep.Version != 2 || len(rep.Keys) != 1 || rep.Keys[0].ID != KeyID(pubOf(k2)) {
		t.Fatalf("%+v", rep)
	}
}

func TestParseKeyListIsStrict(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	good := signedList(t, k1, 3, Pins{{Pub: pubOf(k1), Scope: runKeys}, {Pub: pubOf(k2), Scope: KindScope(ScopeRun)}})
	if _, err := ParseKeyList(good.List); err != nil {
		t.Fatal(err)
	}
	s := string(good.List)
	var swapped string
	{
		l, _ := ParseKeyList(good.List)
		w := keyListWire{V: 1, Kind: "keys", Version: 3, Keys: l.Keys.wire(), IssuedAt: t0.Format(time.RFC3339), Key: l.Key}
		w.Keys[0], w.Keys[1] = w.Keys[1], w.Keys[0]
		b, _ := jsonCompact(w)
		swapped = string(b)
	}
	for name, b := range map[string]string{
		"an unknown field":      strings.Replace(s, `"v":1`, `"v":1,"extra":1`, 1),
		"a space":               strings.Replace(s, `"v":1,`, `"v": 1,`, 1),
		"keys out of order":     swapped,
		"version 0":             strings.Replace(s, `"version":3`, `"version":0`, 1),
		"version over 2^53-1":   strings.Replace(s, `"version":3`, `"version":9007199254740992`, 1),
		"another kind":          strings.Replace(s, `"kind":"keys"`, `"kind":"run"`, 1),
		"no key may sign keys":  strings.Replace(s, `{"kind":"keys"}`, `{"kind":"permit"}`, 1),
		"a non-UTC issued_at":   strings.Replace(s, `T21:00:00Z`, `T22:00:00+01:00`, 1),
		"two objects":           s + s,
		"a scope not canonical": strings.Replace(s, `"allow":[{"kind":"run"},{"kind":"keys"}]`, `"allow":[{"kind":"run"},{"kind":"keys"}],"deny":[]`, 1),
	} {
		if b == s {
			t.Fatalf("%s: the mutation did not apply", name)
		}
		if _, err := ParseKeyList([]byte(b)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every kind trust signs has its own domain, and no signature of one is
// read as another's: a key list's signature is no grant's, permit's,
// profile grant's or admission's, and none of theirs is a key list's,
// even by one key pinned for all five kinds.
func TestCrossDomainReplayAmongKeysGrantPermitProfileAndProposalIsRefused(t *testing.T) {
	k := newKey(t)
	all := Scope{Allow: []Rule{{Kind: ScopeAny}, {Kind: ScopeKeys}}}
	pins := Pins{{Pub: pubOf(k), Scope: all}}
	l := signedList(t, k, 1, pins)
	header := base64.RawURLEncoding.EncodeToString(l.List) + "." + base64.RawURLEncoding.EncodeToString(l.Signature)
	if _, err := ParseRunGrant(pins, l.List, l.Signature); err == nil {
		t.Error("a key list read as a run grant")
	}
	if _, err := ParsePermit(pins, header); err == nil {
		t.Error("a key list read as a permit")
	}
	if _, _, err := ParseProfileGrant(pins, header); err == nil {
		t.Error("a key list read as a profile grant")
	}
	if _, _, err := ParseAdmission(pins, header); err == nil {
		t.Error("a key list read as an admission")
	}
	// The list's bytes signed under each other domain are not a list.
	for _, d := range []string{DomainGrant, DomainPermit, DomainProfile, DomainProposal} {
		forged := SignedKeyList{List: l.List, Signature: ed25519.Sign(k, append([]byte(d), l.List...))}
		if _, err := ring(t, pins).Accept(forged, t0); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Errorf("a list signed under %q: %v", d, err)
		}
	}
	// A real grant, permit, profile grant and admission, presented as a list.
	g := RunGrant{V: 2, Kind: "run", ID: "0123456789abcdef", ScriptSHA256: ScriptSHA256("x"), Host: "hz", RunAs: "carl",
		NotBefore: t0.Format(time.RFC3339), NotAfter: t0.Add(time.Hour).Format(time.RFC3339), Nonce: strings.Repeat("ab", 16)}
	gc, gs, _ := SignRunGrant(k, g)
	others := map[string]SignedKeyList{"a run grant": {List: gc, Signature: gs}}
	pb := PermitBody{V: 2, Kind: "permit", Aud: "https://api.example:443", Method: "GET", Path: "/x",
		NotBefore: t0.Format(time.RFC3339), NotAfter: t0.Add(time.Minute).Format(time.RFC3339), Nonce: strings.Repeat("cd", 16)}
	if ph, err := SignPermit(k, pb); err == nil {
		c, s, _ := strings.Cut(ph, ".")
		cb, _ := base64.RawURLEncoding.DecodeString(c)
		sb, _ := base64.RawURLEncoding.DecodeString(s)
		others["a permit"] = SignedKeyList{List: cb, Signature: sb}
	} else {
		t.Fatal(err)
	}
	for _, d := range []string{DomainProfile, DomainProposal} {
		body := []byte(`{"v":2,"kind":"x","key":"` + KeyID(pubOf(k)) + `"}`)
		others["a body signed under "+strings.TrimSpace(d)] = SignedKeyList{List: body, Signature: ed25519.Sign(k, append([]byte(d), body...))}
	}
	for name, o := range others {
		if _, err := ring(t, pins).Accept(o, t0); err == nil {
			t.Errorf("%s accepted as a key list", name)
		}
	}
}

func TestNoDomainIsAPrefixOfAnother(t *testing.T) {
	doms := []string{DomainGrant, DomainPermit, DomainProfile, DomainProposal, DomainKeys}
	for i, a := range doms {
		for j, b := range doms {
			if i != j && strings.HasPrefix(b, a) {
				t.Errorf("%q is a prefix of %q", a, b)
			}
		}
	}
}

// The vault's default keys never sign keys: neither their scopes nor
// their DomainSigner wrapping lets them, and * never covers keys.
func TestTheDefaultScopesAndDomainSignerDoNotSignKeyLists(t *testing.T) {
	for name, sc := range map[string]Scope{"run": VaultRunScope, "signing": VaultSigningScope, "*": AllScope()} {
		if sc.MaySign(ScopeKeys) {
			t.Errorf("%s may sign keys", name)
		}
	}
	k := newKey(t)
	if _, _, err := SignKeyList(DomainSigner(k), NewKeyList(1, Pins{{Pub: pubOf(k), Scope: runKeys}}, t0)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a default DomainSigner signed a key list: %v", err)
	}
	if _, _, err := SignKeyList(DomainSigner(k, DomainKeys), NewKeyList(1, Pins{{Pub: pubOf(k), Scope: runKeys}}, t0)); err != nil {
		t.Fatalf("DomainSigner naming DomainKeys: %v", err)
	}
	if err := (Scope{Allow: []Rule{{Kind: ScopeKeys, MaxTTL: time.Hour}}}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("max_ttl on keys: %v", err)
	}
	if err := (Scope{Allow: []Rule{{Kind: ScopeKeys, RunAs: []string{"root"}}}}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a run limit on keys: %v", err)
	}
}

func TestAStoredKeyListRoundTripsAndANewRingReadsIt(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	l := signedList(t, k1, 4, Pins{{Pub: pubOf(k1), Scope: KindScope(ScopeKeys)}, {Pub: pubOf(k2), Scope: KindScope(ScopeRun), NotAfter: t0.Add(time.Hour)}})
	s, pl, err := ParseSignedKeyList(l.JSON())
	if err != nil || !bytes.Equal(s.List, l.List) || pl.Version != 4 {
		t.Fatal(err)
	}
	r, err := NewKeyRing(Pins{{Pub: pubOf(k1), Scope: runKeys}}, &s, nil)
	if err != nil || r.Version() != 4 || len(r.Pins(t0)) != 2 {
		t.Fatal(err)
	}
	if p, ok := r.Pins(t0).find(KeyID(pubOf(k2))); !ok || !p.NotAfter.Equal(t0.Add(time.Hour)) {
		t.Fatal("not_after lost")
	}
	if len(r.Pins(t0.Add(time.Hour))) != 1 {
		t.Fatal("k2 honoured past its not_after")
	}
}

func jsonCompact(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// A list whose every keys key has a not_after is the last list a host
// takes once that date passes (its effective pins hold no keys key):
// refused, by the signer, the draft and the verifier alike.
func TestAListWhoseOnlyKeysKeyExpiresIsRefused(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	exp := t0.Add(24 * time.Hour)
	only := Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: exp}}
	if _, _, err := SignKeyList(k1, NewKeyList(1, only, t0)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not_after") {
		t.Fatalf("signing: %v", err)
	}
	// Bytes made around the check: a ring refuses them.
	l := NewKeyList(1, only, t0)
	l.Key = KeyID(pubOf(k1))
	canon := l.Canonical()
	sig := ed25519.Sign(k1, append([]byte(DomainKeys), canon...))
	if took, err := ring(t, Pins{{Pub: pubOf(k1), Scope: runKeys}}).Accept(SignedKeyList{List: canon, Signature: sig}, t0); took || !errors.Is(err, ErrInvalid) {
		t.Fatalf("a ring took it: %v", err)
	}
	// The draft too.
	w := newRotWorld(t)
	a := w.mustStart(t, SigningKey{Signer: k1, Scope: runKeys})
	if _, err := a.KeyListDraft(t.Context(), only, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the draft: %v", err)
	}
	// Every keys key expiring, two of them: refused all the same.
	if _, _, err := SignKeyList(k1, NewKeyList(1, Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: exp}, {Pub: pubOf(k2), Scope: KindScope(ScopeKeys), NotAfter: exp.Add(time.Hour)}}, t0)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("two expiring keys keys: %v", err)
	}
	// One keys key without a not_after: fine, and the other may expire.
	if _, _, err := SignKeyList(k1, NewKeyList(1, Pins{{Pub: pubOf(k1), Scope: runKeys, NotAfter: exp}, {Pub: pubOf(k2), Scope: KindScope(ScopeKeys)}}, t0)); err != nil {
		t.Fatal(err)
	}
}
