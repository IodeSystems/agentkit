package keypart_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// An assertion carrying the PRF results (the device's secret) is refused
// before anything is released: 400 invalid, naming the fix; the
// ceremony ends and no wrap is made.
func TestAnAssertionWithPRFResultsIsRefused(t *testing.T) {
	w := newWorld(t, worldOpt{})
	r := w.askRun()
	out, _ := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Wrap: true})
	w.auth.SendPRF = true
	tap, _ := w.auth.Assert(out.Assertion)
	w.auth.SendPRF = false
	u, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap})
	if !errors.Is(err, keypart.ErrInvalid) || !strings.Contains(err.Error(), "strip the prf results") || u.Wrap != nil {
		t.Fatalf("PRF results in the assertion: %v", err)
	}
	if st, _ := keypart.ErrorCode(err); st != 400 {
		t.Fatalf("status %d", st)
	}
	if ws, _ := w.kp.ListWraps(w.ctx, w.alice); len(ws.Wraps) != 0 {
		t.Fatal("a wrap was made")
	}
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: out.Ceremony}); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("the ceremony survived: %v", err)
	}
}

// Approval fails closed: with no Config.Approve, only Person.MayApprove
// approves (the backup part in another person's hands is not authority);
// with one, it is called once, after the tap verified and before anything
// is recorded, with the bytes and the verified assertion, and its error
// ends the ceremony with nothing recorded.
func TestApprovalIsTheHostsWordNotThePart(t *testing.T) {
	w := newWorld(t, worldOpt{})
	carol := keypart.Person{Sub: "carol", Name: "Carol", MayAddPasskey: true}
	ca := keyparttest.New(rpID, origin)
	register(t, w.kp, carol, ca, "c")
	carol.MayAddPasskey = false
	r := w.askRun()
	if _, err := w.kp.Begin(w.ctx, carol, keypart.BeginIn{Request: r.ID}); !errors.Is(err, keypart.ErrForbidden) || !strings.Contains(err.Error(), "not authority") {
		t.Fatalf("a person the host did not let approve: %v", err)
	}
	if got := w.get(r.ID); got.GrantCanon != nil {
		t.Fatal("trust drafted for a refused person")
	}

	var mu sync.Mutex
	var seen []keypart.Approval
	refuse := true
	w = newWorld(t, worldOpt{approve: func(_ context.Context, who keypart.Person, a keypart.Approval) error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, a)
		if refuse {
			return errors.New("the host's log refused it")
		}
		return nil
	}})
	r = w.askRun()
	nobody := w.alice
	nobody.MayApprove = false // the hook decides, not the flag
	out, err := w.kp.Begin(w.ctx, nobody, keypart.BeginIn{Request: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.device(0, 2).Finish(w.direct(nobody), out); !errors.Is(err, keypart.ErrForbidden) || !strings.Contains(err.Error(), "the host's log refused it") {
		t.Fatalf("the hook's refusal: %v", err)
	}
	if got := w.get(r.ID); got.State != trust.StatePending {
		t.Fatal("recorded though the hook refused")
	}
	refuse = false
	out, _ = w.kp.Begin(w.ctx, nobody, keypart.BeginIn{Request: r.ID})
	if ro, err := w.device(0, 2).Finish(w.direct(nobody), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("the hook's leave: %v", err)
	}
	a := seen[1]
	if a.Kind != keypart.KindRun || a.Request != r.ID || !bytes.Equal(a.Canon, out.Canon) || !bytes.Equal(a.Challenge, keypart.Challenge(out)) || a.Passkey != "phone" || len(a.Assertion) == 0 {
		t.Fatalf("what the hook saw: %+v", a)
	}
	var cd struct {
		Response struct {
			ClientDataJSON string `json:"clientDataJSON"`
		} `json:"response"`
	}
	json.Unmarshal(a.Assertion, &cd)
	if cd.Response.ClientDataJSON == "" {
		t.Fatal("the hook did not get the assertion as sent")
	}
}

// Ceremonies are capped per person (DefaultMaxPerPerson) besides in all:
// one person filling the table does not lock another out, and a full
// table costs trust nothing (it is refused before trust is asked).
func TestCeremonyCapsPerPersonBeforeAnyDraft(t *testing.T) {
	w := newWorld(t, worldOpt{})
	bob := keypart.Person{Sub: "bob", Name: "Bob", MayApprove: true, MayAddPasskey: true}
	register(t, w.kp, bob, keyparttest.New(rpID, origin), "bob")
	r := w.askRun()
	for i := range keypart.DefaultMaxPerPerson {
		if _, err := w.kp.Begin(w.ctx, bob, keypart.BeginIn{Request: r.ID}); err != nil {
			t.Fatal(i, err)
		}
	}
	// Refused before trust is asked anything: an unknown request is busy,
	// not trust's not-found.
	if _, err := w.kp.Begin(w.ctx, bob, keypart.BeginIn{Request: "no-such-request"}); !errors.Is(err, keypart.ErrBusy) || !strings.Contains(err.Error(), "4 ceremonies") {
		t.Fatalf("bob's fifth: %v", err)
	}
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID}); err != nil {
		t.Fatalf("alice after bob's four: %v", err)
	}
}

// A proof makes active only the split it began for: a stale proof of an
// earlier Split of the same key (the person kept the newer parts) is
// refused, and Split drops it at once; a product gets one active key, a
// second proof is refused even when both Splits were pending together.
func TestProofsAreNotStaleAndOneActiveKeyPerProduct(t *testing.T) {
	w := newWorld(t, worldOpt{})
	seed := make([]byte, 32)
	seed[0] = 7
	p1, h1, parts1, _ := keypart.Deal(seed, [8]byte{1})
	p2, h2, parts2, _ := keypart.Deal(seed, [8]byte{1})
	o1, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeConvert, Public: p1, Part1: h1.Secret()})
	if err != nil {
		t.Fatal(err)
	}
	o2, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeConvert, Public: p2, Part1: h2.Secret()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&deviceT{w, parts1[0]}).finish(o1); !errors.Is(err, keypart.ErrNoCeremony) {
		t.Fatalf("the first Split's proof after a second Split: %v", err)
	}
	if ro, err := (&deviceT{w, parts2[0]}).finish(o2); err != nil || ro.State != keypart.StateTested {
		t.Fatalf("the newer proof: %v", err)
	}

	pa, ha, partsA, _ := keypart.Deal(nil, [8]byte{})
	pb, hb, partsB, _ := keypart.Deal(nil, [8]byte{})
	oa, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeGenerate, Product: "dun", Public: pa, Part1: ha.Secret()})
	if err != nil {
		t.Fatal(err)
	}
	ob, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeGenerate, Product: "dun", Public: pb, Part1: hb.Secret()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&deviceT{w, partsA[0]}).finish(oa); err != nil {
		t.Fatal(err)
	}
	if _, err := (&deviceT{w, partsB[0]}).finish(ob); !errors.Is(err, keypart.ErrConflict) {
		t.Fatalf("a second active key for one product: %v", err)
	}
	ks, _ := w.kp.ListKeys(w.ctx)
	n := 0
	for _, k := range ks.Keys {
		if k.Product == "dun" && k.Active {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d active keys for one product", n)
	}
}

// A stale proof whose key was re-split while it was in flight (the
// ceremony was taken already, so dropProofs could not end it) does not
// activate the old parts.
func TestAProofInFlightDuringASplitIsStale(t *testing.T) {
	w := newWorld(t, worldOpt{})
	seed := make([]byte, 32)
	seed[0] = 9
	p1, h1, parts1, _ := keypart.Deal(seed, [8]byte{2})
	p2, h2, _, _ := keypart.Deal(seed, [8]byte{2})
	o1, _ := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeConvert, Public: p1, Part1: h1.Secret()})
	tap, _ := w.auth.Assert(o1.Assertion)
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: o1.Ceremony, Assertion: tap}); err != nil {
		t.Fatal(err)
	}
	mine, share, _ := parts1[0].SignRound(o1.Public, o1.Commitment, o1.Message)
	// A second Split's store write lands between the tap and the round
	// (as when the round was already taken when Split dropped proofs).
	if err := w.store.PutKey(w.ctx, keypart.HostKey{Public: p2, Part: h2, Mode: keypart.ModeConvert}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.kp.Round(w.ctx, w.alice, keypart.RoundIn{Ceremony: o1.Ceremony, Commitment: mine, Share: share}); !errors.Is(err, keypart.ErrConflict) || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("a stale proof: %v", err)
	}
	if !pending(t, w, p2) {
		t.Fatal("the newer split is not pending")
	}
}

// Split checks everything before it stores: no minisign_id, or a person
// with no passkey (the ceremony cannot start), stores nothing.
func TestSplitStoresNothingItCannotStart(t *testing.T) {
	w := newWorld(t, worldOpt{})
	pub, host, _, _ := keypart.Deal(nil, [8]byte{})
	noID := pub
	noID.MinisignID = [8]byte{}
	if _, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeGenerate, Public: noID, Part1: host.Secret()}); !errors.Is(err, keypart.ErrInvalid) || !strings.Contains(err.Error(), "minisign_id") {
		t.Fatalf("no minisign_id: %v", err)
	}
	owner := keypart.Person{Sub: "owner2", Name: "O", Owner: true} // no passkey
	if _, err := w.kp.Split(w.ctx, owner, keypart.SplitIn{Mode: keypart.ModeGenerate, Public: pub, Part1: host.Secret()}); err == nil {
		t.Fatal("a split began for a person with no passkey")
	}
	ks, _ := w.kp.ListKeys(w.ctx)
	for _, k := range ks.Keys {
		if k.KeyID == pub.KeyID() {
			t.Fatal("a split that could not start was stored")
		}
	}
}

// B5: a split proven while the Authority runs signs at once: keypart
// reloads the attached Authority's keys (built with kp.Keys), no rebuild.
func TestAProvenSplitSignsWithoutARebuild(t *testing.T) {
	w := newWorld(t, worldOpt{})
	pub, host, parts, _ := keypart.Deal(nil, [8]byte{})
	out, err := w.kp.Split(w.ctx, w.alice, keypart.SplitIn{Mode: keypart.ModeGenerate, Public: pub, Part1: host.Secret()})
	if err != nil {
		t.Fatal(err)
	}
	ro, err := (&deviceT{w, parts[0]}).finish(out)
	if err != nil || ro.State != keypart.StateTested || ro.Notice != "" {
		t.Fatalf("proof: %v %+v", err, ro)
	}
	r := w.askRun()
	b, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Key: pub.KeyID()})
	if err != nil {
		t.Fatalf("the new key, same Authority: %v", err)
	}
	if ro, err := (&deviceT{w, parts[1]}).finish(b); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("approving with it: %v", err)
	}
}

// B6: one Keypart signs a draft another Authority made (another host's
// run): the signature verifies in THAT Authority's ApproveSigned; the
// domain must be a split key's; the canon must be canonical and name
// the key; nothing is recorded here.
func TestADraftKindSignsForAnotherAuthority(t *testing.T) {
	w := newWorld(t, worldOpt{})
	// Host B's own trust, pinning the same split key, attached to no Keypart.
	x, _ := securelink.GenerateKeypair()
	sk, _ := w.kp.SigningKeys(w.ctx, nil)
	hk, _ := securelink.GenerateKeypair()
	hb := trust.HostRecord{Name: "b", Pub: hk.PublicKey()}
	b, err := trust.NewAuthority(trust.Hooks{Keys: trust.StaticKeys(x, append(sk, base())...), Hosts: trust.NewMemHosts(hb), Store: trust.NewMemStore(),
		Policy: &trust.PolicyFile{}, Approver: nopApprover{}, Secrets: nopSecrets{}, Runner: nopRunner{}, Audit: nopAudit{}, Clock: w.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.RequestRun(w.ctx, trust.HostRequester(hb), trust.LiftAsk{Host: "b", RunAs: "root", Script: "true\n"})
	if err != nil {
		t.Fatal(err)
	}
	d := trust.Decision{Verdict: trust.Approve, By: "Alice", Fresh: true, Fingerprint: r.Fingerprint}
	dr, err := b.Draft(w.ctx, r.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]keypart.DraftBeginIn{
		"another domain":   {Domain: "trust permit v1\n", Canon: dr.Canon, KeyID: dr.Key},
		"another key":      {Domain: dr.Domain, Canon: dr.Canon, KeyID: "ed25519:0000000000000000"},
		"not compact":      {Domain: dr.Domain, Canon: append([]byte(" "), dr.Canon...), KeyID: dr.Key},
		"a part as reason": {Domain: dr.Domain, Canon: dr.Canon, KeyID: dr.Key, Reason: partText(w.parts[0][0])},
	} {
		if _, err := w.kp.BeginDraft(w.ctx, w.alice, in); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	out, err := w.kp.BeginDraft(w.ctx, w.alice, keypart.DraftBeginIn{Domain: dr.Domain, Canon: dr.Canon, KeyID: dr.Key, Request: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindDraft || !bytes.Equal(out.Message, append([]byte(dr.Domain), dr.Canon...)) {
		t.Fatalf("begin: %+v", out)
	}
	ro, err := w.device(0, 2).Finish(w.direct(w.alice), out)
	if err != nil || ro.State != keypart.StateDrafted {
		t.Fatalf("draft: %v %+v", err, ro)
	}
	if err := b.ApproveSigned(w.ctx, r.ID, d, dr.Canon, ro.Signature); err != nil {
		t.Fatalf("the other Authority's ApproveSigned: %v", err)
	}
}

func partText(p *keypart.Part) string {
	var b bytes.Buffer
	keypart.WritePart(&b, p)
	return b.String()
}

// mapSource is a host's own passkey records (no registry): keys kept as
// crypto.PublicKey, counters host-side.
type mapSource struct {
	mu sync.Mutex
	ps map[string][]keypart.Passkey
}

func (m *mapSource) Passkeys(_ context.Context, sub string) ([]keypart.Passkey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]keypart.Passkey(nil), m.ps[sub]...), nil
}

func (m *mapSource) Used(_ context.Context, sub string, id []byte, n uint32, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.ps[sub] {
		p := &m.ps[sub][i]
		if bytes.Equal(p.CredentialID, id) {
			if p.SignCount != 0 && n <= p.SignCount {
				return keypart.ErrConflict
			}
			p.SignCount, p.LastUsed = n, at
			return nil
		}
	}
	return keypart.ErrNotFound
}

// B2 and B3: a host with its own passkeys (a PasskeySource of
// crypto.PublicKey records, no registry: register/remove answer 404), a
// Sub longer than 64 bytes (hashed user ID), and RP.Check mapping two
// origins, one an http *.localhost name, to their RP IDs; a tap from an
// origin of another RP ID is refused.
func TestAHostsOwnPasskeysAndRPCheck(t *testing.T) {
	ctx := context.Background()
	store := keypart.NewMemStore()
	pub, host, parts, _ := keypart.Deal(nil, [8]byte{})
	store.PutKey(ctx, keypart.HostKey{Public: pub, Part: host, Mode: keypart.ModeDeal, Active: true})
	src := &mapSource{ps: map[string][]keypart.Passkey{}}
	check := func(o string) (string, error) {
		switch o {
		case "http://box7.localhost:4000":
			return "box7.localhost", nil
		case "https://box7.example.net":
			return "box7.example.net", nil
		}
		return "", errors.New("not ours")
	}
	kp, err := keypart.New(keypart.Config{Keys: store, Wraps: store, Passkeys: src, RP: keypart.RP{Check: check, Name: "box7"}})
	if err != nil {
		t.Fatal(err)
	}
	sub := "device:" + strings.Repeat("ab", 40)
	if len(keypart.UserID(sub)) != sha256.Size {
		t.Fatal("a long Sub is not hashed")
	}
	who := keypart.Person{Sub: sub, Name: "Laptop", MayApprove: true, Origin: "http://box7.localhost:4000"}
	auth := keyparttest.New("box7.localhost", "http://box7.localhost:4000")
	id, key, _ := auth.NewCredential(keypart.UserID(sub))
	src.ps[sub] = []keypart.Passkey{{Name: "laptop", CredentialID: id, Key: (*ecdsa.PublicKey)(key)}}
	if _, err := kp.RegisterBegin(ctx, who, keypart.RegisterBeginIn{Name: "x"}); !errors.Is(err, keypart.ErrNotFound) {
		t.Fatalf("register with no registry: %v", err)
	}
	if st, _ := kp.Serve(ctx, who, "POST", "/passkeys/remove", []byte(`{"name":"laptop"}`)); st != 404 {
		t.Fatalf("remove with no registry: %d", st)
	}
	// Sign a draft: no Authority attached at all.
	canon := []byte(`{"key":"` + pub.KeyID() + `","v":2}`)
	out, err := kp.BeginDraft(ctx, who, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out.Assertion), `"rpId":"box7.localhost"`) {
		t.Fatalf("the options' RP ID: %s", out.Assertion)
	}
	dev := &keyparttest.Device{Auth: auth, Part: parts[0]}
	if ro, err := dev.Finish(keyparttest.Direct(ctx, kp, who), out); err != nil || ro.State != keypart.StateDrafted {
		t.Fatalf("a tap from the *.localhost origin: %v", err)
	}
	if src.ps[sub][0].LastUsed.IsZero() {
		t.Fatal("the tap was not recorded through Used")
	}
	// The same page asks, but the tap reports the other RP's origin.
	out, _ = kp.BeginDraft(ctx, who, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()})
	auth.Origin = "https://box7.example.net"
	if _, err := dev.Finish(keyparttest.Direct(ctx, kp, who), out); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("a tap from another RP's origin: %v", err)
	}
	who.Origin = "https://evil.example"
	if _, err := kp.BeginDraft(ctx, who, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("a page origin RP.Check refuses: %v", err)
	}
	who.Origin = ""
	if _, err := kp.BeginDraft(ctx, who, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()}); !errors.Is(err, keypart.ErrInvalid) {
		t.Fatalf("no origin with RP.Check: %v", err)
	}
}

// B4: Serve is the whole wire without HTTP: unknown path 404, wrong
// method 405 with an ErrorOut, no person 401, a store failure 500 with no
// store text (it goes to Notify).
type failingKeys struct{ keypart.KeyStore }

func (failingKeys) Keys(context.Context) ([]keypart.HostKey, error) {
	return nil, errors.New("open /var/lib/secret/keypart.json: permission denied")
}

func TestServeIsTheWireWithoutHTTP(t *testing.T) {
	var events []keypart.Event
	store := keypart.NewMemStore()
	kp, err := keypart.New(keypart.Config{Store: store, Keys: failingKeys{store}, RP: keypart.RP{ID: rpID, Origins: []string{origin}},
		Notify: func(e keypart.Event) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	who := keypart.Person{Sub: "alice"}
	for _, c := range []struct {
		method, path string
		who          keypart.Person
		status       int
		code         string
	}{
		{"GET", "/nope", who, 404, "not_found"},
		{"GET", "/begin", who, 405, "method"},
		{"POST", "/keys", who, 405, "method"},
		{"GET", "/keys", keypart.Person{}, 401, "unauthenticated"},
		{"GET", "/keys", who, 500, "internal"},
	} {
		st, out := kp.Serve(ctx, c.who, c.method, c.path, nil)
		e, ok := out.(keypart.ErrorOut)
		if st != c.status || !ok || e.Code != c.code {
			t.Fatalf("%s %s: %d %+v", c.method, c.path, st, out)
		}
		if st == 500 && strings.Contains(e.Error, "/var/lib") {
			t.Fatalf("a 500 echoed the store's error: %q", e.Error)
		}
	}
	if len(events) != 1 || events[0].Kind != keypart.EventInternal || !strings.Contains(events[0].Detail, "/var/lib") {
		t.Fatalf("the internal error did not reach Notify: %+v", events)
	}
	if st, _ := kp.Serve(ctx, who, "POST", "/begin", []byte(`{"request":"x","bogus":1}`)); st != 400 {
		t.Fatalf("an unknown field: %d", st)
	}
}

// An enrollment code is spent at register/finish: a registration that
// fails does not burn it, and a code that let one passkey in lets no
// second.
func TestAnEnrollmentCodeIsSpentAtFinish(t *testing.T) {
	s, c := keypart.NewMemStore(), &clock{time.Unix(1_800_000_000, 0)}
	kp := newKP(t, s, c)
	ctx := context.Background()
	dan := keypart.Person{Sub: "dan"}
	code, _ := kp.NewEnrollCode(ctx, "dan", time.Hour)
	a := keyparttest.New(rpID, origin)
	b, err := kp.RegisterBegin(ctx, dan, keypart.RegisterBeginIn{Name: "phone", Code: code})
	if err != nil {
		t.Fatal(err)
	}
	a.NoUV = true
	cred, _ := a.Register(b.Options)
	if _, err := kp.RegisterFinish(ctx, dan, keypart.RegisterFinishIn{Ceremony: b.Ceremony, Credential: cred}); err == nil {
		t.Fatal("a registration with no user verification was taken")
	}
	a.NoUV = false
	b, err = kp.RegisterBegin(ctx, dan, keypart.RegisterBeginIn{Name: "phone", Code: code})
	if err != nil {
		t.Fatalf("the code after a failed registration: %v", err)
	}
	cred, _ = a.Register(b.Options)
	if _, err := kp.RegisterFinish(ctx, dan, keypart.RegisterFinishIn{Ceremony: b.Ceremony, Credential: cred}); err != nil {
		t.Fatal(err)
	}
	if _, err := kp.RegisterBegin(ctx, dan, keypart.RegisterBeginIn{Name: "laptop", Code: code}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("the code twice: %v", err)
	}
}

// GET /keys names the host holding part 1 (Config.Host).
func TestKeysNameTheirHost(t *testing.T) {
	store := keypart.NewMemStore()
	pub, host, _, _ := keypart.Deal(nil, [8]byte{})
	store.PutKey(context.Background(), keypart.HostKey{Public: pub, Part: host, Mode: keypart.ModeDeal, Active: true})
	kp, _ := keypart.New(keypart.Config{Store: store, RP: keypart.RP{ID: rpID, Origins: []string{origin}}, Host: "primary"})
	st, out := kp.Serve(context.Background(), keypart.Person{Sub: "x"}, http.MethodGet, "/keys", nil)
	ks, _ := out.(keypart.KeysOut)
	if st != 200 || len(ks.Keys) != 1 || ks.Keys[0].Host != "primary" {
		t.Fatalf("%d %+v", st, out)
	}
}

// N1: a Begin's Ref (the caller's own record) is bound into the
// challenge: a tap made for ref A, the same ceremony with every other
// byte equal, does not verify for the ceremony begun with ref B; the
// device refuses an answer whose Ref was changed; the right tap reaches
// Approve with Approval.Ref. A Ref over MaxRef or with a control
// character is refused before trust is asked; a hash-like Ref is not
// mistaken for a secret.
func TestARefIsBoundIntoTheTap(t *testing.T) {
	var got []string
	w := newWorld(t, worldOpt{approve: func(_ context.Context, _ keypart.Person, a keypart.Approval) error {
		got = append(got, a.Ref)
		return nil
	}})
	r := w.askRun()
	const refA, refB = "proposal:aaaa", "proposal:bbbb"
	out, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Ref: refB})
	if err != nil {
		t.Fatal(err)
	}
	if out.Ref != refB {
		t.Fatalf("BeginOut.Ref %q", out.Ref)
	}
	forA := out
	forA.Ref = refA
	if bytes.Equal(keypart.Challenge(forA), keypart.Challenge(out)) {
		t.Fatal("the ref is not in the challenge")
	}
	// The tap signs ref A's challenge, everything else as the ceremony's.
	w.auth.Tamper = func(string) string { return base64URL(keypart.Challenge(forA)) }
	tap, _ := w.auth.Assert(out.Assertion)
	w.auth.Tamper = nil
	if _, err := w.kp.Unlock(w.ctx, w.alice, keypart.UnlockIn{Ceremony: out.Ceremony, Assertion: tap}); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("a tap for ref A on ref B's ceremony: %v", err)
	}
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Ref: refB})
	lied := out
	lied.Ref = refA // a host that shows the device another record
	if _, err := w.device(0, 2).Finish(w.direct(w.alice), lied); err == nil {
		t.Fatal("the device tapped for an answer whose ref was changed")
	}
	out, _ = w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Ref: refB})
	if ro, err := w.device(0, 2).Finish(w.direct(w.alice), out); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("the right tap: %v", err)
	}
	if len(got) != 1 || got[0] != refB {
		t.Fatalf("Approval.Ref: %q", got)
	}

	r2 := w.askRun()
	for name, ref := range map[string]string{
		"too long":  strings.Repeat("x", keypart.MaxRef+1),
		"a newline": "proposal:a\nforged: line",
		"a NUL":     "a\x00b",
		"not UTF-8": "\xff",
	} {
		if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID, Ref: ref}); !errors.Is(err, keypart.ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := w.kp.BeginDraft(w.ctx, w.alice, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: []byte(`{"key":"x"}`), KeyID: "x", Ref: ref}); !errors.Is(err, keypart.ErrInvalid) {
			t.Fatalf("draft, %s: %v", name, err)
		}
	}
	if w.get(r2.ID).GrantCanon != nil {
		t.Fatal("trust drafted for a refused ref")
	}
	hashy := "sha256:" + strings.Repeat("9f86d081884c7d65", 4) + "/" + strings.Repeat("Zm9vYmFy", 8)
	if _, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r2.ID, Ref: hashy}); err != nil {
		t.Fatalf("a hash-like ref: %v", err)
	}
}

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
