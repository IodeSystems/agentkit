package keypart_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// A host that registered its passkeys its own way, with its own WebAuthn
// user IDs (one per credential: a device key, say), sets Passkey.UserID:
// a tap whose userHandle is that credential's verifies, a person may mix
// such credentials with keypart's default (UserID(sub)), and a userHandle
// that is not the tapped credential's own is refused. The handle never
// picks the person: the credential must be one of Passkeys(sub).
func TestAHostsOwnUserHandlesVerify(t *testing.T) {
	ctx := context.Background()
	store := keypart.NewMemStore()
	pub, host, parts, _ := keypart.Deal(nil, [8]byte{})
	store.PutKey(ctx, keypart.HostKey{Public: pub, Part: host, Mode: keypart.ModeDeal, Active: true})
	src := &mapSource{ps: map[string][]keypart.Passkey{}}
	kp, err := keypart.New(keypart.Config{Keys: store, Wraps: store, Passkeys: src, RP: keypart.RP{ID: rpID, Origins: []string{origin}}})
	if err != nil {
		t.Fatal(err)
	}
	who := keypart.Person{Sub: "laptop-7", Name: "Laptop", MayApprove: true}
	devKey, _, _ := ed25519.GenerateKey(rand.Reader) // the host's own user ID: the device's key
	foreign := keyparttest.New(rpID, origin)
	id1, k1, _ := foreign.NewCredential(devKey)
	plain := keyparttest.New(rpID, origin)
	id2, k2, _ := plain.NewCredential(keypart.UserID(who.Sub))
	src.ps[who.Sub] = []keypart.Passkey{
		{Name: "device", CredentialID: id1, Key: (*ecdsa.PublicKey)(k1), UserID: devKey},
		{Name: "phone", CredentialID: id2, Key: (*ecdsa.PublicKey)(k2)},
	}
	canon := []byte(`{"key":"` + pub.KeyID() + `","v":2}`)
	begin := func() keypart.BeginOut {
		out, err := kp.BeginDraft(ctx, who, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, a := range []*keyparttest.Authenticator{foreign, plain} {
		dev := &keyparttest.Device{Auth: a, Part: parts[0]}
		if ro, err := dev.Finish(keyparttest.Direct(ctx, kp, who), begin()); err != nil || ro.State != keypart.StateDrafted {
			t.Fatalf("a tap with the credential's own handle: %v", err)
		}
	}
	for name, h := range map[string][]byte{
		"the default handle on a foreign-handle credential": keypart.UserID(who.Sub),
		"another handle":                []byte("someone-else"),
		"the other credential's handle": devKey,
	} {
		a := foreign
		if name == "the other credential's handle" {
			a = plain
		}
		a.Handle = h
		dev := &keyparttest.Device{Auth: a, Part: parts[0]}
		_, err := dev.Finish(keyparttest.Direct(ctx, kp, who), begin())
		a.Handle = nil
		if !errors.Is(err, keypart.ErrUnauthorized) || !strings.Contains(err.Error(), "User handle") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Another person holding the same handle is not this person.
	src.ps["other"] = nil
	other := keypart.Person{Sub: "other", MayApprove: true}
	if _, err := kp.BeginDraft(ctx, other, keypart.DraftBeginIn{Domain: trust.DomainKeys, Canon: canon, KeyID: pub.KeyID()}); !errors.Is(err, keypart.ErrConflict) {
		t.Fatalf("a person with no passkey: %v", err)
	}
}

// An Event's JSON form is the one a host stores verbatim: snake_case,
// empty fields left out.
func TestEventJSONIsStable(t *testing.T) {
	at := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		e    keypart.Event
		want string
	}{
		{keypart.Event{Kind: keypart.EventReloadFailed, At: at, Detail: "why"},
			`{"kind":"key.reload_failed","at":"2026-12-16T12:00:00Z","detail":"why"}`},
		{keypart.Event{Kind: keypart.EventApproved, At: at, Ceremony: "c1", Sub: "alice", Name: "Alice", KeyID: "ed25519:00", Request: "r1", Detail: "run"},
			`{"kind":"request.approved","at":"2026-12-16T12:00:00Z","ceremony":"c1","sub":"alice","name":"Alice","key_id":"ed25519:00","request":"r1","detail":"run"}`},
	} {
		b, _ := json.Marshal(c.e)
		if string(b) != c.want {
			t.Fatalf("got  %s\nwant %s", b, c.want)
		}
		var back keypart.Event
		if err := json.Unmarshal(b, &back); err != nil || back != c.e {
			t.Fatalf("round trip: %+v %v", back, err)
		}
	}
}

// mutKeys is a host's own key list, which it changes while running.
type mutKeys struct {
	mu   sync.Mutex
	x    securelink.Identity
	list []trust.SigningKey
}

func (m *mutKeys) X25519() securelink.Identity { return m.x }
func (m *mutKeys) Signing() []trust.SigningKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]trust.SigningKey(nil), m.list...)
}
func (m *mutKeys) set(l ...trust.SigningKey) { m.mu.Lock(); m.list = l; m.mu.Unlock() }

// Reload is the host's call after changing its keys: before Attach it is
// ErrNotAttached; a list trust takes is taken (the new key signs, no
// rebuild); a list trust refuses is returned AND reported through Notify
// as key.reload_failed, the event keypart emits after a proof, and the
// Authority keeps its last list.
func TestReloadIsTheHostsCallAfterChangingKeys(t *testing.T) {
	ctx := context.Background()
	var events []keypart.Event
	store := keypart.NewMemStore()
	kp, err := keypart.New(keypart.Config{Store: store, RP: keypart.RP{ID: rpID, Origins: []string{origin}},
		Notify: func(e keypart.Event) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kp.Reload(ctx); !errors.Is(err, keypart.ErrNotAttached) {
		t.Fatalf("before Attach: %v", err)
	}
	x, _ := securelink.GenerateKeypair()
	mk := &mutKeys{x: x, list: []trust.SigningKey{base()}}
	a, err := trust.NewAuthority(trust.Hooks{Keys: kp.Keys(mk, nil), Hosts: trust.NewMemHosts(), Store: trust.NewMemStore(),
		Policy: &trust.PolicyFile{}, Approver: nopApprover{}, Secrets: nopSecrets{}, Runner: nopRunner{}, Audit: nopAudit{}})
	if err != nil {
		t.Fatal(err)
	}
	kp.Attach(a)
	_, runKey, _ := ed25519.GenerateKey(rand.Reader)
	added := trust.SigningKey{Signer: runKey, Scope: trust.KindScope(trust.ScopeRun)}
	mk.set(base(), added)
	if err := kp.Reload(ctx); err != nil || len(events) != 0 {
		t.Fatalf("a list trust takes: %v %+v", err, events)
	}
	if !pinned(a, runKey.Public().(ed25519.PublicKey)) {
		t.Fatal("the reloaded key is not pinned")
	}
	mk.set(base(), added, added) // a key listed twice: refused
	err = kp.Reload(ctx)
	if err == nil || len(events) != 1 || events[0].Kind != keypart.EventReloadFailed || events[0].Detail != err.Error() || events[0].Sub != "" {
		t.Fatalf("a list trust refuses: %v %+v", err, events)
	}
	if !pinned(a, runKey.Public().(ed25519.PublicKey)) {
		t.Fatal("a refused reload changed the Authority's keys")
	}
}

func pinned(a *trust.Authority, pub ed25519.PublicKey) bool {
	for _, p := range a.Pins() {
		if bytes.Equal(p.Pub, pub) {
			return true
		}
	}
	return false
}
