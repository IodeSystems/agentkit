package trust

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
)

// swapKeys is a Keys whose signing list the test changes while the
// Authority runs (an embedder's key that comes into being: a split).
type swapKeys struct {
	mu sync.Mutex
	x  securelink.Identity
	ks []SigningKey
}

func (k *swapKeys) X25519() securelink.Identity { return k.x }
func (k *swapKeys) Signing() []SigningKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]SigningKey(nil), k.ks...)
}
func (k *swapKeys) set(ks ...SigningKey) { k.mu.Lock(); k.ks = ks; k.mu.Unlock() }

// ReloadKeys makes a key added to Keys.Signing() the Authority's (Draft
// names it, ApproveSigned verifies it, Pins lists it) with no rebuild; a
// list checkKeys refuses changes nothing; with no reload the Authority
// keeps the keys it was built with.
func TestReloadKeysTakesANewExternalKeyWithoutARebuild(t *testing.T) {
	w := newWorld(t)
	sk := &swapKeys{x: w.keys.x}
	sk.set(w.keys.Signing()...)
	h := w.a.Hooks()
	h.Keys = sk
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	ext := SigningKey{Signer: ExternalSigner(dev.Public().(ed25519.PublicKey)), Scope: KindScope(ScopeRun)}
	sk.set(append(w.keys.Signing(), ext)...)
	r := w.askRun(t)
	d := Decision{Verdict: Approve, By: "carl", Fresh: true, Key: KeyID(dev.Public().(ed25519.PublicKey))}
	if _, err := w.a.Draft(t.Context(), r.ID, d); !errors.Is(err, ErrNoKey) {
		t.Fatalf("before ReloadKeys the new key is unknown: %v", err)
	}
	if err := w.a.ReloadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(w.a.Pins()) != 3 {
		t.Fatalf("pins after reload: %d", len(w.a.Pins()))
	}
	dr, err := w.a.Draft(t.Context(), r.ID, d)
	if err != nil || dr.Key != d.Key {
		t.Fatalf("draft with the reloaded key: %+v %v", dr, err)
	}
	if err := w.a.ApproveSigned(t.Context(), r.ID, d, dr.Canon, devSign(dev, DomainGrant, dr.Canon)); err != nil {
		t.Fatal(err)
	}
	sk.set()
	if err := w.a.ReloadKeys(context.Background()); err == nil {
		t.Fatal("an empty list was taken")
	}
	if len(w.a.Pins()) != 3 {
		t.Fatal("a refused reload changed the keys")
	}
}
