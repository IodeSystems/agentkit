package trustisolation

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// With Options.Keys, the grant check uses the ring's pins at each use: a
// key list the host accepts applies to the live Integration at once.
func TestAKeyListTheRingAcceptsAppliesToTheNextGrantCheck(t *testing.T) {
	w := newWorld(t)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	devPub := dev.Public().(ed25519.PublicKey)
	ring, err := trust.NewKeyRing(trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(w.t, Options{Pins: w.pins(), Keys: ring}); err == nil {
		t.Fatal("both Pins and Keys")
	}
	// The grant is asked under the static pins, then judged by the ring's.
	in, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, in, cfg, "box-1")
	in2, err := New(w.t, Options{Keys: ring})
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := &isolation.LocalHostConfig{}
	if err := in2.Apply(cfg2); err != nil {
		t.Fatal(err)
	}
	if ok, _ := honoured(t, in2, testInstance+"/box-1", l); ok {
		t.Fatal("honoured by a key the ring does not pin")
	}
	canon, sig, err := trust.SignKeyList(dev, trust.NewKeyList(1, trust.Pins{{Pub: devPub, Scope: trust.KindScope(trust.ScopeKeys)},
		{Pub: w.key, Scope: trust.VaultSigningScope}}, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Accept(trust.SignedKeyList{List: canon, Signature: sig}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, why := honoured(t, in2, testInstance+"/box-1", l); !ok {
		t.Fatalf("not honoured once the ring pins the key: %s", why)
	}
}
