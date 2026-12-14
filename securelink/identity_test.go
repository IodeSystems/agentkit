package securelink

import (
	"context"
	"errors"
	"regexp"
	"testing"
)

// heldKey is an Identity whose private half is not reachable from the
// handshake: what a vault or an agent hands securelink.
type heldKey struct{ k Keypair }

func (h heldKey) PublicKey() [32]byte             { return h.k.PublicKey() }
func (h heldKey) DH(p [32]byte) ([32]byte, error) { return h.k.DH(p) }

// zeroKey is a broken Identity: its DH returns all zeros, as a careless
// implementation over a low-order point would.
type zeroKey struct{ k Keypair }

func (z zeroKey) PublicKey() [32]byte           { return z.k.PublicKey() }
func (z zeroKey) DH([32]byte) ([32]byte, error) { return [32]byte{}, nil }

func handshakeWith(t *testing.T, client, server Identity) (cerr, serr error) {
	t.Helper()
	a, b, cut := dropPair()
	defer cut()
	done := make(chan error, 1)
	go func() {
		_, _, err := Respond(context.Background(), b, RespConfig{Prologue: "p", Static: server, Verify: allowAll})
		done <- err
	}()
	sp := server.PublicKey()
	_, _, cerr = Initiate(context.Background(), a, InitConfig{Prologue: "p", Static: client, PeerStatic: sp[:]})
	return cerr, <-done
}

func TestAKeyHeldBehindIdentityCompletesTheHandshakeWithoutExposingItsPrivateHalf(t *testing.T) {
	c, s := mustKey(t), mustKey(t)
	if cerr, serr := handshakeWith(t, heldKey{c}, heldKey{s}); cerr != nil || serr != nil {
		t.Fatal(cerr, serr)
	}
}

func TestAnIdentityWhoseDHIsAllZeroIsRefusedNotTrusted(t *testing.T) {
	c, s := mustKey(t), mustKey(t)
	cerr, _ := handshakeWith(t, zeroKey{c}, s)
	if !errors.Is(cerr, ErrZeroDH) {
		t.Fatalf("initiator with an all-zero DH: %v, want ErrZeroDH", cerr)
	}
	_, serr := handshakeWith(t, c, zeroKey{s})
	if !errors.Is(serr, ErrZeroDH) {
		t.Fatalf("responder with an all-zero DH: %v, want ErrZeroDH", serr)
	}
}

func TestALowOrderPeerKeyIsRefusedByDH(t *testing.T) {
	k := mustKey(t)
	if _, err := k.DH([32]byte{}); err == nil {
		t.Fatal("X25519 with the zero point gave a key")
	}
	if _, err := checkDH(make([]byte, 32)); !errors.Is(err, ErrZeroDH) {
		t.Fatal(err)
	}
}

func TestFingerprintIsDunsFormatAndDiffersPerKey(t *testing.T) {
	a, b := mustKey(t), mustKey(t)
	re := regexp.MustCompile(`^[0-9a-f]{4}(:[0-9a-f]{4}){7}$`)
	if !re.MatchString(a.Fingerprint()) || a.Fingerprint() == b.Fingerprint() {
		t.Fatal(a.Fingerprint(), b.Fingerprint())
	}
	// dundpeer.Fingerprint of 32 zero bytes (sha256 = 66687aad...).
	if got := Fingerprint(make([]byte, 32)); got != "6668:7aad:f862:bd77:6c8f:c18b:8e9f:8e20" {
		t.Fatal(got)
	}
}

func TestDeriveKeyAgreesOnBothSidesAndBindsInfo(t *testing.T) {
	a, b := mustKey(t), mustKey(t)
	k1, err := a.DeriveKey(b.PublicKey(), []byte("salt"), []byte("info"), 32)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := b.DeriveKey(a.PublicKey(), []byte("salt"), []byte("info"), 32)
	k3, _ := b.DeriveKey(a.PublicKey(), []byte("salt"), []byte("other"), 32)
	if string(k1) != string(k2) || string(k1) == string(k3) {
		t.Fatal("DeriveKey")
	}
}
