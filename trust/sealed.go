package trust

// Sealed run secrets: a run's secret value that the Authority holds only
// as a box sealed to the target host's securelink link key, never in
// plaintext. The person's approval page (the embedder's, in JavaScript)
// encrypts each value to each consumer host's X25519 link public key; the
// Authority stores and forwards the box (RunClaim.Sealed), and only trust
// exec on that host, holding the link key, opens it. A trust whose store
// leaks, or whose operator reads it, leaks boxes, not values.
//
// # The format (the contract with the embedder's page)
//
// The suite is "hpke-x25519-sha256-aes256gcm-v1": RFC 9180 HPKE in base
// mode (mode_base, no PSK, no sender key) with
//
//	KEM  DHKEM(X25519, HKDF-SHA256)  0x0020
//	KDF  HKDF-SHA256                 0x0001
//	AEAD AES-256-GCM                 0x0002
//
// one single-shot Seal (the context's first and only message, sequence 0).
// The recipient key is the host's link public key, the 32 bytes HostRecord.Pub
// holds. HPKE's info and the AEAD's aad are the SAME bytes:
//
//	"trust-run-secret-v1" 0x00
//	u16be(len(key_id))  key_id     securelink.KeyID(host pub): "key:" + 64 hex
//	u16be(len(name))    name       the secret's name, as the grant names it
//	u16be(len(version)) version    opaque, 0..64 bytes, may be empty
//
// so a box is bound to its host's key, its name and its version: a box
// relabelled as another secret, or given another version, does not open.
// Each field is length-prefixed so no two (key, name, version) triples
// encode alike.
//
// On the wire (JSON) a box is
//
//	{"suite": "hpke-x25519-sha256-aes256gcm-v1", "key_id": "key:…",
//	 "version": "2026-12-31", "enc": "<base64 std, 32 bytes>",
//	 "ct": "<base64 std, len(value)+16 bytes>"}
//
// enc is HPKE's encapsulated key (the ephemeral X25519 public key); ct is
// the AEAD output, tag last. testdata/sealed-vectors.json holds fixed boxes
// and refusals (TestSealedVectorsOpenAndRefuse): a second implementation
// matches those.
//
// What the AEAD proves is which (host, name, version) a box was made for,
// NOT that it is the newest: a trust can still hand out an OLD box, so a
// rotation must retire the old value at its source; LiftResult.SecretVersions
// reports which version a run used (docs/trust.md "Sealed run secrets").

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/iodesystems/agentkit/securelink"
)

// SealedSuite is the one suite a SealedSecret may name.
const SealedSuite = "hpke-x25519-sha256-aes256gcm-v1"

// sealedInfoLabel starts every box's info (and aad).
const sealedInfoLabel = "trust-run-secret-v1"

// MaxSealedVersion caps SealedSecret.Version: it is a label, recorded in
// the run's report and audit, not a document.
const MaxSealedVersion = 64

// SealedSecret is one run secret's value sealed to one host's link key.
type SealedSecret struct {
	Suite string `json:"suite"`
	// KeyID is securelink.KeyID of the host link public key it is sealed to.
	KeyID string `json:"key_id"`
	// Version is opaque (a date, a counter, a hash: the sealer's), at most
	// MaxSealedVersion bytes, and authenticated: it is in the info.
	Version string `json:"version"`
	Enc     string `json:"enc"` // base64 std: HPKE's encapsulated key
	CT      string `json:"ct"`  // base64 std: the AEAD ciphertext and tag
}

var (
	// ErrSealedOtherKey: the box is sealed to another key than the one
	// opening it (both ids are in the message).
	ErrSealedOtherKey = errors.New("trust: the secret is sealed to another key")
	// ErrSealedOpen: the box is malformed or does not open (a wrong key, a
	// relabelled name or version, a cut or altered ciphertext).
	ErrSealedOpen = errors.New("trust: the sealed secret does not open")
	// ErrSecretNotSealed is a SealedSecretStore's answer when it holds no
	// box of this secret for this host: ClaimRun falls back to the
	// plaintext SecretStore.Get, as with no SealedSecretStore at all.
	ErrSecretNotSealed = errors.New("trust: the secret is not sealed for this host")
)

// SealedSecretStore is optional on Hooks.Secrets (found by a type
// assertion), and used for RUNS only: a run secret's box for the host that
// claims the run (who is that host). It answers ErrSecretNotSealed when it
// has no box for this host (ClaimRun then calls Get), a *SealedToOldKeyError
// when its box was sealed to a key this host no longer has (only the store
// knows which key a box was sealed to), and any other error fails the claim.
type SealedSecretStore interface {
	GetSealed(ctx context.Context, name string, who Requester) (SealedSecret, error)
}

// SealedToOldKeyError is a SealedSecretStore's answer for a box sealed to
// the host's previous link key (the host's key was replaced since). It is
// NOT ErrSecretNotSealed: falling back to plaintext would quietly undo the
// point of sealing, so the claim fails, and the message says what to do.
type SealedToOldKeyError struct {
	Name     string
	OldKeyID string
	KeyID    string
}

func (e *SealedToOldKeyError) Error() string {
	return fmt.Sprintf("secret %s is sealed to this host's old key %s; reseal it to %s", e.Name, e.OldKeyID, e.KeyID)
}

// sealedInfo is the info (and aad) of a box for keyID, name, version.
func sealedInfo(keyID, name, version string) ([]byte, error) {
	b := append([]byte(sealedInfoLabel), 0)
	for _, f := range []string{keyID, name, version} {
		if len(f) > 0xffff {
			return nil, fmt.Errorf("%w: a field over 65535 bytes", ErrInvalid)
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	return b, nil
}

func sealedSuite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.AES256GCM() }

// SealSecret seals value as secret name, version to the host whose link
// public key is hostPub. Go's half of the format: the page's is its own,
// and the vectors hold them to one another.
func SealSecret(hostPub [32]byte, name, version string, value []byte) (SealedSecret, error) {
	if len(version) > MaxSealedVersion {
		return SealedSecret{}, fmt.Errorf("%w: a sealed secret's version is at most %d bytes", ErrInvalid, MaxSealedVersion)
	}
	keyID := securelink.KeyID(hostPub[:])
	info, err := sealedInfo(keyID, name, version)
	if err != nil {
		return SealedSecret{}, err
	}
	pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(hostPub[:])
	if err != nil {
		return SealedSecret{}, fmt.Errorf("%w: the host key: %v", ErrInvalid, err)
	}
	kdf, aead := sealedSuite()
	enc, s, err := hpke.NewSender(pk, kdf, aead, info)
	if err != nil {
		return SealedSecret{}, err
	}
	ct, err := s.Seal(info, value)
	if err != nil {
		return SealedSecret{}, err
	}
	return SealedSecret{Suite: SealedSuite, KeyID: keyID, Version: version,
		Enc: base64.StdEncoding.EncodeToString(enc), CT: base64.StdEncoding.EncodeToString(ct)}, nil
}

// check is what can be refused about s without a key: the suite, the
// version's size, and the shapes of enc and ct. The Authority runs it on a
// store's box before it hands it out, so a malformed box fails the claim
// at trust, with a message, rather than at the host.
func (s SealedSecret) check() (enc, ct []byte, err error) {
	if s.Suite != SealedSuite {
		return nil, nil, fmt.Errorf("%w: suite %q (this build knows %s)", ErrSealedOpen, s.Suite, SealedSuite)
	}
	if len(s.Version) > MaxSealedVersion {
		return nil, nil, fmt.Errorf("%w: a version over %d bytes", ErrSealedOpen, MaxSealedVersion)
	}
	if enc, err = base64.StdEncoding.DecodeString(s.Enc); err != nil || len(enc) != 32 {
		return nil, nil, fmt.Errorf("%w: enc is not base64 of 32 bytes", ErrSealedOpen)
	}
	if ct, err = base64.StdEncoding.DecodeString(s.CT); err != nil || len(ct) < 16 {
		return nil, nil, fmt.Errorf("%w: ct is not base64 of at least 16 bytes", ErrSealedOpen)
	}
	return enc, ct, nil
}

// OpenSecret opens s, sealed as secret name, with the host's link key id.
// The key is an Identity, so it may stay in a vault: HPKE needs only DH.
func OpenSecret(id securelink.Identity, name string, s SealedSecret) ([]byte, error) {
	enc, ct, err := s.check()
	if err != nil {
		return nil, err
	}
	pub := id.PublicKey()
	if mine := securelink.KeyID(pub[:]); s.KeyID != mine {
		return nil, fmt.Errorf("%w: secret %s is sealed to %s; this host's key is %s", ErrSealedOtherKey, name, s.KeyID, mine)
	}
	info, err := sealedInfo(s.KeyID, name, s.Version)
	if err != nil {
		return nil, err
	}
	kx, err := newIdentityExchanger(id)
	if err != nil {
		return nil, err
	}
	sk, err := hpke.NewDHKEMPrivateKey(kx)
	if err != nil {
		return nil, err
	}
	kdf, aead := sealedSuite()
	r, err := hpke.NewRecipient(enc, sk, kdf, aead, info)
	if err != nil {
		return nil, fmt.Errorf("%w: secret %s: %v", ErrSealedOpen, name, err)
	}
	v, err := r.Open(info, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: secret %s (a wrong key, a relabelled name or version, or an altered box)", ErrSealedOpen, name)
	}
	return v, nil
}

// identityExchanger is an ecdh.KeyExchanger over a securelink.Identity:
// the private half never leaves wherever the Identity keeps it (a vault,
// an agent), since HPKE's decapsulation needs only DH with enc.
type identityExchanger struct {
	id  securelink.Identity
	pub *ecdh.PublicKey
}

func newIdentityExchanger(id securelink.Identity) (identityExchanger, error) {
	p := id.PublicKey()
	pub, err := ecdh.X25519().NewPublicKey(p[:])
	if err != nil {
		return identityExchanger{}, err
	}
	return identityExchanger{id: id, pub: pub}, nil
}

func (k identityExchanger) Curve() ecdh.Curve          { return ecdh.X25519() }
func (k identityExchanger) PublicKey() *ecdh.PublicKey { return k.pub }

func (k identityExchanger) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	if peer.Curve() != ecdh.X25519() {
		return nil, errors.New("trust: not an X25519 key")
	}
	var p [32]byte
	copy(p[:], peer.Bytes())
	s, err := k.id.DH(p) // refuses an all-zero result (Identity's contract)
	if err != nil {
		return nil, err
	}
	return s[:], nil
}
