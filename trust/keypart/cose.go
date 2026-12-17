package keypart

// coseKey: a passkey's public key as a COSE_Key (RFC 9053), for a
// PasskeySource that keeps it as a crypto.PublicKey (Passkey.Key).
// go-webauthn verifies taps against COSE bytes, so a source that stored
// only the curve point does not have to encode COSE itself.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

func coseKey(k any) ([]byte, error) {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		var crv, alg int
		switch k.Curve {
		case elliptic.P256():
			crv, alg = 1, -7
		case elliptic.P384():
			crv, alg = 2, -35
		case elliptic.P521():
			crv, alg = 3, -36
		default:
			return nil, invalid("a passkey's ECDSA key on curve %s: P-256, P-384 or P-521", k.Curve.Params().Name)
		}
		e, err := k.ECDH()
		if err != nil {
			return nil, invalid("a passkey's ECDSA key: %v", err)
		}
		raw := e.Bytes() // 0x04 ‖ X ‖ Y, each the curve's size
		n := (len(raw) - 1) / 2
		return cbor.Marshal(map[int]any{1: 2, 3: alg, -1: crv, -2: raw[1 : 1+n], -3: raw[1+n:]})
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, invalid("a passkey's Ed25519 key of %d bytes", len(k))
		}
		return cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(k)})
	case *rsa.PublicKey:
		return cbor.Marshal(map[int]any{1: 3, 3: -257, -1: k.N.Bytes(), -2: big.NewInt(int64(k.E)).Bytes()})
	case nil:
		return nil, invalid("a passkey with no public key (Passkey.PublicKey or Passkey.Key)")
	}
	return nil, invalid("a passkey's public key of type %T: *ecdsa.PublicKey, ed25519.PublicKey or *rsa.PublicKey", k)
}
