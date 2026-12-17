// Package keyparttest is test scaffolding for host apps that wire
// keypart: a software WebAuthn authenticator (Authenticator, ECDSA P-256
// with "none" attestation, from crypto/ecdsa: scaffolding, not crypto
// keypart relies on) and a Go device (Device) that runs the client's half
// of a ceremony exactly as the wire describes it (keypart's doc,
// docs/trust.md "Integrating keypart in your app"). A host's own tests
// can then do a whole approval through its mounted handler or the Go
// methods with no browser.
//
// Never use it outside tests: its credentials live in memory, and it
// taps whatever it is asked to.
package keyparttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator is a software passkey authenticator for one RP. Its
// knobs make it misbehave, for the refusal tests a host should have.
type Authenticator struct {
	RPID   string
	Origin string // the origin it reports in clientDataJSON
	// NoUV makes taps report user presence without user verification.
	NoUV bool
	// Rewind makes the next tap report a counter below the last one (a
	// cloned authenticator).
	Rewind bool
	// Tamper, set, rewrites clientDataJSON's challenge before signing
	// (a tap for other bytes than the host asked for).
	Tamper func(challenge string) string
	// SendPRF makes Assert put PRF results in clientExtensionResults, as a
	// client that forgot to strip them would (keypart refuses that).
	SendPRF bool
	// Handle, set, is the userHandle Assert sends instead of the
	// credential's own (an authenticator naming another user).
	Handle []byte

	creds []*cred
	last  *cred
}

type cred struct {
	id     []byte
	key    *ecdsa.PrivateKey
	user   []byte
	count  uint32
	prfKey []byte
}

// New is an authenticator for rpID, reporting origin.
func New(rpID, origin string) *Authenticator { return &Authenticator{RPID: rpID, Origin: origin} }

var b64 = base64.RawURLEncoding

func (a *Authenticator) clientData(typ, challenge string) []byte {
	if a.Tamper != nil {
		challenge = a.Tamper(challenge)
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

func (a *Authenticator) authData(c *cred, attested []byte) []byte {
	h := sha256.Sum256([]byte(a.RPID))
	flags := byte(0x01) // UP
	if !a.NoUV {
		flags |= 0x04 // UV
	}
	if attested != nil {
		flags |= 0x40 // AT
	}
	c.count++
	n := c.count
	if a.Rewind && c.count > 1 {
		n = c.count - 2
		a.Rewind = false
	}
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, n)
	return append(out, attested...)
}

// Register answers RegisterBeginOut.Options (a CredentialCreation) with
// a new credential, as PublicKeyCredential JSON.
func (a *Authenticator) Register(options json.RawMessage) (json.RawMessage, error) {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	c := &cred{id: make([]byte, 16), key: k, prfKey: make([]byte, 32)}
	rand.Read(c.id)
	rand.Read(c.prfKey)
	c.user, _ = b64.DecodeString(o.PublicKey.User.ID)
	pk, _ := k.PublicKey.ECDH()
	raw := pk.Bytes() // 0x04 || X || Y
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: raw[1:33], -3: raw[33:65]})
	if err != nil {
		return nil, err
	}
	att := make([]byte, 16) // AAGUID: zero
	att = binary.BigEndian.AppendUint16(att, uint16(len(c.id)))
	att = append(append(att, c.id...), cose...)
	ad := a.authData(c, att)
	obj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		return nil, err
	}
	a.creds = append(a.creds, c)
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(c.id), "rawId": b64.EncodeToString(c.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", o.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(obj),
		},
		"clientExtensionResults": map[string]any{"prf": map[string]any{"enabled": true}},
	})
}

// Assert answers BeginOut.Assertion (a CredentialAssertion) with a tap
// of the first allowed credential it holds, as PublicKeyCredential JSON
// with no extension results (a client strips the PRF output).
func (a *Authenticator) Assert(options json.RawMessage) (json.RawMessage, error) {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			Allow     []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	var c *cred
	for _, x := range a.creds {
		for _, al := range o.PublicKey.Allow {
			if al.ID == b64.EncodeToString(x.id) {
				c = x
			}
		}
	}
	if c == nil {
		return nil, errors.New("keyparttest: no allowed credential here")
	}
	a.last = c
	cd := a.clientData("webauthn.get", o.PublicKey.Challenge)
	ad := a.authData(c, nil)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	if err != nil {
		return nil, err
	}
	handle := c.user
	if a.Handle != nil {
		handle = a.Handle
	}
	resp := map[string]any{
		"id": b64.EncodeToString(c.id), "rawId": b64.EncodeToString(c.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(handle),
		},
	}
	if a.SendPRF {
		prf, _ := a.PRF([]byte("any salt"))
		resp["clientExtensionResults"] = map[string]any{"prf": map[string]any{"results": map[string]any{"first": b64.EncodeToString(prf)}}}
	}
	return json.Marshal(resp)
}

// NewCredential makes a credential for the WebAuthn user ID userID
// (keypart.UserID(sub)) without a registration ceremony, for a host
// whose passkeys are registered its own way (a PasskeySource with no
// PasskeyRegistry): it returns the credential ID and public key the
// host's records would hold.
func (a *Authenticator) NewCredential(userID []byte) ([]byte, *ecdsa.PublicKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	c := &cred{id: make([]byte, 16), key: k, user: append([]byte(nil), userID...), prfKey: make([]byte, 32)}
	rand.Read(c.id)
	rand.Read(c.prfKey)
	a.creds = append(a.creds, c)
	return append([]byte(nil), c.id...), &k.PublicKey, nil
}

// PRF is the PRF output the last tapped credential gives for salt (what
// a real authenticator's hmac-secret returns to the client, never sent).
func (a *Authenticator) PRF(salt []byte) ([]byte, error) {
	if a.last == nil {
		return nil, errors.New("keyparttest: no tap yet")
	}
	m := hmac.New(sha256.New, a.last.prfKey)
	m.Write(salt)
	return m.Sum(nil), nil
}

// CredentialID is the last tapped credential's id, base64url (what a
// device record's cred is).
func (a *Authenticator) CredentialID() string {
	if a.last == nil {
		return ""
	}
	return b64.EncodeToString(a.last.id)
}
