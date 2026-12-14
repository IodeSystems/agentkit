package trust

// Profile grants: what an approved GrantAsk is signed as, so a host that
// carries the approval as a profile layer (isolation's SourceGrant) can
// check, at every resolution, that trust's key approved exactly this delta
// for exactly this box until exactly then. Without a signature the grant
// layer would be the host's own word about a person's decision, and any
// code that can append a layer could write one.
//
// It is the third thing trust's key signs, under its own domain
// (DomainProfile), so a profile grant's signature is never a run grant's
// (DomainGrant: `trust exec` would run it) or a permit's (DomainPermit: a
// service would honour it), and neither of those is ever a profile grant.
// The encoding is a permit's: the fields in ProfileGrantBody's order, no
// spaces, no HTML escaping, nil lists as []; the signed form is
// base64url(canon) "." base64url(sig), unpadded. A parser re-encodes what
// it read and refuses bytes that differ.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProfileGrantBody is a signed profile grant's content. Field order is the
// canonical order.
type ProfileGrantBody struct {
	V    int    `json:"v"`
	Kind string `json:"kind"` // "profile"
	// Key is the signing key's KeyID (v2): the pin the verifier checks
	// the signature and the scope by.
	Key string `json:"key"`
	// ID is the grant request's id: the grant's name in a layer.
	ID string `json:"id"`
	// Host is the requester the grant was asked by and signed for
	// (Requester.ID: a host's securelink key id), so one trust key's
	// grants for several hosts never read as one another's.
	Host string `json:"host"`
	// Box is the box the ask named (Context.Box): the grant's scope. A
	// verifier refuses a grant for another box, and one with no box. A box
	// id must be unique for the grant's life, not only while the box runs:
	// isolation names a box "<host instance>/<id>", since ids restart in
	// every instance of a host.
	Box string `json:"box"`
	// For is the asker's statement of who it is for (Context.For).
	For string `json:"for"`
	// Changes is what was approved: every asked dimension but ttl, each
	// with its Approved (narrowed, maybe).
	Changes   []Change `json:"changes"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
}

// Canonical is the grant's one encoding.
func (b ProfileGrantBody) Canonical() []byte {
	if b.Changes == nil {
		b.Changes = []Change{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b); err != nil {
		panic(err) // strings and ints only
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// SignProfileGrant signs b with s (Ed25519 via crypto.Signer, over
// DomainProfile‖canon) and returns the signed form. b.Key is set to s's
// KeyID.
func SignProfileGrant(s crypto.Signer, b ProfileGrantBody) (string, error) {
	if pub, ok := s.Public().(ed25519.PublicKey); ok {
		b.Key = KeyID(pub)
	}
	canon := b.Canonical()
	sig, err := s.Sign(rand.Reader, append([]byte(DomainProfile), canon...), crypto.Hash(0))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// ParseProfileGrant checks a signed profile grant's signature by the pin
// its key names (ErrNotPinned), that its body is canonical and well formed
// and within that pin's scope (ErrOutOfScope: a dimension the pin does not
// let the key loosen, a window over max_ttl), and returns it with its
// expiry. It checks nothing about the box or the time (the verifier does).
func ParseProfileGrant(pins Pins, signed string) (ProfileGrantBody, time.Time, error) {
	var b ProfileGrantBody
	c64, s64, ok := strings.Cut(signed, ".")
	if !ok {
		return b, time.Time{}, errors.New("the profile grant is not canon.sig")
	}
	canon, err1 := base64.RawURLEncoding.DecodeString(c64)
	sig, err2 := base64.RawURLEncoding.DecodeString(s64)
	if err1 != nil || err2 != nil {
		return b, time.Time{}, errors.New("the profile grant is not base64url")
	}
	pin, err := pins.verify(ScopeProfile, canon, sig)
	if err != nil {
		return b, time.Time{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, time.Time{}, fmt.Errorf("the profile grant: %w", err)
	}
	if dec.More() || !bytes.Equal(b.Canonical(), canon) {
		return b, time.Time{}, errors.New("the profile grant is not in its canonical encoding")
	}
	if b.V != 2 || b.Kind != "profile" {
		return b, time.Time{}, fmt.Errorf("the profile grant is v%d %q, not a v2 profile grant", b.V, b.Kind)
	}
	if b.ID == "" || b.Host == "" || b.Box == "" || len(b.Changes) == 0 {
		return b, time.Time{}, errors.New("the profile grant names no id, no host, no box or no changes")
	}
	if _, err := time.Parse(time.RFC3339, b.NotBefore); err != nil {
		return b, time.Time{}, errors.New("the profile grant's not_before is malformed")
	}
	na, err := time.Parse(time.RFC3339, b.NotAfter)
	if err != nil {
		return b, time.Time{}, errors.New("the profile grant's not_after is malformed")
	}
	for _, c := range b.Changes {
		if err := c.Within(); err != nil {
			return b, time.Time{}, fmt.Errorf("the profile grant: %w", err)
		}
	}
	if err := pin.Scope.covers(b.subject()); err != nil {
		return b, time.Time{}, fmt.Errorf("key %s: %w", b.Key, err)
	}
	return b, na, nil
}
