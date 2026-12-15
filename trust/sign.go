package trust

// Signing discipline (lessons from iodesystems/trust, which is moving
// onto this package):
//
//   - Every signature is over a fixed domain constant followed by bytes
//     the SIGNER built (DomainGrant‖canon, DomainPermit‖canon): never a
//     message the other side chose, never raw JSON without its domain.
//     DomainSigner enforces the first half at the key: a key wrapped by it
//     refuses any message that does not begin with one of its domains, so
//     a bug (or a hostile caller) that hands it other bytes gets an error,
//     not a signature some other verifier would accept.
//   - Every signed object names its key (the "key" field, KeyID), and a
//     verifier checks the signature by THAT key's pin and the object
//     against that pin's scope (scope.go). A key whose public half
//     changed under the Authority is refused before it signs, naming
//     both key IDs (keys.go).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// KeyID names an Ed25519 public key in messages: "ed25519:" and the first
// 8 bytes of its SHA-256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(h[:8])
}

// DomainSigner wraps s so that it signs only messages that begin with one
// of domains (default: DomainGrant, DomainPermit, DomainProfile and
// DomainProposal). DomainKeys is never a default: a key list replaces
// every host's pins, so a key signs one only when it is wrapped naming
// DomainKeys outright (an external device key, as a rule), and a key
// wrapped by default refuses a key list's bytes.
func DomainSigner(s crypto.Signer, domains ...string) crypto.Signer {
	if len(domains) == 0 {
		domains = []string{DomainGrant, DomainPermit, DomainProfile, DomainProposal}
	}
	return domainSigner{s: s, domains: domains}
}

type domainSigner struct {
	s       crypto.Signer
	domains []string
}

func (d domainSigner) Public() crypto.PublicKey { return d.s.Public() }

// External passes the wrapped signer's answer through (ExternalSigner),
// so wrapping an external key keeps it external.
func (d domainSigner) External() bool { return IsExternal(d.s) }

func (d domainSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	for _, dom := range d.domains {
		if strings.HasPrefix(string(msg), dom) && len(msg) > len(dom) {
			return d.s.Sign(r, msg, opts)
		}
	}
	return nil, fmt.Errorf("%w: this key signs only messages that begin with its domains (%q)", ErrForbidden, d.domains)
}
