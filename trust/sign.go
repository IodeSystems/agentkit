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
//   - The wrong key is refused BEFORE signing, naming both key IDs:
//     Hooks.SigningPub pins what trust.pub on the targets says, and an
//     Authority whose Signer is another key never signs a grant that every
//     target would refuse (or, worse, that targets pinned to the wrong key
//     would accept).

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
// DomainProposal).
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

// GrantExternal passes the wrapped signer's answer through
// (ExternalGrantSigner), so wrapping an external key keeps it external.
func (d domainSigner) GrantExternal() bool { return isGrantExternal(d.s) }

// ProposalExternal passes the wrapped signer's answer through
// (ExternalProposalSigner), as GrantExternal does.
func (d domainSigner) ProposalExternal() bool { return isProposalExternal(d.s) }

func (d domainSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	for _, dom := range d.domains {
		if strings.HasPrefix(string(msg), dom) && len(msg) > len(dom) {
			return d.s.Sign(r, msg, opts)
		}
	}
	return nil, fmt.Errorf("%w: this key signs only messages that begin with its domains (%q)", ErrForbidden, d.domains)
}

// checkKey refuses s unless it is want's key, naming both.
func checkKey(what string, want ed25519.PublicKey, s crypto.Signer) error {
	got, ok := s.Public().(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %s needs an Ed25519 key, but the key given is %T", ErrForbidden, what, s.Public())
	}
	if want != nil && !got.Equal(want) {
		return fmt.Errorf("%w: %s needs trust's key, key ID %s, but the key given is %s", ErrForbidden, what, KeyID(want), KeyID(got))
	}
	return nil
}
