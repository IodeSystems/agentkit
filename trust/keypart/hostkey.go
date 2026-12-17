package keypart

// HostKey is one split key as the host keeps it: the public package, part
// 1, and what it signs. A KeyStore stores these; SigningKey turns an
// active one into the trust.SigningKey a host builds its Authority with.

import (
	"bytes"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// The split modes (HostKey.Mode).
const (
	ModeGenerate = "generate" // a new key, dealt split on the device
	ModeConvert  = "convert"  // an existing key, dealt from its seed on the device
	ModeImport   = "import"   // part 1 moved from iodesystems/trust's state (ImportTrustSplit)
	ModeDeal     = "deal"     // dealt here, by the offline CLI or a test (Deal)
)

// HostKey is a split key held by the host.
type HostKey struct {
	Public Public
	Part   *HostPart
	// Product, set, makes it that product's release key too
	// (Keypart.Products signs that product's sign requests with it).
	Product string
	// Comments are the trusted comments it may sign for Product: RE2
	// expressions matched against the whole comment. Empty: any comment
	// that begins with the product's name and a space ("dun v0.50.0
	// linux/amd64"), iodesystems/trust's default.
	Comments []string
	Mode     string
	Created  time.Time
	By       string
	// Active: a proof ceremony signed with part 1 and a person's part (or
	// the key was imported active). A pending key signs nothing but its
	// proof.
	Active bool
}

// KeyID is the key's trust key ID.
func (k HostKey) KeyID() string { return k.Public.KeyID() }

// SigningKey is k as one of trust's signing keys: an external key
// (trust.ExternalSigner, whose Sign answers trust.ErrExternal: the
// ceremony signs) limited to the domains a split signs (grants,
// proposals, key lists), with scope. trust then sends every approval it
// covers through Draft and ApproveSigned, which is this package's
// ceremony.
func (k HostKey) SigningKey(scope trust.Scope) trust.SigningKey {
	return trust.SigningKey{
		Signer: trust.DomainSigner(trust.ExternalSigner(bytes.Clone(k.Public.Group)), trust.DomainGrant, trust.DomainProposal, trust.DomainKeys),
		Scope:  scope,
	}
}

// DefaultScope is what a split key signs when the host does not say
// (Keypart.SigningKeys with a nil scopeFor): runs, proposals and key
// lists, the three things the server must not sign alone.
func DefaultScope() trust.Scope {
	return trust.KindScope(trust.ScopeRun, trust.ScopeProposal, trust.ScopeKeys)
}

// ImportTrustSplit reads one entry of iodesystems/trust's state file
// ("splits": {PRODUCT: {...}}: its stateSplit, split.go) as an ACTIVE
// HostKey, so trust-root's part 1 moves unchanged: the public package
// (frostPublicJSON), part1 (standard base64), created, by, mode. The
// minisign key ID is not in that entry (trust keeps it on the product):
// give it as minisign prints it. product is the key's Product here ("" for
// a key that signs trust objects only, such as trust's "root" key).
func ImportTrustSplit(state []byte, minisignID, product string) (HostKey, error) {
	return importTrustSplit(state, minisignID, product)
}
