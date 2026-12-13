package isolation

// A Host or Scope served across a network nobody vouches for runs on a
// securelink channel: the link's identity is then the far end's pinned
// static key, proven by the handshake, not anything the transport says.
// securelink knows nothing of owners (it is a channel); which keys are the
// owner's is the caller's policy, applied here.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/iodesystems/agentkit/securelink"
)

// ErrIdentityNamespace is a securelink peer's ID (a Verifier's
// Accepted.ID) in a form this package mints for another transport's
// identities.
var ErrIdentityNamespace = errors.New("isolation: an identity id in another transport's namespace")

// mintedPrefixes are the ID forms this package mints itself:
// UnixPeerIdentity's "unix:<uid>", a session's "session:<as>" (ServeHost's
// As), and a securelink key's own name, securelink.KeyID's "key:<sha256>".
var mintedPrefixes = []string{"unix:", "session:", "key:"}

// CheckSecureID refuses an ID a Verifier names a securelink peer by that
// takes a form this package mints for another identity (mintedPrefixes),
// unless it is the peer's own KeyID. Ownership and grants compare
// Identity.ID as a string across every transport (a box's Owner, a
// taint's, a Tenant's are stored as one), so the namespaces are what keep
// them apart: a key named "unix:1000" would otherwise own uid 1000's
// boxes, one named "session:x" session x's. A Verifier (or a config
// naming links: fleet's ManagerLink.Name) calls it to refuse such a name
// up front; SecureIdentity applies it either way.
func CheckSecureID(id string, static []byte) error {
	if id == "" || id == securelink.KeyID(static) {
		return nil
	}
	for _, p := range mintedPrefixes {
		if strings.HasPrefix(id, p) {
			return fmt.Errorf("%w: %q takes the %s form", ErrIdentityNamespace, id, strings.TrimSuffix(p, ":"))
		}
	}
	return nil
}

// SecureIdentity is the Identity of a securelink peer: its Accepted.ID
// (KeyID of its static key unless the Verifier named it), and Owner when
// owner says so (nil: never). A Verifier-named ID that CheckSecureID
// refuses is replaced by the key's own KeyID: the peer is still exactly
// who the handshake proved, and never aliases a unix uid, a session or
// another key.
func SecureIdentity(a securelink.Accepted, owner func(securelink.Accepted) bool) Identity {
	id := a.ID
	if id == "" || CheckSecureID(id, a.Static) != nil {
		id = securelink.KeyID(a.Static)
	}
	return Identity{ID: id, Owner: owner != nil && owner(a), Kind: SecureKey}
}
