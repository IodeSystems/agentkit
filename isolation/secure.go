package isolation

// A Host or Scope served across a network nobody vouches for runs on a
// securelink channel: the link's identity is then the far end's pinned
// static key, proven by the handshake, not anything the transport says.
// securelink knows nothing of owners (it is a channel); which keys are the
// owner's is the caller's policy, applied here.

import "github.com/iodesystems/agentkit/securelink"

// SecureIdentity is the Identity of a securelink peer: its Accepted.ID
// (KeyID of its static key unless the Verifier named it), and Owner when
// owner says so (nil: never).
func SecureIdentity(a securelink.Accepted, owner func(securelink.Accepted) bool) Identity {
	id := a.ID
	if id == "" {
		id = securelink.KeyID(a.Static)
	}
	return Identity{ID: id, Owner: owner != nil && owner(a), Kind: SecureKey}
}
