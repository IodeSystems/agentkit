package isolation

// A fleet member's side (design §10a). A machine runs `box-agent connect`,
// dials the fleet manager over securelink (pinned manager key), says who it
// is with member.hello, and then serves ServeHost over the session with the
// manager's link as Owner. The manager passes each call's ORIGINAL Who and
// Link through, so OpSecretUse and owner-scoped caches decide on the real
// caller, never the manager.
//
// The agent end is fleet.Member (isolation/fleet): `box-agent connect`
// runs one. This package carries the wire it needs: ServeHostConfig.
// Forwarded (the member's end honours a call's via), RemoteHostOptions.
// Forward and Calls (the manager's end), and host.drain.

// MemberHello is a member's first call to its manager.
type MemberHello struct {
	Pool     string   `json:"pool"`
	Slots    int      `json:"slots"`
	Capacity Capacity `json:"capacity"`
	// Declared is refused unless the pool's recorded config lists that
	// exact declaration: a member never self-labels its guarantees.
	Declared *Declaration `json:"declared,omitempty"`
	// Evidence is --evidence-cmd's stdout, for the pool's Attestor (AWS:
	// the IMDSv2 identity document and its signature). The root module
	// never parses a cloud's format.
	Evidence []byte `json:"evidence,omitempty"`
}
