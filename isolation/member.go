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
	// Held is the slots the member's boxes for its OTHER live manager
	// sessions hold now (another manager, or another instance of this one
	// during a handover): the manager counts them as used. member.load
	// updates it.
	Held int `json:"held,omitempty"`
	// HostAdmin says the member grants this manager link its host-wide
	// acts (fleet.ManagerLink.HostAdmin): draining the whole machine,
	// reading and clearing every taint, the root box. A manager without it
	// never destroys or recreates the machine: another manager's boxes may
	// run there.
	HostAdmin bool `json:"host_admin,omitempty"`
	// Version, OS and Arch are the member binary's (isolation.AgentVersion,
	// runtime.GOOS/GOARCH): what a manager's upgrade picks a release by.
	Version string `json:"version,omitempty"`
	OS      string `json:"os,omitempty"`
	Arch    string `json:"arch,omitempty"`
	// Upgrade is the outcome of an upgrade this manager link asked for,
	// on the member's first hello after it (fleet's Manager.Upgrade
	// waits for it); nil on any other hello.
	Upgrade *MemberUpgrade `json:"upgrade,omitempty"`
	// Told is the ID of an upgrade whose outcome an earlier hello carried
	// and whose cleanup has run since (the record, the kept old binary,
	// the staged one removed), when member.upgrade-told did not get
	// through: the manager's Upgrade returns on it (fleet's upgrade.go).
	Told string `json:"told,omitempty"`
}

// MemberUpgrade is an upgrade's outcome as the member reports it.
type MemberUpgrade struct {
	ID      string `json:"id"`
	From    string `json:"from"`
	To      string `json:"to"`
	Mode    string `json:"mode"`
	Outcome string `json:"outcome"` // "upgraded" | "rolled-back"
	Reason  string `json:"reason,omitempty"`
	// Boxes is the boxes the member came back with (keep-boxes).
	Boxes []string `json:"boxes,omitempty"`
}
