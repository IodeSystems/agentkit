package isolation

// Network isolation: rules on a box (isolation model §3). The three words
// none, egress and full are presets of one rule list; Spec.Rules refine a
// preset, first match wins, the preset is the tail. Enforced inside the
// box's own network namespace (nftables there for bwrap and docker, the
// VM's firewall for a VM), never on the host's firewall. Network is per
// box: workspaces in one box share it and are kept apart by port leases.
//
// Host to box (Scope.Dial) is ingress; box to host (Scope.Expose) is
// egress: the access surface goes through the same rules.
//
// Domain rules ("github.com", "*.golang.org") are kept by a filtering
// resolver of the box's own and an nft set per rule (dnsrules.go has the
// semantics and the limits; dnsguard.go the resolver): bwrap and docker
// (with a NetHelper), measured as net.domains. A provider that cannot
// enforce a rule fails Create, never runs it unenforced.

// Network is a box's preset.
type Network string

const (
	// NetEgress (the default): allow the internet; deny the host's loopback
	// and its own addresses, and the LAN; allow Spec.HostPorts. bwrap
	// enforces the LAN part with nft in the box's netns (egressRules), and
	// claims net.policy only where nft is installed.
	NetEgress Network = "egress"
	// NetNone: deny all; a loopback of its own only.
	NetNone Network = "none"
	// NetFull: allow all. An owner's choice, never a default.
	NetFull Network = "full"
)

// Rule is one network rule.
type Rule struct {
	Dir    string `json:"dir"`    // "egress" | "ingress"
	Action string `json:"action"` // "allow" | "deny"
	// To is a CIDR, host:port, a domain ("github.com", "*.golang.org"),
	// "loopback" (the host's), "lan" (RFC 1918, RFC 4193, link-local),
	// "box:<id>", or "endpoint:<name>" (the ferried port inside the box, or
	// the real address when the box is placed near it).
	To    string      `json:"to"`
	Ports []PortRange `json:"ports,omitempty"`
	Proto string      `json:"proto,omitempty"` // "tcp" | "udp" | "" (both)
	// QTypes are the DNS query types an allow DOMAIN rule answers beyond
	// the default set: only "TXT" (refused by default: it carries data,
	// not addresses). ANY, AXFR and IXFR are never answered. Any other
	// rule with QTypes is refused.
	QTypes []string `json:"qtypes,omitempty"`
}

// PortRange is ports From..To inclusive; To 0 is From alone.
type PortRange struct {
	From int `json:"from"`
	To   int `json:"to,omitempty"`
}
