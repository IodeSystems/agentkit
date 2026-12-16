package isolation

// Network isolation: rules on a box (isolation model §3). The three words
// none, egress and full are presets of one rule list; Spec.Rules refine a
// preset, first match wins, the preset is the tail. Enforced inside the
// box's own network namespace (nftables there for bwrap and docker, the
// VM's firewall for a VM), never on the host's firewall. Network is per
// box: workspaces in one box share it and are kept apart by port leases.
//
// Host to box (Scope.Dial) is ingress; box to host (Scope.Expose) is
// egress. Spec.Rules do NOT decide them: the link's gate (the Authorizer)
// does, and a broker-only box (net.broker, or a profile denying network
// unbrokered) refuses both. A Dial is made by the box agent inside the
// box's namespace, so a dial of an address off the box meets the box's
// firewall like any process there; the box's own loopback, where an
// Expose listens, is never filtered (nft accepts lo).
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
	// and its own addresses, and the LAN; allow Spec.HostPorts. bwrap and
	// docker enforce it with nft in the box's netns (egressRules,
	// netRejects in hostnets.go): the private and special ranges (RFC 1918,
	// CGNAT, link-local, ULA, multicast, reserved, NAT64), and every
	// address of the host's interfaces with each one's on-link prefix, v4
	// and v6, READ AT THE BOX'S START: an address the host gains later is
	// not refused for a box already running. bwrap claims net.policy only
	// where nft is installed. Pathname unix sockets are file system, not
	// network: see NetNone.
	NetEgress Network = "egress"
	// NetNone: deny all IP; a loopback of its own only, and the abstract
	// unix socket namespace of its own (both are per network namespace).
	// Pathname unix sockets are reached through the file system, which no
	// network namespace covers: a bwrap box hides /run, /tmp, $HOME and the
	// other hidden directories (fs.hide-host-data), and every pathname
	// socket the host has bound outside them at the box's start
	// (/proc/net/unix: e.g. /var/snap/<snap>/common/<x>.sock), each covered
	// with /dev/null. A socket bound after the box started, one bound in
	// another network namespace (it is not listed there), one bound by a
	// relative path, and one inside a Mount, Overlay or the Tree (a
	// directory the caller named) stay reachable to a box that can
	// connect() to them; a socket's own mode still applies.
	NetNone Network = "none"
	// NetFull: allow all: the host's network namespace, so every host
	// address, the LAN, the host's loopback services and the host's
	// ABSTRACT unix sockets (@/tmp/.X11-unix/X0, D-Bus's, any daemon's) are
	// reachable; fs.hide-host-data is therefore not claimed for it
	// (narrow.go). An owner's choice, never a default.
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
