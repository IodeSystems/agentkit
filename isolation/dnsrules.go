package isolation

// Domain egress rules (design §4d): a Rule whose To is a domain
// ("github.com", "*.golang.org") is kept by a filtering resolver of the
// box's own (dnsguard.go) and an nft set per rule, in the box's netns.
//
// Semantics, as agreed with dun and aw4:
//
//   - NetNone plus egress allow domain rules is a HOSTNAME ALLOWLIST: the
//     box resolves only the names a rule allows, and connects only to the
//     addresses those names resolved to (and the IP rules), on the rule's
//     Ports and Proto. Everything else is refused.
//   - Under NetEgress, domain rules add names to what is allowed and change
//     nothing else, but one thing: DNS goes through the box's resolver, and
//     every other resolver on port 53 or 853 (plain DNS, DNS over TLS) is
//     refused.
//   - A DENY domain rule answers NXDOMAIN for the name from THE BOX'S
//     RESOLVER (first match wins, the same as every Rule). It is a name
//     block of that resolver only, and under NetEgress it is walked around
//     by anything that does not ask it: a direct IP, DNS over HTTPS (port
//     443, indistinguishable from any HTTPS), a resolver on another port, a
//     name the box already knows. It keeps a cooperative tool off a name;
//     it confines nothing. What confines is an ALLOWLIST: NetNone plus
//     allow rules, where every connect needs an allowed name's address (or
//     an IP rule). Ports or Proto on a deny domain rule are refused: a
//     resolver cannot block a name on one port.
//   - Matching: exact ("github.com" is github.com alone), or "*." a
//     SUBDOMAIN of the rest on a label boundary ("*.example.com" is
//     a.example.com and a.b.example.com, NOT example.com: the apex needs a
//     rule of its own, and NOT badexample.com). Case-insensitive; a
//     trailing dot is the same name.
//   - CNAMEs: when the QUERIED name is allowed, the final A and AAAA of
//     its CNAME chain are allowed whatever the chain's names are called
//     (the CDN case: www.github.com → github.map.fastly.net). A query
//     naming a CNAME target directly is answered only if that name is
//     allowed itself.
//   - A and AAAA are handled alike (v6 is never a bypass). A box with no
//     global v6 address gets an empty AAAA answer.
//   - Rebinding guard: an answer address in loopback, link-local, RFC 1918,
//     CGNAT 100.64/10, ULA fc00::/7, unspecified, multicast, reserved
//     240/4, benchmarking 198.18/15, NAT64 (64:ff9b::/96, 64:ff9b:1::/48:
//     a NAT64 gateway maps them onto ANY v4 address, the LAN's too) or the
//     box's own networks never enters an allow set. The reject ranges and
//     the host's own addresses and on-link prefixes (netRejects,
//     hostnets.go) sit BEFORE the sets in the chain, so even a set member
//     there would be refused. Such an address stays in the answer only when a non-domain
//     (IP) rule allows it; else it is stripped.
//   - Query types: A, AAAA and the rest are answered for an allowed name;
//     TXT only when the matching rule lists it in QTypes; ANY, AXFR and IXFR
//     never (REFUSED).
//   - Element lifetime: the record's TTL floored at 60 s (dnsMinTTL) and
//     capped at 1 h (dnsMaxTTL); the answer's TTL is capped the same way, so
//     the box never caches an address longer than the set holds it. An
//     ESTABLISHED flow does not need its element: the chain accepts
//     established and related traffic first, so a 20-minute download
//     outlives its TTL; only a NEW connect needs a live element.
//
// The limits (documented, not fixed):
//
//   - A name filter, not TLS inspection: an address shared by many names
//     (a CDN's) admits every name it serves once one allowed name resolved
//     to it.
//   - A wildcard forwards ANY label under its zone upstream: the query name
//     itself is a channel to that zone's authoritative servers (exfil by
//     lookup).
//   - A wildcard over a zone where anyone can make a name
//     (*.github.io, *.s3.amazonaws.com, *.workers.dev, ...) lets anyone
//     point a name at their own address. RuleWarnings (and
//     Resolution.Warnings) flag such a rule; it is not refused.

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// dnsGuardIP is where the box's resolver listens, in the box's own
	// netns (its loopback); the box's resolv.conf names it.
	dnsGuardIP = "127.0.53.53"
	// dnsMark is the packet mark on the resolver's upstream sockets: the
	// ONE way past the chain's port-53 reject. Setting a mark takes
	// CAP_NET_ADMIN over the netns, which no box process has.
	dnsMark = 0x00001d53
	// dnsSetSize bounds each allow set (the kernel refuses an add past it,
	// and the query fails closed).
	dnsSetSize = 16384
)

var (
	// dnsMinTTL and dnsMaxTTL bound a learned address's life; a test lowers
	// the floor (no test may wait a minute).
	dnsMinTTL = 60 * time.Second
	dnsMaxTTL = time.Hour
)

// isDomainTo reports whether a Rule.To is a domain: anything that is not an
// IP, a CIDR, host:port or one of the named forms.
func isDomainTo(to string) bool {
	switch {
	case to == "", to == "lan", to == "loopback", strings.HasPrefix(to, "box:"), strings.HasPrefix(to, "endpoint:"):
		return false
	case strings.Contains(to, "/"), strings.Contains(to, ":"):
		return false
	case net.ParseIP(to) != nil:
		return false
	}
	return true
}

// domainPattern is one rule's name: the zone (lowercase, no trailing dot)
// and whether it is a "*." wildcard.
type domainPattern struct {
	Zone     string `json:"zone"`
	Wildcard bool   `json:"wildcard,omitempty"`
}

func parseDomain(to string) (domainPattern, error) {
	s := strings.ToLower(strings.TrimSuffix(to, "."))
	p := domainPattern{}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		p.Wildcard, s = true, rest
	}
	bad := func(why string) (domainPattern, error) {
		return domainPattern{}, fmt.Errorf("rule destination %q is not a domain: %s", to, why)
	}
	if s == "" || len(s) > 253 {
		return bad("empty or too long")
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return bad("an empty or over-long label")
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return bad("labels are letters, digits, - and _ (a * only as the whole first label)")
			}
		}
	}
	p.Zone = s
	return p, nil
}

// match reports whether name (lowercase, no trailing dot) is the pattern's:
// the zone itself (exact), or a name under it on a label boundary
// (wildcard; the apex is NOT a wildcard's).
func (p domainPattern) match(name string) bool {
	if !p.Wildcard {
		return name == p.Zone
	}
	return strings.HasSuffix(name, "."+p.Zone) && len(name) > len(p.Zone)+1
}

func (p domainPattern) String() string {
	if p.Wildcard {
		return "*." + p.Zone
	}
	return p.Zone
}

// dnsRuleConf is one domain rule as the resolver keeps it.
type dnsRuleConf struct {
	Pattern domainPattern `json:"pattern"`
	Allow   bool          `json:"allow"`
	// Set is the rule's nft sets' suffix (d4_<Set>, d6_<Set>); allow only.
	Set int  `json:"set"`
	TXT bool `json:"txt,omitempty"`
}

// domainPlan is a box's domain rules made ready: what the resolver is told
// and what the chain holds for them. nil when the Spec has none.
type domainPlan struct {
	rules []dnsRuleConf
	// lines are the chain's set accepts, in rule order.
	lines []string
	// sets are the set names (d4_N, d6_N), in order.
	sets []string
	// covered is every IP rule's CIDR: an answer address there stays in
	// the answer (the IP rule allows it) without entering a set.
	covered []string
	// defaultAllow: NetEgress, an unmatched name is forwarded (adding no
	// address); NetNone: NXDOMAIN.
	defaultAllow bool
}

// splitRules separates a Spec's Rules into the IP rules (nftAllow's) and
// the domain rules (planDomains'), keeping each list in order.
func splitRules(rules []Rule) (ip, dom []Rule) {
	for _, r := range rules {
		if isDomainTo(r.To) {
			dom = append(dom, r)
		} else {
			ip = append(ip, r)
		}
	}
	return ip, dom
}

// hasDomainRules reports whether spec has a domain rule.
func hasDomainRules(spec Spec) bool {
	_, dom := splitRules(spec.Rules)
	return len(dom) > 0
}

// planDomains checks the domain rules and makes the plan; nil, nil when
// there are none. ipRules are the Spec's IP rules (their CIDRs are the
// covered ranges). n is the box's preset.
func planDomains(dom, ipRules []Rule, n Network) (*domainPlan, error) {
	if len(dom) == 0 {
		return nil, nil
	}
	switch n {
	case NetNone, NetEgress:
	default:
		return nil, fmt.Errorf("domain rules apply to the none and egress presets (full has no firewall)")
	}
	p := &domainPlan{defaultAllow: n == NetEgress}
	for _, r := range ipRules {
		if _, ipn, err := net.ParseCIDR(r.To); err == nil {
			p.covered = append(p.covered, ipn.String())
		} else if ip := net.ParseIP(r.To); ip != nil {
			p.covered = append(p.covered, ip.String())
		}
	}
	set := 0
	for _, r := range dom {
		if r.Dir != "egress" {
			return nil, fmt.Errorf("a domain rule is egress only, not %q", r.Dir)
		}
		pat, err := parseDomain(r.To)
		if err != nil {
			return nil, err
		}
		c := dnsRuleConf{Pattern: pat, Set: -1}
		for _, q := range r.QTypes {
			if !strings.EqualFold(q, "TXT") {
				return nil, fmt.Errorf("rule %s: QTypes takes only TXT (ANY, AXFR and IXFR are never answered; A, AAAA and the rest always are), not %q", r.To, q)
			}
			c.TXT = true
		}
		switch r.Action {
		case "allow":
			ports, err := portMatch(r)
			if err != nil {
				return nil, err
			}
			c.Allow, c.Set = true, set
			s4, s6 := "d4_"+strconv.Itoa(set), "d6_"+strconv.Itoa(set)
			p.sets = append(p.sets, s4, s6)
			// counter: what docker's measurement reads back (a connect that
			// passed the wall through this set, where no reply can come).
			p.lines = append(p.lines, "ip daddr @"+s4+ports+" counter accept", "ip6 daddr @"+s6+ports+" counter accept")
			set++
		case "deny":
			if len(r.Ports) > 0 || r.Proto != "" || len(r.QTypes) > 0 {
				return nil, fmt.Errorf("rule deny %s: a deny domain rule answers NXDOMAIN for the name, so it takes no Ports, Proto or QTypes (a resolver cannot block a name on one port)", r.To)
			}
		default:
			return nil, fmt.Errorf("rule action %q is not allow or deny", r.Action)
		}
		p.rules = append(p.rules, c)
	}
	return p, nil
}

// domainChain is the chain for a box with domain rules (upstreams are
// ip:port): loopback, then
// established flows (only NEW connects need a live element), the
// resolver's marked upstream, every other resolver refused, the IP rules,
// the private-range reject (BEFORE the sets: no answer reaches a private
// address through them), the sets, and for NetNone a final reject.
func domainChain(upstreams []string, allow []string, p *domainPlan, host hostNets) []string {
	out := []string{`oif "lo" accept`, "ct state established,related accept"}
	mark := fmt.Sprintf("meta mark 0x%08x", dnsMark)
	for _, u := range upstreams {
		ap, err := netip.ParseAddrPort(u)
		if err != nil {
			continue // checked by the caller: a bad upstream passes nothing
		}
		fam := "ip"
		if ap.Addr().Is6() && !ap.Addr().Is4In6() {
			fam = "ip6"
		}
		out = append(out, mark+" "+fam+" daddr "+ap.Addr().Unmap().String()+" meta l4proto { tcp, udp } th dport "+strconv.Itoa(int(ap.Port()))+" accept")
	}
	out = append(out, "meta l4proto { tcp, udp } th dport { 53, 853 } reject")
	out = append(out, allow...)
	out = append(out, netRejects(host)...)
	out = append(out, p.lines...)
	if !p.defaultAllow {
		out = append(out, "reject")
	}
	return out
}

// domainTable is the whole table text for a box with domain rules.
func domainTable(upstreams, allow []string, p *domainPlan, host hostNets) string {
	var b strings.Builder
	b.WriteString("table inet box {\n")
	for _, s := range p.sets {
		typ := "ipv4_addr"
		if strings.HasPrefix(s, "d6_") {
			typ = "ipv6_addr"
		}
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype %s\n\t\tsize %d\n\t\tflags timeout\n\t}\n", s, typ, dnsSetSize)
	}
	b.WriteString("\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n")
	for _, l := range domainChain(upstreams, allow, p, host) {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// portMatch is a rule's ports and proto as an nft match ("" for any), with
// a leading space: what nftAllow and the set accepts append.
func portMatch(r Rule) (string, error) {
	var ports []string
	for _, pr := range r.Ports {
		if pr.From < 1 || pr.From > 65535 || pr.To != 0 && (pr.To < pr.From || pr.To > 65535) {
			return "", fmt.Errorf("rule port range %d-%d is not within 1-65535", pr.From, pr.To)
		}
		if pr.To == 0 || pr.To == pr.From {
			ports = append(ports, strconv.Itoa(pr.From))
		} else {
			ports = append(ports, strconv.Itoa(pr.From)+"-"+strconv.Itoa(pr.To))
		}
	}
	switch r.Proto {
	case "tcp", "udp":
		if len(ports) > 0 {
			return " " + r.Proto + " dport { " + strings.Join(ports, ", ") + " }", nil
		}
		return " meta l4proto " + r.Proto, nil
	case "":
		if len(ports) > 0 {
			return " meta l4proto { tcp, udp } th dport { " + strings.Join(ports, ", ") + " }", nil
		}
		return "", nil
	default:
		return "", fmt.Errorf("rule proto %q is not tcp, udp or empty", r.Proto)
	}
}

// userZones are zones where anyone can make a name and point it at an
// address of their own: a wildcard over one allows the world. A small
// built-in list, for a warning only.
var userZones = []string{
	"github.io", "githubusercontent.com", "gitlab.io", "s3.amazonaws.com", "amazonaws.com",
	"cloudfront.net", "workers.dev", "pages.dev", "herokuapp.com", "herokudns.com",
	"vercel.app", "netlify.app", "netlify.com", "web.app", "firebaseapp.com",
	"appspot.com", "azurewebsites.net", "blob.core.windows.net", "cloudapp.net",
	"onrender.com", "fly.dev", "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app",
	"trycloudflare.com", "duckdns.org", "no-ip.org", "blogspot.com", "wordpress.com",
	"storage.googleapis.com", "googleusercontent.com", "r2.dev", "surge.sh", "deno.dev",
}

// RuleWarnings is what is legal in rules but likely not what the caller
// meant: a wildcard over a zone where anyone can make a name (they can
// point it at their own address), or over a whole TLD. Never a refusal.
func RuleWarnings(rules []Rule) []string {
	var out []string
	for _, r := range rules {
		if !isDomainTo(r.To) || r.Action != "allow" {
			continue
		}
		p, err := parseDomain(r.To)
		if err != nil || !p.Wildcard {
			continue
		}
		if !strings.Contains(p.Zone, ".") {
			out = append(out, fmt.Sprintf("rule %s allows every name under a whole TLD", r.To))
			continue
		}
		for _, z := range userZones {
			if p.Zone == z || strings.HasSuffix(p.Zone, "."+z) || strings.HasSuffix(z, "."+p.Zone) {
				out = append(out, fmt.Sprintf("rule %s is a wildcard over %s, where anyone can make a name and point it at their own address", r.To, z))
				break
			}
		}
	}
	return out
}

// nat64 and nat64Local are the well-known and the local-use NAT64
// prefixes (RFC 6052, RFC 8215).
var nat64, nat64Local = netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48")

// rebindBlocked reports whether an answer address may never enter a set:
// loopback, link-local, private (RFC 1918, ULA), CGNAT, unspecified,
// multicast, reserved, benchmarking, NAT64, or inside one of the box's own
// networks.
func rebindBlocked(a netip.Addr, own []netip.Prefix) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1]&0xc0 == 64 || b[0] == 0 || b[0] >= 240 || b[0] == 198 && b[1]&0xfe == 18 {
			return true // CGNAT 100.64/10, this-network 0/8, reserved 240/4, benchmarking 198.18/15
		}
	}
	if nat64.Contains(a) || nat64Local.Contains(a) {
		return true // NAT64: any v4 address behind the gateway, the LAN's too
	}
	for _, p := range own {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// DNSDenial is a refusal by the box's resolver (Event "net.dns-deny"):
// what a desk shows as "blocked: pypi.org".
//
// One event is the FIRST refusal of its key in a 30 s window; the
// window's later refusals of that key draw no event and are counted in
// the key's next one. The key is the name when the reason is
// "not-allowed" or "denied": those refuse the name, every query type of
// it alike, so a resolver's A and AAAA for one lookup are ONE event, its
// QType whichever of the two arrived first, and the other is counted,
// not lost: no address of the name was given out, of either family. The
// key is the name and the type when the reason is "qtype": that type is
// the whole refusal (the name's A may well be answered), and another
// refused type of the name is its own event.
type DNSDenial struct {
	Name string `json:"name"`
	// QType is the type of the query that drew the event: for a
	// name-level reason, an example of what was refused, not a limit.
	QType string `json:"qtype"`
	// Reason: "not-allowed" (no allow rule names it, NetNone), "denied" (a
	// deny rule), "qtype" (ANY, AXFR, IXFR, or TXT no rule allows).
	Reason string `json:"reason"`
	// Suppressed is how many refusals of this key drew no event since
	// its previous one (the last window's rest, of any type for a
	// name-level reason); 0 on a key's first event.
	Suppressed int `json:"suppressed,omitempty"`
}

// dnsDecision is what the resolver does with a question.
type dnsDecision struct {
	// rcode is the answer when the name is not forwarded (NXDOMAIN,
	// REFUSED); -1 forwards it.
	rcode int
	// sets are the allow rules' set suffixes the answer's addresses go
	// into (empty: forwarded, nothing learned).
	sets []int
	// reason is a refusal's, for the event: "not-allowed", "denied", "qtype".
	reason string
}

// decide is the policy for a question: the rules in order, first match
// wins; every allow rule that matches before the first matching deny adds
// its set (so two allow rules for one name, one per port, both hold its
// addresses: per packet the chain is still first match).
func decide(rules []dnsRuleConf, defaultAllow bool, name string, qtype uint16) dnsDecision {
	switch qtype {
	case dnsTypeANY, dnsTypeAXFR, dnsTypeIXFR:
		return dnsDecision{rcode: dnsRcodeRefused, reason: "qtype"}
	}
	var sets []int
	txt := false
	matched, denied := false, false
	for _, r := range rules {
		if !r.Pattern.match(name) {
			continue
		}
		if !r.Allow {
			denied = !matched
			break
		}
		matched = true
		txt = txt || r.TXT
		sets = append(sets, r.Set)
	}
	switch {
	case denied:
		return dnsDecision{rcode: dnsRcodeNXDomain, reason: "denied"}
	case !matched && !defaultAllow:
		return dnsDecision{rcode: dnsRcodeNXDomain, reason: "not-allowed"}
	case qtype == dnsTypeTXT && !txt:
		return dnsDecision{rcode: dnsRcodeRefused, reason: "qtype"}
	}
	return dnsDecision{rcode: -1, sets: sets}
}
