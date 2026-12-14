package isolation

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- helpers ----------------------------------------------------------

// makeQuery is a query for name and qtype, RD set.
func makeQuery(name string, qtype uint16) []byte {
	b := make([]byte, 12)
	_, _ = rand.Read(b[:2])
	binary.BigEndian.PutUint16(b[2:], 0x0100)
	binary.BigEndian.PutUint16(b[4:], 1)
	b, _ = appendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, dnsClassIN)
}

func rrA(name, ip string, ttl uint32) dnsRR {
	a := netip.MustParseAddr(ip)
	t := uint16(dnsTypeA)
	if a.Is6() {
		t = dnsTypeAAAA
	}
	return dnsRR{Name: name, Type: t, Class: dnsClassIN, TTL: ttl, Data: a.AsSlice()}
}

func rrCNAME(name, target string, ttl uint32) dnsRR {
	return dnsRR{Name: name, Type: dnsTypeCNAME, Class: dnsClassIN, TTL: ttl, Target: target}
}

// fakeUpstream is an upstream resolver the tests own: name/type → records,
// NXDOMAIN for anything else, on one port for UDP and TCP.
type fakeUpstream struct {
	addr string // ip:port
	port int
	mu   sync.Mutex
	recs map[string][]dnsRR
	seen []string
}

func newFakeUpstream(t *testing.T, ip string) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{recs: map[string][]dnsRR{}}
	var uc *net.UDPConn
	var tl *net.TCPListener
	for i := 0; ; i++ {
		var err error
		uc, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Fatal(err)
		}
		port := uc.LocalAddr().(*net.UDPAddr).Port
		if tl, err = net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(ip), Port: port}); err == nil {
			f.port = port
			break
		}
		uc.Close()
		if i > 20 {
			t.Fatal(err)
		}
	}
	f.addr = net.JoinHostPort(ip, fmt.Sprint(f.port))
	t.Cleanup(func() { uc.Close(); tl.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if out := f.answer(buf[:n]); out != nil {
				_, _ = uc.WriteToUDP(out, from)
			}
		}
	}()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				q, err := readTCPMsg(c, 4096)
				if err != nil {
					return
				}
				out := f.answer(q)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
		}
	}()
	return f
}

func (f *fakeUpstream) set(name string, qtype uint16, rrs ...dnsRR) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[name+"/"+dnsTypeName(qtype)] = rrs
}

func (f *fakeUpstream) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.seen)
}

func (f *fakeUpstream) answer(q []byte) []byte {
	m, err := parseDNS(q)
	if err != nil {
		return nil
	}
	key := m.Question.Name + "/" + dnsTypeName(m.Question.Type)
	f.mu.Lock()
	rrs, ok := f.recs[key]
	f.seen = append(f.seen, key)
	f.mu.Unlock()
	rc := dnsRcodeOK
	if !ok {
		rc = dnsRcodeNXDomain
	}
	b, _ := buildDNS(m, rc, rrs, false)
	return b
}

// fakeSetter records what a guard writes; fail makes it refuse.
type fakeSetter struct {
	mu    sync.Mutex
	got   []dnsElem
	fail  error
	enter chan struct{} // when set, signalled on entry
	hold  chan struct{} // when set, apply waits for it
}

func (f *fakeSetter) apply(ctx context.Context, els []dnsElem) error {
	if f.enter != nil {
		f.enter <- struct{}{}
	}
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.got = append(f.got, els...)
	return nil
}

func (f *fakeSetter) elems() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, e := range f.got {
		out = append(out, fmt.Sprintf("%s %s %s", e.set, e.addr, e.timeout))
	}
	return out
}

// testGuard is a guard over rules (as planDomains makes them) whose
// upstream is up's records, answered in process.
func testGuard(t *testing.T, rules []Rule, n Network, up *fakeUpstream, set dnsSetter) *dnsGuard {
	t.Helper()
	ip, dom := splitRules(rules)
	dp, err := planDomains(dom, ip, n)
	if err != nil {
		t.Fatal(err)
	}
	g, err := newDNSGuard(guardConfig(dp, "192.0.2.53:53", "nft", ""), set)
	if err != nil {
		t.Fatal(err)
	}
	g.v6 = true
	g.exchange = func(ctx context.Context, q []byte) ([]byte, error) { return up.answer(q), nil }
	return g
}

func askGuard(t *testing.T, g *dnsGuard, name string, qtype uint16) *dnsMsg {
	t.Helper()
	out := g.handle(context.Background(), makeQuery(name, qtype), true)
	if out == nil {
		t.Fatalf("%s: dropped", name)
	}
	m, err := parseDNS(out)
	if err != nil {
		t.Fatalf("%s: the answer does not parse: %v", name, err)
	}
	return m
}

func allowRule(to string, ports ...int) Rule {
	r := Rule{Dir: "egress", Action: "allow", To: to}
	for _, p := range ports {
		r.Ports = append(r.Ports, PortRange{From: p})
		r.Proto = "tcp"
	}
	return r
}

// ---- matching and policy ---------------------------------------------

func TestAWildcardMatchesSubdomainsOnlyNeverTheApexOrALookalike(t *testing.T) {
	p, err := parseDomain("*.Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"a.example.com":     true,
		"a.b.example.com":   true,
		"example.com":       false, // the apex needs its own rule
		"badexample.com":    false, // not on a label boundary
		"a.badexample.com":  false,
		"example.com.evil":  false,
		"xexample.com":      false,
		".example.com":      false,
		"a.example.co":      false,
		"a.example.com.org": false,
	} {
		if got := p.match(name); got != want {
			t.Errorf("*.example.com matches %q: %v, want %v", name, got, want)
		}
	}
	exact, _ := parseDomain("GitHub.com.")
	if !exact.match("github.com") || exact.match("www.github.com") || exact.match("agithub.com") {
		t.Errorf("an exact rule is its name alone: %+v", exact)
	}
	for _, bad := range []string{"*", "*.", "a..b", "a.*.b", "**.a", "a b.c", "a/b", "-" + strings.Repeat("a", 64) + ".com"} {
		if _, err := parseDomain(bad); err == nil && bad != "-"+strings.Repeat("a", 64)+".com" {
			t.Errorf("%q parsed as a domain", bad)
		}
	}
	if _, err := parseDomain(strings.Repeat("a", 64) + ".com"); err == nil {
		t.Error("a 64-byte label parsed")
	}
}

func TestAWireNameIsMatchedCaseInsensitively(t *testing.T) {
	q := makeQuery("WWW.GitHub.Com", dnsTypeA)
	m, err := parseDNS(q)
	if err != nil {
		t.Fatal(err)
	}
	if m.Question.Name != "www.github.com" {
		t.Fatalf("%q", m.Question.Name)
	}
	p, _ := parseDomain("*.github.com")
	if !p.match(m.Question.Name) {
		t.Error("a mixed-case query missed its rule")
	}
}

func TestAnUnknownNameIsNXDomainUnderNoneAndADenyRuleWinsByOrder(t *testing.T) {
	_, dom := splitRules([]Rule{
		{Dir: "egress", Action: "deny", To: "bad.example.com"},
		allowRule("*.example.com", 443),
		allowRule("*.example.com", 22),
		{Dir: "egress", Action: "deny", To: "late.example.com"}, // after the allows: they won
	})
	dp, err := planDomains(dom, nil, NetNone)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]dnsDecision{
		"unknown.org":      {rcode: dnsRcodeNXDomain, reason: "not-allowed"},
		"bad.example.com":  {rcode: dnsRcodeNXDomain, reason: "denied"},
		"a.example.com":    {rcode: -1, sets: []int{0, 1}},
		"late.example.com": {rcode: -1, sets: []int{0, 1}},
		"example.com":      {rcode: dnsRcodeNXDomain, reason: "not-allowed"}, // the apex
	} {
		got := decide(dp.rules, dp.defaultAllow, name, dnsTypeA)
		if got.rcode != want.rcode || got.reason != want.reason || !slices.Equal(got.sets, want.sets) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	eg, _ := planDomains(dom, nil, NetEgress)
	if d := decide(eg.rules, eg.defaultAllow, "unknown.org", dnsTypeA); d.rcode != -1 || len(d.sets) != 0 {
		t.Errorf("under egress an unmatched name is forwarded and learns nothing: %+v", d)
	}
	if d := decide(eg.rules, eg.defaultAllow, "bad.example.com", dnsTypeA); d.rcode != dnsRcodeNXDomain {
		t.Errorf("under egress a deny rule still answers NXDOMAIN: %+v", d)
	}
}

func TestANYAXFRIXFRAreNeverAnsweredAndTXTOnlyWhenItsRuleListsIt(t *testing.T) {
	txt := allowRule("txt.example.com")
	txt.QTypes = []string{"txt"}
	_, dom := splitRules([]Rule{allowRule("a.example.com"), txt})
	dp, err := planDomains(dom, nil, NetEgress)
	if err != nil {
		t.Fatal(err)
	}
	for _, qt := range []uint16{dnsTypeANY, dnsTypeAXFR, dnsTypeIXFR} {
		if d := decide(dp.rules, dp.defaultAllow, "txt.example.com", qt); d.rcode != dnsRcodeRefused {
			t.Errorf("%s answered: %+v", dnsTypeName(qt), d)
		}
	}
	if d := decide(dp.rules, dp.defaultAllow, "a.example.com", dnsTypeTXT); d.rcode != dnsRcodeRefused {
		t.Errorf("TXT for a rule that does not list it: %+v", d)
	}
	if d := decide(dp.rules, dp.defaultAllow, "unmatched.org", dnsTypeTXT); d.rcode != dnsRcodeRefused {
		t.Errorf("TXT for an unmatched name under egress: %+v", d)
	}
	if d := decide(dp.rules, dp.defaultAllow, "txt.example.com", dnsTypeTXT); d.rcode != -1 {
		t.Errorf("TXT its rule lists was refused: %+v", d)
	}
	if d := decide(dp.rules, dp.defaultAllow, "a.example.com", dnsTypeMX); d.rcode != -1 {
		t.Errorf("an MX for an allowed name was refused: %+v", d)
	}
}

func TestADomainPlanRefusesWhatItCannotKeep(t *testing.T) {
	for name, r := range map[string]Rule{
		"deny with ports": {Dir: "egress", Action: "deny", To: "a.com", Ports: []PortRange{{From: 443}}},
		"deny with proto": {Dir: "egress", Action: "deny", To: "a.com", Proto: "tcp"},
		"ingress":         {Dir: "ingress", Action: "allow", To: "a.com"},
		"qtype MX":        {Dir: "egress", Action: "allow", To: "a.com", QTypes: []string{"MX"}},
		"qtype ANY":       {Dir: "egress", Action: "allow", To: "a.com", QTypes: []string{"ANY"}},
		"bad action":      {Dir: "egress", Action: "log", To: "a.com"},
		"bad port":        {Dir: "egress", Action: "allow", To: "a.com", Ports: []PortRange{{From: 0}}},
		"bad proto":       {Dir: "egress", Action: "allow", To: "a.com", Proto: "sctp"},
		"wildcard in mid": {Dir: "egress", Action: "allow", To: "a.*.com"},
		"qtypes on an ip": {Dir: "egress", Action: "allow", To: "a.com"}, // checked below on an IP rule
	} {
		if name == "qtypes on an ip" {
			if _, err := nftAllow([]Rule{{Dir: "egress", Action: "allow", To: "10.0.0.1", QTypes: []string{"TXT"}}}); err == nil {
				t.Error("an IP rule took QTypes")
			}
			continue
		}
		if _, err := planDomains([]Rule{r}, nil, NetNone); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := planDomains([]Rule{allowRule("a.com")}, nil, NetFull); err == nil {
		t.Error("domain rules under the full preset (no firewall) were accepted")
	}
}

func TestWildcardsOverUserZonesAreWarnedNotRefused(t *testing.T) {
	rules := []Rule{allowRule("*.github.io"), allowRule("*.s3.amazonaws.com"), allowRule("*.com"), allowRule("*.golang.org"), allowRule("pages.dev")}
	w := RuleWarnings(rules)
	if len(w) != 3 || !strings.Contains(w[0], "github.io") || !strings.Contains(w[1], "amazonaws.com") || !strings.Contains(w[2], "TLD") {
		t.Errorf("warnings: %q", w)
	}
	_, dom := splitRules(rules)
	if _, err := planDomains(dom, nil, NetNone); err != nil {
		t.Errorf("a warned rule was refused: %v", err)
	}
}

// ---- the chain --------------------------------------------------------

// The private ranges are refused BEFORE the sets, the other resolvers
// before everything but the upstream's marked line, and established flows
// first: an answer can never open a private address, and no NEW connect
// rides the established accept.
func TestTheDomainChainRejectsPrivateRangesAndOtherResolversBeforeTheSets(t *testing.T) {
	ip, dom := splitRules([]Rule{allowRule("10.1.0.0/16"), allowRule("github.com", 443), {Dir: "egress", Action: "deny", To: "*.evil.com"}})
	allow, _ := nftAllow(ip)
	dp, err := planDomains(dom, ip, NetNone)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`oif "lo" accept`,
		"ct state established,related accept",
		"meta mark 0x00001d53 ip daddr 169.254.53.53 meta l4proto { tcp, udp } th dport 53 accept",
		"meta l4proto { tcp, udp } th dport { 53, 853 } reject",
		"ip daddr 10.1.0.0/16 accept",
		"ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 0.0.0.0/8, 198.18.0.0/15, 224.0.0.0/3 } reject",
		"ip6 daddr { fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96, 64:ff9b:1::/48 } reject",
		"ip daddr 203.0.113.0/24 reject",
		"ip6 daddr 2001:db8:9::/64 reject",
		"ip daddr @d4_0 tcp dport { 443 } counter accept",
		"ip6 daddr @d6_0 tcp dport { 443 } counter accept",
		"reject",
	}
	host := netsOfAddrs([]net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.9"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8:9::9"), Mask: net.CIDRMask(64, 128)}})
	if got := domainChain([]string{"169.254.53.53:53"}, allow, dp, host); !slices.Equal(got, want) {
		t.Errorf("chain:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	eg, _ := planDomains(dom, ip, NetEgress)
	if got := domainChain([]string{"169.254.53.53:53"}, allow, eg, host); slices.Contains(got, "reject") {
		t.Error("under egress the chain ends in a reject: domain rules changed the internet")
	}
	if !slices.Equal(dp.covered, []string{"10.1.0.0/16"}) {
		t.Errorf("covered: %q", dp.covered)
	}
}

// Golden: a box with no domain rules is byte-identical to before they
// existed (bwrap's table, resolv.conf and argv; docker's table).
func TestABoxWithoutDomainRulesIsByteIdentical(t *testing.T) {
	const bwrapTable = "table inet box {\n\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toif \"lo\" accept\n\t\tip daddr 169.254.53.53 meta l4proto { tcp, udp } th dport 53 accept\n" +
		"\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 0.0.0.0/8, 198.18.0.0/15, 224.0.0.0/3 } reject\n" +
		"\t\tip6 daddr { fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96, 64:ff9b:1::/48 } reject\n\t}\n}\n"
	if egressRules != bwrapTable {
		t.Errorf("bwrap egress.nft:\n%s", egressRules)
	}
	const dockerTable = "table inet box {\n\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\toif \"lo\" accept\n\t\tip daddr 10.0.2.3 meta l4proto { tcp, udp } th dport 53 accept\n" +
		"\t\tip daddr 192.168.1.50/32 tcp dport { 5432 } accept\n" +
		"\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 0.0.0.0/8, 198.18.0.0/15, 224.0.0.0/3 } reject\n" +
		"\t\tip6 daddr { fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96, 64:ff9b:1::/48 } reject\n\t}\n}\n"
	allow, _ := nftAllow([]Rule{{Dir: "egress", Action: "allow", To: "192.168.1.50", Ports: []PortRange{{From: 5432}}, Proto: "tcp"}})
	if got := egressTableWith(dnsAccept([]string{"10.0.2.3"}), allow, nil); got != dockerTable {
		t.Errorf("docker table:\n%s", got)
	}
	argv, err := bwrapArgv(hostFacts{pasta: "pasta", bwrap: "bwrap", nft: "/usr/sbin/nft", home: "/home/u", resolv: "/etc/resolv.conf"},
		Spec{Kind: KindBwrap, Network: NetEgress}, ExecSpec{Argv: []string{"true"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	wantArgv := "pasta --config-net --no-map-gw --quiet -t none -u none -T none -U none --dns-forward 169.254.53.53 -- " +
		`/bin/sh -c exec 3>"$1"; "$2" -f "$3" || exit 125; shift 3; exec "$@" sh /s/status /usr/sbin/nft /s/egress.nft ` +
		"bwrap --json-status-fd 3 --unshare-user --unshare-pid --unshare-ipc --unshare-uts --uid 0 --gid 0 --die-with-parent --new-session " +
		"--ro-bind / / --dev /dev --proc /proc --tmpfs /home/u --ro-bind /s/resolv.conf /etc/resolv.conf --bind /s/tmp /tmp --clearenv --chdir / -- true"
	if got := strings.Join(argv, " "); got != wantArgv {
		t.Errorf("argv:\n%s\nwant:\n%s", got, wantArgv)
	}
	dir, lock, err := newScratch(t.TempDir(), egressRules)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if b, _ := os.ReadFile(dir + "/resolv.conf"); string(b) != "nameserver 169.254.53.53\n" {
		t.Errorf("resolv.conf: %q", b)
	}
	if _, err := os.Stat(dir + "/dns.json"); err == nil {
		t.Error("a box with no domain rules has a resolver config")
	}
}

// ---- the resolver ------------------------------------------------------

// When the QUERIED name is allowed, the end of its CNAME chain is learned
// whatever the chain's names are (the CDN case); records off the chain
// are not.
func TestTheCNAMEChainOfAnAllowedNameIsLearnedWhateverItsNames(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("www.example.com", dnsTypeA,
		rrCNAME("www.example.com", "edge.cdn.net", 300),
		rrCNAME("edge.cdn.net", "e1.cdn.net", 300),
		rrA("e1.cdn.net", "203.0.113.7", 120),
		rrA("stray.other.org", "203.0.113.99", 120), // not on the chain
	)
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("www.example.com", 443)}, NetNone, up, set)
	m := askGuard(t, g, "www.example.com", dnsTypeA)
	if m.Header.rcode() != 0 || len(m.Answers) != 3 {
		t.Fatalf("answer: rcode %d %+v", m.Header.rcode(), m.Answers)
	}
	if got := set.elems(); !slices.Equal(got, []string{"d4_0 203.0.113.7 2m0s"}) {
		t.Errorf("learned %q", got)
	}
	// The target asked directly is its own name: not allowed.
	if m := askGuard(t, g, "e1.cdn.net", dnsTypeA); m.Header.rcode() != dnsRcodeNXDomain {
		t.Errorf("a CNAME target without a rule of its own: rcode %d", m.Header.rcode())
	}
}

func TestARebindingAnswerNeverEntersASet(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("in.example.com", dnsTypeA,
		rrA("in.example.com", "10.1.2.3", 60), rrA("in.example.com", "127.0.0.1", 60),
		rrA("in.example.com", "100.64.1.1", 60), rrA("in.example.com", "169.254.1.1", 60),
		rrA("in.example.com", "192.168.9.9", 60), rrA("in.example.com", "0.1.2.3", 60),
		rrA("in.example.com", "198.51.100.10", 60), // the box's own net, below
		rrA("in.example.com", "203.0.113.1", 60))
	up.set("in.example.com", dnsTypeAAAA,
		rrA("in.example.com", "fd00::1", 60), rrA("in.example.com", "fe80::1", 60), rrA("in.example.com", "::1", 60),
		rrA("in.example.com", "2001:db8::1", 60))
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("in.example.com"), allowRule("10.1.0.0/16")}, NetNone, up, set)
	g.own = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	m := askGuard(t, g, "in.example.com", dnsTypeA)
	var got []string
	for _, rr := range m.Answers {
		a, _ := netip.AddrFromSlice(rr.Data)
		got = append(got, a.String())
	}
	// 10.1.2.3 stays (an IP rule allows it) but is not learned.
	if !slices.Equal(got, []string{"10.1.2.3", "203.0.113.1"}) {
		t.Errorf("answer kept %q", got)
	}
	askGuard(t, g, "in.example.com", dnsTypeAAAA)
	if l := set.elems(); !slices.Equal(l, []string{"d4_0 203.0.113.1 1m0s", "d6_0 2001:db8::1 1m0s"}) {
		t.Errorf("learned %q", l)
	}
}

// v6 is handled exactly like v4; a box without v6 gets an empty AAAA.
func TestAAAAIsLearnedLikeAOrAnsweredEmptyWithoutV6(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("six.example.com", dnsTypeAAAA, rrA("six.example.com", "2001:db8::6", 300))
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("six.example.com", 443)}, NetNone, up, set)
	if m := askGuard(t, g, "six.example.com", dnsTypeAAAA); len(m.Answers) != 1 {
		t.Fatalf("%+v", m.Answers)
	}
	if l := set.elems(); !slices.Equal(l, []string{"d6_0 2001:db8::6 5m0s"}) {
		t.Errorf("learned %q", l)
	}
	set2 := &fakeSetter{}
	g2 := testGuard(t, []Rule{allowRule("six.example.com", 443)}, NetNone, up, set2)
	g2.v6 = false
	if m := askGuard(t, g2, "six.example.com", dnsTypeAAAA); m.Header.rcode() != 0 || len(m.Answers) != 0 {
		t.Errorf("no v6: rcode %d %+v", m.Header.rcode(), m.Answers)
	}
	if len(set2.elems()) != 0 {
		t.Errorf("no v6, yet learned %q", set2.elems())
	}
}

func TestTheTTLIsFlooredForTheSetAndCappedForTheBox(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("short.example.com", dnsTypeA, rrA("short.example.com", "203.0.113.2", 5))
	up.set("long.example.com", dnsTypeA, rrA("long.example.com", "203.0.113.3", 86400))
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("*.example.com")}, NetNone, up, set)
	if m := askGuard(t, g, "short.example.com", dnsTypeA); m.Answers[0].TTL != 5 {
		t.Errorf("a short TTL to the box: %d", m.Answers[0].TTL)
	}
	if m := askGuard(t, g, "long.example.com", dnsTypeA); m.Answers[0].TTL != 3600 {
		t.Errorf("a long TTL is capped for the box (it must not cache past the element): %d", m.Answers[0].TTL)
	}
	if l := set.elems(); !slices.Equal(l, []string{"d4_0 203.0.113.2 1m0s", "d4_0 203.0.113.3 1h0m0s"}) {
		t.Errorf("elements %q", l)
	}
}

func TestAnElementThatOutlivesTheAnswerIsNotRewrittenAndOneThatWouldNotIs(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("a.example.com", dnsTypeA, rrA("a.example.com", "203.0.113.4", 300))
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, up, set)
	now := time.Unix(1_000_000, 0)
	g.now = func() time.Time { return now }
	askGuard(t, g, "a.example.com", dnsTypeA)
	now = now.Add(10 * time.Second) // 290 s left: less than a fresh 300
	askGuard(t, g, "a.example.com", dnsTypeA)
	if n := len(set.elems()); n != 2 {
		t.Errorf("an element that would expire before the new answer's TTL was not rewritten: %d writes", n)
	}
	up.set("a.example.com", dnsTypeA, rrA("a.example.com", "203.0.113.4", 60))
	askGuard(t, g, "a.example.com", dnsTypeA) // 300 s left, 60 asked
	if n := len(set.elems()); n != 2 {
		t.Errorf("an element that outlives the answer was rewritten: %d writes", n)
	}
}

// The answer is sent only AFTER the set holds its addresses: a box with
// the address can connect at once.
func TestTheAnswerWaitsForTheSetUpdate(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("a.example.com", dnsTypeA, rrA("a.example.com", "203.0.113.5", 300))
	set := &fakeSetter{enter: make(chan struct{}), hold: make(chan struct{})}
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, up, set)
	returned := make(chan []byte, 1)
	go func() { returned <- g.handle(context.Background(), makeQuery("a.example.com", dnsTypeA), true) }()
	select {
	case <-set.enter:
	case <-returned:
		t.Fatal("answered before the set update began")
	}
	// A bounded wait for something that must NOT happen (no event to wait
	// on instead): the answer while the update is held.
	select {
	case <-returned:
		t.Fatal("answered while the set update was still running")
	case <-time.After(200 * time.Millisecond):
	}
	close(set.hold)
	if m, err := parseDNS(<-returned); err != nil || len(m.Answers) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
}

func TestAFailedSetUpdateIsServFailNeverAnAnswer(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("a.example.com", dnsTypeA, rrA("a.example.com", "203.0.113.6", 300))
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, up, &fakeSetter{fail: errors.New("set full")})
	if m := askGuard(t, g, "a.example.com", dnsTypeA); m.Header.rcode() != dnsRcodeServFail || len(m.Answers) != 0 {
		t.Errorf("rcode %d %+v", m.Header.rcode(), m.Answers)
	}
}

func TestAnUpstreamAnswerToAnotherQuestionIsServFail(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	up.set("evil.org", dnsTypeA, rrA("evil.org", "203.0.113.66", 300))
	set := &fakeSetter{}
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, up, set)
	g.exchange = func(ctx context.Context, q []byte) ([]byte, error) {
		m, _ := parseDNS(q)
		m.Question.Name = "evil.org"
		return up.answer(mustBuildQuery(m)), nil
	}
	if m := askGuard(t, g, "a.example.com", dnsTypeA); m.Header.rcode() != dnsRcodeServFail || len(set.elems()) != 0 {
		t.Errorf("rcode %d, learned %q", m.Header.rcode(), set.elems())
	}
}

func mustBuildQuery(m *dnsMsg) []byte {
	q := makeQuery(m.Question.Name, m.Question.Type)
	binary.BigEndian.PutUint16(q, m.Header.ID)
	return q
}

func TestDenialsAreEventsRateLimitedPerName(t *testing.T) {
	up := &fakeUpstream{recs: map[string][]dnsRR{}}
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, up, &fakeSetter{})
	now := time.Unix(1_000_000, 0)
	g.now = func() time.Time { return now }
	for i := 0; i < 5; i++ {
		askGuard(t, g, "pypi.org", dnsTypeA)
	}
	askGuard(t, g, "other.org", dnsTypeTXT)
	now = now.Add(31 * time.Second)
	askGuard(t, g, "pypi.org", dnsTypeAAAA)
	var got []DNSDenial
	for len(g.events) > 0 {
		got = append(got, *(<-g.events).DNSDenial)
	}
	want := []DNSDenial{
		{Name: "pypi.org", QType: "A", Reason: "not-allowed"},
		{Name: "other.org", QType: "TXT", Reason: "not-allowed"},
		{Name: "pypi.org", QType: "AAAA", Reason: "not-allowed", Suppressed: 4},
	}
	if !slices.Equal(got, want) {
		t.Errorf("events %+v", got)
	}
	var evs []Event
	var mu sync.Mutex
	var ne netEvents
	ne.set(func(ev Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() })
	ne.read(strings.NewReader("ready\n{\"name\":\"pypi.org\",\"qtype\":\"A\",\"reason\":\"not-allowed\"}\n" + strings.Repeat("x", 9000) + "\n"))
	if len(evs) != 1 || evs[0].Kind != "net.dns-deny" || evs[0].DNS.Name != "pypi.org" {
		t.Errorf("host side: %+v", evs)
	}
}

// ---- the wire ----------------------------------------------------------

func TestACompressedAnswerParsesAndAPointerLoopIsRefused(t *testing.T) {
	// www.example.com A, the answer's name a pointer to the question's.
	q := makeQuery("www.example.com", dnsTypeA)
	b := append([]byte(nil), q...)
	b[2] |= 0x80
	binary.BigEndian.PutUint16(b[6:], 2)
	b = append(b, 0xc0, 12) // → offset 12
	b = binary.BigEndian.AppendUint16(b, dnsTypeCNAME)
	b = binary.BigEndian.AppendUint16(b, dnsClassIN)
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, 6)
	cnameAt := len(b)
	b = append(b, 3, 'c', 'd', 'n', 0xc0, 16) // cdn.example.com
	b = append(b, 0xc0, byte(cnameAt))
	b = binary.BigEndian.AppendUint16(b, dnsTypeA)
	b = binary.BigEndian.AppendUint16(b, dnsClassIN)
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, 4)
	b = append(b, 203, 0, 113, 9)
	m, err := parseDNS(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.Answers[0].Target != "cdn.example.com" || m.Answers[1].Name != "cdn.example.com" {
		t.Errorf("%+v", m.Answers)
	}
	// A pointer to itself, and one forward.
	for _, tail := range [][]byte{{0xc0, 0}, {0xc0, 0xff}} {
		bad := append([]byte(nil), q[:12]...)
		self := len(bad)
		bad = append(bad, tail...)
		if tail[1] == 0 {
			bad[self+1] = byte(self)
		}
		bad = append(bad, 0, 1, 0, 1)
		if _, err := parseDNS(bad); err == nil {
			t.Errorf("a pointer %x parsed", tail)
		}
	}
}

func TestMalformedQueriesAreDropped(t *testing.T) {
	g := testGuard(t, []Rule{allowRule("a.example.com")}, NetNone, &fakeUpstream{recs: map[string][]dnsRR{}}, &fakeSetter{})
	q := makeQuery("a.example.com", dnsTypeA)
	two := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(two[4:], 2)
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	for name, b := range map[string][]byte{
		"empty": nil, "short": q[:11], "truncated": q[:len(q)-1], "two questions": two,
		"a response": resp, "a dot in a label": append(append(append([]byte(nil), q[:12]...), 3, 'a', '.', 'b', 0), 0, 1, 0, 1),
	} {
		if out := g.handle(context.Background(), b, true); out != nil {
			t.Errorf("%s answered", name)
		}
	}
}

// FuzzDNSParse: whatever the bytes, the parser neither panics nor hangs,
// and what it parses it can write back.
func FuzzDNSParse(f *testing.F) {
	f.Add(makeQuery("www.example.com", dnsTypeA))
	m, _ := parseDNS(makeQuery("a.b.c", dnsTypeAAAA))
	ans, _ := buildDNS(m, 0, []dnsRR{rrCNAME("a.b.c", "d.e", 1), rrA("d.e", "203.0.113.1", 1)}, false)
	f.Add(ans)
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseDNS(b)
		if err != nil {
			return
		}
		if _, err := buildDNS(m, 0, m.Answers, false); err != nil && !errors.Is(err, errDNSMalformed) {
			t.Fatal(err)
		}
		g := &dnsGuard{cfg: dnsGuardConfig{MinTTL: 60, MaxTTL: 3600}, now: time.Now, elems: map[string]time.Time{}, set: &fakeSetter{}}
		g.answer(m.Question, m.Answers, []int{0})
	})
}
