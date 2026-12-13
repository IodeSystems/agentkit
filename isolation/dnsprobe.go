package isolation

// The net.domains measurement (guarantee.go: GNetDomains). It is claimed
// only where it was MEASURED, on a real box of the driver's with the real
// resolver and chain: a name an allow rule names resolves (through the
// box's own resolver, to an upstream the measurement owns) and its address
// enters the allow set (bwrap: and a connect to it lands), while a name no
// rule names is NXDOMAIN and the address, before its name resolved, is
// refused. Nothing here needs the internet: the upstream is an in-process
// resolver of this package, on an address the box reaches.
//
// bwrap measures it per LocalHost (bwrapHost: the measurement needs the
// host's box agent, which the registered driver has no path to), lazily,
// the first time a Spec or a Policy asks for domain rules: a host that
// never does starts no measuring box. docker measures it with net.policy,
// in its probe (docker.go: measure).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// dnsProbeName is the name the measurement allows; dnsProbeOther one
	// it does not. .invalid never resolves anywhere real (RFC 6761).
	dnsProbeName  = "allowed.agentkit-probe.invalid"
	dnsProbeOther = "other.agentkit-probe.invalid"
	// dnsProbeAddr is the non-private address the probe name resolves to:
	// TEST-NET-1, which bwrap's measuring box maps to the host's loopback.
	dnsProbeAddr = "192.0.2.1"
)

// probeUpstream is the measurement's upstream: dnsProbeName's A is
// dnsProbeAddr, every other name NXDOMAIN. UDP and TCP on one port.
type probeUpstream struct {
	port int
	uc   *net.UDPConn
	tl   *net.TCPListener
}

func newProbeUpstream(ip string) (*probeUpstream, error) {
	for range 20 {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			return nil, err
		}
		port := uc.LocalAddr().(*net.UDPAddr).Port
		tl, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(ip), Port: port})
		if err != nil {
			uc.Close()
			continue
		}
		u := &probeUpstream{port: port, uc: uc, tl: tl}
		go u.serveUDP()
		go u.serveTCP()
		return u, nil
	}
	return nil, errors.New("no port free for UDP and TCP both")
}

func (u *probeUpstream) Close() { u.uc.Close(); u.tl.Close() }

func (u *probeUpstream) answer(q []byte) []byte {
	m, err := parseDNS(q)
	if err != nil || m.Header.qr() {
		return nil
	}
	rc, ans := dnsRcodeNXDomain, []dnsRR(nil)
	if m.Question.Name == dnsProbeName {
		rc = dnsRcodeOK
		if m.Question.Type == dnsTypeA {
			ans = []dnsRR{{Name: dnsProbeName, Type: dnsTypeA, Class: dnsClassIN, TTL: 300, Data: netip.MustParseAddr(dnsProbeAddr).AsSlice()}}
		}
	}
	b, _ := buildDNS(m, rc, ans, false)
	return b
}

func (u *probeUpstream) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, from, err := u.uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if out := u.answer(buf[:n]); out != nil {
			_, _ = u.uc.WriteToUDP(out, from)
		}
	}
}

func (u *probeUpstream) serveTCP() {
	for {
		c, err := u.tl.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			q, err := readTCPMsg(c, 4096)
			if err != nil {
				return
			}
			if out := u.answer(q); out != nil {
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}
		}()
	}
}

// boxQuery asks the box's resolver, from INSIDE the box (a dial of the box
// agent's, as any box process would), over network.
func boxQuery(ctx context.Context, sc Scope, network, server, name string, qtype uint16) (*dnsMsg, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := sc.Dial(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	q := makeDNSQuery(name, qtype)
	type res struct {
		b   []byte
		err error
	}
	got := make(chan res, 1)
	go func() {
		if network == "udp" {
			if _, err := c.Write(q); err != nil {
				got <- res{err: err}
				return
			}
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			got <- res{buf[:n], err}
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			got <- res{err: err}
			return
		}
		b, err := readTCPMsg(c, dnsMaxMsg)
		got <- res{b, err}
	}()
	select {
	case r := <-got:
		if r.err != nil {
			return nil, r.err
		}
		m, err := parseDNS(r.b)
		if err != nil {
			return nil, err
		}
		if m.Header.ID != binary.BigEndian.Uint16(q) {
			return nil, errors.New("an answer to another query")
		}
		return m, nil
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

// makeDNSQuery is a query for name and qtype, RD set, a random id.
func makeDNSQuery(name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], uint16(time.Now().UnixNano()))
	binary.BigEndian.PutUint16(b[2:], 0x0100)
	binary.BigEndian.PutUint16(b[4:], 1)
	b, _ = appendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, dnsClassIN)
}

// answerAddrs is m's A and AAAA addresses.
func answerAddrs(m *dnsMsg) []string {
	var out []string
	for _, rr := range m.Answers {
		if rr.Type == dnsTypeA || rr.Type == dnsTypeAAAA {
			if a, ok := netip.AddrFromSlice(rr.Data); ok {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// measureDomainBox is the measurement on a box started for it: target
// (dnsProbeAddr:port) refused before its name resolved, the other name
// NXDOMAIN, the allowed one answered with dnsProbeAddr, then (connect) a
// connect to target accepted by accepted.
func measureDomainBox(ctx context.Context, sc Scope, target string, connect bool, accepted func() bool) error {
	dial := func(addr string) error {
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		c, err := sc.Dial(dctx, "tcp", addr)
		if err == nil {
			c.Close()
		}
		return err
	}
	if dial(target) == nil {
		return fmt.Errorf("%s was reached before any name resolved to it", target)
	}
	server := dnsGuardIP + ":53"
	m, err := boxQuery(ctx, sc, "udp", server, dnsProbeOther, dnsTypeA)
	if err != nil {
		return fmt.Errorf("the box's resolver did not answer: %w", err)
	}
	if m.Header.rcode() != dnsRcodeNXDomain {
		return fmt.Errorf("a name no rule allows was answered (rcode %d)", m.Header.rcode())
	}
	m, err = boxQuery(ctx, sc, "tcp", server, dnsProbeName, dnsTypeA)
	if err != nil {
		return fmt.Errorf("the box's resolver did not answer over tcp: %w", err)
	}
	if got := answerAddrs(m); m.Header.rcode() != 0 || !slices.Equal(got, []string{dnsProbeAddr}) {
		return fmt.Errorf("the allowed name resolved to %v (rcode %d)", got, m.Header.rcode())
	}
	if connect {
		if err := dial(target); err != nil {
			return fmt.Errorf("the allowed name's address was refused: %w", err)
		}
		if accepted != nil && !accepted() {
			return errors.New("the connect to the allowed name's address did not arrive")
		}
	}
	return nil
}

// ---- bwrap, per host --------------------------------------------------

// bwrapHost is a LocalHost's bwrap: the registered driver, with the
// net.domains claim this host measured (it needs the host's agent).
type bwrapHost struct {
	bwrapDriver
	agent string

	mu  sync.Mutex
	dom *domainMeasure
}

type domainMeasure struct {
	ok  bool
	why string
}

func (d *bwrapHost) cachedProbe() Probe { return d.withDomains(probeKind(KindBwrap)) }
func (d *bwrapHost) Probe() Probe       { return d.withDomains(d.bwrapDriver.Probe()) }
func (d *bwrapHost) Reprobe() Probe     { return d.withDomains(d.bwrapDriver.Reprobe()) }
func (d *bwrapHost) clearProbe() {
	d.mu.Lock()
	d.dom = nil
	d.mu.Unlock()
}

// withDomains adds net.domains when this host measured it.
func (d *bwrapHost) withDomains(p Probe) Probe {
	d.mu.Lock()
	m := d.dom
	d.mu.Unlock()
	return claimDomains(p, m)
}

// claimDomains is p with net.domains claimed (Probed) when m measured it,
// else a Detail saying why not.
func claimDomains(p Probe, m *domainMeasure) Probe {
	if !p.Available {
		return p
	}
	why := "not measured yet (measured the first time a Spec has domain rules)"
	if m != nil {
		why = m.why
	}
	if m != nil && m.ok && slices.Contains(p.Guarantees, GNetPolicy) {
		p.Guarantees = append(slices.Clone(p.Guarantees), GNetDomains)
		prov := make(map[Guarantee]Provenance, len(p.Provenance)+1)
		for g, v := range p.Provenance {
			prov[g] = v
		}
		prov[GNetDomains] = Probed
		p.Provenance = prov
		why = dockerMeasured
	}
	det := make(map[string]string, len(p.Detail)+1)
	for k, v := range p.Detail {
		det[k] = v
	}
	det["net.domains"] = why
	p.Detail = det
	return p
}

// narrowBox: a Spec with domain rules needs net.domains measured here.
func (d *bwrapHost) narrowBox(p Probe, spec Spec) Probe { return narrowDomains(p, spec) }

func narrowDomains(p Probe, spec Spec) Probe {
	if p.Available && hasDomainRules(spec) && !slices.Contains(p.Guarantees, GNetDomains) {
		p.Available = false
		p.Reason = "domain rules need net.domains, which is not measured here: " + p.Detail["net.domains"]
	}
	return p
}

// wantsDomains is whether a pick for spec (under the host's floor) needs
// net.domains measured: domain rules, or a policy that names it.
func wantsDomains(spec Spec, floor Policy) bool {
	if hasDomainRules(spec) {
		return true
	}
	pols := []Policy{floor}
	if spec.Policy != nil {
		pols = append(pols, *spec.Policy)
	}
	for _, p := range pols {
		if slices.Contains(p.Require, GNetDomains) || slices.Contains(p.Prefer, GNetDomains) {
			return true
		}
	}
	return false
}

// ensureMeasured measures net.domains once (until clearProbe).
func (d *bwrapHost) ensureMeasured(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dom != nil {
		return
	}
	m := &domainMeasure{}
	if err := d.measure(ctx); err != nil {
		m.why = err.Error()
	} else {
		m.ok = true
	}
	d.dom = m
}

// measure starts a NetNone box allowing dnsProbeName on one port, its
// resolver's upstream a probeUpstream on the host's loopback and
// dnsProbeAddr mapped to that loopback (pasta), and measures it.
func (d *bwrapHost) measure(ctx context.Context) error {
	if d.agent == "" {
		return errors.New("no box agent (LocalHostConfig.AgentPath): the resolver is its dns mode")
	}
	if p := probeKind(KindBwrap); !p.Available || !slices.Contains(p.Guarantees, GNetPolicy) {
		return errors.New("bwrap here has no net.policy (pasta and nft)")
	}
	up, err := newProbeUpstream("127.0.0.1")
	if err != nil {
		return err
	}
	defer up.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	hits := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			select {
			case hits <- struct{}{}:
			default:
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	spec := Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"},
		Rules: []Rule{{Dir: "egress", Action: "allow", To: dnsProbeName, Ports: []PortRange{{From: port}}, Proto: "tcp"}}}
	st, err := d.startWith(ctx, spec, d.agent, bwrapNetOpts{upstream: fmt.Sprintf("%s:%d", dnsProbeAddr, up.port), mapLoopback: dnsProbeAddr})
	if err != nil {
		return err
	}
	defer func() { _ = st.Kill(); _ = st.Wait(); _, _ = st.Release() }()
	sc, err := Connect(ctx, st.Link)
	if err != nil {
		return fmt.Errorf("the measuring box did not answer: %v: %s", err, stderrOf(st))
	}
	defer sc.Close()
	accepted := func() bool {
		select {
		case <-hits:
			return true
		case <-time.After(3 * time.Second):
			return false
		}
	}
	return measureDomainBox(ctx, sc, fmt.Sprintf("%s:%d", dnsProbeAddr, port), true, accepted)
}
