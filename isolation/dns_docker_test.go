package isolation

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Domain rules on real rootless docker boxes: the holder, the table read
// back, the resolver sidecar, the box. The upstream is a fakeUpstream on
// the host's private address (the bridge reaches it; only the resolver's
// marked socket gets past the chain to it). dnsProbeAddr is not reachable
// from a container, so where bwrap's tests connect, these read the allow
// set's packet counter: a connect that passed the wall through the set.

type dockerDomainBox struct {
	b  *dockerBox
	sc *RemoteScope
}

func startDockerDomainBox(t *testing.T, env *dockerEnv, spec Spec, up *fakeUpstream) *dockerDomainBox {
	t.Helper()
	d := newDockerDriver(DockerConfig{AgentPath: env.agent, NetHelper: env.helper}, env.agent)
	d.stateDir = t.TempDir()
	d.dnsUpstream = up.addr
	cli, _, err := d.cli()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := d.ready(t.Context(), cli)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.close)
	spec.Kind, spec.Image = KindDocker, env.base
	spec.Env = append(spec.Env, "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	if err := dockerRefuse(spec, d.cfg); err != nil {
		t.Fatal(err)
	}
	b, err := d.startBox(t.Context(), cli, inst, spec, env.agent, "box", true, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if rep, err := b.release(); err != nil || !rep.Clean {
			t.Errorf("release: %v %+v", err, rep)
		}
	})
	sc, err := Connect(t.Context(), b.link)
	if err != nil {
		t.Fatalf("%v\n%s", err, b.stderr.String())
	}
	t.Cleanup(func() { sc.Close() })
	return &dockerDomainBox{b: b, sc: sc}
}

func needDockerDomains(t *testing.T) (*dockerEnv, *fakeUpstream) {
	t.Helper()
	env := needNftHelper(t)
	priv := hostPrivateAddr()
	if priv == "" {
		t.Skip("this host has no private IPv4 address for the upstream")
	}
	return env, newFakeUpstream(t, priv)
}

func (x *dockerDomainBox) hits(t *testing.T) int {
	t.Helper()
	n, err := x.b.setHits(t.Context(), "d4_0")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (x *dockerDomainBox) tryDial(t *testing.T, addr string) error {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := x.sc.Dial(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

func TestADockerDomainBoxOpensOnlyTheAddressesItsAllowedNamesResolvedTo(t *testing.T) {
	env, up := needDockerDomains(t)
	up.set("allowed.test", dnsTypeA, rrA("allowed.test", dnsProbeAddr, 300))
	up.set("other.test", dnsTypeA, rrA("other.test", dnsProbeAddr, 300))
	x := startDockerDomainBox(t, env, Spec{Network: NetNone, Rules: []Rule{allowRule("allowed.test", 9)}}, up)
	if x.tryDial(t, dnsProbeAddr+":9") == nil {
		t.Error("the address was reached before its name resolved")
	}
	if n := x.hits(t); n != 0 {
		t.Errorf("a connect passed the set before its name resolved: %d", n)
	}
	m, err := boxQuery(t.Context(), x.sc, "udp", dnsGuardIP+":53", "other.test", dnsTypeA)
	if err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Errorf("a name no rule allows: %v %+v", err, m)
	}
	m, err = boxQuery(t.Context(), x.sc, "tcp", dnsGuardIP+":53", "allowed.test", dnsTypeA)
	if err != nil || !slices.Equal(answerAddrs(m), []string{dnsProbeAddr}) {
		t.Fatalf("the allowed name: %v %+v\n%s", err, m, x.b.stderr.String())
	}
	set, err := x.b.nft(t.Context(), nil, "list", "set", "inet", "box", "d4_0")
	if err != nil || !strings.Contains(string(set), dnsProbeAddr) {
		t.Fatalf("the allow set after the answer: %v %s", err, set)
	}
	x.tryDial(t, dnsProbeAddr+":10") // another port: the rule's only
	if n := x.hits(t); n != 0 {
		t.Errorf("a learned address passed on a port its rule does not name: %d", n)
	}
	x.tryDial(t, dnsProbeAddr+":9")
	if n := x.hits(t); n == 0 {
		t.Error("the allowed name's address did not pass the set")
	}
	if slices.Contains(up.asked(), "other.test/A") {
		t.Error("a refused name was forwarded upstream")
	}
}

func TestADockerBoxReachesNoResolverButItsOwn(t *testing.T) {
	env, up := needDockerDomains(t)
	up.set("free.test", dnsTypeA, rrA("free.test", dnsProbeAddr, 300))
	for _, n := range []Network{NetNone, NetEgress} {
		x := startDockerDomainBox(t, env, Spec{Network: n, Rules: []Rule{allowRule("allowed.test", 443), {Dir: "egress", Action: "deny", To: "blocked.test"}}}, up)
		for _, srv := range []string{"8.8.8.8:53", "10.0.2.3:53", up.addr} {
			for _, proto := range []string{"udp", "tcp"} {
				if m, err := boxQuery(t.Context(), x.sc, proto, srv, "free.test", dnsTypeA); err == nil {
					t.Errorf("%s: %s %s answered the box: rcode %d", n, proto, srv, m.Header.rcode())
				}
			}
		}
		if x.tryDial(t, "8.8.8.8:853") == nil {
			t.Errorf("%s: DNS over TLS reached", n)
		}
		if n == NetNone && x.tryDial(t, "1.1.1.1:443") == nil {
			t.Errorf("%s: DoH to an address no name resolved to", n)
		}
		if m, err := boxQuery(t.Context(), x.sc, "udp", dnsGuardIP+":53", "blocked.test", dnsTypeA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
			t.Errorf("%s: a deny rule: %v %+v", n, err, m)
		}
		// Nothing in the box takes the resolver's port, or sees its process.
		if x2, err := x.sc.Expose(t.Context(), "udp", dnsGuardIP+":53", nil); err == nil {
			x2.Close()
			t.Errorf("%s: the box took the resolver's port", n)
		}
		var out syncBuf
		p, err := x.sc.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "cat /proc/[0-9]*/cmdline | tr '\\0' ' '; echo; cat /etc/resolv.conf"}, Stdout: &out, Stderr: &out})
		if err != nil {
			t.Fatal(err)
		}
		p.Wait()
		if s := out.String(); strings.Contains(s, " dns {") || !strings.Contains(s, "nameserver "+dnsGuardIP) {
			t.Errorf("%s: the box sees its resolver's process, or another resolver:\n%s", n, s)
		}
	}
}

// Through a LocalHost: the probe measured net.domains (a real box), a
// Spec with domain rules runs, and its denials are host events.
func TestADockerHostMeasuresNetDomainsAndReportsDenials(t *testing.T) {
	env, up := needDockerDomains(t)
	var mu sync.Mutex
	var evs []Event
	h := dockerHost(t, env, true, func(c *LocalHostConfig) {
		c.OnEvent = func(ev Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }
	})
	p := h.docker.cachedProbe()
	if !p.Meets(GNetDomains) {
		t.Fatalf("net.domains not measured: %v", p.Detail)
	}
	h.docker.dnsUpstream = up.addr
	spec := dockerSpec(NetNone)
	spec.Rules = []Rule{allowRule("allowed.test", 443)}
	b := acquireDocker(t, h, spec)
	if m, err := boxQuery(t.Context(), b, "udp", dnsGuardIP+":53", "pypi.org", dnsTypeAAAA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Fatalf("%v %+v", err, m)
	}
	// The real sidecar's flush (its stdin, docker's -i attach): once it
	// returns the denial is an event, with no wait of the test's own.
	flushStart := time.Now()
	h.box(b.ID()).st.NetFlush()
	if d := time.Since(flushStart); d >= netFlushTimeout {
		t.Errorf("the resolver's flush ran out (%s): its marker never came back", d)
	}
	mu.Lock()
	got := slices.ContainsFunc(evs, func(e Event) bool {
		return e.Kind == "net.dns-deny" && e.DNS != nil && e.DNS.Name == "pypi.org" && e.DNS.QType == "AAAA" && e.Access != nil && e.Access.Box == b.ID()
	})
	mu.Unlock()
	if !got {
		t.Errorf("no net.dns-deny for pypi.org after a flush: %+v", evs)
	}
	if !denialInRecord(t, b, "pypi.org") {
		t.Error("the denial is not in the box's record (Box.Events)")
	}
	plain := dockerHost(t, env, false, nil)
	spec.Image = testDockerBase
	if _, _, err := plain.Acquire(t.Context(), spec); err == nil {
		t.Error("domain rules ran with no NetHelper")
	}
}
