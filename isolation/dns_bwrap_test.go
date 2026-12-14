package isolation

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Domain rules on real bwrap boxes: pasta, nft, the real resolver (the
// test binary's dns mode, TestMain) and the real chain. No internet: the
// upstream is a fakeUpstream on the host's loopback, and pasta maps
// dnsProbeAddr (TEST-NET-1, not a private range) to that loopback, so a
// host listener is an "internet" address the box can reach only through
// an allow set.

func needDomainBwrap(t *testing.T) {
	t.Helper()
	needBwrap(t, NetEgress)
	if findNft() == "" {
		t.Skip("no nft")
	}
}

// domainBox is a running bwrap box with domain rules.
type domainBox struct {
	sc  *RemoteScope
	st  *Started
	up  *fakeUpstream
	mu  sync.Mutex
	evs []Event
}

func (b *domainBox) events() []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.evs)
}

func startDomainBox(t *testing.T, spec Spec, up *fakeUpstream) *domainBox {
	t.Helper()
	spec.Kind = KindBwrap
	spec.Env = append(spec.Env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
	st, err := bwrapDriver{}.startWith(t.Context(), spec, agentPath(t),
		bwrapNetOpts{upstream: fmt.Sprintf("%s:%d", dnsProbeAddr, up.port), mapLoopback: dnsProbeAddr})
	if err != nil {
		t.Fatal(err)
	}
	b := &domainBox{st: st, up: up}
	if st.OnNetEvent != nil {
		st.OnNetEvent(func(ev Event) { b.mu.Lock(); b.evs = append(b.evs, ev); b.mu.Unlock() })
	}
	sc, err := Connect(t.Context(), st.Link)
	if err != nil {
		st.Kill()
		st.Wait()
		st.Release()
		t.Fatalf("%v\n%s", err, st.Stderr())
	}
	b.sc = sc
	t.Cleanup(func() {
		sc.Close()
		st.Kill()
		st.Wait()
		if rep, err := st.Release(); err != nil || !rep.Clean {
			t.Errorf("release: %v %+v", err, rep)
		}
	})
	return b
}

// echoListener is a host loopback listener that echoes; its port is what
// the box dials at dnsProbeAddr.
func echoListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (b *domainBox) dial(t *testing.T, addr string) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	return b.sc.Dial(ctx, "tcp", addr)
}

// echoes reports whether c carries a line both ways.
func echoes(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "ping\n"
}

func (b *domainBox) query(t *testing.T, network, server, name string, qtype uint16) (*dnsMsg, error) {
	t.Helper()
	return boxQuery(t.Context(), b.sc, network, server, name, qtype)
}

func TestADomainAllowlistBoxConnectsOnlyWhereItsAllowedNamesResolved(t *testing.T) {
	needDomainBwrap(t)
	up := newFakeUpstream(t, "127.0.0.1")
	port, other := echoListener(t), echoListener(t)
	up.set("allowed.test", dnsTypeA, rrA("allowed.test", dnsProbeAddr, 300))
	up.set("other.test", dnsTypeA, rrA("other.test", dnsProbeAddr, 300))
	b := startDomainBox(t, Spec{Network: NetNone, Rules: []Rule{allowRule("allowed.test", port)}}, up)
	target := fmt.Sprintf("%s:%d", dnsProbeAddr, port)

	if c, err := b.dial(t, target); err == nil {
		c.Close()
		t.Fatal("the address was reached before any allowed name resolved to it")
	}
	c, err := b.dial(t, fmt.Sprintf("allowed.test:%d", port))
	if err != nil {
		t.Fatalf("the allowed name: %v\n%s", err, b.st.Stderr())
	}
	if !echoes(c) {
		t.Error("the allowed name's connection carries nothing")
	}
	c.Close()
	// The rule's port only: the same address on another port is refused.
	if c, err := b.dial(t, fmt.Sprintf("%s:%d", dnsProbeAddr, other)); err == nil {
		c.Close()
		t.Error("a learned address opened a port its rule does not name")
	}
	if c, err := b.dial(t, fmt.Sprintf("other.test:%d", port)); err == nil {
		c.Close()
		t.Error("a name no rule allows connected")
	}
	m, err := b.query(t, "udp", dnsGuardIP+":53", "other.test", dnsTypeA)
	if err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Errorf("a name no rule allows: %v %+v", err, m)
	}
	if slices.Contains(up.asked(), "other.test/A") {
		t.Error("a refused name was forwarded upstream")
	}
	if !waitFor(5*time.Second, func() bool {
		return slices.ContainsFunc(b.events(), func(e Event) bool {
			return e.Kind == "net.dns-deny" && e.DNS != nil && e.DNS.Name == "other.test" && e.DNS.Reason == "not-allowed"
		})
	}) {
		t.Fatalf("no net.dns-deny for other.test: %+v", b.events())
	}
}

// waitFor polls cond until it holds or timeout passes: for an effect that
// crosses a process (a FIFO, a goroutine, the kernel's timer) with no hook
// to wait on.
func waitFor(timeout time.Duration, cond func() bool) bool {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(timeout)
	for !cond() {
		select {
		case <-deadline:
			return cond()
		case <-tick.C:
		}
	}
	return true
}

func TestAWildcardRuleAllowsSubdomainsButNotItsApexInABox(t *testing.T) {
	needDomainBwrap(t)
	up := newFakeUpstream(t, "127.0.0.1")
	up.set("a.zone.test", dnsTypeA, rrA("a.zone.test", dnsProbeAddr, 300))
	up.set("zone.test", dnsTypeA, rrA("zone.test", dnsProbeAddr, 300))
	b := startDomainBox(t, Spec{Network: NetNone, Rules: []Rule{allowRule("*.zone.test", 9)}}, up)
	if m, err := b.query(t, "udp", dnsGuardIP+":53", "A.Zone.Test.", dnsTypeA); err != nil || !slices.Equal(answerAddrs(m), []string{dnsProbeAddr}) {
		t.Errorf("a subdomain (mixed case): %v %+v", err, m)
	}
	if m, err := b.query(t, "udp", dnsGuardIP+":53", "zone.test", dnsTypeA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Errorf("the apex: %v %+v", err, m)
	}
}

// An allowed name answered with a private or loopback address never opens
// it: the guard strips the address, and the chain's private reject sits
// ahead of the sets anyway.
func TestAnAllowedNameResolvingPrivateIsStillRefused(t *testing.T) {
	needDomainBwrap(t)
	priv := hostPrivateAddr()
	if priv == "" {
		t.Skip("no private address on this host")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(priv, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	up := newFakeUpstream(t, "127.0.0.1")
	up.set("rebind.test", dnsTypeA, rrA("rebind.test", priv, 300), rrA("rebind.test", "127.0.0.1", 300), rrA("rebind.test", "10.9.9.9", 300))
	for _, n := range []Network{NetNone, NetEgress} {
		b := startDomainBox(t, Spec{Network: n, Rules: []Rule{allowRule("rebind.test")}}, up)
		m, err := b.query(t, "udp", dnsGuardIP+":53", "rebind.test", dnsTypeA)
		if err != nil {
			t.Fatal(err)
		}
		if got := answerAddrs(m); len(got) != 0 {
			t.Errorf("%s: private answers reached the box: %v", n, got)
		}
		if c, err := b.dial(t, fmt.Sprintf("rebind.test:%d", port)); err == nil {
			c.Close()
			t.Errorf("%s: an allowed name opened a private address", n)
		}
		if c, err := b.dial(t, net.JoinHostPort(priv, fmt.Sprint(port))); err == nil {
			c.Close()
			t.Errorf("%s: the private address was reached", n)
		}
	}
}

// The box reaches no resolver but its own: not a public one (UDP, TCP),
// not DNS-over-TLS, not DoH to an address no name resolved to, not the
// upstream itself, not pasta's DNS forward.
func TestABoxReachesNoResolverButItsOwn(t *testing.T) {
	needDomainBwrap(t)
	up := newFakeUpstream(t, "127.0.0.1")
	up.set("free.test", dnsTypeA, rrA("free.test", dnsProbeAddr, 300))
	for _, n := range []Network{NetNone, NetEgress} {
		b := startDomainBox(t, Spec{Network: n, Rules: []Rule{allowRule("allowed.test", 443), {Dir: "egress", Action: "deny", To: "blocked.test"}}}, up)
		for _, srv := range []string{"8.8.8.8:53", "1.1.1.1:53", dnsAddr + ":53", fmt.Sprintf("%s:%d", dnsProbeAddr, up.port)} {
			for _, proto := range []string{"udp", "tcp"} {
				if srv == fmt.Sprintf("%s:%d", dnsProbeAddr, up.port) && n == NetEgress {
					continue // a test-only address on a non-53 port: under egress it is "the internet"
				}
				if m, err := b.query(t, proto, srv, "free.test", dnsTypeA); err == nil {
					t.Errorf("%s: %s %s answered the box: rcode %d", n, proto, srv, m.Header.rcode())
				}
			}
		}
		if c, err := b.dial(t, "8.8.8.8:853"); err == nil {
			c.Close()
			t.Errorf("%s: DNS over TLS reached", n)
		}
		if n == NetNone {
			if c, err := b.dial(t, "1.1.1.1:443"); err == nil {
				c.Close()
				t.Errorf("%s: DoH to an address no name resolved to", n)
			}
		}
		if m, err := b.query(t, "tcp", dnsGuardIP+":53", "blocked.test", dnsTypeA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
			t.Errorf("%s: a deny rule: %v %+v", n, err, m)
		}
		m, err := b.query(t, "udp", dnsGuardIP+":53", "free.test", dnsTypeA)
		wantFree := n == NetEgress // an unmatched name: forwarded under egress, NXDOMAIN under none
		if err != nil || (m.Header.rcode() == 0) != wantFree {
			t.Errorf("%s: an unmatched name: %v %+v", n, err, m)
		}
	}
}

// Only a NEW connect needs a live element: an established flow outlives
// its address's expiry, a new connect to that address is refused after.
func TestAnEstablishedFlowOutlivesItsElementButANewConnectIsRefused(t *testing.T) {
	needDomainBwrap(t)
	old := dnsMinTTL
	dnsMinTTL = time.Second
	defer func() { dnsMinTTL = old }()
	up := newFakeUpstream(t, "127.0.0.1")
	port := echoListener(t)
	up.set("short.test", dnsTypeA, rrA("short.test", dnsProbeAddr, 1))
	b := startDomainBox(t, Spec{Network: NetNone, Rules: []Rule{allowRule("short.test", port)}}, up)
	c, err := b.dial(t, fmt.Sprintf("short.test:%d", port))
	if err != nil {
		t.Fatalf("%v\n%s", err, b.st.Stderr())
	}
	defer c.Close()
	if !echoes(c) {
		t.Fatal("no echo")
	}
	// Wait for the element's expiry by its effect: no hook reports it.
	target := fmt.Sprintf("%s:%d", dnsProbeAddr, port)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(20 * time.Second)
	for {
		nc, err := b.dial(t, target)
		if err != nil {
			break
		}
		nc.Close()
		select {
		case <-deadline:
			t.Fatal("the address was still open 20 s after a 1 s element")
		case <-tick.C:
		}
	}
	if !echoes(c) {
		t.Error("the established flow died with its element")
	}
}

// Nothing in the box can change its resolver or its sets: no nft over
// the netns, no bind of the resolver's port, no sight of its config or
// its process; and the resolver still filters after the tries.
func TestTheBoxCannotRewriteItsResolverOrSets(t *testing.T) {
	needDomainBwrap(t)
	up := newFakeUpstream(t, "127.0.0.1")
	up.set("allowed.test", dnsTypeA, rrA("allowed.test", dnsProbeAddr, 300))
	b := startDomainBox(t, Spec{Network: NetNone, Rules: []Rule{allowRule("allowed.test", 9)}}, up)
	cfgs, _ := filepath.Glob(filepath.Join(mustCacheDir(t), "agentkit-isolation", "box-*", "dns.json"))
	if len(cfgs) == 0 {
		t.Fatal("no resolver config on the host")
	}
	script := "nft=" + findNft() + `
$nft add element inet box d4_0 '{ 192.0.2.9 }' 2>/dev/null && echo SET-WRITTEN
$nft flush ruleset 2>/dev/null && echo FLUSHED
for f in ` + strings.Join(cfgs, " ") + `; do test -e "$f" && echo CONFIG-SEEN; done
for p in /proc/[0-9]*; do [ "$p" = /proc/$$ ] || { echo; tr '\0' ' ' < $p/cmdline; }; done 2>/dev/null
echo
echo end`
	var out syncBuf
	p, err := b.sc.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	// The resolver's argv is "<agent> dns <scratch>/dns.json -- bwrap ...":
	// a process list that shows it shows the guard.
	if s := out.String(); strings.Contains(s, "WRITTEN") || strings.Contains(s, "FLUSHED") || strings.Contains(s, "SEEN") ||
		strings.Contains(s, "dns.json --") || !strings.Contains(s, agentInBox+" box") || !strings.Contains(s, "end") {
		t.Errorf("the box reached its resolver:\n%s", s)
	}
	for _, proto := range []string{"udp", "tcp"} {
		x, err := b.sc.Expose(t.Context(), proto, dnsGuardIP+":53", func(context.Context) (Conn, error) { return nil, errors.New("no") })
		if err == nil {
			x.Close()
			t.Errorf("the box took the resolver's %s port", proto)
		}
	}
	if m, err := b.query(t, "udp", dnsGuardIP+":53", "allowed.test", dnsTypeA); err != nil || !slices.Equal(answerAddrs(m), []string{dnsProbeAddr}) {
		t.Errorf("after the tries: %v %+v", err, m)
	}
	if m, err := b.query(t, "udp", dnsGuardIP+":53", "evil.test", dnsTypeA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Errorf("after the tries: %v %+v", err, m)
	}
}

func mustCacheDir(t *testing.T) string {
	d, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	return d
}

func TestDomainRulesAreRefusedOnTheOneShotPath(t *testing.T) {
	_, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Rules: []Rule{allowRule("github.com")}}, ExecSpec{Argv: []string{"true"}})
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Errorf("a one-shot with domain rules (no resolver): %v", err)
	}
}

// Through a LocalHost: net.domains measured on first need and claimed,
// the box runs, and its denials are the host's events with the box's id.
func TestALocalHostMeasuresNetDomainsAndReportsDenialsAsEvents(t *testing.T) {
	needDomainBwrap(t)
	var mu sync.Mutex
	var evs []Event
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: func(ev Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	spec := Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"},
		Policy: &Policy{Require: []Guarantee{GNetDomains}}, Rules: []Rule{allowRule("*.github.io")}}
	box, res, err := h.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), box.ID(), ReleaseOptions{Discard: true})
	if !slices.Contains(res.Delivered, GNetDomains) {
		t.Errorf("net.domains not delivered: %+v", res)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "github.io") {
		t.Errorf("the user-zone wildcard was not warned: %q", res.Warnings)
	}
	if m, err := boxQuery(t.Context(), box, "udp", dnsGuardIP+":53", "pypi.org", dnsTypeA); err != nil || m.Header.rcode() != dnsRcodeNXDomain {
		t.Fatalf("%v %+v", err, m)
	}
	// The real resolver's flush (its control FIFO): once it returns the
	// denial is an event, with no wait of the test's own.
	flushStart := time.Now()
	h.box(box.ID()).st.NetFlush()
	if d := time.Since(flushStart); d >= netFlushTimeout {
		t.Errorf("the resolver's flush ran out (%s): its marker never came back", d)
	}
	mu.Lock()
	got := slices.ContainsFunc(evs, func(e Event) bool {
		return e.Kind == "net.dns-deny" && e.DNS != nil && e.DNS.Name == "pypi.org" && e.Access != nil && e.Access.Box == box.ID()
	})
	mu.Unlock()
	if !got {
		t.Fatalf("no net.dns-deny for pypi.org with the box's id after a flush: %+v", evs)
	}
	if !denialInRecord(t, box, "pypi.org") {
		t.Error("the denial is not in the box's record (Box.Events)")
	}
	p := h.bwrap.cachedProbe()
	if !p.Meets(GNetDomains) {
		t.Errorf("the host's bwrap probe after the measurement: %+v", p)
	}
}
