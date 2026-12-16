package isolation

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// The broker in a real rootless docker container: the same path as
// bwrap's (the box agent listens in the container's own network namespace,
// each connection ferried over the box's link to its binding), which the
// kind table called "not measured" until this. Skipped without rootless
// docker or the pinned image (needDocker). The containers are the
// dockerHost's, released with Discard, and its Cleanup checks that its
// instance's label left none; the test makes nothing else in docker.

// A docker box with Spec.Broker reaches its route at $ISOLATION_BROKER in
// every network mode the host can run; a second docker box (without the
// broker, at the same in-box port; under full, also at the broker box's
// own bridge address) and the host itself reach no listener; and only
// the broker box's calls are recorded as its.
func TestADockerBoxReachesItsBrokerRouteAndNoOtherBoxOrTheHostDoes(t *testing.T) {
	env := needDocker(t)
	modes := []Network{NetNone, NetFull}
	if env.helper != "" {
		modes = append(modes, NetEgress)
	}
	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			u := newUpstream(t, nil)
			cred := "ghs-run-" + newTestToken(t)
			route := testRoute(u, "gh", "/x")
			route.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
				return http.Header{"Authorization": {"Bearer " + cred}}, nil
			}
			port := freePort(t)
			br, err := NewBroker(BrokerConfig{Port: port, Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{route}})
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var recorded []string
			h := dockerHost(t, env, env.helper != "", func(c *LocalHostConfig) {
				c.Broker = br
				c.OnEvent = func(ev Event) {
					if ev.Kind == "net.broker" && ev.Access != nil {
						mu.Lock()
						recorded = append(recorded, ev.Access.Box)
						mu.Unlock()
					}
				}
			})
			with := dockerSpec(mode)
			with.Broker = []string{"gh"}
			a := acquireDocker(t, h, with)
			other := acquireDocker(t, h, dockerSpec(mode))
			p := strconv.Itoa(port)

			// The box's own route: the upstream answered, the credential
			// masked in what came back.
			out, code := sh(t, a, `echo "url=$ISOLATION_BROKER"; wget -q -T 10 -O - "$ISOLATION_BROKER/gh/x"; echo " rc=$?"`)
			if code != 0 || !strings.Contains(out, "url=http://127.0.0.1:"+p+"\n") || !strings.Contains(out, "path=/x auth=*** rc=0") ||
				strings.Contains(out, cred) {
				t.Fatalf("the broker box's call: exit %d: %q", code, out)
			}
			// A path the route does not have: refused by the broker, not
			// sent upstream.
			hits := u.hits.Load()
			if out, _ := sh(t, a, `wget -q -T 10 -O - "$ISOLATION_BROKER/gh/admin"; echo " rc=$?"`); strings.Contains(out, "rc=0") || u.hits.Load() != hits {
				t.Errorf("a path off the route: %q (upstream hits %d -> %d)", out, hits, u.hits.Load())
			}

			// Another box: its own loopback at the same port has no
			// listener (the broker's is the broker box's namespace's).
			reach := func(b Box, addr string) string {
				t.Helper()
				out, _ := sh(t, b, `wget -q -T 5 -O - "http://`+addr+`/gh/x" 2>&1; echo " rc=$?"`)
				return out
			}
			if out := reach(other, "127.0.0.1:"+p); strings.Contains(out, "rc=0") || strings.Contains(out, "path=") {
				t.Errorf("a box without the broker reached one: %q", out)
			}
			if mode == NetFull {
				// On the bridge the broker box has an address the other
				// box can route to; the listener is on its loopback only.
				ipOut, _ := sh(t, a, `ip -4 -o addr show | awk '$2 != "lo" {print $4}' | cut -d/ -f1`)
				ip := strings.Fields(ipOut)
				if len(ip) == 0 || net.ParseIP(ip[0]) == nil || net.ParseIP(ip[0]).IsLoopback() {
					t.Fatalf("the broker box's address: %q", ipOut)
				}
				// The control: a listener of the box's own on every
				// address, which the other box must reach, or the bridge
				// lets nothing through and there is nothing to measure.
				ctl := strconv.Itoa(freePort(t))
				lp, err := a.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo ctl-ok | nc -l -p ` + ctl}})
				if err != nil {
					t.Fatal(err)
				}
				defer lp.Signal(syscall.SIGKILL)
				got, _ := sh(t, other, `for i in 1 2 3 4 5 6 7 8 9 10; do nc -w 2 `+ip[0]+` `+ctl+` </dev/null && break; done`)
				if !strings.Contains(got, "ctl-ok") {
					t.Skipf("box %s does not reach box %s's own listener on the bridge (%s:%s) either: %q", other.ID(), a.ID(), ip[0], ctl, got)
				}
				if out := reach(other, net.JoinHostPort(ip[0], p)); strings.Contains(out, "rc=0") || strings.Contains(out, "path=") {
					t.Errorf("another box reached the broker box's listener at %s: %q", ip[0], out)
				}
			}
			// The host: nothing listens on its loopback at the port.
			if c, err := net.Dial("tcp", "127.0.0.1:"+p); err == nil {
				c.Close()
				t.Errorf("the host's loopback has a listener on the broker's port %s", p)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(recorded) == 0 || slices.ContainsFunc(recorded, func(id string) bool { return id != a.ID() }) {
				t.Errorf("the broker's calls were recorded as %v, want only %s", recorded, a.ID())
			}
		})
	}
}

// Security review 5, M1: a deny domain rule moved a broker-only docker box
// off --network none onto the default bridge (fenced: an nft table with an
// output chain only), where a NetFull box connected to a listener inside
// it, and net.broker (and net.policy, from the net.none measurement) were
// still claimed. Now: under network unbrokered denied a rule of any action
// is refused; without the profile the fenced box claims neither; and the
// broker-only box that does start is on --network none, with nothing a
// NetFull box can reach.
func TestADockerBrokerOnlyBoxWithADenyRuleIsRefusedAndAFencedBoxClaimsNoBrokerOrNone(t *testing.T) {
	env := needNftHelper(t)
	u := newUpstream(t, nil)
	br, err := NewBroker(BrokerConfig{Port: freePort(t), Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{testRoute(u, "gh", "/x")}})
	if err != nil {
		t.Fatal(err)
	}
	h := dockerHost(t, env, true, func(c *LocalHostConfig) { c.Broker = br })
	if p := h.docker.cachedProbe(); !p.Meets(GNetDomains) {
		t.Skipf("net.domains not measured on docker here: %v", p.Detail)
	}
	deny := []Rule{{Dir: "egress", Action: "deny", To: "example.com"}}
	brokered := func(rules []Rule, prof bool) Spec {
		s := dockerSpec(NetNone)
		s.Broker, s.Rules = []string{"gh"}, rules
		if prof {
			s.Limits = Limits{MemoryMax: 1 << 30, Pids: 256, CPUWeight: 100}
			s.Profile = &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{brokerOnlyLayer}}
		}
		return s
	}
	full := acquireDocker(t, h, dockerSpec(NetFull))
	// reachIn is whether full connects to a listener of b's own on b's
	// bridge address ("" address: b has none, so nothing to reach).
	reachIn := func(b Box) (string, bool) {
		t.Helper()
		ipOut, _ := sh(t, b, `ip -4 -o addr show | awk '$2 != "lo" {print $4}' | cut -d/ -f1`)
		ip := strings.Fields(ipOut)
		if len(ip) == 0 {
			return "", false
		}
		port := strconv.Itoa(freePort(t))
		lp, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo in-ok | nc -l -p ` + port}})
		if err != nil {
			t.Fatal(err)
		}
		defer lp.Signal(syscall.SIGKILL)
		got, _ := sh(t, full, `for i in 1 2 3 4 5; do nc -w 2 `+ip[0]+` `+port+` </dev/null && break; sleep 1; done`)
		return ip[0], strings.Contains(got, "in-ok")
	}

	// The scenario: refused by the profile, naming the rule, before a box.
	_, _, err = h.Acquire(WithIdentity(t.Context(), me), brokered(deny, true))
	var pe *ProfileRefusedError
	if !errors.As(err, &pe) || !errors.Is(err, ErrDenied) ||
		!slices.ContainsFunc(pe.Records, func(r ProfileRecord) bool { return r.Item == itemNetUnbrokered && r.Field == "Spec.Rules[0]" }) {
		t.Fatalf("a broker-only box with a deny domain rule: %v", err)
	}

	// The same box with no rule starts broker-only: on --network none,
	// nothing for the NetFull box to reach.
	b, res, err := h.Acquire(WithIdentity(t.Context(), me), brokered(nil, true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true}) })
	if !slices.Contains(res.Guarantees, GNetBroker) {
		t.Errorf("the broker-only box: guarantees %v", res.Guarantees)
	}
	if ip, ok := reachIn(b); ip != "" || ok {
		t.Errorf("the broker-only box has a bridge address %q (reached from a full box: %v)", ip, ok)
	}

	// No profile: the fenced box runs (a deny rule is a v0.50 Spec), and
	// claims neither net.broker nor net.policy: the full box reaches in.
	f := acquireDocker(t, h, brokered(deny, false))
	info, _ := f.Info(t.Context())
	for _, g := range []Guarantee{GNetBroker, GNetPolicy} {
		if slices.Contains(info.Provided.Guarantees, g) {
			t.Errorf("a fenced none box (a deny domain rule) claims %s: %+v", g, info.Provided)
		}
	}
	ip, ok := reachIn(f)
	if ip == "" {
		t.Fatal("the fenced box has no bridge address: the scenario is not the bridge's")
	}
	if !ok {
		t.Logf("the full box did not reach the fenced box at %s (this bridge isolates containers); the claims are checked above", ip)
	}
}
