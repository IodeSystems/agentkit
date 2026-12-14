package isolation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The broker end to end: a real bwrap box, its curl, the host's call.

// brokerHost is a LocalHost whose broker has route gh to u, its
// credential minted at run time (the test binary is the box agent, bound
// into the box: a constant would be found in it) and returned.
func brokerHost(t *testing.T, u *upstream, onEvent func(Event)) (*LocalHost, string) {
	t.Helper()
	return brokerHostOn(t, u, 0, onEvent)
}

// brokerHostOn is brokerHost with the broker's in-box port (0: the
// default).
func brokerHostOn(t *testing.T, u *upstream, port int, onEvent func(Event)) (*LocalHost, string) {
	t.Helper()
	cred := "ghs-run-" + newTestToken(t)
	route := testRoute(u, "gh", "/x", "/big")
	route.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
		return http.Header{"Authorization": {"Bearer " + cred}}, nil
	}
	b, err := NewBroker(BrokerConfig{Port: port, Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{route}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), Broker: b, OnEvent: onEvent})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, cred
}

// newTestToken is 32 random hex digits.
func newTestToken(t *testing.T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// credentialHunt prints every place in the box cred is found: the
// environment of every process it can see, their argv, the files under
// the box's writable and hidden directories, and what the broker
// answered. The pattern is assembled from two printf arguments, so no
// argv holds it whole.
func credentialHunt(cred string) string {
	half := len(cred) / 2
	return `pat=$(printf '%s%s' '` + cred[:half] + `' '` + cred[half:] + `'); ` +
		`for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do { tr '\0' '\n' < "$f"; } 2>/dev/null | grep -qF -- "$pat" && echo "FOUND in $f"; done; ` +
		`grep -rlF -- "$pat" /tmp /run /etc /home 2>/dev/null | sed 's/^/FOUND file /'; ` +
		`env | grep -F -- "$pat" | sed 's/^/FOUND env /'; ` +
		`curl -s -D - "$ISOLATION_BROKER/gh/x" | grep -F -- "$pat" | sed 's/^/FOUND answer /'; echo hunted`
}

func TestABwrapBoxReachesItsBrokerInEveryNetworkModeAndNeverSeesTheCredential(t *testing.T) {
	needBwrap(t, NetEgress)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	u := newUpstream(t, nil)
	var mu sync.Mutex
	var evs []Event
	h, cred := brokerHost(t, u, func(ev Event) {
		if ev.Kind == "net.broker" {
			mu.Lock()
			evs = append(evs, ev)
			mu.Unlock()
		}
	})
	for name, spec := range brokerModes() {
		t.Run(name, func(t *testing.T) {
			spec.Kind, spec.Env, spec.Broker = KindBwrap, []string{"PATH=/usr/bin:/bin"}, []string{"gh"}
			box, _, err := h.Acquire(t.Context(), spec)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Release(context.Background(), box.ID(), ReleaseOptions{Discard: true})
			out := runIn(t, box, `curl -s -w ' %{http_code}' http://`+BrokerHostname+`:`+strconv.Itoa(DefaultBrokerPort)+`/gh/x; echo; `+
				`curl -s -w ' %{http_code}' "$ISOLATION_BROKER/gh/x"; echo; `+
				`curl -s --path-as-is -o /dev/null -w '%{http_code}' "$ISOLATION_BROKER/gh/../admin"; echo; `+
				`curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "$ISOLATION_BROKER/gh/admin"`)
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) != 4 || !strings.HasSuffix(lines[0], "auth=*** 200") || !strings.HasSuffix(lines[1], "auth=*** 200") ||
				lines[2] != "400" || lines[3] != "403" {
				t.Fatalf("the box's answers: %q", out)
			}
			hunt := runIn(t, box, credentialHunt(cred))
			if strings.Contains(hunt, "FOUND") || !strings.Contains(hunt, "hunted") || strings.Contains(hunt, cred) {
				t.Fatalf("the credential is visible in the box:\n%s", hunt)
			}
			// The control: the hunt does find a planted copy.
			if ctl := runIn(t, box, `printf '%s' '`+cred+`' > /tmp/leak; `+credentialHunt(cred)+`; rm -f /tmp/leak`); !strings.Contains(ctl, "FOUND file /tmp/leak") {
				t.Fatalf("the hunt missed a planted copy:\n%s", ctl)
			}
			mu.Lock()
			ok := slices.ContainsFunc(evs, func(e Event) bool {
				return e.Access != nil && e.Access.Box == box.ID() && e.Broker.Route == "gh" && e.Broker.Status == 200
			})
			mu.Unlock()
			if !ok {
				t.Error("no net.broker event with the box's id")
			}
		})
	}
}

// brokerModes is every network mode a bwrap box takes a broker in: each
// a network namespace of the box's own (brokerNamespace). Not full.
func brokerModes() map[string]Spec {
	modes := map[string]Spec{
		"egress": {Network: NetEgress},
		"none":   {Network: NetNone},
	}
	if findNft() != "" {
		modes["domain rules"] = Spec{Network: NetNone, Rules: []Rule{allowRule("example.com", 443)}}
	}
	return modes
}

// freePort is a TCP port nothing on the host's loopback listens on now.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// In every mode a broker box is allowed, the listener is the box's own:
// a box without the broker, a NetFull box (the host's namespace, as any
// host process), and a dial from the host itself all fail to reach it; a
// second broker box in the same mode starts (its own namespace, its own
// port) and its calls are its own; only the box's own calls are recorded
// as its. Security review 4, H1: under NetFull the listener was the
// host's loopback, so a host process and another NetFull box called the
// box's route with its credential, recorded as the box's, and a second
// NetFull broker box failed EADDRINUSE.
func TestOnlyItsOwnBoxReachesABrokerAndTheHostHasNoListener(t *testing.T) {
	needBwrap(t, NetEgress)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	for name, mode := range brokerModes() {
		t.Run(name, func(t *testing.T) {
			u := newUpstream(t, nil)
			var mu sync.Mutex
			var boxes []string
			port := freePort(t)
			h, _ := brokerHostOn(t, u, port, func(ev Event) {
				if ev.Kind == "net.broker" {
					mu.Lock()
					boxes = append(boxes, ev.Access.Box)
					mu.Unlock()
				}
			})
			acq := func(spec Spec) Box {
				t.Helper()
				spec.Kind, spec.Env = KindBwrap, []string{"PATH=/usr/bin:/bin"}
				b, _, err := h.Acquire(t.Context(), spec)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true}) })
				return b
			}
			with := mode
			with.Broker = []string{"gh"}
			a := acq(with)
			second := acq(with) // its own namespace: no EADDRINUSE
			without := acq(mode)
			full := acq(Spec{Network: NetFull})
			p := strconv.Itoa(port)
			reach := `curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:` + p + `/gh/x; echo " rc=$?"`
			for _, o := range []Box{without, full} {
				if out := runIn(t, o, reach); !strings.HasPrefix(out, "000") {
					t.Errorf("box %s without the broker reached box %s's: %q", o.ID(), a.ID(), out)
				}
			}
			if c, err := net.Dial("tcp", "127.0.0.1:"+p); err == nil {
				c.Close()
				t.Errorf("the host's loopback has a listener on the broker's port %s", p)
			}
			for _, b := range []Box{a, second} {
				if out := runIn(t, b, `curl -s -o /dev/null -w '%{http_code}' -H 'X-Box: box-999' http://127.0.0.1:`+p+`/gh/x`); out != "200" {
					t.Fatalf("box %s's own broker: %q", b.ID(), out)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(boxes, []string{a.ID(), second.ID()}) {
				t.Errorf("the calls were recorded as %v, not [%s %s]", boxes, a.ID(), second.ID())
			}
		})
	}
}

// A Spec.Broker is refused where the box has no network namespace of its
// own: a host-kind box, and a bwrap box with network full (the host's
// namespace: review 4, H1), at Resolve as at Acquire, naming why.
func TestSpecBrokerIsRefusedForABoxInASharedNetworkNamespace(t *testing.T) {
	u := newUpstream(t, nil)
	h, _ := brokerHost(t, u, nil)
	for _, spec := range []Spec{{Kind: KindHost}, {Kind: KindBwrap, Network: NetFull}} {
		if spec.Kind == KindBwrap {
			needBwrap(t, NetNone)
		}
		spec.Broker = []string{"gh"}
		if _, err := h.Resolve(t.Context(), spec); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "Spec.Broker") {
			t.Errorf("Resolve %s/%s: %v", spec.Kind, spec.Network, err)
		}
		if b, _, err := h.Acquire(t.Context(), spec); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "Spec.Broker") {
			if b != nil {
				h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
			}
			t.Errorf("Acquire %s/%s: %v", spec.Kind, spec.Network, err)
		}
	}
	// The rule per kind and mode, for the kinds this host cannot run.
	for _, c := range []struct {
		kind Kind
		net  Network
		ok   bool
	}{
		{KindBwrap, NetNone, true}, {KindBwrap, NetEgress, true}, {KindBwrap, "", true}, {KindBwrap, NetFull, false},
		{KindLima, NetNone, true}, {KindLima, NetEgress, true}, {KindLima, NetFull, false},
		{KindDocker, NetNone, true}, {KindDocker, NetEgress, true}, {KindDocker, NetFull, true},
		{KindHost, NetFull, false}, {KindLandlock, NetFull, false},
	} {
		if why := brokerNamespace(c.kind, Spec{Network: c.net}); (why == "") != c.ok {
			t.Errorf("%s/%s: %q", c.kind, c.net, why)
		}
	}
}

func TestSpecBrokerIsRefusedWhereItCannotBeServed(t *testing.T) {
	u := newUpstream(t, nil)
	h, _ := brokerHost(t, u, nil)
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindHost, Broker: []string{"gh"}}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a host-kind box: %v", err)
	}
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindBwrap, Broker: []string{"nope"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("an unknown route: %v", err)
	}
	plain, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if _, _, err := plain.Acquire(t.Context(), Spec{Kind: KindBwrap, Broker: []string{"gh"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("a host with no broker: %v", err)
	}
	if _, err := Command(t.Context(), Spec{Kind: KindBwrap, Broker: []string{"gh"}}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Error("Command took a Spec.Broker")
	}
}

// A box's broker after a keep-boxes handover, with no re-acquire: in the
// successor (its own binding, made from the carried record, under the
// exposure the box agent still listens with) and after a thaw (the
// predecessor's binding on the thaw's new link). Either way the call is
// the box's: recorded under its id, in OnEvent and the box's record.
// Before the fix the client side of the new link had no exposure for the
// box agent's net.accept, and the box's curl got nothing.
func TestABwrapBoxsBrokerWorksAfterAHandover(t *testing.T) {
	needBwrap(t, NetNone)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	for _, how := range []string{"successor", "thaw"} {
		t.Run(how, func(t *testing.T) {
			u := newUpstream(t, nil)
			route := testRoute(u, "gh", "/x")
			br, err := NewBroker(BrokerConfig{Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{route}})
			if err != nil {
				t.Fatal(err)
			}
			evs := newHostEvents()
			cfg := LocalHostConfig{AgentPath: agentPath(t), Broker: br, OnEvent: evs.add, Orphan: time.Hour, ScratchDir: t.TempDir()}
			h, err := NewLocalHost(cfg)
			if err != nil {
				t.Fatal(err)
			}
			l := serveHostLink(t, h)
			rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
			b, _, err := rh.Acquire(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}, Broker: []string{"gh"}})
			if err != nil {
				t.Fatal(err)
			}
			id := b.ID()
			call := `curl -s -m 10 -o /dev/null -w '%{http_code}' "$ISOLATION_BROKER/gh/x"`
			if out := runIn(t, b, call); out != "200" {
				t.Fatalf("before the handover: %q", out)
			}
			before := len(brokerCalls(evs, id))
			ho := handOver(t, h, l)
			h2 := h
			if how == "successor" {
				h2 = adoptHere(t, h, ho, cfg)
			} else if err := h.Thaw(ho); err != nil {
				t.Fatal(err)
			}
			l2 := serveHostLink(t, h2)
			rh2 := remoteHost(t, l2, RemoteHostOptions{As: "session-a"})
			b2, err := rh2.Open(t.Context(), id)
			if err != nil {
				t.Fatalf("the box after the handover: %v", err)
			}
			if out := runIn(t, b2, call); out != "200" {
				t.Fatalf("the box's broker after the handover (%s): %q", how, out)
			}
			after := brokerCalls(evs, id)
			if len(after) != before+1 || after[len(after)-1].Broker.Route != "gh" || after[len(after)-1].Broker.Status != 200 {
				t.Fatalf("the call after the handover was not recorded as %s's: %d before, %+v", id, before, after)
			}
			if evs.has("box.broker-lost", id) {
				t.Error("box.broker-lost")
			}
			// A new exposure on the link takes a number the box agent does
			// not hold already (the broker's).
			x, err := h2.box(id).scope.Expose(t.Context(), "tcp", "127.0.0.1:0", func(context.Context) (Conn, error) { return nil, errors.New("unused") })
			if err != nil {
				t.Fatalf("an exposure after the handover: %v", err)
			}
			_ = x.Close()
			if out := runIn(t, b2, call); out != "200" {
				t.Fatalf("the broker after another exposure came and went: %q", out)
			}
			found := false
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			n := 0
			_ = b2.Events(ctx, 0, func(ev Event) {
				if ev.Kind == "net.broker" && ev.Broker != nil && ev.Broker.Status == 200 {
					if n++; n == 2 {
						found = true
						cancel()
					}
				}
			})
			if !found {
				t.Errorf("the box's record holds %d broker calls, not both", n)
			}
			if _, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// brokerCalls is the net.broker events recorded for box.
func brokerCalls(evs *hostEvents, box string) []Event {
	var out []Event
	for _, ev := range evs.all("net.broker") {
		if ev.Access != nil && ev.Access.Box == box && ev.Broker != nil {
			out = append(out, ev)
		}
	}
	return out
}
