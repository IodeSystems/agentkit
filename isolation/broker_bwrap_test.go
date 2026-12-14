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
)

// The broker end to end: a real bwrap box, its curl, the host's call.

// brokerHost is a LocalHost whose broker has route gh to u, its
// credential minted at run time (the test binary is the box agent, bound
// into the box: a constant would be found in it) and returned.
func brokerHost(t *testing.T, u *upstream, onEvent func(Event)) (*LocalHost, string) {
	t.Helper()
	cred := "ghs-run-" + newTestToken(t)
	route := testRoute(u, "gh", "/x", "/big")
	route.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
		return http.Header{"Authorization": {"Bearer " + cred}}, nil
	}
	b, err := NewBroker(BrokerConfig{Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{route}})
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
	modes := map[string]Spec{
		"egress": {Network: NetEgress},
		"none":   {Network: NetNone},
		"full":   {Network: NetFull},
	}
	if findNft() != "" {
		modes["domain rules"] = Spec{Network: NetNone, Rules: []Rule{allowRule("example.com", 443)}}
	}
	for name, spec := range modes {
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

func TestOnlyItsOwnBoxReachesABrokerAndTheHostHasNoListener(t *testing.T) {
	needBwrap(t, NetEgress)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	u := newUpstream(t, nil)
	var mu sync.Mutex
	var boxes []string
	h, _ := brokerHost(t, u, func(ev Event) {
		if ev.Kind == "net.broker" {
			mu.Lock()
			boxes = append(boxes, ev.Access.Box)
			mu.Unlock()
		}
	})
	with, _, err := h.Acquire(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Broker: []string{"gh"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), with.ID(), ReleaseOptions{Discard: true})
	without, _, err := h.Acquire(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), without.ID(), ReleaseOptions{Discard: true})
	port := strconv.Itoa(DefaultBrokerPort)
	if out := runIn(t, without, `curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:`+port+`/gh/x; echo " rc=$?"`); !strings.HasPrefix(out, "000") {
		t.Errorf("a box without the broker reached one: %q", out)
	}
	// The host's own loopback has no broker: the listener is the box's.
	if c, err := net.Dial("tcp", "127.0.0.1:"+port); err == nil {
		c.Close()
		t.Log("something on the host listens on the broker port (not the broker: it has no host listener)")
	}
	if out := runIn(t, with, `curl -s -o /dev/null -w '%{http_code}' -H 'X-Box: box-999' http://127.0.0.1:`+port+`/gh/x`); out != "200" {
		t.Fatalf("%q", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(boxes) != 1 || boxes[0] != with.ID() {
		t.Errorf("the calls were recorded as %v, not %s's", boxes, with.ID())
	}
}

func TestSpecBrokerIsRefusedWhereItCannotBeServed(t *testing.T) {
	u := newUpstream(t, nil)
	h, _ := brokerHost(t, u, nil)
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindHost, Broker: []string{"gh"}}); !errors.Is(err, ErrNotImplemented) {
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
