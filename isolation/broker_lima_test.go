package isolation

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The broker in a real lima box (the guest's bwrap box, its agent over
// the lima link): the same switch as TestALimaBoxOnARealInstance
// (ISOLATION_LIMA_INSTANCE, _AGENT, _MOUNT on a Mac), and skipped without
// it. NOT run where it was written (no lima there): the Mac run measures
// it, and until then the kind table says "not measured" for lima.
//
// In none and egress (full is refused for lima: the guest's namespace), a
// box with Spec.Broker reaches its route at $ISOLATION_BROKER; a box
// without it, the guest itself and the Mac reach no listener at the port;
// only the broker box's calls are recorded as its.
func TestALimaBoxReachesItsBrokerRouteOnARealInstance(t *testing.T) {
	inst, agent, mount := os.Getenv("ISOLATION_LIMA_INSTANCE"), os.Getenv("ISOLATION_LIMA_AGENT"), os.Getenv("ISOLATION_LIMA_MOUNT")
	if runtime.GOOS != "darwin" || inst == "" || agent == "" || mount == "" {
		t.Skip("set ISOLATION_LIMA_INSTANCE, _AGENT and _MOUNT on a Mac to run against a real instance")
	}
	tree := filepath.Join(mount, "broker-tree")
	os.RemoveAll(tree)
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tree)
	for _, mode := range []Network{NetNone, NetEgress} {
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
			h, err := NewLocalHost(LocalHostConfig{AgentPath: testBin(t), Lima: LimaConfig{Instance: inst, AgentPath: agent}, Broker: br,
				OnEvent: func(ev Event) {
					if ev.Kind == "net.broker" && ev.Access != nil {
						mu.Lock()
						recorded = append(recorded, ev.Access.Box)
						mu.Unlock()
					}
				}})
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			acq := func(broker bool) Box {
				t.Helper()
				spec := Spec{Kind: KindLima, Tree: tree, Network: mode, Env: []string{"PATH=/usr/bin:/bin"}}
				if broker {
					spec.Broker = []string{"gh"}
				}
				b, _, err := h.Acquire(t.Context(), spec)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true}) })
				return b
			}
			a, other := acq(true), acq(false)
			p := strconv.Itoa(port)
			out, code := sh(t, a, `echo "url=$ISOLATION_BROKER"; curl -s -m 10 -w ' %{http_code}' "$ISOLATION_BROKER/gh/x"; echo`)
			if code != 0 || !strings.Contains(out, "url=http://127.0.0.1:"+p+"\n") || !strings.Contains(out, "path=/x auth=*** 200") ||
				strings.Contains(out, cred) {
				t.Fatalf("the broker box's call: exit %d: %q", code, out)
			}
			// bash's /dev/tcp to 127.0.0.1:port, from a box or (nil) the
			// guest itself.
			probe := `timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/` + p + `' 2>/dev/null && echo reached || echo refused`
			if got, _ := sh(t, other, probe); strings.TrimSpace(got) != "refused" {
				t.Errorf("a box without the broker reached one: %q", got)
			}
			if g, err := exec.Command("limactl", "shell", "--workdir", "/", inst, "--", "bash", "-c", probe).CombinedOutput(); strings.TrimSpace(string(g)) != "refused" {
				t.Errorf("the guest reached the box's broker listener: %q %v", g, err)
			}
			if c, err := net.Dial("tcp", "127.0.0.1:"+p); err == nil {
				c.Close()
				t.Errorf("the Mac's loopback has a listener on the broker's port %s", p)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(recorded) == 0 || slices.ContainsFunc(recorded, func(id string) bool { return id != a.ID() }) {
				t.Errorf("the broker's calls were recorded as %v, want only %s", recorded, a.ID())
			}
		})
	}
}
