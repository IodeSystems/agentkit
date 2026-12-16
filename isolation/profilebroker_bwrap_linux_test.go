//go:build linux

package isolation

// The broker-only network end to end: a real bwrap box under balanced
// (v0.51) with network unbrokered denied reaches its broker route and has
// no other interface; an UpdateProfile into it, or across revisions.

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// brokerProfileHost is a LocalHost with route gh to u and a cgroup parent
// (balanced requires the caps).
func brokerProfileHost(t *testing.T, u *upstream, authz Authorizer) *LocalHost {
	t.Helper()
	needBwrap(t, NetEgress)
	needSeccomp(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl")
	}
	route := testRoute(u, "gh", "/x")
	route.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
		return http.Header{"Authorization": {"Bearer run-" + newTestToken(t)}}, nil
	}
	b, err := NewBroker(BrokerConfig{Transport: u.srv.Client().Transport.(*http.Transport), Routes: []BrokerRoute{route}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), Broker: b, CgroupParent: cgroupParent(t), Authorizer: authz})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// interfaces is the network interfaces the box sees (/proc/net/dev).
func interfaces(t *testing.T, s Scope) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(runIn(t, s, "cat /proc/net/dev"), "\n") {
		if name, _, ok := strings.Cut(l, ":"); ok {
			out = append(out, strings.TrimSpace(name))
		}
	}
	slices.Sort(out)
	return out
}

func TestABrokerOnlyBoxReachesItsRouteAndNothingElse(t *testing.T) {
	u := newUpstream(t, nil)
	h := brokerProfileHost(t, u, nil)
	spec := Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Limits: capped, Broker: []string{"gh"},
		Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{brokerOnlyLayer}}}
	box, res, err := h.Acquire(WithIdentity(t.Context(), me), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), box.ID(), ReleaseOptions{Discard: true})
	if !slices.Contains(res.Guarantees, GNetBroker) || res.Profile == nil || res.Profile.Revision != "v0.51" {
		t.Errorf("the resolution: guarantees %v, profile %+v", res.Guarantees, res.Profile)
	}
	info, _ := box.Info(t.Context())
	if info.Spec.Network != NetNone || !slices.Contains(info.Provided.Guarantees, GNetBroker) || info.Provided.Provenance[GNetBroker] != Probed {
		t.Errorf("the box: network %q, provided %+v", info.Spec.Network, info.Provided)
	}
	out := runIn(t, box, `curl -s -w ' %{http_code}' "$ISOLATION_BROKER/gh/x"; echo; `+
		`curl -s -o /dev/null --max-time 5 -w '%{http_code}' `+u.srv.URL+`/x; echo " $?"`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], " 200") || !strings.HasPrefix(lines[1], "000 ") || strings.HasSuffix(lines[1], " 0") {
		t.Fatalf("the box's answers (its route, then the upstream direct): %q", out)
	}
	if got := interfaces(t, box); !slices.Equal(got, []string{"lo"}) {
		t.Errorf("a broker-only box has interfaces %v: its only network is its loopback, where the broker listens", got)
	}
	// The control: the same host's egress box has an interface out, so
	// /proc/net/dev would show one.
	ctl := acquire(t, h, Spec{Network: NetEgress})
	defer h.Release(context.Background(), ctl.ID(), ReleaseOptions{Discard: true})
	if got := interfaces(t, ctl); len(got) < 2 {
		t.Errorf("an egress box has interfaces %v: the check cannot see one out", got)
	}
	// Expose and Dial are ways out and in that no rule decides (security
	// review 5, M2): refused on the broker-only box, taken on the control.
	never := func(context.Context) (Conn, error) { return nil, errors.New("never dialed") }
	if x, err := box.Expose(t.Context(), "tcp", "127.0.0.1:0", never); !errors.Is(err, ErrDenied) {
		if x != nil {
			x.Close()
		}
		t.Errorf("Expose on a broker-only box: %v", err)
	}
	if c, err := box.Dial(t.Context(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrDenied) {
		if c != nil {
			c.Close()
		}
		t.Errorf("Dial on a broker-only box: %v", err)
	}
	x, err := ctl.Expose(t.Context(), "tcp", "127.0.0.1:0", never)
	if err != nil {
		t.Fatalf("Expose on the control box: %v", err)
	}
	x.Close()
}

func TestAnUpdateIntoBrokerOnlyIsATighteningOfAFixedDimensionAndV050LacksTheWord(t *testing.T) {
	u := newUpstream(t, nil)
	var log profileAccessLog
	h := brokerProfileHost(t, u, log.authz(sessionMayTighten))
	ctx := WithIdentity(t.Context(), me)

	b := acquire(t, h, Spec{Limits: capped, Broker: []string{"gh"}, Network: NetNone, Profile: &ProfileSpec{Name: ProfileBalanced}})
	err := h.UpdateProfile(ctx, b.ID(), ProfileUpdate{Layers: []ProfileLayer{brokerOnlyLayer}})
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "network unbrokered") {
		t.Fatalf("an update into broker-only on a running box: %v", err)
	}
	asked := log.of("box.profile")
	if len(asked) != 1 || asked[0].TargetLabels["profile.network"] != dirTighten || asked[0].TargetLabels["profile.network.unbrokered"] != dirTighten {
		t.Fatalf("box.profile was not asked with network tighten: %+v", asked)
	}

	old := acquire(t, h, Spec{Limits: capped, Broker: []string{"gh"}, Network: NetNone, Profile: &ProfileSpec{Name: ProfileBalanced + "@v0.50"}})
	err = h.UpdateProfile(ctx, old.ID(), ProfileUpdate{Layers: []ProfileLayer{brokerOnlyLayer}})
	if err == nil || !strings.Contains(err.Error(), "from revision v0.51") {
		t.Fatalf("an update naming unbrokered on a v0.50 box: %v", err)
	}
	if n := len(log.of("box.profile")); n != 1 {
		t.Errorf("a malformed update (a word v0.50 lacks) asked box.profile: %d asks", n)
	}
	info, _ := old.Info(t.Context())
	if info.Profile == nil || info.Profile.Revision != "v0.50" || info.Profile.Hash != v050Hashes[ProfileBalanced] {
		t.Errorf("the v0.50 box's stamp: %+v", info.Profile)
	}
}
