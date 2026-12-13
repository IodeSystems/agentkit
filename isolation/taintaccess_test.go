package isolation

// OpTaintRead and OpTaintClear (taintaccess.go): taints as grants, with
// redaction following the grant, and the owner-only default kept for a
// host that grants nothing.

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// taintGrants grants taint ops per identity: who → op → the targets
// granted. It keeps every Access it was asked about.
type taintGrants struct {
	mu     sync.Mutex
	grants map[string]map[string][]string
	asked  []Access
}

func (g *taintGrants) az(_ context.Context, a Access) (Decision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, a)
	if slices.Contains(g.grants[a.Who.ID][a.Op], a.Target) {
		return Decision{Verdict: Allow}, nil
	}
	return Decision{Verdict: Deny, Reason: "not granted"}, nil
}

// recorder is a ServeHostConfig.Events or OnEvent that keeps what it saw.
type recorder struct {
	mu  sync.Mutex
	evs []Event
}

func (r *recorder) record(ev Event) Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return ev
}

func (r *recorder) of(kind string) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Event
	for _, ev := range r.evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// servedOver is h served over an in-memory link as link, with cfg.
func servedOver(t *testing.T, h Host, link Identity, cfg ServeHostConfig) *RemoteHost {
	t.Helper()
	rh, err := NewRemoteHost(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
		host, client := net.Pipe()
		ServeHost(host, link, h, cfg)
		return client, nil
	}, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

var (
	ownerLink = Identity{ID: "unix:1000", Owner: true, Kind: UnixPeer}
	otherLink = Identity{ID: "unix:2000", Kind: UnixPeer}
)

// taintedHost holds box-x and box-y's taints, each naming a pid, an argv,
// a path and a listener.
func taintedHost(t *testing.T, az Authorizer, events *recorder) *LocalHost {
	t.Helper()
	left := func(box string) Taint {
		return Taint{Box: box, At: time.Now(), Report: CleanupReport{Box: box,
			ProcessesLeft: []LeftProcess{{PID: 4242, Argv: []string{"/secret/bin", "--token"}}},
			PathsLeft:     []string{"/home/owner/customer-x"},
			ListenersLeft: []Listener{{Proto: "tcp", Addr: "127.0.0.1", Port: 9}},
			Errors:        []string{"1 process left"}}.counted()}
	}
	cfg := LocalHostConfig{Authorizer: az, Taints: &memTaints{load: []Taint{left("box-x"), left("box-y")}}}
	if events != nil {
		cfg.OnEvent = func(ev Event) { events.record(ev) }
	}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func redacted(tt Taint) bool {
	r := tt.Report
	return len(r.ProcessesLeft) == 0 && len(r.PathsLeft) == 0 && len(r.ListenersLeft) == 0 &&
		r.Left == (LeftCounts{Processes: 1, Paths: 1, Listeners: 1}) && len(r.Errors) == 1
}

func whole(tt Taint) bool {
	r := tt.Report
	return len(r.ProcessesLeft) == 1 && r.ProcessesLeft[0].PID == 4242 && len(r.PathsLeft) == 1 && len(r.ListenersLeft) == 1
}

func taintOf(ts []Taint, box string) (Taint, bool) {
	i := slices.IndexFunc(ts, func(t Taint) bool { return t.Box == box })
	if i < 0 {
		return Taint{}, false
	}
	return ts[i], true
}

func TestATaintReadGrantSeesOnlyRedactedTaintsAndCannotClear(t *testing.T) {
	g := &taintGrants{grants: map[string]map[string][]string{
		otherLink.ID: {OpTaintRead: {TaintReadAll}},
	}}
	h := taintedHost(t, g.az, nil)
	rh := servedOver(t, h, otherLink, ServeHostConfig{})

	ts, err := rh.Taints(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 2 {
		t.Fatalf("a read grant saw %d taints, want both", len(ts))
	}
	for _, tt := range ts {
		if !redacted(tt) {
			t.Errorf("a read-only grant saw %s's report unredacted: %+v", tt.Box, tt.Report)
		}
	}
	if err := rh.ClearTaint(t.Context(), "box-x"); !errors.Is(err, ErrDenied) {
		t.Errorf("a read-only grant cleared a taint: %v", err)
	}
	if left, _ := h.Taints(t.Context()); len(left) != 2 {
		t.Errorf("the host lost a taint to a refused clear: %d left", len(left))
	}
	// The read was asked per box, as the whole host's Target, Sideways,
	// with the link's kind; something was listed, so no unscoped ask.
	var read []Access
	for _, a := range g.asked {
		if a.Op == OpTaintRead {
			read = append(read, a)
		}
	}
	if len(read) != 2 {
		t.Fatalf("the read's asks: %+v", read)
	}
	for _, a := range read {
		if a.Box == "" || a.Target != TaintReadAll || !a.Sideways || a.Who != otherLink || a.Link != otherLink {
			t.Errorf("the read's Access: %+v", a)
		}
	}
}

func TestATaintClearGrantReadsItsBoxWholeAndClearsOnlyIt(t *testing.T) {
	g := &taintGrants{grants: map[string]map[string][]string{
		"session:daemon": {OpTaintClear: {"box-x"}},
	}}
	ev := &recorder{}
	h := taintedHost(t, g.az, ev)
	rh := servedOver(t, h, ownerLink, ServeHostConfig{})
	ctx := WithSession(t.Context(), "daemon")

	// No read grant: it sees the box it may clear, whole, and no other.
	ts, err := rh.Taints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	x, ok := taintOf(ts, "box-x")
	if !ok || !whole(x) {
		t.Fatalf("the clear grant read box-x blind: %+v", ts)
	}
	if _, ok := taintOf(ts, "box-y"); ok {
		t.Errorf("a clear grant on box-x with no read grant saw box-y")
	}
	if err := rh.ClearTaint(ctx, "box-y"); !errors.Is(err, ErrDenied) {
		t.Errorf("a clear grant on box-x cleared box-y: %v", err)
	}
	if err := rh.ClearTaint(ctx, "box-x"); err != nil {
		t.Fatalf("the granted clear: %v", err)
	}
	left, _ := h.Taints(t.Context())
	if len(left) != 1 || left[0].Box != "box-y" {
		t.Errorf("after clearing box-x the host holds %+v", left)
	}
	cleared := ev.of("host.taint-cleared")
	if len(cleared) != 1 || cleared[0].Access.Box != "box-x" || cleared[0].Access.Who.ID != "session:daemon" || cleared[0].Access.Link != ownerLink {
		t.Errorf("the clear's record: %+v", cleared)
	}

	// With a read grant beside it, box-y comes back Redacted and box-x
	// (were it still there) whole: the redaction follows each box's grant.
	g.mu.Lock()
	g.grants["session:daemon"] = map[string][]string{OpTaintClear: {"box-y"}, OpTaintRead: {TaintReadAll}}
	g.mu.Unlock()
	h2 := taintedHost(t, g.az, nil)
	ts, err = servedOver(t, h2, ownerLink, ServeHostConfig{}).Taints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if x, _ := taintOf(ts, "box-x"); !redacted(x) {
		t.Errorf("box-x with only a read grant: %+v", x.Report)
	}
	if y, _ := taintOf(ts, "box-y"); !whole(y) {
		t.Errorf("box-y with a clear grant came back redacted: %+v", y.Report)
	}
}

func TestWithNoTaintGrantANonOwnerIsStillDeniedBoth(t *testing.T) {
	denyAll := func(context.Context, Access) (Decision, error) { return Decision{Verdict: Deny}, nil }
	for name, az := range map[string]Authorizer{"no Authorizer": nil, "one that grants nothing": denyAll} {
		h := taintedHost(t, az, nil)
		for who, rh := range map[string]*RemoteHost{
			"another uid's link":            servedOver(t, h, otherLink, ServeHostConfig{}),
			"a session on the owner's link": servedOver(t, h, ownerLink, ServeHostConfig{}),
		} {
			ctx := t.Context()
			if who == "a session on the owner's link" {
				ctx = WithSession(ctx, "s1")
			}
			if ts, err := rh.Taints(ctx); !errors.Is(err, ErrDenied) {
				t.Errorf("%s, %s read the taints: %v %v", name, who, ts, err)
			}
			if err := rh.ClearTaint(ctx, "box-x"); !errors.Is(err, ErrDenied) {
				t.Errorf("%s, %s cleared a taint: %v", name, who, err)
			}
		}
		// The owner still sees everything and clears, whatever the
		// Authorizer says.
		rh := servedOver(t, h, ownerLink, ServeHostConfig{})
		ts, err := rh.Taints(t.Context())
		if err != nil || len(ts) != 2 || !whole(ts[0]) || !whole(ts[1]) {
			t.Errorf("%s, the owner's read: %+v %v", name, ts, err)
		}
		if err := rh.ClearTaint(t.Context(), "box-x"); err != nil {
			t.Errorf("%s, the owner's clear: %v", name, err)
		}
	}
}

// ownGrants grants each identity the taint ops on boxes it owns, and the
// unscoped read (no Box) to anyone it knows: two daemons on one host.
func ownGrants(known ...string) Authorizer {
	return func(_ context.Context, a Access) (Decision, error) {
		if a.Op != OpTaintRead && a.Op != OpTaintClear {
			return Decision{Verdict: Deny, Reason: "not a taint op"}, nil
		}
		if !slices.Contains(known, a.Who.ID) {
			return Decision{Verdict: Deny, Reason: "unknown"}, nil
		}
		if a.Op == OpTaintRead && a.Box == "" {
			return Decision{Verdict: Allow}, nil
		}
		if a.Owner == a.Who.ID {
			return Decision{Verdict: Allow}, nil
		}
		return Decision{Verdict: Deny, Reason: "not its box"}, nil
	}
}

// Two daemons share one host, each granted only its own boxes' taints by
// owner. Before taints carried their box's owner, a grant could be scoped
// by box id only, and the whole-host read showed every client's boxes.
func TestTwoDaemonsOnOneHostSeeAndClearEachOthersTaints(t *testing.T) {
	az := ownGrants("session:d1", "session:d2")
	left := func(box, owner string) Taint {
		return Taint{Box: box, Owner: owner, Labels: map[string]string{"daemon": owner}, At: time.Now(),
			Report: CleanupReport{Box: box, PathsLeft: []string{"/p/" + box}}.counted()}
	}
	h, err := NewLocalHost(LocalHostConfig{Authorizer: az, Taints: &memTaints{load: []Taint{
		left("box-1", "session:d1"), left("box-2", "session:d2"), left("box-3", "session:d1")}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	rh := servedOver(t, h, ownerLink, ServeHostConfig{})
	d1, d2 := WithSession(t.Context(), "d1"), WithSession(t.Context(), "d2")

	boxes := func(ctx context.Context) []string {
		t.Helper()
		ts, err := rh.Taints(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tt := range ts {
			if len(tt.Report.PathsLeft) != 1 || tt.Report.PathsLeft[0] != "/p/"+tt.Box {
				t.Errorf("%s came back redacted to its clear grant: %+v", tt.Box, tt.Report)
			}
			out = append(out, tt.Box)
		}
		slices.Sort(out)
		return out
	}
	if got := boxes(d1); !slices.Equal(got, []string{"box-1", "box-3"}) {
		t.Errorf("d1 sees %v, want its own box-1 and box-3", got)
	}
	if got := boxes(d2); !slices.Equal(got, []string{"box-2"}) {
		t.Errorf("d2 sees %v, want its own box-2", got)
	}
	if err := rh.ClearTaint(d1, "box-2"); !errors.Is(err, ErrDenied) {
		t.Errorf("d1 cleared d2's taint: %v", err)
	}
	if err := rh.ClearTaint(d2, "box-1"); !errors.Is(err, ErrDenied) {
		t.Errorf("d2 cleared d1's taint: %v", err)
	}
	if err := rh.ClearTaint(d2, "box-2"); err != nil {
		t.Fatalf("d2 clearing its own: %v", err)
	}
	// d2's own boxes are clean now: it reads an empty set, not a refusal,
	// while d1's taints stay hidden from it.
	if got := boxes(d2); len(got) != 0 {
		t.Errorf("d2 after its clear sees %v", got)
	}
	if err := rh.ClearTaint(d1, "box-1"); err != nil {
		t.Fatalf("d1 clearing its own: %v", err)
	}
	if left, _ := h.Taints(t.Context()); len(left) != 1 || left[0].Box != "box-3" {
		t.Errorf("the host holds %+v, want box-3", left)
	}
	// A session the Authorizer does not know is still refused the read.
	if ts, err := rh.Taints(WithSession(t.Context(), "stranger")); !errors.Is(err, ErrDenied) {
		t.Errorf("a stranger read the taints: %v %v", ts, err)
	}
}

// policyHost is a Host wrapper the way aw4's PolicyHost is one: it embeds
// the Host interface, so nothing but Host's methods reaches ServeHost
// unless it forwards them. Taints and ClearTaint are forwarded (the gated
// calls under test); forwarding names the AuthorizerSource as well.
type policyHost struct {
	Host
	inner *LocalHost
}

func (p policyHost) Taints(ctx context.Context) ([]Taint, error) { return p.inner.Taints(ctx) }
func (p policyHost) ClearTaint(ctx context.Context, box string) error {
	return p.inner.ClearTaint(ctx, box)
}

type forwardingPolicyHost struct{ policyHost }

func (f forwardingPolicyHost) Authorizer() Authorizer { return f.inner.Authorizer() }
func (f forwardingPolicyHost) Decisions() *Decisions  { return f.inner.Decisions() }

// A wrapper that forwards AuthorizerSource has its host's grants honored
// on the link. Before, ServeHost found the Authorizer only through an
// unexported *LocalHost method, so every wrapper's non-owner gated call
// was refused with no reason.
func TestAWrappedHostLosesItsAuthorizerOnTheLink(t *testing.T) {
	g := &taintGrants{grants: map[string]map[string][]string{
		otherLink.ID: {OpTaintRead: {TaintReadAll}, OpTaintClear: {"box-x"}},
	}}
	h := taintedHost(t, g.az, nil)
	rh := servedOver(t, forwardingPolicyHost{policyHost{Host: h, inner: h}}, otherLink, ServeHostConfig{})
	ts, err := rh.Taints(t.Context())
	if err != nil || len(ts) != 2 {
		t.Fatalf("a forwarding wrapper's granted read: %+v %v", ts, err)
	}
	if err := rh.ClearTaint(t.Context(), "box-x"); err != nil {
		t.Errorf("a forwarding wrapper's granted clear: %v", err)
	}
}

// A wrapper that does not forward still fails closed, but its denial says
// why: no Authorizer was reachable, not that a grant was refused. The
// owner, never asked, passes as before.
func TestAWrapperWithoutAuthorizerSourceIsDeniedWithNoReason(t *testing.T) {
	g := &taintGrants{grants: map[string]map[string][]string{
		otherLink.ID: {OpTaintRead: {TaintReadAll}, OpTaintClear: {"box-x"}},
	}}
	h := taintedHost(t, g.az, nil)
	w := policyHost{Host: h, inner: h}
	if _, ok := Host(w).(AuthorizerSource); ok {
		t.Fatal("the bare wrapper is an AuthorizerSource: the test proves nothing")
	}
	rh := servedOver(t, w, otherLink, ServeHostConfig{})
	const why = "no Authorizer is reachable through this Host (implement isolation.AuthorizerSource)"
	if _, err := rh.Taints(t.Context()); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), why) {
		t.Errorf("the read's denial: %v", err)
	}
	if err := rh.ClearTaint(t.Context(), "box-x"); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), why) {
		t.Errorf("the clear's denial: %v", err)
	}
	if left, _ := h.Taints(t.Context()); len(left) != 2 {
		t.Errorf("a refused clear cleared: %+v", left)
	}
	owner := servedOver(t, w, ownerLink, ServeHostConfig{})
	if ts, err := owner.Taints(t.Context()); err != nil || len(ts) != 2 {
		t.Errorf("the owner's read through the bare wrapper: %+v %v", ts, err)
	}
	if err := owner.ClearTaint(t.Context(), "box-x"); err != nil {
		t.Errorf("the owner's clear through the bare wrapper: %v", err)
	}
}
