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
	// The read was asked as the whole host, Sideways, with the link's kind.
	var read []Access
	for _, a := range g.asked {
		if a.Op == OpTaintRead {
			read = append(read, a)
		}
	}
	if len(read) != 1 || read[0].Target != TaintReadAll || !read[0].Sideways || read[0].Who != otherLink || read[0].Link != otherLink {
		t.Errorf("the read's Access: %+v", read)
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
