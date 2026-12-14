package isolation

// The fleet envelope (ServeHostConfig.Forwarded, RemoteHostOptions.Forward):
// only a manager's owner link may name another caller.

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// forwardingClient is a RemoteHost with Forward on a pipe to h served as
// link with cfg.
func forwardingClient(t *testing.T, h Host, link Identity, cfg ServeHostConfig) *RemoteHost {
	t.Helper()
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(b, link, h, cfg)
		return a, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true, Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

// A client that names another caller (via) is refused unless the link is
// a fleet manager's, and the manager's is its member's owner: otherwise
// any client could act as anyone.
func TestAForwardedCallerIsRefusedOffAManagersLink(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	alice := WithIdentity(t.Context(), Identity{ID: "alice"})
	for _, c := range []struct {
		name string
		link Identity
		cfg  ServeHostConfig
	}{
		{"owner link, not Forwarded", Identity{ID: "unix:1", Owner: true}, ServeHostConfig{}},
		{"Forwarded, not owner", Identity{ID: "k:x", Kind: SecureKey}, ServeHostConfig{Forwarded: true}},
		// A unix owner link is the person's own client, not a pinned
		// manager key: it may not name callers unless configured to.
		{"Forwarded, a unix owner link", Identity{ID: "unix:1", Owner: true, Kind: UnixPeer}, ServeHostConfig{Forwarded: true}},
		{"Forwarded, an owner link of no transport", Identity{ID: "k:mgr", Owner: true}, ServeHostConfig{Forwarded: true}},
	} {
		rh := forwardingClient(t, h, c.link, c.cfg)
		if _, err := rh.List(alice, ListOptions{}); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: a forwarded caller was taken: %v", c.name, err)
		}
		// The forwarder's own call (no caller in ctx) carries no via.
		if _, err := rh.List(t.Context(), ListOptions{}); err != nil {
			t.Errorf("%s: an unforwarded call: %v", c.name, err)
		}
	}
	rh := forwardingClient(t, h, Identity{ID: "k:mgr", Owner: true, Kind: SecureKey}, ServeHostConfig{Forwarded: true})
	if _, err := rh.List(alice, ListOptions{}); err != nil {
		t.Errorf("a manager's forwarded call: %v", err)
	}
	unix := forwardingClient(t, h, Identity{ID: "unix:1", Owner: true, Kind: UnixPeer}, ServeHostConfig{Forwarded: true, ForwardedAnyLink: true})
	if _, err := unix.List(alice, ListOptions{}); err != nil {
		t.Errorf("a unix owner link explicitly configured to forward: %v", err)
	}
}

// Every call on a manager's link names the link as Access.Via, beside the
// caller the manager forwarded (Who, Link): the member's record shows both,
// and a member's gate can tell one manager from another by the one
// identity it proved itself.
func TestAForwardedCallRecordsTheManagerLinkAsVia(t *testing.T) {
	var mu sync.Mutex
	var seen []Access
	az := func(_ context.Context, a Access) (Decision, error) {
		mu.Lock()
		seen = append(seen, a)
		mu.Unlock()
		return Decision{Verdict: Allow}, nil
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent", Authorizer: az})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	mgr := Identity{ID: "k:mgr", Owner: true, Kind: SecureKey}
	rh := forwardingClient(t, h, mgr, ServeHostConfig{Forwarded: true})
	alice := withLink(WithIdentity(t.Context(), Identity{ID: "alice"}), Identity{ID: "unix:7", Kind: UnixPeer})
	// An acquire the host gates (OpAcquire): its Access names the
	// forwarded caller and the manager's link.
	_, _, _ = rh.Acquire(alice, Spec{Kind: KindHost})
	mu.Lock()
	defer mu.Unlock()
	var got *Access
	for i := range seen {
		if seen[i].Op == OpAcquire {
			got = &seen[i]
		}
	}
	if got == nil {
		t.Fatalf("no acquire was decided: %+v", seen)
	}
	if got.Who.ID != "alice" || got.Link.ID != "unix:7" || got.Via != mgr {
		t.Errorf("acquire decided as who %+v link %+v via %+v; want alice, unix:7, the manager's link", got.Who, got.Link, got.Via)
	}
}

// On a manager's link a forwarded host.drain is decided as the caller it
// names: a non-owner caller cannot drain the member.
func TestAForwardedNonOwnerCannotDrain(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rh := forwardingClient(t, h, Identity{ID: "k:mgr", Owner: true, Kind: SecureKey}, ServeHostConfig{Forwarded: true})
	if err := rh.Drain(WithIdentity(t.Context(), Identity{ID: "alice"})); !errors.Is(err, ErrDenied) {
		t.Errorf("a forwarded non-owner drained the host: %v", err)
	}
	// A LocalHost is no fleet member: it has no drain.
	if err := rh.Drain(t.Context()); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("drain on a LocalHost: %v", err)
	}
}

// A link that drops under a RemoteHost makes EVERY host call a
// *mcpmgr.HostUnavailableError naming the host, not a bare ErrClosed: a caller
// tells "the host is unreachable" from "that box closed" the same way on
// every path, not only MCP's (aw4: a fleet Release came back as a bare
// "isolation: closed").
func TestEveryRemoteHostCallNamesTheHostWhenTheLinkDrops(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{AgentPath: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	var srv io.Closer
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		srv = b
		ServeHost(b, Identity{ID: "unix:1", Owner: true, Kind: UnixPeer}, h, ServeHostConfig{})
		return a, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true, Name: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	srv.Close()
	<-rh.Peer().Done()
	ctx := t.Context()
	calls := map[string]func() error{
		"capacity":    func() error { _, err := rh.Capacity(ctx); return err },
		"health":      func() error { _, err := rh.Health(ctx); return err },
		"endpoints":   func() error { _, err := rh.Endpoints(ctx); return err },
		"resolve":     func() error { _, err := rh.Resolve(ctx, Spec{Kind: KindHost}); return err },
		"acquire":     func() error { _, _, err := rh.Acquire(ctx, Spec{Kind: KindHost}); return err },
		"open":        func() error { _, err := rh.Open(ctx, "b"); return err },
		"root":        func() error { _, err := rh.Root(ctx); return err },
		"list":        func() error { _, err := rh.List(ctx, ListOptions{}); return err },
		"release":     func() error { _, err := rh.Release(ctx, "b", ReleaseOptions{Discard: true}); return err },
		"taints":      func() error { _, err := rh.Taints(ctx); return err },
		"clear-taint": func() error { return rh.ClearTaint(ctx, "b") },
		"drain":       func() error { return rh.Drain(ctx) },
		"reprobe":     func() error { _, err := rh.Reprobe(ctx); return err },
	}
	for name, call := range calls {
		err := call()
		var hu *mcpmgr.HostUnavailableError
		if !errors.As(err, &hu) || hu.Host != "laptop" || !errors.Is(err, ErrClosed) {
			t.Errorf("%s on a dropped link: %v, want a mcpmgr.HostUnavailableError naming laptop", name, err)
		}
	}
}
