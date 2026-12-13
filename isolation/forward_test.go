package isolation

// The fleet envelope (ServeHostConfig.Forwarded, RemoteHostOptions.Forward):
// only a manager's owner link may name another caller.

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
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
		{"Forwarded, not owner", Identity{ID: "k:x"}, ServeHostConfig{Forwarded: true}},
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
	rh := forwardingClient(t, h, Identity{ID: "k:mgr", Owner: true}, ServeHostConfig{Forwarded: true})
	if _, err := rh.List(alice, ListOptions{}); err != nil {
		t.Errorf("a manager's forwarded call: %v", err)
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
	rh := forwardingClient(t, h, Identity{ID: "k:mgr", Owner: true}, ServeHostConfig{Forwarded: true})
	if err := rh.Drain(WithIdentity(t.Context(), Identity{ID: "alice"})); !errors.Is(err, ErrDenied) {
		t.Errorf("a forwarded non-owner drained the host: %v", err)
	}
	// A LocalHost is no fleet member: it has no drain.
	if err := rh.Drain(t.Context()); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("drain on a LocalHost: %v", err)
	}
}
