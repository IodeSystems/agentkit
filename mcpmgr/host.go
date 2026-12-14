package mcpmgr

// Host routing: an MCP server the ENGINE never talks to.
//
// Some servers are only reachable from one machine — one behind the corp VPN,
// one whose OAuth flow needs a browser and a keychain — and the engine runs
// somewhere else with no GUI. MCPConfig.Host names the machine that owns such a
// server. With Host set the manager does not spawn Command and does not dial
// URL: it asks the paired host to reach the server and speaks MCP to it
// through the host (HostConn below), one JSON-RPC request at a time. The
// decision is made in spawn() before any transport is built, so there is no
// local path for a host-routed server to fall back to — not a branch a caller
// has to remember to skip.
//
// This file is the seam and the failure. The authentication that belongs to a
// host-routed server (its headers, its 401) is the host's; see MCPConfig.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrHostUnavailable is what errors.Is matches for a *HostUnavailableError:
// the server the engine needs is owned by a host the engine cannot reach. It
// means "the paired laptop is off, asleep, or not paired", never "the server is
// broken" — and it is the ONLY outcome for a host-routed server whose host is
// gone: there is no local address to fall back to.
var ErrHostUnavailable = errors.New("mcp: host unavailable")

// HostUnavailableError says which server could not be reached, through which
// host, and why when the host was there to say so. Host is MCPConfig.Host (the
// owning host's name, as configured); Server is MCPConfig.Name, so a desk can
// render "corp-wiki (laptop) unreachable" without resolving the id. Err is the
// host's own error when Reach returned one, nil when no host was registered
// for the name at all — errors.Is reaches both it and ErrHostUnavailable.
type HostUnavailableError struct {
	Server string
	Host   string
	Err    error
}

func (e *HostUnavailableError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("mcp: %s is owned by host %s, which could not reach it: %v", e.Server, e.Host, e.Err)
	}
	return fmt.Sprintf("mcp: %s is owned by host %s, which is not available (no host registered under that name)", e.Server, e.Host)
}

func (e *HostUnavailableError) Is(target error) bool { return target == ErrHostUnavailable }

// Unwrap exposes the host's own error, so a caller can tell a sleeping laptop
// from a server the host reached and refused.
func (e *HostUnavailableError) Unwrap() error { return e.Err }

// Host is the paired machine that owns a host-routed server. One host serves
// every server whose MCPConfig.Host names it; the engine calls Reach once per
// server it starts, and again on a restart.
//
// Reach is where the engine's position ends: the host opens whatever it needs
// (a socket to URL, a tunnel, a local proxy) and hands back the connection.
// The engine holds no socket of its own. A host that cannot reach the server
// should return an error — it is reported as an *HostUnavailableError, with the
// host's error kept as the cause.
type Host interface {
	Reach(ctx context.Context, cfg MCPConfig) (HostConn, error)
}

// HostConn is one connection from the engine to a host-routed server, as the
// host offers it: the MCP methods, request and response, with no wire in
// sight. The engine's own protocol layer (initialize, tools/list paging,
// tools/call) runs on top of it exactly as it does over stdio or HTTP.
//
// Call takes the params as sent and returns the result as sent, both raw JSON:
// the host translates, it does not interpret. Notify is a message the server
// is owed (notifications/initialized, notifications/cancelled); a host that
// cannot deliver one should say so rather than drop it.
type HostConn interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(ctx context.Context, method string, params any) error
	Close() error
}

// reachHost asks the host that owns cfg to open the server. Every way of
// failing to do so is an *HostUnavailableError, because the engine has no
// other address for a host-routed server: "no host under that name" and "the
// host answered, and could not reach it" are one failure to a caller, and both
// keep the detail (HostFor, and the cause via Unwrap) for whoever renders it.
func (m *Manager) reachHost(ctx context.Context, cfg MCPConfig) (HostConn, error) {
	h, ok := m.HostFor(cfg.Host)
	if !ok {
		return nil, &HostUnavailableError{Server: cfg.Name, Host: cfg.Host}
	}
	conn, err := h.Reach(ctx, cfg)
	if err != nil {
		return nil, &HostUnavailableError{Server: cfg.Name, Host: cfg.Host, Err: err}
	}
	if conn == nil {
		return nil, &HostUnavailableError{Server: cfg.Name, Host: cfg.Host, Err: errors.New("host returned no connection")}
	}
	return conn, nil
}

// hostTransport is the HostConn presented as the manager's transport, so a
// host-routed server needs no other change in spawn than the one it replaces.
// The two server→client hooks are no-ops: this side of the seam holds no
// connection to read from, so a host-routed server pushes nothing to the
// engine today.
type hostTransport struct {
	conn HostConn
	mgr  *Manager
	cfg  MCPConfig
	// gate is the owning host's one-refresh gate, shared by every transport
	// of that host's servers: see hostAuthGate.
	gate *hostAuthGate
}

func (t *hostTransport) call(ctx context.Context, method string, params, out any) error {
	// The generation this request goes out under, read before it is sent: a
	// 401 whose generation has moved on means another request already ran the
	// episode, so this one takes that outcome instead of asking the host
	// again. See hostAuthGate.
	sent := t.gate.generation()

	raw, err := t.conn.Call(ctx, method, params)
	if err != nil {
		// A 401 from this server is the host's report of one, not a wire the
		// engine saw: the host ran into it, and says so with the challenge.
		// The engine publishes the notice and retries once when the host
		// re-authenticated; a second 401 goes back as it came. See
		// hostauth.go.
		var uerr *UnauthorizedError
		if !errors.As(err, &uerr) {
			return err
		}
		if !t.mgr.hostAuthNeeded(ctx, t.cfg, uerr.WWWAuthenticate, sent) {
			return err
		}
		if raw, err = t.conn.Call(ctx, method, params); err != nil {
			return err
		}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (t *hostTransport) notify(ctx context.Context, method string, params any) error {
	return t.conn.Notify(ctx, method, params)
}

func (t *hostTransport) close() error { return t.conn.Close() }

func (t *hostTransport) setNotificationHandler(func(method string, params map[string]any)) {}

func (t *hostTransport) setRequestHandler(fn connRequestHandler) {}

// RegisterHost makes h the host that owns every server whose MCPConfig.Host
// names host. Register before StartServer: a server is routed when it starts.
// Re-registering the same name replaces the host, so a re-paired laptop takes
// over without a restart of the manager.
func (m *Manager) RegisterHost(host string, h Host) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosts == nil {
		m.hosts = map[string]Host{}
	}
	m.hosts[host] = h
}

// HostFor reports the host registered under name, and whether one is.
func (m *Manager) HostFor(name string) (Host, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.hosts[name]
	return h, ok
}
