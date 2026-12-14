package isolation

// MCPRoute: a host's MCP servers as mcpmgr's host-routed servers
// (MCPConfig.Host), so an engine that runs mcpmgr.Manager reaches a host
// agent's servers the same way it reaches any host-routed one: register the
// route under the host's name, and every server whose MCPConfig.Host names it
// is opened with MCP(cfg.Name) — the host's gate (mcp.open), its network, its
// MCPAuth — and spoken to over the conn's stream (mcpmgr.NewStreamConn: the
// frame cap on every line, notifications/cancelled for a canceled call).
//
// This is the same seam as aw4's in-process Host, one level further away: the
// host answers its own challenges (its relay runs MCPAuth.Reauth, through a
// per-server mcpmgr.AuthGate, and records mcp.auth-needed / mcp.auth-done in
// its root box's events), so no *mcpmgr.UnauthorizedError reaches the engine
// through a route, and the engine needs no MCPAuth for these servers. A
// challenge the host could not cure arrives as the relay's JSON-RPC error.
//
// A host that cannot open the server fails the start as every host-routed
// server does: *mcpmgr.HostUnavailableError naming the server and the host,
// with MCP's error as the cause (an ErrDenied, a dropped link's own
// *mcpmgr.HostUnavailableError). A "dial" server has no stream to route (its
// client speaks HTTP through the conn's Dial and holds the token); it is
// refused here.

import (
	"context"
	"fmt"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// MCPOpener is what serves a named MCP server's conn: a Host (LocalHost,
// RemoteHost), a Box, a Workspace.
type MCPOpener interface {
	MCP(ctx context.Context, name string) (MCPConn, error)
}

// MCPRoute is h as the mcpmgr.Host for its servers: register it with
// Manager.RegisterHost under the name MCPConfig.Host uses.
func MCPRoute(h MCPOpener) mcpmgr.Host { return mcpRoute{h} }

type mcpRoute struct{ h MCPOpener }

func (r mcpRoute) Reach(ctx context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	conn, err := r.h.MCP(ctx, cfg.Name)
	if err != nil {
		return nil, err
	}
	if conn.Stdio == nil {
		return nil, fmt.Errorf("isolation: MCP server %q has transport dial: the engine speaks HTTP to it over MCPConn.Dial, not through a route", cfg.Name)
	}
	return mcpmgr.NewStreamConn(conn.Stdio, cfg.MaxFrameBytes), nil
}
