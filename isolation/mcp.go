package isolation

// MCP configuration lives in the isolation layer (Carl, 2026-12-12). A Host,
// a Box and a Workspace each carry named servers. The OWNER sets them (only
// an owner link may call SetMCPServers); a workspace may also take its
// project's declared servers, but only after the person trusts that project
// (Trusted). MCP(name) starts a configured server where it runs (so a server
// that only works inside that network just works) and proxies it back: the
// caller names a server, it never supplies a command. A workspace's servers
// get the workspace's env, leases and config (a db MCP sees the forked
// DATABASE_URL). dun's MCP manager lists them as <server>@<box>.

import (
	"context"
	"io"
	"strings"
)

// MCPServer is one configured server. Stdio servers have Command; HTTP (or
// SSE) servers have URL, reached from where the scope runs.
type MCPServer struct {
	Name    string   `json:"name"`
	Command []string `json:"command,omitempty"`
	Env     []string `json:"env,omitempty"`
	Dir     string   `json:"dir,omitempty"`
	URL     string   `json:"url,omitempty"`
	// Source is "owner" or "project".
	Source string `json:"source,omitempty"`
	// Trusted is set when the person trusted a project's declared server.
	// An untrusted project server is listed, never started.
	Trusted bool `json:"trusted,omitempty"`
}

// Redacted keeps env keys and drops their values.
func (m MCPServer) Redacted() MCPServer {
	if m.Env != nil {
		e := make([]string, len(m.Env))
		for i, kv := range m.Env {
			k, _, _ := strings.Cut(kv, "=")
			e[i] = k + "="
		}
		m.Env = e
	}
	return m
}

// MCPServerInfo is a configured server and its state.
type MCPServerInfo struct {
	MCPServer
	// State: "stopped", "running", "failed", "untrusted".
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// MCPConn is a started server's proxied transport: Stdio for a stdio
// server, Dial for an HTTP/SSE one (each call one proxied connection to
// its URL, from inside the scope's network).
type MCPConn struct {
	Stdio io.ReadWriteCloser
	Dial  func(ctx context.Context) (Conn, error)
	// URL is the server's own, for the Host header and paths.
	URL string
}

// MCPHost is the MCP surface a Host, Box and Workspace share.
type MCPHost interface {
	MCPServers(ctx context.Context) ([]MCPServerInfo, error)
	// SetMCPServers replaces the configured list. Owner link only.
	SetMCPServers(ctx context.Context, servers []MCPServer) error
	MCP(ctx context.Context, name string) (MCPConn, error)
}
