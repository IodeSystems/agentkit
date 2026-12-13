package isolation

// MCP configuration is carried by the isolation layer (Carl, 2026-12-12). A
// Host's root box, a Box and a Workspace each carry named servers. The
// OWNER sets them (only an owner link may call SetMCPServers); a server
// whose Source is "project" (declared by the repository, not the person)
// is started only when the Authorizer allows it (op "mcp.start-project"):
// project trust is the implementor's decision, not a flag here. MCP(name) starts a configured server where it runs (so a server
// that only works inside that network just works) and proxies it back: the
// caller names a server, it never supplies a command. A workspace's servers
// get the workspace's env, leases and config (a db MCP sees the forked
// DATABASE_URL). dun's MCP manager lists them as <server>@<box>.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// Transport is "stdio" (Command), "dial" (URL: a TCP proxy from where
	// the scope runs, the client speaks HTTP and so needs the token), or
	// "http": the HOST AGENT is the MCP HTTP client (its network, its VPN,
	// its credentials, LocalHostConfig.MCPAuth) and relays JSON-RPC
	// messages, so MCP(name) returns an MCPConn with Stdio, the same shape
	// as a stdio server, and tokens never cross the link. "" infers stdio
	// from Command and dial from URL. "http" is not built yet (design
	// §13): MCP(name) on one is ErrNotImplemented.
	Transport string `json:"transport,omitempty"`
}

// MCPServer.Transport values.
const (
	MCPStdio = "stdio"
	MCPDial  = "dial"
	MCPHTTP  = "http"
)

// checkTransport refuses a Transport the server's fields cannot take: stdio
// needs Command, dial and http a URL.
func (m MCPServer) checkTransport() error {
	switch m.Transport {
	case "":
		return nil
	case MCPStdio:
		if len(m.Command) > 0 {
			return nil
		}
	case MCPDial, MCPHTTP:
		if m.URL != "" {
			return nil
		}
	default:
		return fmt.Errorf("isolation: MCP server %q: transport %q is not stdio, dial or http", m.Name, m.Transport)
	}
	return fmt.Errorf("isolation: MCP server %q: transport %s does not fit its command or url", m.Name, m.Transport)
}

// MCPAuth is the host's credentials for its "http" MCP servers: called at
// the host agent, never on the engine's side. The gate runs first: an open
// the Authorizer refuses never reaches Headers or Reauth.
type MCPAuth interface {
	// Headers is called before every HTTP request to server (cache, return
	// fast).
	Headers(ctx context.Context, server string) (http.Header, error)
	// Reauth obtains new credentials after a challenge (may be
	// interactive: a passkey). Bounded by ctx; the library never opens a
	// browser.
	Reauth(ctx context.Context, server string, ch Challenge) error
}

// Challenge is an HTTP MCP server's auth rejection.
type Challenge struct {
	Status          int    // 401 or 403
	WWWAuthenticate string // as sent
	// ResourceMetadata is the RFC 9728 URL from the challenge, "" if none.
	ResourceMetadata string
}

// MCPAuthNotice is an mcp.auth-needed or mcp.auth-done event's subject,
// written into the ROOT box's record of the host that owns the server, so a
// remote client following Events sees that a person is being asked.
type MCPAuthNotice struct {
	Server string `json:"server"`
	URL    string `json:"url"`
	Host   string `json:"host"`
	// Outcome is mcp.auth-done's: "" when Reauth succeeded, else its error.
	Outcome string `json:"outcome,omitempty"`
}

// ErrHostUnavailable is a host that owns a server (or a box) and cannot be
// reached: there is no fallback, and never a direct connection from the
// engine's side.
var ErrHostUnavailable = errors.New("isolation: host unavailable")

// HostUnavailableError names the host (RemoteHostOptions.Name).
type HostUnavailableError struct {
	Host string
	Err  error
}

func (e *HostUnavailableError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("isolation: host %s unavailable", e.Host)
	}
	return fmt.Sprintf("isolation: host %s unavailable: %v", e.Host, e.Err)
}

func (e *HostUnavailableError) Is(t error) bool { return t == ErrHostUnavailable }
func (e *HostUnavailableError) Unwrap() error   { return e.Err }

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
	// State: "stopped", "running", "failed", "denied".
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
