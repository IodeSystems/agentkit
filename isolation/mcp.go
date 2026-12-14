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
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// MCPServer is one configured server. Stdio servers have Command; HTTP (or
// SSE) servers have URL, reached from where the scope runs (dial) or by the
// host agent itself (http).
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
	// from Command and dial from URL. "http" is the ROOT box's only (the
	// person's configuration, on the host agent): see mcpRelayHost.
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
// server and for an "http" one (the host agent's relay: newline-framed
// JSON-RPC, no URL, no headers), Dial for a "dial" one (each call one
// proxied connection to its URL, from inside the scope's network).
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

// errHTTPNotHere refuses an "http" server on a scope that is not a host
// agent's root box: a box agent's, a workspace's, a bare LocalScope's.
// Relaying from inside a box would be the box's network and no credentials,
// which is not the server the person configured; relaying a BOX's server
// from the host agent would let whoever configures that box (a session
// owns its box) point the host's network, its VPN and its MCPAuth at a URL
// of its choosing. So a box reaches an HTTP server the person configured
// on the root box, by name, through mcp.open's gate. Never a fallback to
// dial: that hands the client the server.
func errHTTPNotHere(name string) error {
	return fmt.Errorf("isolation: MCP server %q: transport http is relayed by the host agent for the root box's servers only; configure it on the host's root box", name)
}

// mcpRelayHost is what lets a scope relay "http" servers: set on the host
// agent's root box by NewLocalHost, nowhere else. It holds the host's
// MCPAuth (mcpmgr's: one type for this relay and a host-routed server on the
// engine), which never leaves this process: the relay calls Headers and
// Reauth here, and the far end of the link sees MCP messages only.
type mcpRelayHost struct {
	auth mcpmgr.MCPAuth // zero: no headers, and a challenge is the server's error
	host string         // AuthNotice.Host
	rec  *record        // the root box's record, for the auth notices

	mu sync.Mutex
	// gates is one mcpmgr.AuthGate per server, shared by every relay to
	// it: one person, one passkey prompt, however many sessions hit the
	// expired token at once (a request sent before a Reauth finished
	// retries with its outcome instead of asking again).
	gates map[string]*mcpmgr.AuthGate
}

func newMCPRelayHost(auth mcpmgr.MCPAuth, rec *record) *mcpRelayHost {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	return &mcpRelayHost{auth: auth, host: host, rec: rec, gates: map[string]*mcpmgr.AuthGate{}}
}

func (h *mcpRelayHost) gate(server string) *mcpmgr.AuthGate {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.gates[server]
	if g == nil {
		g = mcpmgr.NewAuthGate()
		h.gates[server] = g
	}
	return g
}

// open is m's relay. It dials nothing yet: the first message does. It
// lives until Close, as a stdio server's process does, not as long as ctx.
func (h *mcpRelayHost) open(ctx context.Context, m MCPServer) (io.ReadWriteCloser, error) {
	cfg := mcpmgr.HTTPRelayConfig{URL: m.URL, Gate: h.gate(m.Name)}
	if hdr := h.auth.Headers; hdr != nil {
		cfg.Headers = func(ctx context.Context) (http.Header, error) { return hdr(ctx, m.Name) }
	}
	if h.auth.Reauth != nil {
		cfg.OnChallenge = func(ctx context.Context, ch mcpmgr.Challenge) error { return h.reauth(ctx, m, ch) }
	}
	return mcpmgr.NewHTTPRelay(context.WithoutCancel(ctx), cfg)
}

// reauth runs Reauth for m (the gate makes it one at a time per server),
// with mcpmgr's notices around it (RunReauth) in the root box's record: a
// remote client following Events sees a person is being asked, and when it
// ended.
func (h *mcpRelayHost) reauth(ctx context.Context, m MCPServer, ch mcpmgr.Challenge) error {
	n := mcpmgr.NewAuthNotice(m.Name, h.host, m.URL, ch.Status)
	return mcpmgr.RunReauth(ctx, h.auth, n, ch, func(method string, n mcpmgr.AuthNotice) {
		h.rec.add(Event{Kind: method, MCPAuth: &n})
	})
}
