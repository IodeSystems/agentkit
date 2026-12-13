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
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/iodesystems/agentkit/mcpmgr"
	"github.com/iodesystems/agentkit/mcpmgr/mcpauth"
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
	// ResourceMetadata is the RFC 9728 URL from the challenge, "" if none
	// or if discovery would not fetch it (mcpauth.CheckURL: https, no
	// link-local or metadata address, no loopback or private literal
	// unless the server's own URL is loopback): the server chose it, and a
	// Reauth that fetched it as given would GET whatever the server named
	// from the host's network. WWWAuthenticate keeps it as sent; a Reauth
	// that reads it from there checks it the same way.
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
// MCPAuth, which never leaves this process: the relay calls Headers and
// Reauth here, and the far end of the link sees MCP messages only.
type mcpRelayHost struct {
	auth MCPAuth // nil: no headers, and a challenge is the server's error
	host string  // MCPAuthNotice.Host
	rec  *record // the root box's record, for the auth notices

	mu sync.Mutex
	// gates is one challenge gate per server, shared by every relay to
	// it: one person, one passkey prompt, however many sessions hit the
	// expired token at once (a request sent before a Reauth finished
	// retries with its outcome instead of asking again).
	gates map[string]*mcpmgr.ChallengeGate
}

func newMCPRelayHost(auth MCPAuth, rec *record) *mcpRelayHost {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	return &mcpRelayHost{auth: auth, host: host, rec: rec, gates: map[string]*mcpmgr.ChallengeGate{}}
}

func (h *mcpRelayHost) gate(server string) *mcpmgr.ChallengeGate {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.gates[server]
	if g == nil {
		g = mcpmgr.NewChallengeGate()
		h.gates[server] = g
	}
	return g
}

// open is m's relay. It dials nothing yet: the first message does. It
// lives until Close, as a stdio server's process does, not as long as ctx.
func (h *mcpRelayHost) open(ctx context.Context, m MCPServer) (io.ReadWriteCloser, error) {
	cfg := mcpmgr.HTTPRelayConfig{URL: m.URL}
	if h.auth != nil {
		cfg.Gate = h.gate(m.Name)
		cfg.Headers = func(ctx context.Context) (http.Header, error) { return h.auth.Headers(ctx, m.Name) }
		cfg.OnChallenge = func(ctx context.Context, status int, www string) error {
			return h.reauth(ctx, m, Challenge{Status: status, WWWAuthenticate: www, ResourceMetadata: resourceMetadata(www, m.URL)})
		}
	}
	return mcpmgr.NewHTTPRelay(context.WithoutCancel(ctx), cfg)
}

// reauth runs Reauth for m (the gate makes it one at a time per server),
// with the notices around it in the root box's record: a remote client
// following Events sees a person is being asked, and when it ended.
func (h *mcpRelayHost) reauth(ctx context.Context, m MCPServer, ch Challenge) error {
	notice := MCPAuthNotice{Server: m.Name, URL: m.URL, Host: h.host}
	h.rec.add(Event{Kind: "mcp.auth-needed", MCPAuth: &notice})
	err := h.auth.Reauth(ctx, m.Name, ch)
	done := notice
	if err != nil {
		done.Outcome = err.Error()
	}
	h.rec.add(Event{Kind: "mcp.auth-done", MCPAuth: &done})
	return err
}

// resourceMetadata is the RFC 9728 URL a Bearer challenge names, "" if
// none or if mcpauth's discovery rules refuse it (Challenge says why).
// Loopback is allowed only for a server that is itself on loopback (a
// local dev server): it names nothing the host's own server could not
// reach, while a remote one naming the host's loopback is the attack.
func resourceMetadata(www, serverURL string) string {
	c, ok := mcpauth.BearerChallenge(www)
	if !ok || c.Params["resource_metadata"] == "" {
		return ""
	}
	var opts []mcpauth.Option
	if u, err := url.Parse(serverURL); err == nil && loopbackHostName(u.Hostname()) {
		opts = append(opts, mcpauth.AllowLoopback())
	}
	if mcpauth.CheckURL(c.Params["resource_metadata"], opts...) != nil {
		return ""
	}
	return c.Params["resource_metadata"]
}

// loopbackHostName: "localhost" or a loopback IP literal (no lookup).
func loopbackHostName(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
