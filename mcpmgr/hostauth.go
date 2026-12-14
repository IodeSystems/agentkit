package mcpmgr

// Authentication of a server whose credential the ENGINE does not hold, in
// one model for both places it runs:
//
//   - on a host agent, which is the server's HTTP client and relays its
//     messages (relay.go; isolation's "http" MCP transport): the relay applies
//     MCPAuth.Headers to its own requests and runs MCPAuth.Reauth on a
//     challenge, and what crosses to the engine is MCP messages only;
//   - on the engine, for a host-routed server (MCPConfig.Host, host.go) whose
//     host reported a challenge as an *UnauthorizedError out of
//     HostConn.Call: the Manager runs the MCPAuth registered for that host
//     (RegisterMCPAuth) — the same process as the host when the host is
//     in-process, which is the only case where the engine has one to run.
//
// Both refresh through an AuthGate (authgate.go), so N requests refused
// together cost one Reauth (the relay's per server, the Manager's per owning
// host), and both announce it with the same notice, RunReauth: mcp.auth-needed
// before Reauth runs (it is the interactive one: a desk waiting to say "log in
// on your laptop" should not learn it from however long the login takes) and
// mcp.auth-done after, with the outcome. The notice is an AuthNotice: the
// server, the host, the server's URL without its query or userinfo, the
// status (401, or 403 for insufficient_scope) and, on done, the outcome. Never
// a token, a header, the challenge or a response body.
//
// Where the notice goes is the runner's: the Manager publishes it as a
// Notification (SetNotificationHandler; AuthNoticeOf reads it back), and
// isolation writes it into the root box's record as an Event.
//
// Which refusals are challenges is one rule, isChallenge (auth.go): a 401, or
// a 403 carrying WWW-Authenticate.

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/iodesystems/agentkit/mcpmgr/mcpauth"
)

// The auth notice's two methods (AuthNotice): a person is being asked, and
// the asking ended.
const (
	MethodMCPAuthNeeded = "mcp.auth-needed"
	MethodMCPAuthDone   = "mcp.auth-done"
)

// MCPAuth is the authentication of a server, run where its credential lives
// (see the top of this file). Neither function is serialized, and neither
// hands the engine anything it keeps. Either may be nil: no Headers sends
// none, no Reauth leaves a challenge to the caller.
type MCPAuth struct {
	// Headers returns what goes on every request to server (MCPConfig.Name,
	// or isolation's MCPServer.Name) — Authorization: Bearer <token> for a
	// server that takes a token. Called often: cache, return fast. The
	// values never reach the engine. An error fails the request (not as a
	// challenge).
	Headers func(ctx context.Context, server string) (http.Header, error)
	// Reauth obtains new credentials after server's challenge (it may be
	// interactive: a passkey, a browser login; bounded by ctx — the library
	// never opens a browser). Returning nil retries the refused request
	// once; an error, or no hook, leaves the refusal to the caller.
	//
	// Reauth may call back in — another tool call, anything that reaches a
	// server — for any server. Behind another gate (another server on the
	// relay, another host on the Manager) it is an ordinary call. Behind its
	// own it does not start a second episode and does not wait for this one:
	// the ctx it arrives on names the episode in flight, so the call is left
	// to fail on its own merits — a refusal comes back as it came, with no
	// second notice and no second Reauth. Handing this ctx on is therefore
	// safe; dropping it is what makes such a call wait forever.
	//
	// The marker is not bounded to the call: a ctx kept past this return
	// still carries it, and a later refusal arriving on it is read as a
	// re-entry too — it goes back to its caller with no notice and no
	// Reauth, silently. Let the ctx die with Reauth.
	Reauth func(ctx context.Context, server string, ch Challenge) error
}

// Challenge is a server's auth rejection, as Reauth gets it.
type Challenge struct {
	// Status is 401, or 403: MCP's insufficient_scope, a valid credential
	// that is too narrow. Reauth should ask for the scope the challenge
	// names (scope="..." in WWWAuthenticate) rather than log in again as it
	// was.
	Status          int
	WWWAuthenticate string // as sent
	// ResourceMetadata is the RFC 9728 URL from the challenge, "" if none
	// or if discovery would not fetch it (mcpauth.CheckURL: https, no
	// link-local or metadata address, no loopback or private literal unless
	// the server's own URL is loopback): the server chose it, and a Reauth
	// that fetched it as given would GET whatever the server named from the
	// host's network. WWWAuthenticate keeps it as sent; a Reauth that reads
	// it from there checks it the same way.
	ResourceMetadata string
}

// NewChallenge is the Challenge for a rejection from the server at
// serverURL (whose loopback-ness decides whether a loopback
// resource_metadata may stand).
func NewChallenge(status int, wwwAuthenticate, serverURL string) Challenge {
	return Challenge{Status: status, WWWAuthenticate: wwwAuthenticate,
		ResourceMetadata: resourceMetadata(wwwAuthenticate, serverURL)}
}

// resourceMetadata is the RFC 9728 URL a Bearer challenge names, "" if none
// or if mcpauth's discovery rules refuse it (Challenge says why). Loopback
// is allowed only for a server that is itself on loopback (a local dev
// server): it names nothing the server could not reach, while a remote one
// naming the host's loopback is the attack.
func resourceMetadata(www, serverURL string) string {
	c, ok := mcpauth.BearerChallenge(www)
	if !ok || c.Params["resource_metadata"] == "" {
		return ""
	}
	var opts []mcpauth.Option
	if u, err := url.Parse(serverURL); err == nil && loopbackHost(u.Hostname()) {
		opts = append(opts, mcpauth.AllowLoopback())
	}
	if mcpauth.CheckURL(c.Params["resource_metadata"], opts...) != nil {
		return ""
	}
	return c.Params["resource_metadata"]
}

// AuthNotice is the subject of mcp.auth-needed and mcp.auth-done, wherever
// it is published: a Notification's Params (AuthNoticeOf), an isolation
// Event's MCPAuth.
type AuthNotice struct {
	Server string `json:"server"`
	Host   string `json:"host"`
	// URL is the server's, without userinfo, query or fragment (any of
	// which may hold a credential); "" when the server has none (stdio).
	URL string `json:"url,omitempty"`
	// Status is the challenge's: 401, or 403 for insufficient_scope (more
	// access, not a new login).
	Status int `json:"status,omitempty"`
	// Outcome is mcp.auth-done's: "" when Reauth succeeded, else its error.
	Outcome string `json:"outcome,omitempty"`
}

// NewAuthNotice is the notice for server, owned by host, at serverURL, for a
// challenge of status.
func NewAuthNotice(server, host, serverURL string, status int) AuthNotice {
	return AuthNotice{Server: server, Host: host, URL: noticeURL(serverURL), Status: status}
}

// noticeURL is raw without userinfo, query or fragment.
func noticeURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// params is n as a Notification's Params.
func (n AuthNotice) params() map[string]any {
	p := map[string]any{"server": n.Server, "host": n.Host}
	if n.URL != "" {
		p["url"] = n.URL
	}
	if n.Status != 0 {
		p["status"] = n.Status
	}
	if n.Outcome != "" {
		p["outcome"] = n.Outcome
	}
	return p
}

// AuthNoticeOf reads an mcp.auth-needed or mcp.auth-done Notification back
// into its AuthNotice; false for any other method.
func AuthNoticeOf(n Notification) (AuthNotice, bool) {
	if n.Method != MethodMCPAuthNeeded && n.Method != MethodMCPAuthDone {
		return AuthNotice{}, false
	}
	s := func(k string) string { v, _ := n.Params[k].(string); return v }
	out := AuthNotice{Server: s("server"), Host: s("host"), URL: s("url"), Outcome: s("outcome")}
	switch v := n.Params["status"].(type) {
	case int:
		out.Status = v
	case float64:
		out.Status = int(v)
	}
	return out, true
}

// errNoReauth is RunReauth with no Reauth to run: the notice went out, and
// the refusal stands.
var errNoReauth = errors.New("mcp: no Reauth registered")

// RunReauth is the one way a refresh is announced and run: publish
// mcp.auth-needed with n, run auth.Reauth for n.Server, publish mcp.auth-done
// with its outcome. With no Reauth the needed notice still goes out (it is
// the part a desk depends on, and it needs no credential to be useful), no
// done follows, and the result is an error. Run it inside an AuthGate's
// refresh, so concurrent refusals announce one episode.
func RunReauth(ctx context.Context, auth MCPAuth, n AuthNotice, ch Challenge, publish func(method string, n AuthNotice)) error {
	if publish == nil {
		publish = func(string, AuthNotice) {}
	}
	publish(MethodMCPAuthNeeded, n)
	if auth.Reauth == nil {
		return errNoReauth
	}
	err := auth.Reauth(ctx, n.Server, ch)
	done := n
	if err != nil {
		done.Outcome = err.Error()
	}
	publish(MethodMCPAuthDone, done)
	return err
}

// RegisterMCPAuth makes auth the authentication for every host-routed server
// whose MCPConfig.Host names host. Register before StartServer, as with
// RegisterHost: a server's challenge is answered by whatever is registered
// when it arrives. Re-registering replaces, so a re-paired laptop takes over
// without a restart.
func (m *Manager) RegisterMCPAuth(host string, auth MCPAuth) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hostAuth == nil {
		m.hostAuth = map[string]MCPAuth{}
	}
	m.hostAuth[host] = auth
}

// MCPAuthFor reports the auth registered for host, and whether any is.
func (m *Manager) MCPAuthFor(host string) (MCPAuth, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.hostAuth[host]
	return a, ok
}

// hostAuthGateFor returns the owning host's gate, creating it on first use:
// one per host, because Reauth is registered per host.
func (m *Manager) hostAuthGateFor(host string) *AuthGate {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.hostAuthGates[host]
	if !ok {
		g = NewAuthGate()
		if m.hostAuthGates == nil {
			m.hostAuthGates = map[string]*AuthGate{}
		}
		m.hostAuthGates[host] = g
	}
	return g
}

// hostAuthNeeded is the engine's half of one host-routed challenge: through
// the host's gate, RunReauth with the host's MCPAuth, the notices published
// as Notifications naming the server (ServerID, as every Notification's is).
// It reports whether the request may be retried: true only when a Reauth ran
// (here or in the episode the request was sent during) and returned nil. A
// re-entry from inside this host's own Reauth is never retried and publishes
// nothing (AuthGate).
func (m *Manager) hostAuthNeeded(ctx context.Context, t *hostTransport, ch Challenge, sent uint64) bool {
	return t.gate.refresh(ctx, sent, func(ctx context.Context) error {
		m.mu.RLock()
		auth := m.hostAuth[t.cfg.Host]
		onNotify := m.onNotify
		m.mu.RUnlock()
		publish := func(method string, n AuthNotice) {
			if onNotify != nil {
				onNotify(Notification{ServerID: t.cfg.ID, Method: method, Params: n.params()})
			}
		}
		return RunReauth(ctx, auth, NewAuthNotice(t.cfg.Name, t.cfg.Host, t.cfg.URL, ch.Status), ch, publish)
	}) == nil
}
