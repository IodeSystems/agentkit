package mcpmgr

// Authentication of a host-routed server: the headers it needs, and the 401
// that asks for them again, both run on the machine that OWNS the server.
//
// The engine holds no token for a host-routed server and never sees one. It
// does not dial the server (host.go), so it has no request to put a header
// on: the host applies MCPAuth.Headers to the requests IT sends, and what
// crosses the seam is the server's JSON-RPC answer and nothing else.
//
// What the engine owns is the notice. A 401 from a host-routed server reaches
// the engine as an *UnauthorizedError coming out of HostConn.Call — the host's
// way of reporting the server's challenge, and the same type the local HTTP
// path raises (auth.go). On it the engine publishes mcp.auth-needed naming
// the server and the host, then runs the owning host's Reauth when one is
// registered here, and retries the request once when that succeeds. The
// notice carries the server and the host and nothing else: no token, no
// challenge, no response body.
//
// Register the hook under the host's name with RegisterMCPAuth. When the host
// is the same process as the engine its Reauth runs here; a host across a link
// runs the same two functions on its own side and reports the 401 the same
// way. The notice is published either way — that is the part a desk depends
// on, and the part that needs no credential to be useful.

import (
	"context"
	"net/http"
)

// MethodMCPAuthNeeded is the method of the notice the engine publishes when a
// host-routed server answers 401: a host-routed server's 401 has to arrive
// through the seam (the engine holds no connection to read it off), so the
// host reports it and the engine turns it into one Notification, which is the
// shape SetNotificationHandler already takes.
const MethodMCPAuthNeeded = "mcp.auth-needed"

// MCPAuth is the authentication of a host-routed server, run on the owning
// host. Neither function is serialized and neither is called by the engine to
// produce something it keeps: Headers is the host's to apply to its own
// requests, and Reauth is the host's to run when the server refuses.
type MCPAuth struct {
	// Headers returns what the host puts on its requests to the server —
	// Authorization: Bearer <token> for a server that takes a token. The
	// values never come back to the engine: the host applies them and sends.
	// An error fails the host's request (it reaches the engine as the error
	// Reach or Call returned, not as a 401).
	Headers func(ctx context.Context) (http.Header, error)
	// Reauth runs when the server answered 401, with the challenge as the
	// server sent it (WWW-Authenticate; resource_metadata in it starts RFC
	// 9728 discovery — see mcpauth). It should obtain whatever Headers then
	// returns. Returning nil makes the engine retry the request once; an
	// error, or no hook at all, leaves the 401 to the caller.
	Reauth func(ctx context.Context, wwwAuthenticate string) error
}

// RegisterMCPAuth makes auth the authentication for every host-routed server
// whose MCPConfig.Host names host. Register before StartServer, as with
// RegisterHost: a server's 401 is answered by whatever is registered when it
// arrives. Re-registering replaces, so a re-paired laptop takes over without a
// restart.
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

// hostAuthNeeded is the engine's half of one host-routed 401: publish the
// notice, then run the owning host's Reauth. It reports whether the request
// may be retried — true only when a Reauth was registered and returned nil.
//
// The notice goes out BEFORE Reauth runs: Reauth is the interactive one (a
// browser, a keychain prompt), and a desk that is waiting to say "log in on
// your laptop" should not learn it from whatever that takes.
//
// The params are the server's name and the owning host's name and nothing
// else, so the notice cannot carry a credential by accident. ServerID is the
// server's id, as every Notification's is.
func (m *Manager) hostAuthNeeded(ctx context.Context, cfg MCPConfig, wwwAuthenticate string) bool {
	m.mu.RLock()
	auth, ok := m.hostAuth[cfg.Host]
	onNotify := m.onNotify
	m.mu.RUnlock()

	if onNotify != nil {
		onNotify(Notification{
			ServerID: cfg.ID,
			Method:   MethodMCPAuthNeeded,
			Params:   map[string]any{"server": cfg.Name, "host": cfg.Host},
		})
	}
	if !ok || auth.Reauth == nil {
		return false
	}
	return auth.Reauth(ctx, wwwAuthenticate) == nil
}
