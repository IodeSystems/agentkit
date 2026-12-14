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
// One refresh per host — and a host that refreshes by calling home is not made
// to wait twice: the episode is carried in the ctx handed to Reauth, so a
// Reauth that calls back into the Manager for a server of the same host fails
// on its own merits instead of queueing behind the slot it holds. See
// hostAuthNeeded.
//
// Register the hook under the host's name with RegisterMCPAuth. When the host
// is the same process as the engine its Reauth runs here; a host across a link
// runs the same two functions on its own side and reports the 401 the same
// way. The notice is published either way — that is the part a desk depends
// on, and the part that needs no credential to be useful.

import (
	"context"
	"net/http"
	"sync"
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
	//
	// Reauth may call back into the engine — another tool call, anything that
	// reaches a host-routed server — for any server. For a server of ANOTHER
	// host it is an ordinary call, gated by that host's own gate. For a server
	// of this host it does not start a second episode and does not wait for
	// this one: the ctx it arrives on names the episode in flight, so the call
	// is left to fail on its own merits — a 401 comes back as it came, with no
	// second notice and no second Reauth. Handing this ctx on is therefore
	// safe; dropping it is what makes such a call wait forever.
	//
	// The marker names the episode in flight, and it is not bounded to the
	// call: a ctx kept past this return still carries it, and a later 401 for
	// this host arriving on that ctx is read as a re-entry too — it goes back
	// to its caller with no notice and no Reauth, silently. Let the ctx die
	// with Reauth; a call made after this returns wants a fresh one.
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

// hostAuthGate is the host-routed half of authHooks (auth.go): the one-slot
// semaphore that makes N requests failing together on one expired credential
// cost one refresh, not N. The host-routed path has no Authorization value to
// re-read and compare, so the generation counter stands in for it: a request
// that 401s after a Reauth already completed takes that episode's outcome
// instead of publishing a second notice and running the interactive Reauth a
// second time.
//
// The gate is per owning host, because that is the name Reauth is registered
// under: one laptop answering 401 for two of its servers refreshes once, and a
// third server on another laptop is gated by that laptop's own gate, never by
// this one's.
//
// A gate is also per EPISODE, not per goroutine: the slot says "one refresh at
// a time for this host", and a caller whose ctx came out of a Reauth for this
// host is already inside the one refresh in flight. hostAuthNeeded reads
// reauthEpisode for that and lets such a caller past the slot rather than
// making it wait on the episode it belongs to.
type hostAuthGate struct {
	// slot is a one-slot semaphore rather than a mutex so a caller waiting
	// behind a refresh (which may be an interactive login) can give up on its
	// own ctx.
	slot chan struct{}
	// mu guards gen and ok together: a caller waiting behind an episode needs
	// its outcome, not merely that one happened.
	mu sync.Mutex
	// gen counts completed episodes. A request reads it before its request is
	// sent and compares after the 401 comes back.
	gen uint64
	// ok is the last episode's outcome — whether a retry is worth making. It
	// is recorded even when the episode failed, so the requests behind it do
	// not each publish a notice and each run a hook that already refused.
	ok bool
}

// generation is the episode count as of now, to be compared once the request's
// 401 comes back.
func (g *hostAuthGate) generation() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// ahead reports whether an episode completed while the request counted at sent
// was in flight, and if so what that episode concluded. A request whose
// generation moved on carries the credential that episode obtained, so it does
// not publish a notice and does not run the hook again.
func (g *hostAuthGate) ahead(sent uint64) (bool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen != sent, g.ok
}

// record closes one episode: the counter moves, so requests in flight during it
// see that it happened, and its outcome is kept for the requests behind it.
func (g *hostAuthGate) record(ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gen++
	g.ok = ok
}

// hostAuthGateFor returns the gate for host, creating it on first use.
func (m *Manager) hostAuthGateFor(host string) *hostAuthGate {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.hostAuthGates[host]
	if !ok {
		g = &hostAuthGate{slot: make(chan struct{}, 1)}
		if m.hostAuthGates == nil {
			m.hostAuthGates = map[string]*hostAuthGate{}
		}
		m.hostAuthGates[host] = g
	}
	return g
}

// reauthEpisode is the context key an episode is carried under. Reauth is
// handed the caller's ctx, so a host whose Reauth calls back into the Manager
// for a server of the same host hands that ctx along and the nested call can
// tell it is inside the episode already in flight. The value is the owning
// host's NAME, not a token: the marker is per host, so it cannot be mistaken
// for another host's episode, and a ctx that carries none (every ordinary
// caller) is never treated as a re-entry.
type reauthEpisode struct{}

// withReauthEpisode names host as the episode in flight, for the ctx handed to
// that host's Reauth.
func withReauthEpisode(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, reauthEpisode{}, host)
}

// reenteringHost reports the owning host named by ctx, when it names one: the
// host whose episode this call is inside.
func reenteringHost(ctx context.Context) (string, bool) {
	host, ok := ctx.Value(reauthEpisode{}).(string)
	return host, ok
}

// hostAuthNeeded is the engine's half of one host-routed 401: publish the
// notice, then run the owning host's Reauth. It reports whether the request
// may be retried — true only when a Reauth was registered and returned nil.
//
// sent is the gate generation the failing request was sent under. When a
// Reauth completed while it was in flight the notice and the hook are skipped
// and the request is retried: the credential it carries is the new one, and a
// desk owes the user one line, not one per in-flight request.
//
// The notice goes out BEFORE Reauth runs: Reauth is the interactive one (a
// browser, a keychain prompt), and a desk that is waiting to say "log in on
// your laptop" should not learn it from whatever that takes.
//
// The params are the server's name and the owning host's name and nothing
// else, so the notice cannot carry a credential by accident. ServerID is the
// server's id, as every Notification's is.
//
// A Reauth that calls home for a server of its OWN host is not a second
// episode: the slot it would take is the one its own episode is holding, so
// taking it means waiting for a call that is waiting for this one to return.
// Such a call is left to fail on its own merits — the 401 comes back as it
// came, and nothing is published, run or recorded a second time. A ctx that
// names a different host, or none, is an ordinary caller and waits its turn.
func (m *Manager) hostAuthNeeded(ctx context.Context, cfg MCPConfig, wwwAuthenticate string, sent uint64) bool {
	if host, ok := reenteringHost(ctx); ok && host == cfg.Host {
		return false
	}

	g := m.hostAuthGateFor(cfg.Host)

	// Wait behind any episode already running for this host. Reauth is
	// interactive: a caller that cannot wait gives up on its own ctx.
	select {
	case g.slot <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-g.slot }()

	if moved, ok := g.ahead(sent); moved {
		return ok
	}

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
	// The episode is recorded whatever the hook did: a request that was in
	// flight during it must not run the same refusal again.
	retry := ok && auth.Reauth != nil &&
		auth.Reauth(withReauthEpisode(ctx, cfg.Host), wwwAuthenticate) == nil
	g.record(retry)
	return retry
}
