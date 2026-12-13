package mcpmgr

// Per-request authorization for the Streamable HTTP transport. A static
// Authorization in MCPConfig.Headers is fixed for the life of the connection;
// an OAuth access token or an IdP's JWT expires, and a client that can only
// reconnect to use a new one loses its session. So the token is asked for on
// every request (MCPConfig.Authorization — the caller caches it), and a 401
// runs MCPConfig.OnUnauthorized and retries the request once.
//
// This package does no OAuth itself: no browser, no token storage. The
// mcpauth subpackage has the discovery steps every MCP OAuth client needs
// (WWW-Authenticate, RFC 9728, RFC 8414) as pure functions.

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

// ErrUnauthorized is what errors.Is matches for an *UnauthorizedError: the
// server answered 401 and a refresh, if there was a hook to try one, did not
// help. It means "log in again", not "the server is broken".
var ErrUnauthorized = errors.New("mcp: unauthorized")

// UnauthorizedError is a 401 that survived the refresh-and-retry, or, on the
// HTTP relay only (relay.go), a 403 that carried a challenge (MCP's
// insufficient_scope). WWWAuthenticate is the challenge as the server sent
// it; an MCP server puts resource_metadata in it (RFC 9728), which is where
// OAuth discovery starts — see mcpauth.ParseWWWAuthenticate.
type UnauthorizedError struct {
	// URL is the server's as the host configured it (the HTTP client's;
	// "" from the relay, whose errors reach the engine). Error() never
	// prints it whole: only its origin (httpsafe.go).
	URL string
	// Status is 401 or 403; 0 reads as 401 (the HTTP client's, which
	// refreshes on 401 only, leaves it unset).
	Status          int
	WWWAuthenticate string
	Body            string // the first 512 bytes of the response body
}

func (e *UnauthorizedError) status() int {
	if e.Status == 0 {
		return 401
	}
	return e.Status
}

func (e *UnauthorizedError) Error() string {
	shown := relayServer
	if e.URL != "" {
		shown = serverOrigin(e.URL)
	}
	return fmt.Sprintf("mcp: HTTP %d from %s — the server refused the credentials: %s", e.status(), shown, e.Body)
}

func (e *UnauthorizedError) Is(target error) bool { return target == ErrUnauthorized }

// Unwrap is the same answer as an *HTTPStatusError (httpstatus.go), so a
// host that reads every non-2xx status through errors.As sees a 401 too.
// UnauthorizedError stays its own type, matched first, because a refused
// credential means "log in again", not "the server is gone".
func (e *UnauthorizedError) Unwrap() error {
	return &HTTPStatusError{Status: e.status(), URL: e.URL, Body: e.Body}
}

// authHooks carries MCPConfig.Authorization and OnUnauthorized into the HTTP
// client, plus the gate that makes concurrent 401s run one refresh.
type authHooks struct {
	Authorization  func(ctx context.Context) (string, error)
	OnUnauthorized func(ctx context.Context, wwwAuthenticate string) error
	// gate is a one-slot semaphore rather than a mutex so a caller waiting
	// behind a refresh (which may be an interactive login) can give up on
	// its own ctx.
	gate chan struct{}
}

func newAuthHooks(authz func(context.Context) (string, error), onUnauth func(context.Context, string) error) *authHooks {
	return &authHooks{Authorization: authz, OnUnauthorized: onUnauth, gate: make(chan struct{}, 1)}
}

func (a *authHooks) authorization(ctx context.Context) (string, error) {
	if a == nil || a.Authorization == nil {
		return "", nil
	}
	v, err := a.Authorization(ctx)
	if err != nil {
		return "", fmt.Errorf("mcp: authorization: %w", err)
	}
	return v, nil
}

func (a *authHooks) canRefresh() bool { return a != nil && a.OnUnauthorized != nil }

// refresh runs OnUnauthorized after a request sent with Authorization value
// sent got a 401 — unless another request already refreshed while this one
// was in flight, which shows as Authorization now returning something else.
// Then the retry uses the new value and the hook is not run again: N requests
// that fail together on one expired token cause one refresh, not N.
func (a *authHooks) refresh(ctx context.Context, sent, wwwAuthenticate string) error {
	select {
	case a.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.gate }()
	if a.Authorization != nil {
		if cur, err := a.Authorization(ctx); err == nil && cur != sent {
			return nil
		}
	}
	return a.OnUnauthorized(ctx, wwwAuthenticate)
}

// ChallengeGate makes the HTTP relay's concurrent challenges run ONE
// refresh. The relay's headers are a whole http.Header from a host hook,
// not one Authorization value, so "someone already refreshed" cannot be
// read off the value the way authHooks.refresh does; a generation counter
// says it instead. A request remembers the generation it was built in; when
// it is challenged and the generation has moved, a refresh ran since it was
// sent, and it shares that refresh's outcome instead of running another
// (which may be a person's passkey prompt). Each relay has its own unless
// HTTPRelayConfig.Gate shares one: several relays to one server with one
// credential (several sessions on one host) then share their refreshes too.
type ChallengeGate struct {
	// gate is a one-slot semaphore, not a mutex, so a caller waiting
	// behind an interactive refresh can give up on its own ctx.
	gate    chan struct{}
	gen     atomic.Uint64
	lastErr error // the last refresh's outcome, under gate
}

// NewChallengeGate is a gate no refresh has run through.
func NewChallengeGate() *ChallengeGate { return &ChallengeGate{gate: make(chan struct{}, 1)} }

func (g *ChallengeGate) generation() uint64 { return g.gen.Load() }

// refresh runs fn unless a refresh already ran since generation sent.
func (g *ChallengeGate) refresh(ctx context.Context, sent uint64, fn func(context.Context) error) error {
	select {
	case g.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-g.gate }()
	if g.gen.Load() != sent {
		return g.lastErr
	}
	err := fn(ctx)
	if err != nil && ctx.Err() != nil {
		// This caller gave up: not an outcome to hand the others, who
		// run the refresh themselves.
		return err
	}
	g.lastErr = err
	g.gen.Add(1)
	return err
}
