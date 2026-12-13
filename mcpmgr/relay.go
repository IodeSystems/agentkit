package mcpmgr

// An MCP Streamable HTTP session as a message stream (isolation design
// §13). A host agent that owns an HTTP MCP server (its network, its VPN,
// its passkey-backed credentials) is the HTTP client, and relays JSON-RPC
// messages to an engine elsewhere as newline-framed lines: the engine sees
// the same shape as a stdio server and never sees HTTP, headers or tokens.
//
// Retry is narrow on purpose: on a 401, or a 403 carrying a
// WWW-Authenticate challenge (MCP's insufficient_scope), OnChallenge runs
// ONCE (concurrent challenges share it) and the request is retried ONCE
// with fresh Headers. Those rejections come before the server processes the
// request. Any other response, or a transport error, is never resent: a
// tools/call runs at most once. The existing HTTP client (MCPConfig.
// OnUnauthorized) is unchanged and still refreshes on 401 only.
//
// Not built yet: NewHTTPRelay returns ErrRelayNotImplemented.

import (
	"context"
	"errors"
	"io"
	"net/http"
)

// HTTPRelayConfig configures NewHTTPRelay.
type HTTPRelayConfig struct {
	URL string
	// Headers is called before every request; it generalizes
	// Authorization.
	Headers func(ctx context.Context) (http.Header, error)
	// OnChallenge runs on a 401, or a 403 carrying a WWW-Authenticate
	// challenge; nil = no refresh (the rejection is returned).
	OnChallenge func(ctx context.Context, status int, wwwAuthenticate string) error
}

// ErrRelayNotImplemented is NewHTTPRelay's error until it is built.
var ErrRelayNotImplemented = errors.New("mcp: the HTTP relay is not implemented yet")

// NewHTTPRelay is a Streamable HTTP session as a stream: Write one JSON-RPC
// message per line; Read responses, notifications and server requests
// (from POST SSE streams and the GET stream), one per line.
func NewHTTPRelay(ctx context.Context, cfg HTTPRelayConfig) (io.ReadWriteCloser, error) {
	return nil, ErrRelayNotImplemented
}
