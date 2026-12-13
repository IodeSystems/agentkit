package mcpmgr

// The typed form of a non-2xx answer from an HTTP MCP server. A host has to
// tell "the server is gone" (a 404: a shared server that was dropped, or a
// session the server ended) from "the server is broken" (a 5xx) from "log
// in again" (a 401), and the only way to do that used to be matching the
// text, "HTTP 404 from ", which breaks silently the day the wording
// changes. Now every non-2xx path of the HTTP client (http.go) and the
// relay (relay.go) returns an *HTTPStatusError, possibly wrapped, so
// errors.As reads the status. Matching the error text is deprecated in
// favour of errors.As; the text is kept as it was so a caller that still
// matches it keeps working until it moves.

import "fmt"

// HTTPStatusError is a non-2xx response from an HTTP MCP server: a 3xx
// (redirects are not followed, httpsafe.go), a 403 with no challenge, a
// 404, a 5xx, any status that is not a 401.
//
// A 401 (and, on the relay, a 403 carrying a challenge) is an
// *UnauthorizedError instead, because it means something different: the
// credentials, not the server. UnauthorizedError unwraps to an
// *HTTPStatusError with the same status, so errors.As(err, &hse) sees
// every non-2xx answer; a host that treats auth apart should test for
// UnauthorizedError (or errors.Is ErrUnauthorized) first.
type HTTPStatusError struct {
	// Status is the HTTP status code.
	Status int
	// URL is the server's as the host configured it, whole (query,
	// userinfo and path included) for the host's own use: the HTTP
	// client's; "" from the relay, whose errors reach the engine. Error()
	// never prints it: only its origin (httpsafe.go), since a URL often
	// carries a credential.
	URL string
	// SessionEnded is a 404 to a request that carried a session id: the
	// server ended (or forgot) the session, rather than not knowing the
	// endpoint at all.
	SessionEnded bool
	// Body is the first 512 bytes of the response body, trimmed.
	Body string
}

func (e *HTTPStatusError) Error() string {
	shown := relayServer
	if e.URL != "" {
		shown = serverOrigin(e.URL)
	}
	switch {
	case e.Status/100 == 3:
		return fmt.Sprintf("mcp: HTTP %d from %s: a redirect, which is not followed (it would carry the request's credentials and body to wherever it points); configure the URL it points to", e.Status, shown)
	case e.Status == 403:
		return fmt.Sprintf("mcp: HTTP %d from %s — the server refused the credentials: %s", e.Status, shown, e.Body)
	case e.Status == 404 && e.SessionEnded:
		// The remedy differs: the client's host restarts the server; the
		// relay's engine opens it again (initialize on the same relay).
		fix := "restart the server"
		if e.URL == "" {
			fix = "open the server again"
		}
		return fmt.Sprintf("mcp: HTTP 404 from %s — the server ended the session; %s", shown, fix)
	}
	return fmt.Sprintf("mcp: HTTP %d from %s: %s", e.Status, shown, e.Body)
}
