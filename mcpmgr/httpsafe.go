package mcpmgr

// What both HTTP paths (the client, http.go, and the relay, relay.go) do
// so that a server's URL and its credentials go where the host configured
// them and nowhere else (security review, 2026-12-13).
//
//   - Redirects are never followed. net/http re-POSTs the body on a 307 or
//     308 and copies every header the caller set onto the new request,
//     dropping only Authorization (and only when the HOSTNAME changes: a
//     redirect to the same host on another port kept it). The body of a
//     tools/call is the model's arguments, and the headers are the host's
//     static credentials (X-Api-Key, a Bearer in MCPConfig.Headers), so a
//     server, or anyone who can answer for it, could send both to an
//     origin of its choosing, or down from https to http. A 3xx is an
//     error naming the status; the person configures the URL it points to.
//   - An error never carries the URL as configured. A URL holds secrets
//     often (?api_key=, user:password@, a path with a token in it), and
//     url.Error keeps the query of the URL it failed on. The client's
//     errors (read by the host, then a log, a UI, the model) name the
//     server by its origin, scheme://host[:port], and nothing more; the
//     relay's errors, which go to the ENGINE (the far end of the link the
//     design keeps the URL away from), say "the server" and name nothing.
//   - Credentials are not sent over plain http unless the host is
//     loopback. http.DefaultTransport sends an http:// request through
//     HTTP_PROXY when the environment sets one (it never proxies loopback),
//     so an http:// URL with a token put it in the clear on the network
//     and in the proxy's logs. A credential is an Authorization header
//     (static or from the hook), a userinfo in the URL, or any static
//     header the host configured: MCPConfig.Headers is how a static token
//     authenticates, and headers it carries are the host's, not a
//     protocol's.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// refuseRedirect is the CheckRedirect of every HTTP client in this
// package: the 3xx comes back as the response (checkStatus makes it an
// error), and nothing is resent anywhere.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// serverOrigin is how the client's errors name a server: its scheme and
// host, without userinfo, path, query or fragment (any of which may hold a
// credential). An unparsable URL is "the server".
func serverOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the server"
	}
	return u.Scheme + "://" + u.Host
}

// relayServer is how the relay's errors name the server: not at all. The
// engine reads them, and the URL is the host's.
const relayServer = "the server"

// scrubURLError replaces the URL in a *url.Error (what http.Client.Do
// returns: it keeps the query, and strips only a password) with shown.
// Its Op and Err are kept, so errors.Is a ctx error or a net error still
// works; any other error is returned as it is.
func scrubURLError(err error, shown string) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	return &url.Error{Op: ue.Op, URL: shown, Err: ue.Err}
}

// loopbackHost reports whether host (a URL's Hostname) is this machine's
// loopback: "localhost" or a loopback IP literal. A name is not resolved:
// what it resolves to may change between this check and the dial.
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// errCleartextCredentials refuses a request that would send credentials
// over plain http to a host that is not loopback.
func errCleartextCredentials(shown string) error {
	return fmt.Errorf("mcp: refusing to send credentials to %s over plain http (in the clear, and through HTTP_PROXY when one is set): use https, or a loopback address", shown)
}

// checkCleartext is the plain-http rule for req: credentialed says the
// caller configured credentials beyond what req's headers show (static
// headers, a headers hook that returned any).
func checkCleartext(req *http.Request, credentialed bool, shown string) error {
	if req.URL.Scheme != "http" || loopbackHost(req.URL.Hostname()) {
		return nil
	}
	if credentialed || req.URL.User != nil || req.Header.Get("Authorization") != "" ||
		req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("Cookie") != "" {
		return errCleartextCredentials(shown)
	}
	return nil
}

// redirectError is a 3xx: never followed (see the top of this file).
func redirectError(status int, shown string) error {
	return fmt.Errorf("mcp: HTTP %d from %s: a redirect, which is not followed (it would carry the request's credentials and body to wherever it points); configure the URL it points to", status, shown)
}
