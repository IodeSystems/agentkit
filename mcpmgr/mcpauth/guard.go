package mcpauth

// What discovery fetches, and from where (security review, 2026-12-13).
//
// Every URL discovery GETs is chosen by a server: resource_metadata comes
// from a 401's WWW-Authenticate, authorization_servers from the document
// that names, the issuer's well-known URLs from that. A hostile or
// compromised MCP server could point the client anywhere the HOST can
// reach: the cloud's metadata service (169.254.169.254, which hands out
// credentials on a GET), an admin port on loopback, a service on the LAN.
// The fetched document was then echoed in errors (resource %q, issuer %q),
// so what an internal endpoint answered reached the server's operator
// through whoever reads the error. And with resource "" (dun's call) the
// RFC 9728 §3.3 check was skipped, so one server could name another's
// authorization server. So, by default:
//
//   - https only. Plain http is allowed to loopback, and only with
//     AllowLoopback (a test's server, a local dev IdP).
//   - Redirects are not followed: a redirect would leave every check below
//     behind (the first URL is checked, the one it points to is not).
//   - No fetch to a link-local address (169.254.0.0/16, fe80::/10: the
//     metadata services live there; fd00:ec2::254, AWS's v6 one, is in the
//     ULA range and refused with it), unspecified or multicast, whatever
//     option is set. Loopback needs AllowLoopback; the private ranges (RFC
//     1918, CGNAT 100.64.0.0/10, ULA fc00::/7) need AllowPrivate (an IdP on
//     the corporate network). A NAT64 address (64:ff9b::/96) is judged by
//     the v4 address it embeds. The address checked is the one DIALED: the
//     guard resolves the name and connects to the address it checked, so a
//     name that resolves to a public address for the check and a private
//     one for the connection (DNS rebinding) is not a way around it.
//   - The protected-resource document must name a resource, and it must be
//     the server's (FetchResourceMetadata's resource; "" is refused unless
//     AnyResource says the caller checks it itself).
//   - The authorization server's endpoints a client then sends secrets to
//     (authorization, token, registration, revocation, and the jwks_uri it
//     fetches) must be https under the same rules: a token endpoint on
//     http hands the authorization code and the client secret to the
//     network.
//   - An error never quotes what a document said (its resource, its
//     issuer, its body): it names the URL asked, without its query, and
//     what did not match.
//
// The guard's limits. A host whose http.Client has a Transport that is not
// an *http.Transport gets the URL checks and a check of what the name
// resolves to before the request, not the dial-time check (the guard
// cannot reach its dialer). Through a proxy the host configured
// (HTTP_PROXY, HTTPS_PROXY), the proxy dials, not this process: the
// pre-request check is all there is, and the proxy's own policy is the
// rest. A dial the host's own DialContext makes is given the checked
// address, not the name.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Option relaxes one of discovery's defaults (guard.go). The zero set is
// the safe one; each option says what it gives up.
type Option func(*options)

type options struct {
	loopback, private, anyResource bool
	// lookup resolves a host name; nil is net.DefaultResolver (tests set it).
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// AllowLoopback allows loopback addresses (127.0.0.0/8, ::1, "localhost"),
// over http as well as https: a test's httptest server, an IdP the person
// runs locally. Never for a server the client does not control: an MCP
// server could then point discovery at any service listening on the host.
func AllowLoopback() Option { return func(o *options) { o.loopback = true } }

// AllowPrivate allows the private ranges (RFC 1918, CGNAT, ULA), https
// only: an authorization server on the corporate network. Link-local and
// the metadata services stay refused.
func AllowPrivate() Option { return func(o *options) { o.private = true } }

// AnyResource is the old behavior of FetchResourceMetadata with resource
// "": the document's resource is not checked (and may be empty). Only for
// a caller that checks it itself, against the server it is logging in to.
func AnyResource() Option { return func(o *options) { o.anyResource = true } }

func optionsOf(opts []Option) options {
	var o options
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	return o
}

// shownURL is how an error names a URL: without userinfo, query or
// fragment, which may hold a credential. Unparsable: "a URL".
func shownURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "a URL"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// CheckURL reports whether discovery would fetch raw (or send a secret to
// it) under opts, by what the URL itself says: its scheme, and its host
// when that is an IP literal or "localhost". A name is not resolved here;
// the fetch checks what it resolves to. A host that hands a server-chosen
// URL to something else (a challenge's resource_metadata to its own
// discovery) checks it with this first.
func CheckURL(raw string, opts ...Option) error {
	_, err := optionsOf(opts).checkURL(raw)
	return err
}

func (o options) checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("mcpauth: %s does not parse", shownURL(raw))
	}
	shown := shownURL(raw)
	if u.Host == "" || !u.IsAbs() {
		return nil, fmt.Errorf("mcpauth: %s is not an absolute URL", shown)
	}
	if u.User != nil {
		return nil, fmt.Errorf("mcpauth: %s carries userinfo, which discovery does not send", shown)
	}
	host := u.Hostname()
	switch u.Scheme {
	case "https":
	case "http":
		if !o.loopback || !isLoopbackName(host) {
			return nil, fmt.Errorf("mcpauth: %s is not https (plain http only to loopback, with AllowLoopback)", shown)
		}
	default:
		return nil, fmt.Errorf("mcpauth: %s is not https", shown)
	}
	if strings.EqualFold(host, "localhost") {
		if !o.loopback {
			return nil, fmt.Errorf("mcpauth: %s is loopback (allowed only with AllowLoopback)", shown)
		}
		return u, nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := o.checkAddr(ip, u.Scheme == "http"); err != nil {
			return nil, fmt.Errorf("mcpauth: %s: %w", shown, err)
		}
	}
	return u, nil
}

// isLoopbackName: "localhost" or a loopback IP literal.
func isLoopbackName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// thisNet is 0.0.0.0/8: "this network", which Linux dials as loopback.
	thisNet = netip.MustParsePrefix("0.0.0.0/8")
	// metadataAddrs are cloud metadata services outside link-local,
	// refused whatever the options: AWS's IPv6 one (in ULA) and
	// Alibaba's (in CGNAT).
	metadataAddrs = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("100.100.100.200")}
)

// checkAddr is the address rule: nil when discovery may connect to ip.
// plainHTTP additionally requires loopback.
func (o options) checkAddr(ip netip.Addr, plainHTTP bool) error {
	ip = ip.Unmap()
	if ip.Is6() && nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	switch {
	case !ip.IsValid():
		return errors.New("not an address")
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return errors.New("a link-local address (where metadata services are), never fetched")
	case slices.Contains(metadataAddrs, ip):
		return errors.New("a cloud metadata service's address, never fetched")
	case ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || thisNet.Contains(ip):
		return errors.New("not a unicast address")
	case ip.IsLoopback():
		if !o.loopback {
			return errors.New("a loopback address (allowed only with AllowLoopback)")
		}
		return nil
	case ip.IsPrivate() || cgnat.Contains(ip):
		if !o.private {
			return errors.New("a private address (allowed only with AllowPrivate)")
		}
	}
	if plainHTTP {
		return errors.New("plain http to an address that is not loopback")
	}
	return nil
}

// resolve is host's addresses (an IP literal is itself).
func (o options) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if o.lookup != nil {
		return o.lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// checkResolved refuses host when ANY address it resolves to is refused: a
// name with a public and a link-local address is not one to trust with
// the choice.
func (o options) checkResolved(ctx context.Context, host string, plainHTTP bool) ([]netip.Addr, error) {
	ips, err := o.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if err := o.checkAddr(ip, plainHTTP); err != nil {
			return nil, fmt.Errorf("mcpauth: %s resolves to %w", host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("mcpauth: %s resolves to no address", host)
	}
	return ips, nil
}

// targetKey carries the request's own host:port into the dialer, so a
// dial to anything else (the host's proxy) is told apart from one to the
// target.
type targetKey struct{}

type target struct {
	addr      string // canonical host:port, as net/http dials it
	plainHTTP bool
}

func canonicalAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// guardDial wraps a dialer: a dial to the request's target resolves the
// name, checks every address, and dials the checked addresses (so the
// name is not resolved again between the check and the connect). TLS
// still verifies the name: net/http takes the server name from the URL,
// not the dialed address.
func (o options) guardDial(inner dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		t, ok := ctx.Value(targetKey{}).(target)
		if !ok || addr != t.addr {
			return inner(ctx, network, addr) // the host's proxy
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := o.checkResolved(ctx, host, t.plainHTTP)
		if err != nil {
			return nil, err
		}
		var first error
		for _, ip := range ips {
			c, err := inner(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			if first == nil {
				first = err
			}
		}
		return nil, first
	}
}

// guarded is hc (nil: http.DefaultClient) as discovery uses it: the same
// timeout, jar and transport settings, redirects refused, and the dial
// guard on a CLONE of its *http.Transport (never the caller's own), with
// keep-alives off so the clone leaves no idle connection behind. dialGuard
// says whether the dial-time check is in place.
func (o options) guarded(hc *http.Client) (c *http.Client, dialGuard bool) {
	if hc == nil {
		hc = http.DefaultClient
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var t *http.Transport
	switch rt := hc.Transport.(type) {
	case nil:
		t = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		t = rt.Clone()
	default:
		return &cp, false
	}
	inner := t.DialContext
	if inner == nil {
		inner = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	t.DialContext = o.guardDial(inner)
	if t.DialTLSContext != nil {
		t.DialTLSContext = o.guardDial(t.DialTLSContext)
	}
	t.DisableKeepAlives = true
	cp.Transport = t
	return &cp, true
}

// checkEndpoint is checkURL for an endpoint a document names, "" allowed
// (absent).
func (o options) checkEndpoint(name, raw string) error {
	if raw == "" {
		return nil
	}
	if _, err := o.checkURL(raw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// coversResource is the resource check: the document's resource is the
// server's URL, or a prefix of it on a path boundary (a server may
// describe its whole origin). Trailing slashes are not significant:
// servers disagree about them.
func coversResource(described, server string) bool {
	r, u := strings.TrimSuffix(described, "/"), strings.TrimSuffix(server, "/")
	if r == "" {
		return false
	}
	return r == u || strings.HasPrefix(u, r+"/")
}
