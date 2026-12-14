package isolation

// The egress broker (design §21, docs/isolation-broker.md; Carl,
// 2026-12-13: "the box talks to an in-box broker endpoint and the host
// makes the upstream TLS call with the permit attached; no MITM CA").
//
// A box never holds a credential for an upstream API. Code in the box sends
// PLAIN HTTP to the broker (http://127.0.0.1:4480/<route>/<path>, also
// http://broker.isolation:4480 in a bwrap box; $ISOLATION_BROKER names it);
// the HOST receives it, checks it against its route table (the route picks
// the upstream origin, the methods and the path prefixes the box may use,
// the credential headers the route adds, whether each call needs a trust
// permit), asks the route's Authorize hook for the credential, makes the
// upstream TLS call itself (net/http, the system's CA verification) and
// streams the answer back, the credential masked out of it. Nothing is
// intercepted: the box's own TLS (to anything its network rules allow) is
// the box's, and the broker is not a proxy for it.
//
// The mechanism, and why it is this one. The box agent listens at
// 127.0.0.1:<port> in the BOX's network namespace (Scope.Expose, the
// existing box-to-host ferry): each connection is carried over the box's
// own link to the host agent, which hands it to this box's binding. So:
//   - the box's identity is the TRANSPORT: a connection reaches the binding
//     of the box whose link carried it, and nothing the box sends (a Host
//     header, an X-Box header, a forged source address) names another;
//   - it is reachable in every network mode whose namespace is the box's
//     own (none, egress, domain rules): a namespace's loopback is always
//     there and the chain's first line accepts lo; no nft rule, no host
//     port, no socket in the box's file system is added;
//   - no other box and nothing on the LAN reaches it: the listener is on
//     the box's OWN loopback, in its own namespace; there is no host
//     listener at all;
//   - so a box whose namespace is NOT its own cannot have one: the host
//     and landlock kinds have none, and a bwrap or lima box with network
//     full shares the host's (the guest's). A listener there is the
//     host's loopback, reachable by every process on the machine and by
//     every other NetFull box, which would call the box's routes with its
//     credential, recorded as the box's (security review 4, H1). The pick
//     refuses Spec.Broker for them (brokerhost.go: brokerRule). bwrap is
//     measured end to end, docker (always a namespace of its own: none or
//     bridge) and lima take the same path.
//
// The checks, each refused rather than repaired (a request that needs
// cleaning is not the one the route allows):
//   - origin-form only: an absolute-form target, "*", CONNECT and an
//     Upgrade are refused; the Host header is never read: the route picks
//     scheme, host and port, and the box cannot name them;
//   - the path by trust.NormalizePath's rules (no "." or ".." segment, no
//     "//", no %2f %2e %5c %25, no "\", ";", "#" or control character),
//     and the broker's own beyond them: UTF-8, well-formed escapes, and
//     decoding to UTF-8 with no control character (no %00, no overlong
//     form: brokerCheckPathBytes),
//     the route name its first segment, exactly, and the rest under one of
//     the route's path prefixes (ending "/": a prefix; else exact). The
//     path is forwarded byte for byte; other escapes are not decoded;
//   - the box's credentials and routing headers are dropped (Authorization,
//     Cookie, Proxy-*, X-Forwarded-*, X-Envoy-*, Forwarded, Via, Host, the
//     hop-by-hop set and what Connection names, the method and URL override
//     headers, Trust-Permit, every header the route adds, and any name with
//     "_", which CGI-style upstreams read as its "-" spelling), and only the
//     route's own header names may come back from Authorize;
//   - the answer's Set-Cookie is dropped (BrokerRoute.KeepSetCookie keeps
//     it), and every header value and name and the body are masked with the values
//     Authorize returned (secretmask); an encoded body that cannot be
//     masked is refused, and the box's Accept-Encoding is dropped so the
//     host's transport asks for gzip and decodes it before the mask;
//   - no redirect is followed: a 3xx goes back to the box, Location as the
//     upstream sent it;
//   - bounds: a request and a response body cap, a whole-call timeout, a
//     first-byte and a per-read stall watchdog, per-box concurrency and a
//     per-box token-bucket rate. Over them: 413, 429, 502 or 504, and a
//     response over its cap is cut (the box sees a short body);
//   - every call, a refusal included, is an Event "net.broker" (route,
//     method, path, status, bytes, duration; never a header value) in the
//     box's record and to the host's OnEvent.
//
// The layering: this package holds the mechanism and a GENERIC hook,
// BrokerRoute.Authorize. A trust-backed authorizer (trust.Permit for a
// permit route, trust.Secret for a static credential) lives in a glue
// package that imports both; isolation imports neither trust nor anything
// beyond the standard library, securelink and secretmask.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/secretmask"
)

const (
	// BrokerHostname is the broker's name in a bwrap box's /etc/hosts (on
	// 127.0.0.1). Other kinds reach it by address ($ISOLATION_BROKER).
	BrokerHostname = "broker.isolation"
	// DefaultBrokerPort is the in-box port when BrokerConfig.Port is 0.
	DefaultBrokerPort = 4480
	// BrokerEnv is the box environment variable naming the broker's base
	// URL ("http://127.0.0.1:4480"), set on a box with Spec.Broker.
	BrokerEnv = "ISOLATION_BROKER"
	// BrokerPermitHeader is the header a permit route's Authorize returns
	// (trust's wire §8 header).
	BrokerPermitHeader = "Trust-Permit"
)

// Broker bounds, when a field is 0.
const (
	defaultBrokerRequestBody  = 1 << 20  // 1 MiB
	defaultBrokerResponseBody = 64 << 20 // 64 MiB
	defaultBrokerTimeout      = 5 * time.Minute
	defaultBrokerFirstByte    = time.Minute
	defaultBrokerStall        = time.Minute
	defaultBrokerConcurrent   = 8
	defaultBrokerRate         = 10 // calls per second per box
	defaultBrokerBurst        = 20
	brokerMaxHeaderBytes      = 64 << 10
)

// BrokerRoute is one upstream a box may be given by name.
type BrokerRoute struct {
	// Name is the route's first path segment in the box
	// ("/<name>/..."): lower-case letters, digits, "-", "_" and ".",
	// starting with a letter or digit, at most 63 bytes.
	Name string `json:"name"`
	// Upstream is "https://host[:port][/base]": the origin every call
	// goes to and an optional base path the box's path is appended to
	// (no trailing "/"). Only https: the host makes the TLS call.
	Upstream string `json:"upstream"`
	// Methods the box may use, upper case; nil: GET and HEAD.
	Methods []string `json:"methods,omitempty"`
	// Paths are the box paths (after "/<name>") it may use, each by
	// trust.NormalizePath's rules: ending in "/" a prefix, else exact.
	// At least one; "/" is every path.
	Paths []string `json:"paths"`
	// Headers are the credential header names the route adds (as
	// Authorize returns them): the box's own headers of these names are
	// dropped, and Authorize may return no other (BrokerPermitHeader
	// besides, on a Permit route).
	Headers []string `json:"headers,omitempty"`
	// Permit: every call needs a trust permit: Authorize must return a
	// BrokerPermitHeader, or the call is refused (fail closed).
	Permit bool `json:"permit,omitempty"`
	// Authorize supplies the credential for one call (its headers), or
	// refuses it (the error's text, masked, is the box's 403). It runs at
	// the host for every call, before the upstream is dialled; ctx ends
	// with the call. nil: no credential (Headers and Permit then refused
	// by NewBroker: nothing could supply them).
	Authorize func(ctx context.Context, req BrokerRequest) (http.Header, error) `json:"-"`
	// KeepSetCookie passes the upstream's Set-Cookie to the box (masked
	// as every header is). Default: dropped.
	KeepSetCookie bool `json:"keep_set_cookie,omitempty"`
	// MaxRequestBody and MaxResponseBody cap the bodies, in bytes: 0 is
	// 1 MiB and 64 MiB; negative is no cap.
	MaxRequestBody  int64 `json:"max_request_body,omitempty"`
	MaxResponseBody int64 `json:"max_response_body,omitempty"`
	// Timeout bounds the whole call (default 5m); FirstByteTimeout the
	// wait for the upstream's response headers (default 1m); StallTimeout
	// each read of the response body (default 1m). Negative: none.
	Timeout          time.Duration `json:"timeout,omitempty"`
	FirstByteTimeout time.Duration `json:"first_byte_timeout,omitempty"`
	StallTimeout     time.Duration `json:"stall_timeout,omitempty"`

	// Parsed by NewBroker.
	scheme, host, aud, base string
	headers                 map[string]bool
}

// BrokerRequest is one call as Authorize sees it: who (from the transport,
// never a header), which route, and what goes upstream.
type BrokerRequest struct {
	// Box, Owner and Labels are the calling box's, as the host knows it.
	Box    string            `json:"box"`
	Owner  string            `json:"owner,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	Route  string            `json:"route"`
	// Aud is the upstream origin as scheme://host:port (lower case, the
	// port always present): a trust PermitAsk's Aud.
	Aud    string `json:"aud"`
	Method string `json:"method"`
	// Path is the UPSTREAM path, raw, as it is sent (the route's base,
	// then the box's path after its route name): a PermitAsk's Path.
	Path string `json:"path"`
	// Query is the raw query, sent as is (a permit does not cover it).
	Query string `json:"query,omitempty"`
}

// BrokerCall is a net.broker event's subject: one call, never a value.
type BrokerCall struct {
	Route  string `json:"route,omitempty"`
	Method string `json:"method"`
	// Path is the box's path (no query).
	Path   string `json:"path"`
	Status int    `json:"status"`
	// BytesIn is the request body sent upstream, BytesOut the response
	// body sent to the box.
	BytesIn  int64         `json:"bytes_in,omitempty"`
	BytesOut int64         `json:"bytes_out,omitempty"`
	Duration time.Duration `json:"duration,omitempty"`
	// Error is why it was refused or failed (masked).
	Error string `json:"error,omitempty"`
}

// BrokerConfig is the host's broker: its routes and its per-box bounds.
type BrokerConfig struct {
	Routes []BrokerRoute
	// Port is the in-box port (0: DefaultBrokerPort).
	Port int
	// MaxConcurrent is each box's calls in flight (0: 8); more are 429.
	MaxConcurrent int
	// Rate is each box's calls per second, Burst its bucket (0: 10 and
	// 20); negative Rate: none. Over it: 429 with Retry-After.
	Rate  float64
	Burst int
	// Transport makes the upstream calls (nil: a clone of
	// http.DefaultTransport). It is cloned; a test gives httptest's
	// (its CA), an owner one with its own RootCAs or proxy.
	Transport *http.Transport
	// OnEvent sees every call's event (besides the box's record).
	OnEvent func(Event)
	// Clock is the rate limiter's (nil: time.Now); tests inject one.
	Clock func() time.Time
}

// Broker is the host side: the route table and each box's binding.
type Broker struct {
	cfg    BrokerConfig
	routes map[string]*BrokerRoute
	client *http.Client
}

var brokerRouteName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// brokerForbiddenHeaders are names a route may not add: the transport's
// own framing and routing.
var brokerForbiddenHeaders = []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
	"Te", "Trailer", "Upgrade", "Proxy-Connection", "Expect"}

// NewBroker checks every route and builds the broker.
func NewBroker(cfg BrokerConfig) (*Broker, error) {
	bad := func(format string, a ...any) (*Broker, error) {
		return nil, fmt.Errorf("isolation: broker: %s", fmt.Sprintf(format, a...))
	}
	if cfg.Port < 0 || cfg.Port > 65535 || cfg.MaxConcurrent < 0 || cfg.Burst < 0 {
		return bad("port, max concurrent and burst are 0 (the default) or positive")
	}
	b := &Broker{cfg: cfg, routes: map[string]*BrokerRoute{}}
	for i := range cfg.Routes {
		r := cfg.Routes[i]
		if !brokerRouteName.MatchString(r.Name) || r.Name == "." || r.Name == ".." {
			return bad("route %q: a name is [a-z0-9][a-z0-9._-]{0,62}", r.Name)
		}
		if b.routes[r.Name] != nil {
			return bad("route %q is defined twice", r.Name)
		}
		u, err := url.Parse(r.Upstream)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return bad("route %q: upstream %q: https://host[:port][/base] only", r.Name, r.Upstream)
		}
		base := u.EscapedPath()
		if base != "" {
			if strings.HasSuffix(base, "/") {
				return bad("route %q: upstream base %q ends in /", r.Name, base)
			}
			if err := brokerCheckPath(base); err != nil {
				return bad("route %q: upstream base: %v", r.Name, err)
			}
		}
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		if port == "" {
			port = "443"
		}
		r.scheme, r.base = "https", base
		r.host = net.JoinHostPort(host, port)
		r.aud = "https://" + r.host
		if len(r.Methods) == 0 {
			r.Methods = []string{http.MethodGet, http.MethodHead}
		}
		for _, m := range r.Methods {
			if m == "" || strings.ContainsFunc(m, func(c rune) bool { return c < 'A' || c > 'Z' }) || m == http.MethodConnect {
				return bad("route %q: method %q: an upper-case HTTP method, not CONNECT", r.Name, m)
			}
		}
		if len(r.Paths) == 0 {
			return bad("route %q: no paths (\"/\" is every path)", r.Name)
		}
		for _, p := range r.Paths {
			if err := brokerCheckPath(p); err != nil {
				return bad("route %q: path: %v", r.Name, err)
			}
		}
		r.headers = map[string]bool{}
		for _, h := range r.Headers {
			c := http.CanonicalHeaderKey(h)
			if c == "" || slices.Contains(brokerForbiddenHeaders, c) {
				return bad("route %q: header %q cannot be a credential", r.Name, h)
			}
			r.headers[c] = true
		}
		if r.Permit {
			r.headers[BrokerPermitHeader] = true
		}
		if r.Authorize == nil && len(r.headers) > 0 {
			return bad("route %q: headers or a permit with no Authorize to supply them", r.Name)
		}
		b.routes[r.Name] = &r
	}
	var tr *http.Transport
	if cfg.Transport != nil {
		tr = cfg.Transport.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tr.MaxResponseHeaderBytes = 1 << 20
	b.client = &http.Client{
		Transport: tr,
		// Never follow: the 3xx is the box's, Location as sent. A followed
		// redirect would carry the credential to wherever it pointed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return b, nil
}

// Port is the in-box port.
func (b *Broker) Port() int {
	if b.cfg.Port == 0 {
		return DefaultBrokerPort
	}
	return b.cfg.Port
}

// URL is the broker's base URL in a box ($ISOLATION_BROKER).
func (b *Broker) URL() string { return "http://127.0.0.1:" + strconv.Itoa(b.Port()) }

// Routes is the route names, sorted.
func (b *Broker) Routes() []string {
	out := make([]string, 0, len(b.routes))
	for n := range b.routes {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// Check refuses a route list naming a route the broker does not have.
func (b *Broker) Check(routes []string) error {
	for _, n := range routes {
		if b.routes[n] == nil {
			return fmt.Errorf("isolation: broker: no route %q (the host's are %s): %w", n, strings.Join(b.Routes(), ", "), ErrDenied)
		}
	}
	return nil
}

// BrokerBox is one box as its binding knows it. The host agent fills it
// from the box's record, never from anything the box sends.
type BrokerBox struct {
	ID     string
	Owner  string
	Labels map[string]string
	// Routes is what the box may use (Spec.Broker).
	Routes []string
	// Record puts an event in the box's record (nil: none; the broker's
	// OnEvent still sees it).
	Record func(Event)
}

// Attach makes box's binding: its connections (Dial) are that box's.
func (b *Broker) Attach(box BrokerBox) (*BrokerBinding, error) {
	if box.ID == "" {
		return nil, errors.New("isolation: broker: a binding needs the box's id")
	}
	if err := b.Check(box.Routes); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &BrokerBinding{b: b, box: box, allowed: map[string]bool{}, ctx: ctx, cancel: cancel,
		ln:  &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})},
		sem: make(chan struct{}, b.maxConcurrent())}
	for _, n := range box.Routes {
		x.allowed[n] = true
	}
	x.tokens = float64(b.burst())
	x.last = b.now()
	x.srv = &http.Server{Handler: x, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: brokerMaxHeaderBytes, ErrorLog: nil,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { _ = x.srv.Serve(x.ln) }()
	return x, nil
}

func (b *Broker) maxConcurrent() int {
	if b.cfg.MaxConcurrent == 0 {
		return defaultBrokerConcurrent
	}
	return b.cfg.MaxConcurrent
}

func (b *Broker) burst() int {
	if b.cfg.Burst == 0 {
		return defaultBrokerBurst
	}
	return b.cfg.Burst
}

func (b *Broker) rate() float64 {
	if b.cfg.Rate == 0 {
		return defaultBrokerRate
	}
	return b.cfg.Rate
}

func (b *Broker) now() time.Time {
	if b.cfg.Clock != nil {
		return b.cfg.Clock()
	}
	return time.Now()
}

// BrokerBinding is one box's broker: every connection Dial returns is
// served as that box's.
type BrokerBinding struct {
	b       *Broker
	box     BrokerBox
	allowed map[string]bool
	srv     *http.Server
	ln      *pipeListener
	ctx     context.Context
	cancel  context.CancelFunc
	sem     chan struct{}

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// Dial is one connection into the box's broker (Scope.Expose's dial).
func (x *BrokerBinding) Dial(ctx context.Context) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case x.ln.conns <- c2:
		return c1, nil
	case <-x.ln.done:
		c1.Close()
		c2.Close()
		return nil, ErrClosed
	case <-ctx.Done():
		c1.Close()
		c2.Close()
		return nil, ctx.Err()
	}
}

// Close ends the binding: its listener, its connections, its calls in
// flight.
func (x *BrokerBinding) Close() error {
	x.cancel()
	return x.srv.Close()
}

// pipeListener is a net.Listener fed by Dial.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return strAddr("broker") }

// take is one token of the box's rate, or how long until one.
func (x *BrokerBinding) take() (bool, time.Duration) {
	rate := x.b.rate()
	if rate < 0 {
		return true, 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	now := x.b.now()
	if el := now.Sub(x.last); el > 0 {
		x.tokens = min(float64(x.b.burst()), x.tokens+el.Seconds()*rate)
	}
	x.last = now
	if x.tokens >= 1 {
		x.tokens--
		return true, 0
	}
	return false, time.Duration((1 - x.tokens) / rate * float64(time.Second))
}

// brokerCheckPath is trust.NormalizePath's rules (trust/permit.go), here
// because isolation does not import trust: a path that passes has no dot
// or empty segment and no encoded "/", ".", "\" or "%", so no decoding or
// dot resolution upstream moves it out from under a prefix.
// TestBrokerPathRulesAreTrustsRules holds the two to the same answers.
func brokerCheckPath(p string) error {
	bad := func(why string) error { return fmt.Errorf("path %q: %s", p, why) }
	if !strings.HasPrefix(p, "/") {
		return bad("must start with /")
	}
	if strings.Contains(p, "//") {
		return bad("// is refused")
	}
	low := strings.ToLower(p)
	for _, enc := range []string{"%2f", "%2e", "%5c", "%25"} {
		if strings.Contains(low, enc) {
			return bad(enc + " (an encoded / . \\ or %) is refused")
		}
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' || c == ';' {
			return bad(fmt.Sprintf("%q is refused", c))
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == ".." || seg == "." {
			return bad(seg + " segments are refused")
		}
	}
	return nil
}

// brokerCheckPathBytes is the broker's own rule beyond trust's
// (brokerCheckPath): the path as an upstream DECODES it must be text. A
// malformed escape, an escape of a control character (%00 truncates the
// path at a C upstream, %0a %0d split a log line or a header), and bytes
// that are not valid UTF-8, raw or escaped, are refused. Go's UTF-8
// decoder takes no overlong form (%c0%af is not "/"), so an upstream that
// decodes leniently is never handed one either (security review 4).
func brokerCheckPathBytes(p string) error {
	bad := func(why string) error { return fmt.Errorf("path %q: %s", p, why) }
	if !utf8.ValidString(p) {
		return bad("bytes that are not UTF-8 are refused")
	}
	dec, err := url.PathUnescape(p)
	if err != nil {
		return bad("a malformed %-escape is refused")
	}
	if !utf8.ValidString(dec) {
		return bad("an escape that decodes to invalid or overlong UTF-8 is refused")
	}
	for _, c := range dec {
		if c < 0x20 || c == 0x7f {
			return bad(fmt.Sprintf("an escaped control character (%q) is refused", c))
		}
	}
	return nil
}

// brokerPathAllows: a prefix ending in "/" covers what starts with it,
// any other path only itself (trust's pathAllows).
func brokerPathAllows(allowed []string, p string) bool {
	return slices.ContainsFunc(allowed, func(a string) bool {
		if strings.HasSuffix(a, "/") {
			return strings.HasPrefix(p, a)
		}
		return p == a
	})
}

// brokerDropRequest are the box's headers never forwarded: credentials,
// routing, hop-by-hop, the override headers some routers honour (a method
// or a path the route did not check), and Accept-Encoding (the host's
// transport asks for gzip itself and decodes it, so the mask sees text).
var brokerDropRequest = []string{
	"Authorization", "Cookie", "Cookie2", "Host", "Forwarded", "Via", "X-Real-Ip", "X-Client-Ip", "True-Client-Ip",
	"Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect", "Content-Length",
	"X-Original-Url", "X-Original-Uri", "X-Original-Method", "X-Rewrite-Url",
	"X-Http-Method-Override", "X-Http-Method", "X-Method-Override",
	"Accept-Encoding", BrokerPermitHeader,
}

// brokerDropRequestPrefixes are header-name prefixes never forwarded:
// proxies' own (Proxy-*, X-Forwarded-*) and Envoy's routing and
// rewriting headers (X-Envoy-Original-Path, -Original-Url, ...: an
// upstream behind Envoy trusts them).
var brokerDropRequestPrefixes = []string{"Proxy-", "X-Forwarded-", "X-Envoy-"}

// brokerDropName reports whether a box's request header named c (canonical)
// is never forwarded. Any name with "_" is dropped whatever it spells: CGI,
// WSGI, Rack, PHP and nginx's underscores_in_headers map "-" and "_" to
// the same variable (HTTP_X_FORWARDED_FOR), so X_Forwarded_For,
// X_Http_Method_Override or Trust_Permit would reach such an upstream as
// the header this list drops (security review 4). No header a route
// needs from the box is spelled with one.
func brokerDropName(c string) bool {
	if strings.Contains(c, "_") || slices.Contains(brokerDropRequest, c) {
		return true
	}
	return slices.ContainsFunc(brokerDropRequestPrefixes, func(p string) bool { return strings.HasPrefix(c, p) })
}

// brokerDropResponse are the upstream's headers never passed back: the
// hop-by-hop set (Set-Cookie is the route's choice).
var brokerDropResponse = []string{"Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	"Proxy-Connection", "Proxy-Authenticate"}

// connectionListed is the header names a Connection header lists.
func connectionListed(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Connection") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, http.CanonicalHeaderKey(f))
			}
		}
	}
	return out
}

// requestHeaders is the box's headers less every dropped one.
func (r *BrokerRoute) requestHeaders(in http.Header) http.Header {
	drop := connectionListed(in)
	out := http.Header{}
	for k, vs := range in {
		c := http.CanonicalHeaderKey(k)
		if brokerDropName(c) || slices.Contains(drop, c) || r.headers[c] {
			continue
		}
		out[c] = slices.Clone(vs)
	}
	return out
}

var (
	errBrokerStall     = errors.New("the upstream stalled")
	errBrokerFirstByte = errors.New("the upstream sent no response in time")
)

// brokerFail is one refusal: its status and its text for the box.
type brokerFail struct {
	status int
	msg    string
}

// ServeHTTP is one call from the box.
func (x *BrokerBinding) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	call := BrokerCall{Method: r.Method}
	mask := secretmask.New(nil)
	counted := &countReader{}
	defer func() {
		call.BytesIn = counted.n.Load()
		call.Duration = time.Since(start)
		x.record(mask, call)
	}()
	fail := func(f brokerFail) {
		call.Status, call.Error = f.status, mask.String(f.msg)
		http.Error(w, "isolation broker: "+call.Error, f.status)
	}
	route, rest, query, f := x.check(r)
	call.Path = rawPathOf(r.RequestURI)
	if route != nil {
		call.Route = route.Name
	}
	if f != nil {
		fail(*f)
		return
	}
	select {
	case x.sem <- struct{}{}:
		defer func() { <-x.sem }()
	default:
		fail(brokerFail{http.StatusTooManyRequests, fmt.Sprintf("this box has %d calls in flight already", cap(x.sem))})
		return
	}
	if ok, wait := x.take(); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		fail(brokerFail{http.StatusTooManyRequests, "this box's call rate is over the broker's"})
		return
	}
	reqCap := capOf(route.MaxRequestBody, defaultBrokerRequestBody)
	if reqCap >= 0 && r.ContentLength > reqCap {
		fail(brokerFail{http.StatusRequestEntityTooLarge, fmt.Sprintf("the request body is over the route's %d bytes", reqCap)})
		return
	}

	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	if t := durOf(route.Timeout, defaultBrokerTimeout); t > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeoutCause(ctx, t, context.DeadlineExceeded)
		defer c2()
	}
	upPath := route.base + rest
	breq := BrokerRequest{Box: x.box.ID, Owner: x.box.Owner, Labels: x.box.Labels, Route: route.Name, Aud: route.aud,
		Method: r.Method, Path: upPath, Query: query}
	var cred http.Header
	if route.Authorize != nil {
		h, err := route.Authorize(ctx, breq)
		if err != nil {
			fail(brokerFail{http.StatusForbidden, "route " + route.Name + ": not authorized: " + err.Error()})
			return
		}
		cred = http.Header{}
		var vals []string
		for k, vs := range h {
			c := http.CanonicalHeaderKey(k)
			if !route.headers[c] {
				fail(brokerFail{http.StatusBadGateway, "route " + route.Name + ": its authorizer returned a header the route does not add: " + c})
				return
			}
			cred[c] = slices.Clone(vs)
			vals = append(vals, vs...)
			for _, v := range vs {
				// "Bearer <token>", "Basic <b64>": the token alone too, as
				// an upstream may echo it without its scheme.
				for _, f := range strings.Fields(v) {
					if len(f) >= 8 {
						vals = append(vals, f)
					}
				}
			}
		}
		mask.Extend(vals)
	}
	if route.Permit && cred.Get(BrokerPermitHeader) == "" {
		fail(brokerFail{http.StatusForbidden, "route " + route.Name + " needs a trust permit for every call and none was given"})
		return
	}

	target := route.scheme + "://" + route.host + upPath
	if query != "" {
		target += "?" + query
	}
	u, err := url.Parse(target)
	if err != nil || u.Host != route.host || u.Scheme != route.scheme || u.EscapedPath() != upPath {
		fail(brokerFail{http.StatusBadRequest, "the path does not survive as a URL"})
		return
	}
	var body io.Reader = http.NoBody
	if r.ContentLength != 0 {
		rb := io.Reader(r.Body)
		if reqCap >= 0 {
			rb = http.MaxBytesReader(w, r.Body, reqCap)
		}
		counted.r = rb
		body = counted
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, target, body)
	if err != nil {
		fail(brokerFail{http.StatusBadRequest, err.Error()})
		return
	}
	out.URL = u
	out.ContentLength = r.ContentLength
	out.Header = route.requestHeaders(r.Header)
	for k, vs := range cred {
		out.Header[k] = vs
	}
	fb := durOf(route.FirstByteTimeout, defaultBrokerFirstByte)
	var fbTimer *time.Timer
	if fb > 0 {
		fbTimer = time.AfterFunc(fb, func() { cancel(errBrokerFirstByte) })
	}
	resp, err := x.b.client.Do(out)
	if fbTimer != nil {
		fbTimer.Stop()
	}
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			fail(brokerFail{http.StatusRequestEntityTooLarge, fmt.Sprintf("the request body is over the route's %d bytes", reqCap)})
		case context.Cause(ctx) == errBrokerFirstByte:
			fail(brokerFail{http.StatusGatewayTimeout, errBrokerFirstByte.Error()})
		case errors.Is(context.Cause(ctx), context.DeadlineExceeded):
			fail(brokerFail{http.StatusGatewayTimeout, "the call ran past the route's timeout"})
		default:
			fail(brokerFail{http.StatusBadGateway, "upstream: " + err.Error()})
		}
		return
	}
	defer resp.Body.Close()
	respCap := capOf(route.MaxResponseBody, defaultBrokerResponseBody)
	if respCap >= 0 && resp.ContentLength > respCap {
		fail(brokerFail{http.StatusBadGateway, fmt.Sprintf("the response body (%d bytes) is over the route's %d", resp.ContentLength, respCap)})
		return
	}
	if enc := resp.Header.Get("Content-Encoding"); !mask.Empty() && enc != "" && !strings.EqualFold(enc, "identity") {
		fail(brokerFail{http.StatusBadGateway, "the response is " + enc + "-encoded and a credential's mask cannot read it"})
		return
	}
	dropResp := connectionListed(resp.Header)
	var nameMask *secretmask.Masker
	if !mask.Empty() {
		low := mask.Values()
		for i := range low {
			low[i] = strings.ToLower(low[i])
		}
		nameMask = secretmask.New(low)
	}
	for k, vs := range resp.Header {
		c := http.CanonicalHeaderKey(k)
		if slices.Contains(brokerDropResponse, c) || slices.Contains(dropResp, c) || (c == "Set-Cookie" && !route.KeepSetCookie) {
			continue
		}
		mv := make([]string, len(vs))
		for i, v := range vs {
			mv[i] = mask.String(v)
		}
		// The NAME is masked too: an upstream that echoes a credential
		// as a header name (a debug header, a reflected key) would hand
		// it to the box otherwise. Names are case-insensitive and arrive
		// canonicalized, so they are matched lower-cased. Names that mask
		// alike are merged.
		n := c
		if nameMask != nil {
			if low := strings.ToLower(c); nameMask.String(low) != low {
				n = http.CanonicalHeaderKey(nameMask.String(low))
			}
		}
		w.Header()[n] = append(w.Header()[n], mv...)
	}
	if !mask.Empty() && r.Method != http.MethodHead {
		// Masking changes the length: chunked.
		w.Header().Del("Content-Length")
	}
	call.Status = resp.StatusCode
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush() // the status now: a cut later is a short body, not no answer
	}

	stall := durOf(route.StallTimeout, defaultBrokerStall)
	stream := mask.Stream()
	buf := make([]byte, 32<<10)
	var read int64
	for {
		var t *time.Timer
		if stall > 0 {
			t = time.AfterFunc(stall, func() { cancel(errBrokerStall) })
		}
		n, rerr := resp.Body.Read(buf)
		if t != nil {
			t.Stop()
		}
		if n > 0 {
			read += int64(n)
			if respCap >= 0 && read > respCap {
				call.Error = fmt.Sprintf("the response body is over the route's %d bytes: cut", respCap)
				panic(http.ErrAbortHandler)
			}
			if m := stream.Write(buf[:n]); len(m) > 0 {
				wn, werr := w.Write(m)
				call.BytesOut += int64(wn)
				if werr != nil {
					call.Error = "the box went away"
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
		// An EOF is the end only while the call's ctx is live. Once a
		// watchdog (stall, first byte, the route's timeout) or the box's
		// going away has canceled it, the transport tears down the TLS
		// conn: tls.Conn.Close sends close_notify BEFORE it closes the
		// socket, an upstream that ends its response when its client goes
		// (a handler returning on r.Context().Done()) writes the last chunk
		// in that window, and the blocked Read takes it for a clean io.EOF.
		// Trusting it handed the box a cut body as a whole one.
		if rerr == io.EOF && context.Cause(ctx) == nil {
			break
		}
		if rerr != nil {
			if c := context.Cause(ctx); c == errBrokerStall {
				call.Error = errBrokerStall.Error() + ": cut"
			} else if c != nil && rerr == io.EOF {
				call.Error = mask.String("upstream: " + c.Error() + ": cut")
			} else {
				call.Error = mask.String("upstream: " + rerr.Error())
			}
			// Cut, not ended: the box must not take a short body for a
			// whole one.
			panic(http.ErrAbortHandler)
		}
	}
	if m := stream.Flush(); len(m) > 0 {
		wn, _ := w.Write(m)
		call.BytesOut += int64(wn)
	}
}

// check is the route, the box's path after it, and the query, or the
// refusal.
func (x *BrokerBinding) check(r *http.Request) (*BrokerRoute, string, string, *brokerFail) {
	no := func(status int, format string, a ...any) (*BrokerRoute, string, string, *brokerFail) {
		return nil, "", "", &brokerFail{status, fmt.Sprintf(format, a...)}
	}
	if r.Method == http.MethodConnect {
		return no(http.StatusMethodNotAllowed, "CONNECT is refused: the broker is not a proxy")
	}
	if !strings.HasPrefix(r.RequestURI, "/") {
		return no(http.StatusBadRequest, "only an origin-form target (/<route>/...) is taken; the route picks the upstream")
	}
	if r.Header.Get("Upgrade") != "" {
		return no(http.StatusBadRequest, "an Upgrade is refused")
	}
	raw, query, _ := strings.Cut(r.RequestURI, "?")
	if err := brokerCheckPath(raw); err != nil {
		return no(http.StatusBadRequest, "%v", err)
	}
	if err := brokerCheckPathBytes(raw); err != nil {
		return no(http.StatusBadRequest, "%v", err)
	}
	name, rest, _ := strings.Cut(raw[1:], "/")
	rest = "/" + rest
	route := x.b.routes[name]
	if route == nil {
		return no(http.StatusNotFound, "no route %q", name)
	}
	if !x.allowed[name] {
		return route, "", "", &brokerFail{http.StatusForbidden, fmt.Sprintf("this box was not given route %q", name)}
	}
	if !slices.Contains(route.Methods, r.Method) {
		return route, "", "", &brokerFail{http.StatusMethodNotAllowed, fmt.Sprintf("route %q takes %s, not %s", name, strings.Join(route.Methods, ", "), r.Method)}
	}
	if !brokerPathAllows(route.Paths, rest) {
		return route, "", "", &brokerFail{http.StatusForbidden, fmt.Sprintf("route %q does not allow %s", name, rest)}
	}
	return route, rest, query, nil
}

// rawPathOf is a request target's path (no query), for the record.
func rawPathOf(uri string) string {
	p, _, _ := strings.Cut(uri, "?")
	return p
}

// record is the call's event: the box's record and the host's OnEvent.
func (x *BrokerBinding) record(mask *secretmask.Masker, call BrokerCall) {
	call.Path, call.Error = mask.String(call.Path), mask.String(call.Error)
	ev := Event{Kind: "net.broker", Time: time.Now(), Access: &Access{Box: x.box.ID}, Broker: &call}
	if x.box.Record != nil {
		x.box.Record(ev)
	}
	if x.b.cfg.OnEvent != nil {
		x.b.cfg.OnEvent(ev)
	}
}

func capOf(v, def int64) int64 {
	if v == 0 {
		return def
	}
	return v
}

func durOf(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

// countReader counts what the upstream read of the request body.
type countReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}
