package isolation

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

const brokerTestCred = "Bearer ghs-route-credential-0123456789abcdef"

// upstream is an httptest TLS server that counts its hits and keeps the
// last request it saw.
type upstream struct {
	srv  *httptest.Server
	hits atomic.Int64
	mu   sync.Mutex
	last *http.Request
	body []byte
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.last, u.body = r.Clone(context.Background()), b
		u.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		// The default: echo what arrived (headers included), so a test
		// sees what the box would see of a credential an upstream echoes.
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		fmt.Fprintf(w, "host=%s path=%s auth=%s", r.Host, r.URL.EscapedPath(), r.Header.Get("Authorization"))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) lastReq() *http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.last
}

func credAuth(context.Context, BrokerRequest) (http.Header, error) {
	return http.Header{"Authorization": {brokerTestCred}}, nil
}

// testRoute is a GET/POST route to u with the test credential.
func testRoute(u *upstream, name string, paths ...string) BrokerRoute {
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	return BrokerRoute{Name: name, Upstream: u.srv.URL, Methods: []string{"GET", "HEAD", "POST"}, Paths: paths,
		Headers: []string{"Authorization"}, Authorize: credAuth}
}

type brokerRig struct {
	b    *Broker
	bind *BrokerBinding
	mu   sync.Mutex
	evs  []Event
}

func newBrokerRig(t *testing.T, u *upstream, cfg BrokerConfig, routes ...string) *brokerRig {
	t.Helper()
	cfg.Transport = u.srv.Client().Transport.(*http.Transport)
	rig := &brokerRig{}
	b, err := NewBroker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if routes == nil {
		routes = b.Routes()
	}
	bind, err := b.Attach(BrokerBox{ID: "box-1", Owner: "carl", Routes: routes,
		Record: func(ev Event) { rig.mu.Lock(); rig.evs = append(rig.evs, ev); rig.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bind.Close() })
	rig.b, rig.bind = b, bind
	return rig
}

func (r *brokerRig) events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.evs...)
}

// client is an HTTP client whose every connection is the box's.
func (r *brokerRig) client() *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return r.bind.Dial(ctx)
	}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *brokerRig) get(t *testing.T, path string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+BrokerHostname+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	resp, err := r.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// raw sends one request's bytes as they are and reads the answer.
func (r *brokerRig) raw(t *testing.T, req string) *http.Response {
	t.Helper()
	resp, _ := r.rawBody(t, req)
	return resp
}

func (r *brokerRig) rawBody(t *testing.T, req string) (*http.Response, string) {
	t.Helper()
	c, err := r.bind.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _, _ = io.WriteString(c, req) }()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%q: %v", req, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestTheBrokerAddsTheRouteCredentialAndMasksItWhereTheUpstreamEchoesIt(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	resp, body := rig.get(t, "/gh/repos/x?per_page=5", "Authorization", "Bearer box-own-token", "Cookie", "sid=box")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	got := u.lastReq()
	if got.Header.Get("Authorization") != brokerTestCred || got.Header.Get("Cookie") != "" {
		t.Errorf("the upstream saw %q / cookie %q: the route's credential only", got.Header.Get("Authorization"), got.Header.Get("Cookie"))
	}
	if got.URL.RawQuery != "per_page=5" || got.URL.EscapedPath() != "/repos/x" {
		t.Errorf("upstream path %q query %q", got.URL.EscapedPath(), got.URL.RawQuery)
	}
	if strings.Contains(body, "ghs-route-credential") || strings.Contains(resp.Header.Get("X-Echo-Auth"), "ghs-route") {
		t.Errorf("the credential reached the box: %q %q", body, resp.Header.Get("X-Echo-Auth"))
	}
	if !strings.Contains(body, "auth=***") || resp.Header.Get("X-Echo-Auth") != "***" {
		t.Errorf("not masked: %q %q", body, resp.Header.Get("X-Echo-Auth"))
	}
	evs := rig.events()
	if len(evs) != 1 || evs[0].Kind != "net.broker" || evs[0].Broker == nil || evs[0].Access.Box != "box-1" {
		t.Fatalf("%+v", evs)
	}
	c := evs[0].Broker
	if c.Route != "gh" || c.Method != "GET" || c.Path != "/gh/repos/x" || c.Status != 200 || c.BytesOut != int64(len(body)) {
		t.Errorf("%+v", c)
	}
	j, _ := json.Marshal(evs)
	if strings.Contains(string(j), "ghs-route-credential") {
		t.Errorf("an event carries the credential: %s", j)
	}
}

func TestTheCredentialsTokenIsMaskedWithoutItsScheme(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		io.WriteString(w, "token="+tok)
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	if _, body := rig.get(t, "/gh/x"); body != "token=***" {
		t.Fatalf("%q", body)
	}
}

func TestTheBrokerRefusesEveryPathTraversalBeforeTheUpstream(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh", "/repos/")}})
	for _, p := range []string{
		"/gh/repos/../admin", "/gh/repos/%2e%2e/admin", "/gh/repos/%2E%2e/admin", "/gh/repos/a%2fb", "/gh/repos/a%2Fb",
		"/gh/repos/a;/../admin", "/gh/repos/%252e%252e/admin", "/gh//repos/x", "//gh/repos/x", "/gh/repos//x",
		"/gh/repos/a\\..\\admin", "/gh/repos/a%5c..", "/gh/./repos/x", "/gh/repos/.", "/gh/repos/x;jsessionid=1",
		"/gh/repos", "/gh/reposx", "/gh/admin", "/GH/repos/x", "/gh.evil/repos/x", "/../gh/repos/x",
	} {
		resp := rig.raw(t, "GET "+p+" HTTP/1.1\r\nHost: broker\r\n\r\n")
		if resp.StatusCode < 400 || resp.StatusCode >= 500 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if n := u.hits.Load(); n != 0 {
		t.Fatalf("the upstream was reached %d times", n)
	}
	if resp := rig.raw(t, "GET /gh/repos/x HTTP/1.1\r\nHost: broker\r\n\r\n"); resp.StatusCode != 200 {
		t.Fatalf("the allowed path: %d", resp.StatusCode)
	}
}

func TestTheBoxCannotChooseTheUpstreamByHostAbsoluteFormOrConnect(t *testing.T) {
	u := newUpstream(t, nil)
	evil := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	evilHost := strings.TrimPrefix(evil.srv.URL, "https://")
	for _, req := range []string{
		"GET " + evil.srv.URL + "/gh/x HTTP/1.1\r\nHost: " + evilHost + "\r\n\r\n",
		"GET http://broker/gh/x HTTP/1.1\r\nHost: broker\r\n\r\n",
		"GET //" + evilHost + "/gh/x HTTP/1.1\r\nHost: broker\r\n\r\n",
		"CONNECT " + evilHost + " HTTP/1.1\r\nHost: " + evilHost + "\r\n\r\n",
	} {
		if resp := rig.raw(t, req); resp.StatusCode < 400 {
			t.Errorf("%q: %d", req, resp.StatusCode)
		}
	}
	// The absolute form is refused as such (not only by the path rules).
	if resp, body := rig.rawBody(t, "GET "+evil.srv.URL+"/gh/x HTTP/1.1\r\nHost: b\r\n\r\n"); resp.StatusCode != 400 || !strings.Contains(body, "origin-form") {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	// OPTIONS * net/http answers itself (200, empty): it never reaches
	// the handler, nor an upstream.
	rig.raw(t, "OPTIONS * HTTP/1.1\r\nHost: broker\r\n\r\n")
	if u.hits.Load() != 0 || evil.hits.Load() != 0 {
		t.Fatalf("an upstream was reached: %d %d", u.hits.Load(), evil.hits.Load())
	}
	// A Host header naming the evil upstream changes nothing: the route's.
	resp := rig.raw(t, "GET /gh/x HTTP/1.1\r\nHost: "+evilHost+"\r\n\r\n")
	if resp.StatusCode != 200 || u.hits.Load() != 1 || evil.hits.Load() != 0 {
		t.Fatalf("%d, route %d, evil %d", resp.StatusCode, u.hits.Load(), evil.hits.Load())
	}
	if h := u.lastReq().Host; h != strings.TrimPrefix(u.srv.URL, "https://") {
		t.Errorf("the upstream saw Host %q", h)
	}
}

func TestTheBoxsSmuggledHeadersNeverReachTheUpstream(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh", "/x")}})
	resp, body := rig.get(t, "/gh/x",
		"X-Forwarded-For", "10.0.0.1", "X-Forwarded-Host", "evil", "Forwarded", "for=1.2.3.4", "Via", "1.1 evil",
		"Proxy-Authorization", "Basic eA==", "Proxy-Foo", "1", "X-Original-URL", "/admin", "X-Rewrite-URL", "/admin",
		"X-HTTP-Method-Override", "DELETE", "X-Method-Override", "DELETE", "Trust-Permit", "forged.permit",
		"Connection", "X-Smuggle", "X-Smuggle", "1", "Accept-Encoding", "br", "X-Kept", "yes")
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	got := u.lastReq().Header
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "Forwarded", "Via", "Proxy-Authorization", "Proxy-Foo",
		"X-Original-Url", "X-Rewrite-Url", "X-Http-Method-Override", "X-Method-Override", "Trust-Permit", "X-Smuggle"} {
		if v := got.Get(h); v != "" {
			t.Errorf("%s reached the upstream: %q", h, v)
		}
	}
	if got.Get("X-Kept") != "yes" || got.Get("Accept-Encoding") == "br" {
		t.Errorf("headers: %v", got)
	}
	// Framing the box's server refuses: two lengths, an Upgrade.
	for _, req := range []string{
		"POST /gh/x HTTP/1.1\r\nHost: b\r\nContent-Length: 4\r\nContent-Length: 40\r\n\r\nabcd",
		"GET /gh/x HTTP/1.1\r\nHost: b\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
	} {
		if resp := rig.raw(t, req); resp.StatusCode < 400 {
			t.Errorf("%q: %d", req, resp.StatusCode)
		}
	}
	// A length beside chunked: chunked wins (RFC 9112 6.3), and what
	// follows the chunked body is a SECOND request on the box's own
	// connection, checked like any other: every request is parsed and
	// re-made by the host, so there is no front/back desync to exploit.
	c, err := rig.bind.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go io.WriteString(c, "POST /gh/x HTTP/1.1\r\nHost: b\r\nContent-Length: 30\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /gh/admin HTTP/1.1\r\nHost: b\r\n\r\n")
	br := bufio.NewReader(c)
	var codes []int
	for range 2 {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		codes = append(codes, resp.StatusCode)
	}
	if codes[0] != 200 || codes[1] != 403 {
		t.Errorf("CL+TE then a smuggled request: %v (want the POST, then the second refused by the route)", codes)
	}
	if n := u.hits.Load(); n != 2 || u.lastReq().URL.Path != "/x" {
		t.Errorf("the upstream was reached %d times, last %s", n, u.lastReq().URL.Path)
	}
}

func TestSetCookieIsDroppedUnlessTheRouteKeepsIt(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "upstream-session"})
		w.Header().Set("Connection", "X-Hop")
		w.Header().Set("X-Hop", "1")
		io.WriteString(w, "ok")
	})
	drop := testRoute(u, "drop")
	keep := testRoute(u, "keep")
	keep.KeepSetCookie = true
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{drop, keep}})
	if resp, _ := rig.get(t, "/drop/x"); resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("X-Hop") != "" {
		t.Errorf("dropped route: %v", resp.Header)
	}
	if resp, _ := rig.get(t, "/keep/x"); !strings.Contains(resp.Header.Get("Set-Cookie"), "upstream-session") {
		t.Errorf("kept route: %v", resp.Header)
	}
}

func TestARedirectOffOriginIsReturnedNotFollowed(t *testing.T) {
	evil := newUpstream(t, nil)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.srv.URL+"/steal", http.StatusFound)
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	resp, _ := rig.get(t, "/gh/x")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != evil.srv.URL+"/steal" {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if evil.hits.Load() != 0 {
		t.Fatal("the redirect was followed, the credential with it")
	}
}

func TestTheBodyCapsHoldBothWays(t *testing.T) {
	big := strings.Repeat("x", 4096)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sized":
			w.Header().Set("Content-Length", "4096")
			io.WriteString(w, big)
		case "/chunked":
			for range 4 {
				io.WriteString(w, big[:1024])
				w.(http.Flusher).Flush()
			}
		default:
			io.WriteString(w, "ok")
		}
	})
	route := testRoute(u, "gh")
	route.MaxRequestBody, route.MaxResponseBody = 100, 1000
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{route}})
	resp, err := rig.client().Post("http://b/gh/post", "text/plain", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a sized request over the cap: %d", resp.StatusCode)
	}
	// Chunked (no length): cut while the upstream reads it.
	resp, err = rig.client().Post("http://b/gh/post", "text/plain", io.MultiReader(strings.NewReader(big)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a chunked request over the cap: %d", resp.StatusCode)
	}
	if u.hits.Load() > 1 { // the chunked one may have reached it, never whole
		t.Errorf("hits %d", u.hits.Load())
	}
	if resp, _ := rig.get(t, "/gh/sized"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("a sized response over the cap: %d", resp.StatusCode)
	}
	r2, err := rig.client().Get("http://b/gh/chunked")
	if err != nil {
		t.Fatal(err)
	}
	n, rerr := io.Copy(io.Discard, r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 || rerr == nil || n > 1000 {
		t.Errorf("a chunked response over the cap: %d bytes, %v (cut, not ended)", n, rerr)
	}
	if resp, body := rig.get(t, "/gh/ok"); resp.StatusCode != 200 || body != "ok" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

func TestAnEncodedResponseACredentialCouldHideInIsRefused(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, r.Header.Get("Authorization"))
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	if resp, body := rig.get(t, "/gh/x"); resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "ghs-") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestAGzipResponseIsDecodedOnTheHostAndMasked(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			io.WriteString(w, "plain:"+r.Header.Get("Authorization"))
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, "zipped:"+r.Header.Get("Authorization"))
		zw.Close()
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	resp, body := rig.get(t, "/gh/x", "Accept-Encoding", "gzip")
	if resp.StatusCode != 200 || body != "zipped:***" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestPerBoxConcurrencyAndRateAreBounded(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			<-release
		}
		io.WriteString(w, "ok")
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}, MaxConcurrent: 1, Rate: -1})
	done := make(chan int)
	go func() {
		resp, err := rig.client().Get("http://b/gh/slow")
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	<-entered
	if resp, _ := rig.get(t, "/gh/x"); resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a second call in flight: %d", resp.StatusCode)
	}
	close(release)
	if s := <-done; s != 200 {
		t.Errorf("the first: %d", s)
	}

	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	rig = newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}, Rate: 1, Burst: 2, Clock: clock})
	for i, want := range []int{200, 200, 429} {
		if resp, _ := rig.get(t, "/gh/x"); resp.StatusCode != want {
			t.Errorf("call %d: %d, want %d", i, resp.StatusCode, want)
		} else if want == 429 && resp.Header.Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
	}
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	if resp, _ := rig.get(t, "/gh/x"); resp.StatusCode != 200 {
		t.Errorf("after a second: %d", resp.StatusCode)
	}
}

func TestAStalledOrSilentUpstreamIsCutByTheWatchdog(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			io.WriteString(w, "part")
			w.(http.Flusher).Flush()
		}
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	})
	route := testRoute(u, "gh")
	route.StallTimeout, route.FirstByteTimeout = 100*time.Millisecond, 100*time.Millisecond
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{route}})
	if resp, _ := rig.get(t, "/gh/silent"); resp.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("silent: %d", resp.StatusCode)
	}
	resp, err := rig.client().Get("http://b/gh/stall")
	if err != nil {
		t.Fatal(err)
	}
	_, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr == nil {
		t.Error("a stalled body ended as if whole")
	}
	evs := rig.events()
	if len(evs) != 2 || !strings.Contains(evs[0].Broker.Error, "in time") || !strings.Contains(evs[1].Broker.Error, "stalled") {
		for _, e := range evs {
			t.Logf("%+v", *e.Broker)
		}
		t.Error("the events do not say why")
	}
}

func TestRouteMethodGrantAndAuthorizerAreEnforced(t *testing.T) {
	u := newUpstream(t, nil)
	get := testRoute(u, "ro")
	get.Methods = nil // GET, HEAD
	denied := testRoute(u, "denied")
	denied.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
		return nil, errors.New("the person said no")
	}
	sneaky := testRoute(u, "sneaky")
	sneaky.Authorize = func(context.Context, BrokerRequest) (http.Header, error) {
		return http.Header{"Authorization": {brokerTestCred}, "X-Admin": {"1"}}, nil
	}
	permit := testRoute(u, "permit")
	permit.Permit = true
	other := testRoute(u, "other")
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{get, denied, sneaky, permit, other}}, "ro", "denied", "sneaky", "permit")
	if resp, err := rig.client().Post("http://b/ro/x", "", strings.NewReader("a")); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST on a GET route: %v %v", resp, err)
	}
	if resp, body := rig.get(t, "/denied/x"); resp.StatusCode != 403 || !strings.Contains(body, "the person said no") {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	if resp, _ := rig.get(t, "/sneaky/x"); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("an authorizer's extra header: %d", resp.StatusCode)
	}
	if resp, _ := rig.get(t, "/permit/x"); resp.StatusCode != 403 {
		t.Errorf("a permit route with no permit: %d", resp.StatusCode)
	}
	if resp, _ := rig.get(t, "/other/x"); resp.StatusCode != 403 {
		t.Errorf("a route the box was not given: %d", resp.StatusCode)
	}
	if n := u.hits.Load(); n != 0 {
		t.Errorf("the upstream was reached %d times", n)
	}
	if resp, _ := rig.get(t, "/ro/x"); resp.StatusCode != 200 {
		t.Errorf("%d", resp.StatusCode)
	}
	if u.lastReq().Method != "GET" {
		t.Error(u.lastReq().Method)
	}
}

func TestNewBrokerRefusesARouteThatWouldNotMeanWhatItSays(t *testing.T) {
	auth := func(context.Context, BrokerRequest) (http.Header, error) { return nil, nil }
	for name, r := range map[string]BrokerRoute{
		"http":           {Name: "a", Upstream: "http://api.example.com", Paths: []string{"/"}},
		"user":           {Name: "a", Upstream: "https://u:p@api.example.com", Paths: []string{"/"}},
		"query":          {Name: "a", Upstream: "https://api.example.com?x=1", Paths: []string{"/"}},
		"base slash":     {Name: "a", Upstream: "https://api.example.com/v1/", Paths: []string{"/"}},
		"base dots":      {Name: "a", Upstream: "https://api.example.com/v1/..", Paths: []string{"/"}},
		"name":           {Name: "A", Upstream: "https://api.example.com", Paths: []string{"/"}},
		"name slash":     {Name: "a/b", Upstream: "https://api.example.com", Paths: []string{"/"}},
		"dotdot":         {Name: "..", Upstream: "https://api.example.com", Paths: []string{"/"}},
		"no paths":       {Name: "a", Upstream: "https://api.example.com"},
		"bad path":       {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/a/../b"}},
		"connect":        {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}, Methods: []string{"CONNECT"}},
		"lower method":   {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}, Methods: []string{"get"}},
		"host header":    {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}, Headers: []string{"host"}, Authorize: auth},
		"no authorizer":  {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}, Headers: []string{"Authorization"}},
		"permit no auth": {Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}, Permit: true},
	} {
		if _, err := NewBroker(BrokerConfig{Routes: []BrokerRoute{r}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r := BrokerRoute{Name: "a", Upstream: "https://api.example.com", Paths: []string{"/"}}
	if _, err := NewBroker(BrokerConfig{Routes: []BrokerRoute{r, r}}); err == nil {
		t.Error("a route twice: accepted")
	}
	b, err := NewBroker(BrokerConfig{Routes: []BrokerRoute{r}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Attach(BrokerBox{ID: "x", Routes: []string{"nope"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("an unknown route: %v", err)
	}
}

func TestAnUpstreamBasePathIsPrefixedAndTheRawPathKept(t *testing.T) {
	u := newUpstream(t, nil)
	route := testRoute(u, "api")
	route.Upstream = u.srv.URL + "/v2"
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{route}})
	resp, body := rig.get(t, "/api/a%41b/c")
	if resp.StatusCode != 200 || u.lastReq().URL.EscapedPath() != "/v2/a%41b/c" {
		t.Fatalf("%d %q, upstream %q", resp.StatusCode, body, u.lastReq().URL.EscapedPath())
	}
}

func TestClosingTheBindingRefusesItsConnections(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	rig.bind.Close()
	if _, err := rig.bind.Dial(t.Context()); err == nil {
		t.Fatal("a closed binding took a connection")
	}
}

// The two path checks are one set of rules: isolation cannot import
// trust, so brokerCheckPath is a copy, held here to NormalizePath.
func TestBrokerPathRulesAreTrustsRules(t *testing.T) {
	for _, p := range []string{"/", "/a", "/a/", "/a/b", "a", "", "//", "/a//b", "/a/../b", "/a/./b", "/..", "/.", "/a/..",
		"/%2e", "/%2E", "/%2f", "/%2F", "/%5c", "/%5C", "/%25", "/%41", "/a;b", "/a?b", "/a#b", "/a\\b", "/a\x00", "/a\x7f",
		"/a b", "/é", "/a/.b", "/a/..b", "/...", "/a%2", "/%"} {
		_, terr := trust.NormalizePath(p)
		berr := brokerCheckPath(p)
		if (terr == nil) != (berr == nil) {
			t.Errorf("%q: trust %v, broker %v", p, terr, berr)
		}
	}
}

// Security review 4: the drop list held by name only, so the underscore
// spellings an upstream's CGI/WSGI/Rack layer maps to the same variable
// (X_Forwarded_For is HTTP_X_FORWARDED_FOR) passed, and the rewrite and
// Envoy headers a router trusts were not on it. Every name with "_" is
// dropped, and so are those.
func TestUnderscoreSpellingsAndRouterRewriteHeadersNeverReachTheUpstream(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	resp := rig.raw(t, "POST /gh/x HTTP/1.1\r\nHost: b\r\nContent-Length: 0\r\n"+
		"X_Http_Method_Override: DELETE\r\nX_Forwarded_For: 127.0.0.1\r\nX_Original_Url: /admin\r\nTrust_Permit: forged\r\n"+
		"Authorization_: x\r\nX-Kept_: y\r\n"+
		"X-Original-Uri: /admin\r\nX-Original-Method: DELETE\r\nX-Rewrite-Url: /admin\r\nX-Http-Method: DELETE\r\n"+
		"X-Method-Override: DELETE\r\nX-Envoy-Original-Path: /admin\r\nX-Envoy-Internal: true\r\n"+
		"X-Kept: yes\r\nConnection: close\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	got := u.lastReq().Header
	for k := range got {
		if strings.Contains(k, "_") {
			t.Errorf("%s reached the upstream", k)
		}
	}
	for _, h := range []string{"X-Original-Uri", "X-Original-Method", "X-Rewrite-Url", "X-Http-Method", "X-Method-Override",
		"X-Envoy-Original-Path", "X-Envoy-Internal"} {
		if v := got.Get(h); v != "" {
			t.Errorf("%s reached the upstream: %q", h, v)
		}
	}
	if got.Get("X-Kept") != "yes" {
		t.Errorf("an ordinary header was dropped: %v", got)
	}
}

// Security review 4: a path the upstream DECODES to a NUL, a control
// character or bytes that are not UTF-8 (an overlong "/" included) passed
// trust's rules; the broker refuses each before the upstream, and an
// ordinary escape still passes.
func TestAPathThatDecodesToANulControlOrBadUTF8IsRefused(t *testing.T) {
	u := newUpstream(t, nil)
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh", "/repos/")}})
	for _, p := range []string{
		"/gh/repos/a%00", "/gh/repos/a%00.json", "/gh/repos/a%0a", "/gh/repos/a%0D%0Ax", "/gh/repos/a%7f", "/gh/repos/a%1b",
		"/gh/repos/%c0%af", "/gh/repos/%C0%AE%C0%AE", "/gh/repos/%e0%80%af", "/gh/repos/%ff", "/gh/repos/%80",
		"/gh/repos/\xff", "/gh/repos/\xc0\xaf", "/gh/repos/a%2", "/gh/repos/a%zz",
	} {
		resp := rig.raw(t, "GET "+p+" HTTP/1.1\r\nHost: broker\r\n\r\n")
		if resp.StatusCode != 400 {
			t.Errorf("%q: %d", p, resp.StatusCode)
		}
	}
	if n := u.hits.Load(); n != 0 {
		t.Fatalf("the upstream was reached %d times", n)
	}
	for _, p := range []string{"/gh/repos/a%20b", "/gh/repos/%41", "/gh/repos/%C3%A9"} {
		if resp := rig.raw(t, "GET "+p+" HTTP/1.1\r\nHost: broker\r\n\r\n"); resp.StatusCode != 200 {
			t.Errorf("an ordinary path %q: %d", p, resp.StatusCode)
		}
	}
}

// Security review 4: the response's header VALUES were masked, not their
// names, so an upstream that reflected the credential as a header name
// handed it to the box.
func TestACredentialInAResponseHeaderNameIsMasked(t *testing.T) {
	u := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		w.Header().Set("X-Key-"+tok, "1")
		w.Header().Set("X-Plain", "2")
	})
	rig := newBrokerRig(t, u, BrokerConfig{Routes: []BrokerRoute{testRoute(u, "gh")}})
	resp, _ := rig.get(t, "/gh/x")
	_, tok, _ := strings.Cut(brokerTestCred, " ")
	for k := range resp.Header {
		if strings.Contains(strings.ToLower(k), strings.ToLower(tok)) {
			t.Errorf("the credential reached the box in a header name: %s", k)
		}
	}
	if resp.Header.Get("X-Key-***") != "1" || resp.Header.Get("X-Plain") != "2" {
		t.Errorf("headers: %v", resp.Header)
	}
}
