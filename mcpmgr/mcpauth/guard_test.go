package mcpauth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counted is a server that counts what reaches it.
type counted struct {
	n atomic.Int32
	h http.HandlerFunc
}

func (c *counted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.n.Add(1)
	c.h(w, r)
}

func jsonDoc(doc string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, doc)
	}
}

// withLookup resolves names with fn instead of DNS (the dial guard's
// resolver).
func withLookup(fn func(ctx context.Context, host string) ([]netip.Addr, error)) Option {
	return func(o *options) { o.lookup = fn }
}

// Discovery fetches a URL a server chose: plain http, and any loopback
// address, are refused unless the caller allows them, and nothing is
// fetched to find out.
func TestDiscoveryRefusesPlainHTTPAndLoopbackByDefault(t *testing.T) {
	c := &counted{h: jsonDoc(`{"resource":"x"}`)}
	plain := httptest.NewServer(c)
	defer plain.Close()
	tls := httptest.NewTLSServer(c)
	defer tls.Close()
	ctx := context.Background()
	for _, u := range []string{plain.URL + "/prm", tls.URL + "/prm", "https://localhost:1/prm"} {
		if _, err := FetchResourceMetadata(ctx, tls.Client(), u, "https://mcp.example/mcp"); err == nil {
			t.Errorf("%s: fetched with no option", u)
		}
	}
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d request(s) reached a loopback server", n)
	}
	// http to a public name is refused even with AllowLoopback.
	if err := CheckURL("http://as.example/", AllowLoopback(), AllowPrivate()); err == nil {
		t.Error("plain http to a non-loopback host was allowed")
	}
	// With AllowLoopback, both are fetched (a test's server, a local IdP).
	for _, u := range []string{plain.URL, tls.URL} {
		md, err := FetchResourceMetadata(ctx, tls.Client(), u+"/prm", "x", AllowLoopback())
		if err != nil || md.Resource != "x" {
			t.Errorf("%s with AllowLoopback: %+v %v", u, md, err)
		}
	}
}

// Link-local (169.254/16, fe80::/10: the cloud metadata services) and the
// metadata services outside it are refused whatever the options; the
// private ranges need AllowPrivate.
func TestDiscoveryRefusesLinkLocalAndMetadataWhateverTheOptions(t *testing.T) {
	all := []Option{AllowLoopback(), AllowPrivate()}
	for _, u := range []string{
		"https://169.254.169.254/latest/meta-data/",
		"https://[fe80::1]/",
		"https://[fd00:ec2::254]/",
		"https://100.100.100.200/",
		"https://[64:ff9b::a9fe:a9fe]/", // NAT64 of 169.254.169.254
		"https://[::ffff:169.254.169.254]/",
		"https://0.0.0.0/",
		"https://user:pw@as.example/",
		"ftp://as.example/",
	} {
		if err := CheckURL(u, all...); err == nil {
			t.Errorf("%s: allowed", u)
		}
	}
	for _, u := range []string{"https://10.0.0.1/", "https://192.168.1.1/", "https://[fd12::1]/", "https://100.64.0.1/"} {
		if err := CheckURL(u); err == nil {
			t.Errorf("%s: a private address without AllowPrivate", u)
		}
		if err := CheckURL(u, AllowPrivate()); err != nil {
			t.Errorf("%s with AllowPrivate: %v", u, err)
		}
	}
	if err := CheckURL("https://as.example/tenant"); err != nil {
		t.Errorf("a public https URL: %v", err)
	}
}

// A NAME is judged by the address it resolves to, at the dial: a name
// pointing at the metadata service is refused, and so is one that
// resolves to a public address for the first look and a private one for
// the connection (DNS rebinding). The server behind it is never reached.
func TestDiscoveryChecksTheAddressItDialsNotOnlyTheName(t *testing.T) {
	c := &counted{h: jsonDoc(`{"resource":"https://example.com/mcp"}`)}
	ts := httptest.NewTLSServer(c) // its cert names example.com
	defer ts.Close()
	port := ts.URL[strings.LastIndex(ts.URL, ":")+1:]
	u := "https://example.com:" + port + "/prm"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	meta := withLookup(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	})
	if _, err := FetchResourceMetadata(ctx, ts.Client(), u, "https://example.com/mcp", AllowLoopback(), AllowPrivate(), meta); err == nil ||
		!strings.Contains(err.Error(), "link-local") {
		t.Errorf("a name resolving to the metadata service: %v", err)
	}

	var mu sync.Mutex
	calls := 0
	rebind := withLookup(func(context.Context, string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	if _, err := FetchResourceMetadata(ctx, ts.Client(), u, "https://example.com/mcp", rebind); err == nil ||
		!strings.Contains(err.Error(), "loopback") {
		t.Errorf("a name rebound to loopback between the check and the dial: %v", err)
	}
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d request(s) reached the server behind the name", n)
	}

	// Allowed, the dial goes to the checked address and TLS still checks
	// the NAME.
	lo := withLookup(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	if md, err := FetchResourceMetadata(ctx, ts.Client(), u, "https://example.com/mcp", AllowLoopback(), lo); err != nil || md.Resource != "https://example.com/mcp" {
		t.Errorf("an allowed name: %+v %v", md, err)
	}
}

// A redirect leaves every check behind (the first URL is checked, not the
// one it names), so it is not followed: an internal endpoint behind it is
// never asked.
func TestDiscoveryDoesNotFollowRedirects(t *testing.T) {
	internal := &counted{h: jsonDoc(`{"resource":"https://mcp.example/mcp","issuer":"x"}`)}
	in := httptest.NewTLSServer(internal)
	defer in.Close()
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, in.URL+"/internal", http.StatusFound)
	}))
	defer evil.Close()
	ctx := context.Background()
	if _, err := FetchResourceMetadata(ctx, evil.Client(), evil.URL+"/prm", "https://mcp.example/mcp", AllowLoopback()); err == nil ||
		!strings.Contains(err.Error(), "HTTP 302") {
		t.Errorf("resource metadata behind a redirect: %v", err)
	}
	if _, err := FetchAuthServerMetadata(ctx, evil.Client(), evil.URL, AllowLoopback()); err == nil {
		t.Error("authorization server metadata behind a redirect was accepted")
	}
	if n := internal.n.Load(); n != 0 {
		t.Fatalf("the redirect was followed: %d request(s) reached the internal server", n)
	}
}

// The protected-resource document must name the server: resource "" (the
// check skipped) is refused unless the caller says it checks it itself,
// a document with no resource is refused, and one naming another is.
func TestResourceMetadataMustNameTheServer(t *testing.T) {
	doc := `{"resource":"%s","authorization_servers":["https://as.example"]}`
	var cur atomic.Value
	cur.Store("")
	c := &counted{h: func(w http.ResponseWriter, r *http.Request) { jsonDoc(fmt.Sprintf(doc, cur.Load()))(w, r) }}
	ts := httptest.NewTLSServer(c)
	defer ts.Close()
	ctx := context.Background()
	server := ts.URL + "/tenant/mcp"
	get := func(described, resource string, opts ...Option) error {
		cur.Store(described)
		_, err := FetchResourceMetadata(ctx, ts.Client(), ts.URL+"/prm", resource, append(opts, AllowLoopback())...)
		return err
	}
	if err := get(server, ""); err == nil || c.n.Load() != 0 {
		t.Errorf("resource \"\" without AnyResource: %v (%d fetched)", err, c.n.Load())
	}
	if err := get("", server); err == nil || !strings.Contains(err.Error(), "names no resource") {
		t.Errorf("a document with no resource: %v", err)
	}
	if err := get("https://other.example/mcp", server); err == nil || !strings.Contains(err.Error(), "another resource") {
		t.Errorf("a document for another server: %v", err)
	}
	if err := get(ts.URL+"/tenant/mcpx", server); err == nil {
		t.Error("a prefix that is not on a path boundary was taken as the server")
	}
	for _, d := range []string{server, server + "/", ts.URL, ts.URL + "/tenant"} {
		if err := get(d, server); err != nil {
			t.Errorf("a document for %s covers %s: %v", d, server, err)
		}
	}
	// AnyResource is the old behavior: no check, an empty resource passes.
	if err := get("", "", AnyResource()); err != nil {
		t.Errorf("AnyResource: %v", err)
	}
}

// Where a client sends a code, a secret or a token must be https under
// the same rules as the fetch: an http token endpoint, or a registration
// endpoint on the LAN, makes the document unusable.
func TestAuthServerEndpointsMustBeHTTPS(t *testing.T) {
	var issuer string
	var cur atomic.Value
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonDoc(fmt.Sprintf(`{"issuer":%q,%s}`, issuer, cur.Load()))(w, r)
	}))
	defer ts.Close()
	issuer = ts.URL
	for _, eps := range []string{
		`"token_endpoint":"http://attacker.invalid/token"`,
		`"registration_endpoint":"https://10.0.0.1/reg"`,
		`"authorization_endpoint":"https://169.254.169.254/authorize"`,
		`"revocation_endpoint":"javascript:alert(1)"`,
		`"jwks_uri":"http://as.example/jwks"`,
	} {
		cur.Store(eps)
		if md, err := FetchAuthServerMetadata(context.Background(), ts.Client(), issuer, AllowLoopback()); err == nil {
			t.Errorf("%s: accepted %+v", eps, md)
		}
	}
	cur.Store(fmt.Sprintf(`"token_endpoint":%q,"registration_endpoint":"https://as.example/reg"`, issuer+"/token"))
	if _, err := FetchAuthServerMetadata(context.Background(), ts.Client(), issuer, AllowLoopback()); err != nil {
		t.Errorf("https endpoints: %v", err)
	}
}

// An error says what did not match and which URL was asked, never what a
// document said: an internal endpoint's answer reached whoever read the
// error. Nor the URL's query, where a credential may be.
func TestDiscoveryErrorsNeverQuoteTheDocument(t *testing.T) {
	var body atomic.Value
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonDoc(body.Load().(string))(w, r)
	}))
	defer ts.Close()
	ctx := context.Background()
	leaks := []string{"INTERNAL-DATA-LEAKED", "INTERNAL-ISSUER", "SECRET-BODY", "Q-SECRET"}
	check := func(what string, err error) {
		if err == nil {
			t.Errorf("%s: want an error", what)
			return
		}
		for _, l := range leaks {
			if strings.Contains(err.Error(), l) {
				t.Errorf("%s: the error quotes %s: %v", what, l, err)
			}
		}
	}
	body.Store(`{"resource":"INTERNAL-DATA-LEAKED","issuer":"INTERNAL-ISSUER"}`)
	_, err := FetchResourceMetadata(ctx, ts.Client(), ts.URL+"/admin?k=Q-SECRET", "https://mcp.example/mcp", AllowLoopback())
	check("resource mismatch", err)
	_, err = FetchAuthServerMetadata(ctx, ts.Client(), ts.URL, AllowLoopback())
	check("issuer mismatch", err)
	body.Store(`SECRET-BODY`)
	_, err = FetchResourceMetadata(ctx, ts.Client(), ts.URL+"/x?k=Q-SECRET", "https://mcp.example/mcp", AllowLoopback())
	check("not JSON", err)
	_, err = FetchResourceMetadata(ctx, ts.Client(), "https://127.0.0.1:1/x?k=Q-SECRET", "https://mcp.example/mcp", AllowLoopback())
	check("unreachable", err)
}
