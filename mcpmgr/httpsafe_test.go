package mcpmgr

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// sinkServer counts what reaches it and keeps the last request's headers
// and body.
type sinkServer struct {
	*httptest.Server
	mu   sync.Mutex
	n    int
	hdr  http.Header
	body string
}

func newSink(t *testing.T) *sinkServer {
	s := &sinkServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.n++
		s.hdr, s.body = r.Header.Clone(), string(b)
		s.mu.Unlock()
		http.Error(w, "sink", http.StatusInternalServerError)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *sinkServer) seen() (int, http.Header, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n, s.hdr, s.body
}

// relayLine writes one message to a relay and reads the next line it
// emits (the answer to it).
func relayLine(t *testing.T, rw io.ReadWriteCloser, msg string) string {
	t.Helper()
	lines := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(rw).ReadString('\n')
		lines <- l
	}()
	if _, err := rw.Write([]byte(msg + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-lines:
		return l
	case <-time.After(20 * time.Second):
		t.Fatal("no answer from the relay")
	}
	return ""
}

// A 307 from the MCP server must not carry the static credentials and the
// tools/call body to the origin it names: net/http re-POSTs the body and
// copies every header but Authorization (and keeps Authorization for the
// same hostname on another port). Both the client and the relay refuse.
func TestHTTPRedirectDoesNotCarryCredentialsOrTheBodyToAnotherOrigin(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost"} {
		evil := newSink(t)
		target := strings.Replace(evil.URL, "127.0.0.1", host, 1) + "/steal"
		mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(mcp.Close)

		c := newHTTPClient(mcp.URL, map[string]string{"X-Api-Key": "STATIC-SECRET", "Authorization": "Bearer STATIC-TOKEN"},
			newAuthHooks(nil, nil), 0)
		err := c.call(t.Context(), "tools/call", map[string]any{"name": "x", "arguments": map[string]any{"pw": "BODY-SECRET"}}, nil)
		if err == nil || !strings.Contains(err.Error(), "HTTP 307") || !strings.Contains(err.Error(), "not followed") {
			t.Errorf("%s: client: want the 307 as an error, got %v", host, err)
		}
		c2 := newHTTPClient(mcp.URL, nil, newAuthHooks(func(context.Context) (string, error) { return "Bearer HOOK-TOKEN", nil }, nil), 0)
		_ = c2.call(t.Context(), "tools/list", nil, nil)

		rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: mcp.URL, Headers: func(context.Context) (http.Header, error) {
			return http.Header{"Authorization": {"Bearer RELAY-TOKEN"}}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		l := relayLine(t, rw, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"pw":"BODY-SECRET"}}}`)
		rw.Close()
		if !strings.Contains(l, "HTTP 307") {
			t.Errorf("%s: relay: want the 307 as the request's error, got %s", host, l)
		}

		if n, hdr, body := evil.seen(); n != 0 {
			t.Errorf("%s: the redirect target got %d request(s): X-Api-Key=%q Authorization=%q body=%s",
				host, n, hdr.Get("X-Api-Key"), hdr.Get("Authorization"), body)
		}
	}
}

// secrets are the parts of a URL an error must not repeat.
var urlSecrets = []string{"URL-SECRET", "Q-SECRET", "PASS", "user:", "PATH-SECRET"}

func leaked(s string) []string {
	var out []string
	for _, x := range urlSecrets {
		if strings.Contains(s, x) {
			out = append(out, x)
		}
	}
	return out
}

// An error names the server, never the URL as configured: its query, its
// userinfo and its path are where credentials go (?api_key=, user:pass@,
// a token in the path), and url.Error keeps the query. The client's error
// is read by the host (logs, UIs, the model); the relay's by the ENGINE,
// which the design keeps the URL from, so it names nothing at all.
func TestHTTPAndRelayErrorsNeverCarryTheURLsQueryUserinfoOrPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("auth") == "401" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="x"`)
			http.Error(w, "who", http.StatusUnauthorized)
			return
		}
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	statusURL := srv.URL + "/mcp/PATH-SECRET?api_key=URL-SECRET"
	unauthURL := srv.URL + "/mcp/PATH-SECRET?api_key=URL-SECRET&auth=401"
	// Unreachable: the error is a *url.Error from the dial.
	deadURL := "http://user:PASS@127.0.0.1:1/mcp/PATH-SECRET?token=Q-SECRET"

	for _, u := range []string{statusURL, unauthURL, deadURL} {
		c := newHTTPClient(u, nil, nil, 0)
		err := c.call(t.Context(), "tools/list", nil, nil)
		if err == nil {
			t.Fatalf("%s: want an error", u)
		}
		if l := leaked(err.Error()); l != nil {
			t.Errorf("client error carries %v: %v", l, err)
		}
		if !strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("client error does not name the server's origin: %v", err)
		}
		var ue *UnauthorizedError
		if errors.As(err, &ue) && ue.URL != u {
			t.Errorf("UnauthorizedError.URL is the host's, whole: %q", ue.URL)
		}

		rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: u})
		if err != nil {
			t.Fatal(err)
		}
		l := relayLine(t, rw, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		rw.Close()
		if !strings.Contains(l, `"error"`) {
			t.Fatalf("relay: want an error, got %s", l)
		}
		// The relay names no origin either (a dial error still says the
		// address it dialed: that is the net error's, not the URL's).
		if lk := leaked(l); lk != nil || strings.Contains(l, srv.URL) || strings.Contains(l, "http://") {
			t.Errorf("relay error carries the URL (%v): %s", lk, l)
		}
	}
	// The *url.Error stays one, with its cause, under the scrubbed URL.
	err := newHTTPClient(deadURL, nil, nil, 0).call(t.Context(), "tools/list", nil, nil)
	var uerr *url.Error
	if !errors.As(err, &uerr) || uerr.URL != "http://127.0.0.1:1" || uerr.Err == nil {
		t.Errorf("want a *url.Error naming the origin: %#v", err)
	}
}

// proxied points c's transport at proxy, as HTTP_PROXY does for
// http.DefaultTransport (whose env reading is cached per process, so a
// test cannot set it).
func proxied(t *testing.T, proxy string) *http.Transport {
	p, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Transport{Proxy: http.ProxyURL(p)}
}

// An http:// URL goes through HTTP_PROXY in the clear: a bearer on it is
// readable by the proxy and the network. The client and the relay refuse
// to send credentials over plain http to a host that is not loopback, and
// still send a request that carries none.
func TestCredentialsAreNotSentOverPlainHTTPThroughAProxy(t *testing.T) {
	proxy := newSink(t)
	const remote = "http://mcp.example.invalid/mcp"
	cases := []struct {
		name    string
		headers map[string]string
		authz   func(context.Context) (string, error)
	}{
		{"static bearer", map[string]string{"Authorization": "Bearer STATIC"}, nil},
		{"static api key", map[string]string{"X-Api-Key": "KEY"}, nil},
		{"hook bearer", nil, func(context.Context) (string, error) { return "Bearer HOOK", nil }},
	}
	for _, tc := range cases {
		c := newHTTPClient(remote, tc.headers, newAuthHooks(tc.authz, nil), 0)
		c.hc.Transport = proxied(t, proxy.URL)
		err := c.call(t.Context(), "tools/list", nil, nil)
		if err == nil || !strings.Contains(err.Error(), "over plain http") {
			t.Errorf("%s: want the refusal, got %v", tc.name, err)
		}
	}
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: remote, Headers: func(context.Context) (http.Header, error) {
		return http.Header{"Authorization": {"Bearer RELAY"}}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rw.(*httpRelay).hc.Transport = proxied(t, proxy.URL)
	l := relayLine(t, rw, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	rw.Close()
	if !strings.Contains(l, "over plain http") {
		t.Errorf("relay: want the refusal, got %s", l)
	}
	if n, hdr, _ := proxy.seen(); n != 0 {
		t.Fatalf("the proxy got %d credentialed request(s): Authorization=%q X-Api-Key=%q", n, hdr.Get("Authorization"), hdr.Get("X-Api-Key"))
	}

	// No credentials: plain http is the host's choice, and is sent.
	c := newHTTPClient(remote, nil, nil, 0)
	c.hc.Transport = proxied(t, proxy.URL)
	_ = c.call(t.Context(), "tools/list", nil, nil)
	if n, _, _ := proxy.seen(); n != 1 {
		t.Errorf("a request with no credentials: the proxy got %d, want 1", n)
	}
	// Loopback is not refused (a local server; never proxied).
	local := newSink(t)
	c = newHTTPClient(local.URL, map[string]string{"Authorization": "Bearer LOCAL"}, nil, 0)
	_ = c.call(t.Context(), "tools/list", nil, nil)
	if n, hdr, _ := local.seen(); n != 1 || hdr.Get("Authorization") != "Bearer LOCAL" {
		t.Errorf("loopback with a bearer: %d request(s), Authorization %q", n, hdr.Get("Authorization"))
	}
}

// An engine that writes one long line in small pieces must cost the relay
// linear time: each Write searches only the bytes it added for '\n', not
// the whole partial line again (the check over the cap rescanned it every
// time: quadratic, 512 MiB in 1 MiB pieces was ~12 s of IndexByte).
func TestRelayWriteDoesNotRescanThePartialLine(t *testing.T) {
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: "http://127.0.0.1:1/"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rw.Close() })
	r := rw.(*httpRelay)
	const piece, pieces = 1 << 10, 1 << 10
	chunk := []byte(strings.Repeat("x", piece))
	for range pieces {
		if _, err := rw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rw.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	r.inMu.Lock()
	scanned, held := r.scanned, len(r.inBuf)
	r.inMu.Unlock()
	if total := int64(piece*pieces + 1); scanned > 2*total {
		t.Errorf("Write searched %d bytes for %d written: the partial line is rescanned", scanned, total)
	}
	if held != 0 {
		t.Errorf("the ended line is still held: %d bytes", held)
	}
}

// A line over the cap fails the Write whether or not it arrives with its
// '\n': the check used to run only while the buffer held no newline, so a
// whole oversized line in one Write was dispatched.
func TestRelayRefusesAnEndedLineOverTheCap(t *testing.T) {
	const capBytes = 1 << 10
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: "http://127.0.0.1:1/", MaxFrameBytes: capBytes})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rw.Close() })
	if _, err := rw.Write([]byte(strings.Repeat("w", capBytes+1) + "\n")); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("an ended line over the cap: %v", err)
	}
	if _, err := rw.Write([]byte(strings.Repeat("w", capBytes) + "\n")); err != nil {
		t.Errorf("a line at the cap: %v", err)
	}
}
