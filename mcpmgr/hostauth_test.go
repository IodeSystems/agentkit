package mcpmgr_test

// Authentication of a host-routed server. Both tests put a real HTTP server
// on localhost and reach it the way a laptop would — through the seam, with
// the MCPAuth's Headers applied by the host, never by the engine — and both
// assert on what the ENGINE emitted: the tools it discovered, the tool result
// it returned, the notifications it published. The token is checked against
// those bytes, not against intent: a host-routed server's credential must not
// appear anywhere the engine can be read from.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

const (
	corpChallenge = `Bearer realm="https://idp.example/corp", ` +
		`resource_metadata="https://idp.example/.well-known/oauth-protected-resource"`
	staleToken = "stale-corp-token-0001"
	freshToken = "fresh-corp-token-0002"
)

// corpServer is the host-routed server as the host meets it: it answers MCP
// JSON-RPC to a request carrying a token it accepts, and 401s everything else
// with a challenge — which is the whole of what starts this path.
type corpServer struct {
	*httptest.Server
	mu      sync.Mutex
	accept  func(*http.Request) bool
	withTok atomic.Int64
	noTok   atomic.Int64
}

func newCorpServer(accept func(*http.Request) bool) *corpServer {
	s := &corpServer{accept: accept}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

func (s *corpServer) serve(w http.ResponseWriter, r *http.Request) {
	if s.accept(r) {
		s.withTok.Add(1)
	} else {
		s.noTok.Add(1)
		w.Header().Set("WWW-Authenticate", corpChallenge)
		http.Error(w, `{"error":"token expired"}`, http.StatusUnauthorized)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"result":  corpResult(req.Method),
	})
}

func corpResult(method string) any {
	switch method {
	case "initialize":
		return map[string]any{"protocolVersion": "2025-06-18",
			"capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo":   map[string]any{"name": "corp-wiki"}}
	case "tools/list":
		return map[string]any{"tools": []any{map[string]any{
			"name": "corp_wiki_search", "description": "search the corp wiki",
			"inputSchema": map[string]any{"type": "object"}}}}
	case "tools/call":
		return map[string]any{"content": []any{map[string]any{"type": "text", "text": "three pages"}}}
	}
	return map[string]any{}
}

// laptopHost is the owning host: it reaches the server over HTTP the way a
// laptop does, applying MCPAuth.Headers to every request it sends and
// reporting a 401 to the engine as an *UnauthorizedError — the only way the
// engine can hear about one, holding no wire of its own.
type laptopHost struct {
	url  string
	auth mcpmgr.MCPAuth
	hc   *http.Client
}

func (h *laptopHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	h.url = cfg.URL
	return &laptopConn{host: h}, nil
}

type laptopConn struct{ host *laptopHost }

func (c *laptopConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.host.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.host.auth.Headers != nil {
		hdr, err := c.host.auth.Headers(ctx)
		if err != nil {
			return nil, err
		}
		for k, vs := range hdr {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
	}
	resp, err := c.host.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		snippet := make([]byte, 512)
		n, _ := resp.Body.Read(snippet)
		return nil, &mcpmgr.UnauthorizedError{URL: c.host.url,
			WWWAuthenticate: resp.Header.Get("WWW-Authenticate"),
			Body:            strings.TrimSpace(string(snippet[:n]))}
	}
	var r struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("mcp: %s reply: %w", method, err)
	}
	return r.Result, nil
}

func (c *laptopConn) Notify(context.Context, string, any) error { return nil }
func (c *laptopConn) Close() error                              { return nil }

func bearer(tok string) func(*http.Request) bool {
	return func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+tok }
}

// startCorpRouted starts one host-routed server through the owning host and
// waits for discovery.
func startCorpRouted(t *testing.T, m *mcpmgr.Manager, auth mcpmgr.MCPAuth, url string) {
	t.Helper()
	m.RegisterHost("laptop", &laptopHost{auth: auth, hc: &http.Client{}})
	m.RegisterMCPAuth("laptop", auth)
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
		ID: "corp-wiki", Name: "corp-wiki", Host: "laptop", URL: url,
	}); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !m.ServerReady("corp-wiki") {
		if time.Now().After(deadline) {
			t.Fatalf("corp-wiki never became ready: %v", m.ServerReadyErr("corp-wiki"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestOwningHostProducesHeadersAndNoTokenCrossesToTheEngine — the engine asks
// for a tool on a host-routed server, and the credentials that got the answer
// are the owning host's: its Headers produced them, the server saw them, and
// nothing the engine emitted carries one. The absence half is the point: the
// token is looked for in every byte the engine hands back — the notifications,
// the discovered tools, the tool result — and a host that leaked one fails
// here even though the call succeeded.
func TestOwningHostProducesHeadersAndNoTokenCrossesToTheEngine(t *testing.T) {
	srv := newCorpServer(bearer(freshToken))
	defer srv.Close()

	var headersMade atomic.Int64
	auth := mcpmgr.MCPAuth{
		Headers: func(context.Context) (http.Header, error) {
			headersMade.Add(1)
			h := http.Header{}
			h.Set("Authorization", "Bearer "+freshToken)
			return h, nil
		},
		Reauth: func(context.Context, string) error { return nil },
	}

	var mu sync.Mutex
	var notes []mcpmgr.Notification
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(n mcpmgr.Notification) {
		mu.Lock()
		notes = append(notes, n)
		mu.Unlock()
	})

	startCorpRouted(t, m, auth, srv.URL)

	if headersMade.Load() == 0 {
		t.Fatal("the owning host's Headers never ran: no credential was produced")
	}
	if srv.withTok.Load() == 0 {
		t.Errorf("the server saw %d authorized request(s), want the host's header on its requests", srv.withTok.Load())
	}
	if n := srv.noTok.Load(); n != 0 {
		t.Errorf("the server 401'd %d request(s): the header it got was not the one Headers produced", n)
	}

	// What the engine emitted, and no token in it.
	got, err := m.CallTool(context.Background(), "corp-wiki", "corp_wiki_search", map[string]any{"q": "vpn"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	tools, err := json.Marshal(m.GetTools())
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	seen, err := json.Marshal(notes)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	emitted := strings.Join([]string{got, string(tools), string(seen)}, "\n")
	for _, tok := range []string{staleToken, freshToken} {
		if strings.Contains(emitted, tok) {
			t.Errorf("the engine emitted a token (%s) for a server it does not talk to", tok)
		}
	}
	// And no notice: the server never refused, so nothing was owed.
	for _, n := range notes {
		if n.Method == mcpmgr.MethodMCPAuthNeeded {
			t.Error("mcp.auth-needed was published although the server never 401'd")
		}
	}
}

// Test401RunsReauthAndPublishesMCPAuthNeededNamingServerAndHost — the server
// refuses the credential the host has, and the 401 comes back through the
// seam. The owning host runs its Reauth (with the challenge), the engine
// publishes one mcp.auth-needed naming the server and the host, and the
// retried request gets through on what Reauth obtained. The notice is checked
// for both names and for the absence of a token: it is the line a desk
// renders, and it must not be able to carry the credential that fixes it.
func Test401RunsReauthAndPublishesMCPAuthNeededNamingServerAndHost(t *testing.T) {
	// Only the token Reauth obtains is accepted, so the first request must
	// fail and the retry must carry the new one.
	srv := newCorpServer(bearer(freshToken))
	defer srv.Close()

	var mu sync.Mutex
	var challenges []string
	reauthed := false
	auth := mcpmgr.MCPAuth{
		Headers: func(context.Context) (http.Header, error) {
			mu.Lock()
			tok := staleToken
			if reauthed {
				tok = freshToken
			}
			mu.Unlock()
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(_ context.Context, wwwAuthenticate string) error {
			mu.Lock()
			challenges = append(challenges, wwwAuthenticate)
			reauthed = true
			mu.Unlock()
			return nil
		},
	}

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(n mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, n)
		notesMu.Unlock()
	})

	startCorpRouted(t, m, auth, srv.URL)

	mu.Lock()
	gotChallenges := append([]string(nil), challenges...)
	mu.Unlock()
	if len(gotChallenges) == 0 {
		t.Fatal("the owning host's Reauth never ran: the 401 did not reach it")
	}
	if !strings.Contains(gotChallenges[0], "resource_metadata") {
		t.Errorf("Reauth got challenge %q, want the server's WWW-Authenticate", gotChallenges[0])
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	var needed []mcpmgr.Notification
	for _, n := range notes {
		if n.Method == mcpmgr.MethodMCPAuthNeeded {
			needed = append(needed, n)
		}
	}
	if len(needed) != 1 {
		t.Fatalf("mcp.auth-needed published %d time(s), want 1: %+v", len(needed), notes)
	}
	n := needed[0]
	if n.Params["server"] != "corp-wiki" {
		t.Errorf("the notice names server %v, want corp-wiki", n.Params["server"])
	}
	if n.Params["host"] != "laptop" {
		t.Errorf("the notice names host %v, want laptop", n.Params["host"])
	}
	if n.ServerID != "corp-wiki" {
		t.Errorf("the notice's ServerID = %q, want corp-wiki", n.ServerID)
	}
	params, err := json.Marshal(n.Params)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{staleToken, freshToken} {
		if strings.Contains(string(params), tok) {
			t.Errorf("the notice carries a token (%s)", tok)
		}
	}
	// The retry got through on what Reauth obtained.
	if srv.noTok.Load() == 0 || srv.withTok.Load() == 0 {
		t.Errorf("server saw %d refused and %d authorized request(s), want one of each",
			srv.noTok.Load(), srv.withTok.Load())
	}
}
