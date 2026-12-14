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
	"errors"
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
//
// It RESOLVES its MCPAuth from the manager per request rather than holding a
// copy, which is how a real host meets the seam: the credential functions are
// registered under the host's name and looked up when a request needs them.
// Handing the hook to the host directly would let RegisterMCPAuth do nothing
// and every test here still pass.
type laptopHost struct {
	mgr  *mcpmgr.Manager
	name string
	url  string
	hc   *http.Client
}

func (h *laptopHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	h.url = cfg.URL
	return &laptopConn{host: h, server: cfg.Name}, nil
}

// auth is the hook registered for this host, resolved now.
func (h *laptopHost) auth() mcpmgr.MCPAuth {
	a, _ := h.mgr.MCPAuthFor(h.name)
	return a
}

type laptopConn struct {
	host   *laptopHost
	server string
}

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
	if hdr := c.host.auth().Headers; hdr != nil {
		h, err := hdr(ctx, c.server)
		if err != nil {
			return nil, err
		}
		for k, vs := range h {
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
// waits for discovery. The hook is registered under the host's name and the
// host resolves it from there — nothing is handed to the host directly, so a
// RegisterMCPAuth that stopped writing the map would fail every test here.
func startCorpRouted(t *testing.T, m *mcpmgr.Manager, auth mcpmgr.MCPAuth, url string) {
	t.Helper()
	m.RegisterMCPAuth("laptop", auth)
	startRouted(t, m, url)
}

// startRouted registers the owning host and starts the server, and registers NO
// MCPAuth for it: a 401 then has nobody to refresh for it.
func startRouted(t *testing.T, m *mcpmgr.Manager, url string) {
	t.Helper()
	startRoutedOn(t, m, "laptop", "corp-wiki", url)
}

// startRoutedOn is startRouted under a host's and a server's own name, for the
// tests that need more than one host or more than one server on a host. The
// gate is keyed by the host, so a test about keying has to be able to name it.
func startRoutedOn(t *testing.T, m *mcpmgr.Manager, host, id, url string) {
	t.Helper()
	m.RegisterHost(host, &laptopHost{mgr: m, name: host, hc: &http.Client{}})
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
		ID: id, Name: id, Host: host, URL: url,
	}); err != nil {
		t.Fatalf("StartServer %s: %v", id, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !m.ServerReady(id) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never became ready: %v", id, m.ServerReadyErr(id))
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
		Headers: func(context.Context, string) (http.Header, error) {
			headersMade.Add(1)
			h := http.Header{}
			h.Set("Authorization", "Bearer "+freshToken)
			return h, nil
		},
		Reauth: func(context.Context, string, mcpmgr.Challenge) error { return nil },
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
		Headers: func(context.Context, string) (http.Header, error) {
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
		Reauth: func(_ context.Context, _ string, ch mcpmgr.Challenge) error {
			wwwAuthenticate := ch.WWWAuthenticate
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

// TestConcurrent401sPublishOneNoticeAndRunReauthOnce — N tool calls in flight
// together on one credential that expires under them. The local HTTP path has
// always cost one refresh for N such requests (auth.go's gate: "N requests that
// fail together on one expired token cause one refresh, not N"); the
// host-routed path has to as well, because Reauth is the interactive one — a
// browser opening N times, and a desk rendering N identical lines, is the bug.
// Every call still gets its answer: the ones behind the episode retry on what
// it obtained.
func TestConcurrent401sPublishOneNoticeAndRunReauthOnce(t *testing.T) {
	const n = 16

	// Only the fresh token is accepted, so a request sent under the expired
	// one is refused with the challenge.
	srv := newCorpServer(bearer(freshToken))
	defer srv.Close()

	var mu sync.Mutex
	var challenges []string
	// The credential starts valid so the handshake and discovery go through;
	// the test expires it before the N calls, and Reauth restores it.
	var expired atomic.Bool
	auth := mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if expired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(_ context.Context, _ string, ch mcpmgr.Challenge) error {
			www := ch.WWWAuthenticate
			mu.Lock()
			challenges = append(challenges, www)
			mu.Unlock()
			// Set before returning: the generation moves after this, so a
			// request that 401'd under the old credential and reaches the gate
			// now sees the episode done and retries on this credential.
			expired.Store(false)
			return nil
		},
	}

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	startCorpRouted(t, m, auth, srv.URL)

	// Expire what the host is holding, then release N calls at once so they
	// are all in flight when the 401s come back.
	expired.Store(true)
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = m.CallTool(context.Background(), "corp-wiki",
				"corp_wiki_search", map[string]any{"q": "vpn"})
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range n {
		if errs[i] != nil {
			t.Errorf("call %d: %v", i, errs[i])
		}
	}

	mu.Lock()
	ran := len(challenges)
	mu.Unlock()
	if ran != 1 {
		t.Errorf("Reauth ran %d time(s), want 1: %d concurrent 401(s) must cost one refresh", ran, n)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	needed := 0
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			needed++
		}
	}
	if needed != 1 {
		t.Errorf("mcp.auth-needed published %d time(s), want 1 for %d concurrent 401(s)", needed, n)
	}
}

// TestASecond401IsTheErrorNotASecondNotice — the retry after Reauth is refused
// too: whatever the host obtained is not what the server accepts. The engine
// retries once and then hands the 401 back as it came, so the desk gets one
// line and one failure rather than a notice per attempt.
func TestASecond401IsTheErrorNotASecondNotice(t *testing.T) {
	srv := newCorpServer(bearer(freshToken))
	defer srv.Close()

	var mu sync.Mutex
	var challenges []string
	// The credential stays expired throughout: Reauth returns nil (it believes
	// the user logged in) but the server still refuses, so the retry 401s as
	// well. This is the case the one-retry rule exists for.
	var expired atomic.Bool
	auth := mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if expired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(_ context.Context, _ string, ch mcpmgr.Challenge) error {
			www := ch.WWWAuthenticate
			mu.Lock()
			challenges = append(challenges, www)
			mu.Unlock()
			return nil
		},
	}

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	startCorpRouted(t, m, auth, srv.URL)

	expired.Store(true)
	_, err := m.CallTool(context.Background(), "corp-wiki",
		"corp_wiki_search", map[string]any{"q": "vpn"})

	var uerr *mcpmgr.UnauthorizedError
	if !errors.As(err, &uerr) {
		t.Fatalf("CallTool returned %v, want the server's 401", err)
	}
	if !errors.Is(err, mcpmgr.ErrUnauthorized) {
		t.Errorf("errors.Is(err, ErrUnauthorized) = false for %v", err)
	}

	mu.Lock()
	ran := len(challenges)
	mu.Unlock()
	if ran != 1 {
		t.Errorf("Reauth ran %d time(s), want 1: the retry is not authenticated again", ran)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	needed := 0
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			needed++
		}
	}
	if needed != 1 {
		t.Errorf("mcp.auth-needed published %d time(s), want 1: a second 401 must not raise a second notice", needed)
	}
}

// TestNoMCPAuthRegisteredStillPublishesTheNoticeAndDoesNotRetry — the owning
// host has not registered its credential functions: not paired yet, or paired
// under another name. The desk still owes the user its line — "log in on your
// laptop" is useful with or without a hook wired up — so the notice goes out
// naming server and host, and the 401 is left to the caller: there is no Reauth
// to run, and no retry that could succeed.
func TestNoMCPAuthRegisteredStillPublishesTheNoticeAndDoesNotRetry(t *testing.T) {
	// Refuse everything once discovery is through, so the handshake succeeds
	// and the tool call is the one that meets the 401.
	var refuse atomic.Bool
	srv := newCorpServer(func(*http.Request) bool { return !refuse.Load() })
	defer srv.Close()

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	// No RegisterMCPAuth: the host is there, the credential functions are not.
	startRouted(t, m, srv.URL)

	refuse.Store(true)
	before := srv.noTok.Load()
	if _, err := m.CallTool(context.Background(), "corp-wiki", "corp_wiki_search", map[string]any{"q": "vpn"}); err == nil {
		t.Fatal("CallTool succeeded against a server that refused the request")
	} else if !errors.Is(err, mcpmgr.ErrUnauthorized) {
		t.Errorf("error %v does not match ErrUnauthorized: the 401 was left to the caller", err)
	}
	// No retry: the refused request was sent once, not sent again.
	if got := srv.noTok.Load() - before; got != 1 {
		t.Errorf("the server refused %d request(s) for one call, want 1: nothing re-sent a request no hook could fix", got)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	var needed []mcpmgr.Notification
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			needed = append(needed, nn)
		}
	}
	if len(needed) != 1 {
		t.Fatalf("mcp.auth-needed published %d time(s), want 1: %+v", len(needed), notes)
	}
	if needed[0].Params["server"] != "corp-wiki" || needed[0].Params["host"] != "laptop" {
		t.Errorf("the notice names %v/%v, want corp-wiki/laptop",
			needed[0].Params["server"], needed[0].Params["host"])
	}
}

// TestRegisterMCPAuthResolvesThroughTheRegistry — the registration API itself.
// A hook is identified by what its Reauth returns, so these assertions say
// which registration the registry hands back: the one under the name, the
// replacement after re-registering, and nothing for a name that never
// registered. The two proof tests depend on this — their host resolves its
// Headers through MCPAuthFor — and this is the test that names it.
func TestRegisterMCPAuthResolvesThroughTheRegistry(t *testing.T) {
	m := mcpmgr.NewManager()
	defer m.Close()

	if _, ok := m.MCPAuthFor("laptop"); ok {
		t.Error("MCPAuthFor found a hook for a host that never registered one")
	}

	refuse := func(why string) func(context.Context, string, mcpmgr.Challenge) error {
		return func(context.Context, string, mcpmgr.Challenge) error { return errors.New(why) }
	}
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{Reauth: refuse("first pairing")})
	a, ok := m.MCPAuthFor("laptop")
	if !ok {
		t.Fatal("MCPAuthFor found nothing for a host that registered a hook")
	}
	if err := a.Reauth(context.Background(), "corp-wiki", mcpmgr.Challenge{Status: 401, WWWAuthenticate: "challenge"}); err == nil || err.Error() != "first pairing" {
		t.Errorf("the resolved hook's Reauth returned %v, want the first registration's", err)
	}

	// Re-registering replaces, so a re-paired laptop takes over.
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{Reauth: refuse("second pairing")})
	a, ok = m.MCPAuthFor("laptop")
	if !ok {
		t.Fatal("MCPAuthFor found nothing after re-registering")
	}
	if err := a.Reauth(context.Background(), "corp-wiki", mcpmgr.Challenge{Status: 401, WWWAuthenticate: "challenge"}); err == nil || err.Error() != "second pairing" {
		t.Errorf("the resolved hook's Reauth returned %v, want the replacement's", err)
	}

	// Names are per host: one host's hook is not another's, and an unregistered
	// name has none.
	m.RegisterMCPAuth("desktop", mcpmgr.MCPAuth{Reauth: refuse("desktop")})
	if _, ok := m.MCPAuthFor("desktop"); !ok {
		t.Error("MCPAuthFor did not resolve the hook registered under desktop")
	}
	if _, ok := m.MCPAuthFor("tablet"); ok {
		t.Error("MCPAuthFor found a hook for a host that never registered one")
	}
}

// TestReentrantReauthDoesNotWaitOnItsOwnGate — a host whose Reauth calls home.
//
// The gate is one slot per owning host, held across Reauth. A hook that reaches
// back into the Manager for a server of the SAME host therefore asks for the
// slot its own episode is holding: taking it means waiting for a call that is
// waiting for this one to return, and nothing ends that but the ctx going done.
// The hook below calls for corp-notes — the same host, a different server — on
// the ctx it was handed, and with the episode carried in that ctx the nested
// call is recognised as a re-entry and left to fail on its own merits: the 401
// comes back as it came, and nothing waits.
//
// innerWait is the measured half. Without the guard the nested call sits on the
// slot until its own 3s deadline, so the wait assertion is the one that fails;
// the episode count and the notice count say the nested call also started
// nothing of its own.
func TestReentrantReauthDoesNotWaitOnItsOwnGate(t *testing.T) {
	var expired atomic.Bool
	srv := newCorpServer(func(r *http.Request) bool {
		return !expired.Load() && r.Header.Get("Authorization") == "Bearer "+freshToken
	})
	defer srv.Close()

	m := mcpmgr.NewManager()
	defer m.Close()

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	var (
		reauths   atomic.Int64
		innerMu   sync.Mutex
		innerErr  error
		innerWait time.Duration
	)
	// Registered before the servers start: discovery is a request too, and the
	// host resolves its hook from the manager per request.
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if expired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(ctx context.Context, _ string, _ mcpmgr.Challenge) error {
			reauths.Add(1)
			// Call home for a server of the same host, on the ctx handed over,
			// while the credential is still the stale one: the nested call must
			// meet the 401 and be left to it.
			innerCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			start := time.Now()
			_, err := m.CallTool(innerCtx, "corp-notes", "corp_wiki_search", map[string]any{"q": "vpn"})
			innerMu.Lock()
			innerErr, innerWait = err, time.Since(start)
			innerMu.Unlock()
			// Only now is the credential fixed, so the outer retry gets through.
			expired.Store(false)
			return nil
		},
	})

	// Both servers are behind ONE host's gate, which is the point: the nested
	// call is for a server of the same host, not a neighbour's.
	startRoutedOn(t, m, "laptop", "corp-wiki", srv.URL)
	startRoutedOn(t, m, "laptop", "corp-notes", srv.URL)

	expired.Store(true)
	out, err := m.CallTool(context.Background(), "corp-wiki", "corp_wiki_search", map[string]any{"q": "vpn"})
	if err != nil {
		t.Fatalf("the outer call failed although the host refreshed: %v", err)
	}
	if out == "" {
		t.Error("the outer call returned no result although the host refreshed")
	}

	if got := reauths.Load(); got != 1 {
		t.Errorf("Reauth ran %d time(s), want 1: the nested call started an episode of its own", got)
	}
	innerMu.Lock()
	waited, ierr := innerWait, innerErr
	innerMu.Unlock()
	if ierr == nil {
		t.Error("the nested call succeeded: it was not left to fail on its own merits")
	} else if !errors.Is(ierr, mcpmgr.ErrUnauthorized) {
		t.Errorf("the nested call failed with %v, want the 401 it was sent with", ierr)
	}
	if waited > time.Second {
		t.Errorf("the nested call waited %v on the slot its own episode holds", waited)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	var needed []mcpmgr.Notification
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			needed = append(needed, nn)
		}
	}
	if len(needed) != 1 {
		t.Errorf("mcp.auth-needed published %d time(s), want 1: a re-entry is not a second line to the desk: %+v",
			len(needed), notes)
	}
}

// TestOneRefreshGateIsKeyedPerOwningHost — the gate's key is the host, in both
// directions.
//
// Two servers of ONE owning host refuse at the same time: one host's slot means
// one refresh and one notice for both, and the call that waited behind it is
// retried on what the first refresh obtained rather than starting a second.
//
// The discriminating half is the third server, on ANOTHER host: it refuses while
// the first host's episode is still holding its slot — the laptop hook waits here
// for the desktop call to be served — and it is served anyway, by its own
// host's gate. A gate keyed per server, or one shared by all hosts, fails the
// laptop hook's wait: it would end on the timeout, and laptopGated says so.
func TestOneRefreshGateIsKeyedPerOwningHost(t *testing.T) {
	var laptopExpired, deskExpired atomic.Bool
	laptopSrv := newCorpServer(func(r *http.Request) bool {
		return !laptopExpired.Load() && r.Header.Get("Authorization") == "Bearer "+freshToken
	})
	defer laptopSrv.Close()
	deskSrv := newCorpServer(func(r *http.Request) bool {
		return !deskExpired.Load() && r.Header.Get("Authorization") == "Bearer "+freshToken
	})
	defer deskSrv.Close()

	m := mcpmgr.NewManager()
	defer m.Close()

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	var (
		laptopReauths atomic.Int64
		deskReauths   atomic.Int64
		laptopIn      = make(chan struct{})
		laptopOnce    sync.Once
		deskServed    = make(chan struct{})
		deskOnce      sync.Once
		laptopGated   atomic.Bool
	)
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if laptopExpired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(context.Context, string, mcpmgr.Challenge) error {
			laptopReauths.Add(1)
			// Say that this host's slot is now held, so the other host's call is
			// made while it is: the premise of the test is that ordering, not a
			// race the scheduler happens to grant.
			laptopOnce.Do(func() { close(laptopIn) })
			// Hold this host's slot until the other host's 401 has been served.
			// It can only be served by a gate of its own.
			select {
			case <-deskServed:
			case <-time.After(3 * time.Second):
				laptopGated.Store(true)
			}
			laptopExpired.Store(false)
			return nil
		},
	})
	m.RegisterMCPAuth("desktop", mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if deskExpired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(context.Context, string, mcpmgr.Challenge) error {
			deskReauths.Add(1)
			deskOnce.Do(func() { close(deskServed) })
			deskExpired.Store(false)
			return nil
		},
	})

	// Two servers on one host, one URL each is enough — the gate is keyed by
	// host, so what the two share is the slot, and what the third shares with
	// them is nothing at all.
	startRoutedOn(t, m, "laptop", "corp-wiki", laptopSrv.URL)
	startRoutedOn(t, m, "laptop", "corp-notes", laptopSrv.URL)
	startRoutedOn(t, m, "desktop", "desk-notes", deskSrv.URL)

	laptopExpired.Store(true)
	deskExpired.Store(true)

	var wg sync.WaitGroup
	var laptopErr [2]error
	for i, id := range []string{"corp-wiki", "corp-notes"} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			_, laptopErr[i] = m.CallTool(context.Background(), id, "corp_wiki_search", map[string]any{"q": "vpn"})
		}(i, id)
	}
	// The third server's 401, made only once the laptop episode is holding its
	// slot: waiting on the laptop hook's entry is what puts the two 401s in the
	// order the test is about, instead of leaving it to the scheduler.
	select {
	case <-laptopIn:
	case <-time.After(10 * time.Second):
		t.Fatal("the laptop episode never started: there is no held slot for the desktop 401 to be gated against")
	}
	_, deskErr := m.CallTool(context.Background(), "desk-notes", "corp_wiki_search", map[string]any{"q": "vpn"})
	wg.Wait()

	if laptopGated.Load() {
		t.Error("the laptop hook waited for the other host's 401 and timed out: the desktop call was gated by it")
	}
	for i, id := range []string{"corp-wiki", "corp-notes"} {
		if laptopErr[i] != nil {
			t.Errorf("%s failed although its host refreshed: %v", id, laptopErr[i])
		}
	}
	if deskErr != nil {
		t.Errorf("desk-notes failed although its own host refreshed: %v", deskErr)
	}
	if got := laptopReauths.Load(); got != 1 {
		t.Errorf("the laptop's Reauth ran %d time(s), want 1: one host, one refresh for both of its servers", got)
	}
	if got := deskReauths.Load(); got != 1 {
		t.Errorf("the desktop's Reauth ran %d time(s), want 1: the other host's gate is its own", got)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	byHost := map[string]int{}
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			host, _ := nn.Params["host"].(string)
			byHost[host]++
		}
	}
	if byHost["laptop"] != 1 || byHost["desktop"] != 1 {
		t.Errorf("mcp.auth-needed per host is %v, want laptop=1 desktop=1: %+v", byHost, notes)
	}
}

// TestReauthCallingHomeForAnotherHostIsNotTreatedAsAReEntry — the marker is per
// HOST, not per goroutine, and this is the case that says so.
//
// A laptop episode is in flight, holding the laptop's slot, and the laptop's
// Reauth calls home for a server of ANOTHER host on the ctx it was handed. That
// ctx names the laptop, so the nested call is an ordinary caller of the desktop:
// it takes the desktop's own gate, publishes the desktop's notice, runs the
// desktop's hook and is retried on what that obtained. It succeeds, from inside
// an episode belonging to a different host, and it does not wait on the laptop's
// slot — which is held for the whole of it.
//
// A guard that asked only whether the ctx names ANY episode — the marker keyed
// per goroutine rather than per host — fails here three ways at once: the nested
// call comes back with the 401 it was sent with instead of a result, the
// desktop's hook never runs, and the desk hears nothing about the desktop.
func TestReauthCallingHomeForAnotherHostIsNotTreatedAsAReEntry(t *testing.T) {
	var laptopExpired, deskExpired atomic.Bool
	laptopSrv := newCorpServer(func(r *http.Request) bool {
		return !laptopExpired.Load() && r.Header.Get("Authorization") == "Bearer "+freshToken
	})
	defer laptopSrv.Close()
	deskSrv := newCorpServer(func(r *http.Request) bool {
		return !deskExpired.Load() && r.Header.Get("Authorization") == "Bearer "+freshToken
	})
	defer deskSrv.Close()

	m := mcpmgr.NewManager()
	defer m.Close()

	var notesMu sync.Mutex
	var notes []mcpmgr.Notification
	m.SetNotificationHandler(func(nn mcpmgr.Notification) {
		notesMu.Lock()
		notes = append(notes, nn)
		notesMu.Unlock()
	})

	headersFor := func(expired *atomic.Bool) func(context.Context, string) (http.Header, error) {
		return func(context.Context, string) (http.Header, error) {
			tok := freshToken
			if expired.Load() {
				tok = staleToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		}
	}

	var (
		laptopReauths atomic.Int64
		deskReauths   atomic.Int64
		innerMu       sync.Mutex
		innerErr      error
		innerWait     time.Duration
	)
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{
		Headers: headersFor(&laptopExpired),
		Reauth: func(ctx context.Context, _ string, _ mcpmgr.Challenge) error {
			laptopReauths.Add(1)
			// Home for a server of another host, on the ctx handed over: the
			// credential it needs is fixed by THAT host, not by this episode.
			innerCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			start := time.Now()
			_, err := m.CallTool(innerCtx, "desk-notes", "corp_wiki_search", map[string]any{"q": "vpn"})
			innerMu.Lock()
			innerErr, innerWait = err, time.Since(start)
			innerMu.Unlock()
			// Only now is this host's own credential fixed, so the outer retry
			// gets through.
			laptopExpired.Store(false)
			return nil
		},
	})
	m.RegisterMCPAuth("desktop", mcpmgr.MCPAuth{
		Headers: headersFor(&deskExpired),
		Reauth: func(context.Context, string, mcpmgr.Challenge) error {
			deskReauths.Add(1)
			deskExpired.Store(false)
			return nil
		},
	})

	startRoutedOn(t, m, "laptop", "corp-wiki", laptopSrv.URL)
	startRoutedOn(t, m, "desktop", "desk-notes", deskSrv.URL)

	laptopExpired.Store(true)
	deskExpired.Store(true)

	out, err := m.CallTool(context.Background(), "corp-wiki", "corp_wiki_search", map[string]any{"q": "vpn"})
	if err != nil {
		t.Fatalf("the outer call failed although its host refreshed: %v", err)
	}
	if out == "" {
		t.Error("the outer call returned no result although its host refreshed")
	}

	innerMu.Lock()
	waited, ierr := innerWait, innerErr
	innerMu.Unlock()
	if ierr != nil {
		t.Errorf("the nested call for the other host failed with %v: it was left to the episode of a host it does not belong to", ierr)
	}
	if waited > time.Second {
		t.Errorf("the nested call waited %v on the laptop's slot, which belongs to no episode of its own", waited)
	}
	if got := deskReauths.Load(); got != 1 {
		t.Errorf("the other host's Reauth ran %d time(s), want 1: it is the host that owns the refused server", got)
	}
	if got := laptopReauths.Load(); got != 1 {
		t.Errorf("the laptop's Reauth ran %d time(s), want 1", got)
	}

	notesMu.Lock()
	defer notesMu.Unlock()
	byHost := map[string]int{}
	for _, nn := range notes {
		if nn.Method == mcpmgr.MethodMCPAuthNeeded {
			host, _ := nn.Params["host"].(string)
			byHost[host]++
		}
	}
	if byHost["laptop"] != 1 || byHost["desktop"] != 1 {
		t.Errorf("mcp.auth-needed per host is %v, want laptop=1 desktop=1: %+v", byHost, notes)
	}
}
