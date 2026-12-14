package mcpmgr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// relayFake is a Streamable HTTP MCP server for the relay: bearer auth that
// can expire, a scope a 403 challenge asks for, a GET stream, and tools
// that answer as JSON, as SSE with a server request in it, or not at all
// (a dropped connection, a 500).
type relayFake struct {
	mu        sync.Mutex
	cond      *sync.Cond
	tok       string // the bearer token accepted; "" accepts any
	scope     string // when set, tools/call needs X-Scope: scope (else 403 + challenge)
	attempts  map[string]int
	processed map[string]int
	headers   []http.Header
	gets      int
	deletes   int
	rejected  int // 401s and challenged 403s sent
	get405    bool
	notes     []string // notification methods the client sent
	cancelled []string // requestIds the client cancelled

	replies chan json.RawMessage // the client's answers to server requests
	push    chan string          // messages for the GET stream
}

func newRelayFake() *relayFake {
	f := &relayFake{attempts: map[string]int{}, processed: map[string]int{},
		replies: make(chan json.RawMessage, 4), push: make(chan string, 4)}
	f.cond = sync.NewCond(&f.mu)
	return f
}

const scopeChallenge = `Bearer error="insufficient_scope", scope="write", resource_metadata="https://mcp.example/.well-known/oauth-protected-resource"`

func (f *relayFake) waitFor(cond func() bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for !cond() {
		f.cond.Wait()
	}
}

func (f *relayFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			RequestID json.RawMessage `json:"requestId"`
			Arguments map[string]any  `json:"arguments"`
		} `json:"params"`
		Result json.RawMessage `json:"result"`
	}
	_ = json.Unmarshal(b, &msg)
	f.mu.Lock()
	f.headers = append(f.headers, r.Header.Clone())
	if r.Method == http.MethodPost {
		f.attempts[msg.Method]++
	}
	tok, scope := f.tok, f.scope
	f.cond.Broadcast()
	f.mu.Unlock()
	reject := func(status int, challenge string) {
		f.mu.Lock()
		f.rejected++
		f.cond.Broadcast()
		f.mu.Unlock()
		w.Header().Set("WWW-Authenticate", challenge)
		http.Error(w, "no", status)
	}
	if tok != "" && r.Header.Get("Authorization") != "Bearer "+tok {
		reject(http.StatusUnauthorized, fakeChallenge)
		return
	}
	switch r.Method {
	case http.MethodDelete:
		f.mu.Lock()
		f.deletes++
		f.cond.Broadcast()
		f.mu.Unlock()
		return
	case http.MethodGet:
		f.mu.Lock()
		f.gets++
		no := f.get405
		f.cond.Broadcast()
		f.mu.Unlock()
		if no {
			http.Error(w, "no GET stream", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case m := <-f.push:
				fmt.Fprintf(w, "data: %s\n\n", m)
				w.(http.Flusher).Flush()
			}
		}
	}
	if msg.Method == "tools/call" && scope != "" && r.Header.Get("X-Scope") != scope {
		reject(http.StatusForbidden, scopeChallenge)
		return
	}
	if len(msg.ID) == 0 || msg.Method == "" {
		f.mu.Lock()
		if msg.Method != "" {
			f.notes = append(f.notes, msg.Method)
		}
		if msg.Method == "notifications/cancelled" {
			f.cancelled = append(f.cancelled, string(msg.Params.RequestID))
		}
		f.cond.Broadcast()
		f.mu.Unlock()
		if msg.Method == "" { // a reply to one of our requests
			f.replies <- msg.Result
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	f.mu.Lock()
	f.processed[msg.Method]++
	f.cond.Broadcast()
	f.mu.Unlock()
	reply := func(result any) string {
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
		return string(out)
	}
	switch msg.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "s-1")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, reply(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}}))
	case "tools/list":
		// Pretty-printed: the relay must still emit one line.
		w.Header().Set("Content-Type", "application/json")
		out, _ := json.MarshalIndent(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"tools": []any{map[string]any{
			"name": "search", "inputSchema": map[string]any{"type": "object", "$defs": map[string]any{"q": map[string]any{"type": "string"}},
				"properties": map[string]any{"q": map[string]any{"$ref": "#/$defs/q"}}, "additionalProperties": false, "title": "Search"}}}}}, "", "  ")
		w.Write(out)
	case "tools/call":
		switch msg.Params.Name {
		case "drop":
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		case "fail":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "forbidden":
			http.Error(w, "not yours", http.StatusForbidden)
		case "ask":
			// A server request inside the call's stream: the call's
			// response waits for the client's answer.
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"data\":\"working\"}}\n\n")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"roots/list\"}\n\n")
			w.(http.Flusher).Flush()
			var ans json.RawMessage
			select {
			case ans = <-f.replies:
			case <-r.Context().Done():
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": string(ans)}}}))
		case "servercancel":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-2\",\"method\":\"sampling/createMessage\"}\n\n")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"srv-2\"}}\n\n")
			fmt.Fprintf(w, "data: %s\n\n", reply(map[string]any{"content": []any{}}))
		case "hold":
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": fmt.Sprint(msg.Params.Arguments)}}}))
		}
	}
}

// engine is the relay's far side: it writes lines and reads lines, as an
// MCP client on a stdio server would.
type engine struct {
	t     *testing.T
	rw    io.ReadWriteCloser
	lines chan map[string]json.RawMessage
}

func newEngine(t *testing.T, rw io.ReadWriteCloser) *engine {
	e := &engine{t: t, rw: rw, lines: make(chan map[string]json.RawMessage, 64)}
	go func() {
		br := bufio.NewReader(rw)
		for {
			l, err := br.ReadString('\n')
			if strings.TrimSpace(l) != "" {
				var m map[string]json.RawMessage
				if json.Unmarshal([]byte(l), &m) != nil {
					t.Errorf("the relay emitted a line that is not one message: %q", l)
				}
				if strings.Count(l, "\n") != 1 {
					t.Errorf("a message over several lines: %q", l)
				}
				e.lines <- m
			}
			if err != nil {
				close(e.lines)
				return
			}
		}
	}()
	return e
}

func (e *engine) send(v any) {
	e.t.Helper()
	b, _ := json.Marshal(v)
	if _, err := e.rw.Write(append(b, '\n')); err != nil {
		e.t.Fatalf("write: %v", err)
	}
}

func (e *engine) next() map[string]json.RawMessage {
	e.t.Helper()
	select {
	case m, ok := <-e.lines:
		if !ok {
			e.t.Fatal("the relay's stream ended")
		}
		return m
	case <-time.After(10 * time.Second):
		e.t.Fatal("no message from the relay")
	}
	return nil
}

// response reads until the response to id, returning it and what came
// before it.
func (e *engine) response(id string) (map[string]json.RawMessage, []map[string]json.RawMessage) {
	e.t.Helper()
	var before []map[string]json.RawMessage
	for {
		m := e.next()
		if _, isReq := m["method"]; !isReq && string(m["id"]) == id {
			return m, before
		}
		before = append(before, m)
	}
}

func (e *engine) initialize() {
	e.t.Helper()
	e.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}})
	if r, _ := e.response("1"); r["error"] != nil {
		e.t.Fatalf("initialize: %s", r["error"])
	}
	e.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

func (e *engine) call(id int, tool string) map[string]json.RawMessage {
	e.t.Helper()
	e.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{"q": "x"}}})
	r, _ := e.response(fmt.Sprint(id))
	return r
}

func relayOf(t *testing.T, f *relayFake, cfg HTTPRelayConfig) (*engine, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	cfg.URL = ts.URL
	rw, err := NewHTTPRelay(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rw.Close() })
	return newEngine(t, rw), ts
}

func bearer(tok *string, mu *sync.Mutex, calls *int) func(context.Context) (http.Header, error) {
	return func(context.Context) (http.Header, error) {
		mu.Lock()
		defer mu.Unlock()
		*calls++
		return http.Header{"Authorization": {"Bearer " + *tok}}, nil
	}
}

// The whole session as lines: initialize's session id rides every later
// request, the negotiated version too, the GET stream opens after
// initialized and delivers, a server request inside a call is answered
// through the relay, a pretty-printed reply arrives as one line with its
// schema verbatim, and Close ends the session with a DELETE.
func TestTheRelayCarriesAStreamableHTTPSessionAsLines(t *testing.T) {
	f := newRelayFake()
	e, _ := relayOf(t, f, HTTPRelayConfig{})
	e.initialize()
	f.waitFor(func() bool { return f.gets == 1 })
	f.push <- `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	if m := e.next(); string(m["method"]) != `"notifications/tools/list_changed"` {
		t.Fatalf("the GET stream's notification: %v", m)
	}

	e.send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	r, _ := e.response("2")
	if !strings.Contains(string(r["result"]), `"$defs":{"q":{"type":"string"}}`) || !strings.Contains(string(r["result"]), `"additionalProperties":false`) {
		t.Errorf("the schema was not carried verbatim: %s", r["result"])
	}

	e.send(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "ask"}})
	if m := e.next(); string(m["method"]) != `"notifications/message"` {
		t.Fatalf("the call's notification: %v", m)
	}
	req := e.next()
	if string(req["method"]) != `"roots/list"` || string(req["id"]) != `"srv-1"` {
		t.Fatalf("the server's request: %v", req)
	}
	e.send(map[string]any{"jsonrpc": "2.0", "id": "srv-1", "result": map[string]any{"roots": []any{}}})
	if r, _ := e.response("3"); !strings.Contains(string(r["result"]), "roots") {
		t.Errorf("the call did not see the answer: %s", r["result"])
	}

	f.mu.Lock()
	for i, h := range f.headers[1:] {
		if h.Get("Mcp-Session-Id") != "s-1" || h.Get("MCP-Protocol-Version") != "2025-06-18" {
			t.Errorf("request %d after initialize lacks the session: %v", i+1, h)
		}
	}
	f.mu.Unlock()
	e.rw.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deletes != 1 {
		t.Errorf("Close sent %d DELETEs", f.deletes)
	}
}

func TestTheRelayAsksTheHeadersHookForEveryRequest(t *testing.T) {
	f := newRelayFake()
	f.tok = "tok"
	tok, calls, mu := "tok", 0, &sync.Mutex{}
	e, _ := relayOf(t, f, HTTPRelayConfig{Headers: bearer(&tok, mu, &calls)})
	e.initialize()
	f.waitFor(func() bool { return f.gets == 1 })
	e.call(2, "echo")
	e.rw.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	// initialize, initialized, GET, tools/call, DELETE.
	if len(f.headers) != 5 || calls != 5 {
		t.Fatalf("%d requests, %d Headers calls", len(f.headers), calls)
	}
	for i, h := range f.headers {
		if h.Get("Authorization") != "Bearer tok" {
			t.Errorf("request %d went without the hook's header: %v", i, h)
		}
	}
}

// A 401 runs OnChallenge once and resends once with fresh headers; a
// second 401 is the error, not a third try.
func TestARelay401RunsOnChallengeOnceAndRetriesOnce(t *testing.T) {
	f := newRelayFake()
	f.tok = "new"
	tok, calls, mu := "old", 0, &sync.Mutex{}
	challenges := 0
	var gotWWW string
	e, _ := relayOf(t, f, HTTPRelayConfig{Headers: bearer(&tok, mu, &calls),
		OnChallenge: func(_ context.Context, ch Challenge) error {
			www := ch.WWWAuthenticate
			mu.Lock()
			defer mu.Unlock()
			challenges++
			gotWWW = www
			tok = "new"
			return nil
		}})
	e.initialize()
	if r := e.call(2, "echo"); r["error"] != nil {
		t.Fatalf("after the refresh: %s", r["error"])
	}
	f.waitFor(func() bool { return f.gets == 1 }) // the GET is in before the rotation
	f.mu.Lock()
	if f.attempts["initialize"] != 2 || f.processed["initialize"] != 1 {
		t.Errorf("initialize: %d attempts, %d processed", f.attempts["initialize"], f.processed["initialize"])
	}
	f.tok = "newer" // the refresh will not reach it
	f.mu.Unlock()
	r := e.call(3, "echo")
	if r["error"] == nil || !strings.Contains(string(r["error"]), "401") {
		t.Fatalf("a 401 after the retry: %v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if challenges != 2 || gotWWW != fakeChallenge {
		t.Errorf("challenges %d (one per rejected request), www %q", challenges, gotWWW)
	}
	if f.attempts["tools/call"] != 3 || f.processed["tools/call"] != 1 {
		t.Errorf("tools/call: %d attempts, %d processed: a request was tried more than twice", f.attempts["tools/call"], f.processed["tools/call"])
	}
}

// A 403 with a challenge (insufficient_scope) is retried after
// OnChallenge; a bare 403 is a refusal and is never resent.
func TestARelay403WithAChallengeRetriesAndABare403DoesNot(t *testing.T) {
	f := newRelayFake()
	f.scope = "write"
	var mu sync.Mutex
	scope, challenges := "read", 0
	var status int
	e, _ := relayOf(t, f, HTTPRelayConfig{
		Headers: func(context.Context) (http.Header, error) {
			mu.Lock()
			defer mu.Unlock()
			return http.Header{"X-Scope": {scope}}, nil
		},
		OnChallenge: func(_ context.Context, ch Challenge) error {
			st, www := ch.Status, ch.WWWAuthenticate
			mu.Lock()
			defer mu.Unlock()
			challenges++
			status = st
			if strings.Contains(www, "insufficient_scope") {
				scope = "write"
			}
			return nil
		}})
	e.initialize()
	if r := e.call(2, "echo"); r["error"] != nil {
		t.Fatalf("after the scope upgrade: %s", r["error"])
	}
	r := e.call(3, "forbidden")
	if r["error"] == nil || !strings.Contains(string(r["error"]), "403") {
		t.Fatalf("a bare 403: %v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if challenges != 1 || status != 403 {
		t.Errorf("challenges %d status %d", challenges, status)
	}
	if f.attempts["tools/call"] != 3 {
		t.Errorf("tools/call attempts %d: want 2 for the challenge, 1 for the bare 403", f.attempts["tools/call"])
	}
}

// Requests challenged together run ONE OnChallenge (it may be a person's
// passkey prompt), and each is retried with what it got.
func TestConcurrentRelayChallengesShareOneRefresh(t *testing.T) {
	const n = 4
	f := newRelayFake()
	tok, calls, mu := "tok", 0, &sync.Mutex{}
	release := make(chan struct{})
	challenges := 0
	e, _ := relayOf(t, f, HTTPRelayConfig{Headers: bearer(&tok, mu, &calls),
		OnChallenge: func(context.Context, Challenge) error {
			<-release
			mu.Lock()
			defer mu.Unlock()
			challenges++
			tok = "fresh"
			return nil
		}})
	e.initialize()
	f.waitFor(func() bool { return f.gets == 1 }) // the GET is in before the token expires
	f.mu.Lock()
	f.tok = "fresh"
	f.mu.Unlock()
	for i := range n {
		e.send(map[string]any{"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call", "params": map[string]any{"name": "echo"}})
	}
	f.waitFor(func() bool { return f.rejected == n })
	close(release)
	for range n {
		if m := e.next(); m["error"] != nil {
			t.Errorf("a call failed: %s", m["error"])
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if challenges != 1 {
		t.Errorf("%d refreshes for %d challenges at once", challenges, n)
	}
}

// Any answer other than an auth rejection is final: a 500 is the call's
// error, sent once.
func TestARelayNeverResendsANonAuthFailure(t *testing.T) {
	f := newRelayFake()
	challenges := 0
	e, _ := relayOf(t, f, HTTPRelayConfig{OnChallenge: func(context.Context, Challenge) error { challenges++; return nil }})
	e.initialize()
	if r := e.call(2, "fail"); r["error"] == nil || !strings.Contains(string(r["error"]), "500") {
		t.Fatalf("a 500: %v", r)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempts["tools/call"] != 1 || challenges != 0 {
		t.Errorf("a 500 was resent: %d attempts, %d challenges", f.attempts["tools/call"], challenges)
	}
}

// The server read the call and dropped the connection: it may have run, so
// it is never sent again.
func TestARelayNeverResendsAToolsCallWhoseConnectionDropped(t *testing.T) {
	f := newRelayFake()
	e, _ := relayOf(t, f, HTTPRelayConfig{Headers: func(context.Context) (http.Header, error) {
		// A hook that asks for net/http's replay is not obeyed.
		return http.Header{"Idempotency-Key": {"k"}}, nil
	}})
	e.initialize()
	if r := e.call(2, "drop"); r["error"] == nil {
		t.Fatalf("a dropped call answered: %v", r)
	}
	e.call(3, "echo") // the relay is still usable
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempts["tools/call"] != 2 {
		t.Errorf("tools/call reached the server %d times for 2 calls: the dropped one was resent", f.attempts["tools/call"])
	}
}

func TestARelayChallengeWithNoHookIsTheUnauthorizedError(t *testing.T) {
	f := newRelayFake()
	f.tok = "tok"
	e, _ := relayOf(t, f, HTTPRelayConfig{})
	e.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	r, _ := e.response("1")
	var er struct {
		Message string `json:"message"`
		Data    struct {
			Status int `json:"status"`
		} `json:"data"`
	}
	_ = json.Unmarshal(r["error"], &er)
	if er.Data.Status != 401 || !strings.Contains(er.Message, "refused the credentials") {
		t.Errorf("%s", r["error"])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempts["initialize"] != 1 {
		t.Errorf("retried with nothing new: %d", f.attempts["initialize"])
	}
}

// Cancellation crosses the relay both ways: the engine's notification
// reaches the server (and the relay stops waiting on the call); the
// server's reaches the engine.
func TestCancellationCrossesTheRelayBothWays(t *testing.T) {
	f := newRelayFake()
	e, _ := relayOf(t, f, HTTPRelayConfig{})
	e.initialize()
	e.send(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": "hold"}})
	f.waitFor(func() bool { return f.processed["tools/call"] == 1 })
	e.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": 7, "reason": "user"}})
	f.waitFor(func() bool { return len(f.cancelled) == 1 })
	if f.cancelled[0] != "7" {
		t.Errorf("cancelled %v", f.cancelled)
	}

	e.send(map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": map[string]any{"name": "servercancel"}})
	_, before := e.response("8")
	for _, m := range before {
		if string(m["id"]) == "7" {
			t.Errorf("the cancelled call was answered: %v", m)
		}
	}
	if len(before) != 2 || string(before[1]["method"]) != `"notifications/cancelled"` {
		t.Errorf("the server's cancel did not reach the engine: %v", before)
	}
}

// The shared HTTP client is unchanged: OnUnauthorized runs on a 401 only,
// never on a 403, challenge or not. The 403 retry is the relay's alone.
func TestTheHTTPClientDoesNotRefreshOnA403Challenge(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", scopeChallenge)
		http.Error(w, "scope", http.StatusForbidden)
	}))
	defer ts.Close()
	refreshes := 0
	err := NewManager().StartServer(context.Background(), MCPConfig{ID: "r", Name: "r", URL: ts.URL,
		OnUnauthorized: func(context.Context, string) error { refreshes++; return nil }})
	if err == nil || refreshes != 0 {
		t.Errorf("err %v, refreshes %d", err, refreshes)
	}
	var ue *UnauthorizedError
	if errors.As(err, &ue) {
		t.Errorf("a 403 became an UnauthorizedError on the shared path: %v", err)
	}
}

func TestMakingARelayDialsNothing(t *testing.T) {
	f := newRelayFake()
	ts := httptest.NewServer(f)
	defer ts.Close()
	hooks := 0
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: ts.URL, Headers: func(context.Context) (http.Header, error) { hooks++; return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	rw.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.headers) != 0 || hooks != 0 {
		t.Errorf("an unused relay sent %d requests, called Headers %d times", len(f.headers), hooks)
	}
	if _, err := rw.Write([]byte("{}\n")); err == nil {
		t.Error("a write after Close was taken")
	}
}
