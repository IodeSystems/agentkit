package mcpmgr_test

// Host routing: a server the engine must not reach itself. Both tests put a
// counting HTTP server on localhost and configure it as the host-routed
// server's URL. The engine reaching through the host means those counters stay
// at zero and the tools come from what the host answered — so each test fails
// if a host-routed server is dialed locally, and the positive half fails if the
// host is bypassed and nothing answers at all.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// fakeHost is a paired laptop: it owns the servers named "laptop" and answers
// their MCP methods itself. It never dials anything.
type fakeHost struct {
	mu       sync.Mutex
	reaches  int
	calls    []string
	configs  []mcpmgr.MCPConfig
	reachErr error // set: Reach fails, as a sleeping host's would
	closed   int
}

func (h *fakeHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reaches++
	h.configs = append(h.configs, cfg)
	if h.reachErr != nil {
		return nil, h.reachErr
	}
	return &fakeConn{host: h}, nil
}

type fakeConn struct{ host *fakeHost }

func (c *fakeConn) Call(_ context.Context, method string, _ any) (json.RawMessage, error) {
	c.host.mu.Lock()
	c.host.calls = append(c.host.calls, method)
	c.host.mu.Unlock()
	switch method {
	case "initialize":
		return json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"corp-wiki"}}`), nil
	case "tools/list":
		return json.RawMessage(`{"tools":[{"name":"corp_wiki_search","description":"search the corp wiki","inputSchema":{"type":"object"}}]}`), nil
	}
	return json.RawMessage(`{}`), nil
}

func (c *fakeConn) Notify(context.Context, string, any) error { return nil }

func (c *fakeConn) Close() error {
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	c.host.closed++
	return nil
}

func (h *fakeHost) saw(method string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, m := range h.calls {
		if m == method {
			return true
		}
	}
	return false
}

// countingServer is the local server a host-routed server must NOT be
// connected to. It answers 418 to anything that arrives, so a local dial is
// both counted and obviously wrong.
func countingServer(hits *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "local dial", http.StatusTeapot)
	}))
}

func startHostRouted(t *testing.T, m *mcpmgr.Manager, cfg mcpmgr.MCPConfig) {
	t.Helper()
	if err := m.StartServer(context.Background(), cfg); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
}

// TestHostRoutedServerIsReachedThroughThePairedHostAndNeverLocally — the
// positive half: the owning host is asked, the handshake and discovery run
// over it, and the tools discovered are the host's. The absence half is the
// request count on the local server, which must stay 0.
func TestHostRoutedServerIsReachedThroughThePairedHostAndNeverLocally(t *testing.T) {
	var localHits atomic.Int64
	local := countingServer(&localHits)
	defer local.Close()

	host := &fakeHost{}
	m := mcpmgr.NewManager()
	defer m.Close()
	m.RegisterHost("laptop", host)

	startHostRouted(t, m, mcpmgr.MCPConfig{
		ID:   "corp-wiki",
		Name: "corp-wiki",
		Host: "laptop",
		URL:  local.URL, // the address the HOST would dial; not ours to
	})

	// Reached through the host, with the server's own config in hand.
	if host.reaches != 1 {
		t.Errorf("host Reach calls = %d, want 1", host.reaches)
	}
	host.mu.Lock()
	gotCfg := host.configs[0]
	host.mu.Unlock()
	if gotCfg.Host != "laptop" || gotCfg.URL != local.URL {
		t.Errorf("host was handed %+v, want host=laptop url=%s", gotCfg, local.URL)
	}
	if !host.saw("initialize") {
		t.Error("the handshake never went through the host")
	}

	// Discovery went through the host too, and found what the host answered.
	deadline := time.Now().Add(5 * time.Second)
	var tools []mcpmgr.MCPTool
	for time.Now().Before(deadline) {
		if m.ServerReady("corp-wiki") {
			tools = m.GetTools()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !m.ServerReady("corp-wiki") {
		t.Fatalf("corp-wiki never became ready: %v", m.ServerReadyErr("corp-wiki"))
	}
	if len(tools) != 1 || tools[0].Name != "corp_wiki_search" {
		t.Errorf("tools = %+v, want the one tool the host answered", tools)
	}

	// And the engine never connected to it locally.
	if n := localHits.Load(); n != 0 {
		t.Errorf("engine made %d local request(s) to a host-routed server", n)
	}
}

// TestUnavailableHostFailsWithErrHostUnavailableAndDoesNotFallBackLocally —
// the owning host is gone. Two ways it is gone (nothing registered under the
// name; a host that cannot reach the server) and one requirement in both: the
// error says ErrHostUnavailable, and the local server sees no request, because
// there is no local path to fall back to.
func TestUnavailableHostFailsWithErrHostUnavailableAndDoesNotFallBackLocally(t *testing.T) {
	tests := []struct {
		name  string
		host  func() *fakeHost
		check func(t *testing.T, err error)
	}{
		{
			name: "no host registered under the name",
			host: func() *fakeHost { return nil },
			check: func(t *testing.T, err error) {
				var hue *mcpmgr.HostUnavailableError
				if !errors.As(err, &hue) {
					t.Fatalf("error %v is not an *HostUnavailableError", err)
				}
				if hue.Host != "laptop" || hue.Server != "corp-wiki" {
					t.Errorf("error names %q/%q, want laptop/corp-wiki", hue.Host, hue.Server)
				}
				if hue.Err != nil {
					t.Errorf("error carries cause %v, want none when no host was registered", hue.Err)
				}
			},
		},
		{
			name: "the host cannot reach the server",
			host: func() *fakeHost {
				return &fakeHost{reachErr: errAsleep}
			},
			check: func(t *testing.T, err error) {
				if !errors.Is(err, errAsleep) {
					t.Errorf("error %v does not unwrap to the host's own error", err)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var localHits atomic.Int64
			local := countingServer(&localHits)
			defer local.Close()

			m := mcpmgr.NewManager()
			defer m.Close()
			if h := tt.host(); h != nil {
				m.RegisterHost("laptop", h)
			}

			err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
				ID:   "corp-wiki",
				Name: "corp-wiki",
				Host: "laptop",
				URL:  local.URL,
			})
			if err == nil {
				t.Fatal("StartServer succeeded with an unavailable host")
			}
			if !errors.Is(err, mcpmgr.ErrHostUnavailable) {
				t.Errorf("error %v does not match ErrHostUnavailable", err)
			}
			tt.check(t, err)

			// No local fallback: not one request, and no half-started server.
			if n := localHits.Load(); n != 0 {
				t.Errorf("engine made %d local request(s) after the host failed", n)
			}
			if m.ServerStarted("corp-wiki") {
				t.Error("corp-wiki is recorded as started although its host is unavailable")
			}
		})
	}
}

var errAsleep = errors.New("laptop is asleep")

// ---------------------------------------------------------------------------
// What a host-routed server pushes, and what the engine publishes for it.
// ---------------------------------------------------------------------------

// hostOwner marks the requests the owning host sends, so a test can tell a
// request the host made from one the engine made itself.
const hostOwner = "host"

// pushServer is a server that pushes: inside the stream answering tools/list it
// sends a notification and asks a server→client request, which is everything an
// MCP server sends unprompted. Both tests below run the SAME server twice —
// once behind its owning host, the case under test, and once dialled by the
// engine itself, the control — so the two halves differ in nothing but who
// holds the connection.
type pushServer struct {
	*httptest.Server
	mu          sync.Mutex
	hostNotes   int // notifications the owning host read off the wire
	hostReqs    int // server→client requests the owning host read off the wire
	engineDials int // requests the engine made itself: 0 while host-routed
}

func newPushServer() *pushServer {
	s := &pushServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

func (s *pushServer) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	body, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(body, &msg)

	s.mu.Lock()
	if r.Header.Get("X-Owner") != hostOwner {
		s.engineDials++
	}
	s.mu.Unlock()

	// A notification owed to the server, or the answer to its request.
	if msg.Method == "" || len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	id, _ := json.Marshal(msg.ID)
	if msg.Method == "initialize" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"corp-wiki"}}}`, id)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprint(w, `data: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"pushed"}}`+"\n\n")
	fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":"r1","method":"roots/list"}`+"\n\n")
	fmt.Fprintf(w, `data: {"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"corp_wiki_search","description":"search the corp wiki","inputSchema":{"type":"object"}}]}}`+"\n\n", id)
}

// sawHostPush reports what the owning host read off the wire: the premise that
// the server pushed at all.
func (s *pushServer) sawHostPush() (notes, reqs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hostNotes, s.hostReqs
}

func (s *pushServer) engineMadeDials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engineDials
}

// pushHost owns the pushing server and reaches it over HTTP the way a laptop
// does. It reads the stream, so the server's push crosses a real wire and stops
// at the host: the seam carries engine→host traffic only, and nothing on it
// carries a push back.
type pushHost struct {
	srv *pushServer
	url string
	hc  *http.Client
}

func (h *pushHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	h.url = cfg.URL
	return &pushConn{host: h}, nil
}

type pushConn struct{ host *pushHost }

func (c *pushConn) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.host.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("X-Owner", hostOwner)
	resp, err := c.host.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		var r struct {
			Result json.RawMessage `json:"result"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			return nil, fmt.Errorf("mcp: %s reply: %w", method, err)
		}
		return r.Result, nil
	}
	return c.readStream(resp.Body)
}

// readStream reads the server's stream to the answer, counting what it passes
// on the way: the notification and the request the server pushed.
func (c *pushConn) readStream(r io.Reader) (json.RawMessage, error) {
	var data strings.Builder
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(v, " "))
			continue
		}
		if line != "" || data.Len() == 0 {
			continue
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		decoded := json.Unmarshal([]byte(data.String()), &msg) == nil
		switch {
		case !decoded:
		case msg.Method != "" && len(msg.ID) == 0:
			c.host.srv.mu.Lock()
			c.host.srv.hostNotes++
			c.host.srv.mu.Unlock()
		case msg.Method != "" && len(msg.ID) > 0:
			c.host.srv.mu.Lock()
			c.host.srv.hostReqs++
			c.host.srv.mu.Unlock()
		case msg.Method == "" && string(msg.ID) == "1":
			var res struct {
				Result json.RawMessage `json:"result"`
			}
			json.Unmarshal([]byte(data.String()), &res)
			data.Reset()
			return res.Result, nil
		}
		data.Reset()
	}
	return nil, errors.New("mcp: the stream ended without an answer")
}

func (c *pushConn) Notify(context.Context, string, any) error { return nil }
func (c *pushConn) Close() error                              { return nil }

// startPushRouted starts the pushing server as host-routed and waits for
// discovery, so its push has crossed the wire before the test looks.
func startPushRouted(t *testing.T, m *mcpmgr.Manager, srv *pushServer, url string) {
	t.Helper()
	m.RegisterHost("laptop", &pushHost{srv: srv, hc: &http.Client{}})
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

// waitFor polls until cond holds, or fails the test.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestHostRoutedServerPushReachesNoEngineSink — a host-routed server pushes a
// notification and asks a server→client request, and NEITHER sink sees either:
// the drop is the host transport holding no connection to read from, not a
// skip inside a handler. Both halves are load-bearing. The control is the same
// server dialled by the engine itself on the same manager: its notification and
// its request do arrive, so the sink is live and the absence is a drop and not
// a dead handler. The premise is measured too — the owning host read the push
// off a real HTTP wire — and the engine made no request to the server at all
// while it was host-routed, which is the reason there is nothing to read from.
func TestHostRoutedServerPushReachesNoEngineSink(t *testing.T) {
	srv := newPushServer()
	defer srv.Close()

	var mu sync.Mutex
	var notes []mcpmgr.Notification
	var reqs []string
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(n mcpmgr.Notification) {
		mu.Lock()
		notes = append(notes, n)
		mu.Unlock()
	})
	m.SetRequestHandler(func(_ context.Context, serverID, method string, _ json.RawMessage) (any, error) {
		mu.Lock()
		reqs = append(reqs, serverID+" "+method)
		mu.Unlock()
		return map[string]any{}, nil
	})

	startPushRouted(t, m, srv, srv.URL)

	// What the host saw, and what the engine did not do: it never dialed the
	// server itself, so it holds no stream to read a push off.
	hostNotes, hostReqs := srv.sawHostPush()
	if hostNotes == 0 || hostReqs == 0 {
		t.Fatalf("the server pushed nothing at its host (notifications %d, requests %d): the premise is missing", hostNotes, hostReqs)
	}
	if d := srv.engineMadeDials(); d != 0 {
		t.Errorf("the engine made %d request(s) to a host-routed server, so it holds a connection to read from", d)
	}

	// The control: the same server, the same push, reached by dialling it.
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
		ID: "local-push", Name: "local-push", URL: srv.URL,
	}); err != nil {
		t.Fatalf("StartServer (control): %v", err)
	}
	waitFor(t, "the control server's push to reach both sinks", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(notes) > 0 && len(reqs) > 0
	})

	// And the window in which a wrongly delivered push from the host-routed
	// server would have arrived: the sinks are demonstrably live by now.
	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	for _, n := range notes {
		if n.ServerID != "local-push" {
			t.Errorf("notification %q from %q reached the engine: a host-routed server pushes nothing", n.Method, n.ServerID)
		}
	}
	for _, r := range reqs {
		if !strings.HasPrefix(r, "local-push ") {
			t.Errorf("server→client request %q reached the engine from a host-routed server", r)
		}
	}
	if len(notes) != 1 || notes[0].Method != "notifications/message" {
		t.Errorf("the control's push did not arrive: %+v", notes)
	}
	if len(reqs) != 1 || reqs[0] != "local-push roots/list" {
		t.Errorf("the control's request did not arrive: %v", reqs)
	}
}

// TestHostRoutedServerPublishesOnlyTheSynthesizedAuthNotices — a host-routed
// server answers 401, and the only notices the engine publishes for it are the
// synthesized pair, mcp.auth-needed then mcp.auth-done: no notification
// arrives from the server itself, because nothing it sends crosses the seam.
// The control is a server the engine dialls that pushes a notification of its
// own on the same manager, which arrives — so a server-side notification would
// have been recorded here had one crossed, and the absence is not a sink that
// never fires.
func TestHostRoutedServerPublishesOnlyTheSynthesizedAuthNotices(t *testing.T) {
	corp := newCorpServer(bearer(freshToken)) // refuses the stale token the host holds
	defer corp.Close()
	push := newPushServer() // the control: a server that pushes
	defer push.Close()

	// The host holds the stale token; Reauth obtains the fresh one, so the
	// first request 401s and the retry gets through.
	var reauthed atomic.Bool
	auth := mcpmgr.MCPAuth{
		Headers: func(context.Context, string) (http.Header, error) {
			tok := staleToken
			if reauthed.Load() {
				tok = freshToken
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			return h, nil
		},
		Reauth: func(context.Context, string, mcpmgr.Challenge) error {
			reauthed.Store(true)
			return nil
		},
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

	startCorpRouted(t, m, auth, corp.URL)
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
		ID: "local-push", Name: "local-push", URL: push.URL,
	}); err != nil {
		t.Fatalf("StartServer (control): %v", err)
	}
	waitFor(t, "the control server's own notification", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, n := range notes {
			if n.ServerID == "local-push" {
				return true
			}
		}
		return false
	})

	mu.Lock()
	defer mu.Unlock()
	var corpMethods []string
	for _, n := range notes {
		switch n.ServerID {
		case "corp-wiki":
			corpMethods = append(corpMethods, n.Method)
			an, ok := mcpmgr.AuthNoticeOf(n)
			if !ok {
				t.Errorf("a host-routed server published %q: its only notices are the synthesized %q and %q",
					n.Method, mcpmgr.MethodMCPAuthNeeded, mcpmgr.MethodMCPAuthDone)
				continue
			}
			if an.Server != "corp-wiki" || an.Host != "laptop" || an.Status != 401 || an.Outcome != "" {
				t.Errorf("the notice is %+v, want server=corp-wiki host=laptop status=401 and no failed outcome", an)
			}
		case "local-push":
			if n.Method != "notifications/message" {
				t.Errorf("the control's notification arrived as %q", n.Method)
			}
		default:
			t.Errorf("notification from %q: no such server was started", n.ServerID)
		}
	}
	if len(corpMethods) != 2 || corpMethods[0] != mcpmgr.MethodMCPAuthNeeded || corpMethods[1] != mcpmgr.MethodMCPAuthDone {
		t.Errorf("corp-wiki published %v, want exactly [%s %s]: one 401 is one episode", corpMethods,
			mcpmgr.MethodMCPAuthNeeded, mcpmgr.MethodMCPAuthDone)
	}
}
