package isolation

// Design §13: an "http" MCP server the root box holds is reached, and
// authenticated, by the host agent; the client gets messages only. The fake
// server below is reachable only through the relay (no client is ever given
// its URL) and counts every connection, request and Reauth, so "never
// dialed" and "never resent" are counts, not hopes.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// corpMCP is the corporate MCP server: Bearer auth, a session, and tools
// that echo, fail, drop the connection after reading the call, or hold it.
type corpMCP struct {
	mu        sync.Mutex
	cond      *sync.Cond
	tok       string
	dials     int
	attempts  map[string]int // POSTs that reached the handler, by JSON-RPC method
	processed map[string]int // the ones it ran
	headers   []http.Header
	deletes   int
	rejected  int
	gets      int
	paths     []string // every request's path, as the server read it
}

const corpChallenge = `Bearer resource_metadata="https://corp.example/.well-known/oauth-protected-resource", scope="mcp"`

func newCorpMCP(t *testing.T, tok string) (*corpMCP, *httptest.Server) {
	f := &corpMCP{tok: tok, attempts: map[string]int{}, processed: map[string]int{}}
	f.cond = sync.NewCond(&f.mu)
	ts := httptest.NewUnstartedServer(f)
	ts.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			f.mu.Lock()
			f.dials++
			f.mu.Unlock()
		}
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return f, ts
}

func (f *corpMCP) wait(cond func() bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for !cond() {
		f.cond.Wait()
	}
}

func (f *corpMCP) setToken(tok string) { f.mu.Lock(); f.tok = tok; f.mu.Unlock() }

func (f *corpMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.Unmarshal(b, &msg)
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.headers = append(f.headers, r.Header.Clone())
	if r.Method == http.MethodPost {
		f.attempts[msg.Method]++
	}
	ok := r.Header.Get("Authorization") == "Bearer "+f.tok
	if !ok {
		f.rejected++
	}
	f.cond.Broadcast()
	f.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", corpChallenge)
		http.Error(w, "who are you", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodDelete:
		f.mu.Lock()
		f.deletes++
		f.cond.Broadcast()
		f.mu.Unlock()
		return
	case r.Method == http.MethodGet:
		f.mu.Lock()
		f.gets++
		f.cond.Broadcast()
		f.mu.Unlock()
		http.Error(w, "no GET stream", http.StatusMethodNotAllowed)
		return
	case len(msg.ID) == 0:
		w.WriteHeader(http.StatusAccepted)
		return
	}
	f.mu.Lock()
	f.processed[msg.Method]++
	f.cond.Broadcast()
	f.mu.Unlock()
	reply := func(result any) {
		w.Header().Set("Content-Type", "application/json")
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
		w.Write(out)
	}
	switch msg.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "corp-1")
		reply(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}})
	case "tools/call":
		switch msg.Params.Name {
		case "fail":
			http.Error(w, "the database is down", http.StatusInternalServerError)
		case "drop":
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				c.Close()
			}
		case "hold":
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}})
		}
	default:
		reply(map[string]any{})
	}
}

// corpAuth is the laptop's credentials: a token the passkey refreshes.
type corpAuth struct {
	mu      sync.Mutex
	tok     string
	next    string // what Reauth installs
	headers int
	reauths int
	last    mcpmgr.Challenge
	block   chan struct{} // non-nil: Reauth waits for it
}

// mcp is a as the host's MCPAuth.
func (a *corpAuth) mcp() mcpmgr.MCPAuth { return mcpmgr.MCPAuth{Headers: a.Headers, Reauth: a.Reauth} }

func (a *corpAuth) Headers(_ context.Context, server string) (http.Header, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.headers++
	return http.Header{"Authorization": {"Bearer " + a.tok}}, nil
}

func (a *corpAuth) Reauth(ctx context.Context, server string, ch mcpmgr.Challenge) error {
	a.mu.Lock()
	a.reauths++
	a.last = ch
	block := a.block
	a.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	a.mu.Lock()
	a.tok = a.next
	a.mu.Unlock()
	return nil
}

func (a *corpAuth) counts() (headers, reauths int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.headers, a.reauths
}

// mcpLink serves a LocalHost on socket pairs (no path: macOS caps them) as
// the owner's link, records every byte each way, and can drop the link and
// stop answering dials (the laptop closed its lid).
type mcpLink struct {
	h           *LocalHost
	unreachable atomic.Bool

	mu       sync.Mutex
	peers    []*Peer
	sent     bytes.Buffer // client → host
	received bytes.Buffer // host → client
}

func (l *mcpLink) dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if l.unreachable.Load() {
		return nil, errors.New("no route to the laptop")
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	conn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "link")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			panic(err)
		}
		return c
	}
	host, client := conn(fds[0]), conn(fds[1])
	p := ServeHost(host, Identity{ID: "unix:owner", Owner: true, Kind: UnixPeer}, l.h, ServeHostConfig{})
	l.mu.Lock()
	l.peers = append(l.peers, p)
	l.mu.Unlock()
	return &tapConn{Conn: client, l: l}, nil
}

func (l *mcpLink) drop() {
	l.mu.Lock()
	ps := l.peers
	l.peers = nil
	l.mu.Unlock()
	for _, p := range ps {
		p.Close()
	}
}

type tapConn struct {
	net.Conn
	l *mcpLink
}

func (c *tapConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.l.mu.Lock()
	c.l.received.Write(b[:n])
	c.l.mu.Unlock()
	return n, err
}

func (c *tapConn) Write(b []byte) (int, error) {
	c.l.mu.Lock()
	c.l.sent.Write(b)
	c.l.mu.Unlock()
	return c.Conn.Write(b)
}

// carried is everything the link carried, both ways: the frames as sent
// and each stream's bytes decoded (stream data is base64 in a frame, so a
// token inside it would not show in the raw bytes).
func (l *mcpLink) carried(t *testing.T) []string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []string{l.sent.String(), l.received.String()}
	for _, raw := range []string{l.sent.String(), l.received.String()} {
		streams := map[uint64]*strings.Builder{}
		for _, line := range strings.Split(raw, "\n") {
			var f frame
			if json.Unmarshal([]byte(line), &f) != nil || f.Method != "stream.data" {
				continue
			}
			var m streamMsg
			if json.Unmarshal(f.Params, &m) != nil {
				continue
			}
			d, err := base64.StdEncoding.DecodeString(m.Data)
			if err != nil {
				t.Fatalf("stream data that is not base64: %v", err)
			}
			if streams[m.ID] == nil {
				streams[m.ID] = &strings.Builder{}
			}
			streams[m.ID].Write(d)
		}
		for _, s := range streams {
			out = append(out, s.String())
		}
	}
	return out
}

type corpHost struct {
	f    *corpMCP
	ts   *httptest.Server
	auth *corpAuth
	h    *LocalHost
	l    *mcpLink
}

// newCorpHost is the laptop: a host agent whose root box holds "corp", an
// http server it alone reaches, with az deciding sideways calls.
func newCorpHost(t *testing.T, serverTok string, auth *corpAuth, az Authorizer) *corpHost {
	t.Helper()
	f, ts := newCorpMCP(t, serverTok)
	cfg := LocalHostConfig{Authorizer: az, Root: LocalConfig{MCP: []MCPServer{{Name: "corp", URL: ts.URL, Transport: MCPHTTP}}}}
	if auth != nil {
		cfg.MCPAuth = auth.mcp()
	}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return &corpHost{f: f, ts: ts, auth: auth, h: h, l: &mcpLink{h: h}}
}

func (c *corpHost) remote(t *testing.T, opts RemoteHostOptions) *RemoteHost {
	t.Helper()
	if opts.Name == "" {
		opts.Name = "laptop"
	}
	rh, err := NewRemoteHost(t.Context(), c.l.dial, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

// mcpClient is the engine's side of an MCPConn's Stdio: an MCP client
// speaking newline-framed JSON-RPC, as on a stdio server.
type mcpClient struct {
	t     *testing.T
	rw    io.ReadWriteCloser
	lines chan map[string]json.RawMessage
	err   chan error // the stream's end
}

func newMCPClient(t *testing.T, conn MCPConn) *mcpClient {
	t.Helper()
	if conn.Stdio == nil || conn.Dial != nil {
		t.Fatalf("an http server must come back as Stdio only: %+v", conn)
	}
	c := &mcpClient{t: t, rw: conn.Stdio, lines: make(chan map[string]json.RawMessage, 64), err: make(chan error, 1)}
	t.Cleanup(func() { conn.Stdio.Close() })
	go func() {
		br := bufio.NewReader(conn.Stdio)
		for {
			l, err := br.ReadString('\n')
			if strings.TrimSpace(l) != "" {
				var m map[string]json.RawMessage
				_ = json.Unmarshal([]byte(l), &m)
				c.lines <- m
			}
			if err != nil {
				c.err <- err
				return
			}
		}
	}()
	return c
}

func (c *mcpClient) send(v any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	if _, err := c.rw.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

func (c *mcpClient) response(id int) map[string]json.RawMessage {
	c.t.Helper()
	for {
		select {
		case m := <-c.lines:
			if _, isReq := m["method"]; !isReq && string(m["id"]) == fmt.Sprint(id) {
				return m
			}
		case err := <-c.err:
			c.t.Fatalf("the stream ended before response %d: %v", id, err)
		case <-time.After(10 * time.Second):
			c.t.Fatalf("no response %d", id)
		}
	}
}

func (c *mcpClient) initialize() {
	c.t.Helper()
	c.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}})
	if r := c.response(1); r["error"] != nil {
		c.t.Fatalf("initialize: %s", r["error"])
	}
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

func (c *mcpClient) call(id int, tool string) map[string]json.RawMessage {
	c.t.Helper()
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool}})
	return c.response(id)
}

func openCorp(t *testing.T, rh *RemoteHost, ctx context.Context) *mcpClient {
	t.Helper()
	root, err := rh.Root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := root.MCP(ctx, "corp")
	if err != nil {
		t.Fatal(err)
	}
	return newMCPClient(t, conn)
}

func TestAnHTTPServerIsReachedOnlyThroughTheHostAgent(t *testing.T) {
	c := newCorpHost(t, "tok", &corpAuth{tok: "tok"}, nil)
	rh := c.remote(t, RemoteHostOptions{})
	root, err := rh.Root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := root.MCP(t.Context(), "corp")
	if err != nil {
		t.Fatal(err)
	}
	if conn.URL != "" {
		t.Errorf("the client was handed the server's URL: %q", conn.URL)
	}
	m := newMCPClient(t, conn) // Stdio only: no Dial
	m.initialize()
	if r := m.call(2, "echo"); r["error"] != nil {
		t.Fatalf("%s", r["error"])
	}
	c.f.mu.Lock()
	dials := c.f.dials
	c.f.mu.Unlock()
	if dials == 0 {
		t.Fatal("the server saw no connection: the call did not go through the relay")
	}
	// The raw dial a "dial" server offers is refused for it: never a
	// fallback to connecting from the caller's side. A dial that reached
	// the server would carry what its stream carries, so the stream
	// carries a request of its own, to a path the relay never asks for
	// (it posts to the server's URL, "/"). Counting connections cannot
	// tell the two apart: the relay's notifications/initialized and its
	// GET stream go out beside this, each free to open a connection, and
	// Go's transport dials spares it may never use.
	const probe = "/via-mcp-dial"
	st := root.(*remoteBox).c().p.OpenStream(false)
	defer st.Close()
	if _, err := io.WriteString(st, "GET "+probe+" HTTP/1.1\r\nHost: corp\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err) // held at the far end until the call names the stream
	}
	err = root.(*remoteBox).call(t.Context(), "mcp.dial", map[string]any{"name": "corp", "stream": st.ID()}, nil)
	if err == nil || !strings.Contains(err.Error(), "never dialed") {
		t.Errorf("mcp.dial on an http server: %v", err)
	}
	if err == nil {
		// It was dialed: the server's answer to the probe (Connection:
		// close) ends the stream, so its path is in by then.
		read := make(chan struct{})
		go func() { io.Copy(io.Discard, st); close(read) }()
		select {
		case <-read:
		case <-time.After(10 * time.Second):
			t.Error("mcp.dial answered, and its stream carried nothing back")
		}
	}
	c.f.mu.Lock()
	for _, p := range c.f.paths {
		if p != "/" {
			t.Errorf("mcp.dial reached the server: it served %q", p)
		}
	}
	c.f.mu.Unlock()

	// In process too, the host's own root box hands out the relay alone.
	local, err := c.h.Root(WithIdentity(t.Context(), Identity{ID: "carl", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	lc, err := local.MCP(t.Context(), "corp")
	if err != nil {
		t.Fatal(err)
	}
	defer lc.Stdio.Close()
	if lc.Dial != nil || lc.URL != "" {
		t.Errorf("the root box offered a way around the relay: %+v", lc)
	}
}

// Outside a host agent's root box an http server is refused, at config and
// at open, and nothing is dialed: a box agent relaying would be the box's
// network with no credentials, and a host relaying a BOX's server would
// point its VPN and tokens where the box's configurer chose.
func TestAnHTTPServerOutsideTheRootBoxIsRefusedAndNeverDialed(t *testing.T) {
	f, ts := newCorpMCP(t, "tok")
	s := NewLocalScope(LocalConfig{MCP: []MCPServer{{Name: "corp", URL: ts.URL, Transport: MCPHTTP}}})
	defer s.Close()
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "corp", URL: ts.URL, Transport: MCPHTTP}}); err == nil {
		t.Error("a box's scope took an http server")
	}
	c, err := s.MCP(t.Context(), "corp")
	if err == nil || c.Dial != nil || c.Stdio != nil {
		t.Fatalf("got %+v %v: an http server outside the root box was opened", c, err)
	}
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "x", URL: ts.URL, Transport: MCPStdio}}); err == nil {
		t.Error("a stdio transport with a url was accepted")
	}
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "x", URL: ts.URL, Transport: "grpc"}}); err == nil {
		t.Error("an unknown transport was accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dials != 0 {
		t.Errorf("%d connections to the server", f.dials)
	}
}

func TestTheHeadersHookIsAppliedToEveryRequest(t *testing.T) {
	auth := &corpAuth{tok: "tok"}
	c := newCorpHost(t, "tok", auth, nil)
	m := openCorp(t, c.remote(t, RemoteHostOptions{}), t.Context())
	m.initialize()
	m.call(2, "echo")
	c.f.wait(func() bool { return c.f.gets == 1 })
	m.rw.Close()
	c.f.wait(func() bool { return c.f.deletes == 1 })
	headers, reauths := auth.counts()
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	// initialize, initialized, the GET stream (405), tools/call, DELETE.
	if len(c.f.headers) != 5 || headers != 5 || reauths != 0 {
		t.Fatalf("%d requests, %d Headers calls, %d reauths", len(c.f.headers), headers, reauths)
	}
	for i, h := range c.f.headers {
		if h.Get("Authorization") != "Bearer tok" {
			t.Errorf("request %d went without the hook's header", i)
		}
	}
}

func TestA401RunsReauthOnceThenRetriesOnce(t *testing.T) {
	auth := &corpAuth{tok: "expired", next: "fresh"}
	c := newCorpHost(t, "fresh", auth, nil)
	m := openCorp(t, c.remote(t, RemoteHostOptions{}), t.Context())
	m.initialize()
	if r := m.call(2, "echo"); r["error"] != nil {
		t.Fatalf("%s", r["error"])
	}
	_, reauths := auth.counts()
	auth.mu.Lock()
	last := auth.last
	auth.mu.Unlock()
	if reauths != 1 || last.Status != 401 || last.WWWAuthenticate != corpChallenge ||
		last.ResourceMetadata != "https://corp.example/.well-known/oauth-protected-resource" {
		t.Errorf("reauths %d, challenge %+v", reauths, last)
	}
	c.f.mu.Lock()
	if c.f.attempts["initialize"] != 2 || c.f.processed["initialize"] != 1 {
		t.Errorf("initialize: %d attempts, %d processed", c.f.attempts["initialize"], c.f.processed["initialize"])
	}
	c.f.mu.Unlock()

	// A Reauth that does not help: one retry, then the error, not a loop.
	c.f.wait(func() bool { return c.f.gets == 1 }) // the GET is in before the rotation
	c.f.setToken("rotated")
	r := m.call(3, "echo")
	if r["error"] == nil || !strings.Contains(string(r["error"]), "401") {
		t.Fatalf("a 401 after the retry: %v", r)
	}
	_, reauths = auth.counts()
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if reauths != 2 || c.f.attempts["tools/call"] != 3 || c.f.processed["tools/call"] != 1 {
		t.Errorf("reauths %d, tools/call %d attempts %d processed", reauths, c.f.attempts["tools/call"], c.f.processed["tools/call"])
	}
}

// With no MCPAuth there are no headers and no Reauth: a challenge is the
// server's UnauthorizedError, delivered as the call's error.
func TestWithNoMCPAuthAChallengeIsTheServersError(t *testing.T) {
	c := newCorpHost(t, "tok", nil, nil)
	m := openCorp(t, c.remote(t, RemoteHostOptions{}), t.Context())
	m.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	r := m.response(1)
	if r["error"] == nil || !strings.Contains(string(r["error"]), "401") {
		t.Fatalf("%v", r)
	}
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.attempts["initialize"] != 1 || c.f.headers[0].Get("Authorization") != "" {
		t.Errorf("attempts %d, headers %v", c.f.attempts["initialize"], c.f.headers[0])
	}
}

func TestANonAuthErrorIsNeverRetried(t *testing.T) {
	auth := &corpAuth{tok: "tok"}
	c := newCorpHost(t, "tok", auth, nil)
	m := openCorp(t, c.remote(t, RemoteHostOptions{}), t.Context())
	m.initialize()
	if r := m.call(2, "fail"); r["error"] == nil || !strings.Contains(string(r["error"]), "500") {
		t.Fatalf("%v", r)
	}
	_, reauths := auth.counts()
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.attempts["tools/call"] != 1 || reauths != 0 {
		t.Errorf("a 500 was resent: %d attempts, %d reauths", c.f.attempts["tools/call"], reauths)
	}
}

// The server read the call and dropped the connection: it may have run,
// so it is never sent again.
func TestAToolsCallIsNeverResent(t *testing.T) {
	c := newCorpHost(t, "tok", &corpAuth{tok: "tok"}, nil)
	m := openCorp(t, c.remote(t, RemoteHostOptions{}), t.Context())
	m.initialize()
	if r := m.call(2, "drop"); r["error"] == nil {
		t.Fatalf("a dropped call answered: %v", r)
	}
	m.call(3, "echo")
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.attempts["tools/call"] != 2 {
		t.Errorf("tools/call reached the server %d times for 2 calls", c.f.attempts["tools/call"])
	}
}

func TestAuthNeededIsSeenByARemoteClient(t *testing.T) {
	auth := &corpAuth{tok: "expired", next: "fresh", block: make(chan struct{})}
	c := newCorpHost(t, "fresh", auth, nil)
	rh := c.remote(t, RemoteHostOptions{})
	root, err := rh.Root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	evs := make(chan Event, 16)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go root.Events(ctx, 0, func(e Event) {
		if strings.HasPrefix(e.Kind, "mcp.") {
			evs <- e
		}
	})
	conn, err := root.MCP(t.Context(), "corp")
	if err != nil {
		t.Fatal(err)
	}
	m := newMCPClient(t, conn)
	m.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	next := func() Event {
		select {
		case e := <-evs:
			return e
		case <-time.After(10 * time.Second):
			t.Fatal("no mcp event")
		}
		return Event{}
	}
	e := next()
	host, _ := os.Hostname()
	if e.Kind != "mcp.auth-needed" || e.MCPAuth == nil || e.MCPAuth.Server != "corp" || e.MCPAuth.URL != c.ts.URL || e.MCPAuth.Host != host {
		t.Fatalf("auth-needed: %+v %+v", e, e.MCPAuth)
	}
	close(auth.block) // the person touched the passkey
	e = next()
	if e.Kind != "mcp.auth-done" || e.MCPAuth == nil || e.MCPAuth.Outcome != "" {
		t.Fatalf("auth-done: %+v %+v", e, e.MCPAuth)
	}
	if r := m.response(1); r["error"] != nil {
		t.Fatalf("%s", r["error"])
	}
}

// Two sessions hit the expired token together: one Reauth (one passkey
// prompt), both retried.
func TestConcurrentChallengesShareOneReauth(t *testing.T) {
	auth := &corpAuth{tok: "expired", next: "fresh", block: make(chan struct{})}
	c := newCorpHost(t, "fresh", auth, nil)
	rh := c.remote(t, RemoteHostOptions{})
	a, b := openCorp(t, rh, t.Context()), openCorp(t, rh, t.Context())
	a.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	b.send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	c.f.wait(func() bool { return c.f.rejected == 2 })
	close(auth.block)
	for _, m := range []*mcpClient{a, b} {
		if r := m.response(1); r["error"] != nil {
			t.Errorf("%s", r["error"])
		}
	}
	if _, reauths := auth.counts(); reauths != 1 {
		t.Errorf("%d Reauths for one expired token", reauths)
	}
}

func TestAnUnreachableHostIsHostUnavailable(t *testing.T) {
	c := newCorpHost(t, "tok", &corpAuth{tok: "tok"}, nil)
	for _, noRedial := range []bool{true, false} {
		t.Run(fmt.Sprintf("noredial=%v", noRedial), func(t *testing.T) {
			c.l.unreachable.Store(false)
			rh := c.remote(t, RemoteHostOptions{NoRedial: noRedial})
			root, err := rh.Root(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			conn, err := root.MCP(t.Context(), "corp")
			if err != nil {
				t.Fatal(err)
			}
			m := newMCPClient(t, conn)
			m.initialize()
			c.f.mu.Lock()
			held := c.f.processed["tools/call"]
			c.f.mu.Unlock()
			m.send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "hold"}})
			c.f.wait(func() bool { return c.f.processed["tools/call"] == held+1 })

			c.l.unreachable.Store(true)
			c.l.drop()
			var hu *mcpmgr.HostUnavailableError
			select {
			case err := <-m.err:
				if !errors.As(err, &hu) || hu.Host != "laptop" || !errors.Is(err, mcpmgr.ErrHostUnavailable) {
					t.Fatalf("the in-flight call's stream ended with %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the stream did not end when the host went away")
			}
			if _, err := m.rw.Write([]byte("{}\n")); !errors.As(err, &hu) {
				t.Errorf("a write after the drop: %v", err)
			}
			if _, err := root.MCP(t.Context(), "corp"); !errors.As(err, &hu) || hu.Host != "laptop" {
				t.Errorf("open with the host away: %v", err)
			}
		})
	}
}

// grantOnly lets any session take a root handle, and lets only granted open
// an MCP server: everything else sideways is denied.
func grantOnly(granted string) Authorizer {
	return func(_ context.Context, a Access) (Decision, error) {
		switch {
		case a.Op == OpRootExec && a.Target == "":
			return Decision{Verdict: Allow}, nil
		case a.Op == "mcp.open" && a.Who.ID == "session:"+granted:
			return Decision{Verdict: Allow}, nil
		}
		return Decision{Verdict: Deny, Reason: "not granted"}, nil
	}
}

func TestMcpOpenIsDeniedToANonGrantedSession(t *testing.T) {
	c := newCorpHost(t, "tok", &corpAuth{tok: "tok"}, grantOnly("granted"))
	rh := c.remote(t, RemoteHostOptions{})
	other, err := rh.Root(WithSession(t.Context(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.MCP(t.Context(), "corp"); !errors.Is(err, ErrDenied) {
		t.Fatalf("a non-granted session opened corp: %v", err)
	}
	m := openCorp(t, rh, WithSession(t.Context(), "granted"))
	m.initialize()
	if r := m.call(2, "echo"); r["error"] != nil {
		t.Errorf("the granted session: %s", r["error"])
	}
}

// The gate runs before any connection or auth hook: a refused open makes no
// relay, so the server sees no connection and neither hook runs, even
// with a token that would have needed a Reauth.
func TestARefusedOpenNeverDialsOrReauths(t *testing.T) {
	auth := &corpAuth{tok: "expired", next: "fresh"}
	c := newCorpHost(t, "fresh", auth, grantOnly("granted"))
	rh := c.remote(t, RemoteHostOptions{})
	other, err := rh.Root(WithSession(t.Context(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := other.MCP(t.Context(), "corp"); !errors.Is(err, ErrDenied) {
			t.Fatalf("%v", err)
		}
	}
	headers, reauths := auth.counts()
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.dials != 0 || reauths != 0 || headers != 0 {
		t.Errorf("a refused open dialed %d times, ran Reauth %d and Headers %d", c.f.dials, reauths, headers)
	}
}

// The credential stays on the host that owns it: across a Reauth, neither
// token appears in any frame either way (stream bytes decoded), in the root
// box's record, in its MCP listing, or in the environment of what runs in
// the box.
func TestTheTokenNeverCrossesTheLinkOrReachesTheRecord(t *testing.T) {
	const old, fresh = "tok-expired-6f1e", "tok-fresh-9a2c"
	auth := &corpAuth{tok: old, next: fresh}
	c := newCorpHost(t, fresh, auth, nil)
	rh := c.remote(t, RemoteHostOptions{})
	root, err := rh.Root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := root.MCP(t.Context(), "corp")
	if err != nil {
		t.Fatal(err)
	}
	m := newMCPClient(t, conn)
	m.initialize()
	if r := m.call(2, "echo"); r["error"] != nil {
		t.Fatal(string(r["error"]))
	}
	if _, reauths := auth.counts(); reauths != 1 {
		t.Fatalf("the test did not cross a Reauth: %d", reauths)
	}
	var rmu sync.Mutex
	var record []Event
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan struct{})
	go func() {
		root.Events(ctx, 0, func(e Event) {
			rmu.Lock()
			defer rmu.Unlock()
			record = append(record, e)
			if e.Kind == "mcp.auth-done" {
				close(got)
			}
		})
	}()
	<-got
	cancel()
	list, err := root.MCPServers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	p, err := root.Exec(t.Context(), ExecSpec{Argv: []string{"env"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	rmu.Lock()
	rec, _ := json.Marshal(record)
	rmu.Unlock()
	ls, _ := json.Marshal(list)
	where := append(c.l.carried(t), string(rec), string(ls), out.String())
	for i, s := range where {
		for _, tok := range []string{old, fresh} {
			if strings.Contains(s, tok) {
				t.Errorf("the token %q crossed (place %d): %.300s", tok, i, s)
			}
		}
	}
	if !strings.Contains(strings.Join(c.l.carried(t), ""), `"tools/call"`) {
		t.Error("the capture saw no call: the check above proves nothing")
	}
}
