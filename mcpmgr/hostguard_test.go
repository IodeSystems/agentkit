package mcpmgr_test

// What the engine guarantees on a host-routed server's path whatever the host
// does (HostConn): a done ctx returns at once, a result over the frame cap is
// an error, and the one challenge rule (a 401, or a 403 carrying
// WWW-Authenticate) decides what runs Reauth. And NewStreamConn, the HostConn
// for a host that hands over a stream (isolation's relayed conn), which does
// the two things a bare HostConn leaves to its host: the cap on every line,
// and notifications/cancelled for a call whose ctx ended.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// scriptHost answers the handshake itself and hands tools/call to call.
type scriptHost struct {
	mu   sync.Mutex
	cfgs []mcpmgr.MCPConfig
	call func(ctx context.Context) (json.RawMessage, error)
}

func (h *scriptHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	h.mu.Lock()
	h.cfgs = append(h.cfgs, cfg)
	h.mu.Unlock()
	return scriptConn{h}, nil
}

type scriptConn struct{ h *scriptHost }

func (c scriptConn) Call(ctx context.Context, method string, _ any) (json.RawMessage, error) {
	switch method {
	case "initialize":
		return json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"s"}}`), nil
	case "tools/list":
		return json.RawMessage(`{"tools":[]}`), nil
	}
	return c.h.call(ctx)
}

func (scriptConn) Notify(context.Context, string, any) error { return nil }
func (scriptConn) Close() error                              { return nil }

const okResult = `{"content":[{"type":"text","text":"ok"}]}`

func startScripted(t *testing.T, m *mcpmgr.Manager, h *scriptHost, maxFrame int64) {
	t.Helper()
	m.RegisterHost("laptop", h)
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{
		ID: "corp", Name: "corp", Host: "laptop", URL: "https://corp.example/mcp?key=secret", MaxFrameBytes: maxFrame,
	}); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
}

// A host whose Call ignores ctx cannot hold the engine: the call returns
// ctx's error once it is canceled, while the host's Call is still blocked.
func TestAHostThatIgnoresCtxCannotHangTheEngine(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	h := &scriptHost{call: func(context.Context) (json.RawMessage, error) {
		close(entered)
		<-release // deaf to ctx
		return json.RawMessage(okResult), nil
	}}
	m := mcpmgr.NewManager()
	defer m.Close()
	startScripted(t, m, h, 0)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := m.CallTool(ctx, "corp", "x", nil); done <- err }()
	<-entered
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("a canceled call on a deaf host: %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a canceled call waited on a host that ignores ctx")
	}
}

// A result over the server's frame cap fails the call, and the host was told
// the cap in Reach's cfg: the server's own, else the Manager's, else the
// default.
func TestAHostResultOverTheFrameCapIsAnErrorAndReachIsToldTheCap(t *testing.T) {
	big := json.RawMessage(`{"content":[{"type":"text","text":"` + strings.Repeat("x", 4096) + `"}]}`)
	h := &scriptHost{call: func(context.Context) (json.RawMessage, error) { return big, nil }}
	m := mcpmgr.NewManager()
	defer m.Close()
	startScripted(t, m, h, 1024)
	if _, err := m.CallTool(context.Background(), "corp", "x", nil); !errors.Is(err, mcpmgr.ErrFrameTooLarge) {
		t.Errorf("a 4 KiB result under a 1 KiB cap: %v, want ErrFrameTooLarge", err)
	}

	m2 := mcpmgr.NewManager()
	defer m2.Close()
	m2.SetMaxFrameBytes(1 << 20)
	h2 := &scriptHost{call: func(context.Context) (json.RawMessage, error) { return big, nil }}
	startScripted(t, m2, h2, 0)
	if _, err := m2.CallTool(context.Background(), "corp", "x", nil); err != nil {
		t.Errorf("a 4 KiB result under the Manager's 1 MiB cap: %v", err)
	}
	h.mu.Lock()
	h2.mu.Lock()
	defer h.mu.Unlock()
	defer h2.mu.Unlock()
	if h.cfgs[0].MaxFrameBytes != 1024 || h2.cfgs[0].MaxFrameBytes != 1<<20 {
		t.Errorf("Reach was told caps %d and %d, want 1024 and %d", h.cfgs[0].MaxFrameBytes, h2.cfgs[0].MaxFrameBytes, 1<<20)
	}
}

// A 403 carrying WWW-Authenticate (insufficient_scope) is a challenge, as on
// the relay: Reauth runs with Status 403 and the challenge, the notices say
// 403, and the call is retried once. A bare 403 is a refusal: no Reauth, no
// notice, the error as it came.
func TestA403WithAChallengeRunsReauthAndABare403DoesNot(t *testing.T) {
	const scope = `Bearer error="insufficient_scope", scope="wiki.write"`
	var mu sync.Mutex
	var reply []error // what successive tools/calls answer; nil = ok
	var got []mcpmgr.Challenge
	var notes []mcpmgr.AuthNotice
	h := &scriptHost{call: func(context.Context) (json.RawMessage, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(reply) > 0 {
			err := reply[0]
			reply = reply[1:]
			if err != nil {
				return nil, err
			}
		}
		return json.RawMessage(okResult), nil
	}}
	m := mcpmgr.NewManager()
	defer m.Close()
	m.SetNotificationHandler(func(n mcpmgr.Notification) {
		if an, ok := mcpmgr.AuthNoticeOf(n); ok {
			mu.Lock()
			notes = append(notes, an)
			mu.Unlock()
		}
	})
	m.RegisterMCPAuth("laptop", mcpmgr.MCPAuth{Reauth: func(_ context.Context, server string, ch mcpmgr.Challenge) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ch)
		return nil
	}})
	startScripted(t, m, h, 0)

	mu.Lock()
	reply = []error{&mcpmgr.UnauthorizedError{Status: 403, WWWAuthenticate: scope}}
	mu.Unlock()
	if _, err := m.CallTool(context.Background(), "corp", "x", nil); err != nil {
		t.Fatalf("a 403 challenge cured by Reauth: %v", err)
	}
	mu.Lock()
	if len(got) != 1 || got[0].Status != 403 || got[0].WWWAuthenticate != scope {
		t.Errorf("Reauth got %+v, want one 403 with the challenge", got)
	}
	if len(notes) != 2 || notes[0].Status != 403 || notes[1].Status != 403 || notes[0].Server != "corp" ||
		notes[0].Host != "laptop" || notes[0].URL != "https://corp.example/mcp" {
		t.Errorf("notices %+v, want needed+done naming corp on laptop, status 403, the URL without its query", notes)
	}
	reply = []error{&mcpmgr.UnauthorizedError{Status: 403}}
	got, notes = nil, nil
	mu.Unlock()

	if _, err := m.CallTool(context.Background(), "corp", "x", nil); !errors.Is(err, mcpmgr.ErrUnauthorized) {
		t.Errorf("a bare 403: %v, want the refusal as it came", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 0 || len(notes) != 0 {
		t.Errorf("a bare 403 ran Reauth %d time(s) and published %v: it is not a challenge", len(got), notes)
	}
}

// streamServer is a server at the far end of a stream: it answers the
// handshake and "fast", never answers "slow" (it records the cancel for it),
// sends "big" as one line over any small cap, and pushes a notification and a
// server→client request before its first tools/call answer.
type streamServer struct {
	mu        sync.Mutex
	cancelled []json.RawMessage
	pushReply chan json.RawMessage // the engine's answer to the server's request
	cancelSaw chan struct{}
	slowSeen  chan struct{}
}

func (s *streamServer) serve(c io.ReadWriteCloser) {
	defer c.Close()
	r := bufio.NewReader(c)
	write := func(v any) { b, _ := json.Marshal(v); _, _ = c.Write(append(b, '\n')) }
	pushed := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				RequestID json.RawMessage `json:"requestId"`
			} `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(line), &msg) != nil {
			continue
		}
		switch {
		case msg.Method == "" && string(msg.ID) == `"push-1"`:
			s.pushReply <- json.RawMessage(line)
		case msg.Method == "notifications/cancelled":
			s.mu.Lock()
			s.cancelled = append(s.cancelled, msg.Params.RequestID)
			s.mu.Unlock()
			close(s.cancelSaw)
		case msg.Method == "initialize":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "s"}}})
		case msg.Method == "tools/list":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"tools": []any{}}})
		case msg.Method == "tools/call":
			switch msg.Params.Name {
			case "slow":
				close(s.slowSeen)
				continue
			case "big":
				write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"content": []any{
					map[string]any{"type": "text", "text": strings.Repeat("x", 8192)}}}})
				continue
			}
			if !pushed {
				pushed = true
				write(map[string]any{"jsonrpc": "2.0", "method": "notifications/message", "params": map[string]any{"data": "hi"}})
				write(map[string]any{"jsonrpc": "2.0", "id": "push-1", "method": "roots/list"})
			}
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"content": []any{
				map[string]any{"type": "text", "text": "ok"}}}})
		}
	}
}

type streamHost struct{ srv *streamServer }

// Reach joins the engine and the server with two OS pipes: kernel-buffered,
// as a real stream is (net.Pipe is not, and a server that writes two lines
// while the engine answers the first would deadlock on it).
func (h streamHost) Reach(_ context.Context, cfg mcpmgr.MCPConfig) (mcpmgr.HostConn, error) {
	toFar, fromEngine, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	toEngine, fromFar, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go h.srv.serve(duplex{toFar, fromFar, fromFar})
	return mcpmgr.NewStreamConn(duplex{toEngine, fromEngine, fromEngine}, cfg.MaxFrameBytes), nil
}

// duplex is a reader and a writer as one stream; Close closes both ends it
// holds.
type duplex struct {
	io.Reader
	io.Writer
	w io.Closer
}

func (d duplex) Close() error {
	err := d.w.Close()
	if c, ok := d.Reader.(io.Closer); ok {
		_ = c.Close()
	}
	return err
}

// NewStreamConn speaks MCP over a stream: calls are answered, a canceled call
// tells the server (notifications/cancelled naming its id), the server's
// pushes reach no engine sink (its request is answered, not left to wedge
// it), and a line over the cap ends the connection with ErrFrameTooLarge.
func TestAStreamConnCancelsCapsAndDeliversNoPush(t *testing.T) {
	srv := &streamServer{pushReply: make(chan json.RawMessage, 1), cancelSaw: make(chan struct{}), slowSeen: make(chan struct{})}
	m := mcpmgr.NewManager()
	defer m.Close()
	var mu sync.Mutex
	var pushes []string
	m.SetNotificationHandler(func(n mcpmgr.Notification) { mu.Lock(); pushes = append(pushes, n.Method); mu.Unlock() })
	m.SetRequestHandler(func(context.Context, string, string, json.RawMessage) (any, error) {
		mu.Lock()
		pushes = append(pushes, "request")
		mu.Unlock()
		return map[string]any{}, nil
	})
	m.RegisterHost("laptop", streamHost{srv})
	if err := m.StartServer(context.Background(), mcpmgr.MCPConfig{ID: "s", Name: "s", Host: "laptop", MaxFrameBytes: 4096}); err != nil {
		t.Fatalf("StartServer: %v", err)
	}

	if out, err := m.CallTool(context.Background(), "s", "fast", nil); err != nil || out != "ok" {
		t.Fatalf("a call over the stream: %q, %v", out, err)
	}
	select {
	case reply := <-srv.pushReply:
		if !strings.Contains(string(reply), `"error"`) {
			t.Errorf("the server's request was answered %s, want an error (no sink on this seam)", reply)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the server's request was never answered")
	}
	mu.Lock()
	if len(pushes) != 0 {
		t.Errorf("a host-routed stream's pushes reached the engine: %v", pushes)
	}
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := m.CallTool(ctx, "s", "slow", nil); done <- err }()
	<-srv.slowSeen // the request went out
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled slow call: %v", err)
	}
	select {
	case <-srv.cancelSaw:
	case <-time.After(10 * time.Second):
		t.Fatal("no notifications/cancelled reached the server")
	}
	srv.mu.Lock()
	if len(srv.cancelled) == 0 || len(srv.cancelled[0]) == 0 {
		t.Errorf("notifications/cancelled named no request: %v", srv.cancelled)
	}
	srv.mu.Unlock()

	if _, err := m.CallTool(context.Background(), "s", "big", nil); !errors.Is(err, mcpmgr.ErrFrameTooLarge) {
		t.Errorf("an 8 KiB line under a 4 KiB cap: %v, want ErrFrameTooLarge", err)
	}
}
