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
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testCap = 1 << 20

func stdioOf(t *testing.T, m *Manager, id string) *stdioClient {
	t.Helper()
	srv, err := m.server(id)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := srv.client.transport.(*stdioClient)
	if !ok {
		t.Fatalf("server %s is not on stdio", id)
	}
	return c
}

func wantFrameErr(t *testing.T, err error, raise string) {
	t.Helper()
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("want ErrFrameTooLarge, got %v", err)
	}
	var fe *FrameTooLargeError
	if !errors.As(err, &fe) || fe.Limit != testCap {
		t.Fatalf("want a *FrameTooLargeError at the %d cap, got %v", testCap, err)
	}
	if msg := err.Error(); !strings.Contains(msg, "1 MiB") || !strings.Contains(msg, raise) {
		t.Fatalf("the error must name the cap and how to raise it: %q", msg)
	}
}

// One endless line from a stdio server: the read stops at the cap (the
// heap holds no more than that), the call fails with an error naming the
// cap and its option, and the connection tears ITSELF down, with nobody
// calling Close: the process is reaped and the pipes closed.
func TestStdioLineOverTheCapClosesTheServerAndReapsIt(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	m := NewManager()
	t.Cleanup(m.Close)
	cmd, env := fakeServer(t, "happy", pidFile)
	if err := m.StartServer(context.Background(), MCPConfig{
		ID: "f", Name: "fake-flood", Command: cmd, Env: env, Timeout: 10, MaxFrameBytes: testCap,
	}); err != nil {
		t.Fatal(err)
	}
	c := stdioOf(t, m, "f")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := m.CallTool(ctx, "f", "flood", nil)
	wantFrameErr(t, err, "MCPConfig.MaxFrameBytes")

	if n := c.readBytes.Load(); n > testCap+2*frameReadBuf {
		t.Fatalf("read %d bytes of a stream past a %d cap: the read did not stop at the cap", n, testCap)
	}

	select {
	case <-c.cleaned:
	case <-ctx.Done():
		t.Fatal("the teardown ladder did not run after the frame failed the connection")
	}
	if c.cmd.ProcessState == nil {
		t.Fatal("the server process was not reaped")
	}
	if pid := waitForPid(t, pidFile); processAlive(pid) {
		t.Fatalf("pid %d survived", pid)
	}

	// A later call says why the connection is gone, not just "closed".
	_, err = m.CallTool(ctx, "f", "echo", map[string]any{"text": "hi"})
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("a call after the failure: want the cap error, got %v", err)
	}
}

// The cap is a bound on damage, not a size policy: a 20 MiB tool result,
// one line, passes under the default.
func TestStdioA20MiBResultPassesUnderTheDefaultCap(t *testing.T) {
	m := startFake(t, "big", "happy", 10)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := m.CallTool(ctx, "big", "big20", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20<<20 {
		t.Fatalf("got %d bytes, want %d", len(got), 20<<20)
	}
}

// The Manager's cap applies where MCPConfig sets none, and a server's own
// MaxFrameBytes overrides it.
func TestManagerCapAppliesUnlessTheServerSetsItsOwn(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)
	m.SetMaxFrameBytes(testCap)
	cmd, env := fakeServer(t, "happy", "")
	for _, cfg := range []MCPConfig{
		{ID: "mgr", Name: "fake-mgr", Command: cmd, Env: env, Timeout: 10},
		{ID: "own", Name: "fake-own", Command: cmd, Env: env, Timeout: 10, MaxFrameBytes: 8 << 20},
	} {
		if err := m.StartServer(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := m.CallTool(ctx, "mgr", "big", nil) // 4 MiB
	wantFrameErr(t, err, "Manager.SetMaxFrameBytes")
	if got, err := m.CallTool(ctx, "own", "big", nil); err != nil || len(got) != 4<<20 {
		t.Fatalf("under the server's own 8 MiB cap: %d bytes, %v", len(got), err)
	}
}

func TestFrameReaderKeepsReadStringSemantics(t *testing.T) {
	long := strings.Repeat("z", 3*frameReadBuf+17)
	fr := newFrameReader(strings.NewReader("a\n"+long+"\nlast"), int64(len(long)+1), "x", "y")
	for _, want := range []string{"a\n", long + "\n"} {
		if got, err := fr.readLine(); err != nil || got != want {
			t.Fatalf("got %d bytes, %v; want %d", len(got), err, len(want))
		}
	}
	if got, err := fr.readLine(); got != "last" || err != io.EOF {
		t.Fatalf("an unterminated tail: %q, %v", got, err)
	}
	fr = newFrameReader(strings.NewReader(long+"\n"), int64(len(long)), "x", "y")
	if _, err := fr.readLine(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("one byte over: %v", err)
	}
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

// floodHTTP is a Streamable HTTP server whose tools/call answers per tool
// name: an endless JSON body, an endless SSE line, an SSE event of many
// short lines, or legitimate 20 MiB replies. A flood then holds the
// response open, so a client with no cap waits until its ctx gives up.
func floodHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &msg)
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	reply := func(result any) string {
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
		return string(out)
	}
	text := func(s string) string {
		return reply(map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}})
	}
	head := `{"jsonrpc":"2.0","id":` + string(msg.ID) + `,"result":{"content":[{"type":"text","text":"`
	chunk := strings.Repeat("x", 64<<10)
	flood := func() {
		for range 512 { // 32 MiB
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	switch msg.Method {
	case "initialize":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, reply(map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}}))
	case "tools/list":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, reply(map[string]any{"tools": []any{}}))
	case "tools/call":
		switch msg.Params.Name {
		case "flood-body":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, head)
			flood()
		case "flood-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: "+head)
			flood()
		case "flood-event":
			// Every line under the cap; the event is not.
			w.Header().Set("Content-Type", "text/event-stream")
			line := "data: " + strings.Repeat("e", 1<<10) + "\n"
			for range 32 << 10 { // 32 MiB of data lines, no blank line
				if _, err := io.WriteString(w, line); err != nil {
					return
				}
			}
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "big20":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, text(strings.Repeat("y", 20<<20)))
		case "big20-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: %s\n\n", text(strings.Repeat("y", 20<<20)))
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, text("ok"))
		}
	}
}

// countingTransport counts the response body bytes the client read.
type countingTransport struct{ n atomic.Int64 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		resp.Body = countBody{resp.Body, &c.n}
	}
	return resp, err
}

type countBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b countBody) Read(p []byte) (int, error) {
	k, err := b.ReadCloser.Read(p)
	b.n.Add(int64(k))
	return k, err
}

// Over HTTP the cap fails the request, not the connection: each flood
// (a body, an SSE line, an SSE event of short lines) is an error naming
// the cap, the read stops near it, and the next request works.
func TestHTTPReplyOverTheCapFailsThatRequestOnly(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(floodHTTP))
	t.Cleanup(ts.Close)
	m := NewManager()
	t.Cleanup(m.Close)
	if err := m.StartServer(context.Background(), MCPConfig{ID: "h", Name: "flood", URL: ts.URL, Timeout: 10, MaxFrameBytes: testCap}); err != nil {
		t.Fatal(err)
	}
	srv, _ := m.server("h")
	<-srv.ready // discovery's request is done: the transport is ours to swap
	ct := &countingTransport{}
	srv.client.transport.(*httpClient).hc.Transport = ct

	for _, tool := range []string{"flood-body", "flood-sse", "flood-event"} {
		t.Run(tool, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			before := ct.n.Load()
			_, err := m.CallTool(ctx, "h", tool, nil)
			wantFrameErr(t, err, "MCPConfig.MaxFrameBytes")
			if n := ct.n.Load() - before; n > testCap+2*frameReadBuf+(2<<10) {
				t.Fatalf("read %d bytes of a reply past a %d cap", n, testCap)
			}
			if got, err := m.CallTool(ctx, "h", "echo", nil); err != nil || got != "ok" {
				t.Fatalf("the next request: %q, %v", got, err)
			}
		})
	}
}

func TestHTTPA20MiBReplyPassesUnderTheDefaultCap(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(floodHTTP))
	t.Cleanup(ts.Close)
	m := NewManager()
	t.Cleanup(m.Close)
	if err := m.StartServer(context.Background(), MCPConfig{ID: "h", Name: "big", URL: ts.URL, Timeout: 10}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, tool := range []string{"big20", "big20-sse"} {
		got, err := m.CallTool(ctx, "h", tool, nil)
		if err != nil || len(got) != 20<<20 {
			t.Fatalf("%s: %d bytes, %v", tool, len(got), err)
		}
	}
}

// The relay answers a request whose reply passes the cap with a JSON-RPC
// error naming it, and refuses an endless line from the engine.
func TestRelayReplyOverTheCapIsAnErrorForThatRequest(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(floodHTTP))
	t.Cleanup(ts.Close)
	rw, err := NewHTTPRelay(t.Context(), HTTPRelayConfig{URL: ts.URL, MaxFrameBytes: testCap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rw.Close() })
	lines := make(chan string, 16)
	go func() {
		br := bufio.NewReader(rw)
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				close(lines)
				return
			}
			lines <- l
		}
	}()
	send := func(v any) {
		b, _ := json.Marshal(v)
		if _, err := rw.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	next := func() string {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatal("the relay's stream ended")
			}
			return l
		case <-time.After(20 * time.Second):
			t.Fatal("no message from the relay")
		}
		return ""
	}
	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}})
	next()
	for i, tool := range []string{"flood-body", "flood-sse", "flood-event"} {
		send(map[string]any{"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call", "params": map[string]any{"name": tool}})
		l := next()
		if !strings.Contains(l, `"id":`+fmt.Sprint(10+i)) || !strings.Contains(l, "1 MiB frame cap") ||
			!strings.Contains(l, "HTTPRelayConfig.MaxFrameBytes") {
			t.Fatalf("%s: want a JSON-RPC error naming the cap, got %.300s", tool, l)
		}
	}
	_, err = rw.Write([]byte(strings.Repeat("w", testCap+1)))
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("an endless line from the engine: %v", err)
	}
}
