package mcpmgr_test

// Host routing: a server the engine must not reach itself. Both tests put a
// counting HTTP server on localhost and configure it as the host-routed
// server's URL. The engine reaching through the host means those counters stay
// at zero and the tools come from what the host answered — so each test fails
// if a host-routed server is dialed locally, and the positive half fails if the
// host is bypassed and nothing answers at all.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
