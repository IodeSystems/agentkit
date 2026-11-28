package mcpmgr

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func httpTools(v2 bool) []map[string]any {
	tools := []map[string]any{{"name": "search", "description": "find"}}
	if v2 {
		tools = append(tools, map[string]any{"name": "added", "description": "new"})
	}
	return tools
}

func refreshNames(ts []MCPTool) string {
	var n []string
	for _, t := range ts {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func waitFirstTools(t *testing.T, m *Manager) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if len(m.GetTools()) > 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("discovery never finished")
}

func TestRefreshToolsPicksUpListChangedOnTheLiveProcess(t *testing.T) {
	got := make(chan Notification, 4)
	m := startRawFake(t, "refresh", func(m *Manager) {
		m.SetNotificationHandler(func(n Notification) { got <- n })
	})
	waitFirstTools(t, m)
	if n := refreshNames(m.GetTools()); strings.Contains(n, "added") {
		t.Fatalf("before the call: %s", n)
	}
	res, err := m.CallTool(context.Background(), "s1", "ping", nil)
	if err != nil || res != "calls=1" {
		t.Fatalf("ping: %q %v", res, err)
	}
	select {
	case n := <-got:
		if n.Method != "notifications/tools/list_changed" {
			t.Fatalf("got %+v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host never got list_changed")
	}
	// Not refreshed on its own: the host decides.
	if n := refreshNames(m.GetTools()); strings.Contains(n, "added") {
		t.Fatalf("cache changed without RefreshTools: %s", n)
	}
	tools, err := m.RefreshTools(context.Background(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if refreshNames(tools) != "echo,added" {
		t.Fatalf("refreshed = %s", refreshNames(tools))
	}
	if n := refreshNames(m.GetTools()); n != "echo,added" {
		t.Fatalf("cache = %s", n)
	}
	if tools[0].ServerID != "s1" || tools[0].OutputSchema == nil || tools[0].InputSchema["properties"] == nil {
		t.Fatalf("refreshed tool is not shaped like the first list: %+v", tools[0])
	}
	// Same process: its call counter kept counting.
	if res, _ := m.CallTool(context.Background(), "s1", "ping", nil); res != "calls=2" {
		t.Fatalf("server state lost, process restarted? %q", res)
	}
}

func TestRefreshToolsUnknownServerErrors(t *testing.T) {
	m := NewManager()
	defer m.Close()
	if _, err := m.RefreshTools(context.Background(), "nope"); err == nil || !strings.Contains(err.Error(), "not connected") {
		t.Fatalf("err = %v", err)
	}
}

func TestRefreshToolsAfterStopServerErrors(t *testing.T) {
	m := startRawFake(t, "refresh", nil)
	waitFirstTools(t, m)
	m.StopServer("s1")
	if _, err := m.RefreshTools(context.Background(), "s1"); err == nil {
		t.Fatal("a stopped server must not refresh")
	}
}

func TestRefreshToolsReachesThreadServerOnlyByItsOwnID(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.Close)
	cmd, env := fakeServer(t, "refresh", "")
	id := ThreadServerID("integ", "th1")
	if err := m.StartThreadServer(context.Background(), "integ", "th1", MCPConfig{ID: id, Name: "t", Command: cmd, Env: env, Timeout: 10}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200 && len(m.GetThreadTools("th1")) == 0; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := m.RefreshTools(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RefreshTools(context.Background(), ThreadServerID("integ", "th2")); err == nil {
		t.Fatal("another thread's id must not resolve")
	}
	m.StopThreadServers("th1")
	if _, err := m.RefreshTools(context.Background(), id); err == nil {
		t.Fatal("a stopped thread server must not refresh")
	}
}

func TestRefreshToolsDuringCallToolDoesNotRace(t *testing.T) {
	m := startRawFake(t, "refresh", nil)
	waitFirstTools(t, m)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() { defer wg.Done(); m.CallTool(context.Background(), "s1", "ping", nil) }()
		go func() { defer wg.Done(); m.RefreshTools(context.Background(), "s1") }()
		go func() { defer wg.Done(); m.GetTools() }()
	}
	wg.Wait()
}

func TestHTTP_RefreshToolsReplacesCachedList(t *testing.T) {
	f := &fakeHTTPServer{}
	ts := httptest.NewServer(f)
	defer ts.Close()
	m := NewManager()
	defer m.Close()
	if err := m.StartServer(context.Background(), MCPConfig{ID: "h", Name: "h", URL: ts.URL,
		Headers: map[string]string{"Authorization": "Bearer tok"}}); err != nil {
		t.Fatal(err)
	}
	waitFirstTools(t, m)
	f.mu.Lock()
	f.v2 = true
	f.mu.Unlock()
	tools, err := m.RefreshTools(context.Background(), "h")
	if err != nil || refreshNames(tools) != "search,added" || refreshNames(m.GetTools()) != "search,added" {
		t.Fatalf("%v %v", refreshNames(tools), err)
	}
}
