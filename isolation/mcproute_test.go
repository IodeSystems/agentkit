package isolation

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// A host agent's "http" server, reached by an engine's mcpmgr.Manager as a
// host-routed server through MCPRoute over a link: the tool call is answered,
// the expired token is cured by the HOST's MCPAuth (one Reauth, its notices in
// the host's record as mcpmgr.AuthNotice), and the engine publishes no auth
// notice of its own and sees no token. With the link gone, the start is
// mcpmgr's *HostUnavailableError naming the server and the host.
func TestAHostsServerIsReachedAsAHostRoutedServerThroughMCPRoute(t *testing.T) {
	auth := &corpAuth{tok: "expired", next: "fresh"}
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

	m := mcpmgr.NewManager()
	defer m.Close()
	var mu sync.Mutex
	var notes []mcpmgr.Notification
	m.SetNotificationHandler(func(n mcpmgr.Notification) { mu.Lock(); notes = append(notes, n); mu.Unlock() })
	m.RegisterHost("laptop", MCPRoute(rh))
	if err := m.StartServer(t.Context(), mcpmgr.MCPConfig{ID: "corp", Name: "corp", Host: "laptop"}); err != nil {
		t.Fatalf("StartServer through the route: %v", err)
	}
	if out, err := m.CallTool(t.Context(), "corp", "search", nil); err != nil || out != "ok" {
		t.Fatalf("a tool call through the route: %q, %v", out, err)
	}

	for _, want := range []string{mcpmgr.MethodMCPAuthNeeded, mcpmgr.MethodMCPAuthDone} {
		select {
		case e := <-evs:
			if e.Kind != want || e.MCPAuth == nil || e.MCPAuth.Server != "corp" || e.MCPAuth.Status != 401 || e.MCPAuth.Outcome != "" {
				t.Errorf("host event %+v %+v, want %s for corp, 401, no failure", e, e.MCPAuth, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s in the host's record", want)
		}
	}
	auth.mu.Lock()
	if auth.reauths != 1 {
		t.Errorf("the host ran Reauth %d time(s), want 1", auth.reauths)
	}
	auth.mu.Unlock()
	mu.Lock()
	for _, n := range notes {
		if _, ok := mcpmgr.AuthNoticeOf(n); ok {
			t.Errorf("the engine published %s: the host answered the challenge itself", n.Method)
		}
		if strings.Contains(n.Method+" "+strings.Join(mapStrings(n.Params), " "), "fresh") {
			t.Errorf("a token reached the engine: %+v", n)
		}
	}
	mu.Unlock()

	rh.Close()
	err = m.StartServer(t.Context(), mcpmgr.MCPConfig{ID: "corp2", Name: "corp", Host: "laptop"})
	var hu *mcpmgr.HostUnavailableError
	if !errors.As(err, &hu) || !errors.Is(err, mcpmgr.ErrHostUnavailable) || hu.Server != "corp" || hu.Host != "laptop" {
		t.Errorf("a route whose link is closed: %v, want *mcpmgr.HostUnavailableError naming corp on laptop", err)
	}
}

func mapStrings(m map[string]any) []string {
	var out []string
	for k, v := range m {
		s, _ := v.(string)
		out = append(out, k+"="+s)
	}
	return out
}
