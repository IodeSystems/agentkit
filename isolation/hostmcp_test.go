package isolation

// Host.MCP and Host.MCPList (hostmcp.go): the root box's MCP servers
// granted on their own, without the root exec Root needs. The fakes are
// mcp_test.go's: corpMCP counts every connection, mcpLink records every byte
// the link carries.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// grantBook is a host's grants: session → the servers it may open. The
// owner's own (not Sideways) calls pass; root exec is granted to no one.
// It keeps every Access it was asked about.
type grantBook struct {
	mu     sync.Mutex
	grants map[string][]string
	asked  []Access
}

func (g *grantBook) az(_ context.Context, a Access) (Decision, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, a)
	if !a.Sideways {
		return Decision{Verdict: Allow}, nil
	}
	if a.Op == "mcp.open" && slices.Contains(g.grants[a.Who.ID], a.Target) {
		return Decision{Verdict: Allow}, nil
	}
	return Decision{Verdict: Deny, Reason: "not granted"}, nil
}

func (g *grantBook) askedOp(op, target string) []Access {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Access
	for _, a := range g.asked {
		if a.Op == op && a.Target == target {
			out = append(out, a)
		}
	}
	return out
}

// newGrantHost is the laptop with two root servers: corp (http, relayed,
// tok) and lan (stdio: cat, which echoes each line), decided by g.
func newGrantHost(t *testing.T, tok string, auth *corpAuth, g *grantBook) *corpHost {
	t.Helper()
	f, ts := newCorpMCP(t, tok)
	cfg := LocalHostConfig{Root: LocalConfig{MCP: []MCPServer{
		{Name: "corp", URL: ts.URL, Transport: MCPHTTP},
		{Name: "lan", Command: []string{catPath(t)}},
	}}}
	if g != nil {
		cfg.Authorizer = g.az
	}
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

// catPath is cat, absolute: the root box's exec env is empty (no PATH).
func catPath(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("cat")
	if err != nil {
		t.Skip("no cat")
	}
	return p
}

// ended waits for rw's next read to fail, bounded: a conn that should have
// ended and did not is a test failure, not a hung test.
func ended(t *testing.T, rw io.Reader) error {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, rw)
		if err == nil {
			err = io.EOF // Copy reports a clean end as nil
		}
		got <- err
	}()
	select {
	case err := <-got:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the conn did not end")
	}
	return nil
}

func entryNames(es []MCPEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Name)
	}
	slices.Sort(out)
	return out
}

func TestAGrantedSessionOpensAServerWithoutHoldingRootExec(t *testing.T) {
	g := &grantBook{grants: map[string][]string{"session:granted": {"corp"}}}
	c := newGrantHost(t, "tok", &corpAuth{tok: "tok"}, g)
	rh := c.remote(t, RemoteHostOptions{})
	ctx := WithSession(t.Context(), "granted")

	conn, err := rh.MCP(ctx, "corp")
	if err != nil {
		t.Fatal(err)
	}
	if conn.URL != "" || conn.Dial != nil {
		t.Errorf("host.mcp offered a way around the relay: %+v", conn)
	}
	m := newMCPClient(t, conn)
	m.initialize()
	if r := m.call(2, "echo"); r["error"] != nil {
		t.Fatalf("%s", r["error"])
	}
	// It holds no root exec: Root is still refused to it.
	if _, err := rh.Root(ctx); !errors.Is(err, ErrDenied) {
		t.Fatalf("the granted session took a root handle: %v", err)
	}
	// The gate it went through is mcp.open's, as the implementor grants it.
	asked := g.askedOp("mcp.open", "corp")
	if len(asked) != 1 {
		t.Fatalf("mcp.open on corp asked %d times", len(asked))
	}
	a := asked[0]
	if a.Who.ID != "session:granted" || a.Who.Kind != SessionOf || a.Link.ID != "unix:owner" || a.Link.Kind != UnixPeer ||
		a.Box != "root" || !a.Sideways || a.TargetProvided == nil || a.TargetProvided.Kind != KindHost {
		t.Errorf("the Access is not mcp.open's on the root box: %+v", a)
	}
	if len(g.askedOp(OpRootExec, "")) == 0 {
		t.Error("Root's refusal was not root exec's gate")
	}
	list, err := rh.MCPList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0] != (MCPEntry{Name: "corp", Transport: MCPHTTP}) {
		t.Errorf("the granted session's list: %+v", list)
	}
}

func TestANonGrantedSessionIsDeniedAndMCPListHidesTheServer(t *testing.T) {
	auth := &corpAuth{tok: "tok"}
	g := &grantBook{grants: map[string][]string{"session:granted": {"corp"}}}
	c := newGrantHost(t, "tok", auth, g)
	rh := c.remote(t, RemoteHostOptions{})
	ctx := WithSession(t.Context(), "other")

	for _, name := range []string{"corp", "lan", "missing"} {
		if _, err := rh.MCP(ctx, name); !errors.Is(err, ErrDenied) {
			t.Errorf("a non-granted session opened %s: %v", name, err)
		}
	}
	list, err := rh.MCPList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("the list showed a non-granted session %v", entryNames(list))
	}
	// The owner's own list is every server, with its transport resolved.
	all, err := rh.MCPList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(entryNames(all), []string{"corp", "lan"}) {
		t.Errorf("the owner's list: %+v", all)
	}
	for _, e := range all {
		if e.Name == "lan" && e.Transport != MCPStdio {
			t.Errorf("lan's transport is %q, not inferred stdio", e.Transport)
		}
	}
	// A refused open dialed nothing and ran no hook.
	headers, reauths := auth.counts()
	c.f.mu.Lock()
	if c.f.dials != 0 || headers != 0 || reauths != 0 {
		t.Errorf("a refused open reached the server: %d dials, %d Headers, %d Reauths", c.f.dials, headers, reauths)
	}
	c.f.mu.Unlock()

	// In process, with no Authorizer, a session is Sideways and refused,
	// and sees nothing: fail closed.
	h, err := NewLocalHost(LocalHostConfig{Root: LocalConfig{MCP: []MCPServer{{Name: "lan", Command: []string{catPath(t)}}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	sess := WithIdentity(t.Context(), Identity{ID: "session:s", Kind: SessionOf})
	if _, err := h.MCP(sess, "lan"); !errors.Is(err, ErrDenied) {
		t.Errorf("no Authorizer, a session opened lan: %v", err)
	}
	if l, err := h.MCPList(sess); err != nil || len(l) != 0 {
		t.Errorf("no Authorizer, a session's list: %v %v", l, err)
	}
	if l, err := h.MCPList(WithIdentity(t.Context(), Identity{ID: "carl", Owner: true})); err != nil || len(l) != 1 {
		t.Errorf("the owner's in-process list: %v %v", l, err)
	}
}

// Root is unchanged: OpRootExec, owner-only by default, whatever MCP grants.
func TestRootIsStillDeniedToASessionGrantedOnlyMCP(t *testing.T) {
	g := &grantBook{grants: map[string][]string{"session:granted": {"corp", "lan"}}}
	c := newGrantHost(t, "tok", &corpAuth{tok: "tok"}, g)
	rh := c.remote(t, RemoteHostOptions{})
	ctx := WithSession(t.Context(), "granted")
	if _, err := rh.MCP(ctx, "lan"); err != nil {
		t.Fatal(err)
	}
	if _, err := rh.Root(ctx); !errors.Is(err, ErrDenied) {
		t.Fatalf("Root over the link: %v", err)
	}
	if _, err := c.h.Root(WithIdentity(t.Context(), Identity{ID: "session:granted", Kind: SessionOf})); !errors.Is(err, ErrDenied) {
		t.Fatalf("Root in process: %v", err)
	}
	for _, a := range g.askedOp(OpRootExec, "") {
		if !a.Sideways || a.Who.ID != "session:granted" {
			t.Errorf("root exec asked as %+v", a)
		}
	}
	if len(g.askedOp(OpRootExec, "")) != 2 {
		t.Errorf("root exec's gate ran %d times for two Roots", len(g.askedOp(OpRootExec, "")))
	}
	// The owner still has it.
	if _, err := rh.Root(t.Context()); err != nil {
		t.Errorf("the owner's Root: %v", err)
	}
}

// Through host.mcp too the credential stays on the host: across a Reauth,
// neither token appears in any frame either way (stream bytes decoded), or
// in the listing.
func TestTheTokenNeverCrossesTheLinkThroughHostMCP(t *testing.T) {
	const old, fresh = "tok-expired-3b7d", "tok-fresh-c41e"
	auth := &corpAuth{tok: old, next: fresh}
	g := &grantBook{grants: map[string][]string{"session:granted": {"corp"}}}
	c := newGrantHost(t, fresh, auth, g)
	rh := c.remote(t, RemoteHostOptions{})
	ctx := WithSession(t.Context(), "granted")
	conn, err := rh.MCP(ctx, "corp")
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
	list, err := rh.MCPList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ls, _ := json.Marshal(list)
	if strings.Contains(string(ls), c.ts.URL) {
		t.Errorf("the listing carried the server's URL: %s", ls)
	}
	where := append(c.l.carried(t), string(ls))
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

// aw4 (a): a conn whose link drops ends, with the host named, and never
// hangs; it matches ErrGone too when the drop is final (NoRedial).
func TestALinkDropMidConnIsHostUnavailableNotAHang(t *testing.T) {
	g := &grantBook{grants: map[string][]string{"session:granted": {"corp"}}}
	c := newGrantHost(t, "tok", &corpAuth{tok: "tok"}, g)
	for _, noRedial := range []bool{true, false} {
		t.Run(fmt.Sprintf("noredial=%v", noRedial), func(t *testing.T) {
			c.l.unreachable.Store(false)
			rh := c.remote(t, RemoteHostOptions{NoRedial: noRedial})
			ctx := WithSession(t.Context(), "granted")
			conn, err := rh.MCP(ctx, "corp")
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
				if errors.Is(err, ErrGone) != noRedial {
					t.Errorf("ErrGone is %v under NoRedial=%v: %v", !noRedial, noRedial, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the stream did not end when the link dropped")
			}
			if _, err := m.rw.Write([]byte("{}\n")); !errors.As(err, &hu) {
				t.Errorf("a write after the drop: %v", err)
			}
			if _, err := rh.MCP(ctx, "corp"); !errors.As(err, &hu) || hu.Host != "laptop" {
				t.Errorf("open with the host away: %v", err)
			}
			if _, err := rh.MCPList(ctx); !errors.As(err, &hu) {
				t.Errorf("list with the host away: %v", err)
			}
		})
	}
}

// aw4 (b): Close ends every conn the host handed out, in process, over a
// link, and through HostAgent.Close, and opens after it are refused.
func TestHostCloseEndsAnOpenMCPConn(t *testing.T) {
	owner := Identity{ID: "carl", Owner: true}
	lan := LocalConfig{MCP: []MCPServer{{Name: "lan", Command: []string{catPath(t)}}}}
	echo := func(t *testing.T, rw io.ReadWriter) {
		t.Helper()
		if _, err := rw.Write([]byte("ping\n")); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(rw).ReadString('\n')
		if err != nil || line != "ping\n" {
			t.Fatalf("echo: %q %v", line, err)
		}
	}

	t.Run("local", func(t *testing.T) {
		h, err := NewLocalHost(LocalHostConfig{Root: lan})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := h.MCP(WithIdentity(t.Context(), owner), "lan")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn.Stdio)
		h.Close()
		ended(t, conn.Stdio)
		if _, err := h.MCP(WithIdentity(t.Context(), owner), "lan"); !errors.Is(err, ErrClosed) {
			t.Errorf("an open after Close: %v", err)
		}
	})

	t.Run("hostagent", func(t *testing.T) {
		a, err := NewHostAgent(HostAgentConfig{Host: LocalHostConfig{Root: lan}})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := a.Host().MCP(WithIdentity(t.Context(), owner), "lan")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn.Stdio)
		a.Close()
		ended(t, conn.Stdio)
	})

	t.Run("remote", func(t *testing.T) {
		g := &grantBook{grants: map[string][]string{"session:granted": {"lan"}}}
		c := newGrantHost(t, "tok", nil, g)
		rh := c.remote(t, RemoteHostOptions{})
		conn, err := rh.MCP(WithSession(t.Context(), "granted"), "lan")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn.Stdio)
		// The host agent ends: the session's conn ends with it.
		c.h.Close()
		ended(t, conn.Stdio)

		// The client's own Close ends its conns too, as itself, not
		// as the host going away.
		c2 := newGrantHost(t, "tok", nil, g)
		rh2 := c2.remote(t, RemoteHostOptions{})
		conn2, err := rh2.MCP(WithSession(t.Context(), "granted"), "lan")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, conn2.Stdio)
		rh2.Close()
		if err := ended(t, conn2.Stdio); errors.Is(err, mcpmgr.ErrHostUnavailable) {
			t.Errorf("a conn the client closed reads as the host away: %v", err)
		}
	})
}

// verdictBook answers mcp.open per server: the owner's own calls pass.
func verdictBook(v map[string]Verdict) Authorizer {
	return func(_ context.Context, a Access) (Decision, error) {
		if !a.Sideways {
			return Decision{Verdict: Allow}, nil
		}
		if got, ok := v[a.Target]; ok {
			return Decision{Verdict: got, ID: "ask-" + a.Target}, nil
		}
		return Decision{Verdict: Deny}, nil
	}
}

func TestAPendingServerIsListedAskableAndADeniedOneIsNot(t *testing.T) {
	cat := catPath(t)
	h, err := NewLocalHost(LocalHostConfig{
		Root: LocalConfig{MCP: []MCPServer{
			{Name: "corp", Command: []string{cat}}, {Name: "lan", Command: []string{cat}}, {Name: "vault", Command: []string{cat}},
		}},
		Authorizer: verdictBook(map[string]Verdict{"corp": Pending, "lan": Allow, "vault": Deny}),
		Decisions:  &Decisions{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	list, err := servedOver(t, h, ownerLink, ServeHostConfig{}).MCPList(WithSession(t.Context(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	want := []MCPEntry{{Name: "corp", Transport: MCPStdio, Askable: true}, {Name: "lan", Transport: MCPStdio}}
	if !slices.Equal(list, want) {
		t.Errorf("the list: %+v, want %+v (Pending askable, Deny hidden)", list, want)
	}
}

func TestAHostMCPOpenIsRecordedInServeHostEvents(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{
		Root:       LocalConfig{MCP: []MCPServer{{Name: "lan", Command: []string{catPath(t)}}}},
		Authorizer: verdictBook(map[string]Verdict{"lan": Allow}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ev := &recorder{}
	rh := servedOver(t, h, ownerLink, ServeHostConfig{Events: ev.record})

	conn, err := rh.MCP(WithSession(t.Context(), "granted"), "lan")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Stdio.Close()
	if _, err := rh.MCP(WithSession(t.Context(), "refused"), "vault"); !errors.Is(err, ErrDenied) {
		t.Fatalf("the refused open: %v", err)
	}
	got := ev.of("access")
	if len(got) != 2 {
		t.Fatalf("recorded %d host.mcp opens, want 2: %+v", len(got), got)
	}
	ok, no := got[0], got[1]
	if ok.Access.Op != "mcp.open" || ok.Access.Target != "lan" || ok.Access.Who.ID != "session:granted" ||
		ok.Access.Link != ownerLink || ok.Access.Box != "root" || ok.Denied != "" {
		t.Errorf("the allowed open's record: %+v %+v", ok, ok.Access)
	}
	if no.Access.Op != "mcp.open" || no.Access.Target != "vault" || no.Access.Who.ID != "session:refused" || no.Denied == "" {
		t.Errorf("the refused open's record: %+v %+v", no, no.Access)
	}
}
