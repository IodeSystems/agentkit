package isolation

// Host.MCP and Host.MCPList: the host's MCP servers without its root box
// (dun and aw4, 2026-12-13). Before them a session reached the root box's
// servers only through Host.Root, which is gated as OpRootExec: granting a
// session the corporate MCP server meant granting it unconfined exec on the
// laptop. MCP hands out the conn and nothing else, so the two grants are
// separate decisions.
//
// The gate is mcp.open's, not a new op: an implementor's grant for "this
// session may use corp" already names Op "mcp.open" and Target "corp", and
// it means the same thing whether the session came through a root handle
// or here. A project server is still OpProjectMCP, Sideways for everyone.
//
// MCPList answers "which servers may I open", so it filters through the
// same gate: listing a server the caller may not open would leak the
// host's configuration (a server's name often names the customer). A
// server the Authorizer answers Pending for is listed Askable: the
// implementor chose to ask a person about it, so the caller may ask too,
// and naming it is the implementor's call, not a leak. It carries names
// and transports only; a URL is for the host agent, and headers never
// leave it (design §13).
//
// Record: over a link, every host.mcp open's decision is an "access" event
// in ServeHostConfig.Events, as a box's mcp.open is in ServeConfig.Events
// (Op, Who, Link, Target, and Denied when refused): granting a session a
// server without the root box must not also take its opens off the record.
//
// Lifetime (aw4): a conn is the host's to end. LocalHost.Close (and so
// HostAgent.Close) closes every conn MCP handed out, without waiting on
// them: a stuck server, or an HTTP relay's DELETE to a server that went
// quiet, must not hold up a host agent's shutdown. Over a link, a drop ends
// an open conn: its reads and writes return *mcpmgr.HostUnavailableError (it also
// matches ErrGone under RemoteHostOptions.NoRedial, where the drop is
// final), never a hang, since a conn does not survive a redial: the server
// side's state (a stdio process, an HTTP session) went with the link.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// MCPTransport is how a server is reached: MCPStdio, MCPDial or MCPHTTP.
type MCPTransport string

// MCPEntry is one server MCPList shows: what a caller needs to pick and
// speak to it. Transport is resolved (never ""): MCPHTTP and MCPStdio both
// come back from MCP as Stdio, MCPDial as Dial.
type MCPEntry struct {
	Name      string       `json:"name"`
	Transport MCPTransport `json:"transport"`
	// Askable: the Authorizer answered Pending, so an open asks a person
	// (and waits on Decisions). The listing itself asked nobody. False for
	// a server the caller may open now.
	Askable bool `json:"askable,omitempty"`
}

// transport is m's Transport with the inference MCPServer documents: ""
// is stdio for a Command, dial for a URL.
func (m MCPServer) transport() MCPTransport {
	switch {
	case m.Transport != "":
		return MCPTransport(m.Transport)
	case len(m.Command) > 0:
		return MCPStdio
	}
	return MCPDial
}

// rootMCPAccess is mcp.open's Access for m on the root box, built as the
// root box's served gate builds it (serve.go: gate), so a grant written for
// one matches the other: Target the server, the root box's labels,
// guarantees and Provided, and Sideways for every identity but the owner.
func (h *LocalHost) rootMCPAccess(ctx context.Context, m MCPServer) Access {
	who := IdentityFrom(ctx)
	info, _ := (&rootBox{LocalScope: h.root, h: h}).Info(ctx)
	a := Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: "mcp.open", Box: info.ID, Target: m.Name, Owner: info.Owner,
		TargetLabels: info.Spec.Labels, TargetGuarantees: info.Provided.Guarantees, TargetProvided: &info.Provided,
		Sideways: !who.Owner}
	if m.Source == "project" {
		a.Op, a.Sideways = OpProjectMCP, true
	}
	return a
}

// rootMCPServer is name's configuration on the root box; a name it does
// not hold is still gated (as mcp.open is), so a refused caller cannot
// tell a missing server from a forbidden one.
func (h *LocalHost) rootMCPServer(ctx context.Context, name string) MCPServer {
	list, _ := h.root.MCPServers(ctx)
	for _, m := range list {
		if m.Name == name {
			return m.MCPServer
		}
	}
	return MCPServer{Name: name}
}

// MCP opens the root box's server name for the caller (IdentityFrom ctx),
// gated as mcp.open: the gate runs before the server starts or the relay
// dials anything. The conn is the only thing handed out, so a session
// granted mcp.open on name never holds root exec. It lives until its own
// Close or the host's.
func (h *LocalHost) MCP(ctx context.Context, name string) (MCPConn, error) {
	if err := h.mcpOpen(ctx); err != nil {
		return MCPConn{}, err
	}
	m := h.rootMCPServer(ctx, name)
	a := h.rootMCPAccess(ctx, m)
	err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, a)
	if rec, ok := ctx.Value(mcpRecordKey{}).(func(Access, error)); ok {
		rec(a, err)
	}
	if err != nil {
		return MCPConn{}, err
	}
	conn, err := h.root.MCP(context.WithoutCancel(ctx), name)
	if err != nil {
		return MCPConn{}, err
	}
	if conn.Stdio != nil {
		held := &heldMCP{ReadWriteCloser: conn.Stdio, h: h}
		if err := h.holdMCP(held); err != nil {
			conn.Stdio.Close()
			return MCPConn{}, err
		}
		conn.Stdio = held
	}
	if dial := conn.Dial; dial != nil {
		conn.Dial = func(ctx context.Context) (Conn, error) {
			if err := h.mcpOpen(ctx); err != nil {
				return nil, err
			}
			c, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			held := &heldMCPConn{Conn: c, h: h}
			if err := h.holdMCP(held); err != nil {
				c.Close()
				return nil, err
			}
			return held, nil
		}
	}
	return conn, nil
}

// MCPList is the root box's servers the caller may open, each asked of
// mcp.open's gate with the Access MCP would ask with. A Pending answer is
// not waited on: the server is listed Askable (an open would ask a
// person), and the listing asks nobody. A Deny, or an Authorizer error,
// leaves it out.
func (h *LocalHost) MCPList(ctx context.Context) ([]MCPEntry, error) {
	if err := h.mcpOpen(ctx); err != nil {
		return nil, err
	}
	list, err := h.root.MCPServers(ctx)
	if err != nil {
		return nil, err
	}
	out := []MCPEntry{}
	for _, m := range list {
		switch peek(ctx, h.cfg.Authorizer, h.rootMCPAccess(ctx, m.MCPServer)) {
		case Allow:
			out = append(out, MCPEntry{Name: m.Name, Transport: m.transport()})
		case Pending:
			out = append(out, MCPEntry{Name: m.Name, Transport: m.transport(), Askable: true})
		}
	}
	return out, nil
}

// mcpRecordKey carries host.mcp's recorder to the Host's gate: the Host
// builds the Access and decides, so only it can hand the record the
// Access it decided with (a grant's labels and Provided included).
type mcpRecordKey struct{}

func (h *LocalHost) mcpOpen(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	return nil
}

// holdMCP records c for Close, or refuses it when Close already ran (the
// open raced it): a conn is never handed out past the host's end.
func (h *LocalHost) holdMCP(c io.Closer) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	if h.mcpConns == nil {
		h.mcpConns = map[io.Closer]bool{}
	}
	h.mcpConns[c] = true
	return nil
}

func (h *LocalHost) dropMCP(c io.Closer) {
	h.mu.Lock()
	delete(h.mcpConns, c)
	h.mu.Unlock()
}

// closeMCPConns closes each conn on its own goroutine and returns at once:
// Close does not wait on a server that is slow to end (a relay's DELETE is
// bounded by its own timeout, a stdio process by SIGKILL).
func closeMCPConns(conns map[io.Closer]bool) {
	for c := range conns {
		go c.Close()
	}
}

// heldMCP is a Stdio conn LocalHost.Close will end.
type heldMCP struct {
	io.ReadWriteCloser
	h    *LocalHost
	once sync.Once
	err  error
}

func (c *heldMCP) Close() error {
	c.once.Do(func() {
		c.h.dropMCP(c)
		c.err = c.ReadWriteCloser.Close()
	})
	return c.err
}

// heldMCPConn is a dialed conn LocalHost.Close will end.
type heldMCPConn struct {
	net.Conn
	h    *LocalHost
	once sync.Once
	err  error
}

func (c *heldMCPConn) Close() error {
	c.once.Do(func() {
		c.h.dropMCP(c)
		c.err = c.Conn.Close()
	})
	return c.err
}

// hostMCPParams is host.mcp's: Stream carries the conn (a stdio or http
// server's messages, or one dialed connection when Dial).
type hostMCPParams struct {
	As     string         `json:"as,omitempty"`
	Via    *forwardedCall `json:"via,omitempty"` // as hostParams.Via
	Name   string         `json:"name"`
	Stream uint64         `json:"stream,omitempty"`
	Dial   bool           `json:"dial,omitempty"`
}

type hostMCPResult struct {
	Transport MCPTransport `json:"transport"`
	URL       string       `json:"url,omitempty"`
}

// handleMCP serves host.mcp and host.mcp-list. The Host decides (ctx
// carries the identity and link): ServeHost only carries the conn.
func (s *hostServer) handleMCP(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	if method == "host.mcp-list" {
		return s.h.MCPList(ctx)
	}
	var in hostMCPParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	rctx, recorded := s.recordingMCP(ctx, in.Name)
	conn, err := s.h.MCP(rctx, in.Name)
	recorded(err)
	if err != nil {
		return nil, err
	}
	if conn.Stdio != nil {
		if in.Dial {
			conn.Stdio.Close()
			return nil, fmt.Errorf("isolation: %s is not a dial server", in.Name)
		}
		// pipe closes the conn when the link (and so the stream) ends.
		go pipe(conn.Stdio, p.AcceptStream(in.Stream, false))
		return hostMCPResult{Transport: MCPStdio}, nil
	}
	if !in.Dial {
		return hostMCPResult{Transport: MCPDial, URL: conn.URL}, nil
	}
	c, err := conn.Dial(ctx)
	if err != nil {
		return nil, err
	}
	go pipe(c, p.AcceptStream(in.Stream, false))
	return hostMCPResult{Transport: MCPDial}, nil
}

// recordingMCP is ctx with host.mcp's recorder, and the call to make once
// the Host's MCP returns. The Host's gate records its decision through
// the recorder, with the Access it decided with. A Host that never calls
// it (one outside this package, a RemoteHost relaying to another host
// agent) gets the open recorded by done, with the Access the link knows,
// so no open goes unrecorded; an error other than a denial there is not a
// decision and is not recorded.
func (s *hostServer) recordingMCP(ctx context.Context, name string) (context.Context, func(error)) {
	if s.cfg.Events == nil {
		return ctx, func(error) {}
	}
	var mu sync.Mutex
	recorded := false
	rec := func(a Access, err error) {
		mu.Lock()
		defer mu.Unlock()
		if recorded {
			return
		}
		recorded = true
		ev := Event{Kind: "access", Access: &a}
		if err != nil {
			ev.Denied = err.Error()
		}
		s.cfg.Events(ev)
	}
	who := IdentityFrom(ctx)
	done := func(err error) {
		if err == nil || errors.Is(err, ErrDenied) {
			rec(Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: "mcp.open", Target: name, Sideways: !who.Owner}, err)
		}
	}
	return context.WithValue(ctx, mcpRecordKey{}, rec), done
}

// MCP opens the host's root box server name over the link (host.mcp), as
// the session ctx names (WithSession) or RemoteHostOptions.As. The host
// gates it as mcp.open; no root handle is taken. With the link down the
// open is a *mcpmgr.HostUnavailableError naming RemoteHostOptions.Name, and a
// drop while the conn is open ends it the same way: reads and writes
// return *mcpmgr.HostUnavailableError (also ErrGone under NoRedial), never a
// hang. A redial does not revive it: open it again. Close ends it.
func (rh *RemoteHost) MCP(ctx context.Context, name string) (MCPConn, error) {
	as, via := rh.as(ctx), rh.via(ctx)
	p := rh.peer()
	st := p.OpenStream(false)
	var out hostMCPResult
	if err := p.Call(ctx, "host.mcp", hostMCPParams{As: as, Via: via, Name: name, Stream: st.ID()}, &out); err != nil {
		st.Close()
		return MCPConn{}, rh.mcpUnavailable(p, err)
	}
	if out.Transport != MCPDial {
		return MCPConn{Stdio: &remoteMCPStream{rwc: streamRWC{st}, rh: rh, p: p}}, nil
	}
	st.Close()
	return MCPConn{URL: out.URL, Dial: func(ctx context.Context) (Conn, error) {
		p := rh.peer()
		s := p.OpenStream(false)
		if err := p.Call(ctx, "host.mcp", hostMCPParams{As: as, Via: via, Name: name, Stream: s.ID(), Dial: true}, nil); err != nil {
			s.Close()
			return nil, rh.mcpUnavailable(p, err)
		}
		return &remoteMCPConn{Conn: streamConn{s}, s: remoteMCPStream{rwc: streamRWC{s}, rh: rh, p: p}}, nil
	}}, nil
}

// MCPList is the host's root box servers this caller may open
// (host.mcp-list): the host filters, so a server the caller may not open
// never crosses the link.
func (rh *RemoteHost) MCPList(ctx context.Context) ([]MCPEntry, error) {
	p := rh.peer()
	var out []MCPEntry
	if err := p.Call(ctx, "host.mcp-list", hostParams{As: rh.as(ctx)}, &out); err != nil {
		return nil, rh.mcpUnavailable(p, err)
	}
	return out, nil
}

// mcpUnavailable is unavailable, matching ErrGone too under NoRedial: that
// drop is final, as it is for the boxes.
func (rh *RemoteHost) mcpUnavailable(p *Peer, err error) error {
	err = rh.unavailable(p, err)
	var hu *mcpmgr.HostUnavailableError
	if rh.opts.NoRedial && errors.As(err, &hu) && !errors.Is(err, ErrGone) {
		return &mcpmgr.HostUnavailableError{Server: hu.Server, Host: hu.Host, Err: fmt.Errorf("%w: %w", ErrGone, hu.Err)}
	}
	return err
}

// remoteMCPStream is an open conn's stream with the host's reach in its
// errors: a link that drops fails it with ErrClosed (Peer.fail), which is
// the host being unreachable, not the server ending (that is io.EOF).
type remoteMCPStream struct {
	rwc    io.ReadWriteCloser
	rh     *RemoteHost
	p      *Peer
	closed atomic.Bool
}

func (s *remoteMCPStream) wrap(err error) error {
	if err == nil || s.closed.Load() || errors.Is(err, io.EOF) {
		return err
	}
	s.rh.mu.Lock()
	closed := s.rh.closed
	s.rh.mu.Unlock()
	if closed {
		// The caller closed the host: not the host going away.
		return ErrClosed
	}
	return s.rh.mcpUnavailable(s.p, err)
}

func (s *remoteMCPStream) Read(b []byte) (int, error) {
	n, err := s.rwc.Read(b)
	return n, s.wrap(err)
}

func (s *remoteMCPStream) Write(b []byte) (int, error) {
	n, err := s.rwc.Write(b)
	return n, s.wrap(err)
}

func (s *remoteMCPStream) Close() error {
	s.closed.Store(true)
	return s.rwc.Close()
}

// remoteMCPConn is a dialed conn with remoteMCPStream's errors.
type remoteMCPConn struct {
	Conn
	s remoteMCPStream
}

func (c *remoteMCPConn) Read(b []byte) (int, error)  { return c.s.Read(b) }
func (c *remoteMCPConn) Write(b []byte) (int, error) { return c.s.Write(b) }
func (c *remoteMCPConn) Close() error                { return c.s.Close() }
