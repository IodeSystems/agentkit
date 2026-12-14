package isolation

// Serving a Scope on a link: the wire methods (wire.go) mapped onto a Scope,
// with the decisions the serving side owns: who the caller is (the link's
// Identity), owner-only operations, the Authorizer for anything sideways,
// and the record of what was allowed or denied.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// ServeConfig is a served scope's decisions.
type ServeConfig struct {
	Scope Scope
	// Tree, when the scope has trees (a Box or LocalScope), serves
	// tree.push and tree.changes.
	Tree interface {
		PushTree(ctx context.Context, dir string, r io.Reader) error
		Changes(ctx context.Context, dir string, w io.Writer) ([]string, error)
	}
	// Box names the scope in Access and events.
	Box string
	// Owner is the Identity.ID of the session that owns the scope. A link
	// owns the scope (owns) when it is that session, when it is the host's
	// owner (Identity.Owner: the person owns every box on their host), or
	// when Owner is empty (a box agent, whose only link is its host agent,
	// which decided already). Every other link is Sideways: each of its
	// calls goes to the Authorizer, and owner-only calls are refused.
	Owner string
	// Root marks the host's root box: Exec and FS run unconfined. The root
	// box is the PERSON's, not a session's: only Identity.Owner owns it
	// (Owner is ignored), so EVERY call from anyone else is Sideways, for
	// the Authorizer; exec and fs ones as OpRootExec.
	Root bool
	// Hostname is the scope's own hostname, as Lookup inside it reads it
	// (BoxInfo.Hostname: a docker box's container name); "" is this
	// process's. The lookup gate decides which refs name the scope's
	// loopback by it, so a ref the box takes as local is gated as a dial.
	Hostname string
	// Labels are the scope's box's labels (Access.TargetLabels).
	Labels     map[string]string
	Guarantees []Guarantee
	// Provided is the scope's box's Provided, with provenance
	// (Access.TargetProvided): nil when the server does not know it.
	Provided   *Provided
	Authorizer Authorizer
	Decisions  *Decisions
	// Events is the record access events are kept in (nil: none kept): it
	// stores the event, gives it its Seq (and Time) and returns it as
	// stored. LocalScope.Record is one. It is the store, not a listener:
	// a host that wants to watch subscribes to Scope.Events.
	Events func(Event) Event
	// Init, for a box agent, takes the host agent's box.init.
	Init func(ctx context.Context, params json.RawMessage) error

	// ws serves ws.* (workspaces.go): a box agent's own workspaces, or a
	// host's Box's. nil: ws.* is not implemented here.
	ws workspaceSource
	// wsName is set on a workspace's own server (ws.call): Access names it.
	wsName string
	// link, when set, is the transport identity Access.Link names instead
	// of the link's own: a fleet member's handle, opened for the caller a
	// manager forwarded (ServeHostConfig.Forwarded).
	link *Identity
	// via, when set, is Access.Via: the fleet manager's link the handle
	// was opened on (ServeHostConfig.Forwarded).
	via *Identity
	// agent is set by ServeBoxAgent only: the box agent's own scope, for
	// the host agent's res.* calls (resourceagent.go). A host's handle
	// server never has one, so a client cannot reach them.
	agent *LocalScope
}

// ServeScope answers a link's calls from cfg.Scope. It returns at once; the
// link serves until it closes.
func ServeScope(rw io.ReadWriteCloser, role string, id Identity, cfg ServeConfig) *Peer {
	s := newServer(cfg, nil)
	return Accept(rw, role, id, s.handle)
}

// newServer is one served scope. who, when set, is the identity its calls
// are decided as (a Host handle's opener, on a link several share);
// otherwise the link's.
func newServer(cfg ServeConfig, who *Identity) *server {
	return &server{cfg: cfg, who: who, procs: map[string]*servedProc{}, exposes: map[string]io.Closer{},
		wss: map[string]*server{}}
}

type server struct {
	cfg     ServeConfig
	who     *Identity
	mu      sync.Mutex
	procs   map[string]*servedProc
	exposes map[string]io.Closer
	nextX   int
	// wss is each workspace's own server on this link (ws.call): its
	// procs and exposures are the link's in that workspace.
	wss map[string]*server
}

// recorded ops: what the record keeps an access event for (not every
// stat, or the record is noise).
var recordedOps = map[string]bool{
	"exec.start": true, "exec.job": true, "fs.write": true, "fs.remove": true, "fs.put": true,
	"fs.get": true, "fs.edit": true, "tree.push": true, "tree.changes": true, "tree.export": true, "tree.import": true,
	"net.dial": true, "net.expose": true, "mcp.open": true, "mcp.set": true,
	"workspace.start": true, "workspace.end": true, OpSecretUse: true, OpSetLimits: true, OpRaiseLimits: true,
}

// ownerOnly ops change configuration.
var ownerOnly = map[string]bool{"mcp.set": true, "tree.export": true, "tree.import": true}

// owns is the ONE ownership predicate (ServeConfig.Owner).
func (s *server) owns(id Identity) bool {
	if s.cfg.Root {
		return id.Owner
	}
	return id.Owner || s.cfg.Owner == "" || id.ID == s.cfg.Owner
}

// linkOf is the transport identity this server's calls are decided with:
// the link's, or the one a fleet manager forwarded for the handle's opener.
func (s *server) linkOf(p *Peer) Identity {
	if s.cfg.link != nil {
		return *s.cfg.link
	}
	return p.Identity
}

// gate decides one call. Every method that reads or changes the scope goes
// through it, listings and the event record included (they name paths,
// argv and peers). Only calls on a link's OWN handles skip it: procs,
// exposures and streams belong to the link that made them (per-link maps),
// so another link cannot name them.
func (s *server) gate(ctx context.Context, p *Peer, op, target string, extra func(*Access)) error {
	id := p.Identity
	if s.who != nil {
		id = *s.who
	}
	a := Access{Who: id, Link: s.linkOf(p), TargetLabels: s.cfg.Labels, Op: op, Box: s.cfg.Box, Target: target,
		Owner: s.cfg.Owner, TargetGuarantees: s.cfg.Guarantees, TargetProvided: s.cfg.Provided.copy(), Workspace: s.cfg.wsName}
	a.Sideways = !s.owns(id)
	if s.cfg.via != nil {
		a.Via = *s.cfg.via
	}
	unconfined := false
	if s.cfg.Root && isRootOp(op) {
		unconfined = true
		if !id.Owner {
			a.Op, a.Sideways = OpRootExec, true
		}
	}
	if extra != nil {
		extra(&a)
	}
	var err error
	if ownerOnly[op] && !s.owns(id) {
		err = fmt.Errorf("%w: %s is the owner's", ErrDenied, op)
	} else {
		err = authorize(ctx, s.cfg.Authorizer, s.cfg.Decisions, a)
	}
	if s.cfg.Events != nil && (recordedOps[op] || err != nil) {
		kind := "access"
		if op == OpSecretUse {
			kind = "secret.use" // by ref only: Target is the Ref
		}
		ev := Event{Kind: kind, Access: &a, Unconfined: unconfined}
		if err != nil {
			ev.Denied = err.Error()
		}
		s.cfg.Events(ev)
	}
	return err
}

func isRootOp(op string) bool {
	switch op {
	case "exec.start", "exec.job", "fs.read", "fs.write", "fs.stat", "fs.readdir", "fs.remove",
		"fs.put", "fs.get", "fs.edit", "fs.watch", "tree.push", "tree.changes", "scope.lookup":
		return true
	}
	return false
}

type execStartParams struct {
	Spec   ExecSpec `json:"spec"`
	Stdin  uint64   `json:"stdin,omitempty"`
	Stdout uint64   `json:"stdout,omitempty"`
	Stderr uint64   `json:"stderr,omitempty"`
	// Keyboard is a stdin stream for Process.Stdin (no ExecSpec.Stdin).
	Keyboard uint64 `json:"keyboard,omitempty"`
}

type procParams struct {
	Proc string  `json:"proc"`
	Sig  int     `json:"sig,omitempty"`
	Size PtySize `json:"size,omitzero"`
	Name string  `json:"name,omitempty"`
	ID   string  `json:"id,omitempty"`
	From int64   `json:"from,omitempty"`
	Out  uint64  `json:"out,omitempty"`
	Keys uint64  `json:"keys,omitempty"`
}

type fsParams struct {
	Path      string      `json:"path"`
	Off       int64       `json:"off,omitempty"`
	Limit     int64       `json:"limit,omitempty"`
	Data      []byte      `json:"data,omitempty"`
	Perm      fs.FileMode `json:"perm,omitempty"`
	Recursive bool        `json:"recursive,omitempty"`
	Stream    uint64      `json:"stream,omitempty"`
	Edits     []Edit      `json:"edits,omitempty"`
	Expect    string      `json:"expect,omitempty"`
}

type lookupParams struct {
	Refs []string      `json:"refs"`
	Opts LookupOptions `json:"opts"`
}

type netParams struct {
	Network string `json:"network"`
	Addr    string `json:"addr"`
	Stream  uint64 `json:"stream,omitempty"`
	Expose  string `json:"expose,omitempty"`
}

func (s *server) handle(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	switch method {
	case "box.init":
		if s.cfg.Init == nil {
			return nil, fmt.Errorf("%w: box.init", ErrNotImplemented)
		}
		return nil, s.cfg.Init(ctx, raw)

	case "exec.start":
		var in execStartParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if len(in.Spec.Argv) == 0 {
			return nil, errors.New("isolation: no command")
		}
		if err := s.gate(ctx, p, method, in.Spec.Argv[0], nil); err != nil {
			return nil, err
		}
		// Each SecretRef is its own decision (OpSecretUse, Target the
		// Ref), recorded by ref only, before anything is resolved; the
		// host that resolves them is told so and does not ask again. The
		// exec's ctx carries who asked, for the host's own record.
		execCtx := linkCtx(p)
		if refs := in.Spec.SecretRefs; len(refs) > 0 {
			if err := checkSecretRefs(refs); err != nil {
				return nil, err
			}
			for _, r := range refs {
				if err := s.gate(ctx, p, OpSecretUse, r.Ref, nil); err != nil {
					return nil, err
				}
			}
			id := p.Identity
			if s.who != nil {
				id = *s.who
			}
			execCtx = withSecretsGated(WithIdentity(withLink(execCtx, s.linkOf(p)), id))
		}
		spec := in.Spec
		var outs []*Stream
		var stdin *Stream
		if in.Stdin != 0 {
			stdin = p.AcceptStream(in.Stdin, false)
			spec.Stdin = stdin
		}
		if in.Stdout != 0 {
			st := p.AcceptStream(in.Stdout, false)
			spec.Stdout, outs = st, append(outs, st)
		}
		if in.Stderr != 0 {
			st := p.AcceptStream(in.Stderr, false)
			spec.Stderr, outs = st, append(outs, st)
		}
		// The exec outlives this call (Wait is its own), so its ctx is the
		// link's, not the call's.
		proc, err := s.cfg.Scope.Exec(execCtx, spec)
		if err != nil {
			return nil, err
		}
		h := s.keep(proc, outs)
		if stdin != nil {
			s.mu.Lock()
			s.procs[h].ins = append(s.procs[h].ins, stdin)
			s.mu.Unlock()
		}
		if in.Keyboard != 0 {
			s.keyboard(p, in.Keyboard, proc, spec.Pty == nil)
		}
		return map[string]string{"proc": h}, nil

	case "exec.job":
		var in procParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.ID, nil); err != nil {
			return nil, err
		}
		var out io.Writer
		var outs []*Stream
		if in.Out != 0 {
			st := p.AcceptStream(in.Out, false)
			out, outs = st, []*Stream{st}
		}
		proc, err := s.cfg.Scope.Job(ctx, in.ID, in.From, out)
		if err != nil {
			return nil, err
		}
		h := s.keep(proc, outs)
		if in.Keys != 0 {
			pty := false
			if js, err := s.cfg.Scope.Jobs(ctx); err == nil {
				for _, j := range js {
					pty = pty || (j.ID == in.ID && j.Pty)
				}
			}
			s.keyboard(p, in.Keys, proc, !pty)
		}
		return map[string]string{"proc": h}, nil

	case "exec.wait":
		proc, _, err := s.proc(raw)
		if err != nil {
			return nil, err
		}
		st, err := proc.p.Wait()
		for _, o := range proc.outs {
			_ = o.CloseWrite()
		}
		for _, in := range proc.ins {
			_ = in.Close() // the process is done reading it
		}
		s.mu.Lock()
		delete(s.procs, proc.handle)
		s.mu.Unlock()
		return st, err

	case "exec.signal", "exec.resize", "exec.background", "exec.detach":
		proc, in, err := s.proc(raw)
		if err != nil {
			return nil, err
		}
		switch method {
		case "exec.signal":
			return nil, proc.p.Signal(syscall.Signal(in.Sig))
		case "exec.resize":
			return nil, proc.p.Resize(in.Size)
		case "exec.background":
			return nil, proc.p.Background(in.Name)
		default:
			err := proc.p.Detach()
			for _, o := range proc.outs {
				_ = o.CloseWrite()
			}
			return nil, err
		}

	case "exec.jobs":
		if err := s.gate(ctx, p, method, "", nil); err != nil {
			return nil, err
		}
		return s.cfg.Scope.Jobs(ctx)

	case "fs.read", "fs.write", "fs.stat", "fs.readdir", "fs.remove", "fs.put", "fs.get", "fs.edit", "fs.watch":
		var in fsParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.Path, nil); err != nil {
			return nil, err
		}
		sc := s.cfg.Scope
		switch method {
		case "fs.read":
			b, err := sc.ReadFile(ctx, in.Path, in.Off, in.Limit)
			return map[string][]byte{"data": b}, err
		case "fs.write":
			return nil, sc.WriteFile(ctx, in.Path, in.Data, in.Perm)
		case "fs.stat":
			return sc.Stat(ctx, in.Path)
		case "fs.readdir":
			return sc.ReadDir(ctx, in.Path)
		case "fs.remove":
			return nil, sc.Remove(ctx, in.Path, in.Recursive)
		case "fs.put":
			st := p.AcceptStream(in.Stream, false)
			defer st.Close()
			return sc.Put(ctx, in.Path, st, in.Perm)
		case "fs.get":
			st := p.AcceptStream(in.Stream, false)
			sum, err := sc.Get(ctx, in.Path, st)
			_ = st.CloseWithError(err)
			return sum, err
		case "fs.edit":
			return sc.Edit(ctx, in.Path, in.Edits, in.Expect)
		default: // fs.watch: events as JSON lines on the stream until canceled
			st := p.AcceptStream(in.Stream, false)
			defer st.CloseWrite()
			enc := json.NewEncoder(st)
			return nil, sc.Watch(ctx, in.Path, func(e FileEvent) { _ = enc.Encode(e) })
		}

	case "tree.push", "tree.changes":
		var in treeParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if s.cfg.Tree == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		if err := checkEncoding(in.Encoding); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.Dir, nil); err != nil {
			return nil, err
		}
		st := p.AcceptStream(in.Stream, false)
		if method == "tree.push" {
			defer st.Close()
			// This end's limits, whatever the far end sent: decoded and
			// bounded before the Tree sees a byte (treewire.go).
			tr, err := treeReader(st, in.Encoding, p.cfg.link)
			if err != nil {
				return nil, err
			}
			err = s.cfg.Tree.PushTree(ctx, in.Dir, tr)
			if lerr := tr.limitErr(); lerr != nil {
				return nil, lerr // the cause; the Tree's error only quotes it
			}
			return nil, err
		}
		w := treeWriter(st, in.Encoding)
		deleted, err := s.cfg.Tree.Changes(ctx, in.Dir, w)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		_ = st.CloseWithError(err)
		return map[string][]string{"deleted": deleted}, err

	case "tree.export", "tree.import":
		return s.treeMove(ctx, p, method, raw) // a workspace move's (movetree.go)

	case "scope.lookup":
		var in lookupParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if len(in.Refs) > MaxLookupRefs {
			return nil, fmt.Errorf("isolation: lookup: %d refs, at most %d", len(in.Refs), MaxLookupRefs)
		}
		if err := s.gate(ctx, p, method, strconv.Itoa(len(in.Refs))+" refs", nil); err != nil {
			return nil, err
		}
		return s.lookup(ctx, p, in)

	case "net.dial":
		var in netParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.Network+":"+in.Addr, nil); err != nil {
			return nil, err
		}
		c, err := s.cfg.Scope.Dial(ctx, in.Network, in.Addr)
		if err != nil {
			return nil, err
		}
		st := p.AcceptStream(in.Stream, in.Network == "udp")
		go pipe(c, st)
		return nil, nil

	case "net.expose":
		var in netParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, in.Network+":"+in.Addr, nil); err != nil {
			return nil, err
		}
		xid := in.Expose
		s.mu.Lock()
		if xid == "" || s.exposes[xid] != nil {
			s.nextX++
			xid = "x" + strconv.Itoa(s.nextX)
		}
		s.mu.Unlock()
		dial := func(ctx context.Context) (Conn, error) {
			st := p.OpenStream(in.Network == "udp")
			if err := p.Call(ctx, "net.accept", netParams{Expose: xid, Stream: st.ID(), Network: in.Network}, nil); err != nil {
				st.Close()
				return nil, err
			}
			return streamConn{st}, nil
		}
		x, err := s.cfg.Scope.Expose(linkCtx(p), in.Network, in.Addr, dial)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.exposes[xid] = x
		s.mu.Unlock()
		go func() { <-p.Done(); x.Close() }()
		addr := in.Addr
		if a, ok := x.(interface{ Addr() net.Addr }); ok {
			addr = a.Addr().String()
		}
		return map[string]string{"expose": xid, "addr": addr}, nil

	case "net.unexpose": // the link's own handle: no gate (see gate)
		var in netParams
		_ = json.Unmarshal(raw, &in)
		s.mu.Lock()
		x := s.exposes[in.Expose]
		delete(s.exposes, in.Expose)
		s.mu.Unlock()
		if x == nil {
			return nil, ErrNotFound
		}
		return nil, x.Close()

	case "net.listeners", "mcp.servers":
		if err := s.gate(ctx, p, method, "", nil); err != nil {
			return nil, err
		}
		if method == "mcp.servers" {
			return s.cfg.Scope.MCPServers(ctx)
		}
		return s.cfg.Scope.Listeners(ctx)

	case "mcp.set":
		var in struct {
			Servers []MCPServer `json:"servers"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, "", nil); err != nil {
			return nil, err
		}
		return nil, s.cfg.Scope.SetMCPServers(ctx, in.Servers)

	case "mcp.open", "mcp.dial":
		var in struct {
			Name   string `json:"name"`
			Stream uint64 `json:"stream"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		project, relayed := false, false
		if list, err := s.cfg.Scope.MCPServers(ctx); err == nil {
			for _, m := range list {
				if m.Name == in.Name {
					project = project || m.Source == "project"
					relayed = relayed || m.Transport == MCPHTTP
				}
			}
		}
		// The gate first: a refused open makes no relay, so nothing is
		// dialed and no Headers or Reauth runs (design §13).
		if err := s.gate(ctx, p, "mcp.open", in.Name, func(a *Access) {
			if project {
				a.Op, a.Sideways = OpProjectMCP, true
			}
		}); err != nil {
			return nil, err
		}
		if relayed && method == "mcp.dial" {
			// An http server is relayed at the host agent and never
			// dialed from the caller's side: no fallback.
			return nil, fmt.Errorf("isolation: %s is relayed by the host agent, never dialed", in.Name)
		}
		// An http server's relay answers as Stdio, so it rides the same
		// stream a stdio server's process does: the far end sees messages.
		conn, err := s.cfg.Scope.MCP(linkCtx(p), in.Name)
		if err != nil {
			return nil, err
		}
		if conn.Stdio != nil {
			if method == "mcp.dial" {
				conn.Stdio.Close()
				return nil, fmt.Errorf("isolation: %s is a stdio server", in.Name)
			}
			go pipe(conn.Stdio, p.AcceptStream(in.Stream, false))
			return map[string]string{"transport": "stdio"}, nil
		}
		if method == "mcp.open" {
			return map[string]string{"transport": "http", "url": conn.URL}, nil
		}
		c, err := conn.Dial(ctx)
		if err != nil {
			return nil, err
		}
		go pipe(c, p.AcceptStream(in.Stream, false))
		return nil, nil

	case "box.quiesce":
		// The host agent's, before it reads a pushed tree at Release
		// (quiesce.go): the box agent's own link only, as res.* are.
		if s.cfg.agent == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		var in struct {
			Stop bool `json:"stop"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		return nil, quiesceBox(in.Stop)

	case "res.set", "res.unset", "res.record":
		// The host agent's, on its own link (the box agent's only link):
		// no gate, as box.init has none.
		var r *boxResources
		if s.cfg.agent != nil {
			r = s.cfg.agent.resources()
		}
		if r == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		return r.handle(ctx, method, raw)

	case "box.syscalls", "box.syscalls-flush":
		// The host agent's (seccomphost.go), on the box agent's only link:
		// no gate, as box.init has none.
		if s.cfg.agent == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		return s.cfg.agent.exec.sys.handle(ctx, s.cfg.agent.exec, method, raw)

	case "box.record":
		// The host agent's (a box resolver's event, dnsbox.go), on the box
		// agent's only link: no gate, as box.init has none.
		if s.cfg.agent == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
		}
		var in recordParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		in.Event.Seq = 0
		// The masked copy back: it is what the host hands OnEvent
		// (dnsbox.go), which knows none of the box's values.
		return s.cfg.agent.Record(in.Event), nil

	case "ws.start", "ws.list", "ws.info", "ws.leases", "ws.port", "ws.close", "ws.call":
		return s.handleWS(ctx, p, method, raw)

	case "box.events":
		var in struct {
			From   int64  `json:"from"`
			Stream uint64 `json:"stream"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, method, "", nil); err != nil {
			return nil, err
		}
		st := p.AcceptStream(in.Stream, false)
		defer st.CloseWrite()
		enc := json.NewEncoder(st)
		return nil, s.cfg.Scope.Events(ctx, in.From, func(e Event) { _ = enc.Encode(e) })
	}
	return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
}

// handleWS serves the ws.* methods (workspaces.go). ws.call carries a
// Scope or tree method into the workspace, served by the workspace's own
// server: the same gate, with Access.Workspace set.
func (s *server) handleWS(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	if s.cfg.ws == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
	}
	switch method {
	case "ws.start":
		var in wsStartParams
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := s.gate(ctx, p, "workspace.start", in.Spec.Name, func(a *Access) { a.Workspace = in.Spec.Name }); err != nil {
			return nil, err
		}
		return s.cfg.ws.wsStart(ctx, in)
	case "ws.list":
		if err := s.gate(ctx, p, method, "", nil); err != nil {
			return nil, err
		}
		return s.cfg.ws.wsList(ctx)
	case "ws.call":
		var in wsCall
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		switch {
		case strings.HasPrefix(in.Method, "ws."), strings.HasPrefix(in.Method, "box."), strings.HasPrefix(in.Method, "host."):
			// A workspace holds no workspaces, and box.init and box.events
			// are the box's.
			return nil, fmt.Errorf("%w: %s in a workspace", ErrNotImplemented, in.Method)
		}
		if linkOwned[in.Method] {
			// A proc or exposure this link made in the workspace: its own
			// handle, answerable after the workspace closed (a wait on a
			// job its Close killed says how it ended).
			s.mu.Lock()
			sub := s.wss[in.WS]
			s.mu.Unlock()
			if sub == nil {
				return nil, fmt.Errorf("isolation: workspace %s: %w", in.WS, ErrNotFound)
			}
			return sub.handle(ctx, p, in.Method, in.Params)
		}
		sub, err := s.wsServer(ctx, in.WS)
		if err != nil {
			return nil, err
		}
		return sub.handle(ctx, p, in.Method, in.Params)
	}
	var in wsParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	op := method
	if method == "ws.close" {
		op = "workspace.end"
	}
	if err := s.gate(ctx, p, op, in.WS, func(a *Access) { a.Workspace = in.WS }); err != nil {
		return nil, err
	}
	w, err := s.cfg.ws.wsGet(ctx, in.WS)
	if err != nil {
		return nil, err
	}
	switch method {
	case "ws.info":
		return w.Info(ctx)
	case "ws.leases":
		return w.Leases(ctx)
	case "ws.port":
		addr, err := w.Port(ctx, in.Name)
		return map[string]string{"addr": addr}, err
	default: // ws.close; its server stays, for the link's own handles
		return nil, w.Close(ctx)
	}
}

// linkOwned are the methods on a link's own handles (procs, exposures):
// no gate (see gate), and no workspace lookup either.
var linkOwned = map[string]bool{
	"exec.wait": true, "exec.signal": true, "exec.resize": true, "exec.background": true,
	"exec.detach": true, "net.unexpose": true,
}

// wsServer is name's workspace served on this link, made on its first
// call and made again when the workspace it served was replaced.
func (s *server) wsServer(ctx context.Context, name string) (*server, error) {
	w, err := s.cfg.ws.wsGet(ctx, name)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sub := s.wss[name]; sub != nil && sub.cfg.Scope == Scope(w) {
		return sub, nil
	}
	cfg := s.cfg
	// No res.* in a workspace: the agent's own calls are the box's.
	cfg.Scope, cfg.Tree, cfg.ws, cfg.Init, cfg.wsName, cfg.agent = w, w, nil, nil, name, nil
	sub := newServer(cfg, s.who)
	s.wss[name] = sub
	return sub, nil
}

type servedProc struct {
	p      Process
	handle string
	outs   []*Stream
	ins    []*Stream
}

func (s *server) keep(p Process, outs []*Stream) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := p.ID()
	for i := 2; s.procs[h] != nil; i++ {
		h = p.ID() + "." + strconv.Itoa(i) // a second attachment to one job
	}
	s.procs[h] = &servedProc{p: p, handle: h, outs: outs}
	return h
}

func (s *server) proc(raw json.RawMessage) (*servedProc, procParams, error) {
	var in procParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, in, err
	}
	s.mu.Lock()
	p := s.procs[in.Proc]
	s.mu.Unlock()
	if p == nil {
		return nil, in, fmt.Errorf("isolation: proc %s: %w", in.Proc, ErrNotFound)
	}
	return p, in, nil
}

// keyboard pumps a client's stdin stream into the process's Stdin. Only a
// CLEAN end (the client's Stdin().Close: CloseWrite, io.EOF) closes a pipe
// stdin, so the command reads EOF; a pty is kept for the next attachment.
// A keyboard that went away (a reset, the client's link failing: dund
// restarting) is not a closed stdin: a job keeps it, or a session's main
// job would read EOF and exit because its client dropped. A process's
// Stdin that is itself remote (a box's, behind a host agent) is aborted,
// never closed, for the same reason one hop further in.
func (s *server) keyboard(p *Peer, id uint64, proc Process, closeAtEOF bool) {
	st := p.AcceptStream(id, false)
	w := proc.Stdin()
	if w == nil {
		st.Close()
		return
	}
	go func() {
		defer st.Close()
		r := bufio.NewReader(st)
		_, err := io.Copy(w, r)
		switch {
		case err == nil && closeAtEOF:
			_ = w.Close()
		case err != nil:
			if ab, ok := w.(interface{ Abort() error }); ok {
				_ = ab.Abort()
			}
		}
	}()
}

// linkCtx is a ctx that ends with the link.
func linkCtx(p *Peer) context.Context { return p.ctx }
