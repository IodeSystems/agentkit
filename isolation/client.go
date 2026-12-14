package isolation

// RemoteScope is a Scope spoken over a link (serve.go is the far end): the
// same calls, the same errors (errors.Is/As hold), the same streaming.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// RemoteScope is a client of a served Scope. Several share one link when
// a Host is served (each names its box handle; ServeHost routes box.call);
// alone, it owns its link (Connect).
type RemoteScope struct {
	conn atomic.Pointer[scopeConn]
	mux  *clientMux
	owns bool // Close ends the link
	// parent and ws make this a WORKSPACE's scope (workspaces.go): its
	// calls go where parent's go (across a reconnect too), each wrapped in
	// ws.call naming ws.
	parent *RemoteScope
	ws     string
}

// scopeConn is where a scope's calls go now. A RemoteHost swaps it when it
// redials (a new link, a new handle) or the box is gone (err): Box values
// outlive a link. A call already under way on the old link fails as the
// link did.
type scopeConn struct {
	p      *Peer
	handle string // "" when the link is this scope's own
	err    error  // set: every call returns it
}

func (r *RemoteScope) c() *scopeConn {
	if r.parent != nil {
		return r.parent.c()
	}
	return r.conn.Load()
}

// clientMux is a link's client-side state shared by its scopes: the
// exposures whose connections the far end calls back with (net.accept).
type clientMux struct {
	mu      sync.Mutex
	exposes map[string]func(context.Context) (Conn, error)
	nextX   int
}

// next is the last exposure number given out.
func (m *clientMux) next() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextX
}

func newClientMux() *clientMux {
	return &clientMux{exposes: map[string]func(context.Context) (Conn, error){}}
}

// Connect dials a served scope over rw and does the handshake.
func Connect(ctx context.Context, rw io.ReadWriteCloser) (*RemoteScope, error) {
	r := &RemoteScope{mux: newClientMux(), owns: true}
	p, err := Dial(ctx, rw, r.mux.handle)
	if err != nil {
		return nil, err
	}
	r.conn.Store(&scopeConn{p: p})
	return r, nil
}

// Peer is the link, for calls this type does not wrap (box.init).
func (r *RemoteScope) Peer() *Peer { return r.c().p }

// Close ends the link (a scope on a shared link leaves it to its owner).
func (r *RemoteScope) Close() error {
	if r.owns {
		return r.c().p.Close()
	}
	return nil
}

// boxCall is a Scope method addressed to a handle on a Host's link.
type boxCall struct {
	Handle string          `json:"handle"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// call is p.Call, addressed to this scope's workspace and handle when it
// has them.
func (r *RemoteScope) call(ctx context.Context, method string, params, out any) error {
	c := r.c()
	if c.err != nil {
		return c.err
	}
	if r.ws != "" {
		var raw json.RawMessage
		if params != nil {
			b, err := json.Marshal(params)
			if err != nil {
				return err
			}
			raw = b
		}
		method, params = "ws.call", wsCall{WS: r.ws, Method: method, Params: raw}
	}
	if c.handle == "" {
		return c.p.Call(ctx, method, params, out)
	}
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	return c.p.Call(ctx, "box.call", boxCall{Handle: c.handle, Method: method, Params: raw}, out)
}

// handle serves the far end's calls back to us: an Expose connection.
func (m *clientMux) handle(ctx context.Context, p *Peer, method string, raw json.RawMessage) (any, error) {
	if method != "net.accept" {
		return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
	}
	var in netParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	m.mu.Lock()
	dial := m.exposes[in.Expose]
	m.mu.Unlock()
	if dial == nil {
		return nil, ErrNotFound
	}
	st := p.AcceptStream(in.Stream, in.Network == "udp")
	c, err := dial(ctx)
	if err != nil {
		st.Close()
		return nil, err
	}
	go pipe(c, st)
	return nil, nil
}

func (r *RemoteScope) Exec(ctx context.Context, spec ExecSpec) (Process, error) {
	if c := r.c(); spec.KeepBackground && c.err == nil && !c.p.offers("keep-background") {
		return nil, fmt.Errorf("isolation: exec.start: KeepBackground: the far end does not offer it: %w", ErrNotImplemented)
	}
	in := execStartParams{Spec: spec}
	in.Spec.Stdin, in.Spec.Stdout, in.Spec.Stderr = nil, nil, nil
	rp := &remoteProc{r: r}
	var stdin *Stream
	if spec.Stdin != nil {
		stdin = r.c().p.OpenStream(false)
		in.Stdin = stdin.ID()
	} else if spec.Background || spec.Main || spec.Pty != nil {
		rp.keys = r.c().p.OpenStream(false)
		in.Keyboard = rp.keys.ID()
	}
	// One writer for both streams: one serialWriter, so the two copiers
	// never drive it at once, nor through its ReadFrom (streams.go).
	stdout, stderr := shareStreams(spec.Stdout, spec.Stderr)
	if stdout != nil {
		in.Stdout = rp.copyOut(stdout)
	}
	if stderr != nil {
		in.Stderr = rp.copyOut(stderr)
	}
	var out struct{ Proc string }
	if err := r.call(ctx, "exec.start", in, &out); err != nil {
		rp.abort()
		return nil, err
	}
	rp.id = out.Proc
	if stdin != nil {
		go func() { _, _ = io.Copy(stdin, spec.Stdin); _ = stdin.CloseWrite() }()
	}
	if !(spec.Background || spec.Main) {
		// A foreground exec ends with its caller's ctx, as locally, until
		// it is promoted to a job.
		rp.promoted, rp.ctx = make(chan struct{}), ctx
		go func() {
			select {
			case <-ctx.Done():
				rp.pmu.Lock()
				promoted := rp.isPromoted
				rp.pmu.Unlock()
				if !promoted {
					_ = rp.Signal(syscall.SIGKILL)
				}
			case <-rp.promoted:
			case <-rp.waited():
			}
		}()
	}
	return rp, nil
}

func (r *RemoteScope) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	rp := &remoteProc{r: r}
	in := procParams{ID: id, From: from}
	if out != nil {
		in.Out = rp.copyOut(out)
	}
	rp.keys = r.c().p.OpenStream(false)
	in.Keys = rp.keys.ID()
	var res struct{ Proc string }
	if err := r.call(ctx, "exec.job", in, &res); err != nil {
		rp.abort()
		return nil, err
	}
	rp.id = res.Proc
	return rp, nil
}

func (r *RemoteScope) Jobs(ctx context.Context) ([]JobInfo, error) {
	var out []JobInfo
	return out, r.call(ctx, "exec.jobs", nil, &out)
}

// remoteProc is a Process over the link.
type remoteProc struct {
	r       *RemoteScope
	id      string
	keys    *Stream
	copiers sync.WaitGroup
	streams []*Stream

	// promoted is closed once Background succeeds: the caller's ctx no
	// longer ends the process.
	promoted   chan struct{}
	ctx        context.Context // the foreground caller's
	pmu        sync.Mutex
	isPromoted bool

	once   sync.Once
	done   chan struct{}
	status ExitStatus
	err    error
	dmu    sync.Mutex
}

func (p *remoteProc) copyOut(w io.Writer) uint64 {
	st := p.r.c().p.OpenStream(false)
	p.streams = append(p.streams, st)
	p.copiers.Add(1)
	go func() {
		defer p.copiers.Done()
		_, _ = io.Copy(w, st)
		// w failed (the caller went away: a dropped client's stream) or the
		// output ended: close, so the far end's writes fail at once instead
		// of waiting on credit, which would stall the process on its own
		// output.
		st.Close()
	}()
	return st.ID()
}

func (p *remoteProc) abort() {
	for _, s := range p.streams {
		s.Close()
	}
	if p.keys != nil {
		p.keys.Close()
	}
}

func (p *remoteProc) waited() chan struct{} {
	p.dmu.Lock()
	defer p.dmu.Unlock()
	if p.done == nil {
		p.done = make(chan struct{})
	}
	return p.done
}

func (p *remoteProc) ID() string { return p.id }

// Wait asks the far end, then drains the output streams (the far end
// closes them before it answers).
func (p *remoteProc) Wait() (ExitStatus, error) {
	done := p.waited()
	p.once.Do(func() {
		p.err = p.r.call(context.Background(), "exec.wait", procParams{Proc: p.id}, &p.status)
		p.copiers.Wait()
		for _, s := range p.streams {
			s.Close()
		}
		if p.keys != nil {
			p.keys.Close()
		}
		close(done)
	})
	<-done
	return p.status, p.err
}

func (p *remoteProc) Signal(sig syscall.Signal) error {
	return p.r.call(context.Background(), "exec.signal", procParams{Proc: p.id, Sig: int(sig)}, nil)
}

func (p *remoteProc) Resize(size PtySize) error {
	return p.r.call(context.Background(), "exec.resize", procParams{Proc: p.id, Size: size}, nil)
}

func (p *remoteProc) Stdin() io.WriteCloser {
	if p.keys == nil {
		return nil
	}
	return keyboard{p.keys}
}

// keyboard's Close is CloseWrite: the far end decides what EOF means.
type keyboard struct{ s *Stream }

func (k keyboard) Write(b []byte) (int, error) { return k.s.Write(b) }
func (k keyboard) Close() error                { return k.s.CloseWrite() }

// Abort is the keyboard going away without closing stdin: the far end's
// reader gets ErrStreamReset, not EOF.
func (k keyboard) Abort() error { return k.s.Close() }

func (p *remoteProc) Background(name string) error {
	// Mark first: a ctx cancel racing the call must not kill what is being
	// promoted. If the promotion fails and the caller's ctx ended meanwhile,
	// the kill the watcher skipped is done here.
	p.pmu.Lock()
	p.isPromoted = true
	p.pmu.Unlock()
	err := p.r.call(context.Background(), "exec.background", procParams{Proc: p.id, Name: name}, nil)
	if err != nil {
		p.pmu.Lock()
		p.isPromoted = false
		p.pmu.Unlock()
		if p.ctx != nil && p.ctx.Err() != nil {
			_ = p.Signal(syscall.SIGKILL)
		}
		return err
	}
	if p.promoted != nil {
		p.pmu.Lock()
		select {
		case <-p.promoted:
		default:
			close(p.promoted)
		}
		p.pmu.Unlock()
	}
	return nil
}

func (p *remoteProc) Detach() error {
	return p.r.call(context.Background(), "exec.detach", procParams{Proc: p.id}, nil)
}

func (r *RemoteScope) ReadFile(ctx context.Context, path string, off, limit int64) ([]byte, error) {
	var out struct{ Data []byte }
	return out.Data, r.call(ctx, "fs.read", fsParams{Path: path, Off: off, Limit: limit}, &out)
}

// WriteFile sends data in one fs.write up to MaxWrite, and streams it with
// fs.put past that: a frame is bounded at the far end (LinkOptions.MaxFrame),
// and a scope's WriteFile is a Put of the bytes anyway (temp file, rename).
// The far end's gate sees op "fs.put" for such a write.
func (r *RemoteScope) WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error {
	if len(data) > MaxWrite {
		_, err := r.Put(ctx, path, bytes.NewReader(data), perm)
		return err
	}
	return r.call(ctx, "fs.write", fsParams{Path: path, Data: data, Perm: perm}, nil)
}

func (r *RemoteScope) Stat(ctx context.Context, path string) (FileInfo, error) {
	var out FileInfo
	return out, r.call(ctx, "fs.stat", fsParams{Path: path}, &out)
}

func (r *RemoteScope) ReadDir(ctx context.Context, path string) ([]FileInfo, error) {
	var out []FileInfo
	return out, r.call(ctx, "fs.readdir", fsParams{Path: path}, &out)
}

func (r *RemoteScope) Remove(ctx context.Context, path string, recursive bool) error {
	return r.call(ctx, "fs.remove", fsParams{Path: path, Recursive: recursive}, nil)
}

func (r *RemoteScope) Put(ctx context.Context, path string, src io.Reader, perm fs.FileMode) (Sum, error) {
	st := r.c().p.OpenStream(false)
	defer st.Close()
	errc := make(chan error, 1)
	go func() {
		_, err := io.Copy(st, ctxReader{ctx, src})
		if err != nil {
			_ = st.CloseWithError(err)
		} else {
			_ = st.CloseWrite()
		}
		errc <- err
	}()
	var sum Sum
	err := r.call(ctx, "fs.put", fsParams{Path: path, Perm: perm, Stream: st.ID()}, &sum)
	if err != nil {
		// Refused (a deny, a bad path) before the far end took the stream:
		// the copier waits on credit that will never come. Closing wakes it.
		st.Close()
	}
	if cerr := <-errc; err == nil && cerr != nil {
		err = cerr
	}
	return sum, err
}

func (r *RemoteScope) Get(ctx context.Context, path string, w io.Writer) (Sum, error) {
	st := r.c().p.OpenStream(false)
	defer st.Close()
	copied := make(chan error, 1)
	go func() { _, err := io.Copy(w, st); copied <- err }()
	var sum Sum
	err := r.call(ctx, "fs.get", fsParams{Path: path, Stream: st.ID()}, &sum)
	if err != nil {
		return Sum{}, err
	}
	if err := <-copied; err != nil {
		return Sum{}, err
	}
	return sum, nil
}

func (r *RemoteScope) Edit(ctx context.Context, path string, edits []Edit, expectSHA string) (EditResult, error) {
	var out EditResult
	return out, r.call(ctx, "fs.edit", fsParams{Path: path, Edits: edits, Expect: expectSHA}, &out)
}

// maxEventLine is the most one line of a watch or events stream may be. A
// json.Decoder buffers a value whole, however long, and the far end of
// box.events is the box's own agent (box-authored): a box that writes one
// endless value would grow the host's heap. An event is a few hundred
// bytes; a line past this ends the reading, as a malformed one does.
const maxEventLine = 1 << 20

// decodeLines calls fn with each JSON line of r until r ends, a line does
// not decode, or one is over maxEventLine.
func decodeLines[T any](r io.Reader, fn func(T)) {
	br := bufio.NewReader(r)
	for {
		line, err := readLine(br, maxEventLine)
		if len(bytes.TrimSpace(line)) > 0 {
			var v T
			if json.Unmarshal(line, &v) != nil {
				return
			}
			fn(v)
		}
		if err != nil {
			return
		}
	}
}

func (r *RemoteScope) Watch(ctx context.Context, path string, fn func(FileEvent)) error {
	st := r.c().p.OpenStream(false)
	defer st.Close()
	go decodeLines(st, fn)
	err := r.call(ctx, "fs.watch", fsParams{Path: path, Stream: st.ID()}, nil)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}

// PushTree and Changes: the box-level tree operations, on a scope that
// serves them. The tar goes gzipped when the far end offers tree.gzip
// (treewire.go); what comes back is bounded by this end's LinkOptions.
func (r *RemoteScope) PushTree(ctx context.Context, dir string, tar io.Reader) error {
	c := r.c()
	if c.err != nil {
		return c.err
	}
	enc := treeEncoding(c.p)
	st := c.p.OpenStream(false)
	defer st.Close()
	go func() {
		w := treeWriter(st, enc)
		_, err := io.Copy(w, ctxReader{ctx, tar})
		if err == nil {
			err = w.Close()
		}
		if err != nil {
			_ = st.CloseWithError(err)
			return
		}
		_ = st.CloseWrite()
	}()
	return r.call(ctx, "tree.push", treeParams{Dir: dir, Stream: st.ID(), Encoding: enc}, nil)
}

func (r *RemoteScope) Changes(ctx context.Context, dir string, tar io.Writer) ([]string, error) {
	c := r.c()
	if c.err != nil {
		return nil, c.err
	}
	enc := treeEncoding(c.p)
	st := c.p.OpenStream(false)
	defer st.Close()
	copied := make(chan error, 1)
	go func() {
		tr, err := treeReader(st, enc, c.p.cfg.link)
		if err == nil {
			_, err = io.Copy(tar, tr)
		}
		if err != nil {
			// Stop the sender: its writes fail, so its call ends.
			st.Close()
		}
		copied <- err
	}()
	var out struct{ Deleted []string }
	err := r.call(ctx, "tree.changes", treeParams{Dir: dir, Stream: st.ID(), Encoding: enc}, &out)
	if err != nil {
		st.Close()
		if cerr := <-copied; errors.Is(cerr, ErrTreeLimit) {
			return nil, cerr
		}
		return nil, err
	}
	if cerr := <-copied; cerr != nil {
		return nil, cerr
	}
	return out.Deleted, nil
}

// quiesce asks the box agent to stop (stop) or continue every other
// process in the box (quiesce.go). ErrNotImplemented: it cannot here.
func (r *RemoteScope) quiesce(ctx context.Context, stop bool) error {
	return r.call(ctx, "box.quiesce", map[string]bool{"stop": stop}, nil)
}

func (r *RemoteScope) Dial(ctx context.Context, network, addr string) (Conn, error) {
	st := r.c().p.OpenStream(network == "udp")
	if err := r.call(ctx, "net.dial", netParams{Network: network, Addr: addr, Stream: st.ID()}, nil); err != nil {
		st.Close()
		return nil, err
	}
	return streamConn{st}, nil
}

func (r *RemoteScope) Expose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error) {
	// The client names the exposure and registers it BEFORE the call: the
	// first connection can beat the call's answer.
	r.mux.mu.Lock()
	r.mux.nextX++
	id := "c" + strconv.Itoa(r.mux.nextX)
	r.mux.exposes[id] = dial
	r.mux.mu.Unlock()
	var out struct{ Expose, Addr string }
	if err := r.call(ctx, "net.expose", netParams{Network: network, Addr: addr, Expose: id}, &out); err != nil {
		r.mux.mu.Lock()
		delete(r.mux.exposes, id)
		r.mux.mu.Unlock()
		return nil, err
	}
	return &remoteExposure{r: r, id: id, addr: out.Addr}, nil
}

type remoteExposure struct {
	r    *RemoteScope
	id   string
	addr string
}

// Addr is where the far end listens.
func (x *remoteExposure) Addr() net.Addr { return strAddr(x.addr) }

func (x *remoteExposure) Close() error {
	x.r.mux.mu.Lock()
	delete(x.r.mux.exposes, x.id)
	x.r.mux.mu.Unlock()
	return x.r.call(context.Background(), "net.unexpose", netParams{Expose: x.id}, nil)
}

type strAddr string

func (a strAddr) Network() string { return "isolation" }
func (a strAddr) String() string  { return string(a) }

// Lookup is one call for the whole batch.
func (r *RemoteScope) Lookup(ctx context.Context, refs []string, opts LookupOptions) ([]Found, error) {
	if len(refs) > MaxLookupRefs {
		return nil, fmt.Errorf("isolation: lookup: %d refs, at most %d", len(refs), MaxLookupRefs)
	}
	var out []Found
	return out, r.call(ctx, "scope.lookup", lookupParams{Refs: refs, Opts: opts}, &out)
}

func (r *RemoteScope) Listeners(ctx context.Context) ([]Listener, error) {
	var out []Listener
	return out, r.call(ctx, "net.listeners", nil, &out)
}

func (r *RemoteScope) MCPServers(ctx context.Context) ([]MCPServerInfo, error) {
	var out []MCPServerInfo
	return out, r.call(ctx, "mcp.servers", nil, &out)
}

func (r *RemoteScope) SetMCPServers(ctx context.Context, servers []MCPServer) error {
	return r.call(ctx, "mcp.set", map[string]any{"servers": servers}, nil)
}

func (r *RemoteScope) MCP(ctx context.Context, name string) (MCPConn, error) {
	st := r.c().p.OpenStream(false)
	var out struct{ Transport, URL string }
	if err := r.call(ctx, "mcp.open", map[string]any{"name": name, "stream": st.ID()}, &out); err != nil {
		st.Close()
		return MCPConn{}, err
	}
	if out.Transport == "stdio" {
		return MCPConn{Stdio: streamRWC{st}}, nil
	}
	st.Close()
	return MCPConn{URL: out.URL, Dial: func(ctx context.Context) (Conn, error) {
		s := r.c().p.OpenStream(false)
		if err := r.call(ctx, "mcp.dial", map[string]any{"name": name, "stream": s.ID()}, nil); err != nil {
			s.Close()
			return nil, err
		}
		return streamConn{s}, nil
	}}, nil
}

func (r *RemoteScope) Events(ctx context.Context, from int64, fn func(Event)) error {
	st := r.c().p.OpenStream(false)
	defer st.Close()
	go decodeLines(st, fn)
	err := r.call(ctx, "box.events", map[string]any{"from": from, "stream": st.ID()}, nil)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

var _ Scope = (*RemoteScope)(nil)

// streamRWC is a stream as an io.ReadWriteCloser whose Close ends both ways.
type streamRWC struct{ *Stream }

// streamConn is a stream as a net.Conn. Deadlines are not supported: the
// link has its own (ctx on each call).
type streamConn struct{ *Stream }

func (c streamConn) LocalAddr() net.Addr                { return strAddr("isolation-stream") }
func (c streamConn) RemoteAddr() net.Addr               { return strAddr("isolation-stream") }
func (c streamConn) SetDeadline(t time.Time) error      { return ErrNotImplemented }
func (c streamConn) SetReadDeadline(t time.Time) error  { return ErrNotImplemented }
func (c streamConn) SetWriteDeadline(t time.Time) error { return ErrNotImplemented }
