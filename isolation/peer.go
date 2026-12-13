package isolation

// The link: newline-framed JSON-RPC 2.0 over any io.ReadWriteCloser, both
// sides able to call (the agent calls back for an Expose connection), with
// numbered byte or datagram streams multiplexed on it under credit flow
// control. wire.go documents the methods; this file knows framing, ids,
// streams and errors, not what a method means.
//
// Framing is one JSON object per line, read with bufio.Reader.ReadSlice
// into a growing buffer (readLine), never a Scanner: a Scanner stops for
// good at its token cap, and a legitimate frame (an fs.read answer of
// MaxRead in base64) is ~22 MiB. But the buffer is BOUNDED: a frame is read
// whole before it can be decoded, so an unbounded read lets any far end
// (before the handshake it is no one: a fleet Manager's member link takes
// any key in a non-Paired pool) grow this end's heap with bytes that carry
// no newline. Past LinkOptions.MaxFrame (64 KiB before the handshake) the
// link fails with ErrFrameLimit.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// maxChunk is the most one stream.data carries.
const maxChunk = 32 << 10

// Handler serves one call. A nil result is JSON null.
type Handler func(ctx context.Context, p *Peer, method string, params json.RawMessage) (any, error)

// Peer is one end of a link.
type Peer struct {
	rw      io.ReadWriteCloser
	r       *bufio.Reader
	wmu     sync.Mutex
	handler Handler
	// Identity is who the far end is, as the transport established it
	// (server side; the zero value on a client).
	Identity Identity
	// Hello is the far end's handshake.
	Hello Hello

	// cfg is what this end states and enforces (peerConfig); win is the
	// window its streams use: streamWindow until the handshake, then the
	// smaller of the two ends' (link.go). Atomic: the read loop reads it
	// for every stream frame, and the client sets it after Dial's call.
	cfg peerConfig
	win atomic.Int64

	nextID  atomic.Int64
	pmu     sync.Mutex
	pending map[int64]chan *frame

	smu        sync.Mutex
	streams    map[uint64]*Stream
	nextStream atomic.Uint64
	// held counts streams the far end sent to before any call named them.
	held int
	// farFloor and farGone remember the far end's forgotten stream ids, so
	// a late frame for one is dropped instead of making a new held stream.
	// The far end numbers its streams upward, so every id below farFloor
	// is gone and farGone keeps only the ones closed out of order.
	farFloor uint64
	farGone  map[uint64]bool

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	once   sync.Once

	// Handing a link over across an exec (handover.go): serving counts
	// the far end's calls being served; freezing makes the read loop stop
	// at its read deadline and keep what it read of the next frame
	// (carry, then frozen closed); wfrozen refuses every write after.
	serving  atomic.Int64
	freezing atomic.Bool
	wfrozen  atomic.Bool
	frozen   chan struct{}
	carry    []byte
}

// Hello is the handshake each side sends.
type Hello struct {
	Version  string   `json:"version"`
	Role     string   `json:"role"` // "client", "host", "box"
	Features []string `json:"features,omitempty"`
	// Window is this side's maximum receive credit per stream
	// (LinkOptions.Window, resolved); a stream uses the smaller end's. 0 (a
	// 1.0 end, which sends none): the fixed 64 KiB.
	Window int `json:"window,omitempty"`
}

type frame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    *rpcErrorDetail `json:"data,omitempty"`
}

type rpcErrorDetail struct {
	Kind   string          `json:"kind,omitempty"`
	Fields json.RawMessage `json:"fields,omitempty"`
}

// Features this build offers. "tree.gzip": tree.push and tree.changes
// take encoding "gzip" (treewire.go). "keep-background": exec.start honors
// ExecSpec.KeepBackground (stray.go); a far end without it would drop the
// field and kill what the caller asked to keep, so the client refuses.
var features = []string{"pty", "jobs", "expose", "udp", "workspaces", "edit", "tree.gzip", "keep-background"}

// peerConfig is what one end states in its Hello and enforces: its link
// limits, and (for the tests that play an older end) its version and
// features.
type peerConfig struct {
	link     LinkOptions // resolved
	version  string
	features []string
	// window is what the Hello states: link.Window, or 0 for a 1.0 end
	// (which states none, and whose window is then streamWindow).
	window int
}

// newPeerConfig is this build's end with link's limits; link was checked.
func newPeerConfig(link LinkOptions) peerConfig {
	l := link.resolved()
	return peerConfig{link: l, version: ProtocolVersion, features: features, window: l.Window}
}

// hello is this end's handshake as role.
func (c peerConfig) hello(role string) Hello {
	return Hello{Version: c.version, Role: role, Features: c.features, Window: c.window}
}

// ownWindow is the most this end will buffer per stream.
func (c peerConfig) ownWindow() int {
	if c.window <= 0 {
		return streamWindow
	}
	return c.window
}

// newPeer starts reading rw. client is true for the side that numbers its
// streams odd and sends the first hello.
func newPeer(rw io.ReadWriteCloser, client bool, role string, id Identity, h Handler, cfg peerConfig) *Peer {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Peer{
		rw: rw, r: bufio.NewReaderSize(rw, 64<<10), handler: h, Identity: id, cfg: cfg,
		pending: map[int64]chan *frame{}, streams: map[uint64]*Stream{}, farGone: map[uint64]bool{},
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	p.win.Store(streamWindow)
	if client {
		p.nextStream.Store(1)
		p.farFloor = 2
	} else {
		p.nextStream.Store(2)
		p.farFloor = 1
	}
	go p.readLoop(role)
	return p
}

// Dial makes the client end of a link and does the handshake, with the
// default LinkOptions (a RemoteHost takes its own: RemoteHostOptions.Link).
func Dial(ctx context.Context, rw io.ReadWriteCloser, h Handler) (*Peer, error) {
	return dialPeer(ctx, rw, h, newPeerConfig(LinkOptions{}))
}

func dialPeer(ctx context.Context, rw io.ReadWriteCloser, h Handler, cfg peerConfig) (*Peer, error) {
	p := newPeer(rw, true, "client", Identity{}, h, cfg)
	var far Hello
	if err := p.Call(ctx, "isolation.hello", cfg.hello("client"), &far); err != nil {
		p.Close()
		return nil, err
	}
	if err := compatible(far.Version); err != nil {
		p.Close()
		return nil, err
	}
	p.Hello = far
	p.win.Store(int64(streamWindowOf(cfg.ownWindow(), far.Window)))
	return p, nil
}

// Accept makes the serving end of a link: it answers the handshake (role
// "host" or "box") and serves calls with h as id, with the default
// LinkOptions (ServeHost takes its own: ServeHostConfig.Link).
func Accept(rw io.ReadWriteCloser, role string, id Identity, h Handler) *Peer {
	return acceptPeer(rw, role, id, h, newPeerConfig(LinkOptions{}))
}

func acceptPeer(rw io.ReadWriteCloser, role string, id Identity, h Handler, cfg peerConfig) *Peer {
	// The identity is set before the read loop starts: a first call that
	// arrives at once is decided as who the transport said.
	return newPeer(rw, false, role, id, h, cfg)
}

// window is the receive credit a stream on this link uses, each way.
func (p *Peer) window() int { return int(p.win.Load()) }

// offers is true when the far end's Hello lists feature.
func (p *Peer) offers(feature string) bool { return slices.Contains(p.Hello.Features, feature) }

func compatible(v string) error {
	major := func(s string) string { m, _, _ := strings.Cut(s, "."); return m }
	if major(v) != major(ProtocolVersion) {
		return fmt.Errorf("isolation: protocol %s on the far end, %s here: a different major version", v, ProtocolVersion)
	}
	return nil
}

// Done is closed when the link is gone; Err says why.
func (p *Peer) Done() <-chan struct{} { return p.done }
func (p *Peer) Err() error            { <-p.done; return p.err }

// Close ends the link: every pending call and stream fails with ErrClosed.
func (p *Peer) Close() error {
	p.fail(ErrClosed)
	return nil
}

func (p *Peer) fail(err error) {
	p.once.Do(func() {
		p.err = err
		p.cancel()
		_ = p.rw.Close()
		p.pmu.Lock()
		for id, ch := range p.pending {
			close(ch)
			delete(p.pending, id)
		}
		p.pmu.Unlock()
		p.smu.Lock()
		for _, s := range p.streams {
			s.closeLocal(ErrClosed)
		}
		p.smu.Unlock()
		close(p.done)
	})
}

func (p *Peer) write(f *frame) error {
	f.JSONRPC = "2.0"
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	p.wmu.Lock()
	defer p.wmu.Unlock()
	// p.ctx, not p.done: fail cancels p.ctx FIRST, and that cancel is
	// what wakes every in-flight handler. Checking p.done alone left a
	// window (cancel, then rw.Close, then close(done)) in which a handler
	// that returned on its canceled ctx still got its reply onto the wire:
	// the far end's pending call then SUCCEEDED, with whatever a canceled
	// handler returns (often nil), after this end was closed, instead of
	// failing with ErrClosed (TestClosingTheLinkFailsPendingCalls, about 1
	// in 75 under -race). A write that took wmu before the cancel is one a
	// handler finished before Close and is still sent.
	if p.ctx.Err() != nil {
		return ErrClosed
	}
	if p.wfrozen.Load() {
		return ErrClosed // handed over: the successor writes on this link
	}
	if _, err := p.rw.Write(b); err != nil {
		go p.fail(fmt.Errorf("%w: %v", ErrClosed, err))
		return ErrClosed
	}
	return nil
}

// Call sends method and decodes its result into out (nil discards).
func (p *Peer) Call(ctx context.Context, method string, params, out any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	id := p.nextID.Add(1)
	ch := make(chan *frame, 1)
	p.pmu.Lock()
	select {
	case <-p.done:
		p.pmu.Unlock()
		return ErrClosed
	default:
	}
	p.pending[id] = ch
	p.pmu.Unlock()
	if err := p.write(&frame{ID: &id, Method: method, Params: raw}); err != nil {
		return err
	}
	select {
	case f, ok := <-ch:
		if !ok {
			return ErrClosed
		}
		if f.Error != nil {
			return decodeErr(f.Error)
		}
		if out != nil && len(f.Result) > 0 {
			return json.Unmarshal(f.Result, out)
		}
		return nil
	case <-ctx.Done():
		p.pmu.Lock()
		delete(p.pending, id)
		p.pmu.Unlock()
		_ = p.Notify("$/cancel", map[string]int64{"id": id})
		return ctx.Err()
	}
}

// Notify sends a notification.
func (p *Peer) Notify(method string, params any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return p.write(&frame{Method: method, Params: raw})
}

// readLine reads one '\n'-terminated line of at most max bytes (the newline
// counted), or what is left at the end of r. Over max it stops reading and
// returns ErrFrameLimit: what it buffered is at most max plus r's buffer.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > max {
			return nil, fmt.Errorf("%w: a frame over %d bytes", ErrFrameLimit, max)
		}
		line = append(line, chunk...)
		if err != bufio.ErrBufferFull {
			return line, err
		}
	}
}

// frameLimit is the most one frame may be: helloFrame until the handshake
// (the far end is not anyone yet), then this end's MaxFrame.
func (p *Peer) frameLimit(helloDone bool) int {
	switch {
	case !helloDone:
		return helloFrame
	case p.cfg.link.MaxFrame > 0:
		return p.cfg.link.MaxFrame
	}
	return defaultMaxFrame
}

func (p *Peer) readLoop(role string) {
	inflight := map[int64]context.CancelFunc{}
	var imu sync.Mutex
	// helloDone: the server end answered isolation.hello, or the client
	// end read its first response (dialPeer's hello is its first call,
	// and it sends nothing else until the answer).
	helloDone := false
	for {
		// Capped (readLine): a stranger's endless line is a link failure,
		// not the heap. On a handover's deadline readLine returns what it
		// read of the frame, which the successor gets as the carry.
		line, err := readLine(p.r, p.frameLimit(helloDone))
		if err != nil && p.freezing.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
			// A handover (handover.go): what was read of the next frame
			// goes to the successor with the link, unparsed.
			p.carry = line
			close(p.frozen)
			return
		}
		if len(line) > 0 {
			var f frame
			if jerr := json.Unmarshal(line, &f); jerr != nil {
				p.fail(fmt.Errorf("%w: a frame that is not JSON-RPC: %v", ErrClosed, jerr))
				return
			}
			switch {
			case f.Method != "" && f.ID != nil: // a call
				if f.Method == "isolation.hello" {
					var far Hello
					_ = json.Unmarshal(f.Params, &far)
					if cerr := compatible(far.Version); cerr != nil {
						_ = p.write(&frame{ID: f.ID, Error: encodeErr(cerr)})
						p.fail(cerr)
						return
					}
					p.Hello = far
					// Before the reply: the far end may send on a stream
					// the moment it has it, and must find this window.
					p.win.Store(int64(streamWindowOf(p.cfg.ownWindow(), far.Window)))
					_ = p.reply(f.ID, p.cfg.hello(role), nil)
					helloDone = true
					continue
				}
				if !helloDone && p.isServer() {
					_ = p.reply(f.ID, nil, fmt.Errorf("%w: no isolation.hello yet", ErrDenied))
					continue
				}
				ctx, cancel := context.WithCancel(p.ctx)
				id := *f.ID
				imu.Lock()
				inflight[id] = cancel
				imu.Unlock()
				p.serving.Add(1)
				go func(f frame) {
					defer p.serving.Add(-1)
					defer func() {
						imu.Lock()
						delete(inflight, id)
						imu.Unlock()
						cancel()
					}()
					if p.handler == nil {
						_ = p.reply(f.ID, nil, fmt.Errorf("%w: %s", ErrNotImplemented, f.Method))
						return
					}
					var after afterReply
					res, herr := p.handler(context.WithValue(ctx, afterReplyKey{}, &after), p, f.Method, f.Params)
					_ = p.reply(f.ID, res, herr)
					if after.f != nil {
						after.f(herr == nil)
					}
				}(f)
			case f.Method != "": // a notification
				switch f.Method {
				case "$/cancel":
					var c struct{ ID int64 }
					_ = json.Unmarshal(f.Params, &c)
					imu.Lock()
					if cancel := inflight[c.ID]; cancel != nil {
						cancel()
					}
					imu.Unlock()
				case "stream.data", "stream.close", "stream.credit":
					p.streamFrame(f.Method, f.Params)
				default:
					if p.handler != nil {
						go func(f frame) { _, _ = p.handler(p.ctx, p, f.Method, f.Params) }(f)
					}
				}
			case f.ID != nil: // a response
				if !p.isServer() {
					helloDone = true
				}
				p.pmu.Lock()
				ch := p.pending[*f.ID]
				delete(p.pending, *f.ID)
				p.pmu.Unlock()
				if ch != nil {
					ch <- &f
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				p.fail(ErrClosed)
			} else {
				p.fail(fmt.Errorf("%w: %w", ErrClosed, err))
			}
			return
		}
	}
}

func (p *Peer) isServer() bool { return p.nextStream.Load()%2 == 0 }

func (p *Peer) reply(id *int64, res any, err error) error {
	if err != nil {
		return p.write(&frame{ID: id, Error: encodeErr(err)})
	}
	raw, merr := json.Marshal(res)
	if merr != nil {
		return p.write(&frame{ID: id, Error: encodeErr(merr)})
	}
	return p.write(&frame{ID: id, Result: raw})
}

// The sentinels and typed errors that cross the link.
var errKinds = []struct {
	kind string
	err  error
}{
	// gone before not_found: an ErrGone is also ErrNotFound, and the
	// narrower name is the one that says what happened (decodeErr gives
	// it back matching both).
	{"gone", ErrGone},
	{"not_found", ErrNotFound}, {"not_implemented", ErrNotImplemented}, {"closed", ErrClosed},
	{"denied", ErrDenied}, {"busy", ErrBusy}, {"cgroup_unused", ErrCgroupUnused},
	{"dirty", ErrDirty},
	{"tree_limit", ErrTreeLimit},
}

func encodeErr(err error) *rpcError {
	e := &rpcError{Code: -32000, Message: err.Error(), Data: &rpcErrorDetail{}}
	var ue *UnavailableError
	var me *UnmetError
	var ce *ConflictError
	var be *BootstrapError
	var ac *AtCapacityError
	switch {
	case errors.As(err, &ac):
		e.Data.Kind, e.Data.Fields = "at_capacity", mustJSON(ac)
	case errors.As(err, &ue):
		e.Data.Kind, e.Data.Fields = "unavailable", mustJSON(ue)
	case errors.As(err, &me):
		e.Data.Kind, e.Data.Fields = "unmet", mustJSON(me)
	case errors.As(err, &ce):
		e.Data.Kind, e.Data.Fields = "conflict", mustJSON(ce)
	case errors.As(err, &be):
		e.Data.Kind, e.Data.Fields = "bootstrap", mustJSON(be)
	default:
		for _, k := range errKinds {
			if errors.Is(err, k.err) {
				e.Data.Kind = k.kind
				break
			}
		}
	}
	return e
}

// remoteErr is an error from the far end: its message, and the sentinel it
// matched there.
type remoteErr struct {
	msg      string
	sentinel error
}

func (e *remoteErr) Error() string { return e.msg }
func (e *remoteErr) Unwrap() error { return e.sentinel }

func decodeErr(e *rpcError) error {
	if e.Data != nil {
		switch e.Data.Kind {
		case "unavailable":
			var v UnavailableError
			if json.Unmarshal(e.Data.Fields, &v) == nil {
				return &v
			}
		case "unmet":
			var v UnmetError
			if json.Unmarshal(e.Data.Fields, &v) == nil {
				return &v
			}
		case "conflict":
			var v ConflictError
			if json.Unmarshal(e.Data.Fields, &v) == nil {
				return &v
			}
		case "bootstrap":
			var v BootstrapError
			if json.Unmarshal(e.Data.Fields, &v) == nil {
				return &v
			}
		case "at_capacity":
			var v AtCapacityError
			if json.Unmarshal(e.Data.Fields, &v) == nil {
				return &v
			}
		}
		if e.Data.Kind == "gone" {
			return &remoteErr{msg: e.Message, sentinel: goneError{}}
		}
		for _, k := range errKinds {
			if e.Data.Kind == k.kind {
				return &remoteErr{msg: e.Message, sentinel: k.err}
			}
		}
	}
	return errors.New(e.Message)
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// Stream is one multiplexed stream on a link: ordered bytes, or (Datagram)
// one message per Read/Write.
type Stream struct {
	p        *Peer
	id       uint64
	datagram bool
	// named is set once this end opened it or a call named it (AcceptStream);
	// a stream the far end sent to first is held until then.
	named bool

	mu     sync.Mutex
	cond   *sync.Cond
	buf    [][]byte // received, unread
	unread int
	rclose error // the far end's close of its sending (io.EOF on a clean close)
	lclose error // this end closed (or the link died)
	// wclosed: this end sent its close. reset: the far end Closed (it reads
	// no more), so writing to it is pointless.
	wclosed bool
	reset   bool
	credit  int // bytes this end may still send
	// granted is bytes read since the last credit sent back.
	granted int
}

// ErrStreamReset is what a reader gets when the far end Closed its stream
// (gone, not done) rather than ending its sending with CloseWrite (io.EOF):
// a keyboard that went away, not a stdin that was closed.
var ErrStreamReset = errors.New("isolation: the far end closed the stream")

// held streams and their bytes are bounded: a far end that names streams
// it never uses, or sends past its credit, is broken or hostile, and the
// link fails rather than buffer without end.
const maxHeldStreams = 1024

// OpenStream numbers a new stream on this end. The far end learns of it
// from the call that names its id.
func (p *Peer) OpenStream(datagram bool) *Stream {
	id := p.nextStream.Add(2) - 2
	return p.addStream(id, datagram)
}

// AcceptStream is the far end's stream id, named in a call's params. A
// stream the far end already forgot (it Closed before the call ran) comes
// back closed.
func (p *Peer) AcceptStream(id uint64, datagram bool) *Stream {
	p.smu.Lock()
	if s := p.streams[id]; s != nil {
		if !s.named {
			s.named = true
			p.held--
		}
		p.smu.Unlock()
		s.mu.Lock()
		s.datagram = datagram
		s.mu.Unlock()
		return s
	}
	if p.farIDGone(id) {
		p.smu.Unlock()
		s := &Stream{p: p, id: id, datagram: datagram, named: true, rclose: io.EOF, lclose: io.ErrClosedPipe, reset: true, wclosed: true}
		s.cond = sync.NewCond(&s.mu)
		return s
	}
	p.smu.Unlock()
	return p.addStream(id, datagram)
}

func (p *Peer) addStream(id uint64, datagram bool) *Stream {
	s := &Stream{p: p, id: id, datagram: datagram, named: true, credit: p.window()}
	s.cond = sync.NewCond(&s.mu)
	p.smu.Lock()
	if old := p.streams[id]; old != nil {
		p.smu.Unlock()
		return old
	}
	p.streams[id] = s
	p.smu.Unlock()
	select {
	case <-p.done:
		s.closeLocal(ErrClosed)
	default:
	}
	return s
}

func (p *Peer) isFarID(id uint64) bool { return id%2 == p.farFloor%2 }

// farIDGone: called with smu held.
func (p *Peer) farIDGone(id uint64) bool {
	return p.isFarID(id) && (id < p.farFloor || p.farGone[id])
}

// forget drops a stream from the link's table once neither end will send
// on it again; the holder keeps reading what was buffered.
func (p *Peer) forget(s *Stream) {
	p.smu.Lock()
	defer p.smu.Unlock()
	if p.streams[s.id] != s {
		return
	}
	delete(p.streams, s.id)
	if !s.named {
		p.held--
	}
	if p.isFarID(s.id) {
		p.farGone[s.id] = true
		for p.farGone[p.farFloor] {
			delete(p.farGone, p.farFloor)
			p.farFloor += 2
		}
	}
}

// ID is the stream's number, to name in a call.
func (s *Stream) ID() uint64 { return s.id }

type streamMsg struct {
	ID   uint64 `json:"id"`
	Data string `json:"data,omitempty"`
	N    int    `json:"n,omitempty"`
	Err  string `json:"err,omitempty"`
	// Reset (on stream.close): the sender also stops reading; forget it.
	Reset bool `json:"reset,omitempty"`
}

func (p *Peer) streamFrame(method string, raw json.RawMessage) {
	var m streamMsg
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	p.smu.Lock()
	s := p.streams[m.ID]
	if s == nil {
		// A close is held as data is. It is often the FIRST frame on a
		// stream: a sender refused before it flushed a byte (a tree the
		// host's limiter stopped inside gzip's buffer, a source that
		// failed) or an empty one (an empty Put, a bare CloseWrite), and
		// the sender writes it the moment it has it, while the call that
		// names the stream is still on its way or its handler not yet
		// running. Dropped as late, the handler read a stream that never
		// ended and the call hung. A reset (Close) is held too, and
		// forgotten at once below, so AcceptStream finds it gone.
		// Credit is not: it answers bytes this end sent, which only a
		// named stream can have.
		if method == "stream.credit" || !p.isFarID(m.ID) || p.farIDGone(m.ID) {
			// One of ours we forgot, or a far stream already gone: late.
			p.smu.Unlock()
			return
		}
		if p.held >= maxHeldStreams {
			p.smu.Unlock()
			p.fail(fmt.Errorf("isolation: the far end opened over %d streams no call named", maxHeldStreams))
			return
		}
		// Data or a close can beat the call that names the stream: hold it.
		s = &Stream{p: p, id: m.ID, credit: p.window()}
		s.cond = sync.NewCond(&s.mu)
		p.streams[m.ID] = s
		p.held++
	}
	p.smu.Unlock()
	s.mu.Lock()
	forget := false
	switch method {
	case "stream.data":
		b, err := base64.StdEncoding.DecodeString(m.Data)
		if err != nil {
			s.mu.Unlock()
			return
		}
		if s.rclose != nil {
			s.mu.Unlock()
			return // after its own close: late, drop
		}
		win := p.window()
		if !s.datagram && s.unread+s.granted+len(b) > win {
			s.mu.Unlock()
			p.fail(fmt.Errorf("isolation: stream %d: the far end sent past its credit", s.id))
			return
		}
		if s.datagram && s.unread+len(b) > win {
			break // a datagram over the window: drop it, as udp would
		}
		s.buf = append(s.buf, b)
		s.unread += len(b)
	case "stream.credit":
		s.credit += m.N
	case "stream.close":
		if s.rclose == nil {
			switch {
			case m.Err != "":
				s.rclose = errors.New(m.Err)
			case m.Reset:
				s.rclose = ErrStreamReset
			default:
				s.rclose = io.EOF
			}
		}
		if m.Reset {
			s.reset = true
		}
		forget = s.wclosed || s.reset
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	if forget {
		p.forget(s)
	}
}

// Read reads received bytes (a whole datagram, for a datagram stream;
// truncated to len(b) as udp would).
func (s *Stream) Read(b []byte) (int, error) {
	s.mu.Lock()
	for len(s.buf) == 0 && s.rclose == nil && s.lclose == nil {
		s.cond.Wait()
	}
	if len(s.buf) == 0 {
		err := s.rclose
		if err == nil {
			err = s.lclose
		}
		s.mu.Unlock()
		return 0, err
	}
	var n int
	if s.datagram {
		n = copy(b, s.buf[0])
		n0 := len(s.buf[0])
		s.buf = s.buf[1:]
		s.unread -= n0
		s.granted += n0
	} else {
		for n < len(b) && len(s.buf) > 0 {
			c := copy(b[n:], s.buf[0])
			n += c
			if c == len(s.buf[0]) {
				s.buf = s.buf[1:]
			} else {
				s.buf[0] = s.buf[0][c:]
			}
		}
		s.unread -= n
		s.granted += n
	}
	grant := 0
	// No credit back once the far end finished sending: it will not use it.
	if s.granted >= s.p.window()/2 && s.rclose == nil {
		grant, s.granted = s.granted, 0
	}
	s.mu.Unlock()
	if grant > 0 {
		_ = s.p.Notify("stream.credit", streamMsg{ID: s.id, N: grant})
	}
	return n, nil
}

// Write sends b, waiting for credit. A datagram stream sends b as one
// datagram, or drops it when it does not fit the credit (as udp would).
// The far end's CloseWrite does not stop this end's writes (a half-closed
// tcp connection still carries the reply); its Close (reset) does.
func (s *Stream) Write(b []byte) (int, error) {
	if s.datagram {
		if len(b) > maxChunk {
			return 0, fmt.Errorf("isolation: a datagram of %d bytes is over the %d limit", len(b), maxChunk)
		}
		s.mu.Lock()
		if err := s.writeErr(); err != nil {
			s.mu.Unlock()
			return 0, err
		}
		if s.credit < len(b) {
			s.mu.Unlock()
			return len(b), nil // dropped
		}
		s.credit -= len(b)
		s.mu.Unlock()
		return len(b), s.p.Notify("stream.data", streamMsg{ID: s.id, Data: base64.StdEncoding.EncodeToString(b)})
	}
	n := 0
	for n < len(b) {
		s.mu.Lock()
		for s.credit == 0 && s.writeErr() == nil {
			s.cond.Wait()
		}
		if err := s.writeErr(); err != nil {
			s.mu.Unlock()
			return n, err
		}
		c := min(len(b)-n, s.credit, maxChunk)
		s.credit -= c
		s.mu.Unlock()
		if err := s.p.Notify("stream.data", streamMsg{ID: s.id, Data: base64.StdEncoding.EncodeToString(b[n : n+c])}); err != nil {
			return n, err
		}
		n += c
	}
	return n, nil
}

// writeErr: with s.mu held.
func (s *Stream) writeErr() error {
	switch {
	case s.lclose != nil:
		return s.lclose
	case s.wclosed:
		return io.ErrClosedPipe
	case s.reset:
		return io.ErrClosedPipe // the far end reads no more
	}
	return nil
}

// CloseWrite ends this end's sending (the far end reads io.EOF), and
// CloseWithError ends it with an error the far end reads. Reading goes on.
func (s *Stream) CloseWrite() error { return s.CloseWithError(nil) }

// CloseWithError: see CloseWrite.
func (s *Stream) CloseWithError(err error) error { return s.sendClose(err, false) }

func (s *Stream) sendClose(err error, reset bool) error {
	s.mu.Lock()
	already := s.wclosed && !reset
	s.wclosed = true
	forget := s.rclose != nil || reset
	s.cond.Broadcast()
	s.mu.Unlock()
	var nerr error
	if !already {
		m := streamMsg{ID: s.id, Reset: reset}
		if err != nil {
			m.Err = err.Error()
		}
		nerr = s.p.Notify("stream.close", m)
	}
	if forget {
		s.p.forget(s)
	}
	return nerr
}

// Close ends both directions: the far end reads EOF, its writes fail, and
// both ends forget the stream.
func (s *Stream) Close() error {
	s.mu.Lock()
	done := s.lclose != nil
	s.mu.Unlock()
	if done {
		return nil
	}
	_ = s.sendClose(nil, true)
	s.closeLocal(io.ErrClosedPipe)
	return nil
}

func (s *Stream) closeLocal(err error) {
	s.mu.Lock()
	if s.lclose == nil {
		s.lclose = err
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

type afterReplyKey struct{}

type afterReply struct{ f func(ok bool) }

// AfterReply runs f once the reply to the call ctx is serving has been
// written (ok: the reply was a result, not an error), on the handler's
// goroutine. It is how a handler acts only after its caller has the
// answer: an upgrade whose restart would close the link before the
// reply was on it. False when ctx is not a call's.
func AfterReply(ctx context.Context, f func(ok bool)) bool {
	a, _ := ctx.Value(afterReplyKey{}).(*afterReply)
	if a == nil {
		return false
	}
	a.f = f
	return true
}
