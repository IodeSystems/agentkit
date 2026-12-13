package isolation

// The link: newline-framed JSON-RPC 2.0 over any io.ReadWriteCloser, both
// sides able to call (the agent calls back for an Expose connection), with
// numbered byte or datagram streams multiplexed on it under credit flow
// control. wire.go documents the methods; this file knows framing, ids,
// streams and errors, not what a method means.
//
// Framing is one JSON object per line, read with bufio.Reader.ReadSlice's
// growable sibling (ReadBytes), never a Scanner: a frame is unbounded (a
// 64 KiB stream chunk in base64 is ~88 KiB) and a Scanner's token cap would
// cut it (mcpmgr learned the same).

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// streamWindow is a stream's initial credit, in bytes, each way.
const streamWindow = 64 << 10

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

	nextID  atomic.Int64
	pmu     sync.Mutex
	pending map[int64]chan *frame

	smu        sync.Mutex
	streams    map[uint64]*Stream
	nextStream atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	once   sync.Once
}

// Hello is the handshake each side sends.
type Hello struct {
	Version  string   `json:"version"`
	Role     string   `json:"role"` // "client", "host", "box"
	Features []string `json:"features,omitempty"`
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

// Features this build offers.
var features = []string{"pty", "jobs", "expose", "udp", "workspaces", "edit"}

// newPeer starts reading rw. client is true for the side that numbers its
// streams odd and sends the first hello.
func newPeer(rw io.ReadWriteCloser, client bool, role string, h Handler) *Peer {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Peer{
		rw: rw, r: bufio.NewReaderSize(rw, 64<<10), handler: h,
		pending: map[int64]chan *frame{}, streams: map[uint64]*Stream{},
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	if client {
		p.nextStream.Store(1)
	} else {
		p.nextStream.Store(2)
	}
	go p.readLoop(role)
	return p
}

// Dial makes the client end of a link and does the handshake.
func Dial(ctx context.Context, rw io.ReadWriteCloser, h Handler) (*Peer, error) {
	p := newPeer(rw, true, "client", h)
	var far Hello
	if err := p.Call(ctx, "isolation.hello", Hello{Version: ProtocolVersion, Role: "client", Features: features}, &far); err != nil {
		p.Close()
		return nil, err
	}
	if err := compatible(far.Version); err != nil {
		p.Close()
		return nil, err
	}
	p.Hello = far
	return p, nil
}

// Accept makes the serving end of a link: it answers the handshake (role
// "host" or "box") and serves calls with h as id.
func Accept(rw io.ReadWriteCloser, role string, id Identity, h Handler) *Peer {
	p := newPeer(rw, false, role, h)
	p.Identity = id
	return p
}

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
	select {
	case <-p.done:
		return ErrClosed
	default:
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

func (p *Peer) readLoop(role string) {
	inflight := map[int64]context.CancelFunc{}
	var imu sync.Mutex
	helloDone := false
	for {
		line, err := p.r.ReadBytes('\n')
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
					_ = p.reply(f.ID, Hello{Version: ProtocolVersion, Role: role, Features: features}, nil)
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
				go func(f frame) {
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
					res, herr := p.handler(ctx, p, f.Method, f.Params)
					_ = p.reply(f.ID, res, herr)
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
				p.fail(fmt.Errorf("%w: %v", ErrClosed, err))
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
	{"not_found", ErrNotFound}, {"not_implemented", ErrNotImplemented}, {"closed", ErrClosed},
	{"denied", ErrDenied}, {"busy", ErrBusy}, {"cgroup_unused", ErrCgroupUnused},
}

func encodeErr(err error) *rpcError {
	e := &rpcError{Code: -32000, Message: err.Error(), Data: &rpcErrorDetail{}}
	var ue *UnavailableError
	var me *UnmetError
	var ce *ConflictError
	var be *BootstrapError
	switch {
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

	mu     sync.Mutex
	cond   *sync.Cond
	buf    [][]byte // received, unread
	unread int
	rclose error // the far end's close (io.EOF on a clean close)
	lclose error // this end closed (or the link died)
	credit int   // bytes this end may still send
	// granted is bytes read since the last credit sent back.
	granted int
}

// OpenStream numbers a new stream on this end. The far end learns of it
// from the call that names its id.
func (p *Peer) OpenStream(datagram bool) *Stream {
	id := p.nextStream.Add(2) - 2
	return p.addStream(id, datagram)
}

// AcceptStream is the far end's stream id, named in a call's params.
func (p *Peer) AcceptStream(id uint64, datagram bool) *Stream {
	p.smu.Lock()
	if s := p.streams[id]; s != nil {
		p.smu.Unlock()
		s.mu.Lock()
		s.datagram = datagram
		s.mu.Unlock()
		return s
	}
	p.smu.Unlock()
	return p.addStream(id, datagram)
}

func (p *Peer) addStream(id uint64, datagram bool) *Stream {
	s := &Stream{p: p, id: id, datagram: datagram, credit: streamWindow}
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

// ID is the stream's number, to name in a call.
func (s *Stream) ID() uint64 { return s.id }

type streamMsg struct {
	ID   uint64 `json:"id"`
	Data string `json:"data,omitempty"`
	N    int    `json:"n,omitempty"`
	Err  string `json:"err,omitempty"`
}

func (p *Peer) streamFrame(method string, raw json.RawMessage) {
	var m streamMsg
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	p.smu.Lock()
	s := p.streams[m.ID]
	if s == nil && method == "stream.data" {
		// Data can beat the call that names the stream: hold it.
		s = &Stream{p: p, id: m.ID, credit: streamWindow}
		s.cond = sync.NewCond(&s.mu)
		p.streams[m.ID] = s
	}
	p.smu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch method {
	case "stream.data":
		b, err := base64.StdEncoding.DecodeString(m.Data)
		if err != nil {
			return
		}
		s.buf = append(s.buf, b)
		s.unread += len(b)
	case "stream.credit":
		s.credit += m.N
	case "stream.close":
		if m.Err != "" {
			s.rclose = errors.New(m.Err)
		} else {
			s.rclose = io.EOF
		}
	}
	s.cond.Broadcast()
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
	if s.granted >= streamWindow/2 {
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
func (s *Stream) Write(b []byte) (int, error) {
	if s.datagram {
		if len(b) > maxChunk {
			return 0, fmt.Errorf("isolation: a datagram of %d bytes is over the %d limit", len(b), maxChunk)
		}
		s.mu.Lock()
		if s.lclose != nil {
			s.mu.Unlock()
			return 0, s.lclose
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
		for s.credit == 0 && s.lclose == nil && s.rclose == nil {
			s.cond.Wait()
		}
		if s.lclose != nil {
			s.mu.Unlock()
			return n, s.lclose
		}
		if s.credit == 0 { // the far end closed and grants nothing more
			s.mu.Unlock()
			return n, io.ErrClosedPipe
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

// CloseWrite ends this end's sending (the far end reads io.EOF), and
// CloseWithError ends it with an error the far end reads.
func (s *Stream) CloseWrite() error { return s.CloseWithError(nil) }

// CloseWithError: see CloseWrite.
func (s *Stream) CloseWithError(err error) error {
	m := streamMsg{ID: s.id}
	if err != nil {
		m.Err = err.Error()
	}
	return s.p.Notify("stream.close", m)
}

// Close ends both directions and forgets the stream.
func (s *Stream) Close() error {
	_ = s.CloseWrite()
	s.closeLocal(io.ErrClosedPipe)
	s.p.smu.Lock()
	delete(s.p.streams, s.id)
	s.p.smu.Unlock()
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
