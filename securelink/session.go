package securelink

// A Session outlives its transports: every data frame is numbered, each
// side acknowledges what it has received and keeps what the other has not
// acknowledged; when a new transport attaches (a reconnect: a new
// handshake, fresh keys) the two exchange what they have received
// (resume.go) and the rest is sent again. Frames arrive in order on one
// transport, so a gap is a protocol error, not a loss to recover.
//
// Why here and not in each protocol on top: a link that drops for a
// second (a relay hop, Wi-Fi) would otherwise end every stream and job
// attachment above it, and each consumer would rebuild resumption. A
// session that never comes back (Linger) ends like a closed link, and the
// layer above recovers as it would from a restart.
//
// A frame's plaintext (dun's tunnel wire, byte for byte): type (1 byte),
// seq (8, big-endian), ack (8), then the payload. seq is 0 on anything but
// data.

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	frameData  = 1
	frameAck   = 2
	frameClose = 3
)

const frameHeader = 17

// MaxData is the largest payload one data frame carries.
const MaxData = MaxPlain - frameHeader

// MaxUnacked is how many bytes a side keeps unacknowledged before Send
// waits: the resend buffer's bound.
const MaxUnacked = 16 << 20

// An acknowledgement goes after ackEvery frames, or ackAfter after the
// first unacknowledged one.
var (
	ackAfter = 50 * time.Millisecond
	ackEvery = uint64(16)
)

// Session errors.
var (
	ErrClosed   = errors.New("securelink: the session is closed")
	ErrProtocol = errors.New("securelink: protocol error")
)

// PeerClosed is the reason a session ends when the far end closed it.
type PeerClosed struct{ Reason string }

func (e PeerClosed) Error() string { return "securelink: the peer closed the session: " + e.Reason }

type pending struct {
	seq  uint64
	data []byte
}

// Session is one side of a resumable session. Set the callbacks before the
// first Attach: Attach starts reading.
type Session struct {
	ID   string
	Peer []byte // the peer's static key, fixed at the first handshake

	// OnData gets each payload once, in order, on the transport's reader
	// goroutine. It may block (that holds the reader, and so the peer's
	// acks); Stream's reader does, to bound its buffer.
	OnData func([]byte)
	// OnDetach is called when a transport fails (not on Close).
	OnDetach func(error)
	// OnClose is called once when the session ends.
	OnClose func(error)
	// Linger is how long a detached session waits for a transport before
	// it closes; 0 waits until Close.
	Linger time.Duration
	// FlushTimeout bounds Stream's Close: it waits for the peer to
	// acknowledge what was written only while acks keep coming, and gives
	// up (closing abortively) after FlushTimeout with none. 0 is
	// defaultFlushTimeout; negative does not wait at all. Unbounded, a
	// Close hung for good on a peer that would never ack: a transport
	// dropped with Linger 0 and nothing reattaching, or a peer whose
	// reader is stuck behind its own full Stream buffer (OnData blocks,
	// so no ack is sent). Measured in isolation/fleet: a test's deferred
	// link Close hung the run instead of failing it.
	FlushTimeout time.Duration

	wmu sync.Mutex // seq order is write order
	// dmu holds one frame's handling, OnData included: a new transport's
	// reader waits for the old one's delivery, so payloads stay in order
	// and never run concurrently across a reconnect.
	dmu sync.Mutex

	mu           sync.Mutex
	cond         *sync.Cond
	next         uint64 // the last seq sent
	unacked      []pending
	unackedBytes int
	recv         uint64 // the last seq received in order
	ackSent      uint64
	t            *Transport
	gen          uint64
	closed       bool
	err          error
	lingerT      *time.Timer
	ackT         *time.Timer
	ackedAt      time.Time // when an ack last dropped unacked frames: Stream's Close's progress
	done         chan struct{}
	proven       bool // a frame from the peer has decrypted
	// unproven: the attached transport came from a resume hello and has
	// not yet carried a frame (attachProven). Linger keeps running and
	// the transport is dropped after proveWithin until one arrives.
	unproven bool
	// Each attach that needs proof has its own channel (ServeProof),
	// closed once by the path that settles it: unprovenCh the attached
	// unproven transport's, firstCh a new session's first frame's, and a
	// deferred attach's (attachProven, a live transport) its goroutine's.
	unprovenCh chan struct{}
	firstCh    chan struct{}
	// lastRecv is when the peer's last frame was handled (unix nanos), any
	// type, acks included: LastRecv.
	lastRecv atomic.Int64
}

// NewSession makes a session with no transport.
func NewSession(id string, peer []byte) *Session {
	s := &Session{ID: id, Peer: append([]byte(nil), peer...), done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func frame(typ byte, seq, ack uint64, p []byte) []byte {
	b := make([]byte, frameHeader+len(p))
	b[0] = typ
	binary.BigEndian.PutUint64(b[1:], seq)
	binary.BigEndian.PutUint64(b[9:], ack)
	copy(b[frameHeader:], p)
	return b
}

// Recv is the last seq received in order: what a handshake tells the peer.
func (s *Session) Recv() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recv
}

func (s *Session) sentSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// LastRecv is when the last frame from the peer arrived on an attached
// transport, of any type (an ack too), and the zero Time before the first.
// It is the link's sign of life that costs nothing extra: a caller that
// checks liveness (a fleet Manager's member.ping) asks only when this is
// old, so a ping never queues behind bulk data on a slow link to prove
// what the acks of that data already prove.
func (s *Session) LastRecv() time.Time {
	n := s.lastRecv.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// Closed reports whether the session has ended, and why.
func (s *Session) Closed() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed, s.err
}

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Attached reports whether a transport is attached.
func (s *Session) Attached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.t != nil
}

// Send queues p (at most MaxData) and sends it on the transport if one is
// attached. It waits while MaxUnacked bytes are unacknowledged.
func (s *Session) Send(p []byte) error {
	if len(p) > MaxData {
		return ErrTooLarge
	}
	s.mu.Lock()
	for !s.closed && len(s.unacked) > 0 && s.unackedBytes+len(p) > MaxUnacked {
		s.cond.Wait()
	}
	s.mu.Unlock()

	s.wmu.Lock()
	s.mu.Lock()
	if s.closed {
		err := s.err
		s.mu.Unlock()
		s.wmu.Unlock()
		return err
	}
	s.next++
	seq := s.next
	data := append([]byte(nil), p...)
	s.unacked = append(s.unacked, pending{seq, data})
	s.unackedBytes += len(data)
	t, ack := s.t, s.recv
	s.ackSent = ack
	s.mu.Unlock()
	var werr error
	if t != nil {
		werr = t.Write(frame(frameData, seq, ack, data))
	}
	// Not under wmu: detach runs OnDetach, which may reconnect (Attach).
	s.wmu.Unlock()
	if werr != nil {
		s.detach(t, werr)
	}
	return nil
}

// Detach drops the current transport (a newer one is coming). Frames read
// on it from now on are ignored.
func (s *Session) Detach() {
	s.mu.Lock()
	t := s.t
	s.t = nil
	s.gen++
	s.dropUnprovenLocked()
	s.lingerLocked()
	s.mu.Unlock()
	if t != nil {
		_ = t.Close()
	}
}

// Attach makes t the session's transport. peerRecv is the last seq the
// peer has received (from the resume handshake): what follows it is sent
// again.
func (s *Session) Attach(t *Transport, peerRecv uint64) error {
	return s.attachWith(t, peerRecv, nil, nil)
}

// attachWith is Attach with the transport's first message already read
// (attachProven): it is handled before anything else read on t. unproven
// attaches a transport no frame has proven yet (attachProven, with no live
// transport to lose): it sends, but Linger runs on until a frame arrives,
// and it is dropped after proveWithin if none does.
func (s *Session) attachWith(t *Transport, peerRecv uint64, first []byte, unproven chan struct{}) error {
	s.wmu.Lock()
	s.mu.Lock()
	if s.closed {
		err := s.err
		s.mu.Unlock()
		s.wmu.Unlock()
		_ = t.Close()
		return err
	}
	if peerRecv > s.next {
		s.mu.Unlock()
		s.wmu.Unlock()
		_ = t.Close()
		s.Close(ErrProtocol)
		return ErrProtocol
	}
	s.dropAckedLocked(peerRecv)
	old := s.t
	s.t = t
	s.gen++
	gen := s.gen
	s.dropUnprovenLocked() // the transport it was for is replaced
	s.unproven, s.unprovenCh = unproven != nil, unproven
	if unproven != nil {
		// The session is still as good as detached: a replayed hello
		// must not stop the clock on a peer that is gone.
		s.lingerLocked()
	} else if s.lingerT != nil {
		s.lingerT.Stop()
		s.lingerT = nil
	}
	resend := append([]pending(nil), s.unacked...)
	ack := s.recv
	s.ackSent = ack
	s.mu.Unlock()
	if old != nil && old != t {
		_ = old.Close()
	}
	// Read before resending: the peer may be resending too, and two sides
	// that only write would wait on each other forever.
	go s.read(t, gen, first)
	// An ack first, always: it proves to the far end that this side holds
	// the new keys (a replayed handshake cannot send it; attachProven), and
	// it is an ordinary frame any version of the peer accepts.
	werr := t.Write(frame(frameAck, 0, ack, nil))
	for _, f := range resend {
		if werr != nil {
			break
		}
		werr = t.Write(frame(frameData, f.seq, ack, f.data))
	}
	s.wmu.Unlock()
	if unproven != nil {
		time.AfterFunc(proveWithin, func() {
			s.mu.Lock()
			stale := s.gen == gen && s.unproven
			s.mu.Unlock()
			if stale {
				s.detach(t, errNotProven)
			}
		})
	}
	if werr != nil {
		s.detach(t, werr)
	}
	return nil
}

// errNotProven drops a resumed transport that sent no frame in proveWithin.
var errNotProven = errors.New("securelink: the resumed transport never proved its handshake")

// proveWithin bounds how long a transport that has not yet sent a valid
// frame is kept (attachProven, a new unproven session).
var proveWithin = 30 * time.Second

// attachProven attaches t, from a resume hello, as far as a hello alone
// may. The Noise IK first message has no freshness from the responder, so
// a recorded one replays: it decrypts, names this session and its key,
// and passes the Verifier. Only a frame under the new keys proves the
// initiator, so until one arrives:
//
//   - a live transport is kept: t is attached only after its first frame
//     (within proveWithin), else anyone on the path could cut a live
//     session off by replaying;
//   - with no live transport, t is attached at once but unproven: it may
//     carry this side's frames (only the key holder reads them; they stay
//     unacknowledged for the real peer), but Linger keeps running, and t
//     is dropped after proveWithin with no frame. A replayed hello used
//     to stop the Linger timer here: a session whose peer was gone for
//     good stayed open as long as the replayer held the connection.
//
// Attaching at once rather than waiting is for initiators that send
// nothing first on a resume (dun's tunnel and the desk's TypeScript
// client resend only what is unacknowledged): they read this side's
// frames, acknowledge them, and that proves them. The channel returned is
// closed when the attempt settles (ServeProof).
func (s *Session) attachProven(t *Transport, peerRecv uint64) (<-chan struct{}, error) {
	s.mu.Lock()
	live := s.t != nil
	s.mu.Unlock()
	pc := make(chan struct{})
	if !live {
		return pc, s.attachWith(t, peerRecv, nil, pc)
	}
	go func() {
		defer close(pc)
		stop := time.AfterFunc(proveWithin, func() { _ = t.Close() })
		b, err := t.Read()
		stop.Stop()
		if err != nil {
			_ = t.Close()
			return
		}
		_ = s.attachWith(t, peerRecv, b, nil)
	}()
	return pc, nil
}

// Proven reports whether a frame from the peer has arrived on the attached
// transport: false for a new session before its first frame and for a
// resumed transport before its first (attachProven).
func (s *Session) Proven() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proven && !s.unproven && s.t != nil
}

// awaitProof marks a new session's first attach as needing proof: the
// channel is closed at its first frame or its end (ServeProof).
func (s *Session) awaitProof() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.firstCh = make(chan struct{})
	return s.firstCh
}

// dropUnprovenLocked settles the attached unproven transport's attempt: it
// is detached or replaced, unproven.
func (s *Session) dropUnprovenLocked() {
	s.unproven = false
	closeCh(&s.unprovenCh)
}

// closeCh closes *c once and forgets it.
func closeCh(c *chan struct{}) {
	if *c != nil {
		close(*c)
		*c = nil
	}
}

func (s *Session) dropAckedLocked(ack uint64) {
	i := 0
	for i < len(s.unacked) && s.unacked[i].seq <= ack {
		s.unackedBytes -= len(s.unacked[i].data)
		i++
	}
	if i > 0 {
		s.unacked = append([]pending(nil), s.unacked[i:]...)
		s.ackedAt = time.Now()
		s.cond.Broadcast()
	}
}

func (s *Session) read(t *Transport, gen uint64, first []byte) {
	if first != nil && !s.handle(t, gen, first) {
		return
	}
	for {
		b, err := t.Read()
		if err != nil {
			s.detach(t, err)
			return
		}
		if !s.handle(t, gen, b) {
			return
		}
	}
}

// handle processes one frame read on t; false stops t's reader.
func (s *Session) handle(t *Transport, gen uint64, b []byte) bool {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if len(b) < frameHeader {
		s.detach(t, ErrProtocol)
		return false
	}
	typ := b[0]
	seq := binary.BigEndian.Uint64(b[1:])
	ack := binary.BigEndian.Uint64(b[9:])
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if gen != s.gen {
		s.mu.Unlock()
		// A stale transport's frames are ignored, but not the peer's
		// close: it is the peer's word (under that transport's keys) that
		// the session is over, whatever this side did to the transport
		// meanwhile. Racing it was a write that failed as the peer closed
		// its end after the close frame: the write's detach bumped gen
		// first, the close was dropped, and the session sat detached
		// (to its Linger, or for good with Linger 0: a Send waiting on
		// MaxUnacked never returned).
		if typ == frameClose {
			s.Close(PeerClosed{string(b[frameHeader:])})
		}
		return false
	}
	// A new session's first frame, or a resumed transport's: the peer
	// holds the keys.
	closeCh(&s.firstCh)
	s.proven = true
	if s.unproven {
		s.dropUnprovenLocked()
		if s.lingerT != nil {
			s.lingerT.Stop()
			s.lingerT = nil
		}
	}
	s.lastRecv.Store(time.Now().UnixNano())
	if ack > s.next {
		s.mu.Unlock()
		s.Close(ErrProtocol)
		return false
	}
	s.dropAckedLocked(ack)
	deliver := false
	switch typ {
	case frameData:
		switch {
		case seq == s.recv+1:
			s.recv = seq
			deliver = true
		case seq <= s.recv: // sent again across a reconnect: had it
		default:
			s.mu.Unlock()
			s.Close(ErrProtocol)
			return false
		}
		if s.recv-s.ackSent >= ackEvery {
			s.scheduleAckLocked(0)
		} else {
			s.scheduleAckLocked(ackAfter)
		}
	case frameAck:
	case frameClose:
		s.mu.Unlock()
		s.Close(PeerClosed{string(b[frameHeader:])})
		return false
	default:
		s.mu.Unlock()
		s.Close(ErrProtocol)
		return false
	}
	s.mu.Unlock()
	if deliver && s.OnData != nil {
		s.OnData(b[frameHeader:])
	}
	return true
}

func (s *Session) isProven() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.proven
}

func (s *Session) scheduleAckLocked(d time.Duration) {
	if s.ackT != nil {
		if d > 0 {
			return
		}
		s.ackT.Stop()
	}
	s.ackT = time.AfterFunc(d, s.sendAck)
}

func (s *Session) sendAck() {
	s.mu.Lock()
	s.ackT = nil
	t, ack := s.t, s.recv
	if t == nil || s.closed || ack == s.ackSent {
		s.mu.Unlock()
		return
	}
	s.ackSent = ack
	s.mu.Unlock()
	if err := t.Write(frame(frameAck, 0, ack, nil)); err != nil {
		s.detach(t, err)
	}
}

func (s *Session) detach(t *Transport, err error) {
	s.mu.Lock()
	if s.t != t {
		s.mu.Unlock()
		_ = t.Close()
		return
	}
	s.t = nil
	s.gen++
	s.dropUnprovenLocked()
	s.lingerLocked()
	closed := s.closed
	s.mu.Unlock()
	_ = t.Close()
	if !closed && s.OnDetach != nil {
		s.OnDetach(err)
	}
}

// lingerLocked starts the Linger timer for a session left with no transport.
func (s *Session) lingerLocked() {
	if s.Linger > 0 && !s.closed && s.lingerT == nil {
		s.lingerT = time.AfterFunc(s.Linger, func() { s.Close(errors.New("securelink: no transport came back")) })
	}
}

// Close ends the session at once: the peer is told when a transport is
// attached, waiting senders return, and OnClose is called. It is
// abortive: frames not yet acknowledged are dropped (with no transport,
// the peer learns nothing until its Linger). Stream's Close flushes first.
func (s *Session) Close(reason error) {
	if reason == nil {
		reason = ErrClosed
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.err = reason
	s.cond.Broadcast()
	if s.lingerT != nil {
		s.lingerT.Stop()
	}
	if s.ackT != nil {
		s.ackT.Stop()
	}
	t := s.t
	s.t = nil
	s.gen++
	s.unacked = nil
	s.unackedBytes = 0
	s.dropUnprovenLocked()
	closeCh(&s.firstCh)
	close(s.done)
	s.mu.Unlock()
	if t != nil {
		go func() {
			msg := reason.Error()
			if len(msg) > 200 {
				msg = msg[:200]
			}
			_ = t.Write(frame(frameClose, 0, 0, []byte(msg)))
			_ = t.Close()
		}()
	}
	if s.OnClose != nil {
		s.OnClose(reason)
	}
}

// maxStreamBuffer bounds what Stream holds unread: past it the session's
// reader waits for the consumer, which holds the peer's acks, which bounds
// the peer's Send by MaxUnacked. Nothing is dropped.
const maxStreamBuffer = 16 << 20

// Stream is the session as a byte stream, for a stream protocol on top
// (isolation's link): it sets OnData, so call it before the first Attach
// and do not set OnData yourself. Writes are cut into MaxData frames.
// Reads end with io.EOF when the far end Closed with ErrClosed, else with
// the session's error.
func (s *Session) Stream() io.ReadWriteCloser {
	st := &sessionStream{s: s}
	st.cond = sync.NewCond(&st.mu)
	s.OnData = st.push
	go func() {
		<-s.done
		st.mu.Lock()
		st.cond.Broadcast()
		st.mu.Unlock()
	}()
	return st
}

type sessionStream struct {
	s    *Session
	mu   sync.Mutex
	cond *sync.Cond
	buf  [][]byte
	n    int
}

func (st *sessionStream) push(b []byte) {
	b = append([]byte(nil), b...)
	st.mu.Lock()
	for st.n > 0 && st.n+len(b) > maxStreamBuffer {
		if closed, _ := st.s.Closed(); closed {
			st.mu.Unlock()
			return
		}
		st.cond.Wait()
	}
	st.buf = append(st.buf, b)
	st.n += len(b)
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *sessionStream) Read(p []byte) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for len(st.buf) == 0 {
		if closed, err := st.s.Closed(); closed {
			var pc PeerClosed
			if errors.Is(err, ErrClosed) || errors.As(err, &pc) && pc.Reason == ErrClosed.Error() {
				return 0, io.EOF
			}
			return 0, err
		}
		st.cond.Wait()
	}
	n := copy(p, st.buf[0])
	if n == len(st.buf[0]) {
		st.buf = st.buf[1:]
	} else {
		st.buf[0] = st.buf[0][n:]
	}
	st.n -= n
	st.cond.Broadcast()
	return n, nil
}

func (st *sessionStream) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := min(len(p), MaxData)
		if err := st.s.Send(p[:c]); err != nil {
			return n, err
		}
		n += c
		p = p[c:]
	}
	return n, nil
}

// defaultFlushTimeout is Session.FlushTimeout's 0: long enough for a
// reconnect or a slow link's next ack, short enough that a peer that is
// gone does not hold a Close (and the goroutine calling it) for good.
const defaultFlushTimeout = 30 * time.Second

// Close waits until everything written is acknowledged (across a
// reconnect, if one comes: bounded by Linger), then closes the session, so
// the far end reads it all and then io.EOF. The wait ends early when no
// ack has arrived for FlushTimeout (the peer is not going to take it):
// Close never hangs, the far end then reads the session's error.
func (st *sessionStream) Close() error {
	s := st.s
	d := s.FlushTimeout
	if d == 0 {
		d = defaultFlushTimeout
	}
	s.mu.Lock()
	start := time.Now()
	var wake *time.Timer
	for d > 0 && !s.closed && len(s.unacked) > 0 {
		// Progress is the later of this Close's start and the last ack:
		// a long flush that keeps moving is not cut off.
		since := start
		if s.ackedAt.After(since) {
			since = s.ackedAt
		}
		left := d - time.Since(since)
		if left <= 0 {
			break
		}
		// sync.Cond has no timed wait: a timer broadcasts under s.mu, and
		// the loop rechecks progress.
		if wake == nil {
			wake = time.AfterFunc(left, func() {
				s.mu.Lock()
				s.cond.Broadcast()
				s.mu.Unlock()
			})
		} else {
			wake.Reset(left)
		}
		s.cond.Wait()
	}
	cut := !s.closed && len(s.unacked) > 0
	s.mu.Unlock()
	if wake != nil {
		wake.Stop()
	}
	if cut {
		// Not ErrClosed: the far end must not read a clean io.EOF after a
		// stream that lost its tail.
		s.Close(ErrFlushTimeout)
		return ErrFlushTimeout
	}
	s.Close(nil)
	return nil
}

// ErrFlushTimeout is Stream's Close giving up on frames the peer did not
// acknowledge within Session.FlushTimeout: they are dropped, and the
// session closes with this error (the far end's reads return it).
var ErrFlushTimeout = errors.New("securelink: the peer acknowledged nothing within the flush timeout; unacknowledged data was dropped")
