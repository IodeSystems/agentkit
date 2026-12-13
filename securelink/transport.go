package securelink

// The handshake's two calls and the established channel. Trust is the
// caller's: the initiator names the one key it will talk to (PeerStatic:
// IK cannot complete with anyone else), and the responder's Verifier sees
// the initiator's static key and the prologue before anything is sent
// back. Neither side knows what an "owner" is: Accepted carries an ID and
// free Attrs, and the caller maps those onto its own identity
// (isolation.SecureIdentity).

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Conn carries whole messages: a WebSocket, a relay channel, or a byte
// stream through FrameConn.
type Conn interface {
	ReadMessage() ([]byte, error)
	WriteMessage([]byte) error
	Close() error
}

// FrameConn is a Conn over a byte stream: each message is a 2-byte
// big-endian length and its bytes (the Noise spec's suggested framing).
// A write that makes no progress for 30 s fails when rw takes deadlines
// (writeTimeout).
func FrameConn(rw io.ReadWriteCloser) Conn { return &frameConn{rw: rw, wto: writeTimeout} }

type frameConn struct {
	rw  io.ReadWriteCloser
	wto time.Duration // per message, when rw takes write deadlines; 0 none
	wmu sync.Mutex
	rmu sync.Mutex
}

func (f *frameConn) ReadMessage() ([]byte, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	var h [2]byte
	if _, err := io.ReadFull(f.rw, h[:]); err != nil {
		return nil, err
	}
	b := make([]byte, int(h[0])<<8|int(h[1]))
	if _, err := io.ReadFull(f.rw, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// writeTimeout bounds one message's write on a FrameConn over a stream that
// takes deadlines (a net.Conn): past it the write fails, and a Session
// drops the transport (Linger then runs). Without it a peer that stops
// reading (a zero TCP window; a replayed resume hello whose sender never
// reads) blocks the write for as long as the connection stays up, and with
// it every Session.Send and every ack behind the transport's lock. 30 s of
// no progress on one message (at most 64 KiB) is a dead peer, not a slow
// one. A stream without deadlines (a pipe, a WebSocket wrapper) is not
// bounded here: its own transport has to be.
const writeTimeout = 30 * time.Second

func (f *frameConn) WriteMessage(b []byte) error {
	if len(b) > MaxMessage {
		return ErrTooLarge
	}
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if d, ok := f.rw.(interface{ SetWriteDeadline(time.Time) error }); ok && f.wto > 0 {
		if d.SetWriteDeadline(time.Now().Add(f.wto)) == nil {
			defer d.SetWriteDeadline(time.Time{})
		}
	}
	// One Write per message: a datagram-ish rw (a pipe a peer reads in
	// chunks) never sees a header without its body interleaved.
	buf := make([]byte, 2+len(b))
	buf[0], buf[1] = byte(len(b)>>8), byte(len(b))
	copy(buf[2:], b)
	_, err := f.rw.Write(buf)
	return err
}

func (f *frameConn) Close() error { return f.rw.Close() }

// Hello is what a responder's Verifier decides on.
type Hello struct {
	// Prologue binds the channel to its protocol ("dun-tunnel-v1",
	// "dun-agent/1"): both sides mixed it into the handshake, so a
	// handshake made for one protocol does not complete as another. It is
	// the responder's own (an initiator with another fails to decrypt
	// before the Verifier is asked); it is here so one Verifier can serve
	// several.
	Prologue string
	// Static is the initiator's static X25519 key, proven by the handshake.
	Static []byte
	// Payload is the initiator's first-message payload (encrypted, but not
	// yet forward secret: it is protected by the responder's static key).
	Payload []byte
}

// Accepted is a Verifier's yes.
type Accepted struct {
	// ID names the peer; "" is KeyID(Static).
	ID string
	// Attrs are the caller's, carried to whoever maps the peer onto its
	// own identity (an "owner" flag, a device name).
	Attrs map[string]string
	// Reply is sent back in the second message, encrypted.
	Reply []byte
	// Static is the peer's key (set by Respond).
	Static []byte
}

// Verifier decides an initiator. An error refuses: nothing is sent back,
// and the connection is closed.
type Verifier func(Hello) (Accepted, error)

// ErrUnknownKey is Pinned's refusal.
var ErrUnknownKey = errors.New("securelink: not a known key")

// Pinned accepts the keys in keys (by KeyID) as their Accepted, and no
// other.
func Pinned(keys map[string]Accepted) Verifier {
	return func(h Hello) (Accepted, error) {
		a, ok := keys[KeyID(h.Static)]
		if !ok {
			return Accepted{}, ErrUnknownKey
		}
		return a, nil
	}
}

// InitConfig is the initiator's side.
type InitConfig struct {
	Prologue   string
	Static     Identity // a Keypair, or a key held elsewhere
	PeerStatic []byte   // the responder's key, pinned: no other completes
	Payload    []byte   // sent in the first message
	Random     io.Reader
}

// RespConfig is the responder's side.
type RespConfig struct {
	Prologue string
	Static   Identity // a Keypair, or a key held elsewhere
	Verify   Verifier // required
	Random   io.Reader
}

// closeOnDone closes c if ctx ends while f runs: a handshake on a conn
// whose Read cannot take a ctx.
func closeOnDone(ctx context.Context, c Conn, f func() error) error {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err := f()
	if !stop() { // ctx ended first: c was closed under f
		if err == nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return err
}

// Initiate runs the initiator's handshake on c and returns the channel and
// the responder's reply. ctx bounds the handshake only. On any error c is
// closed.
func Initiate(ctx context.Context, c Conn, cfg InitConfig) (*Transport, []byte, error) {
	var t *Transport
	var reply []byte
	err := closeOnDone(ctx, c, func() error {
		if len(cfg.PeerStatic) != keyLen {
			return fmt.Errorf("%w: no responder key", ErrHandshake)
		}
		if cfg.Static == nil {
			return fmt.Errorf("%w: no static key", ErrHandshake)
		}
		e, err := keypairFrom(cfg.Random)
		if err != nil {
			return err
		}
		s := newIK(cfg.Prologue, cfg.PeerStatic)
		m1, err := initMsg1(s, cfg.Static, e, cfg.PeerStatic, cfg.Payload)
		if err != nil {
			return err
		}
		if len(m1) > MaxMessage {
			return ErrTooLarge
		}
		if err := c.WriteMessage(m1); err != nil {
			return err
		}
		m2, err := c.ReadMessage()
		if err != nil {
			return err
		}
		if len(m2) > MaxMessage {
			return ErrTooLarge
		}
		p, c1, c2, err := initMsg2(s, cfg.Static, e, m2)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHandshake, err)
		}
		reply = p
		t = newTransport(c, cfg.PeerStatic, c1, c2)
		return nil
	})
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	return t, reply, nil
}

// Respond runs the responder's handshake on c. On any error, the
// Verifier's refusal included, c is closed with nothing sent.
func Respond(ctx context.Context, c Conn, cfg RespConfig) (*Transport, Accepted, error) {
	var t *Transport
	var acc Accepted
	err := closeOnDone(ctx, c, func() error {
		if cfg.Verify == nil {
			return fmt.Errorf("%w: no Verifier", ErrHandshake)
		}
		m1, err := c.ReadMessage()
		if err != nil {
			return err
		}
		if len(m1) > MaxMessage {
			return ErrTooLarge
		}
		if cfg.Static == nil {
			return fmt.Errorf("%w: no static key", ErrHandshake)
		}
		pub := cfg.Static.PublicKey()
		s := newIK(cfg.Prologue, pub[:])
		re, rs, payload, err := respMsg1(s, cfg.Static, m1)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHandshake, err)
		}
		if acc, err = cfg.Verify(Hello{Prologue: cfg.Prologue, Static: rs, Payload: payload}); err != nil {
			return err
		}
		acc.Static = rs
		if acc.ID == "" {
			acc.ID = KeyID(rs)
		}
		e, err := keypairFrom(cfg.Random)
		if err != nil {
			return err
		}
		m2, c1, c2, err := respMsg2(s, e, re, rs, acc.Reply)
		if err != nil {
			return err
		}
		if len(m2) > MaxMessage {
			return ErrTooLarge
		}
		if err := c.WriteMessage(m2); err != nil {
			return err
		}
		t = newTransport(c, rs, c2, c1)
		return nil
	})
	if err != nil {
		_ = c.Close()
		return nil, Accepted{}, err
	}
	return t, acc, nil
}

// RekeyEvery: each direction's key is replaced (Noise's REKEY) after this
// many messages, at the same message on both sides. A key that never
// changes would make a long-lived link's compromise retroactive to its
// start; rekeying bounds that to a window.
const RekeyEvery = 1 << 16

// Transport is an established channel: whole messages, in order, each
// authenticated. Any read failure is final (a dropped or altered message
// leaves the nonces out of step).
type Transport struct {
	c    Conn
	peer []byte

	wmu   sync.Mutex
	send  *cipherState
	sent  uint64
	rmu   sync.Mutex
	recv  *cipherState
	recvd uint64
	every uint64 // RekeyEvery; tests set it lower
	once  sync.Once
	cerr  error
}

func newTransport(c Conn, peer []byte, send, recv *cipherState) *Transport {
	return &Transport{c: c, peer: append([]byte(nil), peer...), send: send, recv: recv, every: RekeyEvery}
}

// Peer is the far end's static key.
func (t *Transport) Peer() []byte { return t.peer }

// SamePeer reports whether static is the far end's key (constant time).
func (t *Transport) SamePeer(static []byte) bool {
	return subtle.ConstantTimeCompare(t.peer, static) == 1
}

// Write encrypts and sends one message of at most MaxPlain bytes.
func (t *Transport) Write(p []byte) error {
	if len(p) > MaxPlain {
		return ErrTooLarge
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	ct, err := t.send.encrypt(nil, p)
	if err != nil {
		return err
	}
	t.sent++
	if t.sent%t.every == 0 {
		t.send.rekey()
	}
	return t.c.WriteMessage(ct)
}

// Read receives and decrypts one message.
func (t *Transport) Read() ([]byte, error) {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	ct, err := t.c.ReadMessage()
	if err != nil {
		return nil, err
	}
	if len(ct) > MaxMessage {
		return nil, ErrTooLarge
	}
	p, err := t.recv.decrypt(nil, ct)
	if err != nil {
		return nil, err
	}
	t.recvd++
	if t.recvd%t.every == 0 {
		t.recv.rekey()
	}
	return p, nil
}

// Close closes the connection.
func (t *Transport) Close() error {
	t.once.Do(func() { t.cerr = t.c.Close() })
	return t.cerr
}

// Stream is the channel as a byte stream: writes are cut into MaxPlain
// messages, reads join them. It is what a stream protocol (isolation's
// link) runs on.
func (t *Transport) Stream() io.ReadWriteCloser { return &transportStream{t: t} }

type transportStream struct {
	t   *Transport
	buf []byte
}

func (s *transportStream) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		b, err := s.t.Read()
		if err != nil {
			return 0, err
		}
		s.buf = b
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *transportStream) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := min(len(p), MaxPlain)
		if err := s.t.Write(p[:c]); err != nil {
			return n, err
		}
		n += c
		p = p[c:]
	}
	return n, nil
}

func (s *transportStream) Close() error { return s.t.Close() }
