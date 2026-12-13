package securelink

// A WebSocket Conn (RFC 6455), on the standard library: one binary message
// per Noise message, so a securelink handshake and its transport run over
// wss:// through a TLS-terminating reverse proxy (hz's HAProxy in front of
// trust's /link) exactly as over a byte stream.
//
// It is deliberately small, and strict where strictness is a security
// property rather than a nicety:
//
//   - A frame, and a whole message, is at most MaxMessage (65535) bytes: a
//     Noise message can be no larger, so anything bigger is an attack on
//     memory, refused before its payload is read.
//   - Control frames (ping, pong, close) must be FIN and at most 125 bytes
//     (§5.5): a fragmented control frame is refused, not reassembled.
//   - The server refuses unmasked client frames and the client refuses
//     masked server frames (§5.1): a proxy that rewrote the stream is a
//     protocol error, not something to tolerate.
//   - Text messages are refused: the link is binary.
//   - WSAccept checks Origin: no Origin (a non-browser client), or exactly
//     the configured own origin. A browser page elsewhere that opens a
//     WebSocket to the link is refused at upgrade (cross-site WebSocket
//     hijacking). The Noise handshake would refuse it too; this keeps an
//     unauthenticated browser from reaching the handshake at all.
//   - The client pings at least every 25 s (hz's HAProxy idles a tunnel
//     out at 50 s), and a ping still unanswered at the next tick closes the
//     link: a half-open TCP connection (a laptop that slept) surfaces as a
//     read error within two intervals instead of never.
//   - A 302 or 403 at upgrade is *ProxyBlockedError: a captive portal, an
//     SSO proxy or an Origin refusal, which a caller reports differently
//     from "trust is down".
//
// Not implemented, because nothing here needs them: extensions
// (permessage-deflate: compressing ciphertext gains nothing and invites
// CRIME-style questions), subprotocols, and text.
//
// speech/ws.go is the other client WebSocket in this module; securelink
// does not import it (securelink has no internal dependencies).

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsOpCont   = 0x0
	wsOpText   = 0x1
	wsOpBinary = 0x2
	wsOpClose  = 0x8
	wsOpPing   = 0x9
	wsOpPong   = 0xA

	// MaxPingEvery is the longest ping interval: under hz's HAProxy
	// tunnel timeout (50 s) with room for one lost ping.
	MaxPingEvery = 25 * time.Second
	// defaultPingEvery is the interval when WSOptions.PingEvery is 0.
	defaultPingEvery = 20 * time.Second
)

// WebSocket errors.
var (
	// ErrWSProtocol is a peer that broke RFC 6455 or this adapter's rules
	// (a frame over MaxMessage, a fragmented control frame, a text message,
	// wrong masking).
	ErrWSProtocol = errors.New("securelink: websocket protocol violation")
	// ErrWSOrigin is a refused Origin at upgrade.
	ErrWSOrigin = errors.New("securelink: websocket origin not allowed")
	// ErrBlockedByProxy is what *ProxyBlockedError matches.
	ErrBlockedByProxy = errors.New("securelink: websocket upgrade blocked by a proxy")
	// ErrPongMissed is a link closed because a ping went unanswered.
	ErrPongMissed = errors.New("securelink: websocket ping not answered")
)

// ProxyBlockedError is a 302 or 403 answer to the upgrade: something in
// the path (an SSO proxy, a captive portal, an Origin refusal) answered
// instead of the link.
type ProxyBlockedError struct {
	Status   int
	Location string // a 302's Location, if any
}

func (e *ProxyBlockedError) Error() string {
	if e.Location != "" {
		return fmt.Sprintf("securelink: websocket upgrade blocked by a proxy: HTTP %d to %s", e.Status, e.Location)
	}
	return fmt.Sprintf("securelink: websocket upgrade blocked by a proxy: HTTP %d", e.Status)
}

func (e *ProxyBlockedError) Is(target error) bool { return target == ErrBlockedByProxy }

// WSOptions configures either side.
type WSOptions struct {
	// Origin: the client sends it (none when ""); the server accepts a
	// request with no Origin or with exactly this one (scheme://host[:port],
	// compared case-insensitively), and refuses any other with 403.
	Origin string
	// Header is extra request headers (client only).
	Header http.Header
	// TLSConfig is the client's for wss:// (nil: the system roots, the
	// URL's host as ServerName).
	TLSConfig *tls.Config
	// Dial makes the TCP connection (nil: a net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// PingEvery is the ping interval (0: 20 s; capped at MaxPingEvery;
	// negative: no pings). Both sides answer pings either way.
	PingEvery time.Duration

	// tick replaces the ping ticker (tests drive pings without sleeping).
	tick <-chan time.Time
}

func (o WSOptions) pingEvery() time.Duration {
	switch {
	case o.PingEvery == 0:
		return defaultPingEvery
	case o.PingEvery > MaxPingEvery:
		return MaxPingEvery
	}
	return o.PingEvery
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// sameOrigin compares two origins case-insensitively, a missing default
// port equal to the explicit one.
func sameOrigin(a, b string) bool {
	na, ok1 := normOrigin(a)
	nb, ok2 := normOrigin(b)
	return ok1 && ok2 && na == nb
}

func normOrigin(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		switch scheme {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		default:
			return "", false
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// WSAccept upgrades r to a WebSocket and returns it as a Conn. On a
// refusal it has written the HTTP error and returns the reason.
func WSAccept(w http.ResponseWriter, r *http.Request, opts WSOptions) (Conn, error) {
	fail := func(status int, err error) (Conn, error) {
		http.Error(w, err.Error(), status)
		return nil, err
	}
	if r.Method != http.MethodGet {
		return fail(http.StatusMethodNotAllowed, fmt.Errorf("%w: method %s", ErrWSProtocol, r.Method))
	}
	if !headerHasToken(r.Header, "Connection", "upgrade") || !headerHasToken(r.Header, "Upgrade", "websocket") {
		return fail(http.StatusBadRequest, fmt.Errorf("%w: not a websocket upgrade", ErrWSProtocol))
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		return fail(http.StatusUpgradeRequired, fmt.Errorf("%w: version %q", ErrWSProtocol, r.Header.Get("Sec-WebSocket-Version")))
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if k, err := base64.StdEncoding.DecodeString(key); err != nil || len(k) != 16 {
		return fail(http.StatusBadRequest, fmt.Errorf("%w: bad Sec-WebSocket-Key", ErrWSProtocol))
	}
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || opts.Origin == "" || !sameOrigin(origins[0], opts.Origin) {
			return fail(http.StatusForbidden, fmt.Errorf("%w: %q", ErrWSOrigin, strings.Join(origins, ", ")))
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return fail(http.StatusInternalServerError, errors.New("securelink: the ResponseWriter cannot be hijacked"))
	}
	nc, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	if _, err := nc.Write([]byte(resp)); err != nil {
		nc.Close()
		return nil, err
	}
	// Anything the client sent after its request is already buffered.
	return newWSConn(nc, brw.Reader, false, opts), nil
}

// WSDial opens a WebSocket to rawURL (ws:// or wss://) and returns it as a
// Conn. ctx bounds the connect and the upgrade only.
func WSDial(ctx context.Context, rawURL string, opts WSOptions) (Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	var secure bool
	switch u.Scheme {
	case "wss":
		secure = true
	case "ws":
	default:
		return nil, fmt.Errorf("securelink: %q: not a ws:// or wss:// URL", rawURL)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("securelink: %q: no host", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[secure]
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	dial := opts.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	nc, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			nc.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { nc.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if secure {
		cfg := opts.TLSConfig.Clone()
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		cfg.NextProtos = []string{"http/1.1"} // an upgrade is HTTP/1.1 only
		tc := tls.Client(nc, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		nc = tc
	}
	var kb [16]byte
	if _, err := rand.Read(kb[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(kb[:])
	path := u.RequestURI()
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Opaque: path}, Host: u.Host, Header: http.Header{},
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	for k, vs := range opts.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	if opts.Origin != "" {
		req.Header.Set("Origin", opts.Origin)
	}
	if err := req.Write(nc); err != nil {
		return nil, err
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusForbidden:
		resp.Body.Close()
		return nil, &ProxyBlockedError{Status: resp.StatusCode, Location: resp.Header.Get("Location")}
	case resp.StatusCode != http.StatusSwitchingProtocols:
		resp.Body.Close()
		return nil, fmt.Errorf("securelink: websocket upgrade refused: %s", resp.Status)
	case !headerHasToken(resp.Header, "Upgrade", "websocket") || !headerHasToken(resp.Header, "Connection", "upgrade"):
		return nil, fmt.Errorf("%w: the server did not upgrade", ErrWSProtocol)
	case resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key):
		return nil, fmt.Errorf("%w: bad Sec-WebSocket-Accept", ErrWSProtocol)
	case resp.Header.Get("Sec-WebSocket-Extensions") != "":
		return nil, fmt.Errorf("%w: an extension nobody asked for", ErrWSProtocol)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	nc.SetDeadline(time.Time{})
	ok = true
	return newWSConn(nc, br, true, opts), nil
}

// wsConn is one WebSocket as a Conn.
type wsConn struct {
	nc     net.Conn
	br     *bufio.Reader
	client bool // masks what it sends; refuses masked frames

	wmu sync.Mutex
	rmu sync.Mutex

	mu       sync.Mutex
	awaiting bool // a ping is out, not yet answered
	pings    int  // pings sent (tests wait on it)
	closed   bool
	cerr     error // why it closed (ErrPongMissed), for the reader
	done     chan struct{}
}

func newWSConn(nc net.Conn, br *bufio.Reader, client bool, opts WSOptions) *wsConn {
	c := &wsConn{nc: nc, br: br, client: client, done: make(chan struct{})}
	if every := opts.pingEvery(); every > 0 || opts.tick != nil {
		tick := opts.tick
		var t *time.Ticker
		if tick == nil {
			t = time.NewTicker(every)
			tick = t.C
		}
		go c.pinger(tick, t)
	}
	return c
}

// pinger sends a ping per tick; a tick that finds the last one unanswered
// closes the link.
func (c *wsConn) pinger(tick <-chan time.Time, t *time.Ticker) {
	if t != nil {
		defer t.Stop()
	}
	for {
		select {
		case <-c.done:
			return
		case <-tick:
		}
		c.mu.Lock()
		missed := c.awaiting
		c.awaiting = true
		c.pings++
		c.mu.Unlock()
		if missed {
			c.closeWith(ErrPongMissed)
			return
		}
		if err := c.writeFrame(wsOpPing, []byte("securelink")); err != nil {
			c.closeWith(err)
			return
		}
	}
}

// writeFrame writes one FIN frame. A write that makes no progress for
// writeTimeout fails, as on a FrameConn.
func (c *wsConn) writeFrame(op byte, payload []byte) error {
	return c.writeFrameWithin(op, payload, writeTimeout)
}

func (c *wsConn) writeFrameWithin(op byte, payload []byte, d time.Duration) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op)
	var mbit byte
	if c.client {
		mbit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, mbit|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, mbit|126, byte(n>>8), byte(n))
	default:
		return ErrTooLarge
	}
	buf := hdr
	if c.client {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		buf = append(buf, key[:]...)
		start := len(buf)
		buf = append(buf, payload...)
		for i := range payload {
			buf[start+i] ^= key[i%4]
		}
	} else {
		buf = append(buf, payload...)
	}
	_ = c.nc.SetWriteDeadline(time.Now().Add(d))
	_, err := c.nc.Write(buf)
	_ = c.nc.SetWriteDeadline(time.Time{})
	return err
}

// readFrame reads one frame, refusing what the package rules out before
// reading its payload.
func (c *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0F
	if h[0]&0x70 != 0 {
		return fin, op, nil, fmt.Errorf("%w: reserved bits set (no extension was agreed)", ErrWSProtocol)
	}
	masked := h[1]&0x80 != 0
	if masked == c.client {
		return fin, op, nil, fmt.Errorf("%w: a %s frame from the %s", ErrWSProtocol,
			map[bool]string{true: "masked", false: "unmasked"}[masked], map[bool]string{true: "server", false: "client"}[c.client])
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(e[:])
	}
	if op >= 0x8 {
		if !fin {
			return fin, op, nil, fmt.Errorf("%w: a fragmented control frame", ErrWSProtocol)
		}
		if n > 125 {
			return fin, op, nil, fmt.Errorf("%w: a control frame of %d bytes", ErrWSProtocol, n)
		}
	}
	if n > MaxMessage {
		return fin, op, nil, fmt.Errorf("%w: a frame of %d bytes (at most %d)", ErrWSProtocol, n, MaxMessage)
	}
	var key [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, key[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return fin, op, payload, nil
}

// ReadMessage returns the next binary message, answering pings and noting
// pongs on the way. A close frame is answered and ends the link with
// io.EOF.
func (c *wsConn) ReadMessage() ([]byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var msg []byte
	inMsg := false
	for {
		fin, op, p, err := c.readFrame()
		if err != nil {
			if cerr := c.closeErr(); cerr != nil {
				return nil, cerr
			}
			if errors.Is(err, ErrWSProtocol) {
				c.closeWithCode(1002, err)
			}
			return nil, err
		}
		switch op {
		case wsOpPing:
			if err := c.writeFrame(wsOpPong, p); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			c.mu.Lock()
			c.awaiting = false
			c.mu.Unlock()
			continue
		case wsOpClose:
			_ = c.writeFrameWithin(wsOpClose, nil, time.Second)
			c.closeWith(nil)
			return nil, io.EOF
		case wsOpText:
			err := fmt.Errorf("%w: a text message on a binary link", ErrWSProtocol)
			c.closeWithCode(1003, err)
			return nil, err
		case wsOpBinary:
			if inMsg {
				err := fmt.Errorf("%w: a new message inside a fragmented one", ErrWSProtocol)
				c.closeWithCode(1002, err)
				return nil, err
			}
			inMsg = true
			msg = p
		case wsOpCont:
			if !inMsg {
				err := fmt.Errorf("%w: a continuation with no message", ErrWSProtocol)
				c.closeWithCode(1002, err)
				return nil, err
			}
			if len(msg)+len(p) > MaxMessage {
				err := fmt.Errorf("%w: a message over %d bytes", ErrWSProtocol, MaxMessage)
				c.closeWithCode(1009, err)
				return nil, err
			}
			msg = append(msg, p...)
		default:
			err := fmt.Errorf("%w: opcode %#x", ErrWSProtocol, op)
			c.closeWithCode(1002, err)
			return nil, err
		}
		if fin {
			return msg, nil
		}
	}
}

// WriteMessage sends b as one binary frame.
func (c *wsConn) WriteMessage(b []byte) error {
	if len(b) > MaxMessage {
		return ErrTooLarge
	}
	if err := c.closeErr(); err != nil {
		return err
	}
	return c.writeFrame(wsOpBinary, b)
}

func (c *wsConn) closeErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		if c.cerr != nil {
			return c.cerr
		}
		return net.ErrClosed
	}
	return nil
}

func (c *wsConn) closeWithCode(code uint16, why error) {
	// Best effort, and short: a peer that stopped reading must not hold
	// Close for writeTimeout.
	_ = c.writeFrameWithin(wsOpClose, []byte{byte(code >> 8), byte(code)}, time.Second)
	c.closeWith(why)
}

func (c *wsConn) closeWith(why error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed, c.cerr = true, why
	close(c.done)
	c.mu.Unlock()
	_ = c.nc.Close()
}

// Close sends a close frame (best effort) and closes the connection.
func (c *wsConn) Close() error {
	if c.closeErr() != nil {
		return nil
	}
	c.closeWithCode(1000, nil)
	return nil
}
