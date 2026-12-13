package mcpmgr

// An MCP Streamable HTTP session as a message stream (isolation design
// §13). A host agent that owns an HTTP MCP server (its network, its VPN,
// its passkey-backed credentials) is the HTTP client, and relays JSON-RPC
// messages to an engine elsewhere as newline-framed lines: the engine sees
// the same shape as a stdio server and never sees HTTP, headers or tokens.
//
// The relay does not speak MCP: it carries messages. The engine sends
// initialize, initialized, its requests and its replies; the relay only
// learns the session (Mcp-Session-Id from initialize's reply, then the
// negotiated MCP-Protocol-Version) so every later request carries it, opens
// the GET stream once the engine's notifications/initialized was accepted,
// and ends the session with a DELETE on Close. Requests run concurrently,
// each on its own POST, because a tools/call's SSE stream can stay open for
// minutes and may carry a server request the engine must answer first;
// notifications and replies go out in the order they were written, on one
// sender, so a notifications/cancelled never overtakes what it cancels.
//
// Retry is narrow on purpose: on a 401, or a 403 carrying a
// WWW-Authenticate challenge (MCP's insufficient_scope), OnChallenge runs
// ONCE (concurrent challenges share it: ChallengeGate, auth.go) and the
// request is retried ONCE with fresh Headers. Those rejections come before
// the server processes the request. Any other response, or a transport
// error, is never resent: a tools/call runs at most once. That rule is also
// why redirects are not followed (a 307 re-POSTs the body, and would carry
// the host's headers to wherever it points) and why Idempotency-Key is
// stripped from what Headers returns (net/http replays a request that has
// one after a dropped keep-alive connection). The existing HTTP client
// (MCPConfig.OnUnauthorized) is unchanged and still refreshes on 401 only.
//
// A request the relay could not complete (the POST failed, the server
// answered an error status, the SSE stream ended before the response) is
// answered on the stream as a JSON-RPC error for its id, so the engine's
// call returns instead of waiting on a reply that will never come. Its text
// is the relay's error; no header value is ever written into it, and no
// part of the URL either: it says "the server" (httpsafe.go). Credentials
// (any header Headers returns) are not sent over plain http except to
// loopback.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTPRelayConfig configures NewHTTPRelay.
type HTTPRelayConfig struct {
	URL string
	// Headers is called before every request (POST, the GET stream, the
	// closing DELETE); it generalizes Authorization. Its headers are
	// applied first, so it cannot replace Content-Type, Accept or the
	// session's own headers.
	Headers func(ctx context.Context) (http.Header, error)
	// OnChallenge runs on a 401, or a 403 carrying a WWW-Authenticate
	// challenge; nil = no refresh (the rejection is returned as an
	// *UnauthorizedError).
	OnChallenge func(ctx context.Context, status int, wwwAuthenticate string) error
	// Gate, when set, is shared with other relays: a challenge any of them
	// answered since a request was sent is not answered again. nil: the
	// relay's own.
	Gate *ChallengeGate
	// MaxFrameBytes caps one message either way (framecap.go): a reply
	// body, an SSE line and an SSE event's data from the server, and a line
	// the engine writes. 0 = DefaultMaxFrameBytes (256 MiB). Over it, a
	// request is answered with a JSON-RPC error naming the cap, the GET
	// stream is reopened, and Write fails. It is a cap PER REQUEST, not per
	// relay: every request in flight (each its own POST) and the GET
	// stream may each hold up to it at once, a few times over while it is
	// decoded and copied.
	MaxFrameBytes int64
}

// relayErrorCode is the JSON-RPC code of a request the relay could not
// complete: -32603, internal error, since the engine's request itself was
// fine.
const relayErrorCode = -32603

// relayGetMaxBackoff bounds the wait before reopening a GET stream that
// ended.
const relayGetMaxBackoff = 30 * time.Second

type httpRelay struct {
	cfg  HTTPRelayConfig
	tr   *http.Transport
	hc   *http.Client
	life context.Context
	stop context.CancelFunc
	auth *ChallengeGate

	pr    *io.PipeReader
	pw    *io.PipeWriter
	outMu sync.Mutex // one emitted line at a time

	inMu  sync.Mutex // Write's partial line
	inBuf []byte
	// inScanned is how much of inBuf is known to hold no '\n': Write
	// searches only what was appended since, so an engine that writes one
	// long line in small pieces costs linear time, not quadratic.
	inScanned int
	// scanned counts the bytes Write searched, for the test of that.
	scanned int64
	closed  atomic.Bool

	mu              sync.Mutex
	sessionID       string
	protocolVersion string
	getStarted      bool
	closing         bool                          // set by Close, under mu: no new worker after it
	calls           map[string]context.CancelFunc // in-flight requests, by idKey

	queue     chan []byte // notifications and replies, POSTed in order
	wg        sync.WaitGroup
	closeOnce sync.Once
	unwatch   func() bool // stops the ctx watch (under mu)
}

// worker counts a goroutine Close waits for, unless Close has begun: an
// Add racing Close's Wait is a WaitGroup misuse.
func (r *httpRelay) worker(fn func()) {
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		return
	}
	r.wg.Add(1)
	r.mu.Unlock()
	go func() {
		defer r.wg.Done()
		fn()
	}()
}

// NewHTTPRelay is a Streamable HTTP session as a stream: Write one JSON-RPC
// message per line; Read responses, notifications and server requests
// (from POST SSE streams and the GET stream), one per line. Nothing is sent
// until the first Write: making a relay dials nothing and calls no hook.
// ctx bounds the relay's life (its end is a Close); Close ends the session.
func NewHTTPRelay(ctx context.Context, cfg HTTPRelayConfig) (io.ReadWriteCloser, error) {
	if cfg.URL == "" {
		return nil, errors.New("mcp: HTTP relay: no URL")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	life, stop := context.WithCancel(context.WithoutCancel(ctx))
	pr, pw := io.Pipe()
	r := &httpRelay{cfg: cfg, tr: tr, life: life, stop: stop, auth: cfg.Gate,
		hc: &http.Client{Transport: tr, CheckRedirect: refuseRedirect},
		pr: pr, pw: pw, calls: map[string]context.CancelFunc{}, queue: make(chan []byte, 64)}
	if r.auth == nil {
		r.auth = NewChallengeGate()
	}
	r.worker(r.sender)
	unwatch := context.AfterFunc(ctx, func() { _ = r.Close() })
	r.mu.Lock()
	r.unwatch = unwatch
	r.mu.Unlock()
	return r, nil
}

func (r *httpRelay) Read(b []byte) (int, error) { return r.pr.Read(b) }

// Write takes newline-framed messages; a partial line waits for its end.
// A line over the frame cap, ended or not, fails the Write and drops what
// is held: the stream is mid-message and cannot be resynchronized.
func (r *httpRelay) Write(b []byte) (int, error) {
	if r.closed.Load() {
		return 0, errTransportClosed
	}
	r.inMu.Lock()
	defer r.inMu.Unlock()
	max := frameCap(r.cfg.MaxFrameBytes)
	tooLarge := func() (int, error) {
		r.inBuf, r.inScanned = nil, 0
		return 0, &FrameTooLargeError{Limit: max, What: "a line the engine wrote", Raise: raiseRelay}
	}
	r.inBuf = append(r.inBuf, b...)
	start, from := 0, r.inScanned // the current line; where its search resumes
	for {
		i := bytes.IndexByte(r.inBuf[from:], '\n')
		if i < 0 {
			r.scanned += int64(len(r.inBuf) - from)
			break
		}
		r.scanned += int64(i + 1)
		end := from + i
		if int64(end-start) > max {
			return tooLarge()
		}
		if line := bytes.TrimSpace(r.inBuf[start:end]); len(line) > 0 {
			r.dispatch(append([]byte(nil), line...))
		}
		start, from = end+1, end+1
	}
	if int64(len(r.inBuf)-start) > max {
		return tooLarge()
	}
	if start > 0 {
		// What is left came after a '\n' of this Write's bytes, so the copy
		// is at most len(b): a partial line carried over is never copied.
		r.inBuf = append(r.inBuf[:0], r.inBuf[start:]...)
	}
	r.inScanned = len(r.inBuf)
	return len(b), nil
}

// dispatch sends one message the engine wrote.
func (r *httpRelay) dispatch(line []byte) {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(line, &m) != nil {
		return // not a message; a stdio server would ignore it too
	}
	if m.Method != "" && len(m.ID) > 0 && string(m.ID) != "null" {
		if m.Method == "initialize" {
			// In line: every later message needs the session it sets up,
			// and the engine sends nothing else until it has the reply.
			r.request(line, m.ID, m.Method)
			return
		}
		r.worker(func() { r.request(line, m.ID, m.Method) })
		return
	}
	select {
	case r.queue <- line:
	case <-r.life.Done():
	}
}

// sender POSTs notifications and replies in order.
func (r *httpRelay) sender() {
	for {
		select {
		case <-r.life.Done():
			return
		case line := <-r.queue:
			r.sendOne(line)
		}
	}
}

func (r *httpRelay) sendOne(line []byte) {
	var m struct {
		Method string `json:"method"`
		Params struct {
			RequestID json.RawMessage `json:"requestId"`
		} `json:"params"`
	}
	_ = json.Unmarshal(line, &m)
	resp, err := r.post(r.life, line)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	switch m.Method {
	case "notifications/initialized":
		if err == nil {
			r.startGet()
		}
	case "notifications/cancelled":
		// The server was told; stop waiting on the stream of what it
		// cancelled (the engine gave up on it, and no error is owed).
		if len(m.Params.RequestID) > 0 {
			r.mu.Lock()
			cancel := r.calls[idKey(m.Params.RequestID)]
			r.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		}
	}
}

// request POSTs one request and emits what comes back, up to and including
// its response. It is never resent past an auth rejection (post).
func (r *httpRelay) request(line, id json.RawMessage, method string) {
	ctx, cancel := context.WithCancel(r.life)
	key := idKey(id)
	r.mu.Lock()
	r.calls[key] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.calls, key)
		r.mu.Unlock()
		cancel()
	}()
	err := r.exchange(ctx, line, key, method)
	if err != nil && ctx.Err() == nil {
		r.emitError(id, err)
	}
}

func (r *httpRelay) exchange(ctx context.Context, line []byte, key, method string) error {
	resp, err := r.post(ctx, line)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if method == "initialize" {
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			r.mu.Lock()
			r.sessionID = sid
			r.mu.Unlock()
		}
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		got, err := r.readEvents(resp.Body, key, method)
		if got {
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("mcp: the stream ended without a response")
	}
	body, err := io.ReadAll(newCappedReader(resp.Body, r.cfg.MaxFrameBytes, "an HTTP reply body", raiseRelay))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("mcp: HTTP %d from %s with no response", resp.StatusCode, relayServer)
	}
	if !r.deliver(body, key, method) {
		return errors.New("mcp: the reply was not this request's response")
	}
	return nil
}

// readEvents emits each SSE event's message until the response to key
// (true), or the end of the stream (false). key "" (the GET stream) reads
// to the end. err is a line or event over the frame cap, which ends it.
func (r *httpRelay) readEvents(body io.Reader, key, method string) (bool, error) {
	// A line reader, not a Scanner: one event is one message, and a tool
	// result is routinely megabytes. Bounded by the frame cap.
	fr := newFrameReader(body, r.cfg.MaxFrameBytes, "an SSE line of an HTTP reply", raiseRelay)
	var data strings.Builder
	flush := func() bool {
		if data.Len() == 0 {
			return false
		}
		got := r.deliver([]byte(data.String()), key, method)
		data.Reset()
		return got
	}
	for {
		line, err := fr.readLine()
		if errors.Is(err, ErrFrameTooLarge) {
			return false, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if flush() {
				return true, nil
			}
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			if err := appendEventData(&data, strings.TrimPrefix(v, " "), fr.max,
				"an SSE event of an HTTP reply", raiseRelay); err != nil {
				return false, err
			}
		}
		if err != nil {
			return flush(), nil
		}
	}
}

// deliver emits a message (or each one of a batch), compacted onto one
// line, and reports whether it held the response to key.
func (r *httpRelay) deliver(raw []byte, key, method string) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(raw, &batch) != nil {
			return false
		}
		got := false
		for _, m := range batch {
			got = r.deliver(m, key, method) || got
		}
		return got
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return false
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	_ = json.Unmarshal(buf.Bytes(), &m)
	mine := key != "" && m.Method == "" && len(m.ID) > 0 && idKey(m.ID) == key
	if mine && method == "initialize" && m.Result.ProtocolVersion != "" {
		r.mu.Lock()
		r.protocolVersion = m.Result.ProtocolVersion
		r.mu.Unlock()
	}
	r.emit(buf.Bytes())
	return mine
}

func (r *httpRelay) emit(line []byte) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = r.pw.Write(append(line, '\n'))
}

func (r *httpRelay) emitError(id json.RawMessage, err error) {
	e := map[string]any{"code": relayErrorCode, "message": err.Error()}
	var ue *UnauthorizedError
	if errors.As(err, &ue) {
		e["data"] = map[string]any{"status": ue.status()}
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": jsonrpcVersion, "id": id, "error": e})
	r.emit(b)
}

// newRequest builds a request: Headers first, then what the session needs.
// gen is the challenge generation it was built in (ChallengeGate).
func (r *httpRelay) newRequest(ctx context.Context, method string, body []byte) (*http.Request, uint64, error) {
	gen := r.auth.generation()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.cfg.URL, rd)
	if err != nil {
		return nil, 0, scrubURLError(err, relayServer)
	}
	credentialed := false
	if r.cfg.Headers != nil {
		h, err := r.cfg.Headers(ctx)
		if err != nil {
			return nil, 0, fmt.Errorf("mcp: headers: %w", err)
		}
		for k, vs := range h {
			req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
		}
		credentialed = len(h) > 0
	}
	if err := checkCleartext(req, credentialed, relayServer); err != nil {
		return nil, 0, err
	}
	// net/http replays a request carrying either after a dropped idle
	// connection: a tools/call must run at most once.
	req.Header.Del("Idempotency-Key")
	req.Header.Del("X-Idempotency-Key")
	if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r.mu.Lock()
	if r.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", r.sessionID)
	}
	if r.protocolVersion != "" {
		req.Header.Set("MCP-Protocol-Version", r.protocolVersion)
	}
	r.mu.Unlock()
	return req, gen, nil
}

// challenged is an auth rejection the server sent before processing the
// request: a 401, or a 403 that carries a challenge (insufficient_scope).
// A bare 403 is a refusal, not a challenge, and is not retried.
func challenged(resp *http.Response) bool {
	return resp.StatusCode == http.StatusUnauthorized ||
		(resp.StatusCode == http.StatusForbidden && resp.Header.Get("WWW-Authenticate") != "")
}

// do sends method with body, running OnChallenge and retrying ONCE after
// an auth rejection, and nothing else: any other response or a transport
// error is returned as it is.
func (r *httpRelay) do(ctx context.Context, method string, body []byte) (*http.Response, error) {
	if r.closed.Load() {
		return nil, errTransportClosed
	}
	for attempt := 0; ; attempt++ {
		req, gen, err := r.newRequest(ctx, method, body)
		if err != nil {
			return nil, err
		}
		resp, err := r.hc.Do(req)
		if err != nil {
			return nil, scrubURLError(err, relayServer)
		}
		if !challenged(resp) {
			return resp, nil
		}
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		uerr := &UnauthorizedError{Status: resp.StatusCode,
			WWWAuthenticate: resp.Header.Get("WWW-Authenticate"), Body: strings.TrimSpace(string(snippet))}
		if attempt > 0 || r.cfg.OnChallenge == nil {
			return nil, uerr
		}
		if err := r.auth.refresh(ctx, gen, func(ctx context.Context) error {
			return r.cfg.OnChallenge(ctx, uerr.Status, uerr.WWWAuthenticate)
		}); err != nil {
			return nil, fmt.Errorf("%w (refresh: %w)", uerr, err)
		}
	}
}

// post is do for a message, with a non-2xx answer as an error.
func (r *httpRelay) post(ctx context.Context, body []byte) (*http.Response, error) {
	resp, err := r.do(ctx, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	return r.checkStatus(resp)
}

func (r *httpRelay) checkStatus(resp *http.Response) (*http.Response, error) {
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	msg := strings.TrimSpace(string(snippet))
	if resp.StatusCode/100 == 3 {
		return nil, redirectError(resp.StatusCode, relayServer)
	}
	switch resp.StatusCode {
	case http.StatusForbidden:
		return nil, fmt.Errorf("mcp: HTTP 403 from %s — the server refused the credentials: %s", relayServer, msg)
	case http.StatusNotFound:
		r.mu.Lock()
		expired := r.sessionID != ""
		r.mu.Unlock()
		if expired {
			return nil, fmt.Errorf("mcp: HTTP 404 from %s — the server ended the session; open the server again", relayServer)
		}
	}
	return nil, fmt.Errorf("mcp: HTTP %d from %s: %s", resp.StatusCode, relayServer, msg)
}

// startGet opens the GET stream once: what the server sends outside any
// request (tools/list_changed, a server request).
func (r *httpRelay) startGet() {
	r.mu.Lock()
	started := r.getStarted
	r.getStarted = true
	r.mu.Unlock()
	if started || r.closed.Load() {
		return
	}
	r.worker(r.getLoop)
}

// getLoop holds the GET stream open, reopening it after it ends (backoff
// doubling to relayGetMaxBackoff, reset by a stream that carried a
// message). A 405 (the server offers none) or an auth rejection the
// challenge did not cure ends it: retrying would only ask again.
func (r *httpRelay) getLoop() {
	backoff := time.Second
	for r.life.Err() == nil {
		resp, err := r.do(r.life, http.MethodGet, nil)
		if err != nil {
			var ue *UnauthorizedError
			if errors.As(err, &ue) || r.life.Err() != nil {
				return
			}
		} else if resp.StatusCode == http.StatusMethodNotAllowed {
			resp.Body.Close()
			return
		} else if resp.StatusCode/100 != 2 {
			resp.Body.Close()
		} else {
			var n countingReader
			n.r = resp.Body
			// Over the cap: reopen after the backoff, which a stream that
			// failed does not reset (a server that floods every stream
			// would otherwise be read at full rate).
			_, ferr := r.readEvents(&n, "", "")
			resp.Body.Close()
			if n.n > 0 && ferr == nil {
				backoff = time.Second
			}
		}
		t := time.NewTimer(backoff)
		select {
		case <-r.life.Done():
			t.Stop()
			return
		case <-t.C:
		}
		backoff = min(backoff*2, relayGetMaxBackoff)
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

// Close ends the session (a DELETE when the server gave one; a 405 is
// fine), every request in flight, and the stream: Read then returns EOF.
func (r *httpRelay) Close() error {
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		r.stop()
		r.mu.Lock()
		r.closing = true
		sid, unwatch := r.sessionID, r.unwatch
		r.mu.Unlock()
		if unwatch != nil {
			unwatch()
		}
		if sid != "" {
			ctx, cancel := context.WithTimeout(context.Background(), httpCloseTimeout)
			if req, _, err := r.newRequest(ctx, http.MethodDelete, nil); err == nil {
				if resp, err := r.hc.Do(req); err == nil {
					resp.Body.Close()
				}
			}
			cancel()
		}
		_ = r.pw.Close()
		r.wg.Wait()
		r.tr.CloseIdleConnections()
	})
	return nil
}
