package mcpmgr

// The Streamable HTTP transport (MCP 2025-03-26 and later): every JSON-RPC
// message is a POST to one endpoint URL. The server answers a request with
// either one JSON body or an SSE stream that carries the response — and may
// carry notifications before it. A notification gets 202 Accepted.
//
// The server may hand out a session in the Mcp-Session-Id header of the
// initialize reply; every later request echoes it, and close() ends it with a
// DELETE. After initialize every request carries MCP-Protocol-Version.
//
// Not implemented: the optional GET stream for messages the server sends
// outside any request, server→client requests (sampling, elicitation — this
// client advertises none — it answers them -32601), resumption by Last-Event-ID, and the older
// HTTP+SSE transport (2024-11-05). Notifications that arrive on a request's
// stream are delivered.
//
// Headers are sent on every request; Authorization: Bearer <token> is how a
// static token authenticates. A token that expires (OAuth, an IdP's JWT) uses
// Authorization instead — asked on every request, so a refreshed token is used
// without reconnecting — and OnUnauthorized, which runs on a 401 before the
// request is retried once. See auth.go.
//
// Redirects are not followed, an error names the server by its origin only,
// and credentials are not sent over plain http except to loopback
// (httpsafe.go says why).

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

const httpCloseTimeout = 3 * time.Second

type httpClient struct {
	url string
	// shown is how errors name the server: url's origin (httpsafe.go).
	shown   string
	headers map[string]string
	auth    *authHooks
	hc      *http.Client
	// maxFrame caps a reply body, an SSE line and an SSE event's data
	// (framecap.go); 0 = the default.
	maxFrame int64

	mu              sync.Mutex
	sessionID       string
	protocolVersion string

	nextID atomic.Int64

	notifyMu  sync.RWMutex
	onNotify  func(method string, params map[string]any)
	onRequest connRequestHandler
	inbound   inflight

	// life is canceled by close(); it is the ctx request handlers get.
	life       context.Context
	cancelLife context.CancelFunc

	done      chan struct{}
	closeOnce sync.Once
}

func newHTTPClient(url string, headers map[string]string, auth *authHooks, maxFrame int64) *httpClient {
	life, cancel := context.WithCancel(context.Background())
	return &httpClient{url: url, shown: serverOrigin(url), headers: headers, auth: auth,
		hc: &http.Client{CheckRedirect: refuseRedirect}, maxFrame: maxFrame,
		done: make(chan struct{}), life: life, cancelLife: cancel}
}

func (c *httpClient) setRequestHandler(fn connRequestHandler) {
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	c.onRequest = fn
}

func (c *httpClient) setNotificationHandler(fn func(method string, params map[string]any)) {
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	c.onNotify = fn
}

// newRequest builds a request with every header the session needs, and
// returns the Authorization value it sent (see retryAfter401).
func (c *httpClient) newRequest(ctx context.Context, method string, body []byte) (*http.Request, string, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url, r)
	if err != nil {
		return nil, "", scrubURLError(err, c.shown)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	authz, err := c.auth.authorization(ctx)
	if err != nil {
		return nil, "", err
	}
	if c.auth != nil && c.auth.Authorization != nil {
		// The hook owns the header: its value replaces a static one, and an
		// empty value sends none (a client with no token yet, which wants the
		// 401 and its WWW-Authenticate to start discovery).
		req.Header.Del("Authorization")
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
	}
	if err := checkCleartext(req, len(c.headers) > 0, c.shown); err != nil {
		return nil, "", err
	}
	c.mu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.protocolVersion != "" {
		req.Header.Set("MCP-Protocol-Version", c.protocolVersion)
	}
	c.mu.Unlock()
	return req, authz, nil
}

func (c *httpClient) post(ctx context.Context, msg any) (*http.Response, error) {
	select {
	case <-c.done:
		return nil, errTransportClosed
	default:
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	// One retry, after a 401 and the refresh it triggers. The request is
	// rebuilt from the same bytes: a 401 arrives before the server read the
	// message (or started a stream), so nothing was processed and the
	// JSON-RPC id is still unused. Session id and protocol version are read
	// again, so the retry carries exactly what the first attempt did.
	for attempt := 0; ; attempt++ {
		req, sent, err := c.newRequest(ctx, http.MethodPost, body)
		if err != nil {
			return nil, err
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, scrubURLError(err, c.shown)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			uerr := &UnauthorizedError{URL: c.url, WWWAuthenticate: resp.Header.Get("WWW-Authenticate"),
				Body: strings.TrimSpace(string(snippet))}
			if attempt > 0 || !c.auth.canRefresh() {
				return nil, uerr
			}
			if err := c.auth.refresh(ctx, sent, uerr.WWWAuthenticate); err != nil {
				return nil, fmt.Errorf("%w (refresh: %w)", uerr, err)
			}
			continue
		}
		return c.checkStatus(resp)
	}
}

// checkStatus passes a 2xx response through and turns anything else into an
// error that says what the status means here.
func (c *httpClient) checkStatus(resp *http.Response) (*http.Response, error) {
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if resp.StatusCode/100 == 3 {
			return nil, redirectError(resp.StatusCode, c.shown)
		}
		switch resp.StatusCode {
		case http.StatusForbidden:
			return nil, fmt.Errorf("mcp: HTTP %d from %s — the server refused the credentials: %s",
				resp.StatusCode, c.shown, strings.TrimSpace(string(snippet)))
		case http.StatusNotFound:
			c.mu.Lock()
			expired := c.sessionID != ""
			c.mu.Unlock()
			if expired {
				return nil, fmt.Errorf("mcp: HTTP 404 from %s — the server ended the session; restart the server", c.shown)
			}
		}
		return nil, fmt.Errorf("mcp: HTTP %d from %s: %s", resp.StatusCode, c.shown, strings.TrimSpace(string(snippet)))
	}
	return resp, nil
}

func (c *httpClient) call(ctx context.Context, method string, params, out any) (retErr error) {
	id := c.nextID.Add(1)
	defer func() {
		if method != "initialize" && ctx.Err() != nil &&
			(errors.Is(retErr, context.Canceled) || errors.Is(retErr, context.DeadlineExceeded)) {
			go func() {
				cctx, cancel := context.WithTimeout(c.life, httpCloseTimeout)
				defer cancel()
				_ = c.notify(cctx, "notifications/cancelled", cancelParams(id, ctx.Err()))
			}()
		}
	}()
	resp, err := c.post(ctx, map[string]any{"jsonrpc": jsonrpcVersion, "id": id, "method": method, "params": params})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if method == "initialize" {
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			c.mu.Lock()
			c.sessionID = sid
			c.mu.Unlock()
		}
	}

	var r *rpcResponse
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		r, err = c.readStream(ctx, resp.Body, fmt.Sprint(id))
	} else {
		r = &rpcResponse{}
		// Capped: one endless body must fail this request, not exhaust
		// the host. Closing it unread (the defer) drops the connection.
		err = json.NewDecoder(newCappedReader(resp.Body, c.maxFrame, "an HTTP reply body", raiseManager)).Decode(r)
	}
	if err != nil {
		return fmt.Errorf("mcp: %s reply: %w", method, err)
	}
	if r.Error != nil {
		return r.Error
	}
	if method == "initialize" {
		var ir initializeResult
		if json.Unmarshal(r.Result, &ir) == nil && ir.ProtocolVersion != "" {
			c.mu.Lock()
			c.protocolVersion = ir.ProtocolVersion
			c.mu.Unlock()
		}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(r.Result, out); err != nil {
		return fmt.Errorf("decode %s result: %w", method, err)
	}
	return nil
}

// readStream reads SSE events until the response to request id arrives,
// handing any notification before it to the handler.
func (c *httpClient) readStream(ctx context.Context, body io.Reader, id string) (*rpcResponse, error) {
	fr := newFrameReader(body, c.maxFrame, "an SSE line of an HTTP reply", raiseManager)
	var data strings.Builder
	for {
		line, err := fr.readLine()
		if errors.Is(err, ErrFrameTooLarge) {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" && data.Len() > 0 {
			if r := c.handleEvent(ctx, data.String(), id); r != nil {
				return r, nil
			}
			data.Reset()
		} else if v, ok := strings.CutPrefix(line, "data:"); ok {
			if err := appendEventData(&data, strings.TrimPrefix(v, " "), fr.max,
				"an SSE event of an HTTP reply", raiseManager); err != nil {
				return nil, err
			}
		}
		if err != nil {
			if data.Len() > 0 {
				if r := c.handleEvent(ctx, data.String(), id); r != nil {
					return r, nil
				}
			}
			if err == io.EOF {
				return nil, fmt.Errorf("the stream ended without a response")
			}
			return nil, err
		}
	}
}

// appendEventData adds one data: line to an event's data, joined with
// "\n" as SSE says, failing when the event as a whole passes max: every
// line under the cap, an event made of many of them must not be unbounded
// either.
func appendEventData(data *strings.Builder, v string, max int64, what, raise string) error {
	n := int64(data.Len()) + int64(len(v))
	if data.Len() > 0 {
		n++
	}
	if n > max {
		return &FrameTooLargeError{Limit: max, What: what, Raise: raise}
	}
	if data.Len() > 0 {
		data.WriteByte('\n')
	}
	data.WriteString(v)
	return nil
}

// handleEvent returns the event's message when it is the response to id, and
// delivers it when it is a notification.
func (c *httpClient) handleEvent(ctx context.Context, data, id string) *rpcResponse {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if json.Unmarshal([]byte(data), &msg) != nil {
		return nil
	}
	if msg.Method == "" {
		if idKey(msg.ID) == id {
			return &rpcResponse{ID: msg.ID, Result: msg.Result, Error: msg.Error}
		}
		return nil
	}
	if len(msg.ID) == 0 {
		c.inbound.cancel(msg.Method, msg.Params)
		c.notifyMu.RLock()
		fn := c.onNotify
		c.notifyMu.RUnlock()
		if fn != nil {
			fn(msg.Method, msg.Params)
		}
		return nil
	}
	// A server→client request (sampling, roots, elicitation). A server
	// blocking on the reply must not wedge: the answer goes back as its own
	// POST (-32601 when no handler is set, as stdio does). The POST is on a
	// separate connection, so it does not wait on this stream. A handler
	// runs in its own goroutine under the connection's life ctx, not this
	// request's: the stream may end before the handler does.
	c.notifyMu.RLock()
	h := c.onRequest
	c.notifyMu.RUnlock()
	if h == nil {
		c.reply(ctx, msg.ID, answer(ctx, nil, msg.Method, nil))
		return nil
	}
	params, _ := json.Marshal(msg.Params)
	rctx, end := c.inbound.begin(c.life, msg.ID)
	go func() {
		defer end()
		if body := serveInflight(rctx, h, msg.Method, params); body != nil {
			c.reply(c.life, msg.ID, body)
		}
	}()
	return nil
}

// reply POSTs a response to a server's request.
func (c *httpClient) reply(ctx context.Context, id json.RawMessage, body map[string]any) {
	body["jsonrpc"] = jsonrpcVersion
	body["id"] = id
	resp, err := c.post(ctx, body)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (c *httpClient) notify(ctx context.Context, method string, params any) error {
	resp, err := c.post(ctx, map[string]any{"jsonrpc": jsonrpcVersion, "method": method, "params": params})
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// close ends the session with a DELETE, when the server gave one. A server
// that does not support it answers 405, which is fine.
func (c *httpClient) close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		c.cancelLife()
		c.mu.Lock()
		sid := c.sessionID
		c.mu.Unlock()
		if sid == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), httpCloseTimeout)
		defer cancel()
		req, _, err := c.newRequest(ctx, http.MethodDelete, nil)
		if err != nil {
			return
		}
		if resp, err := c.hc.Do(req); err == nil {
			resp.Body.Close()
		}
	})
	return nil
}
