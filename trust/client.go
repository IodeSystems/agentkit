package trust

// Dial: the delegated tier, a client to a trust server over securelink.
// The client pins trust's X25519 key (the handshake cannot complete with
// any other) and, when given, its Ed25519 key, which it checks against
// what the server says it signs with and uses to check every permit it is
// handed. It reconnects on the next call after a drop; a call in flight
// when the link drops fails (a caller's loop asks again: every ask is
// idempotent by dedupe or by its request id).

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// TrustKeys is what a client pins: trust's link key, and the signing keys
// it honours with the scope it honours each for (Keys: exec.json's keys,
// a proposal consumer's pin). Every object the client verifies (a permit
// trust sends, an admission, a run grant in exec) must be signed by one
// of Keys and within that key's scope here. Dial refuses a trust that
// holds none of the pinned keys.
type TrustKeys struct {
	X25519 [32]byte
	Keys   Pins
	// Ring, when set, is the client's key state (keylist.go) and REPLACES
	// Keys: the effective pins are Ring.Pins(now) at each use, the run
	// claim and its report carry Ring.Report (the rotation guard's input),
	// and RefreshKeys follows trust's chain of lists into it. A RunClaim's
	// KeyLists is the caller's to accept (trust exec does, before it
	// verifies the grant).
	Ring *KeyRing
}

// DialOptions configures Dial.
type DialOptions struct {
	// AllowInsecure permits ws:// (and http://): a link that is still
	// Noise-encrypted end to end, but whose upgrade a network can see and
	// block. Off, only wss:// (https://) and unix:// are dialed.
	AllowInsecure bool
	// WS is the WebSocket options (TLS config, Origin, ping interval).
	WS securelink.WSOptions
	// Timeout bounds connecting and the handshake (0: 30s).
	Timeout time.Duration
	// PeerUID, set, is the uid a unix:// server must run as (SO_PEERCRED;
	// LOCAL_PEERCRED on macOS), checked on the connection before the
	// handshake: the CLI talking to the user's OWN agent sets its uid, so
	// a socket another user put in its place is refused even if its pin
	// file was swapped too. Nil: not checked (trust exec, as root,
	// reaching a user's agent).
	PeerUID *int
	// Conn, set, is the transport: Dial, and every reconnect after a
	// drop, calls it for a fresh link to trust's server (a relay channel,
	// a pipe to a process, a net.Pipe in a test) instead of dialing a URL.
	// It is message-framed, the shape Server.ServeConn takes on the other
	// side: a transport that carries whole messages already (dun's relay)
	// is passed as it is, and a byte stream is wrapped by the caller with
	// securelink.FrameConn (2-byte lengths, as a unix socket gets). The
	// link is not trusted: the handshake pins trust's key over it as over
	// any other. ctx bounds the connect (Timeout). rawURL is then only
	// trust's name in errors, and may be empty; AllowInsecure and WS do
	// not apply, and PeerUID is refused with it (ErrInvalid at Dial): a
	// securelink.Conn has no socket to ask, so a caller that wants the
	// check runs it on its own socket before it returns the Conn.
	Conn func(ctx context.Context) (securelink.Conn, error)
	// Exec is what this client says it is on run.claim and host.enroll
	// (ClaimOptions.Exec, HostRecord.Exec): trust exec sets its
	// ExecVersion and GOARCH. Zero: nothing is sent, as before v0.56 (a
	// requester CLI, which claims no run, has no exec to name).
	Exec ExecInfo
}

// Client is a Trust over a link, plus the requester and target calls the
// CLI and trust exec make.
type Client struct {
	url  string
	me   securelink.Identity
	pin  TrustKeys
	opts DialOptions

	mu     sync.Mutex
	link   *clientLink
	closed bool
}

// Dial connects to the trust server at rawURL (wss://host/link,
// https://host/link, unix:///path; ws:// and http:// with AllowInsecure)
// as me, pinning pin. With opts.Conn, the transport is Conn's and rawURL
// only names trust in errors ("" allowed).
func Dial(ctx context.Context, rawURL string, me securelink.Identity, pin TrustKeys, opts DialOptions) (*Client, error) {
	if me == nil {
		return nil, errors.New("trust: Dial needs this host's identity")
	}
	if pin.X25519 == ([32]byte{}) {
		return nil, errors.New("trust: Dial needs trust's pinned X25519 key")
	}
	if rawURL == "" && opts.Conn == nil {
		return nil, errors.New("trust: Dial needs a URL or DialOptions.Conn")
	}
	if opts.Conn != nil && opts.PeerUID != nil {
		return nil, fmt.Errorf("%w: Dial: DialOptions.PeerUID checks a unix socket Dial opens itself, not a DialOptions.Conn (check the socket before returning the Conn)", ErrInvalid)
	}
	if pin.Ring != nil && len(pin.Keys) > 0 {
		return nil, errors.New("trust: Dial: TrustKeys has both Keys and Ring: the ring's bootstrap pins are its Keys")
	}
	c := &Client{url: rawURL, me: me, pin: pin, opts: opts}
	if _, err := c.connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// name is trust as errors name it: the URL, or the transport.
func (c *Client) name() string {
	if c.url != "" {
		return c.url
	}
	return "DialOptions.Conn's transport"
}

// streamConn is DialOptions.Conn's link.
func (c *Client) streamConn(ctx context.Context) (securelink.Conn, error) {
	sc, err := c.opts.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("trust is not reachable over %s: %w", c.name(), err)
	}
	if sc == nil {
		return nil, fmt.Errorf("trust: %s: DialOptions.Conn returned no link", c.name())
	}
	return sc, nil
}

// conn makes the raw Conn for the client's URL, or its DialOptions.Conn.
func (c *Client) conn(ctx context.Context) (securelink.Conn, error) {
	if c.opts.Conn != nil {
		return c.streamConn(ctx)
	}
	u, err := url.Parse(c.url)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "unix":
		p := u.Path
		if p == "" {
			p = u.Opaque
		}
		if err := checkSocketPath(p); err != nil {
			return nil, err
		}
		var d net.Dialer
		nc, err := d.DialContext(ctx, "unix", p)
		if err != nil {
			return nil, fmt.Errorf("trust is not reachable at %s: %w", p, err)
		}
		if want := c.opts.PeerUID; want != nil {
			uid, err := peerUID(nc)
			if err != nil || uid != *want {
				nc.Close()
				if err != nil {
					return nil, fmt.Errorf("%w: %s: the server's uid: %v", ErrForbidden, p, err)
				}
				return nil, fmt.Errorf("%w: %s is served by uid %d, not %d", ErrForbidden, p, uid, *want)
			}
		}
		return securelink.FrameConn(nc), nil
	case "wss", "https":
		u.Scheme = "wss"
	case "ws", "http":
		if !c.opts.AllowInsecure {
			return nil, fmt.Errorf("trust: %s: wss:// (https) only, unless AllowInsecure", c.url)
		}
		u.Scheme = "ws"
	default:
		return nil, fmt.Errorf("trust: %s: not a wss://, https:// or unix:// URL", c.url)
	}
	wc, err := securelink.WSDial(ctx, u.String(), c.opts.WS)
	if err != nil {
		return nil, fmt.Errorf("trust is not reachable at %s: %w", c.url, err)
	}
	return wc, nil
}

func (c *Client) connect(ctx context.Context) (*clientLink, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.link != nil && !c.link.dead() {
		return c.link, nil
	}
	to := c.opts.Timeout
	if to <= 0 {
		to = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	raw, err := c.conn(cctx)
	if err != nil {
		return nil, err
	}
	t, _, err := securelink.Initiate(cctx, raw, securelink.InitConfig{Prologue: Prologue, Static: c.me, PeerStatic: c.pin.X25519[:]})
	if err != nil {
		return nil, fmt.Errorf("trust: the handshake with %s failed (not the pinned trust key, or this key is not enrolled): %w", c.name(), err)
	}
	l := newClientLink(t)
	if pins := c.pins(); len(pins) > 0 {
		var k KeysInfo
		if err := l.call(cctx, mTrustKeys, struct{}{}, &k); err != nil {
			l.close()
			return nil, err
		}
		// An early, clear failure only: what enforces a pin is the
		// verifier's own check of each object (scope.go). It refuses a
		// trust that holds NONE of the pinned keys (a re-keyed or a
		// different trust), not one that dropped some: mid-rotation a host
		// still pins a key trust has retired, and refusing that link would
		// keep it from the claim that delivers the list without it.
		held := slices.ContainsFunc(pins, func(p Pin) bool {
			return slices.ContainsFunc(k.Keys, func(i KeyInfo) bool { return ed25519.PublicKey(i.Pub).Equal(p.Pub) })
		})
		if !held {
			l.close()
			return nil, fmt.Errorf("%w: trust holds none of the pinned keys (%s; re-pin with `trust pubkey`)", ErrForbidden, keyIDs(pins))
		}
	}
	c.link = l
	return l, nil
}

// Call makes one RPC call (the local agent's extra methods use it).
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	l, err := c.connect(ctx)
	if err != nil {
		return err
	}
	return l.call(ctx, method, params, out)
}

// Close closes the link.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.link != nil {
		c.link.close()
	}
	return nil
}

// ── the requester ──

func (c *Client) askSecret(ctx context.Context, q SecretAsk, id string) (Secret, Pending, error) {
	var r askResult[Secret]
	if err := c.Call(ctx, mSecretAsk, askParams[SecretAsk]{q, id}, &r); err != nil {
		return Secret{}, Pending{}, err
	}
	return unwrap(r)
}

func (c *Client) askPermit(ctx context.Context, q PermitAsk, id string) (Permit, Pending, error) {
	var r askResult[Permit]
	if err := c.Call(ctx, mPermitAsk, askParams[PermitAsk]{q, id}, &r); err != nil {
		return Permit{}, Pending{}, err
	}
	p, pd, err := unwrap(r)
	// A client that pins anything (Keys or a Ring) checks it by c.pins(),
	// never c.pin.Keys: with a Ring, Keys is empty, and the permit went
	// unchecked. Pins all expired check by none, and refuse.
	if err == nil && pd.ID == "" && (len(c.pin.Keys) > 0 || c.pin.Ring != nil) {
		if _, err := ParsePermit(c.pins(), p.Header); err != nil {
			return Permit{}, Pending{}, fmt.Errorf("trust: the permit trust sent does not verify: %w", err)
		}
	}
	return p, pd, err
}

func (c *Client) askGrant(ctx context.Context, q GrantAsk, id string) (Grant, Pending, error) {
	var r askResult[Grant]
	if err := c.Call(ctx, mGrantAsk, askParams[GrantAsk]{q, id}, &r); err != nil {
		return Grant{}, Pending{}, err
	}
	return unwrap(r)
}

// AskSign is one round of a sign ask, as Authority.AskSign: with request
// "", it files q (or joins an identical waiting one) and returns at once,
// the signature or the Pending to fetch later; with a request id, the
// follow-up claim of that id for the same q. Sign is the loop over it
// that waits; a requester that files and exits (`trust-sign request
// --no-wait`) calls this, and ClaimSign by the id alone later.
func (c *Client) AskSign(ctx context.Context, q SignAsk, request string) (ProductSignature, Pending, error) {
	return c.askSign(ctx, q, request)
}

func (c *Client) askSign(ctx context.Context, q SignAsk, id string) (ProductSignature, Pending, error) {
	var r askResult[ProductSignature]
	if err := c.Call(ctx, mSignAsk, askParams[SignAsk]{q, id}, &r); err != nil {
		return ProductSignature{}, Pending{}, err
	}
	return unwrap(r)
}

// ClaimSign is this client's signature for sign request id, by the id
// alone (Authority.ClaimSign, `sign.claim`): a requester that lost its
// link takes up its request without resending the ask. ErrNotYet while
// it waits for a person (Wait, then claim again); the same signature on
// every claim once it is approved.
func (c *Client) ClaimSign(ctx context.Context, id string) (ProductSignature, error) {
	var ps ProductSignature
	if err := c.Call(ctx, mSignClaim, idParams{ID: id}, &ps); err != nil {
		return ProductSignature{}, err
	}
	return ps, nil
}

func unwrap[T any](r askResult[T]) (T, Pending, error) {
	var zero T
	switch {
	case r.Pending != nil:
		return zero, *r.Pending, nil
	case r.Value != nil:
		return *r.Value, Pending{}, nil
	}
	return zero, Pending{}, fmt.Errorf("%w: an answer with neither a value nor a pending request", ErrInvalid)
}

func (c *Client) requestRun(ctx context.Context, q LiftAsk) (View, error) {
	return c.RequestRun(ctx, q)
}
func (c *Client) wait(ctx context.Context, id string, from State, within time.Duration) (View, error) {
	return c.Wait(ctx, id, from, within)
}

// Secret, Permit, Lift and Grant: the Trust interface.
func (c *Client) Secret(ctx context.Context, q SecretAsk) (Secret, error) {
	return loop{c}.Secret(ctx, q)
}
func (c *Client) Permit(ctx context.Context, q PermitAsk) (Permit, error) {
	return loop{c}.Permit(ctx, q)
}
func (c *Client) Lift(ctx context.Context, q LiftAsk) (LiftResult, error) {
	return loop{c}.Lift(ctx, q)
}
func (c *Client) Grant(ctx context.Context, q GrantAsk) (Grant, error) { return loop{c}.Grant(ctx, q) }

// Sign asks for a product signature (Trust.Sign). The signature file is
// the signer's: check it with the product's public key (trust/minisign's
// Verify) before publishing it.
func (c *Client) Sign(ctx context.Context, q SignAsk) (ProductSignature, error) {
	return loop{c}.Sign(ctx, q)
}

// RequestProposal files a proposal and returns at once (Authority.
// RequestProposal): Wait follows it; once approved, ClaimProposal (or
// ExecProposal) claims and verifies it, with this client as its link.
func (c *Client) RequestProposal(ctx context.Context, q ProposalAsk) (View, error) {
	var v View
	return v, c.Call(ctx, mProposalRequest, q, &v)
}

// RequestRun files a run request and returns at once (`trust request run`).
func (c *Client) RequestRun(ctx context.Context, q LiftAsk) (View, error) {
	var v View
	return v, c.Call(ctx, mRunRequest, q, &v)
}

// Status is a request's view (`trust status`).
func (c *Client) Status(ctx context.Context, id string) (View, error) {
	var v View
	return v, c.Call(ctx, mRequestStatus, idParams{ID: id}, &v)
}

// Withdraw takes back this requester's own request id, pending or
// approved before its claim (Authority.Withdraw), and is its view after.
func (c *Client) Withdraw(ctx context.Context, id string) (View, error) {
	var v View
	return v, c.Call(ctx, mRequestWithdraw, idParams{ID: id}, &v)
}

// Wait blocks until request id leaves state from, or within (at most
// MaxWait) passes.
func (c *Client) Wait(ctx context.Context, id string, from State, within time.Duration) (View, error) {
	if within <= 0 || within > MaxWait {
		within = MaxWait
	}
	var v View
	return v, c.Call(ctx, mRequestWait, idParams{ID: id, From: from, WithinMS: within.Milliseconds()}, &v)
}

// pins is the client's effective pins now: Ring's, else Keys, less every
// key past its not_after (a hand pin expires as a list's does).
func (c *Client) pins() Pins {
	if c.pin.Ring != nil {
		return c.pin.Ring.Pins(time.Now())
	}
	return c.pin.Keys.At(time.Now())
}

// report is the pin report a claim carries: Ring's (nil without one).
func (c *Client) report() *PinReport {
	if c.pin.Ring == nil {
		return nil
	}
	r := c.pin.Ring.Report(time.Now())
	return &r
}

// ClaimRun is trust exec's claim of an approved run, carrying the ring's
// pin report. The claim's KeyLists is the caller's to accept
// (KeyRing.AcceptChain). It says the caller opens sealed boxes
// (ClaimOptions.OpenSealed): a caller handed RunClaim.Sealed opens each
// with OpenSecret and its link key, or refuses the run. It carries
// DialOptions.Exec, the exec's word about itself (Hooks.ClaimPolicy).
func (c *Client) ClaimRun(ctx context.Context, id string) (RunClaim, error) {
	var r RunClaim
	return r, c.Call(ctx, mRunClaim, idParams{ID: id, Pins: c.report(), Sealed: true, Exec: c.opts.Exec.wire()}, &r)
}

// ReportRun is trust exec's result, carrying the ring's pin report as it
// is after the claim (a list accepted in it).
func (c *Client) ReportRun(ctx context.Context, id, token string, res LiftResult) error {
	return c.Call(ctx, mRunReport, reportParams{ID: id, Token: token, Result: res, Pins: c.report()}, nil)
}

// KeyLists is trust's published key lists after version after, oldest
// first, at most MaxKeyListChain (More: ask again after the last),
// reporting the ring's pins. A *Client is a KeySource.
func (c *Client) KeyLists(ctx context.Context, after uint64) (KeyChain, error) {
	var r KeyChain
	if err := c.Call(ctx, mKeyList, keyListParams{Pins: c.report(), After: after}, &r); err != nil {
		return KeyChain{}, err
	}
	return r, nil
}

// RefreshKeys follows trust's chain of key lists from the ring's version
// (RefreshRing: each list checked by the pins the one before gave; true
// when the ring took any). A consumer that verifies between claims calls
// it at start and on an ErrNotPinned (trustisolation does both itself).
func (c *Client) RefreshKeys(ctx context.Context) (bool, error) {
	if c.pin.Ring == nil {
		return false, errors.New("trust: RefreshKeys needs TrustKeys.Ring")
	}
	return RefreshRing(ctx, c, c.pin.Ring, time.Now())
}

// KeyListDraft is Authority.KeyListDraft over the link (owner only);
// signer "" is trust's pick.
func (c *Client) KeyListDraft(ctx context.Context, keys Pins, signer string) (Draft, error) {
	var d Draft
	return d, c.Call(ctx, mKeyListDraft, keyDraftParams{Keys: keys, Key: signer}, &d)
}

// PublishKeyList is Authority.PublishKeyList over the link (owner only).
// An empty sig asks trust to sign with the server-held key the draft
// names (SignKeyList).
func (c *Client) PublishKeyList(ctx context.Context, canon, sig []byte, ov Override) (uint64, error) {
	var r publishResult
	return r.Version, c.Call(ctx, mKeyListPublish, publishParams{List: canon, Signature: sig, Override: ov}, &r)
}

// KeyStatus is Authority.KeyStatus over the link (owner only).
func (c *Client) KeyStatus(ctx context.Context) (KeyStatus, error) {
	var s KeyStatus
	return s, c.Call(ctx, mKeyListStatus, struct{}{}, &s)
}

// Enroll asks to enroll this client's key as host name (or, with
// replace, to replace that name's key). The answer is a pending request
// the person decides; Wait follows it. expiresIn is how long it may wait
// (0: EnrollPendingTTL, 24 hours; at most the kind's cap, 7 days by
// default; sent as whole seconds, rounded up). It carries DialOptions.Exec
// (HostRecord.Exec).
func (c *Client) Enroll(ctx context.Context, name string, names []string, replace bool, expiresIn time.Duration) (View, error) {
	var v View
	return v, c.Call(ctx, mHostEnroll, enrollParams{Name: name, Names: names, Replace: replace, ExpiresIn: Seconds(expiresIn), Exec: c.opts.Exec.wire()}, &v)
}

// Keys is trust's public keys as the server states them.
func (c *Client) Keys(ctx context.Context) (KeysInfo, error) {
	var k KeysInfo
	return k, c.Call(ctx, mTrustKeys, struct{}{}, &k)
}

// List is the requests in state (owner only: `trust pending`).
func (c *Client) List(ctx context.Context, state State, kind Kind) ([]View, error) {
	var vs []View
	return vs, c.Call(ctx, mRequestList, listParams{State: state, Kind: kind}, &vs)
}

// ── one link ──

type clientLink struct {
	t   *securelink.Transport
	wmu sync.Mutex

	mu      sync.Mutex
	next    uint64
	waiting map[uint64]chan rpcMsg
	err     error
}

func newClientLink(t *securelink.Transport) *clientLink {
	l := &clientLink{t: t, waiting: map[uint64]chan rpcMsg{}}
	go l.read()
	return l
}

func (l *clientLink) dead() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err != nil
}

func (l *clientLink) close() { l.fail(net.ErrClosed) }

func (l *clientLink) fail(err error) {
	l.mu.Lock()
	if l.err == nil {
		l.err = err
		for id, ch := range l.waiting {
			close(ch)
			delete(l.waiting, id)
		}
	}
	l.mu.Unlock()
	l.t.Close()
}

func (l *clientLink) read() {
	lr := newLineReader(l.t.Stream())
	for {
		line, err := lr.next()
		if err != nil {
			l.fail(err)
			return
		}
		var m rpcMsg
		if err := json.Unmarshal(line, &m); err != nil {
			l.fail(fmt.Errorf("%w: a reply that is not JSON", ErrInvalid))
			return
		}
		l.mu.Lock()
		ch, ok := l.waiting[m.ID]
		delete(l.waiting, m.ID)
		l.mu.Unlock()
		if ok {
			ch <- m
		}
	}
}

func (l *clientLink) call(ctx context.Context, method string, params, out any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	l.mu.Lock()
	if l.err != nil {
		err := l.err
		l.mu.Unlock()
		return fmt.Errorf("trust: the link is down: %w", err)
	}
	l.next++
	id := l.next
	ch := make(chan rpcMsg, 1)
	l.waiting[id] = ch
	l.mu.Unlock()
	b, err := encodeLine(rpcMsg{ID: id, Method: method, Params: raw})
	if err != nil {
		l.forget(id)
		return err
	}
	l.wmu.Lock()
	_, err = l.t.Stream().Write(b)
	l.wmu.Unlock()
	if err != nil {
		l.fail(err)
		return fmt.Errorf("trust: the link is down: %w", err)
	}
	select {
	case m, ok := <-ch:
		if !ok {
			return fmt.Errorf("trust: the link dropped during %s", method)
		}
		if m.Error != nil {
			return fromRPCError(m.Error)
		}
		if out == nil || len(m.Result) == 0 {
			return nil
		}
		if err := json.Unmarshal(m.Result, out); err != nil {
			return fmt.Errorf("%w: %s's reply: %v", ErrInvalid, method, err)
		}
		return nil
	case <-ctx.Done():
		l.forget(id)
		return ctx.Err()
	}
}

func (l *clientLink) forget(id uint64) {
	l.mu.Lock()
	delete(l.waiting, id)
	l.mu.Unlock()
}
