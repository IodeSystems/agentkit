package trust

// The Authority's link server: it takes accepted Conns (a unix socket's,
// or a WebSocket's from securelink.WSAccept), runs the responder's Noise
// handshake with trust's X25519 key, and serves the RPC. Peers are pinned
// through Hosts: a key Hosts does not know is refused at the handshake,
// unless AllowEnroll, when it may only ask to enroll (host.enroll) and
// follow its own request. Every call looks the peer up again, so a
// replaced key stops working on links already open.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// Peer is who is calling: its key, and its record when enrolled.
type Peer struct {
	Pub      [32]byte
	Host     HostRecord
	Enrolled bool
	// Conn is the accepted connection (a *net.UnixConn on the local
	// socket), for a method that needs more than the key.
	Conn net.Conn
}

// Method is one extra RPC method (the local agent's lock, unlock, secret
// management, decide).
type Method struct {
	// Locked: served while the server has no Authority (unlock, status).
	Locked bool
	// Anyone: served to an unenrolled peer (never set for owner methods).
	Anyone bool
	// Owner: only an enrolled owner (HostRecord.Owner) may call it.
	Owner bool
	Call  func(ctx context.Context, p Peer, params json.RawMessage) (any, error)
}

// Server serves an Authority on securelink links.
type Server struct {
	// Static is the link's own key (trust's X25519, usually Keys.X25519()).
	Static securelink.Identity
	// Authority is the authority served; an error (ErrLocked) means only
	// Locked methods are served, to any peer that passed PeerCheck.
	Authority func() (*Authority, error)
	// AllowEnroll lets an unknown key through the handshake to ask to
	// enroll.
	AllowEnroll bool
	// Extra methods, by name; they shadow nothing (a core name is refused).
	Extra map[string]Method
	// HandshakeTimeout bounds the handshake (0: 10s).
	HandshakeTimeout time.Duration
	// MaxInflight bounds concurrent calls per link (0: 16).
	MaxInflight int
	// OnCall, when set, sees every call before it is served (the local
	// agent's idle timer).
	OnCall func(method string)
	// NoOwners serves no peer as an owner (a network listener: owner is
	// the local socket's, never a remote's).
	NoOwners bool
}

func (s *Server) authority() (*Authority, error) {
	if s.Authority == nil {
		return nil, ErrLocked
	}
	return s.Authority()
}

// lookup is p as the authority knows it now.
func (s *Server) lookup(ctx context.Context, pub [32]byte) (HostRecord, bool) {
	a, err := s.authority()
	if err != nil {
		return HostRecord{}, false
	}
	h, err := a.h.Hosts.Lookup(ctx, pub)
	if s.NoOwners {
		h.Owner = false
	}
	return h, err == nil
}

// verify is the handshake's decision.
func (s *Server) verify(ctx context.Context) securelink.Verifier {
	return func(h securelink.Hello) (securelink.Accepted, error) {
		var pub [32]byte
		copy(pub[:], h.Static)
		if _, err := s.authority(); err != nil {
			return securelink.Accepted{Attrs: map[string]string{"locked": "1"}}, nil // only Locked methods
		}
		if rec, ok := s.lookup(ctx, pub); ok {
			return securelink.Accepted{ID: rec.Name}, nil
		}
		if s.AllowEnroll {
			return securelink.Accepted{Attrs: map[string]string{"enrolled": "0"}}, nil
		}
		return securelink.Accepted{}, fmt.Errorf("%w: %s", securelink.ErrUnknownKey, securelink.Fingerprint(h.Static))
	}
}

// ServeConn runs the handshake on c and serves it until it ends. nc is the
// underlying connection when there is one (for Peer.Conn), else nil.
func (s *Server) ServeConn(ctx context.Context, c securelink.Conn, nc net.Conn) error {
	to := s.HandshakeTimeout
	if to <= 0 {
		to = 10 * time.Second
	}
	hctx, cancel := context.WithTimeout(ctx, to)
	t, acc, err := securelink.Respond(hctx, c, securelink.RespConfig{Prologue: Prologue, Static: s.Static, Verify: s.verify(ctx)})
	cancel()
	if err != nil {
		return err
	}
	defer t.Close()
	var pub [32]byte
	copy(pub[:], acc.Static)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { <-ctx.Done(); t.Close() }()

	stream := t.Stream()
	lr := newLineReader(stream)
	var wmu sync.Mutex
	write := func(m rpcMsg) {
		b, err := encodeLine(m)
		if err != nil {
			b, _ = encodeLine(rpcMsg{ID: m.ID, Error: toRPCError(err)})
		}
		wmu.Lock()
		defer wmu.Unlock()
		if _, err := stream.Write(b); err != nil {
			t.Close()
		}
	}
	n := s.MaxInflight
	if n <= 0 {
		n = 16
	}
	slots := make(chan struct{}, n)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		line, err := lr.next()
		if err != nil {
			stop()
			return err
		}
		var m rpcMsg
		if err := json.Unmarshal(line, &m); err != nil || m.Method == "" {
			stop()
			return fmt.Errorf("%w: not an RPC request", ErrInvalid)
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			res, err := s.call(ctx, pub, nc, m.Method, m.Params)
			out := rpcMsg{ID: m.ID}
			if err == nil {
				out.Result, err = json.Marshal(res)
			}
			if err != nil {
				out.Error = s.rpcError(ctx, pub, m.Method, err)
			}
			write(out)
		}()
	}
}

// rpcError is err as the peer reads it. An internal error (none of the
// sentinels) is recorded in the Audit with its text and reaches the peer
// as InternalErrorMessage, unless the peer is the enrolled owner, who is
// the person and reads it whole.
func (s *Server) rpcError(ctx context.Context, pub [32]byte, method string, err error) *rpcError {
	e := toRPCError(err)
	if e.Kind != "internal" {
		return e
	}
	if h, ok := s.lookup(ctx, pub); ok && h.Owner {
		e.Message = err.Error()
		return e
	}
	if a, aerr := s.authority(); aerr == nil {
		a.recordInternal(ctx, Requester{Kind: RequesterHost, ID: securelink.KeyID(pub[:]), Name: securelink.Fingerprint(pub[:])}, method, err)
	}
	return e
}

func decode[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, fmt.Errorf("%w: params: %v", ErrInvalid, err)
	}
	return v, nil
}

// call serves one method for the peer with key pub.
func (s *Server) call(ctx context.Context, pub [32]byte, nc net.Conn, method string, raw json.RawMessage) (any, error) {
	if s.OnCall != nil {
		s.OnCall(method)
	}
	p := Peer{Pub: pub, Conn: nc}
	p.Host, p.Enrolled = s.lookup(ctx, pub)
	a, aerr := s.authority()
	if m, ok := s.Extra[method]; ok {
		switch {
		case aerr != nil && !m.Locked:
			return nil, aerr
		case !p.Enrolled && !m.Anyone && aerr == nil:
			return nil, fmt.Errorf("%w: this key is not enrolled", ErrUnknown)
		case m.Owner && !(p.Enrolled && p.Host.Owner):
			return nil, fmt.Errorf("%w: %s is for the owner", ErrForbidden, method)
		}
		return m.Call(ctx, p, raw)
	}
	if aerr != nil {
		return nil, aerr
	}
	who := HostRequester(p.Host)
	if !p.Enrolled {
		if !s.AllowEnroll {
			// Unknown now: replaced, or removed, since the handshake.
			return nil, fmt.Errorf("%w: this key is not enrolled", ErrUnknown)
		}
		// An unenrolled key (AllowEnroll) may enroll and follow that.
		who = Requester{Kind: RequesterHost, ID: securelink.KeyID(pub[:]), Name: "unenrolled " + securelink.Fingerprint(pub[:]), Host: &HostRecord{Pub: pub}}
		switch method {
		case mHostEnroll, mRequestStatus, mRequestWait, mRequestWithdraw, mTrustKeys:
		default:
			return nil, fmt.Errorf("%w: this key is not enrolled", ErrUnknown)
		}
	}
	switch method {
	case mTrustKeys:
		return a.KeysInfo(), nil
	case mSecretAsk:
		q, err := decode[askParams[SecretAsk]](raw)
		if err != nil {
			return nil, err
		}
		v, pd, err := a.AskSecret(ctx, who, q.Ask, q.Request)
		return answer(v, pd, err)
	case mPermitAsk:
		q, err := decode[askParams[PermitAsk]](raw)
		if err != nil {
			return nil, err
		}
		v, pd, err := a.AskPermit(ctx, who, q.Ask, q.Request)
		return answer(v, pd, err)
	case mGrantAsk:
		q, err := decode[askParams[GrantAsk]](raw)
		if err != nil {
			return nil, err
		}
		v, pd, err := a.AskGrant(ctx, who, q.Ask, q.Request)
		return answer(v, pd, err)
	case mSignAsk:
		q, err := decode[askParams[SignAsk]](raw)
		if err != nil {
			return nil, err
		}
		v, pd, err := a.AskSign(ctx, who, q.Ask, q.Request)
		return answer(v, pd, err)
	case mProposalRequest:
		q, err := decode[ProposalAsk](raw)
		if err != nil {
			return nil, err
		}
		r, err := a.RequestProposal(ctx, who, q)
		if err != nil {
			return nil, err
		}
		return a.View(ctx, r), nil
	case mProposalClaim:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		return a.ClaimProposal(ctx, who, q.ID)
	case mProposalReport:
		q, err := decode[reportParams](raw)
		if err != nil {
			return nil, err
		}
		return struct{}{}, a.ReportProposal(ctx, who, q.ID, q.Token, q.Result)
	case mSignClaim:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		return a.ClaimSign(ctx, who, q.ID)
	case mRunRequest:
		q, err := decode[LiftAsk](raw)
		if err != nil {
			return nil, err
		}
		r, merged, err := a.RequestRunMerged(ctx, who, q)
		if err != nil {
			return nil, err
		}
		v := a.View(ctx, r)
		v.Merged = merged
		return v, nil
	case mRequestStatus:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		r, err := a.Status(ctx, who, q.ID)
		if err != nil {
			return nil, err
		}
		return a.View(ctx, r), nil
	case mRequestWithdraw:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		if err := a.Withdraw(ctx, who, q.ID); err != nil {
			return nil, err
		}
		r, err := a.Status(ctx, who, q.ID)
		if err != nil {
			return nil, err
		}
		return a.View(ctx, r), nil
	case mRequestWait:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		r, err := a.Wait(ctx, who, q.ID, q.From, time.Duration(q.WithinMS)*time.Millisecond)
		if err != nil {
			return nil, err
		}
		return a.View(ctx, r), nil
	case mRunClaim:
		q, err := decode[idParams](raw)
		if err != nil {
			return nil, err
		}
		s.reportPins(ctx, a, p.Host, q.Pins)
		return a.ClaimRun(ctx, p.Host, q.ID, ClaimOptions{OpenSealed: q.Sealed, Exec: q.Exec.orZero()})
	case mRunReport:
		q, err := decode[reportParams](raw)
		if err != nil {
			return nil, err
		}
		s.reportPins(ctx, a, p.Host, q.Pins)
		return struct{}{}, a.ReportRun(ctx, p.Host, q.ID, q.Token, q.Result)
	case mKeyList:
		q, err := decode[keyListParams](raw)
		if err != nil {
			return nil, err
		}
		s.reportPins(ctx, a, p.Host, q.Pins)
		return a.KeyLists(ctx, q.After)
	case mKeyListDraft, mKeyListPublish, mKeyListStatus:
		if !who.owner() {
			return nil, fmt.Errorf("%w: %s is for the owner", ErrForbidden, method)
		}
		switch method {
		case mKeyListDraft:
			q, err := decode[keyDraftParams](raw)
			if err != nil {
				return nil, err
			}
			return a.KeyListDraft(ctx, q.Keys, q.Key)
		case mKeyListPublish:
			q, err := decode[publishParams](raw)
			if err != nil {
				return nil, err
			}
			if len(q.Signature) == 0 {
				if q.Signature, err = a.SignKeyList(ctx, q.List); err != nil {
					return nil, err
				}
			}
			l, err := a.PublishKeyList(ctx, q.List, q.Signature, q.Override)
			if err != nil {
				return nil, err
			}
			return publishResult{Version: l.Version}, nil
		}
		return a.KeyStatus(ctx)
	case mHostEnroll:
		q, err := decode[enrollParams](raw)
		if err != nil {
			return nil, err
		}
		if p.Enrolled && !q.Replace {
			return nil, fmt.Errorf("%w: this key is enrolled already", ErrConflict)
		}
		// The key is the link's, never the body's.
		r, err := a.Enroll(ctx, pub, q.Name, q.Names, q.Replace, time.Duration(q.ExpiresIn), q.Exec.orZero())
		if err != nil {
			return nil, err
		}
		return a.View(ctx, r), nil
	case mRequestList:
		if !who.owner() {
			return nil, fmt.Errorf("%w: %s is for the owner", ErrForbidden, method)
		}
		q, err := decode[listParams](raw)
		if err != nil {
			return nil, err
		}
		rs, err := a.List(ctx, Filter{State: q.State, Kind: q.Kind})
		if err != nil {
			return nil, err
		}
		out := make([]View, 0, len(rs))
		for _, r := range rs {
			out = append(out, a.View(ctx, r))
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: no method %q", ErrInvalid, method)
}

// reportPins records a host's pin report, if it sent one. A malformed one
// or a store failure does not fail the call it rode on (a claim must not
// hang on the guard's bookkeeping); it is audited.
func (s *Server) reportPins(ctx context.Context, a *Authority, h HostRecord, r *PinReport) {
	if r == nil {
		return
	}
	if err := a.ReportPins(ctx, h, *r); err != nil {
		a.recordInternal(ctx, HostRequester(h), "recording a pin report", err)
	}
}

func answer[T any](v T, p Pending, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if p.ID != "" {
		return askResult[T]{Pending: &p}, nil
	}
	return askResult[T]{Value: &v}, nil
}

// ServeListener accepts on ln (a unix socket) until ctx ends; check, when
// set, decides each connection before the handshake (the local agent's
// SO_PEERCRED check). Each connection is framed with securelink.FrameConn.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener, check func(net.Conn) error) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue
		}
		if check != nil {
			if err := check(nc); err != nil {
				nc.Close()
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.ServeConn(ctx, securelink.FrameConn(nc), nc)
		}()
	}
}

// HandleWS is the /link handler: a WebSocket upgrade (securelink.WSAccept,
// Origin checked by opts), then ServeConn.
func (s *Server) HandleWS(opts securelink.WSOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := securelink.WSAccept(w, r, opts)
		if err != nil {
			return
		}
		_ = s.ServeConn(r.Context(), c, nil)
	})
}

// HealthPath is the health check a proxy polls. It answers 200 "ok" to
// anyone, with no authentication, touching no state: it says nothing
// about the vault (not even locked or unlocked) or any request, so it is
// safe to expose wherever /link is.
const HealthPath = "/healthz"

// LinkPath is where the WebSocket link is served.
const LinkPath = "/link"

// HTTPHandler is `trust serve`'s whole HTTP surface: LinkPath (HandleWS)
// and HealthPath, nothing else (404). No ServeMux: its path cleaning
// answers "//healthz" or "/healthz/.." with a redirect, and a health check
// must never be a 3xx (a proxy follows it to the wrong place, or reads it
// as down).
func (s *Server) HTTPHandler(opts securelink.WSOptions) http.Handler {
	ws := s.HandleWS(opts)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case HealthPath:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("ok\n"))
			}
		case LinkPath:
			ws.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}
