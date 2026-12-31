package trust

// The link's RPC: JSON-RPC 2.0 shaped messages, one per line, over a
// securelink Transport's byte stream. securelink already authenticates
// and encrypts both directions (Noise IK, both ends pinned), which is why
// wire v1.1's per-request MAC, response MAC and per-message seal are gone:
// the link is the proof. What this layer adds is framing with a bound (a
// line over MaxRPCLine is refused before it is buffered whole), id
// correlation, and errors that survive the trip as the sentinels the
// package returns in-process, so errors.Is works the same near or far.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxRPCLine bounds one RPC message: a run request carries a script of up
// to MaxScript (100 KiB), its view the same again, a result two 64 KiB
// streams; JSON escaping can double each.
const MaxRPCLine = 1 << 20

// Prologue binds a securelink handshake to this protocol.
const Prologue = "agentkit-trust/1"

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int     `json:"code"` // the wire §9 status
	Kind    string  `json:"kind"` // which sentinel
	Message string  `json:"message"`
	Denied  *Denied `json:"denied,omitempty"`
	// KeyRotated is a *KeyRotatedError's fields (kind key_rotated).
	KeyRotated *KeyRotatedError `json:"key_rotated,omitempty"`
}

var errKinds = []struct {
	err  error
	kind string
	code int
}{
	{ErrReasonSecret, "reason_secret", 400},    // before ErrInvalid, which it wraps
	{ErrExpiryTooLong, "expiry_too_long", 400}, // before ErrInvalid, which it wraps
	{ErrInvalid, "invalid", 400}, {ErrWidening, "widening", 400}, {ErrNeedReason, "need_reason", 400},
	{ErrUnknown, "unknown", 401}, {ErrForbidden, "forbidden", 403}, {ErrNotFound, "not_found", 404},
	{ErrClaimed, "claimed", 409}, {ErrNotYet, "not_yet", 425},
	{ErrConflict, "conflict", 409}, {ErrExpired, "expired", 410}, {ErrGone, "gone", 410}, {ErrLocked, "locked", 423}, {ErrTooMany, "too_many", 429},
	{ErrNoTOTP, "no_totp", 401}, // before ErrNeedFresh, which it wraps
	{ErrFingerprint, "bad_fingerprint", 401}, {ErrNeedPassphrase, "need_passphrase", 401},
	{ErrNeedFresh, "need_fresh", 401}, {ErrBadCode, "bad_code", 401}, {ErrCodeReplayed, "code_replayed", 401},
	{ErrLockedOut, "locked_out", 429}, {ErrBadPassphrase, "bad_passphrase", 401},
	{ErrBadSignature, "bad_signature", 400}, {ErrSignExternal, "sign_external", 409}, {ErrKeyRotated, "key_rotated", 409},
	{ErrExternal, "external", 409}, {ErrDraftStale, "draft_stale", 409}, {ErrNoKey, "no_key", 409}, {ErrTooLate, "too_late", 409},
	{ErrRollback, "rollback", 409}, {ErrRotation, "rotation", 409},
	{ErrUnsupportedExec, "unsupported_exec", 426},
}

func toRPCError(err error) *rpcError {
	var d *Denied
	if errors.As(err, &d) {
		return &rpcError{Code: 403, Kind: "denied", Message: d.Error(), Denied: d}
	}
	var kr *KeyRotatedError
	if errors.As(err, &kr) {
		return &rpcError{Code: 409, Kind: "key_rotated", Message: err.Error(), KeyRotated: kr}
	}
	for _, k := range errKinds {
		if errors.Is(err, k.err) {
			return &rpcError{Code: k.code, Kind: k.kind, Message: err.Error()}
		}
	}
	return &rpcError{Code: 500, Kind: "internal", Message: InternalErrorMessage}
}

// InternalErrorMessage is what a requester reads for an error that is
// none of the sentinels (kind "internal"): an embedder's hook failing (its
// Store, Hosts, Runner, a JSON encoding), whose text may name a database,
// a path or a host the requester has no business reading. The details go
// to the Audit (Event action "internal_error", Reason) instead; the
// owner's own link (an enrolled owner, not NoOwners) still reads them.
const InternalErrorMessage = "trust: internal error (the details are in trust's audit)"

// internal reports whether err is none of the sentinels: toRPCError's
// "internal" kind.
func internal(err error) bool { return toRPCError(err).Kind == "internal" }

// sentinelOf is the first of the link's sentinels err wraps (nil: none).
func sentinelOf(err error) error {
	for _, k := range errKinds {
		if errors.Is(err, k.err) {
			return k.err
		}
	}
	return nil
}

// hookFailure is the requester's answer when an embedder's hook failed:
// msg, wrapping the sentinel the hook's error wraps (so the link's status
// and errors.Is are kept), and none of the hook's own text.
func hookFailure(err error, msg string) error {
	if s := sentinelOf(err); s != nil {
		return fmt.Errorf("%w: %s (the details are in trust's audit)", s, msg)
	}
	return fmt.Errorf("trust: %s (the details are in trust's audit)", msg)
}

// remoteError is an error from the far end, matching its sentinel.
type remoteError struct {
	msg string
	is  error
}

func (e *remoteError) Error() string { return e.msg }
func (e *remoteError) Unwrap() error { return e.is }

func fromRPCError(e *rpcError) error {
	if e.Kind == "denied" && e.Denied != nil {
		return e.Denied
	}
	if e.Kind == "key_rotated" && e.KeyRotated != nil {
		return &remoteError{msg: e.Message, is: e.KeyRotated} // Is ErrKeyRotated, As *KeyRotatedError
	}
	for _, k := range errKinds {
		if k.kind == e.Kind {
			return &remoteError{msg: e.Message, is: k.err}
		}
	}
	return &remoteError{msg: e.Message}
}

// lineReader reads newline-terminated messages of at most max bytes.
type lineReader struct {
	br  *bufio.Reader
	max int
}

func newLineReader(r io.Reader) *lineReader {
	return &lineReader{br: bufio.NewReaderSize(r, 64<<10), max: MaxRPCLine}
}

func (l *lineReader) next() ([]byte, error) {
	var line []byte
	for {
		chunk, err := l.br.ReadSlice('\n')
		if len(line)+len(chunk) > l.max {
			return nil, fmt.Errorf("%w: an RPC message over %d bytes", ErrInvalid, l.max)
		}
		line = append(line, chunk...)
		switch {
		case err == nil:
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			if len(line) > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

func encodeLine(m rpcMsg) ([]byte, error) {
	m.JSONRPC = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(b)+1 > MaxRPCLine {
		return nil, fmt.Errorf("%w: an RPC message over %d bytes", ErrInvalid, MaxRPCLine)
	}
	return append(b, '\n'), nil
}

// The method names on the link.
const (
	mSecretAsk = "secret.ask"
	mPermitAsk = "permit.ask"
	mGrantAsk  = "grant.ask"
	mSignAsk   = "sign.ask"
	mSignClaim = "sign.claim"
	// A proposal (proposal.go): filed, then claimed and reported by its
	// requester, as a run by its target.
	mProposalRequest = "proposal.request"
	mProposalClaim   = "proposal.claim"
	mProposalReport  = "proposal.report"
	mRunRequest      = "run.request"
	mRequestStatus   = "request.status"
	mRequestWait     = "request.wait"
	// mRequestWithdraw is Authority.Withdraw: the requester's own.
	mRequestWithdraw = "request.withdraw"
	mRunClaim        = "run.claim"
	mRunReport       = "run.report"
	mHostEnroll      = "host.enroll"
	mTrustKeys       = "trust.keys"
	mRequestList     = "request.list"
	// Key lists (keylist.go, rotation.go): the chain after a version for
	// any enrolled host (with its pin report); the owner's draft, publish
	// and status.
	mKeyList        = "trust.keylist"
	mKeyListDraft   = "trust.keylist.draft"
	mKeyListPublish = "trust.keylist.publish"
	mKeyListStatus  = "trust.keylist.status"
)

// keyListParams is trust.keylist's: the caller's pins, when it reports,
// and the version it holds (0: none, its bootstrap pins). The answer is a
// KeyChain: every list after it, oldest first, at most MaxKeyListChain.
type keyListParams struct {
	Pins  *PinReport `json:"pins,omitempty"`
	After uint64     `json:"after,omitempty"`
}

type keyDraftParams struct {
	Keys Pins   `json:"keys"`
	Key  string `json:"key,omitempty"` // the signer (KeyListDraft's signer); "": trust's pick
}

// publishParams is trust.keylist.publish's: the drafted canon and its
// signature (empty: trust signs it with the server-held key it names).
type publishParams struct {
	List      []byte   `json:"list"`
	Signature []byte   `json:"signature,omitempty"`
	Override  Override `json:"override,omitzero"`
}

type publishResult struct {
	Version uint64 `json:"version"`
}

type askParams[T any] struct {
	Ask     T      `json:"ask"`
	Request string `json:"request,omitempty"`
}

type askResult[T any] struct {
	Value   *T       `json:"value,omitempty"`
	Pending *Pending `json:"pending,omitempty"`
}

type idParams struct {
	ID       string `json:"id"`
	From     State  `json:"from,omitempty"`
	WithinMS int64  `json:"within_ms,omitempty"`
	// Pins is a run claim's pin report (rotation.go), when the host sends one.
	Pins *PinReport `json:"pins,omitempty"`
	// Sealed is a run claim's ClaimOptions.OpenSealed: the claimer opens
	// sealed boxes. Absent (an exec from before them): no box is handed out.
	Sealed bool `json:"sealed,omitempty"`
	// Exec is a run claim's ClaimOptions.Exec: the claiming exec's version
	// and arch. Absent (an exec from before v0.56): ExecInfo{}.
	Exec *ExecInfo `json:"exec,omitempty"`
}

type reportParams struct {
	ID     string     `json:"id"`
	Token  string     `json:"token"`
	Result LiftResult `json:"result"`
	// Pins is the host's pins after the claim (a list it accepted in it).
	Pins *PinReport `json:"pins,omitempty"`
}

type enrollParams struct {
	Name    string   `json:"name"`
	Names   []string `json:"names,omitempty"`
	Replace bool     `json:"replace,omitempty"`
	// ExpiresIn is the enrollment's asked wait (0: EnrollPendingTTL).
	ExpiresIn Seconds `json:"expires_in,omitempty"`
	// Exec is the enrolling exec's word about itself (HostRecord.Exec).
	// Absent: ExecInfo{}.
	Exec *ExecInfo `json:"exec,omitempty"`
}

// KeysInfo is trust's public keys, as trust.keys answers: the link key,
// and every signing key with the scope trust gives it (information for
// whoever writes a pin: a verifier's own pin is what counts).
type KeysInfo struct {
	X25519 [32]byte  `json:"x25519"`
	Keys   []KeyInfo `json:"keys"`
}

type listParams struct {
	State State `json:"state,omitempty"`
	Kind  Kind  `json:"kind,omitempty"`
}
