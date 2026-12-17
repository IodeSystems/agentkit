package keypart

// Serving: the wire (wire.go) as one transport-neutral call, Serve, and
// a thin stdlib net/http wrapper over it, Handler. No router.
//
// A host with an HTTP mux mounts Handler under a prefix of its own,
// behind its own TLS and session:
//
//	mux.Handle("/keypart/", http.StripPrefix("/keypart", kp.Handler()))
//
// A host whose requests arrive some other way (a tunnel, a message bus,
// an RPC of its own) authenticates the person itself and calls
// Serve(ctx, who, method, path, body), then writes the status and the
// JSON of out however its transport does.
//
// Bodies are JSON, at most MaxBody bytes, one object, no unknown field.
// Answers are JSON; a refusal is ErrorOut with the status below (an
// unknown path 404, a known path with another method 405). The routes,
// relative to the mount:
//
//	POST /begin                     BeginIn          → BeginOut     (Begin)
//	POST /draft/begin               DraftBeginIn     → BeginOut     (BeginDraft)
//	POST /keys/begin                KeysBeginIn      → BeginOut     (BeginKeys; owner)
//	POST /split                     SplitIn          → BeginOut     (Split; owner)
//	POST /unlock                    UnlockIn         → UnlockOut    (Unlock: the tap)
//	POST /round                     RoundIn          → RoundOut     (Round)
//	GET  /keys                                       → KeysOut      (ListKeys)
//	POST /passkeys/register/begin   RegisterBeginIn  → RegisterBeginOut (PasskeyRegistry, else 404)
//	POST /passkeys/register/finish  RegisterFinishIn → StateOut     ("added")
//	GET  /passkeys                                   → PasskeysOut
//	POST /passkeys/remove           PasskeyRemoveIn  → StateOut     ("removed"; Person.Recent; PasskeyRegistry, else 404)
//	GET  /wraps                                      → WrapsOut
//	POST /wraps/forget              WrapForgetIn     → StateOut     ("forgotten"; Person.Recent)
//
// Handler adds what only HTTP has: Config.Auth for every request (401
// "unauthenticated" before the body is read), Person.Origin from the
// Origin header when Auth left it empty, and a POST must carry
// Content-Type application/json: a cross-site form post cannot (it is a
// "simple" request only with form or text types), so the browser's CORS
// preflight stands in front of every state change even if the host's
// session is a cookie. Still put the host's own CSRF defense in front of
// the mount.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/iodesystems/agentkit/trust"
)

type route struct {
	method string
	call   func(k *Keypart, ctx context.Context, who Person, body []byte) (any, error)
}

func post[In, Out any](f func(k *Keypart, ctx context.Context, who Person, in In) (Out, error)) route {
	return route{http.MethodPost, func(k *Keypart, ctx context.Context, who Person, body []byte) (any, error) {
		var in In
		if err := strictJSON(body, &in); err != nil {
			return nil, invalid("the body: %v", err)
		}
		return f(k, ctx, who, in)
	}}
}

func get[Out any](f func(k *Keypart, ctx context.Context, who Person) (Out, error)) route {
	return route{http.MethodGet, func(k *Keypart, ctx context.Context, who Person, _ []byte) (any, error) {
		return f(k, ctx, who)
	}}
}

var routes = map[string]route{
	"/begin":                    post((*Keypart).Begin),
	"/draft/begin":              post((*Keypart).BeginDraft),
	"/keys/begin":               post((*Keypart).BeginKeys),
	"/split":                    post((*Keypart).Split),
	"/unlock":                   post((*Keypart).Unlock),
	"/round":                    post((*Keypart).Round),
	"/passkeys/register/begin":  post((*Keypart).RegisterBegin),
	"/passkeys/register/finish": post((*Keypart).RegisterFinish),
	"/passkeys/remove":          post((*Keypart).RemovePasskey),
	"/wraps/forget":             post((*Keypart).ForgetWrap),
	"/keys":                     get(func(k *Keypart, ctx context.Context, _ Person) (KeysOut, error) { return k.ListKeys(ctx) }),
	"/passkeys":                 get((*Keypart).ListPasskeys),
	"/wraps":                    get((*Keypart).ListWraps),
}

// Serve is one request, transport-neutral: who (the person the host
// authenticated: Sub required), method and path (relative to the mount:
// "/begin"), and body (a POST's JSON; ignored for a GET). It answers the
// HTTP status and the value to send as JSON: the route's answer, or an
// ErrorOut. A 500 says only "internal error" (a store's error text can
// name paths): its error goes to Config.Notify as EventInternal.
func (k *Keypart) Serve(ctx context.Context, who Person, method, path string, body []byte) (status int, out any) {
	r, ok := routes[path]
	if !ok {
		return http.StatusNotFound, ErrorOut{Error: "keypart: no such route", Code: "not_found"}
	}
	if method != r.method {
		return http.StatusMethodNotAllowed, ErrorOut{Error: "keypart: " + path + " is " + r.method + " only", Code: "method"}
	}
	if who.Sub == "" {
		return http.StatusUnauthorized, ErrorOut{Error: "keypart: no person", Code: "unauthenticated"}
	}
	if len(body) > MaxBody {
		return http.StatusRequestEntityTooLarge, ErrorOut{Error: "keypart: the body is over MaxBody", Code: "invalid"}
	}
	res, err := r.call(k, ctx, who, body)
	if err != nil {
		status, code := ErrorCode(err)
		msg := err.Error()
		if status == http.StatusInternalServerError {
			k.emit(Event{Kind: EventInternal, Sub: who.Sub, Name: who.Name, Detail: method + " " + path + ": " + msg})
			msg = "keypart: internal error (the host's log has it)"
		}
		return status, ErrorOut{Error: msg, Code: code}
	}
	return http.StatusOK, res
}

// Handler serves the routes over net/http: Config.Auth reads the person
// (it panics without one: a wiring mistake, found at start), then Serve.
func (k *Keypart) Handler() http.Handler {
	auth := k.cfg.Auth
	if auth == nil {
		panic("keypart: Handler needs Config.Auth (who an HTTP request is from); a host with its own transport calls Serve instead")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := auth(r)
		if err != nil || who.Sub == "" {
			write(w, http.StatusUnauthorized, ErrorOut{Error: "keypart: no session", Code: "unauthenticated"})
			return
		}
		if who.Origin == "" {
			who.Origin = r.Header.Get("Origin")
		}
		var body []byte
		if r.Method == http.MethodPost {
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
				if _, known := routes[r.URL.Path]; known {
					write(w, http.StatusUnsupportedMediaType, ErrorOut{Error: "keypart: the body must be application/json", Code: "invalid"})
					return
				}
			}
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
			if err != nil {
				var tooBig *http.MaxBytesError
				if errors.As(err, &tooBig) {
					write(w, http.StatusRequestEntityTooLarge, ErrorOut{Error: "keypart: the body is over MaxBody", Code: "invalid"})
				} else {
					write(w, http.StatusBadRequest, ErrorOut{Error: "keypart: reading the body failed", Code: "invalid"})
				}
				return
			}
			body = b
		}
		status, out := k.Serve(r.Context(), who, r.Method, r.URL.Path, body)
		write(w, status, out)
	})
}

func write(w http.ResponseWriter, status int, out any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(out)
}

// errCodes maps an error to its status and code, first match wins:
// keypart's own, then trust's (as trust's own wire names them).
var errCodes = []struct {
	err    error
	status int
	code   string
}{
	{ErrPartMisplaced, 400, "part_misplaced"},
	{trust.ErrReasonSecret, 400, "reason_secret"},
	{ErrInvalid, 400, "invalid"},
	{ErrUnauthorized, 401, "unauthorized"},
	{ErrForbidden, 403, "forbidden"},
	{ErrNotFound, 404, "not_found"},
	{ErrConflict, 409, "conflict"},
	{ErrNoCeremony, 410, "no_ceremony"},
	{ErrBusy, 429, "busy"},
	{ErrNotAttached, 503, "not_attached"},
	{trust.ErrDraftStale, 409, "draft_stale"},
	{trust.ErrNoKey, 409, "no_key"},
	{trust.ErrBadSignature, 400, "bad_signature"},
	{trust.ErrNotPinned, 409, "not_pinned"},
	{trust.ErrOutOfScope, 409, "out_of_scope"},
	{trust.ErrSignExternal, 409, "sign_external"},
	{trust.ErrKeyRotated, 409, "key_rotated"},
	{trust.ErrExternal, 409, "external"},
	{trust.ErrNeedReason, 400, "need_reason"},
	{trust.ErrWidening, 400, "widening"},
	{trust.ErrInvalid, 400, "invalid"},
	{trust.ErrForbidden, 403, "forbidden"},
	{trust.ErrNotFound, 404, "not_found"},
	{trust.ErrExpired, 410, "expired"},
	{trust.ErrGone, 410, "gone"},
	{trust.ErrClaimed, 409, "claimed"},
	{trust.ErrConflict, 409, "conflict"},
	{trust.ErrRotation, 409, "rotation"},
	{trust.ErrRollback, 409, "rollback"},
}

// ErrorCode is the HTTP status and ErrorOut.Code the handler answers err
// with (500 "internal" for anything not listed: a store's failure). A
// host that serves the Go methods its own way can use it to keep the
// same codes.
func ErrorCode(err error) (status int, code string) {
	for _, e := range errCodes {
		if errors.Is(err, e.err) {
			return e.status, e.code
		}
	}
	var d *trust.Denied
	if errors.As(err, &d) {
		return 403, "denied"
	}
	return 500, "internal"
}
