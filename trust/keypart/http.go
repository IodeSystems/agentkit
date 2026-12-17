package keypart

// The handler: the wire (wire.go) over stdlib net/http, no router. A
// host mounts it under a prefix of its own, behind its own TLS and
// session:
//
//	mux.Handle("/keypart/", http.StripPrefix("/keypart", kp.Handler()))
//
// Every request goes through Config.Auth first (an error: 401). Bodies
// are JSON (Content-Type application/json), at most MaxBody bytes, one
// object, no unknown field. Answers are JSON; a refusal is ErrorOut with
// the status below. The routes, relative to the mount:
//
//	POST /begin                     BeginIn          → BeginOut     (Begin)
//	POST /keys/begin                KeysBeginIn      → BeginOut     (BeginKeys; owner)
//	POST /split                     SplitIn          → BeginOut     (Split; owner)
//	POST /unlock                    UnlockIn         → UnlockOut    (Unlock: the tap)
//	POST /round                     RoundIn          → RoundOut     (Round)
//	GET  /keys                                       → KeysOut      (ListKeys)
//	POST /passkeys/register/begin   RegisterBeginIn  → RegisterBeginOut
//	POST /passkeys/register/finish  RegisterFinishIn → StateOut     ("added")
//	GET  /passkeys                                   → PasskeysOut
//	POST /passkeys/remove           PasskeyRemoveIn  → StateOut     ("removed"; Person.Recent)
//	GET  /wraps                                      → WrapsOut
//	POST /wraps/forget              WrapForgetIn     → StateOut     ("forgotten"; Person.Recent)
//
// A POST must carry Content-Type application/json: a cross-site form
// post cannot (it is a "simple" request only with form or text types),
// so the browser's CORS preflight stands in front of every state change
// even if the host's session is a cookie. Still put the host's own CSRF
// defense in front of the mount.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/iodesystems/agentkit/trust"
)

// Handler serves the ceremony (the routes above), each request's person
// read by Config.Auth.
func (k *Keypart) Handler() http.Handler { return k.HandlerWith(k.cfg.Auth) }

// HandlerWith is Handler reading the person with auth instead: for an
// app that mounts the routes twice (two kinds of session), or tests.
func (k *Keypart) HandlerWith(auth func(*http.Request) (Person, error)) http.Handler {
	if auth == nil {
		auth = k.cfg.Auth
	}
	mux := http.NewServeMux()
	post(mux, auth, "/begin", k.Begin)
	post(mux, auth, "/keys/begin", k.BeginKeys)
	post(mux, auth, "/split", k.Split)
	post(mux, auth, "/unlock", k.Unlock)
	post(mux, auth, "/round", k.Round)
	post(mux, auth, "/passkeys/register/begin", k.RegisterBegin)
	post(mux, auth, "/passkeys/register/finish", k.RegisterFinish)
	post(mux, auth, "/passkeys/remove", k.RemovePasskey)
	post(mux, auth, "/wraps/forget", k.ForgetWrap)
	get(mux, auth, "/keys", func(ctx context.Context, _ Person) (KeysOut, error) { return k.ListKeys(ctx) })
	get(mux, auth, "/passkeys", k.ListPasskeys)
	get(mux, auth, "/wraps", k.ListWraps)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "keypart: no such route")
	})
	return mux
}

// post registers a POST route: auth, a strict JSON body, the method.
func post[In, Out any](mux *http.ServeMux, auth func(*http.Request) (Person, error), path string, f func(context.Context, Person, In) (Out, error)) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		who, ok := person(auth, w, r)
		if !ok {
			return
		}
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			writeErr(w, http.StatusUnsupportedMediaType, "invalid", "keypart: the body must be application/json")
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if err != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "invalid", "keypart: the body is over MaxBody")
			return
		}
		var in In
		if err := strictJSON(b, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid", "keypart: the body: "+err.Error())
			return
		}
		out, err := f(r.Context(), who, in)
		answer(w, out, err)
	})
}

// get registers a GET route: auth, the method.
func get[Out any](mux *http.ServeMux, auth func(*http.Request) (Person, error), path string, f func(context.Context, Person) (Out, error)) {
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		who, ok := person(auth, w, r)
		if !ok {
			return
		}
		out, err := f(r.Context(), who)
		answer(w, out, err)
	})
}

func person(auth func(*http.Request) (Person, error), w http.ResponseWriter, r *http.Request) (Person, bool) {
	who, err := auth(r)
	if err != nil || who.Sub == "" {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "keypart: no session")
		return Person{}, false
	}
	return who, true
}

func answer(w http.ResponseWriter, out any, err error) {
	if err != nil {
		status, code := ErrorCode(err)
		writeErr(w, status, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(ErrorOut{Error: msg, Code: code})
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
