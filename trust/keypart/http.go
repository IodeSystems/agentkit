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

import "net/http"

// Handler serves the ceremony (the routes above).
func (k *Keypart) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "keypart: unimplemented", http.StatusNotImplemented)
	})
}
