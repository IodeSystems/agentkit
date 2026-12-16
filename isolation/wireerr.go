package isolation

// Errors across the link: what an error frame's data carries so a remote
// caller can test an error the way an in-process one can.
//
// The contract is errors.Is and errors.As, remote the same as in-process.
// A typed error crosses as its kind and its fields, and is rebuilt on the
// far side as the same type, so errors.As(err, &*ProfileUnmetError) gets
// the Dimension, Item and Missing a caller acts on, not a sentence to
// parse. Before this, a type the codec did not list crossed as the bare
// sentinel it matched (a *ProfileRefusedError as ErrDenied, its records
// lost), and one it listed but whose fields did not round-trip through JSON
// was worse: an *UnavailableError with an Err (Command's disk floor: an
// *AtCapacityError) failed to decode at all, since JSON cannot fill an
// `error` field, and arrived as plain text matching nothing.
//
// So a type's Err (its cause) never rides inside its fields: it is encoded
// on its own, recursively, as Cause, and set back after decoding. A cause
// that is itself typed comes back typed; one that is a sentinel (or wraps
// one) comes back matching it; anything else keeps its text only. Depth is
// bounded (maxErrDepth): a cycle of wrappers must not loop the encoder.
//
// The typed error need not be the outermost: fmt.Errorf("acquire: %w",
// &ProfileUnmetError{...}) is found by walking Unwrap (both forms), and
// decoded as a wrapper that keeps the full text and unwraps to the rebuilt
// type (Wrapped). Sentinels the whole error matches beyond what the typed
// one does (a wrapper's own %w of ErrBusy) ride as Also, so errors.Is sees
// them too.
//
// Typed errors are decoded only from a host peer (ServeHost, RemoteHost:
// peerConfig.hostErrs). A box agent's link decodes sentinels only
// (decodeSentinelErr): the box writes its own frames, so on a box link an
// error's text, and any typed fields it sent, are box-authored.
//
// The one thing that does not cross is identity: a remote error is a new
// value, so err == ErrDenied fails where errors.Is(err, ErrDenied) holds.
// The package's own doc says to use errors.Is; this keeps that honest.

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/iodesystems/agentkit/mcpmgr"
)

type rpcErrorDetail struct {
	// Kind is the typed error's kind (wireTypes), else the first sentinel
	// the error matches (errKinds).
	Kind   string          `json:"kind,omitempty"`
	Fields json.RawMessage `json:"fields,omitempty"`
	// Cause is the typed error's Err, encoded the same way.
	Cause *rpcError `json:"cause,omitempty"`
	// Also is every other sentinel the whole error matches that Kind's
	// error does not.
	Also []string `json:"also,omitempty"`
	// Wrapped: the typed error sits under wrappers whose text is the
	// frame's Message.
	Wrapped bool `json:"wrapped,omitempty"`
}

// maxErrDepth bounds the Unwrap walk and the Cause chain.
const maxErrDepth = 8

// The sentinels that cross the link, by name.
var errKinds = []struct {
	kind string
	err  error
}{
	// gone before not_found: an ErrGone is also ErrNotFound, and the
	// narrower name is the one that says what happened (decodeErr gives
	// it back matching both).
	{"gone", ErrGone},
	{"not_found", ErrNotFound}, {"not_implemented", ErrNotImplemented}, {"closed", ErrClosed},
	{"denied", ErrDenied}, {"busy", ErrBusy}, {"cgroup_unused", ErrCgroupUnused},
	{"dirty", ErrDirty},
	{"tree_limit", ErrTreeLimit},
	// A fleet member refusing an Acquire mid-drain or mid-handover: the
	// fleet tries another member on it, so it must survive a wrapper.
	{"draining", ErrDraining},
	// The typed errors' own sentinels, for when they are wrapped in
	// something untyped (a wrapper's %w of ErrUnavailable).
	{"unavailable_any", ErrUnavailable}, {"at_capacity_any", ErrAtCapacity},
	{"bootstrap_any", ErrBootstrap}, {"host_unavailable_any", mcpmgr.ErrHostUnavailable},
	{"frame_limit", ErrFrameLimit}, {"identity_namespace", ErrIdentityNamespace},
	// A Spec.Profile naming a profile or revision the far host lacks (an
	// older release): a *ProfileRefError's cause.
	{"unknown_profile", ErrUnknownProfile}, {"unknown_profile_revision", ErrUnknownProfileRevision},
}

// wireType is one typed error the link carries. enc is the error's fields
// (a copy, its cause cleared) and its cause when err IS this type (not
// merely wraps it); dec rebuilds it. is is the sentinel the type matches,
// used when its fields do not decode (a far end of another build).
type wireType struct {
	kind string
	is   error
	enc  func(err error) (fields any, cause error, ok bool)
	dec  func(raw json.RawMessage, cause error) (error, bool)
}

// typedErr is the wireType of *T; cause, when set, names T's Err field.
func typedErr[T any, P interface {
	*T
	error
}](kind string, is error, cause func(P) *error) wireType {
	return wireType{kind: kind, is: is,
		enc: func(err error) (any, error, bool) {
			p, ok := err.(P)
			if !ok || p == nil {
				return nil, nil, false
			}
			v := *p
			vp := P(&v)
			var c error
			if cause != nil {
				c, *cause(vp) = *cause(vp), nil
			}
			return vp, c, true
		},
		dec: func(raw json.RawMessage, c error) (error, bool) {
			vp := P(new(T))
			if json.Unmarshal(raw, vp) != nil {
				return nil, false
			}
			if cause != nil {
				*cause(vp) = c
			}
			return vp, true
		}}
}

// wireTypes is every typed error a Host (or a box's scope) returns that a
// caller is documented to errors.As for.
var wireTypes = []wireType{
	typedErr[AtCapacityError]("at_capacity", ErrAtCapacity, nil),
	typedErr[UnavailableError]("unavailable", ErrUnavailable, func(e *UnavailableError) *error { return &e.Err }),
	typedErr[UnmetError]("unmet", ErrUnavailable, nil),
	typedErr[ConflictError]("conflict", nil, nil),
	typedErr[BootstrapError]("bootstrap", ErrBootstrap, nil),
	typedErr[ProfileUnmetError]("profile_unmet", ErrUnavailable, func(e *ProfileUnmetError) *error { return &e.Err }),
	typedErr[ProfileRefusedError]("profile_refused", ErrDenied, nil),
	typedErr[ProfileFloorError]("profile_floor", ErrDenied, nil),
	typedErr[ProfileRefError]("profile_ref", nil, func(e *ProfileRefError) *error { return &e.Err }),
	typedErr[RefusedChangesError]("refused_changes", ErrDenied, nil),
	typedErr[HostPolicyError]("host_policy", ErrDenied, func(e *HostPolicyError) *error { return &e.Err }),
	typedErr[GPUBusyError]("gpu_busy", ErrBusy, nil),
	// An Authorizer's refine-and-resubmit (approvaldenied.go): found
	// under the implementor's own type (trustisolation's
	// GrantDeniedError unwraps to it) by the Unwrap walk.
	typedErr[ApprovalDeniedError]("approval_denied", ErrDenied, func(e *ApprovalDeniedError) *error { return &e.Err }),
	typedErr[mcpmgr.HostUnavailableError]("host_unavailable", mcpmgr.ErrHostUnavailable, func(e *mcpmgr.HostUnavailableError) *error { return &e.Err }),
}

// findTyped is the outermost error in err's tree that is a wireType, as
// errors.As walks it (depth first, Unwrap() error and Unwrap() []error).
func findTyped(err error, depth int) (t wireType, at error, fields any, cause error, ok bool) {
	if err == nil || depth > maxErrDepth {
		return
	}
	for _, w := range wireTypes {
		if f, c, hit := w.enc(err); hit {
			return w, err, f, c, true
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return findTyped(u.Unwrap(), depth+1)
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if t, at, fields, cause, ok = findTyped(e, depth+1); ok {
				return
			}
		}
	}
	return
}

func encodeErr(err error) *rpcError { return encodeErrAt(err, 0) }

func encodeErrAt(err error, depth int) *rpcError {
	e := &rpcError{Code: -32000, Message: err.Error(), Data: &rpcErrorDetail{}}
	t, at, fields, cause, ok := findTyped(err, 0)
	if ok {
		e.Data.Kind = t.kind
		e.Data.Fields, _ = json.Marshal(fields)
		e.Data.Wrapped = at != err
		if cause != nil && depth < maxErrDepth {
			e.Data.Cause = encodeErrAt(cause, depth+1)
		}
	}
	for _, k := range errKinds {
		if !errors.Is(err, k.err) || (ok && errors.Is(at, k.err)) {
			continue
		}
		if e.Data.Kind == "" {
			e.Data.Kind = k.kind
		} else {
			e.Data.Also = append(e.Data.Also, k.kind)
		}
	}
	return e
}

// remoteErr is an error from the far end: its message, and what it matched
// there (a sentinel, a rebuilt typed error).
type remoteErr struct {
	msg  string
	errs []error
}

func (e *remoteErr) Error() string   { return e.msg }
func (e *remoteErr) Unwrap() []error { return e.errs }

// sentinelOf is the error a sentinel kind decodes to: gone is goneError,
// which matches ErrGone and ErrNotFound both.
func sentinelOf(kind string) error {
	if kind == "gone" {
		return goneError{}
	}
	for _, k := range errKinds {
		if k.kind == kind {
			return k.err
		}
	}
	return nil
}

func decodeErr(e *rpcError) error { return decodeErrAt(e, 0) }

// decodeSentinelErr is an error frame from a link whose far end is not a
// host peer (a box agent): its text, matching the sentinels it names (a
// typed kind as the one sentinel its type matches), never a rebuilt typed
// error, but a *ConflictError (the box's own file changed under an Edit).
// The frame is box-authored: its fields and text are what a
// process in the box chose to write.
func decodeSentinelErr(e *rpcError) error {
	if e.Data == nil {
		return errors.New(e.Message)
	}
	if e.Data.Kind == "conflict" && len(e.Data.Also) == 0 {
		// A box's own fs conflict (Edit's expected sha): about the box's
		// own file, no host decision, and what a caller retries on.
		return decodeErrAt(e, maxErrDepth)
	}
	var errs []error
	kinds := append([]string{e.Data.Kind}, e.Data.Also...)
	for _, k := range kinds {
		s := sentinelOf(k)
		if s == nil {
			for _, w := range wireTypes {
				if w.kind == k {
					s = w.is
				}
			}
		}
		if s != nil && !slices.Contains(errs, s) {
			errs = append(errs, s)
		}
	}
	if len(errs) == 0 {
		return errors.New(e.Message)
	}
	return &remoteErr{msg: e.Message, errs: errs}
}

func decodeErrAt(e *rpcError, depth int) error {
	if e.Data == nil {
		return errors.New(e.Message)
	}
	var errs []error
	var typed error
	for _, w := range wireTypes {
		if w.kind != e.Data.Kind {
			continue
		}
		var cause error
		if e.Data.Cause != nil && depth < maxErrDepth {
			cause = decodeErrAt(e.Data.Cause, depth+1)
		}
		if v, ok := w.dec(e.Data.Fields, cause); ok {
			typed = v
			errs = append(errs, v)
		} else if w.is != nil {
			errs = append(errs, w.is)
		}
		break
	}
	if typed == nil {
		if s := sentinelOf(e.Data.Kind); s != nil {
			errs = append(errs, s)
		}
	}
	for _, k := range e.Data.Also {
		if s := sentinelOf(k); s != nil {
			errs = append(errs, s)
		}
	}
	switch {
	case typed != nil && !e.Data.Wrapped && len(errs) == 1:
		// The typed error was the whole error: give it back as itself, so
		// a type switch works too.
		return typed
	case len(errs) == 0:
		return errors.New(e.Message)
	}
	return &remoteErr{msg: e.Message, errs: errs}
}
