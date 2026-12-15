package isolation

// A denial a caller can act on, across a host link.
//
// An Authorizer that asks a person (trustisolation's grant layer is the
// first) can come back with more than "no": "refine it and ask again", and
// the id of the request to name when it does. In process that rode on
// Decision.Err as the implementor's own type (*trustisolation.
// GrantDeniedError), which this package cannot name (trustisolation
// imports isolation), so the wire codec could not carry it and a
// RemoteHost caller got the ErrDenied sentence only, with nothing to
// resubmit by.
//
// The seam is a type here that any Authorizer's denial wraps or is:
// *ApprovalDeniedError, the fields a caller acts on (the op, the box, the
// request id, Resubmit and the approver's reason). It is a wire type
// (wireerr.go), so errors.As finds it on the far side of a host link the
// same as in process, wherever it sits in the chain: trustisolation's
// GrantDeniedError embeds one and unwraps to it, so the codec's Unwrap
// walk reaches it with no registration hook and no import of the
// implementor. The implementor's extra fields (what trust saw as asked)
// stay in the process, and its cause (the *trust.Denied) crosses as text.
// Like every typed error, it is decoded only from a host peer: a box
// agent's frame naming it is ErrDenied and its text, never the fields.
//
// The answer goes back the same way: Resubmitting(ctx, Request) marks a
// call as refining that request, RemoteHost sends it as the call's
// resubmit_of, and ServeHost puts it back on the served call's ctx, where
// the Authorizer reads it (ResubmitOf). The id is a CLAIM of the caller's,
// not a capability: the Authorizer checks it names a denial of its own,
// for this box and this caller (trustisolation does, and trust checks the
// request is the host's own and was denied for refining).

import (
	"context"
	"fmt"
)

// ApprovalDeniedError is an Authorizer's denial of a call that a person
// (or a policy) can be asked again about: Resubmit says to refine the call
// (Reason says how) and make it again under Resubmitting(ctx, Request).
// The host's refusal wraps it beside ErrDenied; it crosses a host link
// with its fields (Err as text).
type ApprovalDeniedError struct {
	Op string `json:"op,omitempty"`
	// Box is the box the call named.
	Box string `json:"box,omitempty"`
	// Request is the approver's id for the denied ask.
	Request  string `json:"request,omitempty"`
	Resubmit bool   `json:"resubmit,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Err is the approver's own cause.
	Err error `json:"-"`
}

func (e *ApprovalDeniedError) Error() string {
	what := "denied"
	if e.Resubmit {
		what = "refine and resubmit (request " + e.Request + ")"
	}
	s := fmt.Sprintf("isolation: %s on box %s: %s", e.Op, e.Box, what)
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

func (e *ApprovalDeniedError) Unwrap() error { return e.Err }

// resubmitKey carries the id of a denied request a call refines.
type resubmitKey struct{}

// Resubmitting is ctx for a call that refines the denied request id (an
// *ApprovalDeniedError's Request, denied with Resubmit). In process the
// Authorizer reads it from the call's ctx; over a RemoteHost it is sent
// with the call and set again on the served ctx.
func Resubmitting(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, resubmitKey{}, id)
}

// ResubmitOf is the request id ctx's call refines (Resubmitting), or "".
func ResubmitOf(ctx context.Context) string {
	id, _ := ctx.Value(resubmitKey{}).(string)
	return id
}
