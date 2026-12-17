package keypart

// The errors keypart returns. Each Go method's error wraps one of these
// (or one of trust's, which pass through as trust made them), and the
// handler maps both to an HTTP status and a stable machine code
// (ErrorOut.Code): the code is the contract, the message is for a
// person and may change.

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalid: the request is malformed (400, "invalid").
	ErrInvalid = errors.New("keypart: malformed")
	// ErrPartMisplaced: a key part was given where it does not belong (a
	// reason, a narrowing, the host-part slot for part 2 or 3) (400,
	// "part_misplaced"). The message names which part when keypart can
	// tell, and never repeats the text. Nothing was recorded.
	ErrPartMisplaced = errors.New("keypart: a key part, given where it does not belong")
	// ErrUnauthorized: the passkey check failed, or the ceremony has not
	// had its tap yet (401, "unauthorized"). The ceremony has ended.
	ErrUnauthorized = errors.New("keypart: the passkey check failed")
	// ErrForbidden: this person may not do this (403, "forbidden"): not
	// the ceremony's person, not the owner for an owner's call, not
	// allowed to add a passkey.
	ErrForbidden = errors.New("keypart: refused")
	// ErrNotFound: no such key, passkey or wrap (404, "not_found").
	ErrNotFound = errors.New("keypart: not found")
	// ErrConflict: the state does not allow it (409, "conflict"): a key
	// split already, a split not tested yet, a passkey name taken.
	ErrConflict = errors.New("keypart: conflicting state")
	// ErrNoCeremony: no such ceremony in progress: it expired, ended on a
	// failure, finished, or never was (410, "no_ceremony"). Start again
	// from Begin.
	ErrNoCeremony = errors.New("keypart: no such ceremony in progress (expired or ended: start again)")
	// ErrBusy: too many ceremonies in progress (429, "busy").
	ErrBusy = errors.New("keypart: too many ceremonies in progress: wait a few minutes")
	// ErrNotAttached: New's result has no Authority yet (Attach) (503,
	// "not_attached").
	ErrNotAttached = errors.New("keypart: no trust.Authority attached yet (Keypart.Attach)")
	// ErrSecret is MarshalJSON's and MarshalText's answer for a Part or
	// HostPart: a part is never encoded by accident. Export a part with
	// WritePart; store a host part through a KeyStore.
	ErrSecret = errors.New("keypart: a key part is not encoded: WritePart exports one, a KeyStore stores the host part")
)

// errUnimplemented marks an API stub (C0) that a later step fills in.
var errUnimplemented = errors.New("keypart: unimplemented")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}
