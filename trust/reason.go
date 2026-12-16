package trust

// A decision's reason goes OUT: to the requester word for word (View,
// the claim's *Denied, the CLI's output), and to the Audit. A person
// filling a part of a split key or a minisign secret key into the wrong
// box (the reason box sits beside the part's) would otherwise send it
// with the decision. So a decision reason that LOOKS like a key is
// refused before anything is recorded, with an error that says why and
// does not repeat the text (iodesystems/trust's checkReason; its page's
// looksSecret runs the same test before anything is sent).
//
// The test is a heuristic, and errs toward refusing: a reason holding a
// long mixed-case token (a JWT, a base64 blob pasted as an example) is
// refused too. The error says so, and the fix is to rephrase. A hash in
// hex and a key ID pass: they are one case.
//
// Scope: decision reasons only (Decide, Signed, Draft, ApproveSigned, the
// agent's decide/signed/approve_signed methods), as iodesystems/trust
// checks only its decisions. An ask's reason goes the other way: from the
// requester to the approver, the owner of the keys, who reads it in
// trust's own page; it does not leave, so it is not checked. Revoke and Withdraw
// carry no reason. Override.Reason (rotation) goes to the Audit only, and
// is the owner's own break-glass text: not checked either.

import (
	"fmt"
	"strings"
)

// ErrReasonSecret is the refusal of a decision reason that looks like a
// key or a part of one (LooksSecret). It is ErrInvalid too. Nothing was
// recorded; the text is not repeated in the error.
var ErrReasonSecret = fmt.Errorf("%w: reason: this looks like a key or a part of one (a trust-part-v1. text, a minisign secret key, or a long mixed-case base64 run), and a reason goes to the requester word for word, so nothing was recorded. Put parts and keys in their own field; if it is not a secret, rephrase it without the long token", ErrInvalid)

// LooksSecret reports whether s holds what a secret looks like, never a
// sentence: a split key's part ("trust-part-v1."), a minisign secret key
// file's comment ("minisign secret key", "minisign encrypted secret
// key"), or a run of 40 or more base64 characters (URL-safe included)
// mixing upper and lower case. A hex hash or a key ID is one case and
// passes. The same rules as iodesystems/trust's looksSecret and its page's
// (web/request.mjs); testdata/looks-secret-vectors.json is the shared
// set: keep them in step.
func LooksSecret(s string) bool {
	if strings.Contains(s, "trust-part-v1.") || strings.Contains(s, "minisign encrypted secret key") || strings.Contains(s, "minisign secret key") {
		return true
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !base64ish(r) }) {
		if len(w) >= 40 && strings.ContainsAny(w, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(w, "abcdefghijklmnopqrstuvwxyz") {
			return true
		}
	}
	return false
}

func base64ish(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=' || r == '-' || r == '_'
}

// CheckDecisionReason is CheckReason, and then refuses a reason that
// LooksSecret: ErrReasonSecret. Every decision path runs it before
// anything is recorded (and the agent's methods before a TOTP code is
// spent).
func CheckDecisionReason(s string) (string, error) {
	s, err := CheckReason(s)
	if err != nil {
		return "", err
	}
	if LooksSecret(s) {
		return "", ErrReasonSecret
	}
	return s, nil
}
