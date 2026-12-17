package keypart

// The caller's reference (Ref on every Begin): an opaque string the host
// app names its OWN pending record with (a log change the device
// proposed, an order, a ticket), carried from Begin to Config.Approve
// and bound into the tap's challenge, so one tap proves both the
// signature and which of the host's records it was for. keypart never
// interprets it.
//
// It is PUBLIC: it is shown, lands in BeginOut, in Approval and in the
// host's records, and is not checked by LooksSecret/RefusePart (a hash
// is the expected content, which that check would refuse). Never put a
// secret in it.

import (
	"unicode"
	"unicode/utf8"
)

// MaxRef is the longest Ref, in bytes.
const MaxRef = 256

// checkRef refuses a Ref over MaxRef bytes, not UTF-8, or with a control
// character (it is shown to a person and written to logs).
func checkRef(ref string) error {
	if len(ref) > MaxRef {
		return invalid("ref: at most %d bytes, not %d", MaxRef, len(ref))
	}
	if !utf8.ValidString(ref) {
		return invalid("ref: not UTF-8")
	}
	for _, r := range ref {
		if unicode.IsControl(r) {
			return invalid("ref: a control character (U+%04X)", r)
		}
	}
	return nil
}
