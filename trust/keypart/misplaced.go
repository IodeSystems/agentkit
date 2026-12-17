package keypart

// A part where it does not belong. trust already refuses a decision
// reason that looks like a secret (trust.LooksSecret: a trust-part-v1.
// text, a minisign secret key, a long mixed-case base64 run). keypart
// knows more than trust does: it holds the split keys' public packages,
// so it can tell WHICH part a pasted text or scalar is, and say so ("this
// is part 2 of key 1692B57AE5042D4A: it belongs on your device"). A
// person who pasted the wrong thing into the wrong box learns exactly
// what they did, and nothing was recorded or sent: every free-text field
// keypart takes (a reason, a narrowing's value, an override reason) goes
// through RefusePart before anything starts.

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/iodesystems/agentkit/trust"
)

// RefusePart checks free text s (field names it in the error) for a key
// part, and then for anything else that looks like a secret:
//
//   - a part's text (trust-part-v1.), or the standard or URL-safe base64
//     of a 32-byte scalar that is a part of one of keys: ErrPartMisplaced,
//     naming the part and the key when it can tell;
//   - anything else trust.LooksSecret refuses: trust.ErrReasonSecret.
//
// The text is never repeated in the error. A host app may run it on its
// own free-text fields too.
func RefusePart(field, s string, keys ...Public) error {
	if what := identifyPart(s, keys); what != "" {
		return fmt.Errorf("%w: %s: %s. Nothing was recorded or sent; remove it", ErrPartMisplaced, field, what)
	}
	if trust.LooksSecret(s) {
		return fmt.Errorf("%s: %w", field, trust.ErrReasonSecret)
	}
	return nil
}

// identifyPart says what part s holds ("" for none it can see).
func identifyPart(s string, keys []Public) string {
	if i := strings.Index(s, PartPrefix); i >= 0 {
		tok := s[i:]
		if j := strings.IndexFunc(tok, func(r rune) bool { return !(r == '.' || r == '-' || r == '_' || isAlnum(r)) }); j >= 0 {
			tok = tok[:j]
		}
		p, err := parsePartText(tok)
		if err != nil {
			return "this is a key part's text (" + PartPrefix + "...)"
		}
		defer p.Zero()
		return describe(p.n, minisignIDString(p.key))
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !(isAlnum(r) || strings.ContainsRune("+/=-_", r)) }) {
		if len(w) < 43 || len(w) > 44 {
			continue
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			b, err := enc.DecodeString(w)
			if err != nil || len(b) != 32 {
				continue
			}
			for _, k := range keys {
				if n := k.whichPart(b); n != 0 {
					clear(b)
					return describe(n, k.MinisignIDString())
				}
			}
			clear(b)
		}
	}
	return ""
}

func describe(n int, key string) string {
	switch n {
	case 1:
		return fmt.Sprintf("this is part 1 of key %s, the host's part: it is given to the host once, at the split", key)
	case 2:
		return fmt.Sprintf("this is part 2 of key %s, the device's part: it belongs on your device", key)
	default:
		return fmt.Sprintf("this is part %d of key %s, the backup: it belongs in your password manager", n, key)
	}
}

func isAlnum(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
}
