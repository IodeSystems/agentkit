package trust

// What a person reads must be what runs. Everything a requester writes
// and an approver reads (a run's script and args, a reason, a context, a
// token's name, a sign ask's file, version and comment) passes through
// one character rule here, at the ask, and one escape when a terminal
// prints it (EscapeText, EscapeLine: cmd/trust prints every such field
// through them).
//
// The rule: no C0 or C1 control (CR and ESC included: "\r\x1b[2K" erased
// the line before it, so `touch X #` above "# greet the caller" was gone
// from the screen and still ran) but newline and tab where the field is
// text, no Unicode format character (category Cf: the bidi controls,
// which reorder what is shown, and the zero-width ones, which hide a
// difference between two strings that look the same), and no line or
// paragraph separator. Real scripts need newlines and tabs; a CR is a
// file saved with CRLF line endings, which bash runs as "$'\r': command
// not found" anyway, so refusing it costs nothing a script had.
//
// Refusing at the ask is the guarantee; the escape is the second line: a
// request stored before this rule, or a grant another trust signed, still
// prints as text a person can read, never as terminal commands.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// hiddenRune reports whether c is a character that changes or hides what
// a terminal or page shows: a control (C0, DEL, C1), a format character
// (Cf: bidi controls, zero-width space and joiners, the BOM, the soft
// hyphen) or a line or paragraph separator.
func hiddenRune(c rune) bool {
	return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == '\u2028' || c == '\u2029'
}

// oddSpace reports whether c is a space that is not ASCII's but looks
// like it.
func oddSpace(c rune) bool {
	return c == '\u00a0' || c == '\u3000' || c == '\u2007' || c == '\u202f'
}

// CheckText reports whether s is text a requester may show an approver,
// as a run's script and args are: valid UTF-8 with no hidden character
// (no control but newline and tab, no Unicode format character, no line
// or paragraph separator). Its error is plain (CheckRunFields' are);
// the Authority wraps ErrInvalid around it.
func CheckText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("not valid UTF-8")
	}
	for i, c := range s {
		if c == '\n' || c == '\t' {
			continue
		}
		if hiddenRune(c) {
			if c == '\r' {
				return fmt.Errorf("a carriage return (CR, U+000D) at byte %d: convert CRLF line endings to LF", i)
			}
			return fmt.Errorf("%s at byte %d: no control or format characters but newline and tab (they hide text from the person who approves)", runeName(c), i)
		}
	}
	return nil
}

func runeName(c rune) string { return fmt.Sprintf("U+%04X", c) }

// EscapeText is s as a terminal may print it, newlines and tabs kept:
// every hidden character, non-ASCII space and invalid byte is written as
// ‹U+XXXX› (‹0xNN› for a byte that is not UTF-8), so a CR or an escape
// sequence is shown, never obeyed.
func EscapeText(s string) string { return escape(s, true) }

// EscapeLine is EscapeText for a one-line field: newlines and tabs are
// escaped too, so a field can never start a line of its own.
func EscapeLine(s string) string { return escape(s, false) }

func escape(s string, newlines bool) string {
	clean := true
	for _, c := range s {
		if c == utf8.RuneError || hiddenRune(c) || oddSpace(c) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == utf8.RuneError && n <= 1:
			fmt.Fprintf(&b, "‹0x%02X›", s[i])
		case newlines && (c == '\n' || c == '\t'):
			b.WriteRune(c)
		case hiddenRune(c) || oddSpace(c):
			fmt.Fprintf(&b, "‹%s›", runeName(c))
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}
