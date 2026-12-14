package trust

// CanonicalJSON: one byte string per JSON value, so a proposal's args
// (proposal.go) can be named by a hash that the requester, trust, the
// person's page and the consumer all compute alike, from bytes each of
// them parsed for itself.
//
// The form is RFC 8785 (JCS), with refusals where JCS would round or
// guess:
//
//   - Input: RFC 8259 JSON text, valid UTF-8 throughout (an invalid byte
//     anywhere is refused, never replaced by U+FFFD as encoding/json
//     does), one value, optional JSON whitespace around it, at most
//     maxCanonDepth arrays and objects deep.
//   - Objects: members sorted by their names' UTF-16 code units (JCS
//     §3.2.3), compared as unsigned 16-bit integers, so a name above
//     U+FFFF (a surrogate pair) sorts by its high surrogate, as JCS says.
//     A name that occurs twice (after unescaping: "a" and "a" are
//     one name) is refused: which of the two a consumer's parser keeps is
//     not something a person can see.
//   - Strings: re-encoded minimally (JCS §3.2.2.2): `"` and `\` escaped
//     as \" and \\, U+0008 U+0009 U+000A U+000C U+000D as \b \t \n \f \r,
//     every other control below U+0020 as \u00xx (lower-case hex), and
//     everything else, U+007F, U+2028 and non-ASCII included, as its own
//     UTF-8 bytes. \/ and \uXXXX escapes of ordinary characters in the
//     input are decoded. A lone surrogate escape (\ud800 not followed by
//     a low surrogate, or a low one alone) is refused: it is not a
//     character, and parsers disagree on what it becomes.
//   - Numbers: serialized as ECMAScript's Number.prototype.toString of
//     the nearest IEEE 754 double (JCS §3.2.2.3: shortest round-trip
//     digits; plain notation for 1e-6 <= |x| < 1e21, else d.ddde±n),
//     and REFUSED when that output's decimal value is not exactly the
//     input's: 1.0, 1e2, 0.10 and -0 are accepted (as 1, 100, 0.1, 0),
//     but 12345678901234567890 (JCS would print 12345678901234567000),
//     0.10000000000000001 (0.1), 1e400 (no double) and 1e-400 (0) are
//     refused. So the number a person reads is the number the consumer
//     receives, with no silent rounding between them.
//   - Literals true, false, null as themselves; no whitespace anywhere.
//
// testdata/canonical-json-vectors.json holds vectors (input, canonical
// bytes and their SHA-256, or a refusal) for other implementations
// (iodesystems/trust's) to check theirs against.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNotCanonicalJSON wraps every CanonicalJSON refusal.
var ErrNotCanonicalJSON = errors.New("trust: not JSON that has one canonical form")

// maxCanonDepth bounds nesting: the parser is recursive.
const maxCanonDepth = 64

// CanonicalJSON is b's canonical form (above), or a refusal wrapping
// ErrNotCanonicalJSON that says why and at which byte.
func CanonicalJSON(b []byte) ([]byte, error) {
	if !utf8.Valid(b) {
		i := 0
		for i < len(b) {
			r, n := utf8.DecodeRune(b[i:])
			if r == utf8.RuneError && n <= 1 {
				break
			}
			i += n
		}
		return nil, fmt.Errorf("%w: invalid UTF-8 at byte %d", ErrNotCanonicalJSON, i)
	}
	p := &canonParser{in: b}
	p.ws()
	var out []byte
	out, err := p.value(out, 0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.in) {
		return nil, p.fail("data after the value")
	}
	return out, nil
}

type canonParser struct {
	in []byte
	i  int
}

func (p *canonParser) fail(why string) error {
	return fmt.Errorf("%w: %s at byte %d", ErrNotCanonicalJSON, why, p.i)
}

func (p *canonParser) ws() {
	for p.i < len(p.in) {
		switch p.in[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *canonParser) value(out []byte, depth int) ([]byte, error) {
	if p.i >= len(p.in) {
		return nil, p.fail("a value was expected")
	}
	switch c := p.in[p.i]; {
	case c == '{':
		return p.object(out, depth+1)
	case c == '[':
		return p.array(out, depth+1)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return appendCanonString(out, s), nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number(out)
	}
	for _, lit := range []string{"true", "false", "null"} {
		if strings.HasPrefix(string(p.in[p.i:]), lit) {
			p.i += len(lit)
			return append(out, lit...), nil
		}
	}
	return nil, p.fail("not a JSON value")
}

func (p *canonParser) object(out []byte, depth int) ([]byte, error) {
	if depth > maxCanonDepth {
		return nil, p.fail(fmt.Sprintf("nested deeper than %d", maxCanonDepth))
	}
	p.i++ // {
	type member struct {
		name  string
		key   []uint16
		value []byte
	}
	var ms []member
	seen := map[string]bool{}
	p.ws()
	if p.i < len(p.in) && p.in[p.i] == '}' {
		p.i++
		return append(out, "{}"...), nil
	}
	for {
		p.ws()
		if p.i >= len(p.in) || p.in[p.i] != '"' {
			return nil, p.fail("an object member's name was expected")
		}
		at := p.i
		name, err := p.str()
		if err != nil {
			return nil, err
		}
		if seen[name] {
			p.i = at
			return nil, p.fail(fmt.Sprintf("the name %q occurs twice in one object", name))
		}
		seen[name] = true
		p.ws()
		if p.i >= len(p.in) || p.in[p.i] != ':' {
			return nil, p.fail("':' was expected")
		}
		p.i++
		p.ws()
		v, err := p.value(nil, depth)
		if err != nil {
			return nil, err
		}
		ms = append(ms, member{name: name, key: utf16.Encode([]rune(name)), value: v})
		p.ws()
		if p.i >= len(p.in) {
			return nil, p.fail("the object is not closed")
		}
		if p.in[p.i] == ',' {
			p.i++
			continue
		}
		if p.in[p.i] == '}' {
			p.i++
			break
		}
		return nil, p.fail("',' or '}' was expected")
	}
	slices.SortFunc(ms, func(a, b member) int { return slices.Compare(a.key, b.key) })
	out = append(out, '{')
	for i, m := range ms {
		if i > 0 {
			out = append(out, ',')
		}
		out = appendCanonString(out, m.name)
		out = append(out, ':')
		out = append(out, m.value...)
	}
	return append(out, '}'), nil
}

func (p *canonParser) array(out []byte, depth int) ([]byte, error) {
	if depth > maxCanonDepth {
		return nil, p.fail(fmt.Sprintf("nested deeper than %d", maxCanonDepth))
	}
	p.i++ // [
	out = append(out, '[')
	p.ws()
	if p.i < len(p.in) && p.in[p.i] == ']' {
		p.i++
		return append(out, ']'), nil
	}
	for n := 0; ; n++ {
		if n > 0 {
			out = append(out, ',')
		}
		p.ws()
		var err error
		if out, err = p.value(out, depth); err != nil {
			return nil, err
		}
		p.ws()
		if p.i >= len(p.in) {
			return nil, p.fail("the array is not closed")
		}
		if p.in[p.i] == ',' {
			p.i++
			continue
		}
		if p.in[p.i] == ']' {
			p.i++
			return append(out, ']'), nil
		}
		return nil, p.fail("',' or ']' was expected")
	}
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[:4]), 16, 16)
	return rune(v), err == nil
}

// str parses a string at p.i (the opening quote) and returns its value.
func (p *canonParser) str() (string, error) {
	p.i++ // "
	var b strings.Builder
	for {
		if p.i >= len(p.in) {
			return "", p.fail("the string is not closed")
		}
		c := p.in[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c < 0x20:
			return "", p.fail("a raw control character in a string")
		case c != '\\':
			_, n := utf8.DecodeRune(p.in[p.i:])
			b.Write(p.in[p.i : p.i+n])
			p.i += n
			continue
		}
		if p.i+1 >= len(p.in) {
			return "", p.fail("an escape is cut off")
		}
		e := p.in[p.i+1]
		simple := map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}
		if r, ok := simple[e]; ok {
			b.WriteByte(r)
			p.i += 2
			continue
		}
		if e != 'u' {
			return "", p.fail(fmt.Sprintf("the escape \\%c", e))
		}
		r, ok := hex4(p.in[p.i+2:])
		if !ok {
			return "", p.fail("a \\u escape needs four hex digits")
		}
		p.i += 6
		switch {
		case utf16.IsSurrogate(r) && r < 0xdc00: // high: a low must follow
			lo, ok := rune(0), false
			if p.i+1 < len(p.in) && p.in[p.i] == '\\' && p.in[p.i+1] == 'u' {
				lo, ok = hex4(p.in[p.i+2:])
			}
			if !ok || lo < 0xdc00 || lo > 0xdfff {
				p.i -= 6
				return "", p.fail("a lone surrogate escape (a high surrogate with no low one after it)")
			}
			p.i += 6
			b.WriteRune(utf16.DecodeRune(r, lo))
		case utf16.IsSurrogate(r):
			p.i -= 6
			return "", p.fail("a lone surrogate escape (a low surrogate with no high one before it)")
		default:
			b.WriteRune(r)
		}
	}
}

// appendCanonString is s as JCS writes a string.
func appendCanonString(out []byte, s string) []byte {
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			out = append(out, `\"`...)
		case '\\':
			out = append(out, `\\`...)
		case '\b':
			out = append(out, `\b`...)
		case '\t':
			out = append(out, `\t`...)
		case '\n':
			out = append(out, `\n`...)
		case '\f':
			out = append(out, `\f`...)
		case '\r':
			out = append(out, `\r`...)
		default:
			if c < 0x20 {
				out = append(out, fmt.Sprintf(`\u%04x`, c)...)
			} else {
				out = append(out, c)
			}
		}
	}
	return append(out, '"')
}

// number parses an RFC 8259 number at p.i and appends its JCS form, or
// refuses one JCS would round (above).
func (p *canonParser) number(out []byte) ([]byte, error) {
	start := p.i
	digits := func() int {
		n := 0
		for p.i < len(p.in) && p.in[p.i] >= '0' && p.in[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.in[p.i] == '-' {
		p.i++
	}
	intStart := p.i
	if digits() == 0 {
		return nil, p.fail("a number needs a digit")
	}
	if p.in[intStart] == '0' && p.i-intStart > 1 {
		p.i = intStart
		return nil, p.fail("a number with a leading zero")
	}
	if p.i < len(p.in) && p.in[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return nil, p.fail("a fraction needs a digit")
		}
	}
	if p.i < len(p.in) && (p.in[p.i] == 'e' || p.in[p.i] == 'E') {
		p.i++
		if p.i < len(p.in) && (p.in[p.i] == '+' || p.in[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, p.fail("an exponent needs a digit")
		}
	}
	lit := string(p.in[start:p.i])
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		p.i = start
		return nil, p.fail(fmt.Sprintf("the number %s is outside a double's range", lit))
	}
	s := jcsNumber(f)
	in, ok1 := decimalOf(lit)
	got, ok2 := decimalOf(s)
	if !ok1 || !ok2 || in != got {
		p.i = start
		return nil, p.fail(fmt.Sprintf("the number %s is not exactly a double (it would be %s): send it as a string", lit, s))
	}
	return append(out, s...), nil
}

// jcsNumber is ECMAScript's Number.prototype.toString(f) for a finite f.
func jcsNumber(f float64) string {
	if f == 0 {
		return "0" // -0 too
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX, shortest round trip
	mant, exp, _ := strings.Cut(e, "e")
	ds := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	k, n := len(ds), x+1 // value = 0.ds × 10^n
	switch {
	case k <= n && n <= 21:
		return sign + ds + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + ds[:n] + "." + ds[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + ds
	}
	es := "+"
	if n-1 < 0 {
		es = "-"
	}
	ab := n - 1
	if ab < 0 {
		ab = -ab
	}
	if k == 1 {
		return sign + ds + "e" + es + strconv.Itoa(ab)
	}
	return sign + ds[:1] + "." + ds[1:] + "e" + es + strconv.Itoa(ab)
}

// decimal is a number's exact value: sign, significant digits (no
// leading or trailing zero), and the power of ten of the last digit.
// Zero is {digits: ""}, whatever its sign.
type decimal struct {
	neg    bool
	digits string
	exp    int
}

// decimalOf is a JSON or JCS number literal's exact decimal value.
func decimalOf(lit string) (decimal, bool) {
	var d decimal
	if strings.HasPrefix(lit, "-") {
		d.neg, lit = true, lit[1:]
	}
	mant, expPart, hasExp := strings.Cut(strings.ToLower(lit), "e")
	exp := 0
	if hasExp {
		v, err := strconv.Atoi(strings.TrimPrefix(expPart, "+"))
		if err != nil || v > 1_000_000 || v < -1_000_000 {
			return d, false
		}
		exp = v
	}
	ip, fp, _ := strings.Cut(mant, ".")
	ds := ip + fp
	exp -= len(fp)
	ds = strings.TrimLeft(ds, "0")
	for strings.HasSuffix(ds, "0") {
		ds = ds[:len(ds)-1]
		exp++
	}
	if ds == "" {
		return decimal{}, true
	}
	d.digits, d.exp = ds, exp
	return d, true
}
