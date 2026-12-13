package secretmask

// The algorithm's rules, pinned so a change to any of them is a decision:
// which forms are caught, the union of overlaps, the carry-over across
// writes, and the limits the docs name.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// gen is a fresh value per call: never a real secret in a test.
func gen(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "gen-" + hex.EncodeToString(b) // 28 bytes: 28 % 3 != 0
}

func maskAll(values []string, s string) string { return New(values).String(s) }

func TestEveryFormOfASecretTheDocsNameIsMasked(t *testing.T) {
	v := gen(t) + "/+ &?"                                         // characters every encoding treats differently
	echoed := base64.StdEncoding.EncodeToString([]byte(v + "\n")) // echo "$S" | base64
	for name, form := range map[string]string{
		"raw":                v,
		"base64":             base64.StdEncoding.EncodeToString([]byte(v)),
		"base64 unpadded":    base64.RawStdEncoding.EncodeToString([]byte(v)),
		"base64url":          base64.URLEncoding.EncodeToString([]byte(v)),
		"query escaped":      url.QueryEscape(v),
		"path escaped":       url.PathEscape(v),
		"echo | base64":      echoed,
		"in a URL":           "postgres://u:" + url.QueryEscape(v) + "@db/x",
		"base64 in a header": "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(v)),
	} {
		got := maskAll([]string{v}, "<"+form+">")
		if !strings.Contains(got, Mask) {
			t.Errorf("%s: %q came through unmasked", name, got)
		}
		n := len(v) / 3 * 3
		for _, leak := range []string{v, base64.RawStdEncoding.EncodeToString([]byte(v[:n]))} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: %q still holds %q", name, got, leak)
			}
		}
	}
}

func TestAShortSecretMasksOnlyItsRawValue(t *testing.T) {
	v := "k9#q" // under MinEncoded: its encodings would mask ordinary output
	b64 := base64.RawStdEncoding.EncodeToString([]byte(v))
	if got := maskAll([]string{v}, "x "+v+" "+b64); got != "x *** "+b64 {
		t.Errorf("%q", got)
	}
}

// The limits the docs name: a test fails the day one is lifted (so the
// docs are updated) or a "caught" claim quietly grows.
func TestTheLimitsTheDocsNameAreNotCaught(t *testing.T) {
	v := gen(t)
	for name, form := range map[string]string{
		"hex":                         hex.EncodeToString([]byte(v)),
		"base64 of a blob it is in":   base64.StdEncoding.EncodeToString([]byte("x" + v)),
		"reversed (any other coding)": reverse(v),
		"JSON-escaped":                strings.ReplaceAll(v, "-", "\\"+"u002d"),
	} {
		if got := maskAll([]string{v}, form); got != form {
			t.Errorf("%s: %q was masked: the docs say it is not, update them", name, got)
		}
	}
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

// H3: a file secret delivered with its newline is printed trimmed by
// $(cat f); before, only the value WITH the newline was a form.
func TestATrailingNewlineValueIsMaskedTrimmed(t *testing.T) {
	v := gen(t)
	for _, delivered := range []string{v + "\n", v + "\r\n", v + " \n\n"} {
		for _, out := range []string{
			"Bearer " + v + " -d x",
			base64.StdEncoding.EncodeToString([]byte(v)),
		} {
			if got := maskAll([]string{delivered}, out); strings.Contains(got, v[4:]) || strings.Contains(got, out) {
				t.Errorf("delivered %q: %q came through as %q", delivered, out, got)
			}
		}
	}
}

// H3: a pty's ONLCR prints a multi-line value with "\r\n": no form matched
// and the key's body came through whole.
func TestAMultiLineValueOnAPtyIsMasked(t *testing.T) {
	body1, body2 := "MII"+gen(t), "qrs"+gen(t)
	pem := "-----BEGIN KEY-----\n" + body1 + "\n" + body2 + "\n-----END KEY-----\n"
	crlf := strings.ReplaceAll(pem, "\n", "\r\n")
	for name, out := range map[string]string{
		"pty (CRLF)":        "$ cat key\r\n" + crlf + "$ ",
		"one line printed":  "line 2: " + body1 + "\n",
		"re-indented":       "    " + body2 + "\n",
		"trimmed, CRLF":     strings.TrimRight(crlf, "\r\n") + "!",
		"delivered CRLF→LF": pem,
	} {
		in := pem
		if name == "delivered CRLF→LF" {
			in = crlf
		}
		got := maskAll([]string{in}, out)
		if strings.Contains(got, body1) || strings.Contains(got, body2) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestShortLinesOfAMultiLineValueAreNotForms(t *testing.T) {
	v := "{\n  \"k\": \"" + gen(t) + "\"\n}\n"
	if got := maskAll([]string{v}, "a { b } c"); got != "a { b } c" {
		t.Errorf("a JSON file's brace line masked every brace: %q", got)
	}
}

func TestAWhitespaceOnlyValueMasksNothing(t *testing.T) {
	if got := maskAll([]string{" ", "\n", "\t\r\n", ""}, "a b\nc"); got != "a b\nc" {
		t.Errorf("%q", got)
	}
	if New([]string{"\n"}).set() != nil {
		t.Error("a whitespace-only value compiled a form")
	}
}

// Low: two overlapping secrets; masking the first match and resuming after
// it left the rest of the second in clear.
func TestTwoOverlappingSecretsMaskTheirUnion(t *testing.T) {
	a, b := "abcdef12", "ef12ghij"
	for _, values := range [][]string{{a, b}, {b, a}} {
		if got := maskAll(values, "x abcdef12ghij y"); got != "x *** y" {
			t.Errorf("%v: %q", values, got)
		}
	}
	// A chain longer than any form is one run.
	if got := maskAll([]string{"aaaa"}, "<"+strings.Repeat("a", 50)+">"); got != "<***>" {
		t.Errorf("%q", got)
	}
}

// Every split point of a message, through a Stream, gives what masking it
// whole gives: a pipe read can end anywhere in a value.
func TestAStreamMasksAcrossEveryWriteBoundary(t *testing.T) {
	v := gen(t)
	b64 := base64.StdEncoding.EncodeToString([]byte(v))
	m := New([]string{v, v[10:] + "zz-overlap"})
	for _, form := range []string{v, b64, v + "zz-overlap"} {
		msg := "before " + form + " after\n"
		want := m.String(msg)
		if strings.Contains(want, v) || !strings.Contains(want, "before ***") {
			t.Fatalf("unmasked whole: %q", want)
		}
		for cut := 1; cut < len(msg); cut++ {
			for cut2 := cut; cut2 < len(msg); cut2 += 7 {
				s := m.Stream()
				got := string(s.Write([]byte(msg[:cut]))) + string(s.Write([]byte(msg[cut:cut2]))) +
					string(s.Write([]byte(msg[cut2:]))) + string(s.Flush())
				if got != want {
					t.Fatalf("cuts %d,%d: %q, want %q", cut, cut2, got, want)
				}
			}
		}
	}
}

func TestAHeldPrefixThatIsNotASecretIsWrittenAtFlush(t *testing.T) {
	v := gen(t)
	s := New([]string{v}).Stream()
	if got := s.Write([]byte("tail " + v[:5])); strings.Contains(string(got), v[:5]) {
		t.Fatalf("a possible start of a secret was written before it was known: %q", got)
	}
	if got := string(s.Flush()); got != v[:5] {
		t.Errorf("the stream's end lost its carry-over: %q", got)
	}
}

func TestAValueAddedWhileAStreamRunsIsMaskedFromThen(t *testing.T) {
	v, w := gen(t), gen(t)
	m := New([]string{v})
	s := m.Stream()
	out := string(s.Write([]byte("a ")))
	m.Extend([]string{w})
	out += string(s.Write([]byte(w[:6])))
	out += string(s.Write([]byte(w[6:]+" b"))) + string(s.Flush())
	if out != "a *** b" {
		t.Errorf("%q", out)
	}
}

func TestWithoutFollowsItsParentLessTheExceptions(t *testing.T) {
	box, own, later := gen(t), gen(t), gen(t)
	m := New([]string{box, own})
	d := m.Without([]string{own})
	if got := d.String(box + " " + own); got != "*** "+own {
		t.Errorf("%q", got)
	}
	m.Extend([]string{later})
	if got := d.String(later); got != Mask {
		t.Errorf("a value the parent took later is not masked by the derived masker: %q", got)
	}
	if vs := d.Values(); len(vs) != 2 {
		t.Errorf("Values %q", vs)
	}
}

func TestANilOrEmptyMaskerPassesEverythingThrough(t *testing.T) {
	var m *Masker
	if m.String("x") != "x" || string(m.Stream().Write([]byte("y"))) != "y" || m.Stream().Flush() != nil {
		t.Error("nil masker")
	}
	if got := New(nil).String("plain"); got != "plain" {
		t.Error(got)
	}
}

// The package is the one copy of the algorithm every consumer imports: it
// takes the standard library alone (CLAUDE.md invariant 0), and nothing of
// agentkit, so trust and isolation can both import it.
func TestSecretmaskImportsOnlyTheStandardLibrary(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			n++
			if first, _, _ := strings.Cut(p, "/"); strings.Contains(first, ".") {
				t.Errorf("%s imports %s: not the standard library", f, p)
			}
		}
	}
	if n == 0 {
		t.Fatal("no import read: the check checked nothing")
	}
}
