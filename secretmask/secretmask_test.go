package secretmask

// The algorithm's rules, pinned so a change to any of them is a decision:
// which forms are caught, the union of overlaps, the carry-over across
// writes, and the limits the docs name.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
		"base64 wrapped across lines": wrapped(base64.StdEncoding.EncodeToString([]byte(v+v+v)), 20),
		"reversed (any other coding)": reverse(v),
		// json.Marshal leaves "-" alone: \u-escaping every byte is
		// another writer's choice, not a JSON form this knows.
		"\\u-escaped": strings.ReplaceAll(v, "-", "\\"+"u002d"),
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

func wrapped(s string, cols int) string {
	var b strings.Builder
	for len(s) > cols {
		b.WriteString(s[:cols] + "\n")
		s = s[cols:]
	}
	return b.String() + s
}

// leakedAligned is the first run of MinEncoded characters of v's base64,
// as it shows at byte offset off of a blob, that got still holds: what an
// unmasked value inside a larger base64 blob looks like.
func leakedAligned(got, v string, off int) string {
	s := (3 - off%3) % 3
	sub := v[s:]
	f := base64.RawStdEncoding.EncodeToString([]byte(sub[:len(sub)/3*3]))
	for i := 0; i+MinEncoded <= len(f); i++ {
		if strings.Contains(got, f[i:i+MinEncoded]) {
			return f[i : i+MinEncoded]
		}
	}
	return ""
}

// Review (trust): the base64 forms were v's own encoding, aligned at v's
// first byte, so `curl -v -u user:$TOKEN` printed the token in clear in
// its "Authorization: Basic" line whenever len("user:") % 3 != 0.
func TestBasicAuthsBase64OfUserColonValueIsMaskedAtEveryAlignment(t *testing.T) {
	v := gen(t)
	for _, user := range []string{"ab", "abc", "user"} { // "user:" offsets 0, 1, 2 mod 3
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
			header := "> Authorization: Basic " + enc.EncodeToString([]byte(user+":"+v)) + "\r\n"
			got := maskAll([]string{v}, header)
			if leak := leakedAligned(got, v, len(user)+1); leak != "" || !strings.Contains(got, Mask) {
				t.Errorf("user %q: %q still holds %q of the value", user, got, leak)
			}
		}
	}
}

func TestAValueInsideAK8sSecretsBase64BlobIsMasked(t *testing.T) {
	v := gen(t)
	for pad := range 3 {
		cfg := `{"auths":{"ghcr.io":{"username":"bot` + strings.Repeat("x", pad) + `","auth":"` + v + `"}}}`
		yaml := "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/dockerconfigjson\ndata:\n  .dockerconfigjson: " +
			base64.StdEncoding.EncodeToString([]byte(cfg)) + "\n"
		got := maskAll([]string{v}, yaml)
		if leak := leakedAligned(got, v, strings.Index(cfg, v)); leak != "" {
			t.Errorf("pad %d: the blob still holds %q of the value: %q", pad, leak, got)
		}
		if !strings.HasPrefix(got, "apiVersion: v1\nkind: Secret") {
			t.Errorf("the YAML around the blob was masked: %q", got)
		}
	}
}

// Review (trust): a value with a character JSON escapes (a quote, a
// backslash, a newline, "/" under some writers, <>& under encoding/json)
// is not its raw bytes in a JSON file or an API's JSON reply.
func TestAJSONEscapedValueIsMasked(t *testing.T) {
	v := gen(t) + `"q\b/s<&>` + "\t"
	for name, out := range map[string]string{
		"encoding/json":    goJSON(v, true),
		"no HTML escaping": goJSON(v, false),
		"slash escaped":    strings.ReplaceAll(goJSON(v, false), "/", `\/`),
		"slash, HTML":      strings.ReplaceAll(goJSON(v, true), "/", `\/`),
	} {
		got := maskAll([]string{v}, `{"token":`+out+`}`)
		if got != `{"token":"***"}` {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A PEM in a service-account key file: its newlines are "\n", so the
	// whole key, not its lines one at a time, is the form.
	pem := "-----BEGIN KEY-----\nMII" + gen(t) + "\nqrs" + gen(t) + "\n-----END KEY-----\n"
	if got := maskAll([]string{pem}, `{"private_key":`+goJSON(pem, true)+`}`); got != `{"private_key":"***"}` {
		t.Errorf("a PEM in JSON: %q", got)
	}
}

func goJSON(v string, html bool) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(html)
	_ = e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// Review (trust): only trailing whitespace was trimmed, so a value stored
// with a leading space or newline (a paste) was printed by anything that
// trims it (`read`, a config parser) as no form at all.
func TestALeadingWhitespaceValueIsMaskedTrimmed(t *testing.T) {
	v := gen(t)
	for _, delivered := range []string{" " + v, "\n" + v + "\n", "\t " + v + " "} {
		for _, out := range []string{
			"token=" + v + ";",
			"Basic " + base64.StdEncoding.EncodeToString([]byte(v)),
		} {
			if got := maskAll([]string{delivered}, out); strings.Contains(got, v[4:]) || !strings.Contains(got, Mask) {
				t.Errorf("delivered %q: %q came through as %q", delivered, out, got)
			}
		}
	}
}

// The per-line forms mask a key's ordinary lines wherever they appear:
// harmless (not secret), and the price of catching a body line printed on
// its own. Pinned so the over-mask is a known decision, not a surprise.
func TestAPEMsHeaderLineIsMaskedEverywhereByDesign(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMII" + gen(t) + "\n-----END RSA PRIVATE KEY-----\n"
	doc := "a doc that quotes -----BEGIN RSA PRIVATE KEY----- as text"
	if got := maskAll([]string{pem}, doc); got != "a doc that quotes *** as text" {
		t.Errorf("%q", got)
	}
}

// fakeClock is a Stream's clock, moved by hand: no test sleeps.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// Review (trust): a pty prompt that ends in a possible start of a form is
// held by Write until more output comes, and a terminal waiting for input
// sends none: the prompt never shows. Idle releases it after a quiet.
func TestAHeldPromptIsReleasedByIdleOnlyAfterTheQuiet(t *testing.T) {
	v := "$ " + gen(t)
	clk := &fakeClock{t: time.Unix(1000, 0)}
	s := New([]string{v}).Stream()
	s.now = clk.now
	if got := string(s.Write([]byte("login ok\n$ "))); got != "login ok\n" || !s.Pending() {
		t.Fatalf("the prompt was not held as a possible start: %q", got)
	}
	clk.t = clk.t.Add(49 * time.Millisecond)
	if got := s.Idle(50 * time.Millisecond); got != nil {
		t.Fatalf("released before the quiet: %q", got)
	}
	clk.t = clk.t.Add(time.Millisecond)
	if got := string(s.Idle(50 * time.Millisecond)); got != "$ " || s.Pending() {
		t.Fatalf("the prompt is still held after the quiet: %q", got)
	}
	if s.Idle(0) != nil {
		t.Error("Idle with nothing held returned bytes")
	}
	// A value written whole after it is masked as ever.
	if got := string(s.Write([]byte(v + "\n"))); got != Mask+"\n" {
		t.Errorf("%q", got)
	}
}

func TestAWriteDuringTheQuietRestartsIt(t *testing.T) {
	v := gen(t)
	clk := &fakeClock{t: time.Unix(1000, 0)}
	s := New([]string{v}).Stream()
	s.now = clk.now
	s.Write([]byte("x " + v[:4]))
	clk.t = clk.t.Add(40 * time.Millisecond)
	s.Write([]byte(v[4:10]))
	clk.t = clk.t.Add(40 * time.Millisecond)
	if got := s.Idle(50 * time.Millisecond); got != nil {
		t.Fatalf("a value still arriving was released mid-way: %q", got)
	}
	if got := string(s.Write([]byte(v[10:] + "!"))); got != Mask+"!" {
		t.Errorf("%q", got)
	}
}
