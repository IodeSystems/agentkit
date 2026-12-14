// Package secretmask replaces known secret values with "***" in text and
// in byte streams: the masking every agentkit consumer of a secret shares
// (isolation's box output, record and job listings; trust's), so there is
// ONE algorithm with one list of what it catches and what it does not.
//
// It guards against ACCIDENTAL spillage (a token in a debug line, a .env
// written then cat'd, a file secret's trailing newline, a PEM on a pty),
// not intentional exfiltration: a process that holds a value can always
// get it out in a form this does not know (hex, a value cut in two by the
// process itself, ...). The controls for intent are which secrets a
// process gets at all and the consent that grants them (agentkit/trust).
// The callers' docs (docs/isolation-security.md, "Masking") list what is
// left open; this comment lists what is caught.
//
// What is caught, for each value v (its FORMS):
//
//   - v itself, at any length;
//   - v less its trailing whitespace (spaces, tabs, CR, LF): a file secret
//     written with `echo tok > f` ends in "\n", and `$(cat f)` drops it;
//     and v less its whitespace at both ends (a value pasted into a
//     secret store with a leading space or newline is printed without it
//     by anything that trims, `read`, `xargs`, most config parsers);
//   - for a multi-line v: its CRLF form (a pty's ONLCR turns every "\n" a
//     program prints into "\r\n", so a PEM printed on a terminal matched
//     no form), its LF form when it was delivered CRLF, and each of its
//     lines of MinEncoded bytes or more, trimmed of surrounding
//     whitespace (a key printed a line at a time, or re-indented).
//
// And for each of those whole-value forms (not the lines, which are raw
// only) of MinEncoded bytes or more (shorter encodings would mask
// ordinary output):
//
//   - its base64, standard and URL alphabets, unpadded (so the padded
//     form is caught too, less its "="), plus the base64 of its longest
//     3-byte-aligned prefix, which is what `echo "$S" | base64` starts
//     with (the trailing newline changes only the last group);
//   - its base64 at ANY offset in a larger blob: base64 encodes 3-byte
//     groups, so a value that starts s bytes before a group boundary
//     (s = 1, 2) shows its bytes from s on, aligned, and those
//     characters depend on the value alone. For each shift s in {0,1,2}
//     the base64 of v[s:] truncated to whole groups is a form, so
//     `curl -u user:$TOKEN`'s Basic header (base64 of "user:"+v, any
//     user length) and a value inside a k8s Secret's base64 blob are
//     caught. At most the two bytes at each end of the value then show
//     through, encoded, mixed with their neighbours' bits;
//   - its JSON string escaping (encoding/json's, with and without HTML
//     escaping, and with "/" written "\/" as PHP and some JSON writers
//     do) less the quotes, when it differs: a PEM in a JSON file (a
//     service-account key, a k8s manifest) has its newlines as "\n";
//   - its URL-escaped forms (query and path escaping), when they differ.
//
// The per-line forms over-mask: a PEM's "-----BEGIN RSA PRIVATE KEY-----"
// line is a form of its own, so it becomes "***" wherever it appears,
// in this key or any other, in a doc or a test fixture. That is harmless
// (the line is not secret, and masking it says only that a delivered
// value holds it) and kept: the alternative is not catching a key's body
// lines printed one at a time.
//
// A value that is empty or only whitespace is not a secret and is
// skipped: masking it would replace every space or newline of the output.
//
// Overlap: where two forms (of one value or of two) overlap in the text,
// the UNION of what they cover is masked as one "***". Masking the first
// match and resuming after it left the rest of the second value in clear
// (values "abcdef" and "defghi" in "abcdefghi" gave "***ghi").
//
// A value split across two writes (a pipe read ends mid-value) is caught
// by a Stream: it keeps a carry-over of at most the longest form less one
// byte, held back only while it is a prefix of some form, and written at
// the next Write or at Flush.
package secretmask

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Mask is what a masked run is replaced by.
const Mask = "***"

// MinEncoded is the shortest value whose encoded forms (base64, URL
// escaping) are masked, and the shortest line of a multi-line value that
// is a form of its own: a 4-byte value's base64 is 6 ordinary characters,
// and a PEM's "-----" or a JSON file's "}" would mask every brace.
const MinEncoded = 8

// Masker is a set of values and their compiled forms. It is safe for
// concurrent use: String and every Stream read the set current at the
// call, and Extend swaps in a larger one, so a value delivered while a
// stream runs is masked in it from then on (its carry-over kept).
//
// A nil *Masker masks nothing.
type Masker struct {
	mu sync.Mutex // Extend's
	// values is every value this Masker holds itself (a derived one's
	// extras), in delivery order, deduplicated.
	values []string
	seen   map[string]bool
	own    atomic.Pointer[snapshot]

	// parent and except make a derived Masker (Without): the parent's
	// values, less except, plus its own; recompiled when either changes.
	parent *Masker
	except map[string]bool
	cache  atomic.Pointer[derived]
}

// snapshot is one compiled state: the values it was built from (so a
// derived Masker can filter them) and their forms.
type snapshot struct {
	values []string
	set    *compiled
}

type derived struct {
	parent, own *snapshot
	snap        *snapshot
}

// compiled is one set's forms. Immutable: streams share it.
type compiled struct {
	forms [][]byte
	// first indexes forms by their first byte, so a position costs one
	// lookup unless it could start a form.
	first [256][]int
}

// New is a Masker for values.
func New(values []string) *Masker {
	m := &Masker{}
	m.own.Store(&snapshot{})
	m.Extend(values)
	return m
}

// Extend adds values to m. Values already held are ignored; a call that
// adds none leaves the compiled set as it was.
func (m *Masker) Extend(values []string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	grew := false
	for _, v := range values {
		if usable(v) && !m.seen[v] {
			m.seen[v] = true
			m.values = append(m.values, v)
			grew = true
		}
	}
	if grew || m.own.Load() == nil {
		vs := slices.Clone(m.values)
		m.own.Store(&snapshot{values: vs, set: compile(vs)})
	}
}

// Without is a Masker that follows m (every value m holds now or is
// extended with later) less values: what a caller may see of its own
// secrets (isolation's NoMask) while everything else stays masked.
// Extend on the result adds to it alone.
func (m *Masker) Without(values []string) *Masker {
	d := &Masker{parent: m, except: map[string]bool{}}
	d.own.Store(&snapshot{})
	for _, v := range values {
		d.except[v] = true
	}
	return d
}

// Empty is whether m masks nothing now (no usable value).
func (m *Masker) Empty() bool { return m.set() == nil }

// Values is every value m masks now, deduplicated (a derived Masker's:
// its parent's less the exceptions, then its own).
func (m *Masker) Values() []string {
	return slices.Clone(m.snapshot().values)
}

// snapshot is m's current compiled state.
func (m *Masker) snapshot() *snapshot {
	if m == nil {
		return &snapshot{}
	}
	own := m.own.Load()
	if own == nil {
		own = &snapshot{}
	}
	if m.parent == nil {
		return own
	}
	ps := m.parent.snapshot()
	if c := m.cache.Load(); c != nil && c.parent == ps && c.own == own {
		return c.snap
	}
	var vs []string
	seen := map[string]bool{}
	for _, v := range ps.values {
		if !m.except[v] && !seen[v] {
			seen[v] = true
			vs = append(vs, v)
		}
	}
	for _, v := range own.values {
		if !seen[v] {
			seen[v] = true
			vs = append(vs, v)
		}
	}
	snap := &snapshot{values: vs, set: compile(vs)}
	m.cache.Store(&derived{parent: ps, own: own, snap: snap})
	return snap
}

func (m *Masker) set() *compiled { return m.snapshot().set }

// String is s masked whole (nothing is split).
func (m *Masker) String(s string) string {
	c := m.set()
	if c == nil || s == "" {
		return s
	}
	out, _, _ := c.scan([]byte(s), 0, true)
	return string(out)
}

// Bytes is b masked whole, in a new slice when anything is masked.
func (m *Masker) Bytes(b []byte) []byte {
	c := m.set()
	if c == nil || len(b) == 0 {
		return b
	}
	out, _, _ := c.scan(b, 0, true)
	return out
}

// Stream is a masking state for one ordered byte stream (an exec's
// stdout): its carry-over. It is not safe for concurrent use: the caller
// serializes Write and Flush, in the stream's order.
func (m *Masker) Stream() *Stream { return &Stream{m: m} }

// Stream masks one byte stream written in pieces.
type Stream struct {
	m     *Masker
	carry []byte
	// covered is how many leading bytes of carry are inside a run whose
	// Mask was already returned: a run that may go on in the next Write
	// is extended there without a second Mask.
	covered int
	// last is when Write was last called, for Idle; now is the clock
	// (time.Now; a test's own).
	last time.Time
	now  func() time.Time
}

func (s *Stream) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Write masks p and returns what may be passed on now; a possible start
// of a form at p's end is held for the next Write (or Flush). The result
// may alias p.
func (s *Stream) Write(p []byte) []byte {
	s.last = s.clock()
	c := s.m.set()
	if c == nil && len(s.carry) == 0 {
		return p
	}
	data := p
	if len(s.carry) > 0 {
		data = append(s.carry, p...)
	}
	if c == nil {
		// The set emptied (a derived Masker whose parent's values are all
		// excepted): nothing can match, the carry goes out as it is.
		out := data[s.covered:]
		s.carry, s.covered = nil, 0
		return out
	}
	out, held, cov := c.scan(data, s.covered, false)
	s.carry, s.covered = held, cov
	return out
}

// Flush is the stream's end: the carry-over, masked as final. The stream
// may be written again after it, as a new stream.
func (s *Stream) Flush() []byte {
	if len(s.carry) == 0 {
		return nil
	}
	c := s.m.set()
	data, cov := s.carry, s.covered
	s.carry, s.covered = nil, 0
	if c == nil {
		return data[cov:]
	}
	out, _, _ := c.scan(data, cov, true)
	return out
}

// Pending is whether Write is holding bytes back (a possible start of a
// form at the end of what it was given): what a caller with an idle timer
// checks before arming it.
func (s *Stream) Pending() bool { return len(s.carry) > 0 }

// Idle is the carry-over, masked as final (as Flush), when no Write came
// for after or longer; nil when one did, or nothing is held. The stream
// goes on after it, as a new stream.
//
// It is for an interactive stream (a pty): a prompt that ends in a
// possible start of a form ("$ " when a value starts "$ ", a "-" when one
// starts "-----BEGIN") is held by Write until the next output, which on a
// terminal waiting for input never comes, so the prompt is not shown. A
// caller that calls Idle after a short quiet (isolation: 50ms on a pty)
// shows it. The cost is the accident it no longer catches: a value whose
// bytes are printed with a pause of after or more inside them goes out in
// two parts, neither a form (a program that prints a key a byte at a time
// with a sleep, a value typed at an echoing terminal). Printed by one
// write, or by writes closer than after, a value is masked as before. A
// pipe's output, not interactive, should not call it: there the latency
// is free and the hold is not.
func (s *Stream) Idle(after time.Duration) []byte {
	if len(s.carry) == 0 || s.clock().Sub(s.last) < after {
		return nil
	}
	return s.Flush()
}

// usable is whether v is a value at all: empty or whitespace-only is not.
func usable(v string) bool { return strings.TrimSpace(v) != "" }

// variants is v and the values derived from it that are masked as values
// of their own (the package doc's list), raw and encoded alike, plus the
// lines, which are masked raw only.
func variants(v string) (whole, lines []string) {
	whole = []string{v}
	t := strings.TrimRight(v, " \t\r\n")
	if t != v && t != "" {
		whole = append(whole, t)
	}
	// Both ends: a leading space or newline from a paste is dropped by
	// whatever trims the value before printing it.
	b := strings.TrimSpace(v)
	if b != t && b != "" {
		whole = append(whole, b)
	}
	if !strings.Contains(v, "\n") {
		return whole, nil
	}
	for _, w := range []string{v, t, b} {
		lf := strings.ReplaceAll(w, "\r\n", "\n")
		whole = append(whole, lf, strings.ReplaceAll(lf, "\n", "\r\n"))
	}
	for l := range strings.SplitSeq(strings.ReplaceAll(t, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); len(l) >= MinEncoded {
			lines = append(lines, l)
		}
	}
	return whole, lines
}

// forms is every form of values, longest first (so the first match at a
// position is the longest), deduplicated.
func forms(values []string) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	for _, v := range values {
		whole, lines := variants(v)
		for _, w := range whole {
			add(w)
			if len(w) < MinEncoded {
				continue
			}
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				add(enc.EncodeToString([]byte(w)))
				for _, f := range shifted(enc, w) {
					add(f)
				}
			}
			for _, j := range jsonEscaped(w) {
				if j != w && len(j) >= MinEncoded {
					add(j)
				}
			}
			add(url.QueryEscape(w))
			add(url.PathEscape(w))
		}
		for _, l := range lines {
			add(l)
		}
	}
	slices.SortStableFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// shifted is w's base64 at each alignment a larger blob can give it:
// for s in 0, 1, 2, the encoding of w[s:] truncated to whole 3-byte
// groups. Where w starts s bytes before a group boundary of the blob, the
// groups from w[s] on hold w's bytes alone, so their characters are these,
// whatever precedes w. Their first character too: it is w[s]'s top six
// bits. The group holding w[:s] mixes in the blob's bytes and is no form,
// so at most those s bytes show through, encoded.
// s = 0 is also `echo "$S" | base64`'s prefix (the newline only changes
// the last group). Shorter than MinEncoded is no form: a 9-byte value at
// shift 2 is 4 characters, as common as any word. Unpadded: a truncated
// encoding has no padding to differ in.
func shifted(enc *base64.Encoding, w string) []string {
	var out []string
	for s := 0; s < 3 && s < len(w); s++ {
		sub := w[s:]
		n := len(sub) / 3 * 3
		if f := enc.EncodeToString([]byte(sub[:n])); len(f) >= MinEncoded {
			out = append(out, f)
		}
	}
	return out
}

// jsonEscaped is w as a JSON string's contents, the forms a JSON writer
// gives it: encoding/json's (which escapes <, > and & as \u003c...), the
// same without HTML escaping (what most other writers do), and each with
// "/" written "\/" (PHP's json_encode, some Java writers). A PEM's
// newlines become "\n", a quote "\"": a key in a JSON file is not the
// key's raw bytes.
func jsonEscaped(w string) []string {
	var out []string
	for _, html := range []bool{true, false} {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(html)
		if e.Encode(w) != nil {
			continue
		}
		j := strings.TrimSuffix(b.String(), "\n")
		j = j[1 : len(j)-1] // the quotes
		out = append(out, j, strings.ReplaceAll(j, "/", `\/`))
	}
	return out
}

// compile is values' forms, indexed; nil for no form at all (nothing to
// mask: no position is ever held).
func compile(values []string) *compiled {
	fs := forms(values)
	if len(fs) == 0 {
		return nil
	}
	c := &compiled{forms: fs}
	for i, f := range fs {
		c.first[f[0]] = append(c.first[f[0]], i)
	}
	return c
}

// scan masks data, whose first covered bytes are inside a run already
// masked (a Stream's carry). Every position is tried, inside a run too, so
// the masked runs are the union of every form's matches. With final false
// it stops at the first position where the rest of data is a proper
// prefix of a form (the value may go on in the next write) and returns
// that tail as held, with how much of it is already covered; with final
// true it holds nothing.
func (c *compiled) scan(data []byte, covered int, final bool) (out, held []byte, heldCovered int) {
	out = make([]byte, 0, len(data))
	end := covered // the current run's end; a position below it is masked
	for i := 0; i < len(data); i++ {
		matched, partial := 0, false
		rest := data[i:]
		for _, fi := range c.first[data[i]] {
			f := c.forms[fi]
			if len(rest) > 1 && len(f) > 1 && rest[1] != f[1] {
				// The common miss, decided without a call: neither a
				// match nor a prefix can differ at the second byte.
				continue
			}
			if len(rest) >= len(f) {
				if matched == 0 && bytes.Equal(rest[:len(f)], f) {
					matched = len(f) // forms are longest first
				}
			} else if !final && bytes.HasPrefix(f, rest) {
				// A longer form may still match here: wait for it, even
				// when a shorter one matched already.
				partial = true
				break
			}
		}
		if partial {
			return out, append([]byte(nil), rest...), max(end-i, 0)
		}
		switch {
		case matched > 0 && i < end:
			end = max(end, i+matched) // the run goes on: one Mask for it
		case matched > 0:
			out = append(out, Mask...)
			end = i + matched
		case i >= end:
			out = append(out, data[i])
		}
	}
	return out, nil, 0
}
