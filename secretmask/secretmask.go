// Package secretmask replaces secret values, and their common encodings,
// in output: a backstop to egress rules, not a wall (a process holding a
// value can always get it out in a form this does not know).
//
// TODO(secretmask): this is a THIN placeholder, a copy of
// isolation/mask.go's algorithm behind the package API another change
// owns (New, Extend, String, Stream with Write/Flush). That change brings
// the real package and moves isolation onto it; take its version whole
// when the two meet. Its limits are isolation/mask.go's, documented there.
package secretmask

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"slices"
)

// Mask is what a masked value is replaced by.
const Mask = "***"

// minEncoded is the shortest value whose encoded forms are masked.
const minEncoded = 8

// Masker is a compiled set of values. Immutable; nil masks nothing.
type Masker struct {
	values []string
	forms  [][]byte
	first  [256][]int
}

// New compiles values (empty ones are ignored).
func New(values []string) *Masker {
	m := &Masker{values: slices.Clone(values)}
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			m.forms = append(m.forms, []byte(s))
		}
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		add(v)
		if len(v) < minEncoded {
			continue
		}
		add(base64.RawStdEncoding.EncodeToString([]byte(v)))
		add(base64.RawURLEncoding.EncodeToString([]byte(v)))
		if n := len(v) / 3 * 3; n < len(v) {
			add(base64.StdEncoding.EncodeToString([]byte(v[:n])))
			add(base64.URLEncoding.EncodeToString([]byte(v[:n])))
		}
		add(url.QueryEscape(v))
		add(url.PathEscape(v))
	}
	slices.SortStableFunc(m.forms, func(a, b []byte) int { return len(b) - len(a) })
	for i, f := range m.forms {
		m.first[f[0]] = append(m.first[f[0]], i)
	}
	return m
}

// Extend is a Masker for m's values and values.
func (m *Masker) Extend(values ...string) *Masker {
	var old []string
	if m != nil {
		old = m.values
	}
	return New(append(slices.Clone(old), values...))
}

func (m *Masker) scan(data []byte, final bool) (out, held []byte) {
	out = make([]byte, 0, len(data))
	i := 0
	for i < len(data) {
		matched, partial := 0, false
		for _, fi := range m.first[data[i]] {
			f := m.forms[fi]
			rest := data[i:]
			if len(rest) >= len(f) {
				if matched == 0 && bytes.Equal(rest[:len(f)], f) {
					matched = len(f)
				}
			} else if !final && bytes.HasPrefix(f, rest) {
				partial = true
				break
			}
		}
		if partial {
			return out, append([]byte(nil), data[i:]...)
		}
		if matched > 0 {
			out = append(out, Mask...)
			i += matched
			continue
		}
		out = append(out, data[i])
		i++
	}
	return out, nil
}

// String masks s whole.
func (m *Masker) String(s string) string {
	if m == nil || len(m.forms) == 0 || s == "" {
		return s
	}
	out, _ := m.scan([]byte(s), true)
	return string(out)
}

// Stream is one output stream's masking: a value split across two writes
// is held back (at most the longest form less one byte) until it is
// decided.
type Stream struct {
	m     *Masker
	carry []byte
}

// Stream is a new stream over m.
func (m *Masker) Stream() *Stream { return &Stream{m: m} }

// Write masks p and returns what may be written now.
func (s *Stream) Write(p []byte) []byte {
	if s.m == nil || len(s.m.forms) == 0 {
		return p
	}
	data := p
	if len(s.carry) > 0 {
		data = append(s.carry, p...)
	}
	out, held := s.m.scan(data, false)
	s.carry = held
	return out
}

// Flush is the stream's end: the held tail, masked.
func (s *Stream) Flush() []byte {
	if len(s.carry) == 0 {
		return nil
	}
	out, _ := s.m.scan(s.carry, true)
	s.carry = nil
	return out
}
