package isolation

// Masking delivered secret values (design §9): the box agent replaces every
// value it delivered (ExecSpec.Secrets, resolved SecretRefs, SecretFiles,
// the box's own and a workspace grant's) with "***" in every stream flowing
// back: an exec's stdout and stderr, a job's ring (so Job replay), and the
// box's record. It is a BACKSTOP to egress rules, not a wall: a process that
// holds a value can always get it out in a form this does not know.
//
// What is caught, for each value:
//
//   - the value itself, at any length;
//   - for values of 8 bytes or more (shorter ones would mask ordinary
//     output): its base64, standard and URL alphabets, unpadded (so the
//     padded form is caught too, less its "="), plus the base64 of its
//     longest 3-byte-aligned prefix, which is what `echo "$S" | base64`
//     starts with (the trailing newline changes only the last group): at
//     most the value's last two bytes then show through, encoded;
//   - its URL-escaped forms (query and path escaping), when they differ.
//
// What is NOT caught (aw4's limits, written down so nobody leans on it):
// any other encoding (hex, JSON or shell escaping, gzip, rot13, a value cut
// in two by the process itself, base64 wrapped across lines: `base64`
// wraps at 76 columns, so a value over 57 bytes); and base64 of a LARGER
// blob that contains the value anywhere but its start, because its 3-byte
// alignment differs and the encoded bytes share nothing with the forms
// above.
//
// A value split across two writes (a pipe read ends mid-value) is caught:
// each stream keeps a carry-over of at most the longest form less one
// byte, held back only while it is a prefix of some form, and written at
// the next write or when the stream ends.

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// maskWith is what a masked value is replaced by.
const maskWith = "***"

// maskMinEncoded is the shortest value whose encoded forms are masked.
const maskMinEncoded = 8

// maskForms is every form of values that output is masked for, longest
// first (so a match is the longest at its position), deduplicated.
func maskForms(values []string) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		add(v)
		if len(v) < maskMinEncoded {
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
	slices.SortStableFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// secretValues is the values of KEY=VALUE entries.
func secretValues(kvs []string) []string {
	var vs []string
	for _, kv := range kvs {
		if _, v, ok := strings.Cut(kv, "="); ok && v != "" {
			vs = append(vs, v)
		}
	}
	return vs
}

// masker is one compiled set of forms. Immutable: streams and the record
// share one.
type masker struct {
	forms [][]byte
	// first indexes forms by their first byte, so a position costs one
	// lookup unless it could start a form.
	first [256][]int
}

func newMasker(values []string) *masker {
	forms := maskForms(values)
	if len(forms) == 0 {
		return nil
	}
	m := &masker{forms: forms}
	for i, f := range forms {
		m.first[f[0]] = append(m.first[f[0]], i)
	}
	return m
}

// scan masks data. With final false it stops at the first position where
// the rest of data is a proper prefix of a form (the value may go on in the
// next write) and returns that tail as held; with final true it holds
// nothing.
func (m *masker) scan(data []byte, final bool) (out, held []byte) {
	out = make([]byte, 0, len(data))
	i := 0
	for i < len(data) {
		matched, partial := 0, false
		for _, fi := range m.first[data[i]] {
			f := m.forms[fi]
			rest := data[i:]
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
			return out, append([]byte(nil), data[i:]...)
		}
		if matched > 0 {
			out = append(out, maskWith...)
			i += matched
			continue
		}
		out = append(out, data[i])
		i++
	}
	return out, nil
}

// String masks s whole (the record: nothing is split).
func (m *masker) String(s string) string {
	if m == nil || s == "" {
		return s
	}
	out, _ := m.scan([]byte(s), true)
	return string(out)
}

// maskStream is one output stream's masking state: its carry-over.
type maskStream struct {
	m     *masker
	carry []byte
}

// write masks b and returns what may be written now.
func (s *maskStream) write(b []byte) []byte {
	data := b
	if len(s.carry) > 0 {
		data = append(s.carry, b...)
	}
	out, held := s.m.scan(data, false)
	s.carry = held
	return out
}

// flush is the stream's end: the carry-over, masked as final.
func (s *maskStream) flush() []byte {
	if len(s.carry) == 0 {
		return nil
	}
	out, _ := s.m.scan(s.carry, true)
	s.carry = nil
	return out
}

// secretSet is the values a box delivered, for its record: every value
// delivered in the box stays masked in it for the box's life (an event may
// quote it after the exec that had it ended).
type secretSet struct {
	mu     sync.Mutex
	values map[string]bool
	m      *masker
}

func (s *secretSet) add(values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values == nil {
		s.values = map[string]bool{}
	}
	grew := false
	for _, v := range values {
		if v != "" && !s.values[v] {
			s.values[v] = true
			grew = true
		}
	}
	if grew {
		all := make([]string, 0, len(s.values))
		for v := range s.values {
			all = append(all, v)
		}
		s.m = newMasker(all)
	}
}

func (s *secretSet) masker() *masker {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m
}

// maskEvent is ev with every free-text field masked: what an access names
// (an argv[0], a path), why it was denied, and a job's argv, name and exit
// reason. ev's pointers are the caller's, so what changes is copied.
func maskEvent(m *masker, ev Event) Event {
	if m == nil {
		return ev
	}
	ev.Denied = m.String(ev.Denied)
	if ev.Access != nil {
		a := *ev.Access
		a.Target = m.String(a.Target)
		ev.Access = &a
	}
	if ev.Job != nil {
		j := *ev.Job
		j.Argv = slices.Clone(j.Argv)
		for i := range j.Argv {
			j.Argv[i] = m.String(j.Argv[i])
		}
		j.Name = m.String(j.Name)
		if j.Exit != nil {
			x := *j.Exit
			x.Reason = m.String(x.Reason)
			j.Exit = &x
		}
		ev.Job = &j
	}
	if ev.Resource != nil {
		n := *ev.Resource
		n.Error, n.Reason = m.String(n.Error), m.String(n.Reason)
		ev.Resource = &n
	}
	return ev
}
