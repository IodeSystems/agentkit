package trust

// Scoped keys (Carl, v0.50: "wouldn't the split be better at the
// permission layer? This key can do this and that, but not this. That key
// can do everything but not that."). trust has no fixed key roles: it has
// a list of signing keys, each with a Scope, and every VERIFIER holds its
// own Pins, a list of {public key, scope}. A signed object names its key
// (the `key` field, covered by the signature), the verifier finds that
// key's pin, checks the signature by the pin's key and then that the
// object is within the PIN's scope: never a scope the signer states. So
// whoever holds a key can sign exactly what the pins of that key allow.
//
// The language is small and closed (docs/trust.md "The scope language"):
//
//	{"allow": [RULE...], "deny": [RULE...]}
//
// A RULE names a kind (run, permit, profile, proposal, keys, or * for the
// first four: never keys, which a rule must name) and optional limits for
// it. An object is in scope when an allow rule
// covers it and no deny rule hits it: default deny, deny wins, and the
// empty scope signs nothing. Within a rule every limit must hold. In an
// allow rule a list must hold the object's value (for a list-valued field,
// every value); in a deny rule a list hits when it holds the value (any
// value). An absent list is any; an empty one is none (refused in a deny
// rule, where it could never hit). max_ttl caps the signed window, in
// allow rules only.
//
// The parser is strict (unknown fields, unknown kinds, a limit another
// kind's, a malformed value: ErrInvalid), and Canonical is the one form a
// scope is printed and compared in.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The kinds a scope rule names: the five things trust signs.
const (
	ScopeRun      = "run"
	ScopePermit   = "permit"
	ScopeProfile  = "profile"
	ScopeProposal = "proposal"
	// ScopeKeys signs a KeyList (keylist.go): the verifiers' own pins, for
	// every kind. It is the one kind * does NOT cover: an allow rule must
	// name it ({"kind":"keys"}), so no "everything" pin written before key
	// lists, and no default scope, gains the power to replace a host's
	// pins. It belongs on an external device key, never a server-held one
	// (a server key with it can re-pin every host to a key of the thief's).
	ScopeKeys = "keys"
	ScopeAny  = "*"
)

// scopeKinds are the kinds a key can sign, in canonical order.
var scopeKinds = []string{ScopeRun, ScopePermit, ScopeProfile, ScopeProposal, ScopeKeys}

// ScopeKinds is every kind a scope can sign, in canonical order.
func ScopeKinds() []string { return slices.Clone(scopeKinds) }

// domainOf is the domain each kind is signed under: the scope is an extra
// check, the domains still keep the kinds apart at the signature.
var domainOf = map[string]string{ScopeRun: DomainGrant, ScopePermit: DomainPermit, ScopeProfile: DomainProfile, ScopeProposal: DomainProposal,
	ScopeKeys: DomainKeys}

// ErrNotPinned is a verifier's refusal of an object signed by a key it has
// no pin for.
var ErrNotPinned = errors.New("trust: the signing key is not pinned")

// NotPinnedError is every ErrNotPinned a parser returns: Key is the key id
// the object names ("" when it names none), so a verifier that can fetch
// newer pins (a KeyRing's RefreshRing) knows which key it is missing and
// can limit its refreshes per key. errors.Is(err, ErrNotPinned) holds.
type NotPinnedError struct {
	Kind string // the object's kind: run, permit, profile, proposal, keys
	Key  string
}

func (e *NotPinnedError) Error() string {
	if e.Key == "" {
		return fmt.Sprintf("%v: the %s names no key", ErrNotPinned, e.Kind)
	}
	return fmt.Sprintf("%v: the %s is signed by key %s, which is not pinned", ErrNotPinned, e.Kind, e.Key)
}

// Is makes errors.Is(err, ErrNotPinned) true.
func (e *NotPinnedError) Is(target error) bool { return target == ErrNotPinned }

// ErrOutOfScope is a verifier's refusal of an object its pin does not let
// that key sign (and trust's own, before it signs).
var ErrOutOfScope = errors.New("trust: outside the signing key's pinned scope")

// ErrNoKey is trust's refusal of an approval (or a proposal's ask) that no
// key of trust's may sign: none covers it, or, for what is signed at the
// claim (a permit, a profile grant), no server-held one does.
var ErrNoKey = errors.New("trust: no signing key of trust's may sign this")

// Rule is one allow or deny rule. A nil list is any; a non-nil empty list
// is none (allow rules only). Only the kind's own limits may be set.
type Rule struct {
	Kind string
	// run
	RunAs, Hosts, Secrets []string
	// permit
	Aud, Methods, Paths []string
	// profile
	Dimensions []string
	// proposal
	Requesters, Names []string
	// MaxTTL caps the window (run, permit, profile); 0 is no cap. Allow
	// rules only.
	MaxTTL time.Duration
}

// Scope is what one key may sign.
type Scope struct {
	Allow []Rule
	Deny  []Rule
}

// AllScope signs every kind with no limit: "everything" (deny rules
// narrow it).
func AllScope() Scope { return Scope{Allow: []Rule{{Kind: ScopeAny}}} }

// KindScope signs the kinds named with no other limit.
func KindScope(kinds ...string) Scope {
	s := Scope{}
	for _, k := range kinds {
		s.Allow = append(s.Allow, Rule{Kind: k})
	}
	return s
}

// ruleWire is a rule as JSON: pointers keep absent apart from empty.
type ruleWire struct {
	Kind       string    `json:"kind"`
	RunAs      *[]string `json:"run_as,omitempty"`
	Hosts      *[]string `json:"hosts,omitempty"`
	Secrets    *[]string `json:"secrets,omitempty"`
	Aud        *[]string `json:"aud,omitempty"`
	Methods    *[]string `json:"methods,omitempty"`
	Paths      *[]string `json:"paths,omitempty"`
	Dimensions *[]string `json:"dimensions,omitempty"`
	Requesters *[]string `json:"requesters,omitempty"`
	Names      *[]string `json:"names,omitempty"`
	MaxTTL     string    `json:"max_ttl,omitempty"`
}

type scopeWire struct {
	Allow []ruleWire `json:"allow,omitempty"`
	Deny  []ruleWire `json:"deny,omitempty"`
}

func listPtr(l []string) *[]string {
	if l == nil {
		return nil
	}
	c := slices.Clone(l)
	slices.Sort(c)
	c = slices.Compact(c)
	return &c
}

func listOf(p *[]string) []string {
	if p == nil {
		return nil
	}
	return append([]string{}, (*p)...)
}

func (r Rule) wire() ruleWire {
	w := ruleWire{Kind: r.Kind, RunAs: listPtr(r.RunAs), Hosts: listPtr(lowerAll(r.Hosts)), Secrets: listPtr(r.Secrets),
		Aud: listPtr(r.Aud), Methods: listPtr(r.Methods), Paths: listPtr(r.Paths), Dimensions: listPtr(r.Dimensions),
		Requesters: listPtr(r.Requesters), Names: listPtr(r.Names)}
	if r.MaxTTL > 0 {
		w.MaxTTL = r.MaxTTL.String()
	}
	return w
}

func lowerAll(l []string) []string {
	if l == nil {
		return nil
	}
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = strings.ToLower(s)
	}
	return out
}

// Canonical is the scope's one encoding: fields in a fixed order, lists
// sorted and deduplicated, hosts lower-cased, max_ttl as Go prints it.
// Rules keep their order (it has no meaning).
func (s Scope) Canonical() []byte {
	var w scopeWire
	for _, r := range s.Allow {
		w.Allow = append(w.Allow, r.wire())
	}
	for _, r := range s.Deny {
		w.Deny = append(w.Deny, r.wire())
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(w); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// String is Canonical as text.
func (s Scope) String() string { return string(s.Canonical()) }

// MarshalJSON is Canonical.
func (s Scope) MarshalJSON() ([]byte, error) { return s.Canonical(), nil }

// UnmarshalJSON is ParseScope.
func (s *Scope) UnmarshalJSON(b []byte) error {
	got, err := ParseScope(b)
	if err != nil {
		return err
	}
	*s = got
	return nil
}

// ParseScope reads a scope strictly: one JSON object, no unknown field,
// every rule valid for its kind (Scope.Validate).
func ParseScope(b []byte) (Scope, error) {
	var w scopeWire
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return Scope{}, fmt.Errorf("%w: scope: %v", ErrInvalid, err)
	}
	if dec.More() {
		return Scope{}, fmt.Errorf("%w: scope: one JSON object", ErrInvalid)
	}
	var s Scope
	for i, rw := range w.Allow {
		r, err := rw.rule()
		if err != nil {
			return Scope{}, fmt.Errorf("%w: scope: allow rule %d: %v", ErrInvalid, i, err)
		}
		s.Allow = append(s.Allow, r)
	}
	for i, rw := range w.Deny {
		r, err := rw.rule()
		if err != nil {
			return Scope{}, fmt.Errorf("%w: scope: deny rule %d: %v", ErrInvalid, i, err)
		}
		s.Deny = append(s.Deny, r)
	}
	return s, s.Validate()
}

// MustParseScope is ParseScope for a literal; it panics on an error.
func MustParseScope(s string) Scope {
	sc, err := ParseScope([]byte(s))
	if err != nil {
		panic(err)
	}
	return sc
}

func (w ruleWire) rule() (Rule, error) {
	r := Rule{Kind: w.Kind, RunAs: listOf(w.RunAs), Hosts: listOf(w.Hosts), Secrets: listOf(w.Secrets), Aud: listOf(w.Aud),
		Methods: listOf(w.Methods), Paths: listOf(w.Paths), Dimensions: listOf(w.Dimensions), Requesters: listOf(w.Requesters), Names: listOf(w.Names)}
	if w.MaxTTL != "" {
		d, err := time.ParseDuration(w.MaxTTL)
		if err != nil || d <= 0 {
			return r, fmt.Errorf("max_ttl %q: a positive Go duration", w.MaxTTL)
		}
		r.MaxTTL = d
	}
	return r, nil
}

// Validate checks every rule: a known kind, only that kind's limits, no
// empty list or max_ttl in a deny rule, and each entry well formed.
func (s Scope) Validate() error {
	for i, r := range s.Allow {
		if err := r.validate(false); err != nil {
			return fmt.Errorf("%w: scope: allow rule %d: %v", ErrInvalid, i, err)
		}
	}
	for i, r := range s.Deny {
		if err := r.validate(true); err != nil {
			return fmt.Errorf("%w: scope: deny rule %d: %v", ErrInvalid, i, err)
		}
	}
	return nil
}

func (r Rule) validate(deny bool) error {
	fields := map[string][]string{"run_as": r.RunAs, "hosts": r.Hosts, "secrets": r.Secrets, "aud": r.Aud, "methods": r.Methods,
		"paths": r.Paths, "dimensions": r.Dimensions, "requesters": r.Requesters, "names": r.Names}
	own := map[string][]string{
		ScopeRun: {"run_as", "hosts", "secrets"}, ScopePermit: {"aud", "methods", "paths"}, ScopeProfile: {"dimensions"},
		ScopeProposal: {"requesters", "names"}, ScopeKeys: {}, ScopeAny: {},
	}
	mine, ok := own[r.Kind]
	if !ok {
		return fmt.Errorf("kind %q: run, permit, profile, proposal, keys or *", r.Kind)
	}
	for name, l := range fields {
		if l == nil {
			continue
		}
		if !slices.Contains(mine, name) {
			return fmt.Errorf("%s is not a limit of kind %q", name, r.Kind)
		}
		if deny && len(l) == 0 {
			return fmt.Errorf("%s: an empty list in a deny rule never hits", name)
		}
		for _, e := range l {
			if err := checkEntry(name, e); err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
		}
	}
	if r.MaxTTL < 0 {
		return errors.New("max_ttl: positive")
	}
	if r.MaxTTL > 0 {
		if deny {
			return errors.New("max_ttl is an allow limit (a deny rule with it is refused)")
		}
		if r.Kind == ScopeProposal || r.Kind == ScopeKeys || r.Kind == ScopeAny {
			return fmt.Errorf("max_ttl is not a limit of kind %q", r.Kind)
		}
	}
	return nil
}

// checkEntry is one list entry's shape.
func checkEntry(field, e string) error {
	if e == "" || len(e) > MaxRef || !printable(e, false) || strings.ContainsAny(e, " \t") {
		return fmt.Errorf("entry %q: 1..%d printable bytes, no spaces", e, MaxRef)
	}
	switch field {
	case "aud":
		if a, err := NormalizeAud(e); err != nil || a != e {
			return fmt.Errorf("aud %q: normalised (scheme://host:port)", e)
		}
	case "methods":
		if checkMethod(e) != nil {
			return fmt.Errorf("method %q: upper-case", e)
		}
	case "paths":
		if _, err := NormalizePath(e); err != nil {
			return err
		}
	}
	return nil
}

// kinds is the kinds the scope can sign at all: an allow rule's, less a
// deny rule that denies the whole kind (a deny with no limit). It is the
// measure of "narrowest" when trust picks a key. An allow * is every kind
// but keys; a deny * is every kind (deny wins).
func (s Scope) kinds() []string {
	var out []string
	for _, k := range scopeKinds {
		allowed := slices.ContainsFunc(s.Allow, func(r Rule) bool { return r.Kind == k || (r.Kind == ScopeAny && k != ScopeKeys) })
		denied := slices.ContainsFunc(s.Deny, func(r Rule) bool { return (r.Kind == k || r.Kind == ScopeAny) && r.unlimited() })
		if allowed && !denied {
			out = append(out, k)
		}
	}
	return out
}

// MaySign reports whether the scope can sign some object of kind k (an
// allow rule names it, and no deny rule denies the kind whole).
func (s Scope) MaySign(k string) bool { return slices.Contains(s.kinds(), k) }

// Kinds is the kinds the scope can sign some object of (MaySign), in
// canonical order.
func (s Scope) Kinds() []string { return s.kinds() }

func (r Rule) unlimited() bool {
	return r.RunAs == nil && r.Hosts == nil && r.Secrets == nil && r.Aud == nil && r.Methods == nil && r.Paths == nil &&
		r.Dimensions == nil && r.Requesters == nil && r.Names == nil
}

// subject is a signed object as a scope sees it.
type subject struct {
	kind              string
	runAs, host       string
	secrets           []string
	aud, method, path string
	dims              []string
	requester, name   string
	window            time.Duration
	hasWindow         bool
	describe          string // for errors: "run as root on hz"
}

// Covers is nil when s is in scope, else an ErrOutOfScope naming why.
func (s Scope) covers(o subject) error {
	for i, r := range s.Deny {
		if r.hits(o) {
			return fmt.Errorf("%w: deny rule %d hits %s", ErrOutOfScope, i, o.describe)
		}
	}
	var why []string
	for i, r := range s.Allow {
		reason := r.allows(o)
		if reason == "" {
			return nil
		}
		why = append(why, fmt.Sprintf("allow rule %d: %s", i, reason))
	}
	if len(why) == 0 {
		return fmt.Errorf("%w: the scope allows nothing (%s)", ErrOutOfScope, o.describe)
	}
	return fmt.Errorf("%w: no allow rule covers %s (%s)", ErrOutOfScope, o.describe, strings.Join(why, "; "))
}

// allows is "" when r covers o, else why not.
func (r Rule) allows(o subject) string {
	if r.Kind != ScopeAny && r.Kind != o.kind {
		return "kind " + r.Kind
	}
	if r.Kind == ScopeAny && o.kind == ScopeKeys {
		return "kind * does not cover keys (a rule must name it)"
	}
	one := func(field string, l []string, v string, match func(p, v string) bool) string {
		if l == nil || slices.ContainsFunc(l, func(p string) bool { return match(p, v) }) {
			return ""
		}
		return fmt.Sprintf("%s %q not allowed", field, v)
	}
	every := func(field string, l []string, vs []string, match func(p, v string) bool) string {
		for _, v := range vs {
			if m := one(field, l, v, match); m != "" {
				return m
			}
		}
		return ""
	}
	var checks []string
	switch o.kind {
	case ScopeRun:
		checks = []string{one("run_as", r.RunAs, o.runAs, glob), one("host", r.Hosts, o.host, hostGlob), every("secret", r.Secrets, o.secrets, glob)}
	case ScopePermit:
		checks = []string{one("aud", r.Aud, o.aud, exact), one("method", r.Methods, o.method, exact), one("path", r.Paths, o.path, pathAllows)}
	case ScopeProfile:
		checks = []string{every("dimension", r.Dimensions, o.dims, dimGlob)}
	case ScopeProposal:
		checks = []string{one("requester", r.Requesters, o.requester, glob), one("name", r.Names, o.name, glob)}
	}
	for _, c := range checks {
		if c != "" {
			return c
		}
	}
	if r.MaxTTL > 0 && o.hasWindow && o.window > r.MaxTTL {
		return fmt.Sprintf("a window of %v is over max_ttl %v", o.window, r.MaxTTL)
	}
	return ""
}

// hits reports whether deny rule r hits o: its kind, and every limit it
// sets holds a value of o's.
func (r Rule) hits(o subject) bool {
	if r.Kind != ScopeAny && r.Kind != o.kind {
		return false
	}
	one := func(l []string, v string, match func(p, v string) bool) bool {
		return l == nil || slices.ContainsFunc(l, func(p string) bool { return match(p, v) })
	}
	anyOf := func(l []string, vs []string, match func(p, v string) bool) bool {
		return l == nil || slices.ContainsFunc(vs, func(v string) bool { return one(l, v, match) })
	}
	switch o.kind {
	case ScopeRun:
		return one(r.RunAs, o.runAs, glob) && one(r.Hosts, o.host, hostGlob) && anyOf(r.Secrets, o.secrets, glob)
	case ScopePermit:
		overlap := func(p, v string) bool { return pathAllows(p, v) || pathAllows(v, p) }
		return one(r.Aud, o.aud, exact) && one(r.Methods, o.method, exact) && one(r.Paths, o.path, overlap)
	case ScopeProfile:
		return anyOf(r.Dimensions, o.dims, dimGlob)
	case ScopeProposal:
		return one(r.Requesters, o.requester, glob) && one(r.Names, o.name, glob)
	case ScopeKeys:
		return true // no limits: a deny of keys (or of *) is every key list
	}
	return false
}

func exact(p, v string) bool { return p == v }

// glob matches v against p, where * is any run of characters (empty too)
// and everything else is literal.
func glob(p, v string) bool {
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == v
	}
	if !strings.HasPrefix(v, parts[0]) {
		return false
	}
	v = v[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(v, mid)
		if i < 0 {
			return false
		}
		v = v[i+len(mid):]
	}
	return len(v) >= len(last) && strings.HasSuffix(v, last)
}

func hostGlob(p, v string) bool { return glob(strings.ToLower(p), strings.ToLower(v)) }

// dimGlob matches a profile change's dimension segment by segment: the
// same number of "."-separated segments, * within one segment. A trailing
// "#<n>" (a chunk index) is dropped first.
func dimGlob(p, v string) bool {
	if i := strings.LastIndexByte(v, '#'); i >= 0 && i+1 < len(v) && strings.Trim(v[i+1:], "0123456789") == "" {
		v = v[:i]
	}
	ps, vs := strings.Split(p, "."), strings.Split(v, ".")
	if len(ps) != len(vs) {
		return false
	}
	for i := range ps {
		if !glob(ps[i], vs[i]) {
			return false
		}
	}
	return true
}

// ── subjects: each signed body as a scope sees it ──

func windowOf(nb, na string) (time.Duration, bool) {
	a, err1 := time.Parse(time.RFC3339, nb)
	b, err2 := time.Parse(time.RFC3339, na)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return b.Sub(a), true
}

func (g RunGrant) subject() subject {
	w, ok := windowOf(g.NotBefore, g.NotAfter)
	return subject{kind: ScopeRun, runAs: g.RunAs, host: g.Host, secrets: g.Secrets, window: w, hasWindow: ok,
		describe: fmt.Sprintf("a run as %s on %s", g.RunAs, g.Host)}
}

func (p PermitBody) subject() subject {
	w, ok := windowOf(p.NotBefore, p.NotAfter)
	return subject{kind: ScopePermit, aud: p.Aud, method: p.Method, path: p.Path, window: w, hasWindow: ok,
		describe: fmt.Sprintf("a permit for %s %s%s", p.Method, p.Aud, p.Path)}
}

func (b ProfileGrantBody) subject() subject {
	w, ok := windowOf(b.NotBefore, b.NotAfter)
	dims := make([]string, len(b.Changes))
	for i, c := range b.Changes {
		dims[i] = c.Dimension
	}
	return subject{kind: ScopeProfile, dims: dims, window: w, hasWindow: ok,
		describe: fmt.Sprintf("a profile grant of %s", strings.Join(dims, ", "))}
}

func (p ProposalBody) subject() subject {
	return subject{kind: ScopeProposal, requester: p.Requester, name: p.Name,
		describe: fmt.Sprintf("an admission of %q for %s", p.Name, p.Requester)}
}

// ── pins: a verifier's keys and scopes ──

// Pin is one key a verifier honours, and what it honours it for.
type Pin struct {
	Pub   ed25519.PublicKey
	Scope Scope
	// NotAfter, set, is when the verifier stops honouring the key
	// (KeyList's not_after; a hand-placed pin may carry it too). Pins.At
	// drops it from then: an expired key is not pinned at all.
	NotAfter time.Time
}

// Pins is a verifier's whole trust in trust's keys: exec.json's keys,
// TrustKeys.Keys, trustisolation's Options.Pins.
type Pins []Pin

type pinWire struct {
	Pub      string          `json:"pub"`
	Scope    json.RawMessage `json:"scope"`
	NotAfter string          `json:"not_after,omitempty"`
}

type pinsWire struct {
	Keys []pinWire `json:"keys"`
}

// Validate refuses a pin that is not an Ed25519 key, an invalid scope, or
// two pins with one key id.
func (p Pins) Validate() error {
	seen := map[string]bool{}
	for i, k := range p {
		if len(k.Pub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: pin %d: not an Ed25519 public key", ErrInvalid, i)
		}
		if err := k.Scope.Validate(); err != nil {
			return fmt.Errorf("pin %d (%s): %w", i, KeyID(k.Pub), err)
		}
		id := KeyID(k.Pub)
		if seen[id] {
			return fmt.Errorf("%w: pin %d: key %s is pinned twice", ErrInvalid, i, id)
		}
		seen[id] = true
	}
	return nil
}

// ParsePins reads the pin file format, strictly:
//
//	{"keys":[{"pub":"<base64 Ed25519>","scope":{...}}, ...]}
func ParsePins(b []byte) (Pins, error) {
	var w pinsWire
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("%w: pins: %v", ErrInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: pins: one JSON object", ErrInvalid)
	}
	return pinsOf(w.Keys)
}

func pinsOf(ws []pinWire) (Pins, error) {
	var p Pins
	for i, k := range ws {
		pub, err := base64.StdEncoding.DecodeString(k.Pub)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: pin %d: pub is not a base64 Ed25519 public key", ErrInvalid, i)
		}
		if len(k.Scope) == 0 {
			return nil, fmt.Errorf("%w: pin %d: no scope (an empty scope is {})", ErrInvalid, i)
		}
		sc, err := ParseScope(k.Scope)
		if err != nil {
			return nil, fmt.Errorf("pin %d: %w", i, err)
		}
		var na time.Time
		if k.NotAfter != "" {
			if na, err = time.Parse(time.RFC3339, k.NotAfter); err != nil || na.UTC().Format(time.RFC3339) != k.NotAfter {
				return nil, fmt.Errorf("%w: pin %d: not_after %q: RFC 3339, UTC, whole seconds", ErrInvalid, i, k.NotAfter)
			}
		}
		p = append(p, Pin{Pub: ed25519.PublicKey(pub), Scope: sc, NotAfter: na})
	}
	return p, p.Validate()
}

func (p Pins) wire() []pinWire {
	out := make([]pinWire, 0, len(p))
	for _, k := range p {
		w := pinWire{Pub: base64.StdEncoding.EncodeToString(k.Pub), Scope: k.Scope.Canonical()}
		if !k.NotAfter.IsZero() {
			w.NotAfter = k.NotAfter.UTC().Format(time.RFC3339)
		}
		out = append(out, w)
	}
	return out
}

// JSON is the pin file: {"keys":[...]}, canonical, with a newline.
func (p Pins) JSON() []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pinsWire{Keys: p.wire()}); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// MarshalJSON is the list alone ([{"pub":...,"scope":...}]): the form of
// exec.json's "keys".
func (p Pins) MarshalJSON() ([]byte, error) { return json.Marshal(p.wire()) }

// UnmarshalJSON reads the list alone, strictly.
func (p *Pins) UnmarshalJSON(b []byte) error {
	var ws []pinWire
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ws); err != nil {
		return fmt.Errorf("%w: keys: %v", ErrInvalid, err)
	}
	got, err := pinsOf(ws)
	if err != nil {
		return err
	}
	*p = got
	return nil
}

// At is the pins honoured at now: every pin but those whose NotAfter has
// passed. Every verifier with expiring pins verifies through it (KeyRing.Pins
// does), so an expired key is dropped at use time, not at some later edit.
func (p Pins) At(now time.Time) Pins {
	out := make(Pins, 0, len(p))
	for _, k := range p {
		if k.NotAfter.IsZero() || now.Before(k.NotAfter) {
			out = append(out, k)
		}
	}
	return out
}

// find is the pin with key id kid.
func (p Pins) find(kid string) (Pin, bool) {
	for _, k := range p {
		if KeyID(k.Pub) == kid {
			return k, true
		}
	}
	return Pin{}, false
}

// keyOf reads the "key" field of canon, unverified: it only picks the pin
// whose key the signature must then verify by.
func keyOf(canon []byte) string {
	var k struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(canon, &k)
	return k.Key
}

// verify is the signature half of every parser: the pin canon names, and
// its key's signature over domain‖canon.
func (p Pins) verify(kind string, canon, sig []byte) (Pin, error) {
	kid := keyOf(canon)
	pin, ok := p.find(kid)
	if !ok {
		return Pin{}, &NotPinnedError{Kind: kind, Key: kid}
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pin.Pub, append([]byte(domainOf[kind]), canon...), sig) {
		return Pin{}, fmt.Errorf("the %s's signature is not pinned key %s's", kind, kid)
	}
	return pin, nil
}
