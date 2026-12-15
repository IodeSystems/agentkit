package trust

// Key rotation by a signed, versioned key list (docs/trust.md "Rotating
// keys"). Before it, a verifier's pins were a hand edit: every host's
// exec.json "keys", every consumer's TrustKeys.Keys. A KeyList is those
// pins as one signed object:
//
//	{"v":1,"kind":"keys","version":N,"keys":[{"pub":...,"scope":{...},"not_after":...}],
//	 "issued_at":"...","key":"ed25519:..."}
//
// signed under DomainKeys by a key whose CURRENT pin on the verifier lets
// it sign `keys` (scope kind ScopeKeys, which * never covers). A verifier
// holds its hand-placed bootstrap pins and the newest list it accepted (a
// KeyRing); its effective pins are the list's keys once it has one, its
// bootstrap pins before, less every key past its not_after. A newer list
// is accepted only when:
//
//   - a key of the effective pins signed it, and that pin lets it sign keys;
//   - it parses strictly (one canonical encoding, every scope valid, keys
//     sorted by key id, at least one key that may sign the next list);
//   - its version is above the one held (an old list replayed to bring
//     back a retired key is ErrRollback; so is a different list under the
//     version held: two lists of one version is a signer that equivocates).
//
// Why the version, not issued_at, orders lists: a clock is the signer's
// claim, a counter the verifier's own memory. Why a list REPLACES the
// bootstrap pins rather than adding to them: rotation must be able to
// drop a key, and a bootstrap key that could never be dropped is the key
// rotation exists to retire. The bootstrap is where the first list's signer
// comes from, and nothing after.
//
// The lockout lesson (iodesystems/trust, 2026-12-14) is rotation.go's: the
// list is phase (a) of two, and the Authority refuses phase (b) until the
// hosts that claim report it.

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Key list limits.
const (
	// MaxKeyListKeys bounds one list's keys.
	MaxKeyListKeys = 64
	// MaxKeyListVersion is the largest version: 2^53-1, so every JSON
	// reader (one that reads numbers as doubles too) reads it exactly.
	MaxKeyListVersion = 1<<53 - 1
)

var keyIDRE = regexp.MustCompile(`^ed25519:[0-9a-f]{16}$`)

// KeyList is a verifier's pins as trust signs them: Keys replaces the
// pins of every verifier that accepts it.
type KeyList struct {
	V        int // 1
	Kind     string
	Version  uint64
	Keys     Pins
	IssuedAt time.Time
	// Key is the signer's KeyID (covered by the signature).
	Key string
}

// keyListWire is the canonical encoding's field order.
type keyListWire struct {
	V        int       `json:"v"`
	Kind     string    `json:"kind"`
	Version  uint64    `json:"version"`
	Keys     []pinWire `json:"keys"`
	IssuedAt string    `json:"issued_at"`
	Key      string    `json:"key"`
}

// sortedPins is p ordered by key id: a list's one order.
func sortedPins(p Pins) Pins {
	out := slices.Clone(p)
	slices.SortFunc(out, func(a, b Pin) int { return strings.Compare(KeyID(a.Pub), KeyID(b.Pub)) })
	return out
}

// Canonical is the list's one encoding: the fields in the order above,
// the keys sorted by key id, each scope canonical, times RFC 3339 UTC in
// whole seconds, no spaces, no HTML escaping.
func (l KeyList) Canonical() []byte {
	w := keyListWire{V: l.V, Kind: l.Kind, Version: l.Version, Keys: sortedPins(l.Keys).wire(),
		IssuedAt: l.IssuedAt.UTC().Format(time.RFC3339), Key: l.Key}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(w); err != nil {
		panic(err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

func (l KeyList) subject() subject {
	return subject{kind: ScopeKeys, describe: fmt.Sprintf("a key list (version %d)", l.Version)}
}

// NewKeyList is version's list of keys, issued at now, not yet naming a
// signer (SignKeyList or the Authority's draft sets Key).
func NewKeyList(version uint64, keys Pins, now time.Time) KeyList {
	return KeyList{V: 1, Kind: ScopeKeys, Version: version, Keys: sortedPins(keys), IssuedAt: now.UTC().Truncate(time.Second)}
}

// check is a list's own rules, past the encoding.
func (l KeyList) check() error {
	switch {
	case l.V != 1 || l.Kind != ScopeKeys:
		return fmt.Errorf("%w: key list: v%d %q, not a v1 keys list", ErrInvalid, l.V, l.Kind)
	case l.Version < 1 || l.Version > MaxKeyListVersion:
		return fmt.Errorf("%w: key list: version %d: 1..2^53-1", ErrInvalid, l.Version)
	case len(l.Keys) == 0:
		return fmt.Errorf("%w: key list: no keys (a host that accepted it would honour nothing)", ErrInvalid)
	case len(l.Keys) > MaxKeyListKeys:
		return fmt.Errorf("%w: key list: %d keys, at most %d", ErrInvalid, len(l.Keys), MaxKeyListKeys)
	case !keyIDRE.MatchString(l.Key):
		return fmt.Errorf("%w: key list: key %q is not a key id", ErrInvalid, l.Key)
	}
	if err := l.Keys.Validate(); err != nil {
		return fmt.Errorf("key list: %w", err)
	}
	// A list no key of which may sign keys is the last list a host would
	// ever accept: every later rotation would be a hand edit again.
	if !slices.ContainsFunc(l.Keys, func(p Pin) bool { return p.Scope.MaySign(ScopeKeys) }) {
		return fmt.Errorf("%w: key list: no key may sign keys: no later list could ever replace it", ErrInvalid)
	}
	return nil
}

// ParseKeyList reads canon strictly, signature unchecked: one JSON
// object, no unknown field, every check of a list, and canon its
// canonical encoding byte for byte. Pins.Accept is what checks the
// signature; this alone is for bytes the caller already trusts (its own
// root-owned copy of a list it accepted).
func ParseKeyList(canon []byte) (KeyList, error) {
	var w keyListWire
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return KeyList{}, fmt.Errorf("%w: key list: %v", ErrInvalid, err)
	}
	if dec.More() {
		return KeyList{}, fmt.Errorf("%w: key list: one JSON object", ErrInvalid)
	}
	keys, err := pinsOf(w.Keys)
	if err != nil {
		return KeyList{}, fmt.Errorf("key list: %w", err)
	}
	at, err := time.Parse(time.RFC3339, w.IssuedAt)
	if err != nil {
		return KeyList{}, fmt.Errorf("%w: key list: issued_at %q", ErrInvalid, w.IssuedAt)
	}
	l := KeyList{V: w.V, Kind: w.Kind, Version: w.Version, Keys: keys, IssuedAt: at, Key: w.Key}
	if err := l.check(); err != nil {
		return KeyList{}, err
	}
	if !bytes.Equal(l.Canonical(), canon) {
		return KeyList{}, fmt.Errorf("%w: key list: not in its canonical encoding (keys sorted by key id, scopes canonical, times UTC)", ErrInvalid)
	}
	return l, nil
}

// SignKeyList is l's canonical bytes, naming s's key, and their signature
// by s over DomainKeys‖canon. s must be an Ed25519 signer that signs
// DomainKeys (a DomainSigner by default refuses it).
func SignKeyList(s crypto.Signer, l KeyList) (canon, sig []byte, err error) {
	pub, ok := s.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("%w: not an Ed25519 signer", ErrInvalid)
	}
	l.Key = KeyID(pub)
	if err := l.check(); err != nil {
		return nil, nil, err
	}
	canon = l.Canonical()
	sig, err = s.Sign(rand.Reader, append([]byte(DomainKeys), canon...), crypto.Hash(0))
	return canon, sig, err
}

// Accept checks a newer key list against p, the verifier's CURRENT
// effective pins, and the version it holds (after; 0: none yet): the
// signer is a key of p.At(now) whose pin lets it sign keys, the bytes are
// a strict list, and its version is above after (else ErrRollback). It
// returns the list and the pins it makes effective at now (its keys less
// any expired). It changes nothing: a KeyRing holds the result.
func (p Pins) Accept(canon, sig []byte, after uint64, now time.Time) (KeyList, Pins, error) {
	pin, err := p.At(now).verify(ScopeKeys, canon, sig)
	if err != nil {
		return KeyList{}, nil, err
	}
	l, err := ParseKeyList(canon)
	if err != nil {
		return KeyList{}, nil, err
	}
	if err := pin.Scope.covers(l.subject()); err != nil {
		return KeyList{}, nil, fmt.Errorf("key %s: %w", l.Key, err)
	}
	if l.Version <= after {
		return KeyList{}, nil, fmt.Errorf("%w: version %d; version %d is held", ErrRollback, l.Version, after)
	}
	return l, l.Keys.At(now), nil
}

// SignedKeyList is a list as it travels and is stored: its canonical
// bytes and their signature (base64 in JSON).
type SignedKeyList struct {
	List      []byte `json:"list"`
	Signature []byte `json:"signature"`
}

// JSON is the stored form: {"list":...,"signature":...} and a newline.
func (s SignedKeyList) JSON() []byte {
	b, _ := json.Marshal(s)
	return append(b, '\n')
}

// ParseSignedKeyList reads the stored form strictly. The list inside is
// parsed (ParseKeyList), its signature not checked.
func ParseSignedKeyList(b []byte) (SignedKeyList, KeyList, error) {
	var s SignedKeyList
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, KeyList{}, fmt.Errorf("%w: signed key list: %v", ErrInvalid, err)
	}
	if dec.More() {
		return s, KeyList{}, fmt.Errorf("%w: signed key list: one JSON object", ErrInvalid)
	}
	if len(s.Signature) != ed25519.SignatureSize {
		return s, KeyList{}, fmt.Errorf("%w: signed key list: no Ed25519 signature", ErrInvalid)
	}
	l, err := ParseKeyList(s.List)
	return s, l, err
}

// ── what a verifier reports ──

// PinKey is one pinned key as a host reports it: its id and the kinds its
// pin lets it sign there.
type PinKey struct {
	ID    string   `json:"id"`
	Kinds []string `json:"kinds"`
}

// PinReport is a verifier's effective pins as it states them at a claim
// (run.claim, run.report, trust.keylist): the version of the list it
// holds (0: its bootstrap pins only), the hash of its effective pins
// (PinsHash), and each key with its kinds. trust records it per host and
// the rotation guard reads it; it is the host's word, which is all a guard
// against the OPERATOR's mistake needs (a host lying about its pins locks
// itself out).
type PinReport struct {
	Version uint64   `json:"version"`
	Hash    string   `json:"hash"`
	Keys    []PinKey `json:"keys"`
}

// ReportOf is p's report under version.
func ReportOf(p Pins, version uint64) PinReport {
	r := PinReport{Version: version, Hash: PinsHash(p), Keys: []PinKey{}}
	for _, k := range sortedPins(p) {
		r.Keys = append(r.Keys, PinKey{ID: KeyID(k.Pub), Kinds: k.Scope.kinds()})
	}
	return r
}

func (r PinReport) check() error {
	if len(r.Keys) > MaxKeyListKeys || r.Version > MaxKeyListVersion || len(r.Hash) > 80 {
		return fmt.Errorf("%w: pin report: too large", ErrInvalid)
	}
	for _, k := range r.Keys {
		if !keyIDRE.MatchString(k.ID) {
			return fmt.Errorf("%w: pin report: key %q", ErrInvalid, k.ID)
		}
		for _, kd := range k.Kinds {
			if !slices.Contains(scopeKinds, kd) {
				return fmt.Errorf("%w: pin report: kind %q", ErrInvalid, kd)
			}
		}
	}
	return nil
}

// pins reports whether the host pins key id for kind k.
func (r PinReport) pins(id, k string) bool {
	return slices.ContainsFunc(r.Keys, func(p PinKey) bool { return p.ID == id && slices.Contains(p.Kinds, k) })
}

// any reports whether the host pins some key for kind k.
func (r PinReport) any(k string) bool {
	return slices.ContainsFunc(r.Keys, func(p PinKey) bool { return slices.Contains(p.Kinds, k) })
}

// PinsHash names a set of pins: "sha256:" and the hex SHA-256 of their pin
// file (Pins.JSON) in key id order.
func PinsHash(p Pins) string {
	h := sha256.Sum256(sortedPins(p).JSON())
	return "sha256:" + hex.EncodeToString(h[:])
}

// ── a verifier's key state ──

// KeyRing is one verifier's key state: its bootstrap pins (hand-placed:
// exec.json's keys, a consumer's TrustKeys.Keys, trustisolation's
// Options.Pins) and the newest list it accepted. Safe for concurrent use.
type KeyRing struct {
	mu      sync.Mutex
	boot    Pins
	list    *SignedKeyList
	parsed  KeyList
	persist func(SignedKeyList) error
}

// NewKeyRing is a ring of bootstrap and, when not nil, the list accepted
// before (the verifier's own stored copy: parsed strictly, its signature
// NOT re-checked, since the key that signed it may be one only an earlier
// list held; the copy is as trusted as the bootstrap pins beside it).
// persist, when set, stores each newly accepted list BEFORE the ring
// takes it: a list the verifier could not keep is not honoured, so a
// restart never falls back to pins older than ones it used.
func NewKeyRing(bootstrap Pins, accepted *SignedKeyList, persist func(SignedKeyList) error) (*KeyRing, error) {
	if err := bootstrap.Validate(); err != nil {
		return nil, fmt.Errorf("bootstrap pins: %w", err)
	}
	r := &KeyRing{boot: slices.Clone(bootstrap), persist: persist}
	if accepted != nil {
		l, err := ParseKeyList(accepted.List)
		if err != nil {
			return nil, fmt.Errorf("the accepted key list: %w", err)
		}
		c := *accepted
		r.list, r.parsed = &c, l
	}
	return r, nil
}

// Pins is the effective pins at now: the accepted list's keys, else the
// bootstrap pins, less every key past its not_after.
func (r *KeyRing) Pins(now time.Time) Pins {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pinsLocked(now)
}

func (r *KeyRing) pinsLocked(now time.Time) Pins {
	if r.list != nil {
		return slices.Clone(r.parsed.Keys).At(now)
	}
	return slices.Clone(r.boot).At(now)
}

// Version is the accepted list's version (0: none).
func (r *KeyRing) Version() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.parsed.Version
}

// List is the accepted list (false: none).
func (r *KeyRing) List() (SignedKeyList, KeyList, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.list == nil {
		return SignedKeyList{}, KeyList{}, false
	}
	return *r.list, r.parsed, true
}

// Report is the ring's PinReport at now.
func (r *KeyRing) Report(now time.Time) PinReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReportOf(r.pinsLocked(now), r.parsed.Version)
}

// Accept takes s if it is newer (Pins.Accept against the effective pins
// and the version held), storing it first (persist). The list held,
// sent again, is no change (false, nil); any other list of a version not
// above it is ErrRollback.
func (r *KeyRing) Accept(s SignedKeyList, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.list != nil && bytes.Equal(r.list.List, s.List) {
		return false, nil
	}
	l, _, err := r.pinsLocked(now).Accept(s.List, s.Signature, r.parsed.Version, now)
	if err != nil {
		return false, err
	}
	c := SignedKeyList{List: slices.Clone(s.List), Signature: slices.Clone(s.Signature)}
	if r.persist != nil {
		if err := r.persist(c); err != nil {
			return false, fmt.Errorf("key list version %d is valid but could not be kept, so it is not honoured: %w", l.Version, err)
		}
	}
	r.list, r.parsed = &c, l
	return true, nil
}

// errNoList is KeyList's answer when trust has published none.
var errNoList = errors.New("trust: no key list is published")
