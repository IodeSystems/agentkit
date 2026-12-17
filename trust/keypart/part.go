package keypart

// Parts: the secret halves, and the ONE text form a part leaves in.
//
// A part is a Shamir share of the Ed25519 secret scalar: part i = f(i)
// for f(x) = s + a·x. Part 1 is the host's (HostPart); parts 2 and 3 are
// a person's (Part): the device's and the backup. Neither type has an
// exported field, and neither can be encoded by accident: MarshalJSON and
// MarshalText answer ErrSecret, and fmt prints "keypart: part N of KEY
// (secret)". The near miss this guards (iodesystems/trust c19fc3e) was a
// part pasted into a reason box and sent with the decision: so a part's
// text exists only through WritePart and ReadPart, on an io.Writer and an
// io.Reader (a file, a password manager's fill, stdin without echo),
// never as a string a flag or a form field could carry.
//
// The text form, v1, is iodesystems/trust's (web/split.mjs partText),
// byte for byte, so a part saved in a password manager by trust's page
// fills here unchanged:
//
//	trust-part-v1.<base64url, unpadded, of {"v":1,"key":"<MINISIGN KEY ID>","part":N,"share":"<standard base64 of 32 bytes>"}>

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// PartPrefix begins every part's text.
const PartPrefix = "trust-part-v1."

// maxPartText bounds what ReadPart reads: a part's text is ~130 bytes.
const maxPartText = 4096

// Part is part 2 (the device's) or 3 (the backup) of a split key.
type Part struct {
	key   [8]byte // minisign key ID, as stored
	n     int     // 2 or 3
	share [32]byte
}

// Number is the part's number: 2 or 3.
func (p *Part) Number() int { return p.n }

// MinisignID is the minisign key ID of the key it is a part of.
func (p *Part) MinisignID() string { return minisignIDString(p.key) }

// Check verifies p is part p.Number() of pub: same minisign key ID, and
// share·G is that part's verifying share. Every use of a part checks it
// first, so a part of another key, or part 3 filled as part 2, fails with
// a message naming what it is.
func (p *Part) Check(pub Public) error { return p.check(pub) }

// Zero overwrites the share. Go cannot promise no copy survives (the
// runtime moves memory), so this is hygiene, not a guarantee.
func (p *Part) Zero() { clear(p.share[:]) }

func (p *Part) String() string {
	if p == nil {
		return "keypart: no part"
	}
	return fmt.Sprintf("keypart: part %d of %s (secret)", p.n, minisignIDString(p.key))
}
func (p *Part) GoString() string                 { return p.String() }
func (p *Part) Format(f fmt.State, _ rune)       { io.WriteString(f, p.String()) }
func (p *Part) MarshalJSON() ([]byte, error)     { return nil, ErrSecret }
func (p *Part) MarshalText() ([]byte, error)     { return nil, ErrSecret }
func (p *Part) UnmarshalJSON([]byte) error       { return ErrSecret }
func (p *Part) UnmarshalText([]byte) error       { return ErrSecret }
func (h *HostPart) MarshalJSON() ([]byte, error) { return nil, ErrSecret }
func (h *HostPart) MarshalText() ([]byte, error) { return nil, ErrSecret }
func (h *HostPart) UnmarshalJSON([]byte) error   { return ErrSecret }
func (h *HostPart) UnmarshalText([]byte) error   { return ErrSecret }

// HostPart is part 1 of a split key: the host's half, held in a KeyStore.
// Alone it signs nothing.
type HostPart struct {
	key   [8]byte
	share [32]byte
}

// Secret is the part's 32 bytes, for a KeyStore's own storage ONLY (the
// file store keeps it in a 0600 file; a database store in its own
// encrypted column). Anything else that wants the bytes is a mistake.
func (h *HostPart) Secret() []byte { return bytes.Clone(h.share[:]) }

func (h *HostPart) String() string {
	if h == nil {
		return "keypart: no host part"
	}
	return fmt.Sprintf("keypart: part 1 of %s (secret)", minisignIDString(h.key))
}
func (h *HostPart) GoString() string           { return h.String() }
func (h *HostPart) Format(f fmt.State, _ rune) { io.WriteString(f, h.String()) }

// AcceptHostPart takes b as part 1 of pub: 32 bytes, a canonical scalar,
// b·G = pub's verifying share 1. Part 2 or 3 given here (the device's
// part pasted into the host's slot) is refused NAMING it:
// ErrPartMisplaced, "this is part 2 of KEY: it belongs on your device".
func AcceptHostPart(pub Public, b []byte) (*HostPart, error) { return acceptHostPart(pub, b) }

// WritePart writes p's text (trust-part-v1.) to w, and a newline: the
// only way a part's text is made.
func WritePart(w io.Writer, p *Part) error {
	if p == nil || (p.n != 2 && p.n != 3) {
		return invalid("WritePart: no part 2 or 3")
	}
	j, err := json.Marshal(partJSON{V: 1, Key: minisignIDString(p.key), Part: p.n, Share: base64.StdEncoding.EncodeToString(p.share[:])})
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, PartPrefix+base64.RawURLEncoding.EncodeToString(j)+"\n")
	clear(j)
	return err
}

// partJSON is the text's payload, fields in trust's order (v, key, part,
// share: JSON.stringify's, which is what makes the text byte-identical).
type partJSON struct {
	V     int    `json:"v"`
	Key   string `json:"key"`
	Part  int    `json:"part"`
	Share string `json:"share"`
}

// ReadPart reads one part's text from r (surrounding white space
// allowed, at most 4 KiB): part 2 or 3, a canonical scalar. It does not
// know the key: Part.Check against the Public before using it. Part 1's
// text (trust never made one, but a hand-made one) is refused: the host
// part goes through AcceptHostPart.
func ReadPart(r io.Reader) (*Part, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxPartText+1))
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if len(b) > maxPartText {
		return nil, invalid("a part's text is ~130 bytes, not over %d", maxPartText)
	}
	return parsePartText(string(bytes.TrimSpace(b)))
}

func parsePartText(t string) (*Part, error) {
	const damaged = "this part's text is damaged: fill it again from your password manager"
	rest, ok := strings.CutPrefix(t, PartPrefix)
	if !ok {
		return nil, invalid("this is not a part of a split key (a part's text starts %s)", PartPrefix)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil {
		return nil, invalid("%s", damaged)
	}
	defer clear(raw)
	var j partJSON
	if err := strictJSON(raw, &j); err != nil || j.V != 1 {
		return nil, invalid("%s", damaged)
	}
	if j.Part == 1 {
		return nil, fmt.Errorf("%w: this is part 1 of %s, the host's part: it is given to the host once, at the split, not filled here", ErrPartMisplaced, j.Key)
	}
	if j.Part != 2 && j.Part != 3 {
		return nil, invalid("%s", damaged)
	}
	id, err := ParseMinisignID(j.Key)
	if err != nil {
		return nil, invalid("%s", damaged)
	}
	s, err := b64point(j.Share)
	if err != nil || !canonicalScalar(s[:]) {
		return nil, invalid("%s", damaged)
	}
	return &Part{key: id, n: j.Part, share: s}, nil
}

// Deal splits a key 2-of-3 HERE: a new one (seed nil), or the Ed25519 key
// whose 32-byte seed is seed ("convert": the RFC 8032 clamped scalar is
// what is shared, so the public key is unchanged). minisignID is the key
// ID to name it by (zero: random). It is for tests and the offline CLI: a
// host app never deals, the device does, so the whole key never exists
// on the host.
func Deal(seed []byte, minisignID [8]byte) (Public, *HostPart, [2]*Part, error) {
	return deal(seed, minisignID)
}

func minisignIDString(id [8]byte) string { return Public{MinisignID: id}.MinisignIDString() }
