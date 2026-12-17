package keypart

// Public is a split key's public package: what every party checks a part,
// a share and a signature against, and what is safe to show anyone.
//
// Its JSON is iodesystems/trust's frostPublicJSON (split.go), the shape
// its page and state file use, plus the minisign key ID:
//
//	{"commitments": [GROUP, COEF], "verifying": {"1": V1, "2": V2, "3": V3}, "minisign_id": "HEX16"}
//
// GROUP, COEF and Vi are 32-byte points in standard base64 (padded).
// GROUP is the Ed25519 public key; COEF the commitment to the dealing
// polynomial's coefficient (f(x) = s + a·x, COEF = a·G); Vi = f(i)·G, part
// i's verifying share. minisign_id is the minisign key ID (16 upper-case
// hex digits, as minisign prints it), so a split product key and its
// signature files agree; a split that only signs trust objects still has
// one (random at a generate split), so every split is named the same way.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/iodesystems/agentkit/trust"
)

// Public is a split key's public package.
type Public struct {
	Group      ed25519.PublicKey // the Ed25519 public key (32 bytes): commitments[0]
	Coef       [32]byte          // commitments[1]
	Verifying  [3][32]byte       // part i's verifying share is Verifying[i-1]
	MinisignID [8]byte           // as stored in minisign files (little-endian)
}

// KeyID is the key's trust key ID (trust.KeyID of Group): the name trust,
// its pins and Decision.Key use.
func (p Public) KeyID() string { return trust.KeyID(p.Group) }

// MinisignIDString is the minisign key ID as minisign prints it: the
// little-endian 64-bit number in upper-case hex, always 16 digits.
func (p Public) MinisignIDString() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(p.MinisignID[:]))
}

// ParseMinisignID reads a minisign key ID as MinisignIDString prints it.
func ParseMinisignID(s string) ([8]byte, error) {
	var id [8]byte
	if len(s) != 16 || strings.ToUpper(s) != s {
		return id, invalid("minisign key ID %q: 16 upper-case hex digits", s)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return id, invalid("minisign key ID %q: 16 upper-case hex digits", s)
	}
	// Printed most significant byte first; stored little-endian.
	for i := range 8 {
		id[i] = b[7-i]
	}
	return id, nil
}

// Check verifies the package is a 2-of-3 split's: every point decodes and
// is not of small order, and Verifying[i-1] = GROUP + i·COEF for i = 1..3
// (the shares lie on one line through the group key). A package that
// fails is refused everywhere it is read.
func (p Public) Check() error { return p.check() }

// publicJSON is the wire and state-file shape (iodesystems/trust's
// frostPublicJSON, with minisign_id).
type publicJSON struct {
	Commitments []string          `json:"commitments"`
	Verifying   map[string]string `json:"verifying"`
	MinisignID  string            `json:"minisign_id,omitempty"`
}

// MarshalJSON writes the package as trust's frostPublicJSON plus
// minisign_id.
func (p Public) MarshalJSON() ([]byte, error) {
	j := publicJSON{Verifying: map[string]string{}, MinisignID: p.MinisignIDString()}
	if len(p.Group) != ed25519.PublicKeySize {
		return nil, invalid("public package: no group key")
	}
	j.Commitments = []string{base64.StdEncoding.EncodeToString(p.Group), base64.StdEncoding.EncodeToString(p.Coef[:])}
	for i, v := range p.Verifying {
		j.Verifying[fmt.Sprint(i+1)] = base64.StdEncoding.EncodeToString(v[:])
	}
	return json.Marshal(j)
}

// UnmarshalJSON reads the package strictly and Checks it. minisign_id may
// be absent (iodesystems/trust's state keeps the key ID beside it):
// ImportTrustSplit supplies it then.
func (p *Public) UnmarshalJSON(b []byte) error {
	var j publicJSON
	if err := strictJSON(b, &j); err != nil {
		return invalid("public package: %v", err)
	}
	got, err := j.parse()
	if err != nil {
		return err
	}
	*p = got
	return nil
}

func (j publicJSON) parse() (Public, error) {
	var p Public
	if len(j.Commitments) != 2 {
		return p, invalid("public package: a 2-of-3 split has 2 commitments, not %d", len(j.Commitments))
	}
	g, err := b64point(j.Commitments[0])
	if err != nil {
		return p, invalid("public package: the group key: %v", err)
	}
	p.Group = ed25519.PublicKey(g[:])
	if p.Coef, err = b64point(j.Commitments[1]); err != nil {
		return p, invalid("public package: the coefficient: %v", err)
	}
	if len(j.Verifying) != 3 {
		return p, invalid("public package: a 2-of-3 split has 3 verifying shares, not %d", len(j.Verifying))
	}
	for i := 1; i <= 3; i++ {
		v, ok := j.Verifying[fmt.Sprint(i)]
		if !ok {
			return p, invalid("public package: no verifying share for part %d (the parts are \"1\", \"2\", \"3\")", i)
		}
		if p.Verifying[i-1], err = b64point(v); err != nil {
			return p, invalid("public package: part %d's verifying share: %v", i, err)
		}
	}
	if j.MinisignID != "" {
		if p.MinisignID, err = ParseMinisignID(j.MinisignID); err != nil {
			return p, err
		}
	}
	return p, p.check()
}

// b64point is 32 bytes of standard, padded base64 (a point or a scalar).
func b64point(s string) ([32]byte, error) {
	var out [32]byte
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("not 32 bytes of standard base64")
	}
	copy(out[:], b)
	return out, nil
}
