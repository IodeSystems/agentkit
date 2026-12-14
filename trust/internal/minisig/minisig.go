// Package minisig is the ONE strict parser of minisign's text formats,
// shared by agentkit/trust (which verifies a signature an embedder's own
// ceremony made: Authority.Signed) and the nested module
// github.com/iodesystems/agentkit/trust/minisign (which reads, writes and
// makes them). It is internal: the import path, not the module, decides
// who may import it, and both live under agentkit/trust.
//
// It is standard library only. Parsing a signature needs no BLAKE2b, and
// neither does verifying a PREHASHED one when the prehash is already in
// hand (a sign ask carries it): the signature is Ed25519 over those 64
// bytes, and the global signature is Ed25519 over signature | trusted
// comment. Hashing a file, and the secret key's scrypt and checksum,
// stay in the nested module.
//
// Errors are plain details ("signature file: 3 lines, want 4"); each
// caller wraps them in its own sentinel (minisign.ErrFormat,
// trust.ErrBadSignature).
package minisig

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The two-byte algorithm tags.
const (
	AlgPrehashed = "ED" // a prehashed signature's: over the file's BLAKE2b-512
	AlgLegacy    = "Ed" // a key's algorithm, and a legacy signature's: over the whole file
)

// The comment line prefixes.
const (
	UntrustedPrefix = "untrusted comment: "
	TrustedPrefix   = "trusted comment: "
)

// The comment bounds: the reference tool reads each line into a buffer
// of 1024 bytes (untrusted) or 8192 bytes (trusted), prefix, newline and
// terminator included, so a longer one is a file the tool cannot read.
const (
	MaxUntrustedComment = 1024 - len(UntrustedPrefix) - 2
	MaxTrustedComment   = 8192 - len(TrustedPrefix) - 2
)

// SigLen is a signature line's decoded length: alg | key ID | signature.
const SigLen = 2 + 8 + ed25519.SignatureSize

// Sig is a parsed signature file. Nothing in it is verified.
type Sig struct {
	Alg       string                      // AlgPrehashed or AlgLegacy
	KeyID     [8]byte                     // as stored (little-endian)
	Signature [ed25519.SignatureSize]byte // over the prehash (ED) or the file (Ed)
	Untrusted string
	Trusted   string
	Global    [ed25519.SignatureSize]byte // over Signature | Trusted
}

// Parse reads a signature file strictly: exactly its four lines (a final
// newline optional, nothing after it, no carriage return), canonical
// base64 of the exact lengths, a known algorithm, and bounded comments
// with no control character but a tab.
func Parse(data []byte) (Sig, error) {
	var s Sig
	lines, err := SplitLines(data, 4)
	if err != nil {
		return s, fmt.Errorf("signature file: %v", err)
	}
	if s.Untrusted, err = Comment(lines[0], UntrustedPrefix, MaxUntrustedComment); err != nil {
		return s, fmt.Errorf("signature file: %v", err)
	}
	b, err := DecodeExact(lines[1], SigLen)
	if err != nil {
		return s, fmt.Errorf("signature: %v", err)
	}
	s.Alg = string(b[:2])
	if s.Alg != AlgPrehashed && s.Alg != AlgLegacy {
		return s, fmt.Errorf("signature algorithm %q: %q or %q", b[:2], AlgPrehashed, AlgLegacy)
	}
	copy(s.KeyID[:], b[2:10])
	copy(s.Signature[:], b[10:])
	if s.Trusted, err = Comment(lines[2], TrustedPrefix, MaxTrustedComment); err != nil {
		return s, fmt.Errorf("signature file: %v", err)
	}
	g, err := DecodeExact(lines[3], ed25519.SignatureSize)
	if err != nil {
		return s, fmt.Errorf("global signature: %v", err)
	}
	copy(s.Global[:], g)
	return s, nil
}

// GlobalMessage is what the global signature signs: the signature, then
// the trusted comment.
func GlobalMessage(sig [ed25519.SignatureSize]byte, trusted string) []byte {
	return append(append(make([]byte, 0, len(sig)+len(trusted)), sig[:]...), trusted...)
}

// KeyIDString is a key ID as the reference tool prints it: the
// little-endian 64-bit number in upper-case hex, ALWAYS 16 digits
// ("%016" PRIX64): "minisign public key 00E711E9FA149B8C". Dropping the
// leading zeros gives a string no key file, signature comment or user's
// pin ever shows, so one key in sixteen would never compare equal.
func KeyIDString(id [8]byte) string { return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:])) }

// SplitLines is data's n lines: "\n" only, a final newline optional,
// nothing after the last.
func SplitLines(data []byte, n int) ([]string, error) {
	s := string(data)
	if strings.ContainsRune(s, '\r') {
		return nil, errors.New("a carriage return: lines end in \\n only")
	}
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) != n {
		return nil, fmt.Errorf("%d lines, want %d (nothing after the last)", len(lines), n)
	}
	return lines, nil
}

// Comment is line's comment after prefix: at most max bytes, no control
// character but a tab (the reference tool keeps comments as C strings: a
// NUL would cut what it shows from what is signed).
func Comment(line, prefix string, max int) (string, error) {
	c, ok := strings.CutPrefix(line, prefix)
	if !ok {
		return "", fmt.Errorf("the line does not begin %q", prefix)
	}
	if err := CheckComment(c, max); err != nil {
		return "", err
	}
	return c, nil
}

// CheckComment is Comment's rule on a comment alone.
func CheckComment(c string, max int) error {
	if len(c) > max {
		return fmt.Errorf("a comment of %d bytes: at most %d", len(c), max)
	}
	for i := 0; i < len(c); i++ {
		if b := c[i]; (b < 0x20 && b != '\t') || b == 0x7f {
			return fmt.Errorf("a control character (0x%02x) in a comment", b)
		}
	}
	return nil
}

// DecodeExact is line's canonical standard base64, n bytes exactly.
func DecodeExact(line string, n int) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil {
		return nil, fmt.Errorf("base64: %v", err)
	}
	if len(b) != n {
		return nil, fmt.Errorf("%d bytes, want %d", len(b), n)
	}
	// Strict refuses non-zero padding bits, so one value has one line;
	// the newlines and carriage returns a decoder skips never get here
	// (SplitLines).
	return b, nil
}
