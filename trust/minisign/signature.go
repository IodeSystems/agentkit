package minisign

// Signatures: the .minisig file, signing (prehashed by default, legacy
// on request) and strict verification.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/blake2b"
)

// Algorithm is a signature's two-byte tag.
type Algorithm string

// The two algorithms.
const (
	// Prehashed ("ED") signs the file's BLAKE2b-512: the reference tool's
	// default since 0.11, and what Sign makes.
	Prehashed Algorithm = algED
	// Legacy ("Ed") signs the whole file.
	Legacy Algorithm = algEd
)

const sigLen = 2 + 8 + ed25519.SignatureSize

// DefaultUntrustedComment is the reference tool's.
const DefaultUntrustedComment = "signature from minisign secret key"

// Signature is a parsed signature file.
type Signature struct {
	Algorithm        Algorithm
	KeyID            KeyID
	Signature        [ed25519.SignatureSize]byte // over the prehash (ED) or the file (Ed)
	UntrustedComment string
	TrustedComment   string
	GlobalSignature  [ed25519.SignatureSize]byte // over Signature | TrustedComment
}

// Encode is the signature file, as the reference tool writes it.
func (s Signature) Encode() []byte {
	line := make([]byte, 0, sigLen)
	line = append(append(append(line, s.Algorithm...), s.KeyID[:]...), s.Signature[:]...)
	var b bytes.Buffer
	b.WriteString(untrustedPrefix + s.UntrustedComment + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(line) + "\n")
	b.WriteString(trustedPrefix + s.TrustedComment + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(s.GlobalSignature[:]) + "\n")
	return b.Bytes()
}

// ParseSignature reads a signature file strictly: exactly its four lines
// (a final newline optional, no carriage return), canonical base64 of
// the exact lengths, a known algorithm, and bounded comments with no
// control character but a tab. It does not verify anything: Verify does.
func ParseSignature(data []byte) (Signature, error) {
	var s Signature
	lines, err := splitLines(data, 4)
	if err != nil {
		return s, fmt.Errorf("%w: signature file: %v", ErrFormat, err)
	}
	if s.UntrustedComment, err = comment(lines[0], untrustedPrefix, MaxUntrustedComment); err != nil {
		return s, fmt.Errorf("%w: signature file: %v", ErrFormat, err)
	}
	b, err := decodeExact(lines[1], sigLen)
	if err != nil {
		return s, fmt.Errorf("%w: signature: %v", ErrFormat, err)
	}
	s.Algorithm = Algorithm(b[:2])
	if s.Algorithm != Prehashed && s.Algorithm != Legacy {
		return s, fmt.Errorf("%w: signature algorithm %q: %q or %q", ErrFormat, b[:2], Prehashed, Legacy)
	}
	copy(s.KeyID[:], b[2:10])
	copy(s.Signature[:], b[10:])
	if s.TrustedComment, err = comment(lines[2], trustedPrefix, MaxTrustedComment); err != nil {
		return s, fmt.Errorf("%w: signature file: %v", ErrFormat, err)
	}
	g, err := decodeExact(lines[3], ed25519.SignatureSize)
	if err != nil {
		return s, fmt.Errorf("%w: global signature: %v", ErrFormat, err)
	}
	copy(s.GlobalSignature[:], g)
	return s, nil
}

// Prehash is the BLAKE2b-512 of message: what a prehashed signature
// signs, and what agentkit/trust's sign asks name an artifact by.
func Prehash(message []byte) [64]byte { return blake2b.Sum512(message) }

// PrehashReader is Prehash of everything r yields.
func PrehashReader(r io.Reader) ([64]byte, error) {
	var out [64]byte
	h, _ := blake2b.New512(nil)
	if _, err := io.Copy(h, r); err != nil {
		return out, err
	}
	h.Sum(out[:0])
	return out, nil
}

// Sign signs message, prehashed, with the comments (untrusted "" is
// DefaultUntrustedComment): the signature file.
func (s *SecretKey) Sign(message []byte, untrusted, trusted string) ([]byte, error) {
	p := Prehash(message)
	return s.SignPrehashed(p[:], untrusted, trusted)
}

// SignPrehashed signs a file whose BLAKE2b-512 is prehash: the file
// itself is never needed.
func (s *SecretKey) SignPrehashed(prehash []byte, untrusted, trusted string) ([]byte, error) {
	if len(prehash) != blake2b.Size {
		return nil, fmt.Errorf("minisign: a prehash is %d bytes, not %d", blake2b.Size, len(prehash))
	}
	return s.sign(Prehashed, prehash, untrusted, trusted)
}

// SignLegacy signs message whole ("Ed"), for verifiers older than 0.11.
func (s *SecretKey) SignLegacy(message []byte, untrusted, trusted string) ([]byte, error) {
	return s.sign(Legacy, message, untrusted, trusted)
}

func (s *SecretKey) sign(alg Algorithm, msg []byte, untrusted, trusted string) ([]byte, error) {
	if untrusted == "" {
		untrusted = DefaultUntrustedComment
	}
	if err := checkComment(untrusted, MaxUntrustedComment); err != nil {
		return nil, fmt.Errorf("minisign: untrusted comment: %w", err)
	}
	if err := checkComment(trusted, MaxTrustedComment); err != nil {
		return nil, fmt.Errorf("minisign: trusted comment: %w", err)
	}
	if len(s.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("minisign: not an Ed25519 secret key")
	}
	sig := Signature{Algorithm: alg, KeyID: s.ID, UntrustedComment: untrusted, TrustedComment: trusted}
	copy(sig.Signature[:], ed25519.Sign(s.Key, msg))
	copy(sig.GlobalSignature[:], ed25519.Sign(s.Key, globalMessage(sig)))
	return sig.Encode(), nil
}

// globalMessage is what the global signature signs: the signature, then
// the trusted comment.
func globalMessage(s Signature) []byte {
	return append(bytes.Clone(s.Signature[:]), s.TrustedComment...)
}

// Verify checks a signature file over message with pub, either
// algorithm, and returns it (its TrustedComment is what to show).
func Verify(pub PublicKey, message, sigFile []byte) (Signature, error) {
	s, err := ParseSignature(sigFile)
	if err != nil {
		return s, err
	}
	msg := message
	if s.Algorithm == Prehashed {
		p := Prehash(message)
		msg = p[:]
	}
	return s, verify(pub, s, msg)
}

// VerifyPrehashed checks a prehashed signature file over the file whose
// BLAKE2b-512 is prehash. A legacy signature is refused: it signs the
// whole file, which a prehash cannot stand for.
func VerifyPrehashed(pub PublicKey, prehash, sigFile []byte) (Signature, error) {
	s, err := ParseSignature(sigFile)
	if err != nil {
		return s, err
	}
	if len(prehash) != blake2b.Size {
		return s, fmt.Errorf("minisign: a prehash is %d bytes, not %d", blake2b.Size, len(prehash))
	}
	if s.Algorithm != Prehashed {
		return s, fmt.Errorf("%w: a legacy (%q) signature signs the whole file, not a prehash", ErrVerify, s.Algorithm)
	}
	return s, verify(pub, s, prehash)
}

// verify is the checks after parsing: the key ID, the signature, the
// global signature. Every one must pass.
func verify(pub PublicKey, s Signature, msg []byte) error {
	if len(pub.Key) != ed25519.PublicKeySize {
		return errors.New("minisign: not an Ed25519 public key")
	}
	if subtle.ConstantTimeCompare(s.KeyID[:], pub.ID[:]) != 1 {
		return fmt.Errorf("%w: signed by key ID %s, not %s", ErrVerify, s.KeyID, pub.ID)
	}
	if !ed25519.Verify(pub.Key, msg, s.Signature[:]) {
		return fmt.Errorf("%w: the signature", ErrVerify)
	}
	if !ed25519.Verify(pub.Key, globalMessage(s), s.GlobalSignature[:]) {
		return fmt.Errorf("%w: the trusted comment's signature", ErrVerify)
	}
	return nil
}
