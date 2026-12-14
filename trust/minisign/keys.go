package minisign

// Keys: the public and secret key files, key IDs, and the secret key's
// encryption (scrypt) and checksum (BLAKE2b-256).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/scrypt"
)

// The two-byte tags of the formats.
const (
	algEd      = "Ed" // a key's algorithm; a legacy signature's
	algED      = "ED" // a prehashed signature's
	kdfScrypt  = "Sc"
	kdfNone    = "\x00\x00"
	chkBlake2b = "B2"
)

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
)

// The comment bounds: the reference tool reads each line into a buffer
// of 1024 bytes (untrusted) or 8192 bytes (trusted), prefix, newline and
// terminator included, so a longer one is a file the tool cannot read.
const (
	MaxUntrustedComment = 1024 - len(untrustedPrefix) - 2
	MaxTrustedComment   = 8192 - len(trustedPrefix) - 2
)

const (
	pubLen    = 2 + 8 + 32
	secLen    = 2 + 2 + 2 + 32 + 8 + 8 + keynumLen
	keynumLen = 8 + 64 + 32
)

// Errors.
var (
	// ErrWrongPassword: an encrypted secret key whose checksum does not
	// match after decryption (the wrong password, or a corrupt file).
	ErrWrongPassword = errors.New("minisign: wrong password for that secret key")
	// ErrFormat: a file that is not the format it claims.
	ErrFormat = errors.New("minisign: malformed")
	// ErrVerify: a signature that does not verify.
	ErrVerify = errors.New("minisign: signature verification failed")
)

// KeyID is a key's 8-byte ID, as stored (little-endian).
type KeyID [8]byte

// String is the ID as the reference tool prints it: the little-endian
// 64-bit number in upper-case hex, with no leading zeros ("%" PRIX64).
func (id KeyID) String() string { return fmt.Sprintf("%X", binary.LittleEndian.Uint64(id[:])) }

// PublicKey is a minisign public key.
type PublicKey struct {
	ID  KeyID
	Key ed25519.PublicKey
}

// String is the key's base64 line (what `minisign -P` takes).
func (p PublicKey) String() string {
	b := make([]byte, 0, pubLen)
	b = append(append(append(b, algEd...), p.ID[:]...), p.Key...)
	return base64.StdEncoding.EncodeToString(b)
}

// File is the public key file, as the reference tool writes it.
func (p PublicKey) File() []byte {
	return []byte(untrustedPrefix + "minisign public key " + p.ID.String() + "\n" + p.String() + "\n")
}

// ParsePublicKey reads a public key's base64 line.
func ParsePublicKey(line string) (PublicKey, error) {
	b, err := decodeExact(line, pubLen)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: public key: %v", ErrFormat, err)
	}
	if string(b[:2]) != algEd {
		return PublicKey{}, fmt.Errorf("%w: public key: algorithm %q, want %q", ErrFormat, b[:2], algEd)
	}
	var p PublicKey
	copy(p.ID[:], b[2:10])
	p.Key = ed25519.PublicKey(bytes.Clone(b[10:]))
	return p, nil
}

// ParsePublicKeyFile reads a public key file: an untrusted comment line
// and the key's line, a final newline optional, nothing else.
func ParsePublicKeyFile(data []byte) (PublicKey, error) {
	lines, err := splitLines(data, 2)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: public key file: %v", ErrFormat, err)
	}
	if _, err := comment(lines[0], untrustedPrefix, MaxUntrustedComment); err != nil {
		return PublicKey{}, fmt.Errorf("%w: public key file: %v", ErrFormat, err)
	}
	return ParsePublicKey(lines[1])
}

// SecretKey is a minisign secret key: its ID and its Ed25519 key.
type SecretKey struct {
	ID  KeyID
	Key ed25519.PrivateKey
}

// Public is the key's public half.
func (s *SecretKey) Public() PublicKey {
	return PublicKey{ID: s.ID, Key: bytes.Clone(s.Key.Public().(ed25519.PublicKey))}
}

// GenerateKey makes a key pair from r (nil: crypto/rand): a random key
// ID and an Ed25519 key, as `minisign -G` does.
func GenerateKey(r io.Reader) (*SecretKey, error) {
	if r == nil {
		r = rand.Reader
	}
	var s SecretKey
	if _, err := io.ReadFull(r, s.ID[:]); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(r)
	if err != nil {
		return nil, err
	}
	s.Key = priv
	return &s, nil
}

// KDF is the secret key's scrypt cost, as libsodium's opslimit and
// memlimit (crypto_pwhash_scryptsalsa208sha256).
type KDF struct {
	OpsLimit uint64
	MemLimit uint64
}

// DefaultKDF is the reference tool's: OPSLIMIT_SENSITIVE and
// MEMLIMIT_SENSITIVE (scrypt N = 2^20, r = 8, p = 1: 1 GiB).
var DefaultKDF = KDF{OpsLimit: 33554432, MemLimit: 1073741824}

// The largest cost a key file may ask for: a key file is input, and its
// limits are how much memory and time reading it takes.
const (
	MaxOpsLimit = 1 << 32
	MaxMemLimit = 2 << 30
)

// params is scrypt's N (as log2), r and p for k, as libsodium's
// pickparams chooses them.
func (k KDF) params() (logN uint, r, p int, err error) {
	if k.OpsLimit > MaxOpsLimit || k.MemLimit > MaxMemLimit {
		return 0, 0, 0, fmt.Errorf("%w: scrypt limits ops %d, mem %d: at most %d and %d", ErrFormat, k.OpsLimit, k.MemLimit, uint64(MaxOpsLimit), uint64(MaxMemLimit))
	}
	ops := max(k.OpsLimit, 32768)
	const rr = 8
	r = rr
	var maxN uint64
	small := ops < k.MemLimit/32
	if small {
		maxN = ops / (rr * 4)
	} else {
		maxN = k.MemLimit / (rr * 128)
	}
	for logN = 1; logN < 63; logN++ {
		if uint64(1)<<logN > maxN/2 {
			break
		}
	}
	if small {
		p = 1
	} else {
		maxrp := (ops / 4) / (uint64(1) << logN)
		maxrp = min(maxrp, 0x3fffffff)
		p = int(maxrp) / rr
	}
	if p < 1 {
		return 0, 0, 0, fmt.Errorf("%w: scrypt limits ops %d, mem %d give p = 0", ErrFormat, k.OpsLimit, k.MemLimit)
	}
	return logN, r, p, nil
}

func (k KDF) stream(password, salt []byte) ([]byte, error) {
	logN, r, p, err := k.params()
	if err != nil {
		return nil, err
	}
	return scrypt.Key(password, salt, 1<<logN, r, p, keynumLen)
}

// checksum is BLAKE2b-256 of "Ed" | key ID | secret key.
func (s *SecretKey) checksum() [32]byte {
	h, _ := blake2b.New256(nil)
	h.Write([]byte(algEd))
	h.Write(s.ID[:])
	h.Write(s.Key)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Encrypt is the secret key file, encrypted with password at cost kdf
// (DefaultKDF is the reference tool's), its salt from r (nil:
// crypto/rand).
func (s *SecretKey) Encrypt(password []byte, kdf KDF, r io.Reader) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("minisign: an encrypted key needs a password (EncodeUnencrypted makes one without)")
	}
	if r == nil {
		r = rand.Reader
	}
	salt := make([]byte, 32)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	stream, err := kdf.stream(password, salt)
	if err != nil {
		return nil, err
	}
	sum := s.checksum()
	keynum := append(append(append(make([]byte, 0, keynumLen), s.ID[:]...), s.Key...), sum[:]...)
	subtle.XORBytes(keynum, keynum, stream)
	b := s.header(kdfScrypt, salt, kdf)
	return secretFile("minisign encrypted secret key", append(b, keynum...)), nil
}

// EncodeUnencrypted is the secret key file with no password, as
// `minisign -G -W` writes it: no KDF, zero salt and limits, and a zero
// checksum (the reference tool writes none for an unencrypted key).
func (s *SecretKey) EncodeUnencrypted() []byte {
	b := s.header(kdfNone, make([]byte, 32), KDF{})
	b = append(append(append(b, s.ID[:]...), s.Key...), make([]byte, 32)...)
	// The reference tool's comment, though the key is not encrypted.
	return secretFile("minisign encrypted secret key", b)
}

func (s *SecretKey) header(kdf string, salt []byte, k KDF) []byte {
	b := make([]byte, 0, secLen)
	b = append(append(append(b, algEd...), kdf...), chkBlake2b...)
	b = append(b, salt...)
	b = binary.LittleEndian.AppendUint64(b, k.OpsLimit)
	b = binary.LittleEndian.AppendUint64(b, k.MemLimit)
	return b
}

func secretFile(c string, b []byte) []byte {
	return []byte(untrustedPrefix + c + "\n" + base64.StdEncoding.EncodeToString(b) + "\n")
}

// SecretKeyEncrypted reports whether a secret key file is encrypted
// (needs a password).
func SecretKeyEncrypted(data []byte) (bool, error) {
	b, err := secretBytes(data)
	if err != nil {
		return false, err
	}
	return string(b[2:4]) == kdfScrypt, nil
}

func secretBytes(data []byte) ([]byte, error) {
	lines, err := splitLines(data, 2)
	if err != nil {
		return nil, fmt.Errorf("%w: secret key file: %v", ErrFormat, err)
	}
	if _, err := comment(lines[0], untrustedPrefix, MaxUntrustedComment); err != nil {
		return nil, fmt.Errorf("%w: secret key file: %v", ErrFormat, err)
	}
	b, err := decodeExact(lines[1], secLen)
	if err != nil {
		return nil, fmt.Errorf("%w: secret key: %v", ErrFormat, err)
	}
	switch {
	case string(b[:2]) != algEd:
		return nil, fmt.Errorf("%w: secret key: algorithm %q, want %q", ErrFormat, b[:2], algEd)
	case string(b[2:4]) != kdfScrypt && string(b[2:4]) != kdfNone:
		return nil, fmt.Errorf("%w: secret key: KDF %q, want %q or none", ErrFormat, b[2:4], kdfScrypt)
	case string(b[4:6]) != chkBlake2b:
		return nil, fmt.Errorf("%w: secret key: checksum %q, want %q", ErrFormat, b[4:6], chkBlake2b)
	}
	return b, nil
}

// ParseSecretKeyFile reads a secret key file. An encrypted one needs
// password, and a wrong one is ErrWrongPassword; an unencrypted one
// ignores it. Either way the key's public half must be the one its seed
// makes.
func ParseSecretKeyFile(data, password []byte) (*SecretKey, error) {
	b, err := secretBytes(data)
	if err != nil {
		return nil, err
	}
	keynum := bytes.Clone(b[secLen-keynumLen:])
	encrypted := string(b[2:4]) == kdfScrypt
	if encrypted {
		if len(password) == 0 {
			return nil, errors.New("minisign: the secret key is encrypted: a password is needed")
		}
		k := KDF{OpsLimit: binary.LittleEndian.Uint64(b[38:46]), MemLimit: binary.LittleEndian.Uint64(b[46:54])}
		stream, err := k.stream(password, b[6:38])
		if err != nil {
			return nil, err
		}
		subtle.XORBytes(keynum, keynum, stream)
	}
	s := &SecretKey{Key: ed25519.PrivateKey(bytes.Clone(keynum[8:72]))}
	copy(s.ID[:], keynum[:8])
	sum, want := keynum[72:], s.checksum()
	switch {
	case encrypted && subtle.ConstantTimeCompare(sum, want[:]) != 1:
		return nil, ErrWrongPassword
	case !encrypted && !allZero(sum) && subtle.ConstantTimeCompare(sum, want[:]) != 1:
		return nil, fmt.Errorf("%w: secret key: checksum mismatch", ErrFormat)
	}
	seed := ed25519.NewKeyFromSeed(s.Key.Seed())
	if !bytes.Equal(seed[32:], s.Key[32:]) {
		return nil, fmt.Errorf("%w: secret key: its public half is not its seed's", ErrFormat)
	}
	return s, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ── shared parsing ──

// splitLines is data's n lines: each ends in "\n" (the last one may
// not), no "\r" anywhere, nothing after.
func splitLines(data []byte, n int) ([]string, error) {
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

// comment is line's comment after prefix: at most max bytes, no control
// character but a tab (the reference tool keeps comments as C strings: a
// NUL would cut what it shows from what is signed).
func comment(line, prefix string, max int) (string, error) {
	c, ok := strings.CutPrefix(line, prefix)
	if !ok {
		return "", fmt.Errorf("the line does not begin %q", prefix)
	}
	if err := checkComment(c, max); err != nil {
		return "", err
	}
	return c, nil
}

func checkComment(c string, max int) error {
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

// decodeExact is line's canonical standard base64, n bytes exactly.
func decodeExact(line string, n int) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil {
		return nil, fmt.Errorf("base64: %v", err)
	}
	if len(b) != n {
		return nil, fmt.Errorf("%d bytes, want %d", len(b), n)
	}
	// Strict refuses non-zero padding bits, so one value has one line;
	// the newlines and carriage returns a decoder skips never get here
	// (splitLines).
	return b, nil
}
