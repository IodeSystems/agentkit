// Package securelink is an encrypted, mutually authenticated channel
// between two static keys, for links that cross a network nobody vouches
// for: a relay, a hub, a cloud box's host agent. It is the Noise protocol
// framework's IK pattern with X25519, AES-256-GCM and SHA-256
// (Noise_IK_25519_AESGCM_SHA256, noiseprotocol.org/noise.html rev 34), on
// the standard library alone.
//
// Why IK: the initiator already knows the responder's static key (it was
// pinned at pairing), so one round trip authenticates both sides, hides
// the initiator's identity from a passive observer, and carries a payload
// each way (the resume handshake rides in it). Why this exact suite: it
// is dun's relay tunnel's (and its TypeScript twin's, which WebCrypto
// limits to AES-GCM), so moving dun onto this package changes no byte on
// the wire. testdata/dun-vectors.json is the proof.
//
// What this package is NOT: pairing (how a person approves a key: dun's
// CPace code), path choice (direct, hub, relay), or a stream multiplexer
// (isolation's wire has its own). A pinned key is an input; trust policy
// (which keys, and what a key may do) is the caller's Verifier.
//
// Layers, each optional above the first:
//
//	Initiate/Respond   handshake → *Transport (whole messages, rekeyed)
//	Transport.Stream   a byte stream over it (isolation.ServeHost takes one)
//	Session            numbered frames resent until acknowledged: survives
//	                   a reconnect (ResumeServer / ResumeClient)
//
// Pick ONE reconnect layer per link. A Session hides a drop: the streams
// above never see it, so it suits a link whose far end keeps state for a
// device that comes back (dun's relay tunnel). An isolation host link
// should be a plain Transport under isolation.RemoteHost instead: a drop
// is then visible, the host agent's orphan timer decides the box's fate,
// and RemoteHost reopens what is still there. A Session under RemoteHost
// would delay that decision by its Linger, and a client that re-places
// work after a drop (aw4) must never re-attach to a half-run job.
package securelink

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
)

// MaxMessage is the largest Noise message, ciphertext and tag: the Noise
// spec's limit, so a 2-byte length frames any message.
const MaxMessage = 65535

// MaxPlain is the most plaintext one transport message carries.
const MaxPlain = MaxMessage - tagLen

const (
	keyLen   = 32
	tagLen   = 16
	hashLen  = sha256.Size
	protocol = "Noise_IK_25519_AESGCM_SHA256"
)

// Errors.
var (
	ErrTooLarge  = errors.New("securelink: message too large")
	ErrDecrypt   = errors.New("securelink: a message does not decrypt")
	ErrHandshake = errors.New("securelink: handshake failed")
	// ErrNonce is a direction that has sent 2^64-1 messages: Noise forbids
	// the last nonce, and the channel must be replaced.
	ErrNonce = errors.New("securelink: nonce space exhausted")
)

// Keypair is an X25519 key pair.
type Keypair struct {
	Private, Public []byte
}

// GenerateKeypair makes an X25519 key pair from crypto/rand.
func GenerateKeypair() (Keypair, error) { return keypairFrom(nil) }

// KeypairFromPrivate is the key pair of an X25519 private key.
func KeypairFromPrivate(priv []byte) (Keypair, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{Private: append([]byte(nil), priv...), Public: k.PublicKey().Bytes()}, nil
}

// keypairFrom reads a private key's 32 bytes from r (crypto/rand when nil).
// Not ecdh's GenerateKey: since Go 1.26 it ignores its reader, and a
// handshake's Random must decide the ephemeral key for the vectors to be
// reproducible.
func keypairFrom(r io.Reader) (Keypair, error) {
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, keyLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return Keypair{}, err
	}
	return KeypairFromPrivate(b)
}

// KeyID names a static key: "key:" and the hex SHA-256 of it. It is what
// Pinned is keyed by and the default Accepted.ID.
func KeyID(static []byte) string {
	h := sha256.Sum256(static)
	return "key:" + hex.EncodeToString(h[:])
}

func dh(priv, pub []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	// ECDH refuses a low-order point (an all-zero result): a peer that
	// sends one is trying to force a known shared secret.
	return k.ECDH(p)
}

// cipherState is Noise's CipherState for AESGCM: key, and a nonce that is
// 4 zero bytes then the counter big-endian.
type cipherState struct {
	aead cipher.AEAD
	k    []byte
	n    uint64
}

func newCipherState(k []byte) *cipherState {
	cs := &cipherState{}
	cs.setKey(k)
	return cs
}

func (cs *cipherState) setKey(k []byte) {
	cs.k = append([]byte(nil), k[:keyLen]...)
	b, err := aes.NewCipher(cs.k)
	if err != nil {
		panic(err) // a 32-byte key always makes a cipher
	}
	cs.aead, err = cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
}

func nonce(n uint64) []byte {
	var b [12]byte
	binary.BigEndian.PutUint64(b[4:], n)
	return b[:]
}

func (cs *cipherState) encrypt(ad, plain []byte) ([]byte, error) {
	if cs.n == math.MaxUint64 {
		return nil, ErrNonce
	}
	ct := cs.aead.Seal(make([]byte, 0, len(plain)+tagLen), nonce(cs.n), plain, ad)
	cs.n++
	return ct, nil
}

func (cs *cipherState) decrypt(ad, ct []byte) ([]byte, error) {
	if cs.n == math.MaxUint64 {
		return nil, ErrNonce
	}
	p, err := cs.aead.Open(nil, nonce(cs.n), ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	cs.n++
	return p, nil
}

// rekey is Noise's REKEY: the first 32 bytes of ENCRYPT(k, 2^64-1, "",
// 32 zeros). The nonce is not reset.
func (cs *cipherState) rekey() {
	nk := cs.aead.Seal(nil, nonce(math.MaxUint64), make([]byte, keyLen), nil)
	cs.setKey(nk)
}

// symmetric is Noise's SymmetricState.
type symmetric struct {
	ck, h []byte
	cs    *cipherState // nil until the first MixKey
}

func newSymmetric() *symmetric {
	h := make([]byte, hashLen)
	copy(h, protocol) // the name is under HASHLEN bytes: padded with zeros
	return &symmetric{ck: append([]byte(nil), h...), h: h}
}

func (s *symmetric) mixHash(data []byte) {
	d := sha256.New()
	d.Write(s.h)
	d.Write(data)
	s.h = d.Sum(nil)
}

// hkdf is Noise's HKDF with two outputs (the spec's, not RFC 5869's
// extract-then-expand API, though it computes the same).
func hkdf(ck, ikm []byte) (o1, o2 []byte) {
	m := hmac.New(sha256.New, ck)
	m.Write(ikm)
	temp := m.Sum(nil)
	m = hmac.New(sha256.New, temp)
	m.Write([]byte{1})
	o1 = m.Sum(nil)
	m = hmac.New(sha256.New, temp)
	m.Write(o1)
	m.Write([]byte{2})
	o2 = m.Sum(nil)
	return o1, o2
}

func (s *symmetric) mixKey(ikm []byte) {
	var k []byte
	s.ck, k = hkdf(s.ck, ikm)
	s.cs = newCipherState(k)
}

func (s *symmetric) encryptAndHash(p []byte) ([]byte, error) {
	if s.cs == nil {
		s.mixHash(p)
		return append([]byte(nil), p...), nil
	}
	ct, err := s.cs.encrypt(s.h, p)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return ct, nil
}

func (s *symmetric) decryptAndHash(ct []byte) ([]byte, error) {
	if s.cs == nil {
		s.mixHash(ct)
		return append([]byte(nil), ct...), nil
	}
	p, err := s.cs.decrypt(s.h, ct)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return p, nil
}

func (s *symmetric) split() (c1, c2 *cipherState) {
	k1, k2 := hkdf(s.ck, nil)
	return newCipherState(k1), newCipherState(k2)
}

// The IK pattern:
//
//	<- s
//	...
//	-> e, es, s, ss
//	<- e, ee, se
//
// msg1 = e.pub(32) || enc(s.pub)(48) || enc(payload); msg2 = e.pub(32) ||
// enc(payload).

func newIK(prologue string, rs []byte) *symmetric {
	s := newSymmetric()
	s.mixHash([]byte(prologue))
	s.mixHash(rs) // the pre-message: the responder's static key
	return s
}

// initMsg1 is the initiator's first message.
func initMsg1(s *symmetric, me, e Keypair, rs, payload []byte) ([]byte, error) {
	out := append([]byte(nil), e.Public...)
	s.mixHash(e.Public)
	k, err := dh(e.Private, rs) // es
	if err != nil {
		return nil, err
	}
	s.mixKey(k)
	ct, err := s.encryptAndHash(me.Public)
	if err != nil {
		return nil, err
	}
	out = append(out, ct...)
	if k, err = dh(me.Private, rs); err != nil { // ss
		return nil, err
	}
	s.mixKey(k)
	if ct, err = s.encryptAndHash(payload); err != nil {
		return nil, err
	}
	return append(out, ct...), nil
}

// respMsg1 reads msg1: the initiator's ephemeral and static keys, and its
// payload.
func respMsg1(s *symmetric, me Keypair, m []byte) (re, rs, payload []byte, err error) {
	if len(m) < keyLen+keyLen+tagLen+tagLen {
		return nil, nil, nil, ErrHandshake
	}
	re = append([]byte(nil), m[:keyLen]...)
	s.mixHash(re)
	k, err := dh(me.Private, re) // es
	if err != nil {
		return nil, nil, nil, err
	}
	s.mixKey(k)
	if rs, err = s.decryptAndHash(m[keyLen : 2*keyLen+tagLen]); err != nil {
		return nil, nil, nil, err
	}
	if k, err = dh(me.Private, rs); err != nil { // ss
		return nil, nil, nil, err
	}
	s.mixKey(k)
	if payload, err = s.decryptAndHash(m[2*keyLen+tagLen:]); err != nil {
		return nil, nil, nil, err
	}
	return re, rs, payload, nil
}

// respMsg2 is the responder's answer; it splits: (initiator→responder,
// responder→initiator).
func respMsg2(s *symmetric, e Keypair, re, rs, payload []byte) ([]byte, *cipherState, *cipherState, error) {
	out := append([]byte(nil), e.Public...)
	s.mixHash(e.Public)
	k, err := dh(e.Private, re) // ee
	if err != nil {
		return nil, nil, nil, err
	}
	s.mixKey(k)
	if k, err = dh(e.Private, rs); err != nil { // se
		return nil, nil, nil, err
	}
	s.mixKey(k)
	ct, err := s.encryptAndHash(payload)
	if err != nil {
		return nil, nil, nil, err
	}
	c1, c2 := s.split()
	return append(out, ct...), c1, c2, nil
}

// initMsg2 reads the responder's answer.
func initMsg2(s *symmetric, me, e Keypair, m []byte) ([]byte, *cipherState, *cipherState, error) {
	if len(m) < keyLen+tagLen {
		return nil, nil, nil, ErrHandshake
	}
	re := m[:keyLen]
	s.mixHash(re)
	k, err := dh(e.Private, re) // ee
	if err != nil {
		return nil, nil, nil, err
	}
	s.mixKey(k)
	if k, err = dh(me.Private, re); err != nil { // se
		return nil, nil, nil, err
	}
	s.mixKey(k)
	p, err := s.decryptAndHash(m[keyLen:])
	if err != nil {
		return nil, nil, nil, err
	}
	c1, c2 := s.split()
	return p, c1, c2, nil
}
