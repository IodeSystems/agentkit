package keypart

// The ceremonies: Begin (or BeginKeys, Split), Unlock (the tap), Round.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iodesystems/agentkit/trust"
)

// ProofPrefix begins a proof ceremony's message (KindProof): what a new
// split signs to show its parts are one key's. Pure Ed25519 over
// ProofPrefix‖ceremony‖nonce (no prehash), so no BLAKE2b is needed.
const ProofPrefix = "agentkit keypart proof v1\x00"

// ChallengeDomain begins the WebAuthn challenge's preimage (Challenge).
const ChallengeDomain = "agentkit keypart v1\x00"

// kindRegister is a passkey registration's ceremony (not a signing kind).
const kindRegister = "register"

// ceremony is one in progress: in memory only (a restart ends every
// ceremony, which costs a person one more tap).
type ceremony struct {
	id      string
	kind    string // a Kind*, or kindRegister
	sub     string // whose: every call names its person, and must be this one
	expires time.Time
	session *webauthn.SessionData // the tap's (or registration's) expected values

	regName string // register: the new passkey's name

	// signing
	key      HostKey
	out      BeginOut // what Begin answered (the challenge's preimage)
	wrap     bool     // the tap releases the wrap
	unlocked bool     // the tap verified: Round may run
	round    *hostRound
	msg      []byte // what this round signs
	sig1     []byte // sign: round 1's signature
	request  string
	decision trust.Decision // run, proposal, sign: what Draft was asked with, and what is recorded
	canon    []byte         // run, proposal, keys: trust's draft
	override trust.Override // keys
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func sha256Sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// newCeremony files c (id and expiry set here), after dropping the
// expired ones; full is ErrBusy.
func (k *Keypart) newCeremony(c ceremony) (*ceremony, error) {
	now := k.cfg.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	for id, o := range k.cers {
		if !now.Before(o.expires) {
			delete(k.cers, id)
		}
	}
	if len(k.cers) >= k.cfg.MaxCeremonies {
		return nil, ErrBusy
	}
	c.id, c.expires = newID(), now.Add(k.cfg.TTL)
	k.cers[c.id] = &c
	return &c, nil
}

// take removes ceremony id and returns it, if it is who's, of kind (""
// any signing kind), and unexpired. Taking is what makes every step one
// try: a step that fails does not put it back, so the next attempt starts
// from Begin and no nonce is used twice. Another person's ceremony is
// refused and LEFT (they cannot end it for its owner).
func (k *Keypart) take(id string, who Person, kind string) (*ceremony, error) {
	now := k.cfg.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	c, ok := k.cers[id]
	if !ok {
		return nil, ErrNoCeremony
	}
	if c.sub != who.Sub || who.Sub == "" {
		return nil, fmt.Errorf("%w: this ceremony is another person's", ErrForbidden)
	}
	delete(k.cers, id)
	if !now.Before(c.expires) {
		return nil, ErrNoCeremony
	}
	if (kind == "" && c.kind == kindRegister) || (kind != "" && c.kind != kind) {
		return nil, fmt.Errorf("%w: ceremony %s is a %s", ErrNoCeremony, id, c.kind)
	}
	return c, nil
}

// putBack files c again for its next step (same id, a fresh expiry).
func (k *Keypart) putBack(c *ceremony) {
	k.mu.Lock()
	defer k.mu.Unlock()
	c.expires = k.cfg.Now().Add(k.cfg.TTL)
	k.cers[c.id] = c
}

// Begin starts approving trust request in.Request with a split key.
func (k *Keypart) Begin(ctx context.Context, who Person, in BeginIn) (BeginOut, error) {
	return BeginOut{}, errUnimplemented
}

// BeginKeys starts signing a key list with a split key (the owner's call).
func (k *Keypart) BeginKeys(ctx context.Context, who Person, in KeysBeginIn) (BeginOut, error) {
	return BeginOut{}, errUnimplemented
}

// Split registers a new split's host part and begins its proof (the
// owner's call).
func (k *Keypart) Split(ctx context.Context, who Person, in SplitIn) (BeginOut, error) {
	return BeginOut{}, errUnimplemented
}

// Unlock verifies the tap for a ceremony and releases the wrap if asked.
func (k *Keypart) Unlock(ctx context.Context, who Person, in UnlockIn) (UnlockOut, error) {
	return UnlockOut{}, errUnimplemented
}

// Round takes the device's commitment and share for one round.
func (k *Keypart) Round(ctx context.Context, who Person, in RoundIn) (RoundOut, error) {
	return RoundOut{}, errUnimplemented
}

// Challenge is the WebAuthn challenge a ceremony's tap signs, so the
// passkey's signature attests the exact bytes:
//
//	SHA-256(ChallengeDomain ‖ ceremony ‖ 0x00 ‖ kind ‖ 0x00 ‖
//	        SHA-256(message) ‖ SHA-256(comment) ‖ hiding ‖ binding ‖ nonce)
//
// over BeginOut's Ceremony, Kind, Message, Comment, the host's
// Commitment and ChallengeNonce. A device recomputes it from the
// answer it shows and refuses to tap on a mismatch.
func Challenge(out BeginOut) []byte { return challenge(out) }
