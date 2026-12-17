package keypart

// The ceremonies: Begin (or BeginKeys, Split), Unlock (the tap), Round.

import (
	"context"
	"time"
)

// ProofPrefix begins a proof ceremony's message (KindProof): what a new
// split signs to show its parts are one key's. Pure Ed25519 over
// ProofPrefix‖ceremony‖nonce (no prehash), so no BLAKE2b is needed.
const ProofPrefix = "agentkit keypart proof v1\x00"

// ChallengeDomain begins the WebAuthn challenge's preimage (Challenge).
const ChallengeDomain = "agentkit keypart v1\x00"

// ceremony is one in progress.
type ceremony struct {
	id      string
	kind    string
	sub     string
	expires time.Time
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
