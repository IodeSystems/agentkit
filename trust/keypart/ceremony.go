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
	if c.id == "" {
		c.id = newID()
	}
	if c.expires.IsZero() {
		c.expires = now.Add(k.cfg.TTL)
	}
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

// Begin starts approving trust request in.Request (a run, a proposal or
// a sign request) with a split key held here. In order, before any
// state changes:
//
//  1. the reason and every narrowed value go through RefusePart (a key
//     part, or anything trust.LooksSecret refuses) and trust's reason
//     rules: a refusal records nothing, not even a draft;
//  2. trust drafts the exact bytes for the Decision this approval will be
//     recorded with (Verdict Approve, Reason, Narrowed, By who.Name,
//     Fresh, Key), which must be a split key's held here and active;
//  3. part 1 commits fresh nonces, and the answer carries the bytes, the
//     host's commitment and assertion options whose challenge is
//     Challenge(answer).
//
// The approval is recorded only by Round, after the tap (Unlock) and the
// device's share.
func (k *Keypart) Begin(ctx context.Context, who Person, in BeginIn) (BeginOut, error) {
	a, keys, err := k.prepare(ctx, who)
	if err != nil {
		return BeginOut{}, err
	}
	if err := refuseIn(in.Reason, in.Narrowed, keys); err != nil {
		return BeginOut{}, err
	}
	reason, err := trust.CheckDecisionReason(in.Reason)
	if err != nil {
		return BeginOut{}, err
	}
	r, err := a.Get(ctx, in.Request)
	if err != nil {
		return BeginOut{}, err
	}
	if r.State != trust.StatePending {
		return BeginOut{}, fmt.Errorf("%w: request %s is %s, not waiting", trust.ErrConflict, r.ID, r.State)
	}
	d := trust.Decision{Verdict: trust.Approve, Reason: reason, Narrowed: in.Narrowed, By: nameOf(who), Fresh: true, Key: in.Key}
	c := ceremony{sub: who.Sub, request: r.ID, decision: d, wrap: in.Wrap}
	switch r.Kind {
	case trust.KindRun, trust.KindProposal:
		dr, err := a.Draft(ctx, r.ID, d)
		if err != nil {
			return BeginOut{}, err
		}
		if c.key, err = held(keys, dr.Key); err != nil {
			return BeginOut{}, err
		}
		c.kind, c.canon = KindRun, dr.Canon
		if dr.Kind == trust.KindProposal {
			c.kind = KindProposal
		}
		c.msg = append([]byte(dr.Domain), dr.Canon...)
		c.out = BeginOut{Domain: dr.Domain, Canon: dr.Canon, Rounds: 1}
	case trust.KindSign:
		if err := k.beginSign(ctx, &c, r, in); err != nil {
			return BeginOut{}, err
		}
	default:
		return BeginOut{}, fmt.Errorf("%w: request %s is a %s: a split key approves runs, proposals and product signatures", ErrInvalid, r.ID, r.Kind)
	}
	return k.start(ctx, who, c)
}

// prepare is every Begin's start: an attached Authority, a person, the
// keys held.
func (k *Keypart) prepare(ctx context.Context, who Person) (*trust.Authority, []HostKey, error) {
	a, err := k.authority()
	if err != nil {
		return nil, nil, err
	}
	if who.Sub == "" {
		return nil, nil, fmt.Errorf("%w: no person (Person.Sub)", ErrForbidden)
	}
	keys, err := k.cfg.Keys.Keys(ctx)
	if err != nil {
		return nil, nil, err
	}
	return a, keys, nil
}

func nameOf(who Person) string {
	if who.Name != "" {
		return who.Name
	}
	return who.Sub
}

func publics(keys []HostKey) []Public {
	out := make([]Public, len(keys))
	for i, h := range keys {
		out[i] = h.Public
	}
	return out
}

// refuseIn runs RefusePart on a Begin's free text.
func refuseIn(reason string, narrowed []trust.Change, keys []HostKey) error {
	pubs := publics(keys)
	if err := RefusePart("reason", reason, pubs...); err != nil {
		return err
	}
	for _, c := range narrowed {
		if err := RefusePart("narrowing "+c.Dimension, c.Approved, pubs...); err != nil {
			return err
		}
	}
	return nil
}

// held is the ACTIVE split key with trust key ID id.
func held(keys []HostKey, id string) (HostKey, error) {
	for _, h := range keys {
		if h.KeyID() == id {
			if !h.Active {
				return HostKey{}, fmt.Errorf("%w: split key %s is not tested yet (its proof ceremony has not signed)", ErrConflict, id)
			}
			return h, nil
		}
	}
	return HostKey{}, fmt.Errorf("%w: this is signed by key %s, which is not a split key held here: nothing for this ceremony to sign", ErrConflict, id)
}

// start commits part 1, binds the challenge and files the ceremony.
// c.kind, c.key, c.msg and c.out's kind-specific fields are set.
func (k *Keypart) start(ctx context.Context, who Person, c ceremony) (BeginOut, error) {
	round, err := newHostRound(c.key.Public, c.key.Part)
	if err != nil {
		return BeginOut{}, err
	}
	c.id, c.round = newID(), round
	c.expires = k.cfg.Now().Add(k.cfg.TTL)
	out := c.out
	out.Ceremony, out.Kind, out.Request = c.id, c.kind, c.request
	out.KeyID, out.MinisignID, out.Public = c.key.KeyID(), c.key.Public.MinisignIDString(), c.key.Public
	out.ChallengeNonce = make([]byte, 32)
	rand.Read(out.ChallengeNonce)
	if c.kind == KindProof {
		c.msg = append(append([]byte(ProofPrefix), c.id...), out.ChallengeNonce...)
	}
	out.Message = c.msg
	out.Commitment = round.commitment()
	out.Expires = c.expires
	assertion, sd, err := k.beginAssertion(ctx, who, challenge(out), c.wrap)
	if err != nil {
		return BeginOut{}, err
	}
	out.Assertion, c.session, c.out = assertion, sd, out
	if _, err := k.newCeremony(c); err != nil {
		return BeginOut{}, err
	}
	k.emit(Event{Kind: "begin", Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: out.KeyID, Request: c.request, Detail: c.kind})
	return out, nil
}

// Unlock is the tap: who's passkey assertion for ceremony in.Ceremony's
// challenge. The host verifies it (finishAssertion: user verification,
// the challenge, the origin and RP ID, who's own passkey, the counter)
// and from then on the ceremony is FRESH by keypart's own check, which is
// what lets Round record trust.Decision.Fresh. With the ceremony's Wrap,
// the answer carries who's wrap secret for the key (made if there was
// none: WrapNew). A failure ends the ceremony.
func (k *Keypart) Unlock(ctx context.Context, who Person, in UnlockIn) (UnlockOut, error) {
	c, err := k.take(in.Ceremony, who, "")
	if err != nil {
		return UnlockOut{}, err
	}
	if c.unlocked {
		return UnlockOut{}, k.fail(c, who, fmt.Errorf("%w: this ceremony had its tap already", ErrUnauthorized))
	}
	p, err := k.finishAssertion(ctx, who, c.session, in.Assertion)
	if err != nil {
		return UnlockOut{}, k.fail(c, who, err)
	}
	c.unlocked = true
	out := UnlockOut{Ceremony: c.id, Passkey: p.Name}
	if c.wrap {
		id := c.key.Public.MinisignIDString()
		w, made, err := k.cfg.Wraps.Wrap(ctx, who.Sub, id, true)
		if err != nil {
			return UnlockOut{}, k.fail(c, who, err)
		}
		out.Wrap, out.WrapFor, out.WrapNew = w, id, made
		if made {
			k.emit(Event{Kind: "wrap.made", Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: c.key.KeyID(), Detail: id})
		}
	}
	k.putBack(c)
	k.emit(Event{Kind: "unlocked", Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: c.key.KeyID(), Request: c.request, Detail: p.Name})
	return out, nil
}

// Round takes the device's commitment and share for one round. The host
// verifies the share first (RFC 9591 5.4), then makes part 1's, combines
// them and checks the Ed25519 signature, and then records the result:
// trust.Authority.ApproveSigned (run, proposal), the next round or
// trust.Authority.Signed (sign), PublishKeyList (keys), or the key made
// active (proof). Any failure, trust's refusal included, ends the
// ceremony: one try, so the nonces are never used again.
func (k *Keypart) Round(ctx context.Context, who Person, in RoundIn) (RoundOut, error) {
	c, err := k.take(in.Ceremony, who, "")
	if err != nil {
		return RoundOut{}, err
	}
	if !c.unlocked {
		return RoundOut{}, k.fail(c, who, fmt.Errorf("%w: no tap yet: Unlock first", ErrUnauthorized))
	}
	a, err := k.authority()
	if err != nil && c.kind != KindProof { // a proof records nothing in trust
		return RoundOut{}, k.fail(c, who, err)
	}
	sig, err := c.round.finish(in.Commitment, in.Share, c.msg)
	if err != nil {
		return RoundOut{}, k.fail(c, who, err)
	}
	ev := Event{Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: c.key.KeyID(), Request: c.request}
	switch c.kind {
	case KindRun, KindProposal:
		if err := a.ApproveSigned(ctx, c.request, c.decision, c.canon, sig); err != nil {
			return RoundOut{}, k.fail(c, who, err)
		}
		ev.Kind = StateApproved
		k.emit(ev)
		return RoundOut{State: StateApproved, Signature: sig}, nil
	case KindSign:
		return k.roundSign(ctx, a, c, who, sig)
	case KindKeys:
		if _, err := a.PublishKeyList(ctx, c.canon, sig, c.override); err != nil {
			return RoundOut{}, k.fail(c, who, err)
		}
		ev.Kind = StatePublished
		k.emit(ev)
		return RoundOut{State: StatePublished, Signature: sig}, nil
	case KindProof:
		return k.roundProof(ctx, c, who, sig)
	}
	return RoundOut{}, k.fail(c, who, fmt.Errorf("keypart: ceremony kind %q", c.kind))
}

// fail records a ceremony's end on err (it was taken already, so it is
// gone) and returns err.
func (k *Keypart) fail(c *ceremony, who Person, err error) error {
	k.emit(Event{Kind: "failed", Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: c.key.KeyID(), Request: c.request, Detail: err.Error()})
	return err
}

// Challenge is the WebAuthn challenge a ceremony's tap signs, so the
// passkey's signature attests the exact bytes:
//
//	SHA-256(ChallengeDomain ‖ ceremony ‖ 0x00 ‖ kind ‖ 0x00 ‖
//	        SHA-256(message) ‖ SHA-256(comment) ‖ hiding ‖ binding ‖ nonce)
//
// over BeginOut's Ceremony, Kind, Message, Comment, the host's
// Commitment (Hiding, Binding) and ChallengeNonce. A device recomputes
// it from the answer it shows and refuses to tap on a mismatch.
func Challenge(out BeginOut) []byte { return challenge(out) }

func challenge(out BeginOut) []byte {
	h := sha256.New()
	h.Write([]byte(ChallengeDomain))
	h.Write([]byte(out.Ceremony))
	h.Write([]byte{0})
	h.Write([]byte(out.Kind))
	h.Write([]byte{0})
	m := sha256.Sum256(out.Message)
	cm := sha256.Sum256([]byte(out.Comment))
	h.Write(m[:])
	h.Write(cm[:])
	h.Write(out.Commitment.Hiding)
	h.Write(out.Commitment.Binding)
	h.Write(out.ChallengeNonce)
	return h.Sum(nil)
}
