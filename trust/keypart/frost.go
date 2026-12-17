package keypart

// FROST(Ed25519, SHA-512), RFC 9591, 2-of-3, over github.com/bytemare/frost
// (Carl, 2026-12-16: a real library, no hand-rolled crypto). This file
// is the thin layer between the wire's bytes and bytemare's types, plus
// the checks keypart adds on top:
//
//   - Every point from outside (the public package, a commitment) is
//     decoded with filippo.io/edwards25519 and refused if it is of small
//     order: bytemare refuses the identity and the generator only, and a
//     small-order commitment lets a dishonest device bias the group
//     commitment (iodesystems/trust's frost.go refused them too).
//   - Every scalar from outside must be canonical (< L).
//   - The host makes its share only AFTER the device's share verified
//     (RFC 9591 5.4): a share made over a list the device chose, before
//     checking it, is a free signing oracle on part 1.
//   - The aggregate is checked with crypto/ed25519 before anything uses
//     it: whatever bytemare did, what leaves is a valid RFC 8032
//     signature under the group key, or nothing.
//   - Nonces live in a bytemare Signer that Sign clears (its
//     ClearNonceCommitment): one Signer per round, dropped with the
//     ceremony on any failure, so a nonce is never used twice.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	"github.com/bytemare/ecc"
	"github.com/bytemare/frost"
	secretsharing "github.com/bytemare/secret-sharing"
)

const group = ecc.Edwards25519Sha512

// point decodes a 32-byte point from outside, refusing small order.
func point(b []byte) (*edwards25519.Point, error) {
	if len(b) != 32 {
		return nil, errors.New("a point is 32 bytes")
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return nil, errors.New("not a point of the curve")
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, errors.New("a point of small order")
	}
	return p, nil
}

func canonicalScalar(b []byte) bool {
	_, err := new(edwards25519.Scalar).SetCanonicalBytes(b)
	return len(b) == 32 && err == nil
}

func idScalar(i int) *edwards25519.Scalar {
	var b [32]byte
	b[0] = byte(i)
	s, _ := new(edwards25519.Scalar).SetCanonicalBytes(b[:])
	return s
}

// baseMult is s·G for a canonical 32-byte scalar s.
func baseMult(s []byte) ([]byte, bool) {
	sc, err := new(edwards25519.Scalar).SetCanonicalBytes(s)
	if err != nil {
		return nil, false
	}
	return new(edwards25519.Point).ScalarBaseMult(sc).Bytes(), true
}

func (p Public) check() error {
	if len(p.Group) != ed25519.PublicKeySize {
		return invalid("public package: the group key is %d bytes, not 32", len(p.Group))
	}
	c0, err := point(p.Group)
	if err != nil {
		return invalid("public package: the group key: %v", err)
	}
	c1, err := point(p.Coef[:])
	if err != nil {
		return invalid("public package: the coefficient: %v", err)
	}
	for i := 1; i <= 3; i++ {
		v, err := point(p.Verifying[i-1][:])
		if err != nil {
			return invalid("public package: part %d's verifying share: %v", i, err)
		}
		want := new(edwards25519.Point).Add(c0, new(edwards25519.Point).ScalarMult(idScalar(i), c1))
		if want.Equal(v) != 1 {
			return invalid("public package: part %d's verifying share does not match the commitments: not one split", i)
		}
	}
	return nil
}

// whichPart is the part number (1..3) whose verifying share s·G is, or 0.
func (p Public) whichPart(s []byte) int {
	sg, ok := baseMult(s)
	if !ok {
		return 0
	}
	for i := 1; i <= 3; i++ {
		if string(sg) == string(p.Verifying[i-1][:]) {
			return i
		}
	}
	return 0
}

func (p *Part) check(pub Public) error {
	if p == nil {
		return invalid("no part")
	}
	if p.key != pub.MinisignID {
		return fmt.Errorf("%w: this is part %d of key %s, not of key %s: use the part of this key", ErrInvalid, p.n, minisignIDString(p.key), pub.MinisignIDString())
	}
	switch got := pub.whichPart(p.share[:]); got {
	case p.n:
		return nil
	case 0:
		return fmt.Errorf("%w: this part %d is not a part of key %s: its share does not match (damaged, or of another split of the same key ID)", ErrInvalid, p.n, pub.MinisignIDString())
	default:
		return fmt.Errorf("%w: this text says part %d, but its share is part %d of key %s", ErrInvalid, p.n, got, pub.MinisignIDString())
	}
}

func acceptHostPart(pub Public, b []byte) (*HostPart, error) {
	if len(b) != 32 || !canonicalScalar(b) {
		return nil, invalid("the host part (part 1) is a 32-byte scalar")
	}
	switch pub.whichPart(b) {
	case 1:
		h := &HostPart{key: pub.MinisignID}
		copy(h.share[:], b)
		return h, nil
	case 2:
		return nil, fmt.Errorf("%w: this is part 2 of key %s, the device's part: it belongs on your device, never on the host. Give the host part 1", ErrPartMisplaced, pub.MinisignIDString())
	case 3:
		return nil, fmt.Errorf("%w: this is part 3 of key %s, the backup: keep it in your password manager, never on the host. Give the host part 1", ErrPartMisplaced, pub.MinisignIDString())
	}
	return nil, invalid("this is not part 1 of key %s (its share matches no part of the split)", pub.MinisignIDString())
}

// config is pub as a bytemare FROST configuration: threshold 2 of 3.
func (p Public) config() (*frost.Configuration, error) {
	vk := group.NewElement()
	if err := vk.Decode(p.Group); err != nil {
		return nil, invalid("public package: the group key: %v", err)
	}
	cfg := &frost.Configuration{Ciphersuite: frost.Ed25519, Threshold: 2, MaxSigners: 3, VerificationKey: vk}
	for i := 1; i <= 3; i++ {
		s, err := frost.NewPublicKeyShare(frost.Ed25519, uint16(i), p.Verifying[i-1][:])
		if err != nil {
			return nil, invalid("public package: part %d: %v", i, err)
		}
		cfg.SignerPublicKeyShares = append(cfg.SignerPublicKeyShares, s)
	}
	if err := cfg.Init(); err != nil {
		return nil, invalid("public package: %v", err)
	}
	return cfg, nil
}

// signer is participant id holding secret, ready to Commit.
func signer(pub Public, id int, secret []byte) (*frost.Configuration, *frost.Signer, error) {
	cfg, err := pub.config()
	if err != nil {
		return nil, nil, err
	}
	ks, err := frost.NewKeyShare(frost.Ed25519, uint16(id), secret, pub.Verifying[id-1][:], pub.Group)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: part %d: %v", ErrInvalid, id, err)
	}
	s, err := cfg.Signer(ks)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: part %d: %v", ErrInvalid, id, err)
	}
	return cfg, s, nil
}

func wireOf(c *frost.Commitment) Commitment {
	return Commitment{ID: int(c.SignerID), Hiding: c.HidingNonceCommitment.Encode(), Binding: c.BindingNonceCommitment.Encode()}
}

// frostOf is a commitment from outside as bytemare's, after keypart's
// own checks (a participant 1..3, two points not of small order).
// cid is bytemare's local commitment id (it names a Signer's nonces;
// the RFC has no such field, and the other party's is never sent).
func frostOf(c Commitment, cid uint64) (*frost.Commitment, error) {
	if c.ID < 1 || c.ID > 3 {
		return nil, invalid("a commitment's id is a part number, 1..3, not %d", c.ID)
	}
	out := &frost.Commitment{SignerID: uint16(c.ID), CommitmentID: cid, Group: group,
		HidingNonceCommitment: group.NewElement(), BindingNonceCommitment: group.NewElement()}
	for _, x := range []struct {
		b []byte
		e *ecc.Element
		n string
	}{{c.Hiding, out.HidingNonceCommitment, "hiding"}, {c.Binding, out.BindingNonceCommitment, "binding"}} {
		if _, err := point(x.b); err != nil {
			return nil, invalid("part %d's %s commitment: %v", c.ID, x.n, err)
		}
		if err := x.e.Decode(x.b); err != nil {
			return nil, invalid("part %d's %s commitment: %v", c.ID, x.n, err)
		}
	}
	return out, nil
}

// hostRound is the host's half of one round in progress: part 1's
// Signer (holding this round's nonces) and its commitment.
type hostRound struct {
	pub    Public
	cfg    *frost.Configuration
	signer *frost.Signer
	mine   *frost.Commitment
}

func newHostRound(pub Public, h *HostPart) (*hostRound, error) {
	cfg, s, err := signer(pub, 1, h.share[:])
	if err != nil {
		return nil, err
	}
	return &hostRound{pub: pub, cfg: cfg, signer: s, mine: s.Commit()}, nil
}

func (r *hostRound) commitment() Commitment { return wireOf(r.mine) }

// finish takes the device's commitment and share over msg: it verifies
// the share first, then makes part 1's (spending the nonces), aggregates
// and verifies the Ed25519 signature. Any error ends the round; its
// nonces are gone either way (drop the hostRound).
func (r *hostRound) finish(theirs Commitment, share, msg []byte) ([]byte, error) {
	defer r.signer.ClearNonceCommitment(r.mine.CommitmentID)
	if theirs.ID != 2 && theirs.ID != 3 {
		return nil, invalid("the device signs as part 2 or 3, not %d", theirs.ID)
	}
	dc, err := frostOf(theirs, r.mine.CommitmentID+1)
	if err != nil {
		return nil, err
	}
	if len(share) != 32 || !canonicalScalar(share) {
		return nil, invalid("part %d's share: a canonical 32-byte scalar", theirs.ID)
	}
	z := group.NewScalar()
	if err := z.Decode(share); err != nil {
		return nil, invalid("part %d's share: %v", theirs.ID, err)
	}
	list := frost.CommitmentList{r.mine.Copy(), dc}
	list.Sort()
	ds := &frost.SignatureShare{SignatureShare: z, SignerIdentifier: uint16(theirs.ID), Group: group}
	if err := r.cfg.VerifySignatureShare(ds, msg, list); err != nil {
		return nil, fmt.Errorf("%w: part %d's signature share does not check: another part (was part %d of key %s used?), or another message", ErrInvalid, theirs.ID, theirs.ID, r.pub.MinisignIDString())
	}
	hs, err := r.signer.Sign(msg, list)
	if err != nil {
		return nil, fmt.Errorf("keypart: part 1's share: %w", err)
	}
	sig, err := r.cfg.AggregateSignatures(msg, []*frost.SignatureShare{hs, ds}, list, true)
	if err != nil {
		return nil, fmt.Errorf("keypart: aggregating: %w", err)
	}
	out := append(sig.R.Encode(), sig.Z.Encode()...)
	if !ed25519.Verify(r.pub.Group, msg, out) {
		return nil, errors.New("keypart: the combined signature does not verify under the group key")
	}
	return out, nil
}

// SignRound is the DEVICE's half of one round, in Go (the production
// device is the host app's JS client; this is the same protocol, for Go
// clients, the CLI and tests): p is Checked against pub, fresh nonces are
// committed, and p's share of msg is made over the list of host and its
// own commitment. The nonces are used once and cleared.
func (p *Part) SignRound(pub Public, host Commitment, msg []byte) (mine Commitment, share []byte, err error) {
	if err := p.check(pub); err != nil {
		return Commitment{}, nil, err
	}
	if host.ID != 1 {
		return Commitment{}, nil, invalid("the host signs as part 1, not %d", host.ID)
	}
	_, s, err := signer(pub, p.n, p.share[:])
	if err != nil {
		return Commitment{}, nil, err
	}
	c := s.Commit()
	defer s.ClearNonceCommitment(c.CommitmentID)
	hc, err := frostOf(host, c.CommitmentID+1)
	if err != nil {
		return Commitment{}, nil, err
	}
	list := frost.CommitmentList{hc, c.Copy()}
	list.Sort()
	z, err := s.Sign(msg, list)
	if err != nil {
		return Commitment{}, nil, fmt.Errorf("keypart: part %d's share: %w", p.n, err)
	}
	return wireOf(c), z.SignatureShare.Encode(), nil
}

// deal: see Deal.
func deal(seed []byte, minisignID [8]byte) (Public, *HostPart, [2]*Part, error) {
	var none [2]*Part
	var secret *ecc.Scalar
	if seed != nil {
		if len(seed) != ed25519.SeedSize {
			return Public{}, nil, none, invalid("an Ed25519 seed is 32 bytes")
		}
		// RFC 8032 5.1.5: the secret scalar is the clamped first half of
		// SHA-512(seed), reduced: what the public key is that scalar times G.
		h := sha512.Sum512(seed)
		sc, err := new(edwards25519.Scalar).SetBytesWithClamping(h[:32])
		clear(h[:])
		if err != nil {
			return Public{}, nil, none, err
		}
		secret = group.NewScalar()
		if err := secret.Decode(sc.Bytes()); err != nil {
			return Public{}, nil, none, err
		}
	}
	shares, poly, err := secretsharing.ShardReturnPolynomial(group, secret, 2, 3)
	if err != nil {
		return Public{}, nil, none, fmt.Errorf("keypart: dealing: %w", err)
	}
	coms, err := secretsharing.Commit(group, poly)
	if err != nil {
		return Public{}, nil, none, fmt.Errorf("keypart: dealing: %w", err)
	}
	for _, c := range poly {
		c.Zero()
	}
	if minisignID == ([8]byte{}) {
		if _, err := rand.Read(minisignID[:]); err != nil {
			return Public{}, nil, none, err
		}
	}
	pub := Public{Group: ed25519.PublicKey(coms[0].Encode()), MinisignID: minisignID}
	copy(pub.Coef[:], coms[1].Encode())
	for i, s := range shares {
		copy(pub.Verifying[i][:], s.PublicKey().Encode())
	}
	if err := pub.check(); err != nil {
		return Public{}, nil, none, err
	}
	host := &HostPart{key: minisignID}
	copy(host.share[:], shares[0].SecretKey().Encode())
	var parts [2]*Part
	for i := range 2 {
		parts[i] = &Part{key: minisignID, n: i + 2}
		copy(parts[i].share[:], shares[i+1].SecretKey().Encode())
	}
	for _, s := range shares {
		s.SecretKey().Zero()
	}
	return pub, host, parts, nil
}
