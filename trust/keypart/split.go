package keypart

// Split: registering a split dealt on the device, and the proof ceremony
// (KindProof) that makes it active.
//
// The device deals (generate: a new key; convert: an existing key's seed,
// so its public key and every pin of it stay), shows the person parts 2
// and 3 to keep, and sends the host the public package and part 1. The
// host stores the key PENDING: it signs nothing yet. The proof ceremony
// then signs ProofPrefix ‖ ceremony ‖ nonce with part 1 and the device's
// part under the person's tap: a signature that verifies under the group
// key shows the parts the host and the device hold are one key's, and
// that the person holding them is the owner who tapped. Then the key is
// active, the "key.split" event fires, and the host rebuilds its
// trust.Authority with SigningKeys (or, for a product key, nothing:
// Products reads keys per call).
//
// iodesystems/trust's convert also asked for a whole-key signature (the
// old key's own, before the split) as proof of possession; keypart does
// not: the FROST proof under the owner's tap is that proof (it can only
// verify under the group key if the parts are shares of that key's
// secret).

import (
	"context"
	"fmt"
)

// Split registers in's split, pending, and begins its proof ceremony.
// The owner's call. Part 2 or 3 given as Part1 is refused by name
// (ErrPartMisplaced), as is a key held active already (ErrConflict). A
// pending key of the same ID is replaced (a proof that failed is tried
// again with a new Split).
func (k *Keypart) Split(ctx context.Context, who Person, in SplitIn) (BeginOut, error) {
	if who.Sub == "" || !who.Owner {
		return BeginOut{}, fmt.Errorf("%w: registering a split key is the owner's", ErrForbidden)
	}
	switch in.Mode {
	case ModeGenerate, ModeConvert:
	default:
		return BeginOut{}, invalid("mode %q: generate or convert", in.Mode)
	}
	if in.Product != "" && !productName(in.Product) {
		return BeginOut{}, invalid("product %q: lowercase letters, digits and dashes, 1..40", in.Product)
	}
	if err := in.Public.Check(); err != nil {
		return BeginOut{}, err
	}
	part, err := AcceptHostPart(in.Public, in.Part1)
	if err != nil {
		return BeginOut{}, err
	}
	keys, err := k.cfg.Keys.Keys(ctx)
	if err != nil {
		return BeginOut{}, err
	}
	h := HostKey{Public: in.Public, Part: part, Product: in.Product, Mode: in.Mode, Created: k.cfg.Now(), By: nameOf(who)}
	for _, o := range keys {
		if o.KeyID() == h.KeyID() && o.Active {
			return BeginOut{}, fmt.Errorf("%w: key %s is split and active already", ErrConflict, h.KeyID())
		}
		if o.KeyID() != h.KeyID() && o.Public.MinisignID == h.Public.MinisignID {
			return BeginOut{}, fmt.Errorf("%w: minisign key ID %s is another key's", ErrConflict, h.Public.MinisignIDString())
		}
		if in.Product != "" && o.Product == in.Product && o.Active {
			return BeginOut{}, fmt.Errorf("%w: product %s has a split key already (%s): rotate it with a key list", ErrConflict, in.Product, o.Public.MinisignIDString())
		}
	}
	if err := k.cfg.Keys.PutKey(ctx, h); err != nil {
		return BeginOut{}, err
	}
	c := ceremony{sub: who.Sub, kind: KindProof, key: h, wrap: in.Wrap}
	c.out = BeginOut{Rounds: 1}
	return k.start(ctx, who, c)
}

// roundProof makes the proven key active.
func (k *Keypart) roundProof(ctx context.Context, c *ceremony, who Person, _ []byte) (RoundOut, error) {
	h := c.key
	h.Active = true
	if err := k.cfg.Keys.PutKey(ctx, h); err != nil {
		return RoundOut{}, k.fail(c, who, err)
	}
	k.emit(Event{Kind: "key.split", Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: h.KeyID(), Detail: h.Product})
	v := viewOf(h)
	return RoundOut{State: StateTested, Key: &v}, nil
}

func productName(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}
