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
	"bytes"
	"context"
	"fmt"
)

// Split registers in's split, pending, and begins its proof ceremony.
// The owner's call. Refused before anything is stored: part 2 or 3 given
// as Part1 (ErrPartMisplaced, by name), a public package with no
// minisign_id, a key held active already, a minisign ID another key
// holds, a product that has an active key (ErrConflict). A pending key of
// the same ID is replaced (a proof that failed is tried again with a new
// Split), and every proof ceremony still in progress for it ends. The
// ceremony is started first and the key stored after, so a Split that
// cannot start stores nothing.
func (k *Keypart) Split(ctx context.Context, who Person, in SplitIn) (BeginOut, error) {
	if who.Sub == "" || !who.Owner {
		return BeginOut{}, fmt.Errorf("%w: registering a split key is the owner's", ErrForbidden)
	}
	if err := k.room(who.Sub); err != nil {
		return BeginOut{}, err
	}
	if err := checkRef(in.Ref); err != nil {
		return BeginOut{}, err
	}
	switch in.Mode {
	case ModeGenerate, ModeConvert:
	default:
		return BeginOut{}, invalid("mode %q: generate or convert", in.Mode)
	}
	if in.Product != "" && !ProductName(in.Product) {
		return BeginOut{}, invalid("product %q: lowercase letters, digits and dashes, 1..40", in.Product)
	}
	if in.Public.MinisignID == ([8]byte{}) {
		return BeginOut{}, invalid("the public package has no minisign_id: the device deals it with the key")
	}
	if err := in.Public.Check(); err != nil {
		return BeginOut{}, err
	}
	part, err := AcceptHostPart(in.Public, in.Part1)
	if err != nil {
		return BeginOut{}, err
	}
	keys, err := k.keys.Keys(ctx)
	if err != nil {
		return BeginOut{}, err
	}
	h := HostKey{Public: in.Public, Part: part, Product: in.Product, Mode: in.Mode, Created: k.cfg.Now(), By: nameOf(who)}
	if err := CanAdd(keys, h); err != nil {
		return BeginOut{}, err
	}
	k.dropProofs(h.KeyID())
	c := ceremony{sub: who.Sub, kind: KindProof, key: h, wrap: in.Wrap, ref: in.Ref}
	c.out = BeginOut{Rounds: 1}
	out, err := k.start(ctx, who, c)
	if err != nil {
		return BeginOut{}, err
	}
	if err := k.keys.PutKey(ctx, h); err != nil {
		k.dropProofs(h.KeyID())
		return BeginOut{}, err
	}
	k.emit(Event{Kind: EventKeyPending, Ceremony: out.Ceremony, Sub: who.Sub, Name: who.Name, KeyID: h.KeyID(), Detail: h.Product})
	return out, nil
}

// CanAdd is the rule for adding h to keys (a Split, the CLI's deal and
// import): not a key held active already, not a minisign ID another key
// holds, not a second active key for one product (rotate a product key
// with a key list). A pending key of the same ID may be replaced.
func CanAdd(keys []HostKey, h HostKey) error {
	for _, o := range keys {
		if o.KeyID() == h.KeyID() {
			if o.Active {
				return fmt.Errorf("%w: key %s is split and active already", ErrConflict, h.KeyID())
			}
			continue
		}
		if o.Public.MinisignID == h.Public.MinisignID {
			return fmt.Errorf("%w: minisign key ID %s is another key's", ErrConflict, h.Public.MinisignIDString())
		}
		if h.Product != "" && o.Product == h.Product && o.Active {
			return fmt.Errorf("%w: product %s has an active split key already (%s): rotate it with a key list", ErrConflict, h.Product, o.Public.MinisignIDString())
		}
	}
	return nil
}

// roundProof makes the proven key active, if it is still the key this
// ceremony proves: the stored key of that ID is pending with the same
// part 1 (a newer Split replaced it otherwise, and this stale proof must
// not activate the old parts), and no other key became its product's
// active key meanwhile. Then the attached Authority, if any, reloads its
// keys (trust.Authority.ReloadKeys), so a host that built it with
// Keypart.Keys signs with the new key at once.
func (k *Keypart) roundProof(ctx context.Context, c *ceremony, who Person, _ []byte) (RoundOut, error) {
	keys, err := k.keys.Keys(ctx)
	if err != nil {
		return RoundOut{}, k.fail(c, who, err)
	}
	h := c.key
	var cur *HostKey
	for i := range keys {
		o := &keys[i]
		if o.KeyID() == h.KeyID() {
			cur = o
			continue
		}
		if h.Product != "" && o.Product == h.Product && o.Active {
			return RoundOut{}, k.fail(c, who, fmt.Errorf("%w: product %s has another active split key now (%s): this one stays pending", ErrConflict, h.Product, o.Public.MinisignIDString()))
		}
	}
	if cur == nil || cur.Active || cur.Part == nil || !bytes.Equal(cur.Part.share[:], h.Part.share[:]) {
		return RoundOut{}, k.fail(c, who, fmt.Errorf("%w: key %s was split again (or removed, or activated) since this proof began: this proof is stale, nothing changed", ErrConflict, h.KeyID()))
	}
	h.Active = true
	if err := k.keys.PutKey(ctx, h); err != nil {
		return RoundOut{}, k.fail(c, who, err)
	}
	k.emit(Event{Kind: EventKeySplit, Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: h.KeyID(), Detail: h.Product})
	v := viewOf(h)
	v.Host = k.cfg.Host
	out := RoundOut{State: StateTested, Key: &v}
	if a := k.auth.Load(); a != nil {
		if err := a.ReloadKeys(ctx); err != nil {
			out.Notice = "the key is active here, but trust did not take it yet: " + err.Error()
			k.emit(Event{Kind: EventReloadFailed, Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: h.KeyID(), Detail: err.Error()})
		}
	}
	return out, nil
}

// ProductName is a product name's rule (trust's): lowercase letters,
// digits and dashes, 1..40.
func ProductName(s string) bool {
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
