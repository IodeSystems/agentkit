package keypart

// The key-list ceremony (KindKeys): a split key that trust's scope lets
// sign keys signs the next key list (trust.Authority.KeyListDraft, then
// PublishKeyList), one tap, one round. Rotating a key is publishing a
// list: see docs/trust.md "Keys and their scopes".

import (
	"context"
	"fmt"

	"github.com/iodesystems/agentkit/trust"
)

// BeginKeys starts signing the key list in.Keys with a split key held
// here (in.Signer chooses, as Decision.Key does for a run; empty: trust's
// first key that may sign keys). The owner's call (Person.Owner). An
// OverrideReason takes the step though hosts lag behind (trust's rotation
// guard), recorded with the person's name; it is checked as a reason is
// (RefusePart, then trust's rules).
func (k *Keypart) BeginKeys(ctx context.Context, who Person, in KeysBeginIn) (BeginOut, error) {
	a, keys, err := k.prepare(ctx, who)
	if err != nil {
		return BeginOut{}, err
	}
	if !who.Owner {
		return BeginOut{}, fmt.Errorf("%w: signing a key list is the owner's", ErrForbidden)
	}
	if err := checkRef(in.Ref); err != nil {
		return BeginOut{}, err
	}
	if err := RefusePart("override reason", in.OverrideReason, publics(keys)...); err != nil {
		return BeginOut{}, err
	}
	var ov trust.Override
	if in.OverrideReason != "" {
		r, err := trust.CheckDecisionReason(in.OverrideReason)
		if err != nil {
			return BeginOut{}, err
		}
		ov = trust.Override{Reason: r, By: nameOf(who)}
	}
	dr, err := a.KeyListDraft(ctx, in.Keys, in.Signer)
	if err != nil {
		return BeginOut{}, err
	}
	h, err := held(keys, dr.Key)
	if err != nil {
		return BeginOut{}, err
	}
	c := ceremony{sub: who.Sub, kind: KindKeys, key: h, canon: dr.Canon, override: ov, wrap: in.Wrap, ref: in.Ref,
		msg: append([]byte(dr.Domain), dr.Canon...)}
	c.out = BeginOut{Domain: dr.Domain, Canon: dr.Canon, Rounds: 1}
	return k.start(ctx, who, c)
}
