package keypart

import (
	"context"

	"github.com/iodesystems/agentkit/trust"
)

// C0 stubs, filled in by C1..C7.

func (k *Keypart) beginSign(c *ceremony, r trust.Request, in BeginIn, keys []HostKey) error {
	return errUnimplemented
}
func (k *Keypart) roundSign(ctx context.Context, a *trust.Authority, c *ceremony, who Person, sig []byte) (RoundOut, error) {
	return RoundOut{}, errUnimplemented
}
func (k *Keypart) roundProof(ctx context.Context, c *ceremony, who Person, sig []byte) (RoundOut, error) {
	return RoundOut{}, errUnimplemented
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
