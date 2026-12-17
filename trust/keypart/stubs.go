package keypart

import (
	"context"
)

// C0 stubs, filled in by C1..C7.

func (k *Keypart) roundProof(ctx context.Context, c *ceremony, who Person, sig []byte) (RoundOut, error) {
	return RoundOut{}, errUnimplemented
}

// Split registers a new split's host part and begins its proof (the
// owner's call).
func (k *Keypart) Split(ctx context.Context, who Person, in SplitIn) (BeginOut, error) {
	return BeginOut{}, errUnimplemented
}
