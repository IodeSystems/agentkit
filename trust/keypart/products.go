package keypart

// Products: split keys as product (release) keys, a trust.ProductSigners.

import (
	"context"

	"github.com/iodesystems/agentkit/trust"
)

// Products is a trust.ProductSigners (trust.Hooks.Signers) that answers
// for every product with an ACTIVE split key held here, and passes every
// other product to base (nil: none). A split product's SignProduct
// answers trust.ErrSignExternal, so its approval is this package's
// ceremony (KindSign), recorded with trust.Authority.Signed.
func (k *Keypart) Products(base trust.ProductSigners) trust.ProductSigners {
	return products{k: k, base: base}
}

type products struct {
	k    *Keypart
	base trust.ProductSigners
}

func (p products) Check(ctx context.Context, who trust.Requester, s trust.SignSpec) (string, error) {
	return "", errUnimplemented
}

func (p products) SignProduct(ctx context.Context, s trust.SignSpec, prehash []byte) ([]byte, error) {
	return nil, errUnimplemented
}

func (p products) Public(ctx context.Context, s trust.SignSpec) (string, []byte, error) {
	return "", nil, errUnimplemented
}
