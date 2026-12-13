package secretstore

import (
	"errors"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// An unbuilt resolver resolves nothing: an empty value would be delivered
// as if it were the secret.
func TestAnUnbuiltResolverResolvesNothing(t *testing.T) {
	for _, r := range []isolation.SecretResolver{Env(), File(t.TempDir()), OnePassword("me")} {
		if v, err := r.Resolve(t.Context(), "env:HOME"); !errors.Is(err, isolation.ErrNotImplemented) || v != nil {
			t.Errorf("%T: %v %v", r, v, err)
		}
	}
}
