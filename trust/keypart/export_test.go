package keypart

import (
	"context"
	"encoding/json"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Test-only access for package keypart_test (which imports keyparttest,
// so it cannot be package keypart).

func (k *Keypart) BeginAssertionT(ctx context.Context, who Person, ch []byte) (json.RawMessage, *webauthn.SessionData, error) {
	return k.beginAssertion(ctx, who, ch, false)
}

func (k *Keypart) FinishAssertionT(ctx context.Context, who Person, sd *webauthn.SessionData, raw []byte) (Passkey, error) {
	return k.finishAssertion(ctx, who, sd, raw)
}
