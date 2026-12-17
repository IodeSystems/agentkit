package keypart

// Passkeys: WebAuthn over github.com/go-webauthn/webauthn (as
// iodesystems/trust's passkeys.go). User verification is required for
// every registration and every tap.

import (
	"context"

	"github.com/go-webauthn/webauthn/webauthn"
)

type relyingParty struct{ wa *webauthn.WebAuthn }

func newRelyingParty(rp RP) (*relyingParty, error) { return &relyingParty{}, nil }

// RegisterBegin starts adding a passkey for who.
func (k *Keypart) RegisterBegin(ctx context.Context, who Person, in RegisterBeginIn) (RegisterBeginOut, error) {
	return RegisterBeginOut{}, errUnimplemented
}

// RegisterFinish verifies the new credential and stores it.
func (k *Keypart) RegisterFinish(ctx context.Context, who Person, in RegisterFinishIn) (StateOut, error) {
	return StateOut{}, errUnimplemented
}

// ListPasskeys is who's passkeys.
func (k *Keypart) ListPasskeys(ctx context.Context, who Person) (PasskeysOut, error) {
	return PasskeysOut{}, errUnimplemented
}

// RemovePasskey removes one of who's passkeys (Person.Recent).
func (k *Keypart) RemovePasskey(ctx context.Context, who Person, in PasskeyRemoveIn) (StateOut, error) {
	return StateOut{}, errUnimplemented
}

// ListWraps is who's wraps (never the secrets).
func (k *Keypart) ListWraps(ctx context.Context, who Person) (WrapsOut, error) {
	return WrapsOut{}, errUnimplemented
}

// ForgetWrap forgets one of who's wraps (Person.Recent).
func (k *Keypart) ForgetWrap(ctx context.Context, who Person, in WrapForgetIn) (StateOut, error) {
	return StateOut{}, errUnimplemented
}
