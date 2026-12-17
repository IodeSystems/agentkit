package keypart

// The storage hooks: where the host keeps what keypart needs to remember.
// Four small interfaces, so a host with a database implements each over
// its own tables; NewFileStore (one 0600 JSON file, flocked) and
// NewMemStore (tests, demos) implement all four.
//
// Every method is called from request goroutines concurrently and must be
// safe for that. A write must be durable before it returns: keypart
// answers the person as soon as it does (a wrap released and then lost is
// a sealed copy that never opens again).

import (
	"context"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// KeyStore holds the split keys and their host parts.
type KeyStore interface {
	// Keys is every split key held, pending or active. Called at every
	// Begin, Split and SigningKeys, so a key split or tested is seen at
	// once. Each HostKey's Part must be the stored part 1.
	Keys(ctx context.Context) ([]HostKey, error)
	// PutKey stores k under k.KeyID(), creating or replacing it: a
	// Split's pending key, then the same key Active once its proof signs.
	PutKey(ctx context.Context, k HostKey) error
	// DeleteKey removes key keyID (ErrNotFound if none).
	DeleteKey(ctx context.Context, keyID string) error
}

// Passkey is one registered WebAuthn credential of a person (public
// halves only).
type Passkey struct {
	Name       string              `json:"name"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"last_used,omitzero"`
	Credential webauthn.Credential `json:"credential"`
}

// PasskeyStore holds each person's passkeys, by Person.Sub.
type PasskeyStore interface {
	// Passkeys is sub's passkeys (none: empty, no error). Called at every
	// Begin (the assertion allows exactly these) and Unlock.
	Passkeys(ctx context.Context, sub string) ([]Passkey, error)
	// PutPasskey stores p for sub, keyed by its credential ID: added at
	// registration, replaced after each tap (sign count, last use).
	PutPasskey(ctx context.Context, sub string, p Passkey) error
	// RemovePasskey removes sub's passkey named name (ErrNotFound).
	RemovePasskey(ctx context.Context, sub, name string) error
}

// WrapStore holds the wrap secrets: 32 random bytes per person (sub) per
// key (minisign key ID), the host's half of every sealed device copy of a
// part (device.go). Released only in the answer to a verified tap that
// asked for it. Never log one.
type WrapStore interface {
	// Wrap is sub's wrap for minisignID. With create, a missing one is made
	// (32 bytes from crypto/rand) and stored before it returns: made is
	// then true. Without, a missing one is ErrNotFound.
	Wrap(ctx context.Context, sub, minisignID string, create bool) (secret []byte, made bool, err error)
	// Wraps is sub's wraps' records, never the secrets.
	Wraps(ctx context.Context, sub string) ([]WrapInfo, error)
	// ForgetWrap deletes sub's wrap for minisignID (none: no error): every
	// sealed copy of that part under it stops opening.
	ForgetWrap(ctx context.Context, sub, minisignID string) error
}

// EnrollStore holds one-time enrollment codes (Keypart.NewEnrollCode):
// what lets a person add a passkey when they have none yet. Optional:
// without one, only Person.MayAddPasskey adds passkeys.
type EnrollStore interface {
	// PutEnrollCode stores a code's SHA-256 for sub until expires
	// (replacing sub's earlier one: one code per person at a time).
	PutEnrollCode(ctx context.Context, sub string, hash [32]byte, expires time.Time) error
	// TakeEnrollCode reports whether hash is sub's code, unexpired at now,
	// and deletes it if so: a code adds one passkey, once.
	TakeEnrollCode(ctx context.Context, sub string, hash [32]byte, now time.Time) (bool, error)
}
