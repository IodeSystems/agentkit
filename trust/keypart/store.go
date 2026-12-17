package keypart

// The storage hooks: where the host keeps what keypart needs to remember.
// Small interfaces, so a host with a database (or a replicated log of its
// own) implements each over what it already has; NewFileStore (one 0600
// JSON file, flocked) and NewMemStore (tests, demos) implement them all,
// and Config.Store takes either as the whole set.
//
// Every method is called from request goroutines concurrently and must be
// safe for that. A write must be durable before it returns: keypart
// answers the person as soon as it does (a wrap released and then lost is
// a sealed copy that never opens again).

import (
	"context"
	"crypto"
	"time"
)

// Store is every store at once: what NewFileStore and NewMemStore return,
// and what Config.Store takes. A host with stores of its own sets
// Config's per-store fields instead (each overrides Store's).
type Store interface {
	KeyStore
	PasskeySource
	PasskeyRegistry
	WrapStore
	EnrollStore
}

// KeyStore holds the split keys and their host parts.
type KeyStore interface {
	// Keys is every split key held, pending or active. Called at every
	// Begin, Split, proof and SigningKeys, so a key split or tested is seen
	// at once. Each HostKey's Part must be the stored part 1.
	Keys(ctx context.Context) ([]HostKey, error)
	// PutKey stores k under k.KeyID(), creating or replacing it: a
	// Split's pending key, then the same key Active once its proof signs.
	PutKey(ctx context.Context, k HostKey) error
	// DeleteKey removes key keyID (ErrNotFound if none).
	DeleteKey(ctx context.Context, keyID string) error
}

// Passkey is one registered WebAuthn credential of a person: public
// halves only.
type Passkey struct {
	// Name is where it lives ("phone", "1Password"), unique per person.
	Name string `json:"name"`
	// CredentialID is the WebAuthn credential ID (raw bytes).
	CredentialID []byte `json:"credential_id"`
	// PublicKey is the credential public key as a COSE_Key, the bytes the
	// registration's attested credential data carries. A source that keeps
	// the key another way sets Key instead.
	PublicKey []byte `json:"public_key,omitempty"`
	// Key, when PublicKey is empty: an *ecdsa.PublicKey (P-256, P-384 or
	// P-521), an ed25519.PublicKey or an *rsa.PublicKey, which keypart
	// encodes as COSE (ES256/384/512, EdDSA, RS256). Never stored by
	// keypart's own stores (they keep PublicKey).
	Key crypto.PublicKey `json:"-"`
	// SignCount is the authenticator's counter at its last verified tap.
	// Many authenticators, and every synced passkey, always report 0: a
	// count that stays 0 is normal. A count that goes back from a non-zero
	// one is a cloned authenticator, and keypart refuses that tap.
	SignCount uint32 `json:"sign_count"`
	// BackupEligible is the registration's BE flag (a synced passkey),
	// which go-webauthn checks every tap against. nil: not recorded, and
	// the check is skipped (a source whose records never kept it).
	BackupEligible *bool `json:"backup_eligible,omitempty"`
	// UserID is the WebAuthn user ID (user handle) the credential was
	// registered with, when the host registered it its own way with its
	// own ID (a device key, an account number). Empty: UserID(sub), which
	// is what keypart's own registration uses. A tap's userHandle, when
	// the authenticator sends one, must equal the TAPPED credential's
	// UserID; credentials of one person may have different ones. Which
	// person a credential belongs to is still PasskeySource.Passkeys(sub)
	// alone: a handle never chooses the person.
	UserID   []byte    `json:"user_id,omitempty"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used,omitzero"`
}

// PasskeySource is where keypart reads each person's passkeys and
// records their use: required. A host whose passkeys live elsewhere (its
// own login, a replicated log) implements just this and leaves
// Config.Registry nil.
type PasskeySource interface {
	// Passkeys is sub's passkeys (none: empty, no error). Called at every
	// Begin (the assertion allows exactly these) and Unlock.
	Passkeys(ctx context.Context, sub string) ([]Passkey, error)
	// Used records a verified tap of sub's credential credID: its new
	// counter and when. It must be atomic per credential: if the stored
	// count is non-zero and count is not above it (a concurrent tap with
	// the same counter, or a clone), store nothing and return an error
	// wrapping ErrConflict; keypart then refuses the tap. count 0 after 0
	// is a normal tap. An unknown credential is ErrNotFound.
	Used(ctx context.Context, sub string, credID []byte, count uint32, at time.Time) error
}

// PasskeyRegistry adds and removes passkeys: optional. With none
// (Config.Registry nil and Config.Store not used for passkeys), the
// register and remove routes answer 404, and the host adds passkeys its
// own way.
type PasskeyRegistry interface {
	// AddPasskey stores p as sub's (a name or credential ID taken, or
	// MaxPasskeys reached: an error wrapping ErrConflict).
	AddPasskey(ctx context.Context, sub string, p Passkey) error
	// RemovePasskey removes sub's passkey named name (ErrNotFound).
	RemovePasskey(ctx context.Context, sub, name string) error
}

// WrapStore holds the wrap secrets: 32 bytes per person (sub) per key
// (minisign key ID), the host's half of every sealed device copy of a
// part (device.go). Released only in the answer to a verified tap that
// asked for it. Never log one.
//
// A wrap must be STABLE until ForgetWrap: every Wrap for one sub and key
// returns the same 32 bytes, or the device's sealed copy stops opening.
// They may be random and stored (keypart's stores), or derived (an HKDF
// of a host secret, the sub, the key and an epoch that ForgetWrap moves
// on), which lets several hosts release the same wrap with no shared
// table.
type WrapStore interface {
	// Wrap is sub's wrap for minisignID. With create, a missing one is
	// made (or derived) and durable before it returns: made is then true
	// (a derived store reports made for the first release it records, or
	// always false if it keeps no record). Without create, a missing one
	// is ErrNotFound.
	Wrap(ctx context.Context, sub, minisignID string, create bool) (secret []byte, made bool, err error)
	// Wraps is sub's wraps' records, never the secrets.
	Wraps(ctx context.Context, sub string) ([]WrapInfo, error)
	// ForgetWrap ends sub's wrap for minisignID (none: no error): every
	// sealed copy of that part under it stops opening, and the next Wrap
	// with create is a different secret.
	ForgetWrap(ctx context.Context, sub, minisignID string) error
}

// EnrollStore holds one-time enrollment codes (Keypart.NewEnrollCode):
// what lets a person add a passkey when they have none yet. Optional:
// without one, only Person.MayAddPasskey adds passkeys.
type EnrollStore interface {
	// PutEnrollCode stores a code's SHA-256 for sub until expires
	// (replacing sub's earlier one: one code per person at a time).
	PutEnrollCode(ctx context.Context, sub string, hash [32]byte, expires time.Time) error
	// EnrollCodeValid reports whether hash is sub's code, unexpired at
	// now, and keeps it (register/begin asks; register/finish takes).
	EnrollCodeValid(ctx context.Context, sub string, hash [32]byte, now time.Time) (bool, error)
	// TakeEnrollCode reports whether hash is sub's code, unexpired at now,
	// and deletes it if so: a code adds one passkey, once.
	TakeEnrollCode(ctx context.Context, sub string, hash [32]byte, now time.Time) (bool, error)
}
