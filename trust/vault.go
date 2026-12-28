package trust

// The vault: the local agent's one encrypted file. It holds the secrets,
// trust's two Ed25519 signing keys (permits and profile grants; run
// grants: a separate key, hooks.go Keys), trust's X25519 link key, the TOTP seed and
// the enrolled hosts. AES-256-GCM under a KEK from the passphrase by
// PBKDF2-SHA256 (crypto/pbkdf2, stdlib) with a stored salt and iteration
// count; written atomically (a 0600 temp file in the same directory,
// fsynced, renamed over, the directory fsynced), so a crash leaves the old
// vault or the new one, never half of either.
//
// What protects the file is the passphrase and the KDF, and nothing else.
// TOTP does not: its seed is inside the vault, so whoever has the file and
// the passphrase decrypts everything offline, TOTP or not. TOTP gates the
// RUNNING agent: unlocking it, approving through it, a guessed passphrase
// tried against its socket (docs/trust.md). Hence the high iteration
// count, stored in the file so it can be raised later without a format
// change.
//
// Not in the vault: trust exec's used-grants record. That is root's
// /var/lib/trust/used on the target, and only that: a vault a user's
// daemon unlocks is a file that user can edit or roll back, and a record
// there could let a grant run twice as root.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// DefaultIterations is the PBKDF2-SHA256 count for a new vault (OWASP's
// 2023 figure for PBKDF2-HMAC-SHA256).
const DefaultIterations = 600_000

// MinIterations is the least a vault may be created with outside tests:
// below it the passphrase is the whole protection with too little cost.
const MinIterations = 100_000

// ErrBadPassphrase is a vault that did not decrypt.
var ErrBadPassphrase = errors.New("trust: wrong passphrase (or the vault was altered)")

// VaultSecret is one secret: its values (a single "value" key for a plain
// secret), and when it must be rotated (zero: no expiry).
type VaultSecret struct {
	Values  map[string]string `json:"values"`
	Expires time.Time         `json:"expires,omitzero"`
	Updated time.Time         `json:"updated,omitzero"`
}

// TOTPState is the enrolled second factor: its seed, and the last step a
// code was accepted for (one code per step: replay is refused, across
// restarts too).
type TOTPState struct {
	Seed     []byte `json:"seed"`
	LastStep int64  `json:"last_step"`
}

// VaultData is the vault's plaintext.
type VaultData struct {
	SigningSeed []byte `json:"signing_seed"` // Ed25519: permits, profile grants, admissions (VaultSigningScope)
	// GrantSeed is the run key's (Ed25519, scoped to runs:
	// VaultRunScope): what targets pin (`trust pubkey`). A vault from
	// before the split had none; OpenVault adds it (grantSeedFor) and
	// saves, and its hosts must be re-pinned (`trust pubkey`'s keys in
	// exec.json), since the key they pinned no longer signs runs.
	GrantSeed []byte                 `json:"grant_seed"`
	LinkKey   []byte                 `json:"link_key"` // X25519 private
	TOTP      *TOTPState             `json:"totp,omitempty"`
	Secrets   map[string]VaultSecret `json:"secrets"`
	Hosts     []HostRecord           `json:"hosts"`
}

type vaultFile struct {
	V     int    `json:"v"`
	KDF   string `json:"kdf"`
	Iter  int    `json:"iter"`
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	CT    []byte `json:"ct"`
}

// aad is the header the ciphertext is bound to: a file whose iteration
// count or salt was edited does not decrypt.
func (f vaultFile) aad() []byte {
	b, _ := json.Marshal(struct {
		V    int    `json:"v"`
		KDF  string `json:"kdf"`
		Iter int    `json:"iter"`
		Salt []byte `json:"salt"`
	}{f.V, f.KDF, f.Iter, f.Salt})
	return append([]byte("trust vault v1\n"), b...)
}

// Vault is an open (unlocked) vault.
type Vault struct {
	path string
	hdr  vaultFile // V, KDF, Iter, Salt
	kek  []byte

	mu   sync.Mutex
	data VaultData
}

// CreateVault makes a new vault at path (refusing to overwrite one) with
// fresh keys. iterations 0 is DefaultIterations; below MinIterations is
// refused unless allowWeak (tests only).
func CreateVault(path string, passphrase []byte, iterations int, allowWeak bool) (*Vault, error) {
	if iterations == 0 {
		iterations = DefaultIterations
	}
	if iterations < MinIterations && !allowWeak {
		return nil, fmt.Errorf("trust: %d PBKDF2 iterations is under %d", iterations, MinIterations)
	}
	if len(passphrase) < 8 && !allowWeak {
		return nil, errors.New("trust: a passphrase of at least 8 characters")
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, gk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	lk, err := securelink.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path, hdr: vaultFile{V: 1, KDF: "pbkdf2-sha256", Iter: iterations, Salt: make([]byte, 16)},
		data: VaultData{SigningSeed: sk.Seed(), GrantSeed: gk.Seed(), LinkKey: lk.Private, Secrets: map[string]VaultSecret{}}}
	if _, err := rand.Read(v.hdr.Salt); err != nil {
		return nil, err
	}
	if v.kek, err = pbkdf2.Key(sha256.New, string(passphrase), v.hdr.Salt, iterations, 32); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: a vault is never overwritten by a create.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := v.save(); err != nil {
		os.Remove(path)
		return nil, err
	}
	return v, nil
}

// OpenVault decrypts the vault at path. A vault readable by others is
// refused before the passphrase is tried.
func OpenVault(path string, passphrase []byte) (*Vault, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("trust: %s: mode %v: the vault must be a 0600 file", path, fi.Mode())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f vaultFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.V != 1 || f.KDF != "pbkdf2-sha256" || f.Iter < 1 || len(f.Salt) < 16 || len(f.Nonce) != 12 {
		return nil, fmt.Errorf("trust: %s: not a vault", path)
	}
	kek, err := pbkdf2.Key(sha256.New, string(passphrase), f.Salt, f.Iter, 32)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, f.Nonce, f.CT, f.aad())
	if err != nil {
		return nil, ErrBadPassphrase
	}
	defer clear(plain)
	v := &Vault{path: path, hdr: vaultFile{V: f.V, KDF: f.KDF, Iter: f.Iter, Salt: f.Salt}, kek: kek}
	if err := json.Unmarshal(plain, &v.data); err != nil {
		return nil, fmt.Errorf("trust: %s: %w", path, err)
	}
	if v.data.Secrets == nil {
		v.data.Secrets = map[string]VaultSecret{}
	}
	if len(v.data.SigningSeed) != ed25519.SeedSize || len(v.data.LinkKey) != 32 {
		return nil, fmt.Errorf("trust: %s: the vault's keys are malformed", path)
	}
	if len(v.data.GrantSeed) == 0 {
		// The migration to two keys: a vault made before the run-grant
		// key was split from the permit key. Its hosts pin the old key
		// and refuse runs until re-pinned (VaultData.GrantSeed).
		v.data.GrantSeed = grantSeedFor(v.data.SigningSeed)
		if err := v.save(); err != nil {
			return nil, fmt.Errorf("trust: %s: adding the run-grant key: %w", path, err)
		}
	}
	if len(v.data.GrantSeed) != ed25519.SeedSize || bytes.Equal(v.data.GrantSeed, v.data.SigningSeed) {
		return nil, fmt.Errorf("trust: %s: the vault's run-grant key is malformed", path)
	}
	return v, nil
}

// CheckPassphrase reports whether passphrase is this vault's: the KDF
// again, over the header it was opened with, compared with the key held
// (constant time). No file is read: the agent asks it of an owner call
// that reads or moves what the vault guards (secret.get, totp.enroll).
func (v *Vault) CheckPassphrase(passphrase []byte) bool {
	v.mu.Lock()
	salt, iter, kek := v.hdr.Salt, v.hdr.Iter, v.kek
	v.mu.Unlock()
	if kek == nil {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, string(passphrase), salt, iter, 32)
	return err == nil && subtle.ConstantTimeCompare(k, kek) == 1
}

func newGCM(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// save writes the vault atomically with a fresh nonce. Caller holds mu
// (or owns v alone).
func (v *Vault) save() error {
	plain, err := json.Marshal(v.data)
	if err != nil {
		return err
	}
	defer clear(plain)
	gcm, err := newGCM(v.kek)
	if err != nil {
		return err
	}
	f := v.hdr
	f.Nonce = make([]byte, 12)
	if _, err := rand.Read(f.Nonce); err != nil {
		return err
	}
	f.CT = gcm.Seal(nil, f.Nonce, plain, f.aad())
	out, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeAtomic(v.path, append(out, '\n'), 0o600)
}

// writeAtomic replaces path with b: temp file in the same directory,
// fsync, rename, fsync the directory.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Data is a deep copy of the vault's plaintext.
func (v *Vault) Data() VaultData {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, _ := json.Marshal(v.data)
	var out VaultData
	_ = json.Unmarshal(b, &out)
	return out
}

// Update changes the vault and saves it, or changes nothing.
func (v *Vault) Update(f func(*VaultData) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, _ := json.Marshal(v.data)
	var next VaultData
	_ = json.Unmarshal(b, &next)
	if err := f(&next); err != nil {
		return err
	}
	prev := v.data
	v.data = next
	if err := v.save(); err != nil {
		v.data = prev
		return err
	}
	return nil
}

// The local agent's default scopes: the vault's two keys sign exactly
// what they signed before keys had scopes (docs/trust.md "The local
// agent's defaults"). Both are held by the agent (its server is the
// person's own machine).
var (
	// VaultRunScope is the vault's run key's (VaultData.GrantSeed).
	VaultRunScope = KindScope(ScopeRun)
	// VaultSigningScope is the vault's signing key's (VaultData.SigningSeed).
	VaultSigningScope = KindScope(ScopePermit, ScopeProfile, ScopeProposal)
)

// SigningKeys is the vault's signing keys with the default scopes, each
// wrapped in DomainSigner for its kinds' domains: the run key first, then
// the signing key.
func (v *Vault) SigningKeys() []SigningKey {
	v.mu.Lock()
	defer v.mu.Unlock()
	return []SigningKey{
		{Signer: DomainSigner(ed25519.NewKeyFromSeed(v.data.GrantSeed), DomainGrant), Scope: VaultRunScope},
		{Signer: DomainSigner(ed25519.NewKeyFromSeed(v.data.SigningSeed), DomainPermit, DomainProfile, DomainProposal), Scope: VaultSigningScope},
	}
}

// KeysInfo is the vault's public keys as trust.keys would state them.
func (v *Vault) KeysInfo() KeysInfo {
	k := KeysInfo{X25519: v.LinkKey().PublicKey()}
	for _, s := range v.SigningKeys() {
		pub := s.Signer.Public().(ed25519.PublicKey)
		k.Keys = append(k.Keys, KeyInfo{ID: KeyID(pub), Pub: pub, Scope: s.Scope})
	}
	return k
}

// grantSeedFor is the run-grant seed a pre-split vault is given: derived
// from its signing seed, so every process that migrates the same vault
// (the agent, and `trust pubkey --config` beside it) arrives at the same
// key, and no race between their saves leaves two. Deriving it costs the
// local agent nothing it had: both seeds sit in the one file under one
// passphrase. A new vault's grant key is random (CreateVault). The split
// that keeps a server from granting root is an EXTERNAL grant key, which
// the vault tier does not have (docs/trust.md).
func grantSeedFor(signing []byte) []byte {
	h := sha256.Sum256(append([]byte("trust run-grant key v1\n"), signing...))
	return h[:]
}

// LinkKey is trust's X25519 link key.
func (v *Vault) LinkKey() securelink.Keypair {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, _ := securelink.KeypairFromPrivate(v.data.LinkKey)
	return k
}

// Close forgets the KEK and the keys (best effort: Go may have copies).
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.kek)
	clear(v.data.SigningSeed)
	clear(v.data.GrantSeed)
	clear(v.data.LinkKey)
	v.data = VaultData{}
}
