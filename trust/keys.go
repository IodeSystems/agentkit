package trust

// The Authority's side of scoped keys: the key list it was built with, how
// it picks a key for an object, and its own Pins (the same check a target
// runs, applied to signatures made outside it). The language and the
// verifiers' half are scope.go.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// ErrExternal is an external signer's answer to Sign, and Decide's refusal
// of an approval whose covering key is external: approve it with
// Authority.ApproveSigned, over the bytes Authority.Draft returns.
var ErrExternal = errors.New("trust: this approval is signed by the embedder's ceremony (an external key covers it): approve it with Authority.ApproveSigned over Authority.Draft")

// ExternalSigner is a signing key with only the public half: the private
// key is the embedder's (a FROST split, a device), and Sign answers
// ErrExternal. Whatever trust picks it for is approved by ApproveSigned.
func ExternalSigner(pub ed25519.PublicKey) crypto.Signer {
	return externalSigner{pub: slices.Clone(pub)}
}

type externalSigner struct{ pub ed25519.PublicKey }

func (e externalSigner) Public() crypto.PublicKey { return e.pub }
func (e externalSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, ErrExternal
}

// External marks the signer external. A signer of the embedder's own that
// answers ErrExternal must have this method too (answering true): it is
// how trust knows to prefer a server-held key, and how a standing
// approval knows it cannot sign.
func (externalSigner) External() bool { return true }

// IsExternal reports whether s says it is external (External() true).
func IsExternal(s crypto.Signer) bool {
	e, ok := s.(interface{ External() bool })
	return ok && e.External()
}

// heldKey is one signing key as NewAuthority fixed it.
type heldKey struct {
	SigningKey
	pub ed25519.PublicKey
	id  string
	ext bool
}

// checkKeys is NewAuthority's check of the key list.
func checkKeys(ks []SigningKey) ([]heldKey, error) {
	if len(ks) == 0 {
		return nil, errors.New("trust: NewAuthority: Keys.Signing is empty: trust signs nothing without a key")
	}
	var out []heldKey
	for i, k := range ks {
		if k.Signer == nil {
			return nil, fmt.Errorf("%w: NewAuthority: signing key %d is nil", ErrInvalid, i)
		}
		pub, ok := k.Signer.Public().(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: NewAuthority: signing key %d is %T, not an Ed25519 key", ErrInvalid, i, k.Signer.Public())
		}
		if err := k.Scope.Validate(); err != nil {
			return nil, fmt.Errorf("NewAuthority: signing key %d (%s): %w", i, KeyID(pub), err)
		}
		id := KeyID(pub)
		for _, o := range out {
			if o.pub.Equal(pub) || o.id == id {
				return nil, fmt.Errorf("%w: NewAuthority: key %s is listed twice", ErrInvalid, id)
			}
		}
		out = append(out, heldKey{SigningKey: SigningKey{Signer: k.Signer, Scope: k.Scope}, pub: slices.Clone(pub), id: id, ext: IsExternal(k.Signer)})
	}
	return out, nil
}

// held is the signing keys in force: NewAuthority's, or the last
// ReloadKeys'. A caller that indexes it keeps the one slice it got.
func (a *Authority) held() []heldKey { return *a.keyset.Load() }

// ReloadKeys reads Hooks.Keys.Signing() again and, if the list passes
// the same checks as at NewAuthority (checkKeys, and the rotation guard:
// signing keys that differ from the last start's must be pinned where
// they are needed, unless Hooks.RotationOverride), makes it the keys in
// force: Draft, ApproveSigned, Pins, KeysInfo and every signature from
// then on use it. A refused list changes nothing and is the error.
//
// It is how a key that comes into being while the Authority runs (an
// embedder's external key, split and proven on a device) is used without
// rebuilding the Authority: the embedder's Keys answers Signing() with
// the new key, and the embedder calls ReloadKeys. The link key
// (Keys.X25519) is not re-read. Safe for concurrent use; a request in
// flight finishes with the keys it started with.
func (a *Authority) ReloadKeys(ctx context.Context) error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	keys, err := checkKeys(a.h.Keys.Signing())
	if err != nil {
		return err
	}
	pins := make(Pins, 0, len(keys))
	for _, k := range keys {
		pins = append(pins, Pin{Pub: slices.Clone(k.pub), Scope: k.Scope})
	}
	if err := a.checkSigningChange(ctx, pins, "ReloadKeys", "reloading"); err != nil {
		return err
	}
	a.keyset.Store(&keys)
	return nil
}

// Pins is the Authority's own keys and scopes, as a verifier's pins: what
// a signature made outside it (ApproveSigned) is checked through, and
// what an in-process consumer verifies by (ProposalLink).
func (a *Authority) Pins() Pins {
	held := a.held()
	out := make(Pins, 0, len(held))
	for _, k := range held {
		out = append(out, Pin{Pub: slices.Clone(k.pub), Scope: k.Scope})
	}
	return out
}

// pick is the key trust signs o with: a covering server-held key first,
// the narrowest (fewest kinds of its own scope; ties in list order), then,
// unless o's kind is signed by server-held keys only (serverOnly: permits
// and profile grants, signed at the claim with no ceremony), a covering
// external one. None: ErrNoKey, with why.
//
// Once a key list is published (rotation.go), "covering" is the list's
// word as well as trust's: a key is a candidate only if the current list
// pins it, at now, with a scope that covers o too. Every host on the list
// verifies by those pins, so a key it leaves out (or narrows past o) signs
// objects every such host refuses: the lockout of 2026-12-14, one level
// down. No candidate is ErrNoKey naming the kind and the list's version,
// never a signature by an unpinned key. With no list published, trust's
// own scopes decide alone (each host's bootstrap pins are the embedder's
// to keep in step). A store that cannot answer fails the pick: trust does
// not guess which pins the hosts hold.
//
// want, set (Decision.Key), is the person's choice among the candidates:
// trust holding two keys that both cover o (two devices, each its own
// external key) signs with the one named, and the order above does not
// matter. It must pass every rule a candidate passes (trust holds it, its
// scope covers o, a published list pins it in force with a scope covering
// o, not external for a server-only kind), else ErrNoKey naming which:
// never a fallback to another key, since the person chose that device.
func (a *Authority) pick(ctx context.Context, o subject, want string) (heldKey, error) {
	_, l, listed, err := a.KeyList(ctx)
	if err != nil {
		return heldKey{}, fmt.Errorf("trust: choosing a signing key: %w", err)
	}
	var pins Pins
	if listed {
		pins = l.Keys.At(a.now())
	}
	serverOnly := serverOnlyKind(o.kind)
	if want != "" {
		return a.pickWanted(o, want, serverOnly, listed, l.Version, pins)
	}
	var best *heldKey
	for _, ext := range []bool{false, true} {
		if ext && serverOnly {
			break
		}
		held := a.held()
		for i := range held {
			k := &held[i]
			if k.ext != ext || k.Scope.covers(o) != nil {
				continue
			}
			if listed {
				if p, ok := pins.find(k.id); !ok || p.Scope.covers(o) != nil {
					continue
				}
			}
			if best == nil || len(k.Scope.kinds()) < len(best.Scope.kinds()) {
				best = k
			}
		}
		if best != nil {
			return *best, nil
		}
	}
	held := "key"
	if serverOnly {
		held = "server-held key"
	}
	if listed {
		return heldKey{}, fmt.Errorf("%w: %s: no %s of trust's is pinned by key list version %d with a scope covering %s (trust holds %s; the list pins %s). "+
			"Refused rather than signed with a key every host on the list refuses: publish a list that pins one of trust's keys for %s, or start trust holding a key the list pins",
			ErrNoKey, o.kind, held, l.Version, o.describe, keyIDs(a.Pins()), keyIDs(pins), o.kind)
	}
	return heldKey{}, fmt.Errorf("%w: no %s's scope covers %s", ErrNoKey, held, o.describe)
}

// pickWanted is pick for a named key: exactly key want, or ErrNoKey.
func (a *Authority) pickWanted(o subject, want string, serverOnly, listed bool, version uint64, pins Pins) (heldKey, error) {
	k, ok := a.key(want)
	switch {
	case !ok:
		return heldKey{}, fmt.Errorf("%w: key %s is not one of trust's (trust holds %s)", ErrNoKey, want, keyIDs(a.Pins()))
	case serverOnly && k.ext:
		return heldKey{}, fmt.Errorf("%w: key %s is external, and %s is signed at its claim by a server-held key only", ErrNoKey, want, o.kind)
	}
	if err := k.Scope.covers(o); err != nil {
		return heldKey{}, fmt.Errorf("%w: key %s's scope does not cover %s: %v", ErrNoKey, want, o.describe, err)
	}
	if listed {
		p, ok := pins.find(k.id)
		if !ok {
			return heldKey{}, fmt.Errorf("%w: key %s is not pinned in force by key list version %d (the list pins %s): every host on the list would refuse its signature", ErrNoKey, want, version, keyIDs(pins))
		}
		if err := p.Scope.covers(o); err != nil {
			return heldKey{}, fmt.Errorf("%w: key list version %d's pin of %s does not cover %s: %v", ErrNoKey, version, want, o.describe, err)
		}
	}
	return k, nil
}

// serverOnlyKind reports whether objects of kind are signed by
// server-held keys only: a permit and a profile grant are signed at the
// claim, where no ceremony runs. pick and heldCover both read it, so
// what the rotation checks count as "a key trust signs kind with" is
// what pick would choose.
func serverOnlyKind(kind string) bool { return kind == ScopePermit || kind == ScopeProfile }

// key is trust's key with id kid.
func (a *Authority) key(kid string) (heldKey, bool) {
	for _, k := range a.held() {
		if k.id == kid {
			return k, true
		}
	}
	return heldKey{}, false
}

// sign signs domain‖canon with k, after checking its public half is
// still the one NewAuthority fixed (a key that changed under trust is
// refused, naming both key IDs). An external key answers ErrExternal.
func (k heldKey) sign(domain string, canon []byte) ([]byte, error) {
	got, ok := k.Signer.Public().(ed25519.PublicKey)
	if !ok || !got.Equal(k.pub) {
		gid := "a non-Ed25519 key"
		if ok {
			gid = KeyID(got)
		}
		return nil, fmt.Errorf("%w: signing key ID %s now answers as %s: refused", ErrForbidden, k.id, gid)
	}
	return k.Signer.Sign(rand.Reader, append([]byte(domain), canon...), crypto.Hash(0))
}

// KeysInfo is trust's public keys as trust.keys answers.
func (a *Authority) KeysInfo() KeysInfo {
	k := KeysInfo{X25519: a.LinkKey()}
	for _, h := range a.held() {
		k.Keys = append(k.Keys, KeyInfo{ID: h.id, Pub: slices.Clone(h.pub), Scope: h.Scope, External: h.ext})
	}
	return k
}

// KeyInfo is one signing key as trust states it: information for whoever
// writes a pin. A verifier's own pin, not this scope, is what counts.
type KeyInfo struct {
	ID       string `json:"id"`
	Pub      []byte `json:"pub"`
	Scope    Scope  `json:"scope"`
	External bool   `json:"external,omitempty"`
}

// Pins is the keys whose scope can sign kind (ScopeAny: every key), with
// trust's own scopes: the starting point of a verifier's pin file.
func (k KeysInfo) Pins(kind string) Pins {
	var out Pins
	for _, i := range k.Keys {
		if kind == ScopeAny || i.Scope.MaySign(kind) {
			out = append(out, Pin{Pub: ed25519.PublicKey(slices.Clone(i.Pub)), Scope: i.Scope})
		}
	}
	return out
}

// ── what each approval would sign, for the key choice ──

// claimSubject is what claiming permit or profile request pre approved
// with d would sign (keys.go's pick decides on it at the approval, and
// again on the real body at the claim).
func (a *Authority) claimSubject(pre Request, d Decision) (subject, error) {
	g := applyNarrowing(pre.asked(), d.Narrowed)
	val := func(dim, def string) string {
		for _, c := range g {
			if c.Dimension == dim {
				return c.Approved
			}
		}
		return def
	}
	now := a.now()
	switch pre.Kind {
	case KindPermit:
		ttl, err := time.ParseDuration(val("ttl", pre.TTL.String()))
		if err != nil {
			return subject{}, fmt.Errorf("%w: ttl: %v", ErrInvalid, err)
		}
		b := PermitBody{Aud: pre.Aud, Method: pre.Method, Path: val("permit.path", pre.Path),
			NotBefore: now.UTC().Format(time.RFC3339), NotAfter: now.Add(ttl).UTC().Format(time.RFC3339)}
		return b.subject(), nil
	case KindGrant:
		exp, err := time.ParseDuration(val("ttl", pre.Expiry.String()))
		if err != nil {
			return subject{}, fmt.Errorf("%w: ttl: %v", ErrInvalid, err)
		}
		var changes []Change
		for _, c := range g {
			if c.Dimension != "ttl" {
				changes = append(changes, c)
			}
		}
		pre.Decided = now
		return profileBody(pre, changes, exp).subject(), nil
	}
	return subject{}, fmt.Errorf("%w: a %s request is not signed at its claim", ErrInvalid, pre.Kind)
}

// claimKey is the server-held key a claim of pre approved with d would be
// signed by; none is ErrNoKey (an approval that could never be claimed).
func (a *Authority) claimKey(ctx context.Context, pre Request, d Decision) (heldKey, error) {
	o, err := a.claimSubject(pre, d)
	if err != nil {
		return heldKey{}, err
	}
	return a.pick(ctx, o, "")
}

// standingCannotSign reports whether a standing approval d of r would
// need a key trust does not hold: standing approvals sign with
// server-held keys only.
func (a *Authority) standingCannotSign(ctx context.Context, r Request, d Decision) bool {
	switch r.Kind {
	case KindRun:
		dr, err := a.draft(ctx, r, d, a.now())
		return err != nil || dr.key.ext
	case KindPermit, KindGrant:
		_, err := a.claimKey(ctx, r, d)
		return err != nil
	}
	return false
}

// profileBody is profile request r's grant body (key unset).
func profileBody(r Request, changes []Change, exp time.Duration) ProfileGrantBody {
	return ProfileGrantBody{V: 2, Kind: "profile", ID: r.ID, Host: r.Requester.ID, Box: r.Ctx.Box, For: r.Ctx.For, Changes: changes,
		NotBefore: r.Decided.UTC().Format(time.RFC3339), NotAfter: r.Decided.Add(exp).UTC().Format(time.RFC3339)}
}

func signPermitWith(k heldKey, b PermitBody) (string, error) {
	canon := b.Canonical()
	sig, err := k.sign(DomainPermit, canon)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func signProfileWith(k heldKey, b ProfileGrantBody) (string, error) {
	canon := b.Canonical()
	sig, err := k.sign(DomainProfile, canon)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// StaticKeys is a Keys of a link key and a fixed list of signing keys.
func StaticKeys(x securelink.Identity, keys ...SigningKey) Keys {
	return staticKeys{x: x, k: slices.Clone(keys)}
}

type staticKeys struct {
	x securelink.Identity
	k []SigningKey
}

func (s staticKeys) X25519() securelink.Identity { return s.x }
func (s staticKeys) Signing() []SigningKey       { return slices.Clone(s.k) }
