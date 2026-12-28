package trust

// Product signing (KindSign): a requester (a release job, a build box)
// asks for a signature over an artifact, a person approves, and approval
// signs it with the PRODUCT's key. The shape is iodesystems/trust's
// minisign signing, minus the web page:
//
//   - The artifact is named by its hash, never sent: Prehash is the
//     file's BLAKE2b-512 (minisign's prehashed "ED" form signs exactly
//     those 64 bytes), so a box never hands trust a gigabyte and trust
//     never needs the file.
//   - The key is a product's, never trust's. Trust's Ed25519 keys sign
//     run grants, permits, profile grants and admissions only (their
//     domains and scopes); a product key signs
//     releases. It is held behind Hooks.Signers (ProductSigners): a key
//     file, a vault entry, a split key whose second half is the person's
//     device. The box that asks never holds it.
//   - This package knows no signature format. BLAKE2b is not in the
//     standard library and this module takes no third-party dependency,
//     so the format (minisign: its key files, its scrypt, its BLAKE2b)
//     lives in the nested module github.com/iodesystems/agentkit/trust/minisign,
//     which implements ProductSigners. Here: the request, its checks, the
//     person's decision, and the bytes the signer hands back.
//   - The person sees what they sign: the product, the version, the file
//     name, the hash and the trusted comment (the part of a minisign
//     signature that is itself signed, which verifiers print), and the
//     key ID that will sign (Explain, View.Sign).
//   - A standing policy never signs. A signature outlives every request
//     and every lifetime here, and there is no narrowing (a signature is
//     over these bytes or not), so each one reaches a person, as an
//     enrollment does.
//   - Approval signs, on one of two paths, chosen per product by the
//     signer (ProductSigners.SignProduct):
//     A whole key signs in Decide (outside the Store's lock, like a run
//     grant's signature).
//     An EXTERNAL signer (a split key: FROST, whose second share is the
//     person's device, so the device's rounds ARE the approval) answers
//     SignProduct with ErrSignExternal; the embedder runs its own
//     ceremony, in as many HTTP calls as it takes, and hands the finished
//     signature file to Signed, which verifies it (stdlib Ed25519 over
//     the ask's prehash: no BLAKE2b needed) and records the approval.
//     Either way a signer or a signature that fails leaves the request
//     pending, so the person can try again or deny it (Decide).
//   - The stored signature IS the outcome. An approved sign request does
//     not expire after ClaimWindow, as a secret's approval does: the
//     signature exists, it is public, and taking it away from its asker
//     would only make the person sign again. Its asker claims it
//     (ClaimSign, or AskSign with the request id) as often as it likes,
//     the same bytes each time, until Sweep deletes the request, keep
//     after the approval.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/iodesystems/agentkit/trust/internal/minisig"
)

// SignAsk asks for a product signature over an artifact named by its hash.
type SignAsk struct {
	// Product is the product whose key signs: lowercase letters, digits
	// and dashes, 1..40 (iodesystems/trust's product names).
	Product string `json:"product"`
	// Version is the release, as the person reads it ("v0.50.0").
	// Optional: "" is shown as "-". The trusted comment is what is signed,
	// so an embedder whose asks carry the version only there (minisign's
	// "dun v0.50.0 linux/amd64") may derive it from the comment, or leave
	// it empty.
	Version string `json:"version,omitempty"`
	// File is the artifact's file name, shown to the person (optional;
	// a base name: no slashes).
	File string `json:"file,omitempty"`
	// FileSHA256 and FileSize are the artifact's SHA-256 (64 lowercase
	// hex digits) and size in bytes, as the REQUESTER states them
	// (optional; 0 is "not given"). They are shown to the person, so a
	// release page's familiar hash can be compared at a glance, and are
	// NOT trusted: the signature covers Prehash (BLAKE2b-512) only, and
	// nothing here checks that the three name one file.
	FileSHA256 string `json:"file_sha256,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	// Prehash is the artifact's BLAKE2b-512, 128 lowercase hex digits:
	// what a prehashed minisign signature signs.
	Prehash string `json:"prehash"`
	// Comment is the trusted comment: signed with the artifact, printed by
	// every verifier. One line (tabs allowed), at most MaxSignComment
	// bytes; the product's rules (ProductSigners.Check) say what it may
	// say.
	Comment    string  `json:"comment"`
	Reason     string  `json:"reason,omitempty"`
	ResubmitOf string  `json:"resubmit_of,omitempty"`
	Ctx        Context `json:"context"`
	// ExpiresIn is how long it may wait for a person (0: SignPendingTTL,
	// 7 days; at most SignPendingCap, 30 days, or the embedder's
	// Hooks.PendingTTLFor: expiry.go). A release job files it and exits
	// (trust-sign request --no-wait), and fetches the signature later.
	ExpiresIn Seconds   `json:"expires_in,omitempty"`
	OnPending OnPending `json:"-"`
}

// SignSpec is a sign request's content, as the Store keeps it and the
// signer sees it.
type SignSpec struct {
	Product string `json:"product"`
	Version string `json:"version,omitempty"`
	File    string `json:"file,omitempty"`
	// FileSHA256 and FileSize are SignAsk's: the requester's word, shown,
	// never signed nor checked against Prehash.
	FileSHA256 string `json:"file_sha256,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	Prehash    string `json:"prehash"`
	Comment    string `json:"comment"`
	// KeyID is the product key that will sign, as ProductSigners.Check
	// named it at the ask: shown to the person, and checked again when
	// the approval signs (a key rotated since is refused, not used).
	KeyID string `json:"key_id"`
	// Signature is the signature file the approval made (minisign: the
	// .minisig text). Public: it is what the asker publishes.
	Signature []byte `json:"signature,omitempty"`
}

// ProductSignature is an approved, signed sign request.
type ProductSignature struct {
	Request    string `json:"request"`
	Product    string `json:"product"`
	Version    string `json:"version,omitempty"`
	File       string `json:"file,omitempty"`
	FileSHA256 string `json:"file_sha256,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	Prehash    string `json:"prehash"`
	Comment    string `json:"comment"`
	KeyID      string `json:"key_id"`
	// Signature is the signature file, as the signer made it.
	Signature []byte `json:"signature"`
}

// ProductSigners holds the product keys (Hooks.Signers). It is never
// trust's own key, and its keys never leave it: the request carries a
// hash, and the signer returns a signature.
type ProductSigners interface {
	// Check answers at the ask, before any person is shown it: whether s's
	// product has a key, and whether that key may sign s.Comment (a
	// product's comment rules). It returns the key's ID, shown to the
	// person; an error refuses the ask unasked: one that wraps ErrInvalid,
	// ErrForbidden or ErrConflict is returned as itself (wrapped, so the
	// link's status is 400, 403 or 409) and its message reaches the
	// REQUESTER as the hook wrote it: say only what a requester may read
	// (no key path, no vault entry, no secret). Any other error is a
	// *Denied whose reason names the product and nothing of the hook's
	// text, which goes to the Audit (action "internal_error"): an error the
	// hook did not choose to show (a key file it could not read) is never
	// the requester's to read.
	//
	// who is the requester (at the ask; at approval, the request's first
	// asker), so a product may limit who may ask for its signature: a
	// release key that only the release host's requester may use answers
	// the others ErrForbidden.
	Check(ctx context.Context, who Requester, s SignSpec) (keyID string, err error)
	// SignProduct signs prehash (s.Prehash decoded, 64 bytes) with s's
	// product key and the trusted comment s.Comment, and returns the
	// signature file. It runs when a person approves (Decide), after
	// Check, and may itself wait on that person.
	//
	// A product whose signature the EMBEDDER makes, in a ceremony of its
	// own (a split key whose rounds run on the person's device), answers
	// ErrSignExternal, and nothing else: Decide then refuses the approval
	// (the request stays pending), naming Signed, which is that product's
	// approval. It is the signer's answer per product, so one signer may
	// hold both kinds.
	SignProduct(ctx context.Context, s SignSpec, prehash []byte) ([]byte, error)
	// Public is s's product key as Signed verifies with it: its key ID,
	// in minisign's form (the little-endian 64-bit ID in upper-case hex,
	// always 16 digits, leading zeros kept, as `minisign` prints it and as
	// Check returns it),
	// and its 32-byte Ed25519 public key. Signed needs it; a signer whose
	// products all sign in Decide may answer an error.
	Public(ctx context.Context, s SignSpec) (keyID string, pub []byte, err error)
}

// ErrSignExternal is SignProduct's answer for a product whose signature
// the embedder's own ceremony makes (Authority.Signed); Decide's refusal
// of an approval of one wraps it.
var ErrSignExternal = errors.New("trust: this product is signed by the embedder's ceremony: approve it with Authority.Signed")

// ErrBadSignature is Signed's refusal of a signature file: malformed, or
// not a prehashed minisign signature by the product's key of the ask's
// prehash with the ask's trusted comment. The request stays pending, so
// the ceremony can run again.
var ErrBadSignature = errors.New("trust: the signature does not verify")

// ErrKeyRotated is an approval's refusal (Decide's whole-key path and
// Signed) when the product's key is no longer the one the person was
// shown at the ask: the request stays pending, and the asker asks again
// so the person sees the new key ID. It is not ErrConflict, which is
// "decided already": a caller that retries on one must not on the other.
var ErrKeyRotated = errors.New("trust: the product's key was rotated since the ask")

// KeyRotatedError is ErrKeyRotated with its fields: the product, the key
// ID the person was shown at the ask (Was) and the one it has now (Now).
// errors.Is(err, ErrKeyRotated) matches it; errors.As reads the fields,
// over the link too (the reply carries them).
type KeyRotatedError struct {
	Product string `json:"product"`
	Was     string `json:"was"`
	Now     string `json:"now"`
}

func (e *KeyRotatedError) Error() string {
	return fmt.Sprintf("product %s's key changed (was %s, now %s): ask again", e.Product, e.Was, e.Now)
}

// Is makes errors.Is(e, ErrKeyRotated) true.
func (e *KeyRotatedError) Is(target error) bool { return target == ErrKeyRotated }

// Limits on a sign ask.
const (
	// MaxSignComment bounds the trusted comment (minisign's own buffer is
	// 8 KiB; a person reads this one).
	MaxSignComment = 1024
	// MaxSignVersion bounds the version.
	MaxSignVersion = 64
	// MaxSignFile bounds the file name.
	MaxSignFile = 255
	// MaxSignature bounds what a signer may return (a .minisig file is
	// about 300 bytes plus its comments).
	MaxSignature = 16 << 10
)

var productNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// ValidProductName reports whether n is a product name: lowercase
// letters, digits and dashes, 1..40, starting with a letter or digit.
func ValidProductName(n string) bool { return productNameRE.MatchString(n) }

// checkSignAsk is q's content, checked for shape.
func checkSignAsk(q SignAsk) (SignSpec, error) {
	s := SignSpec{Product: q.Product, Prehash: q.Prehash, Comment: q.Comment, FileSHA256: q.FileSHA256, FileSize: q.FileSize}
	if !ValidProductName(q.Product) {
		return s, fmt.Errorf("%w: product %q: lowercase letters, digits and dashes, 1..40", ErrInvalid, q.Product)
	}
	var err error
	if s.Version, err = checkLine("version", q.Version, MaxSignVersion); err != nil {
		return s, err
	}
	if s.File, err = checkLine("file", q.File, MaxSignFile); err != nil {
		return s, err
	}
	if strings.ContainsAny(s.File, `/\`) {
		return s, fmt.Errorf("%w: file %q: a base name, no slashes", ErrInvalid, s.File)
	}
	if q.FileSHA256 != "" && !lowerHex(q.FileSHA256, 64) {
		return s, fmt.Errorf("%w: file_sha256: the file's SHA-256, 64 lowercase hex digits (or none)", ErrInvalid)
	}
	if q.FileSize < 0 {
		return s, fmt.Errorf("%w: file_size %d: a size in bytes, 0 or more", ErrInvalid, q.FileSize)
	}
	if len(q.Prehash) != 128 || strings.ToLower(q.Prehash) != q.Prehash {
		return s, fmt.Errorf("%w: prehash: the artifact's BLAKE2b-512, 128 lowercase hex digits", ErrInvalid)
	}
	if _, err := hex.DecodeString(q.Prehash); err != nil {
		return s, fmt.Errorf("%w: prehash: not hex", ErrInvalid)
	}
	if err := checkSignComment(q.Comment); err != nil {
		return s, err
	}
	return s, nil
}

// lowerHex reports whether s is n lowercase hex digits.
func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// checkSignComment: one line, tabs allowed (minisign's default comment
// has them), no other control or bidi character, 1..MaxSignComment
// bytes. Not trimmed: the comment is signed byte for byte, and what the
// person reads must be what is signed.
func checkSignComment(c string) error {
	if c == "" || len(c) > MaxSignComment || strings.ContainsAny(c, "\n\r") || !printable(c, true) {
		return fmt.Errorf("%w: comment: one line of 1..%d bytes, no control characters but tabs", ErrInvalid, MaxSignComment)
	}
	return nil
}

// same reports whether s and o ask for one signature. FileSHA256 and
// FileSize are the requester's word, and zero is "unknown" (an ask from
// before they existed, or a requester that does not say): an unknown one
// matches any value, two known ones must be equal. So a pending request
// filed before the upgrade still merges with the identical new ask, and
// a follow-up claim need not restate them.
func (s SignSpec) same(o SignSpec) bool {
	return s.Product == o.Product && s.Version == o.Version && s.File == o.File && s.Prehash == o.Prehash && s.Comment == o.Comment &&
		(s.FileSHA256 == "" || o.FileSHA256 == "" || s.FileSHA256 == o.FileSHA256) &&
		(s.FileSize == 0 || o.FileSize == 0 || s.FileSize == o.FileSize)
}

// fillFile is s with o's file fields where s's are unknown: a merge keeps
// every known value (same has checked that known values agree).
func (s SignSpec) fillFile(o SignSpec) SignSpec {
	if s.FileSHA256 == "" {
		s.FileSHA256 = o.FileSHA256
	}
	if s.FileSize == 0 {
		s.FileSize = o.FileSize
	}
	return s
}

// versionShown is s's version as a person reads it: "-" for none.
func (s SignSpec) versionShown() string {
	if s.Version == "" {
		return "-"
	}
	return s.Version
}

// AskSign asks for a product signature for who (see AskSecret for
// request). The product must have a key and allow the comment
// (Hooks.Signers.Check), else the ask is refused unasked.
func (a *Authority) AskSign(ctx context.Context, who Requester, q SignAsk, request string) (ProductSignature, Pending, error) {
	if a.h.Signers == nil {
		return ProductSignature{}, Pending{}, fmt.Errorf("%w: this trust signs no products (Hooks.Signers is not set)", ErrForbidden)
	}
	spec, err := checkSignAsk(q)
	if err != nil {
		return ProductSignature{}, Pending{}, err
	}
	if request == "" {
		if spec.KeyID, err = a.h.Signers.Check(ctx, who, spec); err != nil {
			if sentinelCheck(err) == nil {
				a.recordInternal(ctx, who, "product "+spec.Product+": Check", err)
			}
			return ProductSignature{}, Pending{}, checkRefusal(spec.Product, err)
		}
	}
	r, p, err := a.ask(ctx, who, Request{Kind: KindSign, Sign: &spec, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx}, q.ExpiresIn, request)
	if err != nil || p.ID != "" {
		return ProductSignature{}, p, err
	}
	return productSignature(r), Pending{}, nil
}

// checkRefusal is the requester's answer to a Check that refused an
// ask: the hook's own error, UNPREFIXED, when it chose one of the three
// sentinels a requester can act on (malformed, refused, conflicting), so
// the link says 400, 403 or 409 and the requester reads exactly the
// hook's words; else a *Denied, "product P: " and a fixed reason (the
// hook's message is the Audit's: AskSign records it).
func checkRefusal(product string, err error) error {
	if sentinelCheck(err) != nil {
		return err
	}
	return &Denied{Reason: "product " + product + ": its signer refused this ask (the details are in trust's audit)"}
}

// sentinelCheck is the sentinel of the three a Check may choose to show
// that err wraps (nil: none).
func sentinelCheck(err error) error {
	for _, s := range []error{ErrInvalid, ErrForbidden, ErrConflict} {
		if errors.Is(err, s) {
			return s
		}
	}
	return nil
}

func productSignature(r Request) ProductSignature {
	s := r.Sign
	return ProductSignature{Request: r.ID, Product: s.Product, Version: s.Version, File: s.File, FileSHA256: s.FileSHA256,
		FileSize: s.FileSize, Prehash: s.Prehash, Comment: s.Comment, KeyID: s.KeyID, Signature: bytes.Clone(s.Signature)}
}

// signHeld reports whether r is an approved sign request holding its
// signature: the outcome, kept until Sweep, never expired.
func signHeld(r Request) bool {
	return r.Kind == KindSign && r.State == StateApproved && r.Sign != nil && len(r.Sign.Signature) > 0
}

// ClaimSign is who's signature for sign request id, by the id alone: a
// `trust sign` that lost its link (a restart, a dropped socket) takes up
// its request without resending the ask. The first claim moves the
// request from approved to claimed; every claim after it, by the same
// requester, returns the same signature (the signature is public, and a
// requester that crashed between the claim and writing the file must be
// able to claim again). Until Sweep deletes the request, keep after it
// ended.
//
// Another requester's request is ErrNotFound (as if absent), a request
// that is not a sign request ErrInvalid, a pending one ErrNotYet, a
// denied one its *Denied, an expired one ErrExpired.
func (a *Authority) ClaimSign(ctx context.Context, who Requester, id string) (ProductSignature, error) {
	var out Request
	first, settled := false, false
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if who.ID == "" || r.Requester.ID != who.ID {
			return ErrNotFound // not yours: as if absent
		}
		if r.Kind != KindSign || r.Sign == nil {
			return fmt.Errorf("%w: request %s is a %s request, not a sign request", ErrInvalid, id, r.Kind)
		}
		settled = settle(r, a.now())
		if !settled && signHeld(*r) {
			r.State, r.Ended, first = StateClaimed, a.now(), true
		}
		out = *r
		return nil
	})
	if err != nil {
		return ProductSignature{}, err
	}
	if settled {
		a.signal(id)
		a.audit(ctx, out, string(out.State), nil)
	}
	switch out.State {
	case StateClaimed:
		if out.Sign == nil || len(out.Sign.Signature) == 0 {
			return ProductSignature{}, fmt.Errorf("%w: request %s was claimed with no signature", ErrGone, id)
		}
		if first {
			a.signal(id)
			a.audit(ctx, out, "claimed", nil)
		} else {
			a.audit(ctx, out, "reclaimed", nil)
		}
		return productSignature(out), nil
	case StatePending:
		return ProductSignature{}, fmt.Errorf("%w: request %s waits for a person", ErrNotYet, id)
	case StateRejected, StateResubmit:
		return ProductSignature{}, deniedOf(out)
	case StateExpired:
		return ProductSignature{}, fmt.Errorf("%w: request %s", ErrExpired, id)
	}
	return ProductSignature{}, fmt.Errorf("%w: request %s is %s", ErrGone, id, out.State)
}

// signProduct is the approval's signature over pre's artifact: the key
// is checked to be the one the person was shown, then the signer signs.
func (a *Authority) signProduct(ctx context.Context, pre Request) ([]byte, error) {
	if a.h.Signers == nil {
		return nil, fmt.Errorf("%w: this trust signs no products", ErrForbidden)
	}
	s := *pre.Sign
	if err := a.checkKey(ctx, pre.Requester, s); err != nil {
		return nil, err
	}
	pre64, err := hex.DecodeString(s.Prehash)
	if err != nil || len(pre64) != 64 {
		return nil, fmt.Errorf("%w: prehash", ErrInvalid)
	}
	sig, err := a.h.Signers.SignProduct(ctx, s, pre64)
	if err != nil {
		return nil, err
	}
	if len(sig) == 0 || len(sig) > MaxSignature {
		return nil, fmt.Errorf("trust: the signer returned %d bytes: 1..%d", len(sig), MaxSignature)
	}
	return sig, nil
}

// Signed records an approval of sign request id whose signature the
// embedder made itself (ErrSignExternal: a split key's ceremony), and
// hands in sig, the finished signature file (minisign's .minisig text).
// d is the approval: its Verdict must be Approve (a Deny or Resubmit is
// Decide's), and everything else is Decide's (By and Reason checked the
// same way, Fresh if the policy needs it, decide-once, within the
// deadline, through the same compare-and-swap Store.Update).
//
// Before anything is recorded, sig is verified, with the standard
// library only, against the product's public key (ProductSigners.Public,
// whose key ID, and Check's, must still be the one shown at the ask: a
// key rotated since is ErrKeyRotated; a request decided already is
// ErrConflict): exactly the four-line file with
// nothing after it, a PREHASHED ("ED") signature (a legacy one signs the
// whole file, which the ask never named), by that key ID, whose Ed25519
// signature is over the ask's 64-byte prehash, whose global signature is
// over signature | trusted comment, and whose trusted comment is the
// ask's, byte for byte. A file that fails any of these is ErrBadSignature
// and the request stays pending. The file is kept as given.
//
// Signed works for any product with a Public key, external or not.
func (a *Authority) Signed(ctx context.Context, id string, d Decision, sig []byte) error {
	if d.Verdict != Approve {
		return fmt.Errorf("%w: Signed records an approval: a %q is Decide's", ErrInvalid, d.Verdict)
	}
	if len(sig) == 0 {
		return fmt.Errorf("%w: no signature file", ErrBadSignature)
	}
	return a.decideWith(ctx, id, d, "decided", bytes.Clone(sig), nil)
}

// verifySigned is Signed's check of sig against pre's ask, run in decide
// before the Store's Update (outside its lock, as signProduct is).
func (a *Authority) verifySigned(ctx context.Context, pre Request, sig []byte) error {
	if a.h.Signers == nil {
		return fmt.Errorf("%w: this trust signs no products", ErrForbidden)
	}
	s := *pre.Sign
	if err := a.checkKey(ctx, pre.Requester, s); err != nil {
		return err
	}
	kid, pub, err := a.h.Signers.Public(ctx, s)
	if err != nil {
		return fmt.Errorf("product %s: its public key: %w", s.Product, err)
	}
	if kid != s.KeyID {
		return rotated(s, kid)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("trust: product %s: a public key of %d bytes, not %d", s.Product, len(pub), ed25519.PublicKeySize)
	}
	pre64, err := hex.DecodeString(s.Prehash)
	if err != nil || len(pre64) != 64 {
		return fmt.Errorf("%w: prehash", ErrInvalid)
	}
	if len(sig) > MaxSignature {
		return fmt.Errorf("%w: %d bytes: at most %d", ErrBadSignature, len(sig), MaxSignature)
	}
	m, err := minisig.Parse(sig)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	switch {
	case m.Alg != minisig.AlgPrehashed:
		return fmt.Errorf("%w: a legacy (%q) signature signs the whole file, not the ask's prehash", ErrBadSignature, m.Alg)
	case minisig.KeyIDString(m.KeyID) != s.KeyID:
		return fmt.Errorf("%w: signed by key ID %s, not product %s's %s", ErrBadSignature, minisig.KeyIDString(m.KeyID), s.Product, s.KeyID)
	case !ed25519.Verify(pub, pre64, m.Signature[:]):
		return fmt.Errorf("%w: the signature is not product %s's over prehash %s...", ErrBadSignature, s.Product, s.Prehash[:16])
	case !ed25519.Verify(pub, minisig.GlobalMessage(m.Signature, m.Trusted), m.Global[:]):
		return fmt.Errorf("%w: the trusted comment's (global) signature", ErrBadSignature)
	case m.Trusted != s.Comment:
		return fmt.Errorf("%w: the trusted comment is %q, but %q was asked", ErrBadSignature, m.Trusted, s.Comment)
	}
	return nil
}

// checkKey is the approval's key check, on either path: the product's
// rules still allow the ask (Check), and its key is the one the person
// was shown.
func (a *Authority) checkKey(ctx context.Context, who Requester, s SignSpec) error {
	kid, err := a.h.Signers.Check(ctx, who, s)
	if err != nil {
		return fmt.Errorf("product %s: %w", s.Product, err)
	}
	if kid != s.KeyID {
		return rotated(s, kid)
	}
	return nil
}

func rotated(s SignSpec, kid string) error {
	return &KeyRotatedError{Product: s.Product, Was: s.KeyID, Now: kid}
}
