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
//   - The key is a product's, never trust's. Trust's Ed25519 key signs
//     run grants and permits only (DomainSigner); a product key signs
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
//     Either way the signature is kept on the request until its asker
//     claims it, once, within ClaimWindow, and a signer or a signature
//     that fails leaves the request pending, so the person can try again
//     or deny it (Decide).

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
	Version string `json:"version"`
	// File is the artifact's file name, shown to the person (optional;
	// a base name: no slashes).
	File string `json:"file,omitempty"`
	// Prehash is the artifact's BLAKE2b-512, 128 lowercase hex digits:
	// what a prehashed minisign signature signs.
	Prehash string `json:"prehash"`
	// Comment is the trusted comment: signed with the artifact, printed by
	// every verifier. One line (tabs allowed), at most MaxSignComment
	// bytes; the product's rules (ProductSigners.Check) say what it may
	// say.
	Comment    string    `json:"comment"`
	Reason     string    `json:"reason,omitempty"`
	ResubmitOf string    `json:"resubmit_of,omitempty"`
	Ctx        Context   `json:"context"`
	OnPending  OnPending `json:"-"`
}

// SignSpec is a sign request's content, as the Store keeps it and the
// signer sees it.
type SignSpec struct {
	Product string `json:"product"`
	Version string `json:"version"`
	File    string `json:"file,omitempty"`
	Prehash string `json:"prehash"`
	Comment string `json:"comment"`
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
	Request string `json:"request"`
	Product string `json:"product"`
	Version string `json:"version"`
	File    string `json:"file,omitempty"`
	Prehash string `json:"prehash"`
	Comment string `json:"comment"`
	KeyID   string `json:"key_id"`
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
	// person; an error refuses the ask unasked (*Denied).
	Check(ctx context.Context, s SignSpec) (keyID string, err error)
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
	s := SignSpec{Product: q.Product, Prehash: q.Prehash, Comment: q.Comment}
	if !ValidProductName(q.Product) {
		return s, fmt.Errorf("%w: product %q: lowercase letters, digits and dashes, 1..40", ErrInvalid, q.Product)
	}
	var err error
	if s.Version, err = checkLine("version", q.Version, MaxSignVersion); err != nil {
		return s, err
	}
	if s.Version == "" {
		return s, fmt.Errorf("%w: a sign ask needs a version", ErrInvalid)
	}
	if s.File, err = checkLine("file", q.File, MaxSignFile); err != nil {
		return s, err
	}
	if strings.ContainsAny(s.File, `/\`) {
		return s, fmt.Errorf("%w: file %q: a base name, no slashes", ErrInvalid, s.File)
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

func (s SignSpec) same(o SignSpec) bool {
	return s.Product == o.Product && s.Version == o.Version && s.File == o.File && s.Prehash == o.Prehash && s.Comment == o.Comment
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
		if spec.KeyID, err = a.h.Signers.Check(ctx, spec); err != nil {
			return ProductSignature{}, Pending{}, &Denied{Reason: "product " + spec.Product + ": " + err.Error()}
		}
	}
	r, p, err := a.ask(ctx, who, Request{Kind: KindSign, Sign: &spec, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx}, request)
	if err != nil || p.ID != "" {
		return ProductSignature{}, p, err
	}
	s := r.Sign
	return ProductSignature{Request: r.ID, Product: s.Product, Version: s.Version, File: s.File, Prehash: s.Prehash,
		Comment: s.Comment, KeyID: s.KeyID, Signature: s.Signature}, Pending{}, nil
}

// signProduct is the approval's signature over pre's artifact: the key
// is checked to be the one the person was shown, then the signer signs.
func (a *Authority) signProduct(ctx context.Context, pre Request) ([]byte, error) {
	if a.h.Signers == nil {
		return nil, fmt.Errorf("%w: this trust signs no products", ErrForbidden)
	}
	s := *pre.Sign
	if err := a.checkKey(ctx, s); err != nil {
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
// key rotated since is ErrConflict): exactly the four-line file with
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
	return a.decideWith(ctx, id, d, "decided", bytes.Clone(sig))
}

// verifySigned is Signed's check of sig against pre's ask, run in decide
// before the Store's Update (outside its lock, as signProduct is).
func (a *Authority) verifySigned(ctx context.Context, pre Request, sig []byte) error {
	if a.h.Signers == nil {
		return fmt.Errorf("%w: this trust signs no products", ErrForbidden)
	}
	s := *pre.Sign
	if err := a.checkKey(ctx, s); err != nil {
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
func (a *Authority) checkKey(ctx context.Context, s SignSpec) error {
	kid, err := a.h.Signers.Check(ctx, s)
	if err != nil {
		return fmt.Errorf("product %s: %w", s.Product, err)
	}
	if kid != s.KeyID {
		return rotated(s, kid)
	}
	return nil
}

func rotated(s SignSpec, kid string) error {
	return fmt.Errorf("%w: product %s's key is %s now, but the request was shown with key %s: ask again", ErrConflict, s.Product, kid, s.KeyID)
}
