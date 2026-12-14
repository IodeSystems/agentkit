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
//   - Approval signs: the signer runs in Decide (outside the Store's
//     lock, like a run grant's signature), and the signature is kept on
//     the request until its asker claims it, once, within ClaimWindow.
//     A signer that fails leaves the request pending, so the person can
//     try again or deny it.

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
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
	// signature file. It runs when a person approves, and may itself wait
	// on that person (a split key's second round).
	SignProduct(ctx context.Context, s SignSpec, prehash []byte) ([]byte, error)
}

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
	kid, err := a.h.Signers.Check(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("product %s: %w", s.Product, err)
	}
	if kid != s.KeyID {
		return nil, fmt.Errorf("%w: product %s's key is %s now, but the request was shown with key %s: ask again", ErrConflict, s.Product, kid, s.KeyID)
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
