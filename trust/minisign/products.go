package minisign

// Products: product keys for agentkit/trust's sign requests (a
// trust.ProductSigners, set as trust.Hooks.Signers or trust.Agent.Signers).
// A product is a key and the trusted comments it may sign. The keys stay
// here, in the process that holds the Authority: a sign request carries
// the artifact's hash, and gets back a signature file.

import (
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"sync"

	"github.com/iodesystems/agentkit/trust"
)

// Product is one product's key and comment rules.
type Product struct {
	// Name is the product (trust.ValidProductName).
	Name string
	// Key signs its releases.
	Key *SecretKey
	// Comments are the trusted comments it may sign: regular expressions
	// (RE2), each matched against the WHOLE comment. Empty: any comment
	// that begins with the product's name and a space ("dun v0.50.0
	// linux/amd64"), iodesystems/trust's default.
	Comments []string
	// UntrustedComment is the signature file's first line (default
	// "signature from trust, product NAME").
	UntrustedComment string
	// Askers, set, says who may ask for this product's signature (the
	// requester trust authenticated: a host's key ID, a token's id); nil
	// is anyone trust lets ask. A refused requester's ask is ErrForbidden
	// before any person is shown it.
	Askers func(who trust.Requester) bool
}

type product struct {
	Product
	allow []*regexp.Regexp
}

// Products is a set of product keys, safe for concurrent use.
type Products struct {
	mu sync.RWMutex
	m  map[string]*product
}

var _ trust.ProductSigners = (*Products)(nil)

// NewProducts holds ps.
func NewProducts(ps ...Product) (*Products, error) {
	out := &Products{m: map[string]*product{}}
	for _, p := range ps {
		if err := out.Put(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Put adds p, or replaces the product of its name (a key rotation: a
// request shown with the old key is then refused at approval, not signed
// with the new one).
func (ps *Products) Put(p Product) error {
	if !trust.ValidProductName(p.Name) {
		return fmt.Errorf("minisign: product %q: lowercase letters, digits and dashes, 1..40", p.Name)
	}
	if p.Key == nil || len(p.Key.Key) == 0 {
		return fmt.Errorf("minisign: product %s: no key", p.Name)
	}
	pats := p.Comments
	if len(pats) == 0 {
		pats = []string{regexp.QuoteMeta(p.Name+" ") + ".*"}
	}
	in := &product{Product: p}
	for _, pat := range pats {
		re, err := regexp.Compile(`\A(?:` + pat + `)\z`)
		if err != nil {
			return fmt.Errorf("minisign: product %s: comment pattern %q: %w", p.Name, pat, err)
		}
		in.allow = append(in.allow, re)
	}
	if in.UntrustedComment == "" {
		in.UntrustedComment = "signature from trust, product " + p.Name
	}
	if err := checkComment(in.UntrustedComment, MaxUntrustedComment); err != nil {
		return fmt.Errorf("minisign: product %s: untrusted comment: %w", p.Name, err)
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.m[p.Name] = in
	return nil
}

// Names is the products held, sorted.
func (ps *Products) Names() []string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	out := make([]string, 0, len(ps.m))
	for n := range ps.m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// PublicKey is product name's public key.
func (ps *Products) PublicKey(name string) (PublicKey, bool) {
	p, err := ps.get(name)
	if err != nil {
		return PublicKey{}, false
	}
	return p.Key.Public(), true
}

func (ps *Products) get(name string) (*product, error) {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	p, ok := ps.m[name]
	if !ok {
		return nil, fmt.Errorf("no key for product %q here", name)
	}
	return p, nil
}

func (p *product) allows(c string) bool {
	for _, re := range p.allow {
		if re.MatchString(c) {
			return true
		}
	}
	return false
}

// Check is trust.ProductSigners.Check: the product's key ID, if it has a
// key, who may ask it (Product.Askers), and its rules allow the comment.
// Every refusal wraps trust.ErrForbidden or trust.ErrInvalid: its words
// are written for the requester (they name the product and its comment
// rules, never a key file), so trust passes them through.
func (ps *Products) Check(_ context.Context, who trust.Requester, s trust.SignSpec) (string, error) {
	p, err := ps.check(s)
	if err != nil {
		return "", err
	}
	if p.Askers != nil && !p.Askers(who) {
		return "", fmt.Errorf("%w: product %s is not signed for %s", trust.ErrForbidden, s.Product, who.Label())
	}
	return p.Key.ID.String(), nil
}

// check is Check less the requester: the product has a key and its rules
// allow the comment. SignProduct runs it again (trust ran Check, with the
// requester, just before).
func (ps *Products) check(s trust.SignSpec) (*product, error) {
	p, err := ps.get(s.Product)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", trust.ErrForbidden, err)
	}
	if err := checkComment(s.Comment, MaxTrustedComment); err != nil {
		return nil, fmt.Errorf("%w: %v", trust.ErrInvalid, err)
	}
	if !p.allows(s.Comment) {
		return nil, fmt.Errorf("%w: the trusted comment %q is not one product %s signs (%q)", trust.ErrForbidden, s.Comment, s.Product, p.patterns())
	}
	return p, nil
}

func (p *product) patterns() []string {
	if len(p.Comments) == 0 {
		return []string{p.Name + " ..."}
	}
	return p.Comments
}

// SignProduct is trust.ProductSigners.SignProduct: a prehashed signature
// of the artifact with s.Comment as its trusted comment, checked against
// the product's public key before it is returned.
func (ps *Products) SignProduct(ctx context.Context, s trust.SignSpec, prehash []byte) ([]byte, error) {
	p, err := ps.check(s)
	if err != nil {
		return nil, err
	}
	sig, err := p.Key.SignPrehashed(prehash, p.UntrustedComment, s.Comment)
	if err != nil {
		return nil, err
	}
	got, err := VerifyPrehashed(p.Key.Public(), prehash, sig)
	if err != nil || got.TrustedComment != s.Comment {
		return nil, fmt.Errorf("minisign: product %s: the signature made does not verify: %v", s.Product, err)
	}
	return sig, nil
}

// Public is trust.ProductSigners.Public: the product's key ID and its
// Ed25519 public key, which trust.Authority.Signed verifies a signature
// file with.
func (ps *Products) Public(_ context.Context, s trust.SignSpec) (string, []byte, error) {
	p, err := ps.get(s.Product)
	if err != nil {
		return "", nil, err
	}
	pub := p.Key.Public()
	return pub.ID.String(), pub.Key, nil
}

// VerifyProductSignature checks a trust.ProductSignature with the
// product's public key: the signature file is a prehashed signature of
// the hash the request named, by that key, with the request's trusted
// comment. Call it before publishing what a trust returned.
func VerifyProductSignature(pub PublicKey, ps trust.ProductSignature) (Signature, error) {
	pre, err := decodeHex64(ps.Prehash)
	if err != nil {
		return Signature{}, err
	}
	s, err := VerifyPrehashed(pub, pre, ps.Signature)
	if err != nil {
		return s, err
	}
	if s.TrustedComment != ps.Comment {
		return s, fmt.Errorf("%w: the trusted comment is %q, but %q was asked", ErrVerify, s.TrustedComment, ps.Comment)
	}
	if ps.KeyID != "" && ps.KeyID != pub.ID.String() {
		return s, fmt.Errorf("%w: trust says key %s, the pinned key is %s", ErrVerify, ps.KeyID, pub.ID)
	}
	return s, nil
}

// decodeHex64 is a hex prehash, 64 bytes.
func decodeHex64(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 64 {
		return nil, fmt.Errorf("%w: a prehash is 128 hex digits", ErrFormat)
	}
	return b, nil
}
