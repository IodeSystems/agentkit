package keypart

// Products: split keys as product (release) keys, a trust.ProductSigners,
// and the sign ceremony (KindSign) that makes a minisign file in two
// FROST rounds.
//
// A prehashed minisign signature is two Ed25519 signatures by one key:
// the signature over the artifact's BLAKE2b-512 (the prehash the ask
// names), and the GLOBAL signature over signature ‖ trusted comment. So
// the ceremony has two rounds under one tap: round 1 signs the prehash,
// the host combines it and answers with it (the device checks it itself)
// and its commitment for round 2, and round 2 signs sig1 ‖ comment.
// Challenge binds both: it covers the prehash (Message) and the comment,
// and round 2's message is a function of those and round 1. The file is
// then trust.Authority.Signed's to verify (stdlib Ed25519, the root's
// strict minisig parser) and record.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"

	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/internal/minisig"
)

// Products is a trust.ProductSigners (trust.Hooks.Signers) that answers
// for every product with an ACTIVE split key held here, and passes every
// other product to base (nil: none). A split product's SignProduct
// answers trust.ErrSignExternal, so its approval is this package's
// ceremony (KindSign), recorded with trust.Authority.Signed.
//
// The keys are read from Config.Keys at each call, so a key split after
// the Authority was built signs without rebuilding it.
func (k *Keypart) Products(base trust.ProductSigners) trust.ProductSigners {
	return products{k: k, base: base}
}

type products struct {
	k    *Keypart
	base trust.ProductSigners
}

// productKey is product's active split key, or ok false.
func (k *Keypart) productKey(ctx context.Context, product string) (HostKey, bool, error) {
	keys, err := k.cfg.Keys.Keys(ctx)
	if err != nil {
		return HostKey{}, false, err
	}
	for _, h := range keys {
		if h.Product == product && product != "" && h.Active {
			return h, true, nil
		}
	}
	return HostKey{}, false, nil
}

// allows is h's comment rule: each of h.Comments is RE2 matched against
// the whole comment; none is "the product's name and a space, then
// anything" (iodesystems/trust's and trust/minisign's default).
func allows(h HostKey, c string) (bool, error) {
	if len(h.Comments) == 0 {
		return len(c) > len(h.Product)+1 && c[:len(h.Product)+1] == h.Product+" ", nil
	}
	for _, p := range h.Comments {
		re, err := regexp.Compile(`^(?:` + p + `)$`)
		if err != nil {
			return false, fmt.Errorf("product %s: comment rule %q: %v", h.Product, p, err)
		}
		if re.MatchString(c) {
			return true, nil
		}
	}
	return false, nil
}

func checkProduct(h HostKey, s trust.SignSpec) error {
	if err := minisig.CheckComment(s.Comment, minisig.MaxTrustedComment); err != nil {
		return fmt.Errorf("%w: %v", trust.ErrInvalid, err)
	}
	ok, err := allows(h, s.Comment)
	if err != nil {
		return err
	}
	if !ok {
		rule := []string{h.Product + " ..."}
		if len(h.Comments) > 0 {
			rule = h.Comments
		}
		return fmt.Errorf("%w: the trusted comment %q is not one product %s signs (%q)", trust.ErrForbidden, s.Comment, s.Product, rule)
	}
	return nil
}

func (p products) Check(ctx context.Context, who trust.Requester, s trust.SignSpec) (string, error) {
	h, ok, err := p.k.productKey(ctx, s.Product)
	if err != nil {
		return "", err
	}
	if !ok {
		if p.base == nil {
			return "", fmt.Errorf("%w: product %s has no key", trust.ErrForbidden, s.Product)
		}
		return p.base.Check(ctx, who, s)
	}
	if err := checkProduct(h, s); err != nil {
		return "", err
	}
	return h.Public.MinisignIDString(), nil
}

func (p products) SignProduct(ctx context.Context, s trust.SignSpec, prehash []byte) ([]byte, error) {
	_, ok, err := p.k.productKey(ctx, s.Product)
	if err != nil {
		return nil, err
	}
	if !ok {
		if p.base == nil {
			return nil, fmt.Errorf("%w: product %s has no key", trust.ErrForbidden, s.Product)
		}
		return p.base.SignProduct(ctx, s, prehash)
	}
	return nil, fmt.Errorf("%w: product %s's key is split: its signature is a keypart ceremony", trust.ErrSignExternal, s.Product)
}

func (p products) Public(ctx context.Context, s trust.SignSpec) (string, []byte, error) {
	h, ok, err := p.k.productKey(ctx, s.Product)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		if p.base == nil {
			return "", nil, fmt.Errorf("%w: product %s has no key", trust.ErrForbidden, s.Product)
		}
		return p.base.Public(ctx, s)
	}
	return h.Public.MinisignIDString(), bytes.Clone(h.Public.Group), nil
}

// beginSign sets up a sign ceremony for request r: its product's split
// key, the same one the ask was shown (else trust.ErrKeyRotated's
// meaning: a conflict), and round 1 over the prehash.
func (k *Keypart) beginSign(ctx context.Context, c *ceremony, r trust.Request, in BeginIn) error {
	if r.Sign == nil {
		return fmt.Errorf("%w: request %s has no sign spec", ErrInvalid, r.ID)
	}
	s := *r.Sign
	h, ok, err := k.productKey(ctx, s.Product)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: product %s has no split key held here: nothing for this ceremony to sign", ErrConflict, s.Product)
	}
	if id := h.Public.MinisignIDString(); id != s.KeyID {
		return fmt.Errorf("%w: product %s's key is %s now, but the ask was shown %s: ask again", trust.ErrKeyRotated, s.Product, id, s.KeyID)
	}
	if in.Key != "" && in.Key != h.KeyID() && in.Key != s.KeyID {
		return fmt.Errorf("%w: a product's signature is its product key's (%s), not %s", ErrConflict, s.KeyID, in.Key)
	}
	if len(in.Narrowed) > 0 {
		return fmt.Errorf("%w: a product signature has nothing to narrow", trust.ErrWidening)
	}
	if err := checkProduct(h, s); err != nil {
		return err
	}
	pre, err := hex.DecodeString(s.Prehash)
	if err != nil || len(pre) != 64 {
		return fmt.Errorf("%w: request %s's prehash", ErrInvalid, r.ID)
	}
	c.kind, c.key, c.msg = KindSign, h, pre
	c.out = BeginOut{Comment: s.Comment, Rounds: 2}
	return nil
}

// roundSign is a sign ceremony's round: round 1 answers sig1 and the
// next commitment (the ceremony stays, unlocked); round 2 builds the
// file and records it with Signed.
func (k *Keypart) roundSign(ctx context.Context, a *trust.Authority, c *ceremony, who Person, sig []byte) (RoundOut, error) {
	if c.sig1 == nil {
		round, err := newHostRound(c.key.Public, c.key.Part)
		if err != nil {
			return RoundOut{}, k.fail(c, who, err)
		}
		c.sig1, c.round = sig, round
		c.msg = append(bytes.Clone(sig), c.out.Comment...)
		cm := round.commitment()
		k.putBack(c)
		return RoundOut{State: StateNext, Signature: sig, Commitment: &cm}, nil
	}
	file := minisigFile(c.key, c.sig1, c.out.Comment, sig)
	if err := a.Signed(ctx, c.request, c.decision, file); err != nil {
		return RoundOut{}, k.fail(c, who, err)
	}
	k.emit(Event{Kind: StateSigned, Ceremony: c.id, Sub: who.Sub, Name: who.Name, KeyID: c.key.KeyID(), Request: c.request})
	return RoundOut{State: StateSigned, Signature: sig, File: file}, nil
}

// minisigFile is the four-line prehashed .minisig file (the reference
// tool's layout).
func minisigFile(h HostKey, sig1 []byte, comment string, global []byte) []byte {
	line := append(append([]byte(minisig.AlgPrehashed), h.Public.MinisignID[:]...), sig1...)
	untrusted := "signature from keypart, product " + h.Product + ", key " + h.Public.MinisignIDString()
	return []byte(minisig.UntrustedPrefix + untrusted + "\n" + base64.StdEncoding.EncodeToString(line) + "\n" +
		minisig.TrustedPrefix + comment + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}
