package trust

// External run-grant signing: a run grant is what `trust exec` runs as
// root, and the server that files and shows requests must not be able to
// make one alone (Carl, 2026-12-13). So the grant key is its own key
// (Keys.GrantSigner, never Signer's: NewAuthority refuses one key in both
// roles), and it may be EXTERNAL: split with FROST, one share on the
// server, one on the person's device behind a passkey tap, one a backup.
// The public key is an ordinary Ed25519 key, so targets and ParseRunGrant
// do not change. The shape mirrors product signing's Authority.Signed:
//
//   - The bytes exist before the approval. GrantBytes is the canonical
//     RunGrant a given Decision would produce: the device signs exactly
//     those bytes, and they are the bytes stored and the bytes exec
//     receives (RunClaim.Grant). Nothing is re-encoded after signing.
//   - When they are fixed: at the first GrantBytes call (the approver's
//     first look), not at filing. A grant's window (not_before..
//     not_after, GrantTTL) is short, and a request waits up to PendingTTL
//     for a person: fixed at filing, a run approved 20 minutes later
//     would carry a window that closed 10 minutes ago, or the window
//     would have to be 40 minutes wide for every run. The window is
//     stored on the request (GrantFrom) with the nonce (GrantNonce), so
//     every later call derives the same bytes for the same Decision; it
//     moves to now only once the stored window has closed for the
//     Decision asked about (a signature over a closed window is worth
//     nothing), and the nonce never moves. GrantCanon holds the bytes
//     the last GrantBytes call returned (View.GrantDraft shows them).
//   - Narrowing: a run asks one narrowable dimension, "ttl" (Duration,
//     its ask GrantTTL at filing): the approver may shorten the grant's
//     window. The canon is a pure function of the request, the stored
//     window start and nonce, and the Decision's narrowing, so a narrowed
//     Decision has its own bytes: GrantBytes(ctx, id, narrowed) is what
//     the device signs, and Granted with that same narrowed Decision
//     accepts it. Granted with another Decision refuses (ErrGrantStale).
//     Every draft of one request carries the same grant id, so however
//     many a device signs, exec's used record runs one of them at most.
//   - Granted verifies the signature (stdlib Ed25519 over DomainGrant‖
//     canon, the message SignRunGrant signs) with the GrantSigner's
//     public key, checks canon is this request's for this Decision, and
//     records the approval with the grant in ONE Store.Update: decide-
//     once, Fresh, the deadline, expiry settled inside, as Decide. A bad
//     signature is ErrBadSignature, stale bytes ErrGrantStale; either way
//     the request stays pending.
//   - An external GrantSigner answers Sign with ErrGrantExternal, so
//     Decide(Approve) on a run refuses, naming Granted. Deny and Resubmit
//     still go through Decide (refusing needs no key). A standing
//     approval of a run cannot sign either: with an external grant key a
//     Standing Approve of a run is not taken, and the run waits for a
//     person (a standing Deny still applies), as no standing policy signs
//     a product.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// ErrGrantExternal is an external GrantSigner's answer to Sign, and
// Decide's refusal of an approval of a run under one: approve it with
// Authority.Granted, over Authority.GrantBytes.
var ErrGrantExternal = errors.New("trust: run grants are signed by the embedder's ceremony: approve the run with Authority.Granted over Authority.GrantBytes")

// ErrGrantStale is Granted's refusal of bytes that are not this request's
// grant now: another Decision's, none drafted yet, or a drafted window
// that has closed. Fetch GrantBytes again and sign that. The request
// stays pending.
var ErrGrantStale = errors.New("trust: these grant bytes are not this request's now: fetch Authority.GrantBytes again")

// ExternalGrantSigner is a Keys.GrantSigner with only the public key: the
// private key is the embedder's (a FROST split, a device), and Sign
// answers ErrGrantExternal. Every run is then approved by Granted.
func ExternalGrantSigner(pub ed25519.PublicKey) crypto.Signer {
	return externalGrant{pub: slices.Clone(pub)}
}

type externalGrant struct{ pub ed25519.PublicKey }

func (e externalGrant) Public() crypto.PublicKey { return e.pub }
func (e externalGrant) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, ErrGrantExternal
}

// GrantExternal marks the signer external. A GrantSigner of the
// embedder's own that answers ErrGrantExternal should have this method
// too (answering true): it is how a standing approval of a run knows to
// leave the run to a person rather than fail.
func (externalGrant) GrantExternal() bool { return true }

func isGrantExternal(s crypto.Signer) bool {
	e, ok := s.(interface{ GrantExternal() bool })
	return ok && e.GrantExternal()
}

// grantExternal reports whether the run-grant key is external.
func (a *Authority) grantExternal() bool { return isGrantExternal(a.h.Keys.GrantSigner()) }

// GrantKey is the public key run grants verify with: what targets pin as
// trust.pub (Keys.GrantSigner's).
func (a *Authority) GrantKey() ed25519.PublicKey {
	return a.h.Keys.GrantSigner().Public().(ed25519.PublicKey)
}

// grantDraft is the grant an approval would sign: its bytes and window.
type grantDraft struct {
	canon   []byte
	from    time.Time // not_before, as stored (GrantFrom)
	nonce   string
	expires time.Time // not_after: the request's GrantExpires once approved
	fresh   bool      // from or nonce is new: the Store does not hold it yet
}

// runTTL is the grant window d approves for run pre: its "ttl" dimension
// as narrowed, or GrantTTL for a run filed without one.
func (a *Authority) runTTL(pre Request, d Decision) (time.Duration, error) {
	for _, c := range applyNarrowing(pre.asked(), d.Narrowed) {
		if c.Dimension == "ttl" {
			ttl, err := time.ParseDuration(c.Approved)
			if err != nil || ttl <= 0 {
				return 0, fmt.Errorf("%w: ttl %q", ErrInvalid, c.Approved)
			}
			return ttl, nil
		}
	}
	return a.grantTTL(), nil
}

// grantAt is run pre's grant for window start from and nonce, lasting ttl.
func grantAt(pre Request, from time.Time, nonce string, ttl time.Duration) grantDraft {
	g := RunGrant{V: 1, Kind: "run", ID: pre.ID, ScriptSHA256: pre.Run.ScriptSHA256, Host: pre.Run.Host, RunAs: pre.Run.RunAs,
		Args: pre.Run.Args, Secrets: pre.Run.Secrets, NotBefore: from.UTC().Format(time.RFC3339),
		NotAfter: from.Add(ttl).UTC().Format(time.RFC3339), Nonce: nonce}
	return grantDraft{canon: g.Canonical(), from: from, nonce: nonce, expires: from.Add(ttl)}
}

// draft is the grant approving pre with d would sign at now: the stored
// window and nonce while the window is open for d's ttl, else a window
// from now (and a nonce, the first time).
func (a *Authority) draft(pre Request, d Decision, now time.Time) (grantDraft, error) {
	ttl, err := a.runTTL(pre, d)
	if err != nil {
		return grantDraft{}, err
	}
	from, nonce, fresh := pre.GrantFrom, pre.GrantNonce, false
	if nonce == "" {
		nonce, fresh = randomHex(16), true
	}
	if from.IsZero() || now.Before(from) || !now.Before(from.Add(ttl)) {
		from, fresh = now, true
	}
	dr := grantAt(pre, from, nonce, ttl)
	dr.fresh = fresh
	return dr, nil
}

// checkRun is the shape every grant call needs of request pre.
func checkRun(pre Request, id string) error {
	if pre.Kind != KindRun || pre.Run == nil {
		return fmt.Errorf("%w: %s is a %s request, not a run", ErrInvalid, id, pre.Kind)
	}
	return nil
}

// GrantBytes is the canonical run grant that approving run request id
// with d would sign and hand to the target: the bytes an external grant
// signer (the person's device) signs, then hands to Granted with the
// same d. It is the APPROVER's call, as Get is (it checks no requester).
//
// It is deterministic per Decision: the window start and nonce are fixed
// on the request at the first call (GrantFrom, GrantNonce) and only the
// window moves, once it has closed for d (grantsign.go). The bytes
// returned are also stored as GrantCanon, which View shows as GrantDraft.
// d must be an Approve, its narrowing within the ask (ErrWidening); a
// request decided already is ErrConflict, one expired ErrExpired.
func (a *Authority) GrantBytes(ctx context.Context, id string, d Decision) ([]byte, error) {
	if d.Verdict != Approve {
		return nil, fmt.Errorf("%w: only an approval has grant bytes, not a %q", ErrInvalid, d.Verdict)
	}
	for attempt := 0; ; attempt++ {
		pre, err := a.get(ctx, id)
		if err != nil {
			return nil, err
		}
		if err := checkRun(pre, id); err != nil {
			return nil, err
		}
		switch pre.State {
		case StatePending:
		case StateExpired:
			return nil, fmt.Errorf("%w: %s", ErrExpired, id)
		default:
			return nil, fmt.Errorf("%w: %s is %s: a request is decided once", ErrConflict, id, pre.State)
		}
		if err := checkNarrowing(pre.asked(), d.Narrowed); err != nil {
			return nil, err
		}
		now := a.now()
		dr, err := a.draft(pre, d, now)
		if err != nil {
			return nil, err
		}
		if !dr.fresh && bytes.Equal(dr.canon, pre.GrantCanon) {
			return dr.canon, nil
		}
		err = a.h.Store.Update(ctx, id, func(r *Request) error {
			if r.Version != pre.Version {
				return errStale
			}
			if r.State != StatePending || now.After(r.Expires) {
				return errStale // decided or expired meanwhile: the next read says which
			}
			r.GrantFrom, r.GrantNonce, r.GrantCanon = dr.from, dr.nonce, dr.canon
			return nil
		})
		if errors.Is(err, errStale) && attempt < 5 {
			continue
		}
		if errors.Is(err, errStale) {
			return nil, fmt.Errorf("%w: %s kept changing", ErrConflict, id)
		}
		if err != nil {
			return nil, err
		}
		return dr.canon, nil
	}
}

// grantedSig is Granted's canon and signature, carried through decide.
type grantedSig struct{ canon, sig []byte }

// Granted records an approval of run request id whose grant the
// embedder's ceremony signed (an external GrantSigner: ErrGrantExternal),
// and hands in canon, the bytes GrantBytes(ctx, id, d) returned, and sig,
// the Ed25519 signature over DomainGrant‖canon by the grant key. d is the
// approval: its Verdict must be Approve (a Deny or Resubmit is Decide's),
// its narrowing the one canon was drafted for, and everything else is
// Decide's: By and Reason checked the same way, Fresh if the policy needs
// it, decide-once, within the deadline, in one compare-and-swap
// Store.Update that stores the approval and the grant together.
//
// Before anything is recorded: canon must be exactly this request's
// grant for d (the stored window and nonce, d's ttl) with its window
// still open, else ErrGrantStale; sig must verify with the GrantSigner's
// public key (and Hooks.GrantPub, when set), else ErrBadSignature. Either
// way the request stays pending, so the ceremony can run again.
//
// Granted works for any grant key with a public half, external or not.
func (a *Authority) Granted(ctx context.Context, id string, d Decision, canon, sig []byte) error {
	if d.Verdict != Approve {
		return fmt.Errorf("%w: Granted records an approval: a %q is Decide's", ErrInvalid, d.Verdict)
	}
	if len(canon) == 0 {
		return fmt.Errorf("%w: no grant bytes", ErrGrantStale)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: a grant signature is %d bytes, not %d", ErrBadSignature, ed25519.SignatureSize, len(sig))
	}
	return a.decideWith(ctx, id, d, "decided", nil, &grantedSig{canon: bytes.Clone(canon), sig: bytes.Clone(sig)})
}

// checkGranted is Granted's check of gs against run pre approved with d
// at now, run in decide before the Store's Update (outside its lock).
func (a *Authority) checkGranted(pre Request, d Decision, gs *grantedSig, now time.Time) (grantDraft, error) {
	if pre.GrantFrom.IsZero() || pre.GrantNonce == "" {
		return grantDraft{}, fmt.Errorf("%w: no grant was drafted for %s (GrantBytes first)", ErrGrantStale, pre.ID)
	}
	ttl, err := a.runTTL(pre, d)
	if err != nil {
		return grantDraft{}, err
	}
	want := grantAt(pre, pre.GrantFrom, pre.GrantNonce, ttl)
	if !bytes.Equal(gs.canon, want.canon) {
		return grantDraft{}, fmt.Errorf("%w: the bytes signed are not %s's grant for this decision", ErrGrantStale, pre.ID)
	}
	if !now.Before(want.expires) {
		return grantDraft{}, fmt.Errorf("%w: %s's drafted grant closed at %s", ErrGrantStale, pre.ID, rfc(want.expires))
	}
	if err := checkKey("a run grant", a.h.GrantPub, a.h.Keys.GrantSigner()); err != nil {
		return grantDraft{}, err
	}
	if _, err := ParseRunGrant(a.GrantKey(), gs.canon, gs.sig); err != nil {
		return grantDraft{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	return want, nil
}
