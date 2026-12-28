package trust

// External signing (runs and proposals): a run grant is what `trust exec`
// runs as root, and the server that files and shows requests must not be
// able to make one alone (Carl, 2026-12-13). With scoped keys (keys.go) a
// covering key may be EXTERNAL: a FROST split, one share on the server,
// one on the person's device behind a passkey tap, one a backup. Its
// public key is an ordinary Ed25519 key, pinned like any other. When no
// server-held key covers a run (or a proposal), the approval is Draft and
// ApproveSigned. For a run the shape mirrors product signing's
// Authority.Signed:
//
//   - The bytes exist before the approval. Draft is the canonical
//     RunGrant a given Decision would produce (and the key it names): the device signs exactly
//     those bytes, and they are the bytes stored and the bytes exec
//     receives (RunClaim.Grant). Nothing is re-encoded after signing.
//   - When they are fixed: at the first Draft call (the approver's
//     first look), not at filing. A grant's window (not_before..
//     not_after, GrantTTL) is short, and a run waits up to its pending
//     wait (PendingTTL, 30 minutes, unless the embedder's
//     Hooks.PendingTTLFor says otherwise) for a person: fixed at filing,
//     a run approved 20 minutes later
//     would carry a window that closed 10 minutes ago, or the window
//     would have to be 40 minutes wide for every run. The window is
//     stored on the request (GrantFrom) with the nonce (GrantNonce), so
//     every later call derives the same bytes for the same Decision; it
//     moves to now only once the stored window has closed for the
//     Decision asked about (a signature over a closed window is worth
//     nothing), and the nonce never moves. GrantCanon holds the bytes
//     the last Draft call returned (View.GrantDraft shows them).
//   - Narrowing: a run asks one narrowable dimension, "ttl" (Duration,
//     its ask GrantTTL at filing): the approver may shorten the grant's
//     window. The canon is a pure function of the request, the stored
//     window start and nonce, and the Decision's narrowing, so a narrowed
//     Decision has its own bytes: Draft(ctx, id, narrowed) is what
//     the device signs, and ApproveSigned with that same narrowed Decision
//     accepts it. ApproveSigned with another Decision refuses (ErrDraftStale).
//     Every draft of one request carries the same grant id, so however
//     many a device signs, exec's used record runs one of them at most.
//   - ApproveSigned verifies the signature (stdlib Ed25519 over
//     DomainGrant‖canon, the message SignRunGrant signs) through the
//     Authority's own Pins, checks canon is this request's for this
//     Decision, and
//     records the approval with the grant in ONE Store.Update: decide-
//     once, Fresh, the deadline, expiry settled inside, as Decide. A bad
//     signature is ErrBadSignature, stale bytes ErrDraftStale; either way
//     the request stays pending.
//   - An external key answers Sign with ErrExternal, so Decide(Approve)
//     on a run only it covers refuses, naming ApproveSigned. Deny and
//     Resubmit still go through Decide (refusing needs no key). A standing
//     approval cannot sign either: a Standing Approve of a run that only
//     an external key covers is not taken, and the run waits for a person
//     (a standing Deny still applies), as no standing policy signs a
//     product.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// ErrDraftStale is ApproveSigned's refusal of bytes that are not this
// request's draft now: another Decision's, none drafted yet, or a drafted
// window that has closed. Fetch Draft again and sign that. The request
// stays pending.
var ErrDraftStale = errors.New("trust: these bytes are not this request's draft now: fetch Authority.Draft again")

// grantDraft is the grant an approval would sign: its bytes, window and
// the key it names.
type grantDraft struct {
	key     heldKey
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

// grantAt is run pre's grant for window start from and nonce, lasting
// ttl, signed by key (Decision.Key) or, with key "", the narrowest key
// that covers it (keys.go: server-held first). No such key: ErrNoKey. The
// key is named in the canon, so it is part of what one Decision's bytes
// are: the same Decision, the same bytes.
func (a *Authority) grantAt(ctx context.Context, pre Request, from time.Time, nonce string, ttl time.Duration, key string) (grantDraft, error) {
	g := RunGrant{V: 2, Kind: "run", ID: pre.ID, ScriptSHA256: pre.Run.ScriptSHA256, Host: pre.Run.Host, RunAs: pre.Run.RunAs,
		Args: pre.Run.Args, Secrets: pre.Run.Secrets, NotBefore: from.UTC().Format(time.RFC3339),
		NotAfter: from.Add(ttl).UTC().Format(time.RFC3339), Nonce: nonce}
	k, err := a.pick(ctx, g.subject(), key)
	if err != nil {
		return grantDraft{}, err
	}
	g.Key = k.id
	return grantDraft{key: k, canon: g.Canonical(), from: from, nonce: nonce, expires: from.Add(ttl)}, nil
}

// draft is the grant approving pre with d would sign at now: the stored
// window and nonce while the window is open for d's ttl, else a window
// from now (and a nonce, the first time).
func (a *Authority) draft(ctx context.Context, pre Request, d Decision, now time.Time) (grantDraft, error) {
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
	dr, err := a.grantAt(ctx, pre, from, nonce, ttl, d.Key)
	dr.fresh = fresh
	return dr, err
}

// checkRun is the shape every grant call needs of request pre.
func checkRun(pre Request, id string) error {
	if pre.Kind != KindRun || pre.Run == nil {
		return fmt.Errorf("%w: %s is a %s request, not a run", ErrInvalid, id, pre.Kind)
	}
	return nil
}

// runDraft is Draft for run request pre (pending, read by Draft): the
// canonical run grant that approving it with d would sign and hand to the
// target. It is deterministic per Decision: the window start and nonce
// are fixed on the request at the first call (GrantFrom, GrantNonce) and
// only the window moves, once it has closed for d. The bytes are also
// stored as GrantCanon, which View shows as GrantDraft.
func (a *Authority) runDraft(ctx context.Context, id string, d Decision) (grantDraft, error) {
	for attempt := 0; ; attempt++ {
		pre, err := a.get(ctx, id)
		if err != nil {
			return grantDraft{}, err
		}
		if err := checkRun(pre, id); err != nil {
			return grantDraft{}, err
		}
		switch pre.State {
		case StatePending:
		case StateExpired:
			return grantDraft{}, fmt.Errorf("%w: %s", ErrExpired, id)
		default:
			return grantDraft{}, fmt.Errorf("%w: %s is %s: a request is decided once", ErrConflict, id, pre.State)
		}
		if err := checkNarrowing(pre.asked(), d.Narrowed); err != nil {
			return grantDraft{}, err
		}
		now := a.now()
		dr, err := a.draft(ctx, pre, d, now)
		if err != nil {
			return grantDraft{}, err
		}
		if !dr.fresh && bytes.Equal(dr.canon, pre.GrantCanon) {
			return dr, nil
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
			return grantDraft{}, fmt.Errorf("%w: %s kept changing", ErrConflict, id)
		}
		if err != nil {
			return grantDraft{}, err
		}
		return dr, nil
	}
}

// grantedSig is ApproveSigned's canon and signature for a run, carried
// through decide.
type grantedSig struct{ canon, sig []byte }

// Draft is what an approval would sign, for an external key's ceremony:
// the ceremony signs Domain‖Canon with key Key, then hands the signature
// to ApproveSigned with the same Decision.
type Draft struct {
	Kind   Kind   `json:"kind"`   // KindRun or KindProposal
	Key    string `json:"key"`    // the KeyID that must sign (the canon names it too)
	Domain string `json:"domain"` // DomainGrant or DomainProposal
	Canon  []byte `json:"canon"`
}

// Draft is the bytes approving request id with d would sign, and the key
// that must sign them: for a run, its drafted grant (deterministic per
// Decision: grantsign.go's window rules; stored as GrantCanon, shown as
// View.GrantDraft); for a proposal, its admission's canon, fixed at the
// ask (no narrowing). It is the APPROVER's call, as Get is (it checks no
// requester). d must be an Approve, its narrowing within the ask
// (ErrWidening); a request decided already is ErrConflict, one expired
// ErrExpired; another kind is ErrInvalid (a permit or profile grant is
// signed at its claim by a server-held key; a product by its own
// ceremony, Signed).
func (a *Authority) Draft(ctx context.Context, id string, d Decision) (Draft, error) {
	if d.Verdict != Approve {
		return Draft{}, fmt.Errorf("%w: only an approval has a draft, not a %q", ErrInvalid, d.Verdict)
	}
	if _, err := CheckDecisionReason(d.Reason); err != nil {
		return Draft{}, err
	}
	var err error
	if d.Key, err = checkLine("signing key", d.Key, MaxKeyID); err != nil {
		return Draft{}, err
	}
	pre, err := a.get(ctx, id)
	if err != nil {
		return Draft{}, err
	}
	if err := checkDecisionKey(pre, d); err != nil {
		return Draft{}, err
	}
	switch pre.Kind {
	case KindRun:
		dr, err := a.runDraft(ctx, id, d)
		if err != nil {
			return Draft{}, err
		}
		return Draft{Kind: KindRun, Key: dr.key.id, Domain: DomainGrant, Canon: dr.canon}, nil
	case KindProposal:
		if pre.Proposal == nil {
			return Draft{}, fmt.Errorf("%w: %s holds no proposal", ErrInvalid, id)
		}
		if len(d.Narrowed) > 0 {
			return Draft{}, fmt.Errorf("%w: %s is a proposal: it is admitted exactly as proposed or not at all", ErrInvalid, id)
		}
		if err := checkProposalKey(pre, d); err != nil {
			return Draft{}, err
		}
		switch pre.State {
		case StatePending:
		case StateExpired:
			return Draft{}, fmt.Errorf("%w: %s", ErrExpired, id)
		default:
			return Draft{}, fmt.Errorf("%w: %s is %s: a request is decided once", ErrConflict, id, pre.State)
		}
		return Draft{Kind: KindProposal, Key: keyOf(pre.Proposal.Canon), Domain: DomainProposal, Canon: bytes.Clone(pre.Proposal.Canon)}, nil
	}
	return Draft{}, fmt.Errorf("%w: %s is a %s request: only a run or a proposal is signed by an external key", ErrInvalid, id, pre.Kind)
}

// checkProposalKey refuses a Decision.Key on proposal pre other than the
// key its admission names: that key was chosen at the ask (fixProposal),
// the canon names it and the requester already holds the canon's hash
// (args, summary), so the approval cannot move it to another key.
func checkProposalKey(pre Request, d Decision) error {
	if d.Key == "" || pre.Proposal == nil {
		return nil
	}
	if k := keyOf(pre.Proposal.Canon); d.Key != k {
		return fmt.Errorf("%w: %s is a proposal: its key %s was fixed at the ask, not %s (leave Decision.Key empty or name that key)", ErrInvalid, pre.ID, k, d.Key)
	}
	return nil
}

// checkDecisionKey is the shape of d.Key for request pre: only an
// approval of a run or a proposal names a key (a permit and a profile
// grant are signed at their claim, by trust's own choice; a product by
// its signer; the rest sign nothing).
func checkDecisionKey(pre Request, d Decision) error {
	if d.Key == "" {
		return nil
	}
	if d.Verdict != Approve {
		return fmt.Errorf("%w: only an approval names a signing key, not a %q", ErrInvalid, d.Verdict)
	}
	switch pre.Kind {
	case KindRun:
		return nil
	case KindProposal:
		return checkProposalKey(pre, d)
	}
	return fmt.Errorf("%w: %s is a %s request: Decision.Key chooses the key of a run or a proposal only", ErrInvalid, pre.ID, pre.Kind)
}

// ApproveSigned records an approval of run or proposal request id whose
// signature the embedder's ceremony made (an external key: ErrExternal),
// and hands in canon, the bytes Draft(ctx, id, d) returned, and sig, the
// Ed25519 signature over Domain‖canon by the key the draft named. d is
// the approval: its Verdict must be Approve (a Deny or Resubmit is
// Decide's), its narrowing the one canon was drafted for, and everything
// else is Decide's: By and Reason checked the same way, Fresh if the
// policy needs it, decide-once, within the deadline, in one
// compare-and-swap Store.Update that stores the approval and the
// signature together.
//
// Before anything is recorded: canon must be exactly this request's
// draft for d (a run's: the stored window and nonce, d's ttl, the window
// still open), else ErrDraftStale; sig must verify through Authority.Pins
// (the key the canon names is one of trust's, and the object is within
// its scope: the check every target runs), else ErrBadSignature. Either
// way the request stays pending, so the ceremony can run again.
//
// It works for any key with a public half, external or not.
func (a *Authority) ApproveSigned(ctx context.Context, id string, d Decision, canon, sig []byte) error {
	if d.Verdict != Approve {
		return fmt.Errorf("%w: ApproveSigned records an approval: a %q is Decide's", ErrInvalid, d.Verdict)
	}
	if _, err := CheckDecisionReason(d.Reason); err != nil {
		return err
	}
	if len(canon) == 0 {
		return fmt.Errorf("%w: no bytes", ErrDraftStale)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: a signature is %d bytes, not %d", ErrBadSignature, ed25519.SignatureSize, len(sig))
	}
	pre, err := a.get(ctx, id)
	if err != nil {
		return err
	}
	switch pre.Kind {
	case KindRun:
		return a.decideWith(ctx, id, d, "decided", nil, &grantedSig{canon: bytes.Clone(canon), sig: bytes.Clone(sig)})
	case KindProposal:
		if pre.Proposal == nil || !bytes.Equal(canon, pre.Proposal.Canon) {
			return fmt.Errorf("%w: the bytes signed are not %s's proposal", ErrDraftStale, id)
		}
		return a.decideWith(ctx, id, d, "decided", bytes.Clone(sig), nil)
	}
	return fmt.Errorf("%w: %s is a %s request: ApproveSigned approves a run or a proposal", ErrInvalid, id, pre.Kind)
}

// checkGranted is ApproveSigned's check of gs against run pre approved
// with d at now, run in decide before the Store's Update (outside its
// lock).
func (a *Authority) checkGranted(ctx context.Context, pre Request, d Decision, gs *grantedSig, now time.Time) (grantDraft, error) {
	if pre.GrantFrom.IsZero() || pre.GrantNonce == "" {
		return grantDraft{}, fmt.Errorf("%w: no grant was drafted for %s (Draft first)", ErrDraftStale, pre.ID)
	}
	ttl, err := a.runTTL(pre, d)
	if err != nil {
		return grantDraft{}, err
	}
	want, err := a.grantAt(ctx, pre, pre.GrantFrom, pre.GrantNonce, ttl, d.Key)
	if err != nil {
		return grantDraft{}, err
	}
	if !bytes.Equal(gs.canon, want.canon) {
		return grantDraft{}, fmt.Errorf("%w: the bytes signed are not %s's grant for this decision", ErrDraftStale, pre.ID)
	}
	if !now.Before(want.expires) {
		return grantDraft{}, fmt.Errorf("%w: %s's drafted grant closed at %s", ErrDraftStale, pre.ID, rfc(want.expires))
	}
	if _, err := ParseRunGrant(a.Pins(), gs.canon, gs.sig); err != nil {
		return grantDraft{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	return want, nil
}
