package trust

// Taking an approval back, and an ask back (iodesystems/trust asked for
// both; Carl raised the gap).
//
//   - Revoke is the OWNER's: an approved request whose effect happens at
//     its claim (a run, a secret, a permit, a profile grant, a proposal:
//     its permit is minted at the claim) and that is
//     not claimed yet moves to StateRevoked in one compare-and-swap
//     Store.Update. Its claim then answers ErrGone. After the claim it is
//     too late (ErrTooLate): the secret was handed out, the permit or
//     grant signed and sent, the run started. A pending request has
//     nothing to revoke: deny it (Decide). A sign request's approval is
//     not revocable: its signature exists and is public; an enrollment's
//     approval is the stored host (replace or remove the host instead).
//   - Withdraw is the REQUESTER's, by Requester.ID only: its own pending
//     request, or its own approved one before the claim, moves to
//     StateWithdrawn, one CAS. Withdrawing only ever tightens, so no
//     person is needed. Another's request is ErrNotFound, as ClaimSign
//     answers. A MERGED request (a run other askers joined) is refused
//     (ErrConflict), not split: the others asked for it too and are
//     waiting on it, and dropping only this requester would leave a
//     request whose Requester, slots and limits are someone else's. The
//     requester who only joined a run never withdraws it (ErrNotFound).
//   - The enforcement point is the claim. `trust exec` has one path: it
//     claims the run over the link (RunClaim) before it checks or runs
//     anything, and runs only the grant that claim hands out; no grant is
//     run from a file or a cache. So a revoked or withdrawn run, whose
//     signed grant is still valid on paper, never runs: the claim is the
//     round trip that says no, and nothing need be pushed to the host.

import (
	"context"
	"errors"
	"fmt"
)

// ErrTooLate is Revoke's and Withdraw's refusal of a request that was
// claimed already: its effect has happened (a secret handed out, a run
// started), and nothing here can undo it.
var ErrTooLate = errors.New("trust: too late: it was claimed already")

// revocable reports whether an approval of kind k takes effect only at
// its claim, so it can be taken back before.
func revocable(k Kind) bool {
	return k == KindRun || k == KindSecret || k == KindPermit || k == KindGrant || k == KindProposal
}

// claimedState reports whether st is a claim's or a later state.
func claimedState(st State) bool {
	switch st {
	case StateRunning, StateClaimed, StateOK, StateFailed, StateError:
		return true
	}
	return false
}

// Revoke takes back the approval of request id before it is claimed:
// the owner's call (the embedder authenticates the person, as for
// Decide; by is who, recorded, as Decision.By). Audited "revoke".
func (a *Authority) Revoke(ctx context.Context, id, by string) error {
	by, err := checkLine("revoked by", by, MaxDecidedBy)
	if err != nil {
		return err
	}
	var out Request
	settled := false
	now := a.now()
	err = a.h.Store.Update(ctx, id, func(r *Request) error {
		if settle(r, now) {
			settled, out = true, *r
			return nil
		}
		switch {
		case r.State == StatePending:
			return fmt.Errorf("%w: %s is pending: nothing was approved to revoke; deny it (Decide)", ErrInvalid, id)
		case r.State == StateApproved && !revocable(r.Kind):
			return fmt.Errorf("%w: %s: a %s approval cannot be revoked (it took effect at the approval)", ErrInvalid, id, r.Kind)
		case r.State == StateApproved:
			r.State, r.Ended, r.RevokedBy = StateRevoked, now, by
			out = *r
			return nil
		case claimedState(r.State):
			return fmt.Errorf("%w: %s is %s", ErrTooLate, id, r.State)
		case r.State == StateRevoked:
			return fmt.Errorf("%w: %s was revoked already", ErrConflict, id)
		}
		return fmt.Errorf("%w: %s is %s: nothing to revoke", ErrGone, id, r.State)
	})
	if err != nil {
		return err
	}
	a.signal(id)
	if settled {
		a.audit(ctx, out, string(out.State), nil)
		return fmt.Errorf("%w: %s", ErrExpired, id)
	}
	a.audit(ctx, out, "revoke", &Decision{By: by})
	return nil
}

// Withdraw takes back who's own request id: pending, or approved and not
// yet claimed. Audited "withdraw".
func (a *Authority) Withdraw(ctx context.Context, who Requester, id string) error {
	if err := checkRequester(who); err != nil {
		return err
	}
	var out Request
	settled := false
	now := a.now()
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if who.ID == "" || r.Requester.ID != who.ID {
			return ErrNotFound // not yours: as if absent
		}
		if settle(r, now) {
			settled, out = true, *r
			return nil
		}
		if n := len(r.Askers); n > 1 {
			return fmt.Errorf("%w: %s is shared with %d other asker(s) who joined it: it stays for them (only a request you alone asked is withdrawn)", ErrConflict, id, n-1)
		}
		switch {
		case r.State == StatePending, r.State == StateApproved && revocable(r.Kind):
			r.State, r.Ended = StateWithdrawn, now
			out = *r
			return nil
		case r.State == StateApproved, claimedState(r.State):
			return fmt.Errorf("%w: %s is %s", ErrTooLate, id, r.State)
		case r.State == StateWithdrawn:
			return fmt.Errorf("%w: %s was withdrawn already", ErrConflict, id)
		}
		return fmt.Errorf("%w: %s is %s: nothing to withdraw", ErrGone, id, r.State)
	})
	if err != nil {
		return err
	}
	a.signal(id)
	if settled {
		a.audit(ctx, out, string(out.State), nil)
		return fmt.Errorf("%w: %s", ErrExpired, id)
	}
	a.audit(ctx, out, "withdraw", nil)
	return nil
}
