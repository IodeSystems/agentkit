package trust

// The local agent's own methods, on its socket only (RemoteServer serves
// none of them). Unlock and status are the only ones a locked agent
// serves; everything else is the owner's: the key that unlocked it.

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Agent method names.
const (
	MAgentStatus  = "agent.status"
	MAgentUnlock  = "agent.unlock"
	MAgentLock    = "agent.lock"
	MAgentPending = "agent.pending"
	MAgentDecide  = "agent.decide"
	// MSignSigned is Authority.Signed over the agent's socket, owner
	// only, beside agent.decide: an approver UI in another process that
	// ran a product's signing ceremony hands the finished file in.
	MSignSigned = "sign.signed"
	// MRunGrantBytes and MRunGranted are Authority.GrantBytes and
	// Authority.Granted over the socket, owner only, as sign.signed: an
	// approver UI that runs a run grant's signing ceremony fetches the
	// bytes, has them signed, and hands the signature in.
	MRunGrantBytes = "run.grant_bytes"
	MRunGranted    = "run.granted"
	// MProposalAdmit is Authority.Admit over the socket, owner only, as
	// sign.signed: an approver UI that ran the admission ceremony (an
	// external proposal key) hands the canon and its signature in.
	MProposalAdmit = "proposal.admit"
	// MRequestRevoke is Authority.Revoke, owner only: an approval taken
	// back before its claim (wire name run.revoke: runs are its use; it
	// takes an unclaimed secret, permit or profile grant too).
	MRequestRevoke = "run.revoke"
	MSecretSet     = "secret.set"
	MSecretGet     = "secret.get"
	MSecretList    = "secret.list"
	MSecretRm      = "secret.rm"
	MTOTPEnroll    = "totp.enroll"
	MTOTPConfirm   = "totp.confirm"
)

// AgentStatus is agent.status's answer.
type AgentStatus struct {
	Locked bool `json:"locked"`
	TOTP   bool `json:"totp,omitempty"` // a seed is enrolled (unlocked only)
	Owner  bool `json:"owner,omitempty"`
}

// UnlockParams is agent.unlock's.
type UnlockParams struct {
	Passphrase string `json:"passphrase"`
	Code       string `json:"code,omitempty"`
}

// DecideParams is agent.decide's: a Decision for request ID, and a TOTP
// code that makes it Fresh.
type DecideParams struct {
	ID       string   `json:"id"`
	Verdict  Verdict  `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`
	Narrowed []Change `json:"narrowed,omitempty"`
	Code     string   `json:"code,omitempty"`
}

// SignedParams is sign.signed's: an approval of sign request ID with the
// signature file the embedder's ceremony made (JSON: base64), and a TOTP
// code that makes it Fresh.
type SignedParams struct {
	ID        string `json:"id"`
	Reason    string `json:"reason,omitempty"`
	Signature []byte `json:"signature"`
	Code      string `json:"code,omitempty"`
}

// GrantBytesParams is run.grant_bytes's: the approval (as asked, or
// narrowed) whose grant bytes to draft for run request ID.
type GrantBytesParams struct {
	ID       string   `json:"id"`
	Narrowed []Change `json:"narrowed,omitempty"`
}

// GrantBytesResult is run.grant_bytes's answer: the canonical grant
// (JSON: base64), exactly what run.granted's signature must be over
// (after DomainGrant).
type GrantBytesResult struct {
	Grant []byte `json:"grant"`
}

// GrantedParams is run.granted's: an approval of run request ID (with
// the narrowing its bytes were drafted for), the grant bytes and their
// signature (JSON: base64), and a TOTP code that makes it Fresh.
type GrantedParams struct {
	ID        string   `json:"id"`
	Reason    string   `json:"reason,omitempty"`
	Narrowed  []Change `json:"narrowed,omitempty"`
	Grant     []byte   `json:"grant"`
	Signature []byte   `json:"signature"`
	Code      string   `json:"code,omitempty"`
}

// AdmitParams is proposal.admit's: an approval of proposal request ID,
// its canon (View.Proposal.Canon) and the signature over
// DomainProposal‖canon (JSON: base64), and a TOTP code that makes it
// Fresh.
type AdmitParams struct {
	ID        string `json:"id"`
	Reason    string `json:"reason,omitempty"`
	Canon     []byte `json:"canon"`
	Signature []byte `json:"signature"`
	Code      string `json:"code,omitempty"`
}

// RevokeParams is run.revoke's: the request whose approval is taken back.
type RevokeParams struct {
	ID string `json:"id"`
}

// SecretParams is secret.set's, get's and rm's.
type SecretParams struct {
	Name    string            `json:"name"`
	Values  map[string]string `json:"values,omitempty"`
	Expires time.Time         `json:"expires,omitzero"`
}

// TOTPEnrollParams is totp.enroll's: re-enrolling needs a current code.
type TOTPEnrollParams struct {
	Account string `json:"account,omitempty"`
	Code    string `json:"code,omitempty"`
}

// TOTPEnrollResult is the otpauth:// URI to show (as text or a QR code).
type TOTPEnrollResult struct {
	URI string `json:"uri"`
}

func (ag *Agent) vaultOf() (*Vault, error) {
	ag.mu.Lock()
	defer ag.mu.Unlock()
	if ag.vault == nil {
		return nil, ErrLocked
	}
	return ag.vault, nil
}

func (ag *Agent) methods() map[string]Method {
	owner := func(f func(ctx context.Context, p Peer, raw json.RawMessage) (any, error)) Method {
		return Method{Owner: true, Call: f}
	}
	return map[string]Method{
		MAgentStatus: {Locked: true, Anyone: true, Call: func(_ context.Context, p Peer, _ json.RawMessage) (any, error) {
			st := AgentStatus{Locked: ag.Locked()}
			if v, err := ag.vaultOf(); err == nil {
				st.TOTP = v.Data().TOTP != nil
				st.Owner = p.Enrolled && p.Host.Owner
			}
			return st, nil
		}},
		MAgentUnlock: {Locked: true, Anyone: true, Call: func(_ context.Context, p Peer, raw json.RawMessage) (any, error) {
			q, err := decode[UnlockParams](raw)
			if err != nil {
				return nil, err
			}
			return struct{}{}, ag.Unlock([]byte(q.Passphrase), q.Code, p.Pub)
		}},
		MAgentLock: owner(func(context.Context, Peer, json.RawMessage) (any, error) {
			ag.Lock()
			return struct{}{}, nil
		}),
		MAgentPending: owner(func(ctx context.Context, _ Peer, _ json.RawMessage) (any, error) {
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			rs, err := a.List(ctx, Filter{State: StatePending})
			if err != nil {
				return nil, err
			}
			out := make([]View, 0, len(rs))
			for _, r := range rs {
				out = append(out, a.View(r))
			}
			return out, nil
		}),
		MAgentDecide: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[DecideParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			fresh, err := ag.fresh(q.Code)
			if err != nil {
				return nil, err
			}
			if err := a.Decide(ctx, q.ID, Decision{Verdict: q.Verdict, Reason: q.Reason, Narrowed: q.Narrowed, By: "owner (local agent)", Fresh: fresh}); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(r), nil
		}),
		MSignSigned: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SignedParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			fresh, err := ag.fresh(q.Code)
			if err != nil {
				return nil, err
			}
			if err := a.Signed(ctx, q.ID, Decision{Verdict: Approve, Reason: q.Reason, By: "owner (local agent)", Fresh: fresh}, q.Signature); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(r), nil
		}),
		MRunGrantBytes: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[GrantBytesParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			b, err := a.GrantBytes(ctx, q.ID, Decision{Verdict: Approve, Narrowed: q.Narrowed})
			if err != nil {
				return nil, err
			}
			return GrantBytesResult{Grant: b}, nil
		}),
		MRunGranted: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[GrantedParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			fresh, err := ag.fresh(q.Code)
			if err != nil {
				return nil, err
			}
			d := Decision{Verdict: Approve, Reason: q.Reason, Narrowed: q.Narrowed, By: "owner (local agent)", Fresh: fresh}
			if err := a.Granted(ctx, q.ID, d, q.Grant, q.Signature); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(r), nil
		}),
		MProposalAdmit: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[AdmitParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			fresh, err := ag.fresh(q.Code)
			if err != nil {
				return nil, err
			}
			if err := a.Admit(ctx, q.ID, Decision{Verdict: Approve, Reason: q.Reason, By: "owner (local agent)", Fresh: fresh}, q.Canon, q.Signature); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(r), nil
		}),
		MRequestRevoke: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[RevokeParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			if err := a.Revoke(ctx, q.ID, "owner (local agent)"); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(r), nil
		}),
		MSecretSet: owner(func(_ context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SecretParams](raw)
			if err != nil {
				return nil, err
			}
			if !SecretNameRE.MatchString(q.Name) || len(q.Values) == 0 {
				return nil, fmt.Errorf("%w: a secret needs a name matching %s and at least one value", ErrInvalid, SecretNameRE)
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			return struct{}{}, v.Update(func(d *VaultData) error {
				d.Secrets[q.Name] = VaultSecret{Values: q.Values, Expires: q.Expires, Updated: ag.now()}
				return nil
			})
		}),
		MSecretGet: owner(func(_ context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SecretParams](raw)
			if err != nil {
				return nil, err
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			s, ok := v.Data().Secrets[q.Name]
			if !ok {
				return nil, fmt.Errorf("%w: no secret %s", ErrNotFound, q.Name)
			}
			return s, nil
		}),
		MSecretList: owner(func(context.Context, Peer, json.RawMessage) (any, error) {
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			names := []string{}
			for n := range v.Data().Secrets {
				names = append(names, n)
			}
			sort.Strings(names)
			return names, nil
		}),
		MSecretRm: owner(func(_ context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SecretParams](raw)
			if err != nil {
				return nil, err
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			return struct{}{}, v.Update(func(d *VaultData) error {
				if _, ok := d.Secrets[q.Name]; !ok {
					return fmt.Errorf("%w: no secret %s", ErrNotFound, q.Name)
				}
				delete(d.Secrets, q.Name)
				return nil
			})
		}),
		MTOTPEnroll: owner(func(_ context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[TOTPEnrollParams](raw)
			if err != nil {
				return nil, err
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			// Replacing a seed needs the current one: an unlocked socket
			// must not be enough to move the second factor.
			if v.Data().TOTP != nil {
				att, err := ag.Limiter.Allow()
				if err != nil {
					return nil, err
				}
				defer att.Release()
				if err := ag.spendCode(v, q.Code, att); err != nil {
					return nil, fmt.Errorf("re-enrolling needs a current code: %w", err)
				}
			}
			seed := NewTOTPSeed()
			ag.mu.Lock()
			ag.pending = &TOTPState{Seed: seed}
			ag.mu.Unlock()
			account := q.Account
			if account == "" {
				account = "agent"
			}
			return TOTPEnrollResult{URI: OTPAuthURI(seed, account)}, nil
		}),
		MTOTPConfirm: owner(func(_ context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[TOTPEnrollParams](raw)
			if err != nil {
				return nil, err
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			att, err := ag.Limiter.Allow()
			if err != nil {
				return nil, err
			}
			defer att.Release()
			ag.mu.Lock()
			st := ag.pending
			ag.mu.Unlock()
			if st == nil {
				return nil, fmt.Errorf("%w: no enrollment in progress (totp enroll first)", ErrInvalid)
			}
			next := *st
			if err := VerifyTOTP(&next, q.Code, ag.now()); err != nil {
				att.Fail()
				return nil, err
			}
			if err := v.Update(func(d *VaultData) error { d.TOTP = &next; return nil }); err != nil {
				return nil, err
			}
			ag.mu.Lock()
			ag.pending = nil
			ag.mu.Unlock()
			return struct{}{}, nil
		}),
	}
}
