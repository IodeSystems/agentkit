package trust

// The local agent's own methods, on its socket only (RemoteServer serves
// none of them). Unlock and status are the only ones a locked agent
// serves; everything else is the owner's: the key that unlocked it.

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	// MRequestDraft and MRequestApproveSigned are Authority.Draft and
	// Authority.ApproveSigned over the socket, owner only, as
	// sign.signed: an approver UI that runs an external key's ceremony
	// (a run or a proposal only an external key covers) fetches the
	// bytes, has them signed, and hands the signature in.
	MRequestDraft         = "request.draft"
	MRequestApproveSigned = "request.approve_signed"
	// MRequestRevoke is Authority.Revoke, owner only: an approval taken
	// back before its claim (wire name run.revoke: runs are its use; it
	// takes an unclaimed secret, permit or profile grant too).
	MRequestRevoke = "run.revoke"
	// MRequestExtend is Authority.Extend, owner only: a waiting request
	// given longer, up to its kind's cap from its filing (expiry.go).
	MRequestExtend = "request.extend"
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

// DecideParams is agent.decide's: a Decision for request ID, a TOTP code
// that makes it Fresh, and the fingerprint the person gave with the code
// (Decision.Fingerprint: the request's, or the approval is refused before
// the code is spent).
type DecideParams struct {
	ID          string   `json:"id"`
	Verdict     Verdict  `json:"verdict"`
	Reason      string   `json:"reason,omitempty"`
	Narrowed    []Change `json:"narrowed,omitempty"`
	Key         string   `json:"key,omitempty"` // Decision.Key
	Code        string   `json:"code,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

// SignedParams is sign.signed's: an approval of sign request ID with the
// signature file the embedder's ceremony made (JSON: base64), and a TOTP
// code that makes it Fresh.
type SignedParams struct {
	ID          string `json:"id"`
	Reason      string `json:"reason,omitempty"`
	Signature   []byte `json:"signature"`
	Code        string `json:"code,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // as DecideParams'
}

// DraftParams is request.draft's: the approval (as asked, or narrowed)
// whose bytes to draft for request ID (a run or a proposal).
type DraftParams struct {
	ID       string   `json:"id"`
	Narrowed []Change `json:"narrowed,omitempty"`
	Key      string   `json:"key,omitempty"` // Decision.Key: give ApproveSigned the same
}

// ApproveSignedParams is request.approve_signed's: an approval of request
// ID (with the narrowing its bytes were drafted for), the Draft's canon
// and the signature over Domain‖canon (JSON: base64), and a TOTP code
// that makes it Fresh.
type ApproveSignedParams struct {
	ID          string   `json:"id"`
	Reason      string   `json:"reason,omitempty"`
	Narrowed    []Change `json:"narrowed,omitempty"`
	Key         string   `json:"key,omitempty"` // Decision.Key, as drafted
	Canon       []byte   `json:"canon"`
	Signature   []byte   `json:"signature"`
	Code        string   `json:"code,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"` // as DecideParams'
}

// RevokeParams is run.revoke's: the request whose approval is taken back.
type RevokeParams struct {
	ID string `json:"id"`
}

// ExtendParams is request.extend's: waiting request ID waits until
// ExpiresIn from now (whole seconds on the wire, as an ask's expires_in).
type ExtendParams struct {
	ID        string  `json:"id"`
	ExpiresIn Seconds `json:"expires_in"`
}

// SecretParams is secret.set's, get's and rm's. secret.get needs the
// vault's Passphrase unless the policy lets secrets go with no code
// (fresh.no_code "secret"): a value read here is every approval of it at
// once, so it is gated as one, by what a code pasted into a chat is not.
type SecretParams struct {
	Name       string            `json:"name"`
	Values     map[string]string `json:"values,omitempty"`
	Expires    time.Time         `json:"expires,omitzero"`
	Passphrase string            `json:"passphrase,omitempty"`
}

// TOTPEnrollParams is totp.enroll's: the vault's Passphrase always, and a
// current code to replace a seed. The passphrase is what keeps an agent
// holding the owner's key (a same-uid process reads client.key) from
// enrolling a seed of its own while none is enrolled, and an agent given a
// code in a chat from moving the second factor to a seed it holds.
type TOTPEnrollParams struct {
	Account    string `json:"account,omitempty"`
	Code       string `json:"code,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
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
				out = append(out, a.View(ctx, r))
			}
			return out, nil
		}),
		MAgentDecide: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[DecideParams](raw)
			if err != nil {
				return nil, err
			}
			// before the code is spent: a refused reason costs no code
			if _, err := CheckDecisionReason(q.Reason); err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			d := Decision{Verdict: q.Verdict, Reason: q.Reason, Narrowed: q.Narrowed, Key: q.Key, By: "owner (local agent)", Fingerprint: q.Fingerprint}
			if err := ag.precheck(ctx, a, q.ID, d, q.Code, nil, nil); err != nil {
				return nil, err
			}
			if d.Fresh, err = ag.fresh(q.Code); err != nil {
				return nil, err
			}
			if err := a.Decide(ctx, q.ID, d); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(ctx, r), nil
		}),
		MSignSigned: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SignedParams](raw)
			if err != nil {
				return nil, err
			}
			// before the code is spent: a refused reason costs no code
			if _, err := CheckDecisionReason(q.Reason); err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			d := Decision{Verdict: Approve, Reason: q.Reason, By: "owner (local agent)", Fingerprint: q.Fingerprint}
			noSig := func(Request) error {
				if len(q.Signature) == 0 {
					return fmt.Errorf("%w: no signature file", ErrBadSignature)
				}
				return nil
			}
			if err := ag.precheck(ctx, a, q.ID, d, q.Code, []Kind{KindSign, KindProposal}, noSig); err != nil {
				return nil, err
			}
			if d.Fresh, err = ag.fresh(q.Code); err != nil {
				return nil, err
			}
			if err := a.Signed(ctx, q.ID, d, q.Signature); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(ctx, r), nil
		}),
		MRequestDraft: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[DraftParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			return a.Draft(ctx, q.ID, Decision{Verdict: Approve, Narrowed: q.Narrowed, Key: q.Key})
		}),
		MRequestApproveSigned: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[ApproveSignedParams](raw)
			if err != nil {
				return nil, err
			}
			// before the code is spent: a refused reason costs no code
			if _, err := CheckDecisionReason(q.Reason); err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			d := Decision{Verdict: Approve, Reason: q.Reason, Narrowed: q.Narrowed, Key: q.Key, By: "owner (local agent)", Fingerprint: q.Fingerprint}
			shape := func(r Request) error {
				switch {
				case len(q.Canon) == 0:
					return fmt.Errorf("%w: no bytes", ErrDraftStale)
				case len(q.Signature) != ed25519.SignatureSize:
					return fmt.Errorf("%w: a signature is %d bytes, not %d", ErrBadSignature, ed25519.SignatureSize, len(q.Signature))
				case r.Kind == KindProposal && (r.Proposal == nil || !bytes.Equal(q.Canon, r.Proposal.Canon)):
					return fmt.Errorf("%w: the bytes signed are not %s's proposal", ErrDraftStale, r.ID)
				}
				return nil
			}
			if err := ag.precheck(ctx, a, q.ID, d, q.Code, []Kind{KindRun, KindProposal}, shape); err != nil {
				return nil, err
			}
			if d.Fresh, err = ag.fresh(q.Code); err != nil {
				return nil, err
			}
			if err := a.ApproveSigned(ctx, q.ID, d, q.Canon, q.Signature); err != nil {
				return nil, err
			}
			r, err := a.get(ctx, q.ID)
			if err != nil {
				return nil, err
			}
			return a.View(ctx, r), nil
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
			return a.View(ctx, r), nil
		}),
		MRequestExtend: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[ExtendParams](raw)
			if err != nil {
				return nil, err
			}
			a, err := ag.authority()
			if err != nil {
				return nil, err
			}
			r, err := a.Extend(ctx, q.ID, time.Duration(q.ExpiresIn), "owner (local agent)")
			if err != nil {
				return nil, err
			}
			return a.View(ctx, r), nil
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
		MSecretGet: owner(func(ctx context.Context, _ Peer, raw json.RawMessage) (any, error) {
			q, err := decode[SecretParams](raw)
			if err != nil {
				return nil, err
			}
			v, err := ag.vaultOf()
			if err != nil {
				return nil, err
			}
			if ag.policy().NeedsFresh(ctx, Request{Kind: KindSecret}) {
				if err := ag.checkPassphrase(v, q.Passphrase); err != nil {
					return nil, fmt.Errorf("reading a secret's value: %w", err)
				}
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
			// The passphrase first, always: with no seed enrolled, the
			// owner key alone (which a same-uid process can read) would
			// enroll one, and every code after it would be that
			// process's to make.
			if err := ag.checkPassphrase(v, q.Passphrase); err != nil {
				return nil, fmt.Errorf("enrolling a TOTP seed: %w", err)
			}
			// Replacing a seed needs the current one too: an unlocked
			// socket must not be enough to move the second factor.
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
