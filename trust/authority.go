package trust

// The Authority: every flow between an ask and its answer. The link server
// (server.go) and the in-process Trust (Authority.Host) call the same
// exported methods, so an embedded authority and a delegated one behave
// the same by construction.
//
// Each state change is one Store.Update, a compare-and-swap: two claims of
// one approval, two decisions of one request, or two results of one run
// cannot both win, whatever the embedder's concurrency. Expiry is settled
// inside those same Updates (and by Sweep), so an expired approval can
// never be claimed between a Get and a Put.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Limits and lifetimes.
const (
	// MaxWaitingPerHost bounds a host's waiting requests across kinds
	// (wire §9): a box can use up its host's slots, which is denial of
	// service only.
	MaxWaitingPerHost = 8
	// PendingTTL is how long a request waits for a person.
	PendingTTL = 30 * time.Minute
	// GrantTTL is how long an approved run's grant is valid (trust's 10m).
	GrantTTL = 10 * time.Minute
	// ClaimWindow is how long an approved secret, permit or grant waits to
	// be claimed by its asker.
	ClaimWindow = 10 * time.Minute
	// ResultWait is how long a claimed run's result may take (trust's 2h).
	ResultWait = 2 * time.Hour
	// MaxWait is the longest one Wait blocks (under hz's proxy timeout).
	MaxWait = 25 * time.Second
)

// Authority runs the flows over its Hooks.
type Authority struct {
	h   Hooks
	now func() time.Time

	mu      sync.Mutex
	changed map[string]chan struct{}
}

// NewAuthority refuses a Hooks with any interface nil: "all of the trust
// hooks and flows", and no half-configured authority that silently allows.
func NewAuthority(h Hooks) (*Authority, error) {
	for name, nilHook := range map[string]bool{
		"Keys": h.Keys == nil, "Hosts": h.Hosts == nil, "Store": h.Store == nil, "Policy": h.Policy == nil,
		"Approver": h.Approver == nil, "Secrets": h.Secrets == nil, "Runner": h.Runner == nil, "Audit": h.Audit == nil,
	} {
		if nilHook {
			return nil, fmt.Errorf("trust: NewAuthority: Hooks.%s is nil: every hook is required", name)
		}
	}
	if h.Keys.X25519() == nil || h.Keys.Signer() == nil {
		return nil, errors.New("trust: NewAuthority: Keys has no X25519 key or no Signer")
	}
	if err := checkKey("NewAuthority", h.SigningPub, h.Keys.Signer()); err != nil {
		return nil, err
	}
	a := &Authority{h: h, now: h.Clock, changed: map[string]chan struct{}{}}
	if a.now == nil {
		a.now = time.Now
	}
	return a, nil
}

// signGrant signs g after checking the Signer is still trust's key.
func (a *Authority) signGrant(g RunGrant) ([]byte, []byte, error) {
	if err := checkKey("a run grant", a.h.SigningPub, a.h.Keys.Signer()); err != nil {
		return nil, nil, err
	}
	return SignRunGrant(a.h.Keys.Signer(), g)
}

// SigningKey is the public key grants and permits verify with (trust.pub).
func (a *Authority) SigningKey() ed25519.PublicKey {
	return a.h.Keys.Signer().Public().(ed25519.PublicKey)
}

// LinkKey is trust's securelink static key, which clients pin.
func (a *Authority) LinkKey() [32]byte { return a.h.Keys.X25519().PublicKey() }

// Hooks is the authority's hooks (the link server reads Hosts).
func (a *Authority) Hooks() Hooks { return a.h }

func (a *Authority) url(id string) string {
	if a.h.URL != nil {
		return a.h.URL(id)
	}
	return "trust:request/" + id
}

// ── waking waiters ──

func (a *Authority) watch(id string) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.changed[id]
	if !ok {
		c = make(chan struct{})
		a.changed[id] = c
	}
	return c
}

func (a *Authority) signal(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.changed[id]; ok {
		close(c)
		delete(a.changed, id)
	}
}

func (a *Authority) audit(ctx context.Context, r Request, action string, d *Decision) {
	e := Event{RequestID: r.ID, Kind: r.Kind, Action: action, Host: r.Host, Box: r.Ctx.Box, For: r.Ctx.For,
		Ref: r.Ref, Aud: r.Aud, Path: r.Path, Time: a.now()}
	if d != nil {
		e.Verdict, e.Reason, e.Narrowed, e.By = d.Verdict, d.Reason, d.Narrowed, d.By
	}
	// An audit failure does not undo what happened; the embedder's Audit
	// is where to make it fatal (an append-only log that must not fail).
	_ = a.h.Audit.Record(ctx, e)
}

// ── expiry ──

// settle applies every deadline r has passed at now; it reports whether
// r changed.
func settle(r *Request, now time.Time) bool {
	switch r.State {
	case StatePending:
		if now.After(r.Expires) {
			r.State, r.Ended = StateExpired, now
			return true
		}
	case StateApproved:
		deadline := r.Decided.Add(ClaimWindow)
		if r.Kind == KindRun {
			deadline = r.GrantExpires
		}
		if now.After(deadline) {
			r.State, r.Ended = StateExpired, now
			return true
		}
	case StateRunning:
		if now.After(r.Claimed.Add(ResultWait)) {
			r.State, r.Ended = StateError, now
			r.Result = &LiftResult{ExitCode: -1, Error: "no result came from the target in time"}
			return true
		}
	}
	return false
}

// get is the request with its deadlines settled (and persisted).
func (a *Authority) get(ctx context.Context, id string) (Request, error) {
	r, err := a.h.Store.Get(ctx, id)
	if err != nil {
		return r, err
	}
	probe := r
	if !settle(&probe, a.now()) {
		return r, nil
	}
	changed := false
	err = a.h.Store.Update(ctx, id, func(cur *Request) error {
		changed = settle(cur, a.now())
		r = *cur
		return nil
	})
	if err != nil {
		return r, err
	}
	if changed {
		a.audit(ctx, r, string(r.State), nil)
		a.signal(id)
	}
	return r, nil
}

// Sweep settles every waiting request's deadline: the local agent runs it
// on a timer, so an expiry reaches the audit without anyone asking.
func (a *Authority) Sweep(ctx context.Context) error {
	for _, st := range []State{StatePending, StateApproved, StateRunning} {
		rs, err := a.h.Store.List(ctx, Filter{State: st})
		if err != nil {
			return err
		}
		for _, r := range rs {
			if _, err := a.get(ctx, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
	}
	return nil
}

// ── opening a request ──

func sameStrings(a, b []string) bool { return slices.Equal(a, b) }

// sameAsk reports whether two requests ask the same thing, for dedupe and
// for the follow-up claim's match. A run is host-wide: any asker. Secrets,
// permits and grants never merge across hosts, boxes or callers.
func sameAsk(a, b Request) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == KindRun {
		x, y := a.Run, b.Run
		return x.Host == y.Host && x.RunAs == y.RunAs && x.ScriptSHA256 == y.ScriptSHA256 &&
			sameStrings(x.Args, y.Args) && sameStrings(x.Secrets, y.Secrets)
	}
	if a.Host.Pub != b.Host.Pub || a.Ctx.Box != b.Ctx.Box || a.Ctx.For != b.Ctx.For {
		return false
	}
	switch a.Kind {
	case KindSecret:
		return a.Ref == b.Ref && a.Exec == b.Exec
	case KindPermit:
		return a.Aud == b.Aud && a.Method == b.Method && a.Path == b.Path && a.TTL == b.TTL
	case KindGrant:
		return slices.Equal(a.Diff, b.Diff) && a.Expiry == b.Expiry
	}
	return false
}

// open files r for host h: refused unasked, answered by a standing
// policy, merged into an identical waiting one, or created and shown to a
// person. The returned request is pending, or already decided.
func (a *Authority) open(ctx context.Context, h HostRecord, r Request) (Request, error) {
	now := a.now()
	r.ID, r.State, r.Host, r.Created, r.Expires = randomHex(16), StatePending, h, now, now.Add(PendingTTL)
	r.Askers = []Asker{{Host: h.Name, Pub: h.Pub, Ctx: r.Ctx}}
	if err := checkContext(r.Ctx); err != nil {
		return r, err
	}
	if r.ResubmitOf != "" {
		prev, err := a.get(ctx, r.ResubmitOf)
		// The SAME requester (not a merged asker of a shared run): one
		// host cannot refine, and so reopen, another's denied request.
		if err != nil || prev.State != StateResubmit || prev.Kind != r.Kind || prev.Host.Pub != h.Pub {
			return r, fmt.Errorf("%w: resubmit_of %s: not a request of yours denied for refining", ErrInvalid, r.ResubmitOf)
		}
	}
	if err := a.h.Policy.Askable(ctx, r); err != nil {
		a.audit(ctx, r, "refused", &Decision{Verdict: Deny, Reason: err.Error(), By: "policy"})
		return r, &Denied{Reason: err.Error()}
	}
	if d, ok := a.h.Policy.Standing(ctx, r); ok {
		if d.By == "" {
			d.By = "policy"
		}
		if err := a.h.Store.Create(ctx, r); err != nil {
			return r, err
		}
		a.audit(ctx, r, "asked", nil)
		if err := a.decide(ctx, r.ID, d, "standing"); err != nil {
			return r, err
		}
		return a.get(ctx, r.ID)
	}
	waiting, err := a.h.Store.List(ctx, Filter{State: StatePending})
	if err != nil {
		return r, err
	}
	mine := 0
	for _, w := range waiting {
		if settle(&w, now) {
			continue // expired: the next read persists it
		}
		if sameAsk(w, r) {
			merged := w
			err := a.h.Store.Update(ctx, w.ID, func(cur *Request) error {
				if cur.State != StatePending {
					return ErrConflict
				}
				if !cur.visibleTo(h) {
					cur.Askers = append(cur.Askers, Asker{Host: h.Name, Pub: h.Pub, Ctx: r.Ctx})
				}
				merged = *cur
				return nil
			})
			if err == nil {
				a.audit(ctx, merged, "merged", nil)
				return merged, nil
			}
			if !errors.Is(err, ErrConflict) {
				return r, err
			}
		}
		if w.Host.Pub == h.Pub {
			mine++
		}
	}
	if mine >= MaxWaitingPerHost {
		return r, fmt.Errorf("%w: %d waiting from %s", ErrTooMany, mine, h.Name)
	}
	if err := a.h.Store.Create(ctx, r); err != nil {
		return r, err
	}
	a.audit(ctx, r, "asked", nil)
	if err := a.h.Approver.Notify(ctx, r); err != nil {
		return r, fmt.Errorf("trust: the approver could not be told: %w", err)
	}
	return a.get(ctx, r.ID)
}

// granted is the approved value of dimension dim, or def.
func (r Request) granted(dim, def string) string {
	for _, c := range r.Granted {
		if c.Dimension == dim {
			return c.Approved
		}
	}
	return def
}

// visibleTo reports whether h asked r (or was merged into it).
func (r Request) visibleTo(h HostRecord) bool {
	if r.Host.Pub == h.Pub {
		return true
	}
	for _, x := range r.Askers {
		if x.Pub == h.Pub {
			return true
		}
	}
	return false
}

// deniedOf is the *Denied of a rejected or resubmit request.
func deniedOf(r Request) error {
	d := &Denied{Request: r.ID, Resubmit: r.State == StateResubmit}
	if r.Decision != nil {
		d.Reason = r.Decision.Reason
	}
	return d
}

// ── deciding ──

// Decide records a person's decision on request id: decide-once, within
// its deadline, a Resubmit with a reason, and any narrowing within the
// ask. It wakes every waiter. The embedder vouches for d.By.
func (a *Authority) Decide(ctx context.Context, id string, d Decision) error {
	return a.decide(ctx, id, d, "decided")
}

func (a *Authority) decide(ctx context.Context, id string, d Decision, action string) error {
	switch d.Verdict {
	case Approve, Deny:
	case Resubmit:
		if d.Reason == "" {
			return ErrNeedReason
		}
	default:
		return fmt.Errorf("%w: verdict %q", ErrInvalid, d.Verdict)
	}
	if d.Verdict != Approve && len(d.Narrowed) > 0 {
		return fmt.Errorf("%w: only an approval narrows", ErrInvalid)
	}
	var out Request
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		now := a.now()
		if settle(r, now) {
			out = *r
			return nil // persist the expiry; reported below
		}
		if r.State != StatePending {
			return fmt.Errorf("%w: %s is %s: a request is decided once", ErrConflict, id, r.State)
		}
		if err := checkNarrowing(r.asked(), d.Narrowed); err != nil {
			return err
		}
		if d.Verdict == Approve && action != "standing" && !d.Fresh && a.h.Policy.FreshRequired(ctx, *r) {
			return fmt.Errorf("%w: %s", ErrNeedFresh, id)
		}
		r.Decision, r.Decided = &d, now
		switch d.Verdict {
		case Deny:
			r.State, r.Ended = StateRejected, now
		case Resubmit:
			r.State, r.Ended = StateResubmit, now
		case Approve:
			r.State = StateApproved
			// What was approved, beside what was asked: the ask fields
			// never change, so a follow-up claim is matched against the
			// ask as made, and fulfilment reads Granted.
			r.Granted = applyNarrowing(r.asked(), d.Narrowed)
			switch r.Kind {
			case KindRun:
				g := RunGrant{V: 1, Kind: "run", ID: r.ID, ScriptSHA256: r.Run.ScriptSHA256, Host: r.Run.Host, RunAs: r.Run.RunAs,
					Args: r.Run.Args, Secrets: r.Run.Secrets, NotBefore: now.UTC().Format(time.RFC3339),
					NotAfter: now.Add(GrantTTL).UTC().Format(time.RFC3339), Nonce: randomHex(16)}
				canon, sig, err := a.signGrant(g)
				if err != nil {
					return fmt.Errorf("trust: signing the grant: %w", err)
				}
				r.GrantCanon, r.GrantSig, r.GrantExpires = canon, sig, now.Add(GrantTTL)
			case KindEnroll, KindReplace:
				r.State, r.Ended = StateClaimed, now // the Put below is the whole effect
			}
		}
		out = *r
		return nil
	})
	if err != nil {
		return err
	}
	a.signal(id)
	if out.State == StateExpired {
		a.audit(ctx, out, "expired", nil)
		return fmt.Errorf("%w: %s was not decided in time", ErrExpired, id)
	}
	a.audit(ctx, out, action, &d)
	if d.Verdict == Approve {
		switch out.Kind {
		case KindEnroll, KindReplace:
			rec := *out.Enroll
			rec.Enrolled = a.now()
			if err := a.h.Hosts.Put(ctx, rec); err != nil {
				return fmt.Errorf("trust: storing the host: %w", err)
			}
			a.audit(ctx, out, "enrolled", nil)
		case KindRun:
			if rid, err := a.h.Runner.Submit(ctx, out); err == nil && rid != "" {
				_ = a.h.Store.Update(ctx, id, func(r *Request) error { r.RunnerID = rid; return nil })
			}
		}
	}
	return nil
}

// ── claiming an approval (secret, permit, grant) ──

// claim is the follow-up: request id must be h's, ask the same as want
// (else ErrConflict: an approval for one ask never claims another), be
// approved and unclaimed; it becomes claimed, once.
func (a *Authority) claim(ctx context.Context, h HostRecord, id string, want Request) (Request, error) {
	var out Request
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Host.Pub != h.Pub {
			return ErrNotFound // not yours: as if absent
		}
		probe := want
		probe.Host = h
		if !sameAsk(*r, probe) {
			return fmt.Errorf("%w: the follow-up does not match request %s", ErrConflict, id)
		}
		if settle(r, a.now()) {
			out = *r
			return nil
		}
		out = *r
		switch r.State {
		case StateApproved:
			r.State, r.Ended = StateClaimed, a.now()
			out = *r
			return nil
		case StateClaimed:
			return fmt.Errorf("%w: request %s was claimed already: an approval is claimed once", ErrConflict, id)
		}
		return nil // pending, rejected, resubmit, expired: reported below
	})
	if err != nil {
		return out, err
	}
	if out.State == StateExpired {
		a.signal(id)
		a.audit(ctx, out, "expired", nil)
	}
	return out, nil
}

// outcome turns a request that is not claimable into the caller's answer:
// still pending, denied, or expired.
func (a *Authority) outcome(r Request) (Pending, error) {
	switch r.State {
	case StatePending:
		return Pending{ID: r.ID, URL: a.url(r.ID)}, nil
	case StateRejected, StateResubmit:
		return Pending{}, deniedOf(r)
	case StateExpired:
		return Pending{}, fmt.Errorf("%w: request %s", ErrExpired, r.ID)
	}
	return Pending{}, fmt.Errorf("%w: request %s is %s", ErrConflict, r.ID, r.State)
}

// ask is the shared shape of AskSecret, AskPermit and AskGrant: open (or
// follow up on request), and once claimed, fulfil.
func (a *Authority) ask(ctx context.Context, h HostRecord, want Request, request string) (Request, Pending, error) {
	var r Request
	var err error
	if request == "" {
		if r, err = a.open(ctx, h, want); err != nil {
			return r, Pending{}, err
		}
		if r.State == StatePending {
			return r, Pending{ID: r.ID, URL: a.url(r.ID)}, nil
		}
		request = r.ID
	}
	r, err = a.claim(ctx, h, request, want)
	if err != nil {
		return r, Pending{}, err
	}
	if r.State != StateClaimed {
		p, err := a.outcome(r)
		return r, p, err
	}
	a.audit(ctx, r, "claimed", nil)
	return r, Pending{}, nil
}

// AskSecret asks for a secret for host h, or, with request, claims the
// approved one. A Pending with an ID means wait (Wait) and ask again with
// the same q and that id.
func (a *Authority) AskSecret(ctx context.Context, h HostRecord, q SecretAsk, request string) (Secret, Pending, error) {
	if q.Ref == "" {
		return Secret{}, Pending{}, fmt.Errorf("%w: a secret ask needs a ref", ErrInvalid)
	}
	r, p, err := a.ask(ctx, h, Request{Kind: KindSecret, Ref: q.Ref, Exec: q.Exec, Ctx: q.Ctx}, request)
	if err != nil || p.ID != "" {
		return Secret{}, p, err
	}
	vals, exp, err := a.h.Secrets.Get(ctx, r.Ref, h, r.Ctx.Box)
	if err != nil {
		return Secret{}, Pending{}, fmt.Errorf("trust: secret %s: %w", r.Ref, err)
	}
	return Secret{Values: vals, Expires: exp, Request: r.ID}, Pending{}, nil
}

// AskPermit asks for a permit for host h (see AskSecret for request).
func (a *Authority) AskPermit(ctx context.Context, h HostRecord, q PermitAsk, request string) (Permit, Pending, error) {
	aud, err := NormalizeAud(q.Aud)
	if err != nil {
		return Permit{}, Pending{}, err
	}
	if _, err := NormalizePath(q.Path); err != nil {
		return Permit{}, Pending{}, err
	}
	if err := checkMethod(q.Method); err != nil {
		return Permit{}, Pending{}, err
	}
	if q.TTL <= 0 || q.TTL > MaxPermitTTL {
		return Permit{}, Pending{}, fmt.Errorf("%w: ttl %v: 0 < ttl <= %v", ErrInvalid, q.TTL, MaxPermitTTL)
	}
	r, p, err := a.ask(ctx, h, Request{Kind: KindPermit, Aud: aud, Method: q.Method, Path: q.Path, TTL: q.TTL, Ctx: q.Ctx}, request)
	if err != nil || p.ID != "" {
		return Permit{}, p, err
	}
	now := a.now()
	path := r.granted("permit.path", r.Path)
	ttl, err := time.ParseDuration(r.granted("ttl", r.TTL.String()))
	if err != nil {
		return Permit{}, Pending{}, err
	}
	b := PermitBody{V: 1, Kind: "permit", ID: randomHex(16), Aud: r.Aud, Method: r.Method, Path: path, Box: r.Ctx.Box,
		For: r.Ctx.For, NotBefore: now.UTC().Format(time.RFC3339), NotAfter: now.Add(ttl).UTC().Format(time.RFC3339), Nonce: randomHex(16)}
	if err := checkKey("a permit", a.h.SigningPub, a.h.Keys.Signer()); err != nil {
		return Permit{}, Pending{}, err
	}
	hdr, err := SignPermit(a.h.Keys.Signer(), b)
	if err != nil {
		return Permit{}, Pending{}, err
	}
	return Permit{Header: hdr, Body: b}, Pending{}, nil
}

// AskGrant asks for a profile grant for host h (see AskSecret for
// request).
func (a *Authority) AskGrant(ctx context.Context, h HostRecord, q GrantAsk, request string) (Grant, Pending, error) {
	if len(q.Diff) == 0 || q.Expiry <= 0 {
		return Grant{}, Pending{}, fmt.Errorf("%w: a grant ask needs a diff and an expiry", ErrInvalid)
	}
	diff := make([]Change, len(q.Diff))
	for i, c := range q.Diff {
		if c.Dimension == "" || c.Dimension == "ttl" || c.Kind == "" {
			return Grant{}, Pending{}, fmt.Errorf("%w: change %d: a dimension (not ttl) and a kind", ErrInvalid, i)
		}
		c.Approved = ""
		diff[i] = c
	}
	r, p, err := a.ask(ctx, h, Request{Kind: KindGrant, Diff: diff, Expiry: q.Expiry, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx}, request)
	if err != nil || p.ID != "" {
		return Grant{}, p, err
	}
	exp, err := time.ParseDuration(r.granted("ttl", r.Expiry.String()))
	if err != nil {
		return Grant{}, Pending{}, err
	}
	var changes []Change
	for _, c := range r.Granted {
		if c.Dimension != "ttl" {
			changes = append(changes, c)
		}
	}
	return Grant{Request: r.ID, Changes: changes, Expires: r.Decided.Add(exp)}, Pending{}, nil
}

// ── runs ──

// RequestRun files a run request for host h (or merges it into an
// identical waiting one, whoever asked: every asker is listed). It
// returns at once; Wait follows it.
func (a *Authority) RequestRun(ctx context.Context, h HostRecord, q LiftAsk) (Request, error) {
	if q.Args == nil {
		q.Args = []string{}
	}
	if q.Secrets == nil {
		q.Secrets = []string{}
	}
	if err := CheckRunFields(q.Script, q.Host, q.RunAs, q.Args, q.Secrets); err != nil {
		return Request{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return a.open(ctx, h, Request{Kind: KindRun, Reason: q.Reason, ResubmitOf: q.ResubmitOf, Ctx: q.Ctx,
		Run: &RunSpec{Host: q.Host, RunAs: q.RunAs, Script: q.Script, ScriptSHA256: ScriptSHA256(q.Script), Args: q.Args, Secrets: q.Secrets}})
}

// Status is request id as host h may see it.
func (a *Authority) Status(ctx context.Context, h HostRecord, id string) (Request, error) {
	r, err := a.get(ctx, id)
	if err != nil {
		return r, err
	}
	if !h.Owner && !r.visibleTo(h) {
		return Request{}, ErrNotFound
	}
	return r, nil
}

// Wait blocks until request id is no longer in state from, or max passes
// (at most MaxWait; 0 is MaxWait), or ctx ends, and returns it as it is.
func (a *Authority) Wait(ctx context.Context, h HostRecord, id string, from State, within time.Duration) (Request, error) {
	if within <= 0 || within > MaxWait {
		within = MaxWait
	}
	t := time.NewTimer(within)
	defer t.Stop()
	for {
		ch := a.watch(id)
		r, err := a.Status(ctx, h, id)
		if err != nil || r.State != from {
			return r, err
		}
		// Wake at the request's own deadline too, so an expiry is seen.
		var dl <-chan time.Time
		if d := r.deadline(); !d.IsZero() {
			dt := time.NewTimer(max(d.Sub(a.now())+time.Millisecond, time.Millisecond))
			defer dt.Stop()
			dl = dt.C
		}
		select {
		case <-ch:
		case <-dl:
		case <-t.C:
			return r, nil
		case <-ctx.Done():
			return r, ctx.Err()
		}
	}
}

// deadline is when r's current state expires (zero: never).
func (r Request) deadline() time.Time {
	switch r.State {
	case StatePending:
		return r.Expires
	case StateApproved:
		if r.Kind == KindRun {
			return r.GrantExpires
		}
		return r.Decided.Add(ClaimWindow)
	case StateRunning:
		return r.Claimed.Add(ResultWait)
	}
	return time.Time{}
}

// RunClaim is what a target gets for an approved run (wire §4's claim
// response): the grant, its signature, the script, the result token.
type RunClaim struct {
	Grant       string `json:"grant"`     // base64 canonical bytes
	Signature   string `json:"signature"` // base64
	Script      string `json:"script"`
	ResultToken string `json:"result_token"`
}

// ClaimRun is the target's claim of run id: h must answer to the run's
// host (its securelink key is enrolled under that name), the run approved
// and its grant unexpired; it becomes running, once. The result token goes
// only to the claimer.
func (a *Authority) ClaimRun(ctx context.Context, h HostRecord, id string) (RunClaim, error) {
	token := randomHex(32)
	th := sha256.Sum256([]byte(token))
	var out Request
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Kind != KindRun {
			return ErrNotFound
		}
		if !h.answersTo(r.Run.Host) {
			return fmt.Errorf("%w: run %s is for host %s; %s does not answer to it", ErrForbidden, id, r.Run.Host, h.Name)
		}
		if settle(r, a.now()) {
			out = *r
			return nil
		}
		if r.State != StateApproved {
			return fmt.Errorf("%w: run %s is %s: a grant is claimed once, once approved", ErrConflict, id, r.State)
		}
		r.State, r.Claimed, r.ClaimedBy, r.TokenHash = StateRunning, a.now(), h.Name, hex.EncodeToString(th[:])
		out = *r
		return nil
	})
	if err != nil {
		return RunClaim{}, err
	}
	a.signal(id)
	if out.State == StateExpired {
		a.audit(ctx, out, "expired", nil)
		return RunClaim{}, fmt.Errorf("%w: run %s's grant expired before it was claimed", ErrExpired, id)
	}
	a.audit(ctx, out, "claimed", nil)
	return RunClaim{Grant: base64.StdEncoding.EncodeToString(out.GrantCanon), Signature: base64.StdEncoding.EncodeToString(out.GrantSig),
		Script: out.Run.Script, ResultToken: token}, nil
}

// ReportRun is the target's result for run id, with the token its claim
// returned (finish-once).
func (a *Authority) ReportRun(ctx context.Context, h HostRecord, id, token string, res LiftResult) error {
	th := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(th[:])
	return a.finish(ctx, id, res, func(r *Request) error {
		if r.ClaimedBy != h.Name || subtle.ConstantTimeCompare([]byte(r.TokenHash), []byte(want)) != 1 {
			return fmt.Errorf("%w: not the result token of run %s's claim", ErrForbidden, id)
		}
		return nil
	})
}

// Finished records a run's result from the embedder's own path (a Runner
// that ran it): finish-once, like ReportRun, without the token.
func (a *Authority) Finished(ctx context.Context, id string, res LiftResult) error {
	return a.finish(ctx, id, res, nil)
}

// MaxOutput is the most of each stream a result keeps (trust's 64 KiB).
const MaxOutput = 64 << 10

func (a *Authority) finish(ctx context.Context, id string, res LiftResult, check func(*Request) error) error {
	var out Request
	err := a.h.Store.Update(ctx, id, func(r *Request) error {
		if r.Kind != KindRun {
			return ErrNotFound
		}
		if check != nil {
			if err := check(r); err != nil {
				return err
			}
		}
		if r.State != StateRunning {
			return fmt.Errorf("%w: run %s is %s: a result is reported once, for a claimed run", ErrConflict, id, r.State)
		}
		if len(res.Stdout) > MaxOutput {
			res.Stdout, res.Truncated = res.Stdout[len(res.Stdout)-MaxOutput:], true
		}
		if len(res.Stderr) > MaxOutput {
			res.Stderr, res.Truncated = res.Stderr[len(res.Stderr)-MaxOutput:], true
		}
		r.Result, r.Ended = &res, a.now()
		switch {
		case res.Error != "" && res.ExitCode == -1:
			r.State = StateError
		case res.ExitCode != 0 || res.Error != "":
			r.State = StateFailed
		default:
			r.State = StateOK
		}
		out = *r
		return nil
	})
	if err != nil {
		return err
	}
	a.signal(id)
	a.audit(ctx, out, "finished", nil)
	return nil
}

// ── enrollment ──

// Enroll files a request to enroll rec (a new key under a new name), or,
// with replace, to give an enrolled name a new key: a separate kind the
// approver must show as a REPLACEMENT of the old fingerprint, never a
// quiet enrollment. A key enrolled already, or a name enrolled already
// (without replace), is refused.
func (a *Authority) Enroll(ctx context.Context, rec HostRecord, replace bool) (Request, error) {
	if !HostNameRE.MatchString(rec.Name) {
		return Request{}, fmt.Errorf("%w: host name %q", ErrInvalid, rec.Name)
	}
	for _, n := range rec.Names {
		if !HostNameRE.MatchString(n) {
			return Request{}, fmt.Errorf("%w: host name %q", ErrInvalid, n)
		}
	}
	rec.Owner = false // ownership is never asked for over a link
	if _, err := a.h.Hosts.Lookup(ctx, rec.Pub); err == nil {
		return Request{}, fmt.Errorf("%w: this key is enrolled already", ErrConflict)
	}
	old, err := a.h.Hosts.LookupName(ctx, rec.Name)
	switch {
	case err == nil && !replace:
		return Request{}, fmt.Errorf("%w: %s is enrolled with another key (%s); a new key is a replacement", ErrConflict, rec.Name, old.Fingerprint())
	case err != nil && replace:
		return Request{}, fmt.Errorf("%w: %s is not enrolled: nothing to replace", ErrNotFound, rec.Name)
	case err == nil:
		rec.Previous = old.Fingerprint()
	}
	kind := KindEnroll
	if replace {
		kind = KindReplace
	}
	r := rec
	return a.open(ctx, rec, Request{Kind: kind, Enroll: &r, Ctx: Context{Name: "enroll " + rec.Name + " " + rec.Fingerprint()}})
}

// List is the requests matching f, deadlines settled (an owner's
// `trust pending`, an approval page).
func (a *Authority) List(ctx context.Context, f Filter) ([]Request, error) {
	rs, err := a.h.Store.List(ctx, f)
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, r := range rs {
		s, err := a.get(ctx, r.ID)
		if err != nil {
			continue
		}
		if f.match(s) {
			out = append(out, s)
		}
	}
	return out, nil
}
