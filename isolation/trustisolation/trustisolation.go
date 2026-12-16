// Package trustisolation puts agentkit/trust behind an isolation
// LocalHost (design §21): one constructor wires all three seams a host
// needs, onto the config it is about to start with.
//
//   - Secrets: a box's trust://NAME[/KEY] refs become trust secret asks,
//     one per box (trust.Resolver with BoxOf = isolation.BoxIDFrom), every
//     other ref to the host's own resolver.
//   - Grants (Carl's (d)): a box's owner-loosen request (UpdateProfile
//     loosening limits, secrets or syscalls; a loosening UpdateSyscalls) is
//     answered by a person through Trust.Grant, on the host's existing
//     Authorizer and Pending/Await path. The approval, possibly narrowed,
//     comes back as profile layers of Source grant whose Proof is trust's
//     signature (isolation.ProfileGrant), checked by HostPolicy.VerifyGrant
//     at every resolution; expiry tightens the box again, at the time.
//   - Lifts (Carl's (b)), opt-in: when Resolve or Acquire fails for want of
//     something installable, the host may ask Trust.Lift to run the
//     matching rows of a STATIC install table as root (`trust exec` on this
//     host), then re-probe and retry once. Only table keys travel; the
//     script is the table's text.
//
// The layering holds: isolation imports neither trust nor this package
// (its hooks are generic: Access.Profile, Decision.Layers, ProfileGrant.Proof,
// HostPolicy.Remedy), and trust imports no isolation. This package imports
// both.
package trustisolation

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// DefaultGrantExpiry is how long a grant is asked for when Options gives
// none: a person may narrow it (trust's ttl dimension), never lengthen it.
const DefaultGrantExpiry = time.Hour

// Options configures an Integration.
type Options struct {
	// Pins is trust's signing keys this host honours for profile grants,
	// each with the scope it honours it for (trust.Pins: `trust pubkey
	// --kind profile`, narrowed to what this host should accept; in
	// process, Authority.Pins). Required, non-empty: a grant is honoured
	// only when the key it names is pinned here and the grant is within
	// that pin's scope (a dimension the pin does not let the key loosen,
	// or a window over its max_ttl, is not), at the ask and at every
	// resolution (VerifyGrant).
	Pins trust.Pins
	// Keys, set in place of Pins, is this host's key state (a
	// trust.KeyRing: its bootstrap pins and the newest key list it
	// accepted): every check uses Keys.Pins(Now()), so a list it accepts
	// applies at once and an expired key is dropped at use. One of Pins and
	// Keys. With a KeySource the Integration refreshes it itself (keys.go):
	// at New, and when a grant names a key it does not pin.
	Keys *trust.KeyRing
	// KeySource is where Keys' lists come from (nil: the Trust given to
	// New, when it is one, as a *trust.Client is; else none, and the host
	// delivers lists to Keys itself). Unused without Keys.
	KeySource trust.KeySource
	// KeyRefreshEvery bounds the refreshes a grant by an unpinned key
	// starts: one per key id per KeyRefreshEvery, one per KeyRefreshEvery/6
	// for all ids (0: DefaultKeyRefreshEvery, a minute; negative: no
	// refresh on a miss, only the one at New).
	KeyRefreshEvery time.Duration
	// OnKeyRefresh, when set, is told each refresh of Keys and how it went
	// (from the goroutine that ran it).
	OnKeyRefresh func(KeyRefresh)
	// Ctx is what every ask carries (Name, Hosts, Links). Box and For are
	// set per ask: Box from the call, For from the authenticated
	// Access.Who (never a claim the caller makes).
	Ctx trust.Context
	// GrantExpiry is the expiry a grant is asked for (0: DefaultGrantExpiry).
	GrantExpiry time.Duration
	// OnPending is told each ask that waits for a person (its id, its page).
	OnPending trust.OnPending
	// Authorizer decides every call this package does not (every op but
	// the owner-loosen ones it sends to trust). nil: isolation's default,
	// the Sideways calls denied and the rest allowed.
	Authorizer isolation.Authorizer
	// Lift, when set, turns host lifts on (off by default).
	Lift *LiftOptions
	// Now is the clock (nil: time.Now): tests move it.
	Now func() time.Time
}

// pins is the keys a grant is checked by now: Keys', else Pins, less
// every key past its not_after (a hand pin expires as a list's does).
func (in *Integration) pins() trust.Pins {
	if in.o.Keys != nil {
		return in.o.Keys.Pins(in.o.Now())
	}
	return in.o.Pins.At(in.o.Now())
}

// Integration is trust wired for one LocalHost.
type Integration struct {
	t      trust.Trust
	o      Options
	ds     *isolation.Decisions
	lifter *Lifter
	// ref refreshes o.Keys (nil: no KeySource, or no Keys).
	ref *refresher

	mu sync.Mutex
	// denied is refinable's record: request id → box and caller.
	denied      map[string]string
	deniedOrder []string
}

// New is an Integration over t (any tier: an Authority's Host, a Dial).
func New(t trust.Trust, o Options) (*Integration, error) {
	if t == nil {
		return nil, errors.New("trustisolation: no Trust")
	}
	switch {
	case o.Keys != nil && len(o.Pins) > 0:
		return nil, errors.New("trustisolation: Options has both Pins and Keys: the ring's bootstrap pins are its Pins")
	case o.Keys == nil && len(o.Pins) == 0:
		return nil, errors.New("trustisolation: Options.Pins (or Keys) is trust's keys this host honours, with their scopes, and is required")
	case o.Keys == nil:
		if err := o.Pins.Validate(); err != nil {
			return nil, fmt.Errorf("trustisolation: Options.Pins: %w", err)
		}
	}
	if o.GrantExpiry < 0 {
		return nil, errors.New("trustisolation: Options.GrantExpiry is 0 (the default) or positive")
	}
	if o.GrantExpiry == 0 {
		o.GrantExpiry = DefaultGrantExpiry
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	in := &Integration{t: t, o: o}
	if o.Keys != nil {
		src := o.KeySource
		if src == nil {
			src, _ = t.(trust.KeySource)
		}
		if src != nil {
			every := o.KeyRefreshEvery
			if every == 0 {
				every = DefaultKeyRefreshEvery
			}
			in.ref = &refresher{src: src, ring: o.Keys, every: every, now: o.Now, on: o.OnKeyRefresh, tried: map[string]time.Time{}}
			// At start, once: a failure keeps the ring as it was (the
			// host starts on the pins it has) and is OnKeyRefresh's.
			in.ref.run(context.Background(), "")
		}
	}
	if o.Lift != nil {
		l, err := NewLifter(t, *o.Lift, o.Ctx, o.Now)
		if err != nil {
			return nil, err
		}
		in.lifter = l
	}
	return in, nil
}

// Apply wires the Integration onto cfg, before NewLocalHost:
//
//   - cfg.Secrets becomes a trust.Resolver for trust:// refs, per box, with
//     the resolver cfg had as its Fallback;
//   - cfg.Authorizer becomes this package's (the owner-loosen ops to
//     trust, every other call to Options.Authorizer, else the default
//     rule), and cfg.Decisions is set if it was nil (the Pending path);
//   - cfg.Policy.VerifyGrant checks grant layers by Pins;
//   - with Options.Lift, cfg.Policy.Remedy asks trust for a lift.
//
// It refuses a cfg that already has a VerifyGrant or a Remedy: two
// verifiers would mean the host trusts two keys without saying so.
func (in *Integration) Apply(cfg *isolation.LocalHostConfig) error {
	if cfg.Policy.VerifyGrant != nil {
		return errors.New("trustisolation: Apply: the config already has a HostPolicy.VerifyGrant")
	}
	if in.lifter != nil && cfg.Policy.Remedy != nil {
		return errors.New("trustisolation: Apply: the config already has a HostPolicy.Remedy")
	}
	if cfg.Authorizer != nil && in.o.Authorizer == nil {
		in.o.Authorizer = cfg.Authorizer
	}
	if cfg.Decisions == nil {
		cfg.Decisions = &isolation.Decisions{}
	}
	in.ds = cfg.Decisions
	cfg.Secrets = in.Resolver(cfg.Secrets)
	cfg.Authorizer = in.Authorize
	cfg.Policy.VerifyGrant = in.VerifyGrant
	if in.lifter != nil {
		cfg.Policy.Remedy = in.lifter.Remedy
	}
	return nil
}

// Resolver is the trust:// resolver Apply installs, with fallback for
// every other ref (nil: they are refused).
func (in *Integration) Resolver(fallback isolation.SecretResolver) *trust.Resolver {
	r := &trust.Resolver{Trust: in.t, Ctx: in.o.Ctx, BoxOf: isolation.BoxIDFrom, OnPending: in.o.OnPending}
	r.Ctx.Box, r.Ctx.For = "", ""
	if fallback != nil {
		r.Fallback = fallback
	}
	return r
}

// Lifter is the lifter (nil without Options.Lift).
func (in *Integration) Lifter() *Lifter { return in.lifter }

// askCtx is the Context of an ask for box, for who: the authenticated
// identity, as the host knows it.
func (in *Integration) askCtx(box string, who isolation.Identity) trust.Context {
	c := in.o.Ctx
	c.Box, c.For = box, who.ID
	return c
}

// maxRefinable bounds the denials kept for Resubmitting's check: the
// oldest is forgotten first, and refining it is then refused (ask anew).
const maxRefinable = 1024

// refinable records a denial with Resubmit as this box's and caller's, so
// a refinement (isolation.ResubmitOf: a caller's claim, over a link as
// well as in process) names a request of its own: trust checks only that
// the request is the host's, and every box's asks are the host's.
func (in *Integration) refinable(id, box, who string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.denied == nil {
		in.denied = map[string]string{}
	}
	if _, ok := in.denied[id]; !ok {
		in.deniedOrder = append(in.deniedOrder, id)
	}
	in.denied[id] = box + "\x00" + who
	for len(in.deniedOrder) > maxRefinable {
		delete(in.denied, in.deniedOrder[0])
		in.deniedOrder = in.deniedOrder[1:]
	}
}

// resubmitOf is the request ctx's call refines (isolation.Resubmitting),
// checked: a denial with Resubmit this Integration recorded for the same
// box and caller. Not kept across a restart: refining one denied before
// it is refused.
func (in *Integration) resubmitOf(ctx context.Context, box, who string) (string, error) {
	id := isolation.ResubmitOf(ctx)
	if id == "" {
		return "", nil
	}
	in.mu.Lock()
	owner, ok := in.denied[id]
	in.mu.Unlock()
	if !ok || owner != box+"\x00"+who {
		return "", fmt.Errorf("trustisolation: resubmit of %s: not a denial for refining of this box and caller (this host instance's): ask without Resubmitting", id)
	}
	return id, nil
}

// GrantDeniedError is a loosening trust refused: Resubmit says the person
// asked to refine it (Reason says how) and ask again, with
// isolation.Resubmitting(ctx, Request). It is an
// *isolation.ApprovalDeniedError (embedded, and what it unwraps to), whose
// Err is the *trust.Denied; that part crosses a host link typed, Asked
// stays in the process. The host's refusal wraps it beside
// isolation.ErrDenied.
type GrantDeniedError struct {
	isolation.ApprovalDeniedError
	// Asked is what was asked, as trust saw it.
	Asked []trust.Change
}

func (e *GrantDeniedError) Error() string {
	what := "denied"
	if e.Resubmit {
		what = "refine and resubmit (request " + e.Request + ")"
	}
	s := fmt.Sprintf("trustisolation: %s on box %s: %s", e.Op, e.Box, what)
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

// Unwrap is the embedded *isolation.ApprovalDeniedError (and through it
// the *trust.Denied).
func (e *GrantDeniedError) Unwrap() error { return &e.ApprovalDeniedError }
