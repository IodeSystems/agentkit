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
	// accepted, trust.Client.RefreshKeys or the host's own delivery): every
	// check uses Keys.Pins(Now()), so a list it accepts applies at once and
	// an expired key is dropped at use. One of Pins and Keys.
	Keys *trust.KeyRing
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

// pins is the keys a grant is checked by now: Keys', else Pins.
func (in *Integration) pins() trust.Pins {
	if in.o.Keys != nil {
		return in.o.Keys.Pins(in.o.Now())
	}
	return in.o.Pins
}

// Integration is trust wired for one LocalHost.
type Integration struct {
	t      trust.Trust
	o      Options
	ds     *isolation.Decisions
	lifter *Lifter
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

// resubmitKey carries the id of a denied grant request the caller refines.
type resubmitKey struct{}

// Resubmitting is ctx for an update that refines the grant request id (a
// *GrantDeniedError's Request, denied with Resubmit): the next ask names
// it as trust's resubmit_of, so the person sees what changed.
func Resubmitting(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, resubmitKey{}, id)
}

func resubmitOf(ctx context.Context) string {
	id, _ := ctx.Value(resubmitKey{}).(string)
	return id
}

// GrantDeniedError is a loosening trust refused: Resubmit says the person
// asked to refine it (Reason says how) and ask again, with
// Resubmitting(ctx, Request). It wraps the *trust.Denied, and the host's
// refusal wraps it beside isolation.ErrDenied.
type GrantDeniedError struct {
	Op       string
	Box      string
	Request  string
	Resubmit bool
	Reason   string
	// Asked is what was asked, as trust saw it.
	Asked []trust.Change
	Err   error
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

func (e *GrantDeniedError) Unwrap() error { return e.Err }
