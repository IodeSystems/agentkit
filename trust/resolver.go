package trust

// Resolver puts trust behind isolation's (and mcpmgr's) secret seam: it
// has isolation.SecretResolver's method set, so a host agent sets
// LocalHostConfig.Secrets = &trust.Resolver{...} and a box's
// SecretRef{Ref: "trust://GITHUB/token"} becomes a secret ask that waits
// for a person (or a standing policy). This package does not import
// isolation: the method set is the whole contract.
//
// isolation/trustisolation wires one onto a LocalHost (New, Apply), with
// the profile grant layer and host lifts beside it. Not built: the broker
// (use without the value entering the box, SecretRef.Broker).

import (
	"context"
	"fmt"
	"strings"
)

// ResolverScheme is the ref prefix a Resolver answers.
const ResolverScheme = "trust://"

// SecretResolver is isolation.SecretResolver's (and mcpmgr's) method set.
type SecretResolver interface {
	Resolve(ctx context.Context, ref string) (map[string]string, error)
}

// Resolver resolves trust://NAME[/KEY] refs through a Trust.
type Resolver struct {
	// Trust is any tier: an embedded Authority's Host, a Client.
	Trust Trust
	// Ctx is the context every ask carries (which box, for whom).
	Ctx Context
	// BoxOf, when set, names the box each Resolve asks for, from its ctx
	// (isolation.BoxIDFrom: isolation sets it where it resolves a box's
	// refs; this package does not import isolation). It overrides
	// Ctx.Box; an ask it names no box for ("") is refused. One Resolver
	// serves every box of a
	// host, and asks merge when they match, box included: without the
	// box from the ctx, box A's approved ask for GITHUB/token would be
	// box B's too.
	BoxOf func(context.Context) string
	// OnPending is told each ask that waits for a person.
	OnPending OnPending
	// Fallback resolves every other ref (nil: they are refused).
	Fallback SecretResolver
}

// Resolve asks for ref's secret; NAME is every value, NAME/KEY one.
func (r *Resolver) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	rest, ok := strings.CutPrefix(ref, ResolverScheme)
	if !ok {
		if r.Fallback != nil {
			return r.Fallback.Resolve(ctx, ref)
		}
		return nil, fmt.Errorf("%w: %q is not a %s ref", ErrInvalid, ref, ResolverScheme)
	}
	name, key, sub := strings.Cut(rest, "/")
	if !SecretNameRE.MatchString(name) || (sub && (key == "" || strings.Contains(key, "/"))) {
		return nil, fmt.Errorf("%w: %q: want %sNAME or %sNAME/KEY", ErrInvalid, ref, ResolverScheme, ResolverScheme)
	}
	c := r.Ctx
	if r.BoxOf != nil {
		box := r.BoxOf(ctx)
		if box == "" {
			// A resolve the embedder did not name a box for (a path that
			// forgot to): asked as Ctx.Box, it would merge with any other
			// unnamed ask for the ref, and one box's approval would serve
			// another's.
			return nil, fmt.Errorf("%w: %q: the ask names no box (BoxOf returned none)", ErrInvalid, ref)
		}
		c.Box = box
	}
	s, err := r.Trust.Secret(ctx, SecretAsk{Ref: rest, Ctx: c, OnPending: r.OnPending})
	if err != nil {
		return nil, err
	}
	return s.Values, nil
}
