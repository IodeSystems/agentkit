package isolation

// Remedies: a host that lacks something installable may fix itself, once,
// and try again (HostPolicy.Remedy, opt-in).
//
// Only the host's owner asks one by default: the remedy is gated as
// OpHostLift (Sideways for any other caller), so a caller the Authorizer
// does not let change the host never files a root lift.
//
// When Resolve or Acquire fails because no kind the call may use is
// available here (a *ProfileUnmetError naming kinds) or none delivers what
// it requires (an *UnmetError, also inside a ProfileUnmetError's guarantee
// dimension), and those kinds' probes list Missing tokens (hints.go's
// grammar: bin:bwrap, kernel:userns), the Remedy is asked with them, per
// kind. What it does is the host's (a trust lift runs the install rows of
// a static table as root: isolation/trustisolation). nil back means it
// fixed something: the probes are run again and the call is retried once,
// as it was made. A Remedy's error is returned joined to the original
// refusal, which stays errors.As-able.
//
// What is never sent: text. A Remedy gets tokens (from the probes, each a
// ValidMissing token) and the distro; the rows that fix them are looked up
// by the Remedy in a table it holds (InstallStepsFor, InstallStep.Key), so
// a command never travels from a probe, a box or a caller into a script.

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// RemedyAsk is what a Remedy is asked to fix.
type RemedyAsk struct {
	// Op is the call that failed: "resolve" or "acquire".
	Op string `json:"op"`
	// Who asked (IdentityFrom the call's ctx).
	Who Identity `json:"who"`
	// Distro is this host's.
	Distro Distro `json:"distro"`
	// Needs are the kinds the call could have used and the tokens each
	// one's probe lists as missing: well-formed tokens only (ValidMissing).
	Needs []KindMissing `json:"needs"`
	// Err is the refusal.
	Err error `json:"-"`
}

// KindMissing is one kind's missing tokens.
type KindMissing struct {
	Kind    Kind     `json:"kind"`
	Missing []string `json:"missing"`
}

// Key names an install row: "<kind>/<when>", plus "/<missing>" for a row
// that fixes one token ("bwrap/debian/bin:nft"). Unique in InstallSteps
// (TestInstallStepKeysAreUnique): a Remedy carries keys, never commands.
func (s InstallStep) Key() string {
	k := string(s.Kind) + "/" + s.When
	if s.Missing != "" {
		k += "/" + s.Missing
	}
	return k
}

// Matches reports whether the row is for distro d (its When).
func (s InstallStep) Matches(d Distro) bool { return s.matches(d) }

// InstallStepsFor is the rows of table that a hint for kind n.Kind on d
// would carry: the kind's, for d, either fixing no one token or fixing
// one n.Missing lists (hints.go's rule, the same rows a Hint shows).
func InstallStepsFor(table []InstallStep, d Distro, n KindMissing) []InstallStep {
	var out []InstallStep
	for _, s := range table {
		if s.Kind == n.Kind && s.matches(d) && (s.Missing == "" || slices.Contains(n.Missing, s.Missing)) {
			out = append(out, s)
		}
	}
	return out
}

// Resolve resolves spec here, and after a remedy (HostPolicy.Remedy) once
// more.
func (h *LocalHost) Resolve(ctx context.Context, spec Spec) (Resolution, error) {
	res, err := h.resolveOnce(ctx, spec)
	if err != nil && h.remedied(ctx, "resolve", &err) {
		res, err = h.resolveOnce(ctx, spec)
	}
	return res, err
}

// Acquire starts a box and returns its first handle; after a remedy
// (HostPolicy.Remedy), the Acquire is made once more.
func (h *LocalHost) Acquire(ctx context.Context, spec Spec) (Box, Resolution, error) {
	b, res, err := h.acquireOnce(ctx, spec)
	if err != nil && h.remedied(ctx, "acquire", &err) {
		b, res, err = h.acquireOnce(ctx, spec)
	}
	return b, res, err
}

// remedied asks the Remedy about *err and reports whether to retry: the
// Remedy said it fixed it, and the probes were run again. A Remedy's
// error is joined to *err.
func (h *LocalHost) remedied(ctx context.Context, op string, err *error) bool {
	rem := h.cfg.Policy.Remedy
	if rem == nil {
		return false
	}
	needs := h.remedyNeeds(*err)
	if len(needs) == 0 {
		return false
	}
	// A lift changes the host as root and asks a person: it is the host
	// owner's to ask for (OpHostLift, Sideways for anyone else), not any
	// caller's whose call happened to fail.
	who := IdentityFrom(ctx)
	var toks []string
	for _, n := range needs {
		toks = append(toks, n.Missing...)
	}
	if aerr := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpHostLift,
		Target: strings.Join(toks, " "), Sideways: !who.Owner}); aerr != nil {
		return false
	}
	if rerr := rem(ctx, RemedyAsk{Op: op, Who: who, Distro: hostDistro(), Needs: needs, Err: *err}); rerr != nil {
		*err = errors.Join(*err, rerr)
		return false
	}
	h.Reprobe()
	return true
}

// remedyNeeds is what err says is missing, per kind, nil when it is not a
// refusal a remedy could fix.
func (h *LocalHost) remedyNeeds(err error) []KindMissing {
	var out []KindMissing
	add := func(k Kind, toks []string) {
		var ok []string
		for _, t := range toks {
			if ValidMissing(t) && !slices.Contains(ok, t) {
				ok = append(ok, t)
			}
		}
		if len(ok) == 0 {
			return
		}
		slices.Sort(ok)
		if i := slices.IndexFunc(out, func(n KindMissing) bool { return n.Kind == k }); i >= 0 {
			for _, t := range ok {
				if !slices.Contains(out[i].Missing, t) {
					out[i].Missing = append(out[i].Missing, t)
				}
			}
			slices.Sort(out[i].Missing)
			return
		}
		out = append(out, KindMissing{Kind: k, Missing: ok})
	}
	var pe *ProfileUnmetError
	if errors.As(err, &pe) && pe.Dimension == DimKinds {
		// The tokens are the allowed kinds' probes', merged: give each
		// unavailable kind back the ones its own probe lists.
		for _, p := range h.probes() {
			if p.Available || !p.Implemented {
				continue
			}
			var mine []string
			for _, t := range p.Missing {
				if slices.Contains(pe.Missing, t) {
					mine = append(mine, t)
				}
			}
			add(p.Kind, mine)
		}
		return out
	}
	var ue *UnmetError
	if errors.As(err, &ue) {
		for _, hn := range ue.Hints {
			if !hn.Available {
				add(hn.Kind, hn.Missing)
			}
		}
	}
	return out
}
