package isolation

// What a LocalHost does with a Spec's profile (design §20).
//
// At Resolve and Acquire, after the host owner's Filter (which may set or
// change Spec.Profile: the Filter is the owner's) and before the pick:
//
//   - the profile is resolved with the host's layers for that profile
//     (HostPolicy.Profiles), the project files it trusts and its grant
//     verifier (profilelayer.go);
//   - every item the Spec's own fields ask for that the profile denies is
//     refused, unless the spec layer loosens it (Spec.Profile.Reason):
//     *ProfileRefusedError, wrapping ErrDenied, its records the refusals.
//     A missing required cap is one, naming the field
//     ("Spec.Limits.MemoryMax"): never an implied unlimited;
//   - the Spec the box starts with is rewritten, and recorded so: its
//     default Network, Syscalls composed from the profile's preset and
//     every layer, Policy.Require plus what the profile requires
//     (fs.hide-host-data, fs.git-ro, proc.syscalls, limits.cgroup), its
//     Accept, and for paranoid the kinds VM first;
//   - the pick sees only the kinds the profile allows. A profile this host
//     cannot meet fails with *ProfileUnmetError (ErrUnavailable), naming
//     the dimension and the install tokens of what is missing: never a
//     quiet downgrade to a kind, a filter or a guarantee the profile does
//     not allow.
//
// On a live box: an exec's own layers tighten only (ExecSpec.Profile);
// the box's secrets and the never-negotiable argv rule are checked at each
// exec; SetLimits keeps paranoid's tight bounds; a Release's apply drops
// .git entries and escaping symlinks, ApplyOptions.Git or not; and
// UpdateProfile changes the box's layers: box.profile is asked with each
// dimension's direction (profiledirection.go), tightening needs the box,
// loosening a dimension is its owner op (OpSyscallsLoosen, OpRaiseLimits,
// OpSecretsLoosen), and a dimension fixed at Acquire is refused. A grant
// that expires on a live box is dropped at its Expires when it came
// through UpdateProfile (a timer: grantExpired), and in any case at the
// box's next exec: its syscall loosening is undone (a tightening update)
// before that exec starts, and every other check re-resolves at its own
// time.

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ProfileUnmetError is a profile this host cannot meet: Dimension names
// which (kinds, syscalls, filesystem, limits), Item what in it, Missing the
// install tokens (hints.go's grammar: bin:limactl, kernel:userns) of what
// would meet it. It matches ErrUnavailable.
type ProfileUnmetError struct {
	Profile   ProfileStamp
	Dimension string
	Item      string
	Reason    string
	Missing   []string
	Err       error
}

func (e *ProfileUnmetError) Error() string {
	s := fmt.Sprintf("isolation: profile %s@%s cannot be met here: %s", e.Profile.Name, e.Profile.Revision, e.Dimension)
	if e.Item != "" {
		s += " " + e.Item
	}
	s += ": " + e.Reason
	if len(e.Missing) > 0 {
		s += " (missing " + strings.Join(e.Missing, ", ") + ")"
	}
	return s
}

func (e *ProfileUnmetError) Is(target error) bool { return target == ErrUnavailable }
func (e *ProfileUnmetError) Unwrap() error        { return e.Err }

// filterKinds marks every probe of a kind the profile denies unavailable,
// saying so: the resolver ranks only what the profile allows.
func (pa *profileApplied) filterKinds(probes []Probe) []Probe {
	out := slices.Clone(probes)
	for i, p := range out {
		if p.Available && !slices.Contains(pa.kinds, p.Kind) {
			out[i].Available = false
			out[i].Reason = fmt.Sprintf("profile %s denies kind %s", pa.st.stamp.Name, p.Kind)
		}
	}
	return out
}

// unmetKinds is the profile's kinds or syscalls dimension unmet: no
// allowed kind is available on this machine (raw), or none is for this
// box because of its filter (box). nil when one is.
func (pa *profileApplied) unmetKinds(raw, box []Probe) error {
	var allowed []Probe
	for _, p := range raw {
		if slices.Contains(pa.kinds, p.Kind) && (p.Kind != KindHost || slices.Contains(pa.spec.Policy.Providers, KindHost) || pa.spec.Kind == KindHost) {
			allowed = append(allowed, p)
		}
	}
	var missing, reasons []string
	anyRaw := false
	for _, p := range allowed {
		if p.Available {
			anyRaw = true
			continue
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s", p.Kind, cmpOr(p.Reason, "unavailable")))
		for _, m := range p.Missing {
			if !slices.Contains(missing, m) {
				missing = append(missing, m)
			}
		}
	}
	slices.Sort(missing)
	if !anyRaw {
		var ks []string
		for _, k := range pa.kinds {
			ks = append(ks, string(k))
		}
		return &ProfileUnmetError{Profile: pa.st.stamp, Dimension: DimKinds,
			Reason:  fmt.Sprintf("no kind it allows (%s) is available here: %s", strings.Join(ks, ", "), cmpOr(strings.Join(reasons, "; "), "none is registered")),
			Missing: missing, Err: ErrUnavailable}
	}
	byKind := map[Kind]Probe{}
	for _, p := range box {
		byKind[p.Kind] = p
	}
	var sysWhy []string
	for _, p := range allowed {
		if !p.Available {
			continue
		}
		bp := byKind[p.Kind]
		if bp.Available {
			return nil
		}
		if !strings.HasPrefix(bp.Reason, "Spec.Syscalls") {
			return nil // another rule (an image, a medium): the pick says it
		}
		sysWhy = append(sysWhy, fmt.Sprintf("%s: %s", p.Kind, bp.Reason))
	}
	if len(sysWhy) == 0 {
		return nil
	}
	return &ProfileUnmetError{Profile: pa.st.stamp, Dimension: DimSyscalls, Item: pa.spec.Syscalls.Preset,
		Reason: "every profiled box runs a filter (the non-native ABI block is never negotiable), and no allowed kind here takes one: " + strings.Join(sysWhy, "; "),
		Err:    ErrUnavailable}
}

// unmetErr is err, a pick's, as the profile's dimension when what is
// missing is a guarantee the profile required. A nil pa returns err.
func (pa *profileApplied) unmetErr(err error) error {
	if pa == nil || err == nil {
		return err
	}
	var ue *UnmetError
	if !errors.As(err, &ue) {
		return err
	}
	for _, g := range ue.Missing {
		dim, ok := pa.reqDim[g]
		if !ok {
			continue
		}
		var missing []string
		for _, h := range ue.Hints {
			for _, m := range h.Missing {
				if !slices.Contains(missing, m) {
					missing = append(missing, m)
				}
			}
		}
		slices.Sort(missing)
		reason := fmt.Sprintf("it requires %s, which no allowed kind here delivers", g)
		if ue.Closest != "" {
			reason = fmt.Sprintf("it requires %s, which %s does not deliver for this box", g, ue.Closest)
		}
		if pv := ue.Unaccepted[g]; pv != "" {
			reason += fmt.Sprintf(" (claimed %s, a provenance the profile does not accept)", pv)
		}
		return &ProfileUnmetError{Profile: pa.st.stamp, Dimension: dim, Item: string(g), Reason: reason, Missing: missing, Err: err}
	}
	return err
}

// profileOptions is this host's side of a resolution for a box, decided
// for ctx's call (HostPolicy.TrustProject is asked with it).
func (h *LocalHost) profileOptions(ctx context.Context, spec Spec, box string) ProfileOptions {
	pol := h.cfg.Policy
	o := ProfileOptions{TrustedProjects: pol.TrustedProjects, VerifyGrant: pol.VerifyGrant, Instance: h.instance, Box: box, Labels: spec.Labels,
		Mounts: pol.Mounts, ScratchMax: h.cfg.ScratchMax}
	if pol.TrustProject != nil {
		o.TrustProject = func(q ProjectTrustAsk) bool { return pol.TrustProject(ctx, q) }
		o.Root = projectRoot(spec.Tree)
	}
	if spec.Profile != nil {
		name, _, _ := strings.Cut(spec.Profile.Name, "@")
		o.Host = pol.Profiles[name]
	}
	if h.clk != nil {
		o.Now = h.clk.Now()
	}
	return o
}

// applySpecProfile is Resolve's and Acquire's profile step on spec (the
// box's record) and bound (what starts: named mounts as binds): nil, nil
// when spec names none, else both rewritten and the pick's rules. box is
// the id Acquire gives the box ("" for Resolve): the Spec's grant layers
// are judged with it, and one not honoured is refused here. Honouring it
// later, under the box's id at its first exec, would loosen a box past
// what Acquire judged (a grant for another instance's box-N, say).
func (h *LocalHost) applySpecProfile(ctx context.Context, spec, bound Spec, hr *hostRules, box string) (Spec, Spec, *profileApplied, error) {
	if spec.Profile == nil {
		if err := h.floor.check(nil, "the Spec"); err != nil {
			return Spec{}, Spec{}, nil, err
		}
		return spec, bound, nil, nil
	}
	pa, err := applyProfile(spec, h.profileOptions(ctx, spec, box))
	if err != nil {
		return Spec{}, Spec{}, nil, err
	}
	if err := pa.st.unhonouredGrants(); err != nil {
		return Spec{}, Spec{}, nil, err
	}
	// The values a fleet manager resolved for this Acquire are the box's
	// secrets too: judged here, on the member, as the Spec's own refs are.
	fenv, ffiles := resolvedSecretsFrom(ctx)
	pa.refused = append(pa.refused, pa.st.decideUses(resolvedSecretUses(fenv, ffiles), spec.Profile.Reason)...)
	if len(pa.refused) > 0 {
		return Spec{}, Spec{}, nil, &ProfileRefusedError{Profile: pa.st.stamp, Records: pa.st.finish(pa.refused)}
	}
	// The host's minimum, on the box as resolved: every layer and every
	// spec-layer loosening counted (profilefloor.go).
	if err := h.floor.check(pa, "the Spec"); err != nil {
		return Spec{}, Spec{}, nil, err
	}
	rw := pa.spec
	bound.Profile, bound.Network, bound.Syscalls, bound.Policy = rw.Profile, rw.Network, rw.Syscalls, rw.Policy
	hr.prof = pa
	return rw, bound, pa, nil
}

// profileOf is b's profile resolved now (grants judged now), nil when it
// has none.
func (b *localBox) profileOf(ctx context.Context) (*profileApplied, error) {
	b.mu.Lock()
	spec := b.spec
	if spec.Profile != nil {
		p := *spec.Profile
		p.Layers = slices.Clone(p.Layers)
		spec.Profile = &p
	}
	b.mu.Unlock()
	if spec.Profile == nil {
		return nil, nil
	}
	return applyProfile(spec, b.h.profileOptions(ctx, spec, b.id))
}

// profileInfo is BoxInfo.Profile.
func (b *localBox) profileInfo() *ProfileResolved {
	pa, err := b.profileOf(context.Background())
	if err != nil || pa == nil {
		return nil
	}
	return pa.resolved
}

// ExplainBox explains box's profile now: the same records as
// ExplainProfile, judged with this host's layers at this time, plus the
// asked items (a sys.denied event's call: {syscalls, bpf}).
func (h *LocalHost) ExplainBox(ctx context.Context, box string, asked ...ProfileAsk) (ProfileExplanation, error) {
	b := h.box(box)
	if b == nil {
		return ProfileExplanation{}, fmt.Errorf("isolation: box %s: %w", box, ErrNotFound)
	}
	if err := h.owns(ctx, b, "explain"); err != nil {
		return ProfileExplanation{}, err
	}
	pa, err := b.profileOf(ctx)
	if err != nil {
		return ProfileExplanation{}, err
	}
	if pa == nil {
		return ProfileExplanation{}, fmt.Errorf("isolation: box %s has no profile", box)
	}
	return pa.explain(asked), nil
}

// ---- per exec -------------------------------------------------------

// profileExec is the box's profile at one exec: an expired grant's
// syscall loosening undone first, the exec's own layers (tightening only:
// syscalls join ExecSpec.Syscalls, secrets are checked), its secrets
// against the box's secrets dimension, and no secret in its argv. Before
// the exec's SecretRefs are resolved: the values are checked after
// (profileArgv).
func (b *localBox) profileExec(ctx context.Context, spec *ExecSpec) (*profileApplied, error) {
	if err := b.expireSysApprovals(ctx); err != nil {
		return nil, err
	}
	pa, err := b.profileOf(ctx)
	if err != nil {
		return nil, err
	}
	if pa == nil {
		if len(spec.Profile) > 0 {
			return nil, fmt.Errorf("isolation: ExecSpec.Profile on box %s, which has no profile: %w", b.id, ErrDenied)
		}
		return nil, nil
	}
	if err := b.expireSyscallGrants(ctx, pa); err != nil {
		return nil, err
	}
	ex := pa
	if len(spec.Profile) > 0 {
		for _, l := range spec.Profile {
			for _, dim := range ProfileDimensions {
				if dim == DimSyscalls || dim == DimSecrets {
					continue
				}
				if !l.Override.items(dim).empty() || !l.Add.items(dim).empty() {
					return nil, fmt.Errorf("isolation: ExecSpec.Profile: %s is the box's, not an exec's (an exec tightens syscalls and secrets)", dim)
				}
			}
		}
		b.mu.Lock()
		ps := *b.spec.Profile
		b.mu.Unlock()
		st, err := resolveProfile(&ps, b.h.profileOptions(ctx, b.spec, b.id), spec.Profile)
		if err != nil {
			return nil, err
		}
		ex = &profileApplied{st: st}
		for _, l := range spec.Profile {
			for _, set := range []SyscallSet{l.Override.Syscalls, l.Add.Syscalls} {
				if !set.empty() {
					// The box checks each one mechanically against the box's
					// policy (tightenOnly), as every ExecSpec.Syscalls layer.
					lay := SyscallLayer{Reason: cmpOr(strings.TrimSpace(l.Reason), "exec profile layer"), Add: set}
					if rl := reclassifyOn(pa.st.sysR, lay); !rl.Override.empty() || !rl.Add.empty() {
						spec.Syscalls = append(spec.Syscalls, rl)
					}
				}
			}
		}
	}
	var refused []ProfileRecord
	check := func(item, field string) {
		if d := ex.st.items[DimSecrets][item]; d.Verdict == verdictDeny {
			refused = append(refused, ProfileRecord{Dimension: DimSecrets, Item: item, Verdict: "refused", Layer: d.Layer, Source: string(d.Source), Kind: d.Kind, Reason: d.Reason, Field: field})
		}
	}
	if len(spec.Secrets) > 0 {
		check(itemSecretEnv, "ExecSpec.Secrets")
	}
	if len(spec.SecretFiles) > 0 {
		check(itemSecretFile, "ExecSpec.SecretFiles")
	}
	for _, r := range spec.SecretRefs {
		if r.Env != "" {
			check(itemSecretEnv, "ExecSpec.SecretRefs["+r.Env+"]")
		}
		if r.File != "" {
			check(itemSecretFile, "ExecSpec.SecretRefs["+r.File+"]")
		}
	}
	if len(refused) > 0 {
		return nil, &ProfileRefusedError{Profile: pa.st.stamp, Records: ex.st.finish(refused)}
	}
	return pa, nil
}

// reclassifyOn is l with each entry in the part the policy r needs it in
// (Override where r decides it, Add where it is left to the default), so
// an exec's layer written against the profile applies on the box's
// composed policy.
func reclassifyOn(r *sysResolved, l SyscallLayer) SyscallLayer {
	out := SyscallLayer{Reason: l.Reason}
	for _, set := range []SyscallSet{l.Override, l.Add} {
		lists := []struct {
			names []string
			a     SyscallAction
			pick  func(*SyscallSet) *[]string
		}{
			{set.Allow, SysAllow, func(s *SyscallSet) *[]string { return &s.Allow }},
			{set.Deny, SysDeny, func(s *SyscallSet) *[]string { return &s.Deny }},
			{set.ENOSYS, SysENOSYS, func(s *SyscallSet) *[]string { return &s.ENOSYS }},
		}
		for _, ls := range lists {
			for _, n := range ls.names {
				dst := &out.Add
				cur, _, explicit := r.decisionOf(n)
				if cur == verdictOf(ls.a, set.Errno) {
					continue // a pin the box already holds
				}
				if explicit {
					dst = &out.Override
				}
				*ls.pick(dst) = append(*ls.pick(dst), n)
				if len(set.Deny) > 0 {
					dst.Errno = set.Errno
				}
			}
		}
		for _, ru := range set.Rules {
			b := r.names[ru.Name]
			if b != nil && slices.ContainsFunc(b.rules, func(x sysRuleR) bool { return x.Arg == ru.Arg && x.MaskSet == ru.MaskSet }) {
				out.Override.Rules = append(out.Override.Rules, ru)
			} else {
				out.Add.Rules = append(out.Add.Rules, ru)
			}
		}
	}
	for _, s := range []*SyscallSet{&out.Override, &out.Add} {
		if len(s.Deny) == 0 {
			s.Errno = 0
		}
	}
	return out
}

// minArgvSecret is the shortest secret value the argv rule looks for: a
// shorter one matches ordinary words, and the masker skips it too.
const minArgvSecret = 6

// profileArgv refuses an exec whose argv holds one of its secrets'
// values: never allowed, in every profile.
func profileArgv(pa *profileApplied, spec ExecSpec) error {
	if pa == nil {
		return nil
	}
	var vals []string
	for _, kv := range spec.Secrets {
		if _, v, ok := strings.Cut(kv, "="); ok {
			vals = append(vals, v)
		}
	}
	for _, v := range spec.SecretFiles {
		vals = append(vals, strings.TrimSpace(v))
	}
	for i, a := range spec.Argv {
		for _, v := range vals {
			if len(v) >= minArgvSecret && strings.Contains(a, v) {
				r := ProfileRecord{Dimension: DimSecrets, Item: "argv", Verdict: "never", Layer: "never-negotiable", Source: "never",
					Reason: neverItems[DimSecrets]["argv"], Field: fmt.Sprintf("ExecSpec.Argv[%d]", i)}
				return &ProfileRefusedError{Profile: pa.st.stamp, Records: pa.st.finish([]ProfileRecord{r})}
			}
		}
	}
	return nil
}

// expireSyscallGrants undoes, on the box's filter, what a grant that has
// expired since it was applied loosened: every call the box's current
// filter allows that the profile resolved now denies is denied again by
// a tightening update, before the exec it precedes starts.
func (b *localBox) expireSyscallGrants(ctx context.Context, pa *profileApplied) error {
	// The read, the delta and the update under the box's one syscall lock
	// (UpdateSyscalls): a delta from a policy another update replaced
	// meanwhile is a delta from the wrong policy.
	b.sysMu.Lock()
	defer b.sysMu.Unlock()
	return b.expireSyscallGrantsLocked(ctx, pa)
}

// expireSyscallGrantsLocked is expireSyscallGrants with b.sysMu held.
func (b *localBox) expireSyscallGrantsLocked(ctx context.Context, pa *profileApplied) error {
	hs := b.sys.Load()
	if hs == nil {
		return nil
	}
	hs.mu.Lock()
	cur := hs.policy
	hs.mu.Unlock()
	want, err := runsSyscalls(pa)
	if err != nil {
		return err
	}
	delta, err := syscallDelta(cur, want, true)
	if err != nil || delta.empty() {
		return err
	}
	for i := range delta.Layers {
		delta.Layers[i].Reason = "a grant expired: " + delta.Layers[i].Reason
	}
	return b.h.updateSyscallsLocked(WithIdentity(ctx, Identity{ID: b.owner, Owner: true}), b, delta)
}

// runsSyscalls is the filter a box with pa's spec runs: the composed one
// as effectiveSyscalls makes it (GPUProfiling's perf_event_open layer
// included), so a delta against the box's live policy never undoes what
// the host itself added.
func runsSyscalls(pa *profileApplied) (*sysResolved, error) {
	ep, err := effectiveSyscalls(pa.spec.Syscalls, pa.spec)
	if err != nil {
		return nil, err
	}
	r, _, err := ep.resolve()
	return r, err
}

// syscallDelta is the update that takes cur to want's decisions by name:
// every call whose base verdict differs, grouped by verdict (each group
// one layer, its entries placed as cur needs them), want's rules cur
// lacks or decides otherwise, and want's mode where cur's differs.
// tightenOnly keeps only the calls (and argument rules) cur allows and
// want denies, and the mode only from observe back to enforce.
func syscallDelta(cur SyscallPolicy, want *sysResolved, tightenOnly bool) (SyscallUpdate, error) {
	cr, _, err := cur.resolve()
	if err != nil {
		return SyscallUpdate{}, err
	}
	names := map[string]bool{}
	for _, tab := range []map[string]uint32{sysTabX8664, sysTabAArch64} {
		for n := range tab {
			names[n] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	groups := map[sysVerdict]*SyscallLayer{}
	var order []sysVerdict
	for _, n := range sorted {
		have, _, explicit := cr.decisionOf(n)
		got, _, _ := want.decisionOf(n)
		if have == got || (tightenOnly && (have.denies() || !got.denies())) {
			continue
		}
		l := groups[got]
		if l == nil {
			l = &SyscallLayer{Reason: "profile update to " + got.String()}
			groups[got] = l
			order = append(order, got)
		}
		dst := &l.Add
		if explicit {
			dst = &l.Override
		}
		switch got.Action {
		case SysAllow:
			dst.Allow = append(dst.Allow, n)
		case SysENOSYS:
			dst.ENOSYS = append(dst.ENOSYS, n)
		default:
			dst.Deny, dst.Errno = append(dst.Deny, n), got.Errno
		}
	}
	var out []SyscallLayer
	for _, v := range order {
		out = append(out, *groups[v])
	}
	// Argument rules, by (call, arg, mask): want's rule cur lacks is an
	// Add; one cur has with another verdict (an action or errno) an
	// Override; one cur has that want lacks is set to want's base for the
	// call only when that tightens (a grant's allow rule, expired), never
	// to loosen what the profile does not decide. tightenOnly keeps the
	// changes from an allow to a deny.
	var rules SyscallLayer
	rules.Reason = "profile update: argument rules"
	key := func(x sysRuleR) func(sysRuleR) bool {
		return func(y sysRuleR) bool { return x.Arg == y.Arg && x.MaskSet == y.MaskSet }
	}
	for _, n := range sorted {
		wb, cb := want.names[n], cr.names[n]
		if wb == nil && cb == nil {
			continue
		}
		curBase, _, _ := cr.decisionOf(n)
		wantBase, _, _ := want.decisionOf(n)
		if wb != nil {
			for _, ru := range wb.rules {
				now := verdictOf(ru.Action, ru.Errno)
				was, has := curBase, false
				if cb != nil {
					if i := slices.IndexFunc(cb.rules, key(ru)); i >= 0 {
						was, has = verdictOf(cb.rules[i].Action, cb.rules[i].Errno), true
					}
				}
				if was == now || (tightenOnly && (was.denies() || !now.denies())) {
					continue
				}
				if has {
					rules.Override.Rules = append(rules.Override.Rules, ru.SyscallRule)
				} else {
					rules.Add.Rules = append(rules.Add.Rules, ru.SyscallRule)
				}
			}
		}
		if cb != nil {
			for _, ru := range cb.rules {
				if wb != nil && slices.ContainsFunc(wb.rules, key(ru)) {
					continue
				}
				if verdictOf(ru.Action, ru.Errno).denies() || !wantBase.denies() {
					continue
				}
				x := ru.SyscallRule
				x.Action, x.Errno, x.Reason = wantBase.Action, 0, "the profile no longer allows it"
				if wantBase.Action == SysDeny {
					x.Errno = wantBase.Errno
				}
				rules.Override.Rules = append(rules.Override.Rules, x)
			}
		}
	}
	if !rules.Override.empty() || !rules.Add.empty() {
		for _, rs := range []*[]SyscallRule{&rules.Override.Rules, &rules.Add.Rules} {
			slices.SortFunc(*rs, func(a, b SyscallRule) int {
				return strings.Compare(a.Name+fmt.Sprint(a.Arg, a.MaskSet), b.Name+fmt.Sprint(b.Arg, b.MaskSet))
			})
		}
		out = append(out, rules)
	}
	u := SyscallUpdate{Layers: out}
	if have, w := cur.mode(), want.policy.mode(); have != w && (!tightenOnly || w == SysEnforce) {
		u.Mode = w
	}
	return u, nil
}

// ---- limits ---------------------------------------------------------

// profileLimits refuses limits l a box's profile does not take: above its
// tight bounds when it denies over-tight (paranoid). A SetLimits never
// unsets a field, so the required caps stay set.
func (b *localBox) profileLimits(ctx context.Context, l Limits) error {
	pa, err := b.profileOf(ctx)
	if err != nil || pa == nil {
		return err
	}
	t := pa.st.def.Tight
	if d := pa.st.items[DimLimits][itemLimOverTight]; d.Verdict == verdictDeny &&
		((t.MemoryMax > 0 && l.MemoryMax > t.MemoryMax) || (t.Pids > 0 && l.Pids > t.Pids)) {
		r := ProfileRecord{Dimension: DimLimits, Item: itemLimOverTight, Verdict: "refused", Layer: d.Layer, Source: string(d.Source), Kind: d.Kind, Reason: d.Reason, Field: "SetLimits"}
		return &ProfileRefusedError{Profile: pa.st.stamp, Records: pa.st.finish([]ProfileRecord{r})}
	}
	return nil
}

// ---- release: the never-negotiable apply rules ----------------------

// profileApply wraps apply for a profiled box: the changes' tar is read
// from spool, its .git entries, escaping symlinks and .git deletions are
// dropped (ApplyChangesWith's rules, Git off, whatever the engine's
// ApplyOptions say), and the rest goes to apply. Each drop is appended to
// refused (with its tree, for CleanupReport.Refused).
//
// The drops also ride WITH the changes: the reader apply gets carries
// them (RefusedOf), so an engine's ApplyChangesWith reports them as its
// own refusals, to its OnRefused or as a *RefusedChangesError. Dropped
// silently, a profiled box's refusals were an event on the host only: an
// engine whose Apply was ApplyChangesWith with OnRefused was told nothing,
// in-process or over a link (dun).
func profileApply(apply func(TreeRef, io.Reader, []string) error, spool string, refused *[]RefusedChange) func(TreeRef, io.Reader, []string) error {
	return func(where TreeRef, in io.Reader, deleted []string) error {
		var mine []RefusedChange
		drop := func(path, why string) {
			mine = append(mine, RefusedChange{Path: path, Why: why})
			w := where
			*refused = append(*refused, RefusedChange{Path: path, Why: why, Where: &w})
		}
		// Two passes over a spool: the first learns the changeset's links
		// (a link's target is judged against the others it could compose
		// with), the second writes what is kept.
		all, err := os.CreateTemp(spool, ".profile-changes-in-*.tar")
		if err != nil {
			return err
		}
		defer os.Remove(all.Name())
		defer all.Close()
		if _, err := io.Copy(all, in); err != nil {
			return err
		}
		links := map[string]bool{}
		if _, err := all.Seek(0, io.SeekStart); err != nil {
			return err
		}
		tr := tar.NewReader(all)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if h.Typeflag == tar.TypeSymlink {
				links[entryRel(h.Name)] = true
			}
		}
		if _, err := all.Seek(0, io.SeekStart); err != nil {
			return err
		}
		f, err := os.CreateTemp(spool, ".profile-changes-*.tar")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		defer f.Close()
		tr, tw := tar.NewReader(all), tar.NewWriter(f)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if why := applyNeverIn(h, links); why != "" {
				drop(h.Name, why)
				continue
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		var keep []string
		for _, d := range deleted {
			if gitComponent(filepath.Clean(d)) {
				drop(d, "a deletion in a .git: never allowed under a profile")
				continue
			}
			keep = append(keep, d)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return apply(where, withRefused(f, mine), keep)
	}
}

// applyNever is why tar entry h is never applied from a profiled box, ""
// when it may be: applyNeverIn with no changeset to judge it against.
func applyNever(h *tar.Header) string { return applyNeverIn(h, nil) }

// entryRel is a tar entry's name as a tree-relative path.
func entryRel(name string) string {
	return filepath.Clean(strings.TrimPrefix(filepath.FromSlash(name), "./"))
}

// applyNeverIn is why tar entry h is never applied from a profiled box,
// "" when it may be. links are the changeset's symlinks (entryRel). There
// is no tree here (the engine's ApplyChangesWith walks the written tree
// itself), so a link is judged on its text, conservatively:
//
//   - an absolute entry name, or one that climbs out, is refused (an
//     engine that strips the leading slash would write "/a/l" as a/l, past
//     a check that judged it at /a);
//   - a link target's ".." may only lead it: "../../x" climbs lexically
//     from the link's own directory, "a/../x" climbs out of wherever a
//     resolves to, which is not what the text says (s -> "." makes
//     "../s/../x" climb past the tree);
//   - a symlink that climbs, below a directory that is itself a link of
//     this changeset, is refused: the climb starts where that link points,
//     not where its name is (d -> "." and d/e/l -> "../../x").
//
// A downward path through the changeset's other links composes safely:
// each of them is judged here the same way, so each stays in the tree.
func applyNeverIn(h *tar.Header, links map[string]bool) string {
	if filepath.IsAbs(filepath.FromSlash(h.Name)) {
		return "an entry with an absolute name (" + h.Name + "): never allowed under a profile"
	}
	rel := entryRel(h.Name)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "an entry outside the tree (" + h.Name + "): never allowed under a profile"
	}
	if gitComponent(rel) {
		return "an entry in a .git: never allowed under a profile"
	}
	if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
		t := h.Linkname
		if filepath.IsAbs(t) {
			return "a link to an absolute path (" + t + "): never allowed under a profile"
		}
		parts := strings.Split(filepath.ToSlash(t), "/")
		lead := 0
		for lead < len(parts) && (parts[lead] == ".." || parts[lead] == "." || parts[lead] == "") {
			if parts[lead] == ".." {
				lead++
				continue
			}
			parts = append(parts[:lead], parts[lead+1:]...)
		}
		if slices.Contains(parts[lead:], "..") {
			return "a link whose target climbs after a name (" + t + "): never allowed under a profile"
		}
		to := filepath.Join(filepath.Dir(rel), t)
		if h.Typeflag == tar.TypeLink {
			to = filepath.Clean(t)
		}
		if to == ".." || strings.HasPrefix(to, "../") {
			return "a link out of the tree (" + t + "): never allowed under a profile"
		}
		if gitComponent(to) {
			return "a link into a .git (" + t + "): never allowed under a profile"
		}
		if h.Typeflag == tar.TypeSymlink && lead > 0 {
			for d := filepath.Dir(rel); d != "." && d != string(filepath.Separator); d = filepath.Dir(d) {
				if links[d] {
					return "a link that climbs (" + t + ") below " + d + ", a link of the same changes: never allowed under a profile"
				}
			}
		}
	}
	return ""
}

// ---- live updates ---------------------------------------------------

// ProfileUpdate is a live box's profile change: layers appended to its
// profile (user, project or grant: the Spec's sources).
type ProfileUpdate struct {
	Layers []ProfileLayer `json:"layers"`
}

// fixedDims are the dimensions a running box cannot change.
var fixedDims = []string{DimKinds, DimNetwork, DimFilesystem, DimCaches, DimAccept, DimGPUs}

// UpdateProfile appends layers to a live box's profile. The change is
// judged per dimension against the box's profile now (profiledirection.go):
// the caller is asked "box.profile" with each dimension's direction in
// TargetLabels (profile.<dim> = tighten | loosen | same, profile.<dim>.<item>
// per changed item), AFTER the new resolution is known, so a host Policy
// can allow it to a session only when nothing loosens. A caller sideways
// to the box is asked box.sideways first, before anything is resolved, as
// before. Then, whoever allowed that: a change to a dimension fixed at
// Acquire is refused, naming it; a loosening of syscalls is
// OpSyscallsLoosen (applied to the box's filter through the syscall update
// path, which measures it; asked from the profile's change too, so a call
// the filter already allows is asked), of limits OpRaiseLimits, of secrets
// OpSecretsLoosen: the host owner's own call passes, anyone else is
// Sideways to the Authorizer (a trust grant answers there), each op asked
// with the update (Access.Profile) and the direction labels. An Allow may
// answer with other layers (Decision.Layers: a narrowed approval, a grant
// layer): they are judged again and taken in place of the asked ones only
// when they loosen nothing the asked update did not and every grant among
// them is honoured. A tightening needs the box. The box's record
// (Spec.Profile, BoxInfo) is the new layers; a "box.profile" event carries
// its stamp and the direction labels. A grant layer among them arms its
// expiry (grantExpired): at its Expires the box's filter is tightened
// again then and there, not at its next exec.
func (h *LocalHost) UpdateProfile(ctx context.Context, box string, u ProfileUpdate) error {
	b := h.box(box)
	if b == nil {
		return fmt.Errorf("isolation: box %s: %w", box, ErrNotFound)
	}
	who := IdentityFrom(ctx)
	// The gate is asked once the direction is known. A caller sideways to
	// the box (or any caller with no Authorizer, which owns decides alone)
	// is decided now, before any resolution runs on its behalf.
	late := h.cfg.Authorizer != nil && (who.Owner || b.owner == "" || who.ID == b.owner)
	if !late {
		if err := h.owns(ctx, b, "profile"); err != nil {
			return err
		}
	}
	b.mu.Lock()
	boxLabels := b.spec.Labels
	b.mu.Unlock()
	gate := func(labels map[string]string) error {
		if !late {
			return nil
		}
		return authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: "box.profile", Box: b.id,
			Target: "profile", Owner: b.owner, TargetLabels: labels, TargetGuarantees: b.pv.Guarantees, TargetProvided: b.provided()})
	}
	// fail is an error found before the direction is, other than a
	// malformed update (below): the gate is asked first (with the box's
	// labels, no direction), so a caller it refuses learns nothing of the
	// box's state from the resolution.
	fail := func(err error) error {
		if gerr := gate(profileDelta(nil).labels(boxLabels)); gerr != nil {
			return gerr
		}
		return err
	}
	// An update that is malformed in itself is refused as it is, the gate
	// not asked: asked now it would see no direction labels, and a Policy
	// that refuses on that (dun: "no direction labels") would hide the
	// reason. The caller here is not sideways (that was decided above), so
	// the box's profile the error is measured against is its own to read.
	if len(u.Layers) == 0 {
		return errors.New("isolation: a profile update needs layers")
	}
	// The box's syscall lock (UpdateSyscalls, secreview-3 M5) from the read
	// of the profile to the store of the new one: two profile updates, or
	// one and a syscall update, that read the same state would each store
	// theirs on it and drop the other's; and a handover (which holds it)
	// carries the box's filter and its profile as one state. An approver's
	// Pending waits under it too: a second update of the same box waits
	// for the first's answer, never judges against a state about to change.
	b.sysMu.Lock()
	defer b.sysMu.Unlock()
	old, err := b.profileOf(ctx)
	if err != nil {
		return fail(err)
	}
	if old == nil {
		return fail(fmt.Errorf("isolation: box %s has no profile: a profile is chosen at Acquire", box))
	}
	j, err := h.judgeProfileUpdate(ctx, b, old, u.Layers)
	if err != nil {
		// A layer refused for what it says (the wrong part, an allow that
		// changes nothing, an unknown item, a loosening with no reason):
		// the update's own error, the gate not asked, as above.
		if le := (*profileLayerError)(nil); errors.As(err, &le) {
			return fmt.Errorf("isolation: box %s: %w", box, err)
		}
		return fail(err)
	}
	labels := j.changes.labels(boxLabels)
	if err := gate(labels); err != nil {
		return err
	}
	if j.bad != nil {
		return j.bad
	}
	applied := u.Layers
	if !who.Owner {
		// Every op the update loosens is asked, each with the update as it
		// stands: an approver's answer (Decision.Layers) replaces it, and
		// the ops that answer still loosens and were not asked yet are
		// asked next, of the answer. An answer to one op is never the
		// others' approval (a Policy that answers raise-limits by rule
		// would otherwise have let the syscalls loosening through unasked).
		done := map[string]bool{}
		for {
			i := slices.IndexFunc(j.ops, func(op string) bool { return !done[op] })
			if i < 0 {
				break
			}
			op := j.ops[i]
			done[op] = true
			asked := ProfileUpdate{Layers: applied}
			dec, err := authorizeDecision(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: op,
				Box: b.id, Target: b.id, Owner: b.owner, Sideways: true, TargetLabels: labels, TargetProvided: b.provided(), Profile: &asked})
			if err != nil {
				return err
			}
			if dec.Layers == nil {
				continue
			}
			// The approver's answer to the whole update: judged again, and
			// taken only if it is no wider than what it answered.
			nj, err := h.judgeProfileUpdate(ctx, b, old, dec.Layers)
			if err == nil {
				err = nj.bad
			}
			if err != nil {
				return fmt.Errorf("isolation: box %s: the approver's answer to %s: %w", box, op, err)
			}
			if err := approvedWithin(j.nw, nj.nw, dec.Layers); err != nil {
				return fmt.Errorf("isolation: box %s: the approver's answer to %s: %w: %w", box, op, err, ErrDenied)
			}
			j, applied = nj, dec.Layers
			labels = j.changes.labels(boxLabels)
		}
	}
	if !j.delta.empty() {
		// The syscall path measures the new filter and undoes it on a
		// failure; its op (OpSyscallsLoosen) was asked above, with the
		// update, so it is not asked again there.
		if err := h.updateSyscallsLocked(withProfileAuthorized(ctx), b, j.delta); err != nil {
			return err
		}
	}
	op := "box.profile"
	if len(j.ops) > 0 {
		op = j.ops[len(j.ops)-1]
	}
	b.mu.Lock()
	b.spec.Profile = j.nw.spec.Profile
	b.spec.Syscalls = j.nw.spec.Syscalls
	b.mu.Unlock()
	for _, l := range applied {
		if l.Source == SourceGrant && l.Grant != nil {
			b.armGrantExpiry(l.Grant.Expires)
		}
	}
	st := j.nw.st.stamp
	h.event(Event{Kind: "box.profile", Access: &Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: op, Box: b.id, Target: j.nw.resolved.Effective,
		TargetLabels: labels}, Profile: &st})
	return nil
}

// profileJudged is a profile update judged on a box: the profile it
// makes, its direction per dimension, the filter delta it needs, the
// owner ops it loosens (in the order they are asked: limits, secrets,
// syscalls), and why it is refused (bad: a fixed dimension changed, or a
// Spec field it no longer allows), decided after the direction is asked.
type profileJudged struct {
	nw      *profileApplied
	changes profileDelta
	delta   SyscallUpdate
	ops     []string
	bad     error
}

// judgeProfileUpdate is layers appended to b's profile, judged against old
// (b's profile now), with b.sysMu held. Its error is a resolution that
// fails (the direction is not known); a refusal once it is known is bad.
func (h *LocalHost) judgeProfileUpdate(ctx context.Context, b *localBox, old *profileApplied, layers []ProfileLayer) (profileJudged, error) {
	b.mu.Lock()
	next := b.spec
	np := *b.spec.Profile
	np.Layers = append(slices.Clone(np.Layers), layers...)
	next.Profile = &np
	b.mu.Unlock()
	nw, err := applyProfile(next, h.profileOptions(ctx, next, b.id))
	if err != nil {
		return profileJudged{}, err
	}
	if nw.st.stamp != old.st.stamp {
		// Layers only: the profile's name and revision are the Acquire's.
		return profileJudged{}, fmt.Errorf("isolation: box %s: an update changes layers only, never the profile (%s, not %s)", b.id, old.st.stamp, nw.st.stamp)
	}
	j := profileJudged{nw: nw, changes: profileChanges(old, nw)}
	layerLoosens(j.changes, old, layers)
	for _, dim := range fixedDims {
		for _, it := range nw.st.def.items(dim) {
			if j.bad == nil && j.changes[dim][it] != "" {
				j.bad = fmt.Errorf("isolation: box %s: the update changes %s %s, and a running box's %s is fixed at Acquire: acquire a new box: %w", b.id, dim, it, dim, ErrNotImplemented)
			}
		}
	}
	if j.bad == nil && len(nw.refused) > 0 {
		j.bad = &ProfileRefusedError{Profile: nw.st.stamp, Records: nw.st.finish(nw.refused)}
	}
	// The host's minimum binds the update as it binds the Acquire, on the
	// whole new resolution: the asked layers here, an approver's answer
	// when UpdateProfile judges that (its bad is returned the same way).
	// Who asked or approved does not matter (profilefloor.go).
	if j.bad == nil {
		if err := h.floor.check(nw, "box "+b.id+": UpdateProfile"); err != nil {
			j.bad = err
		}
	}
	for _, dim := range []string{DimLimits, DimSecrets} {
		if j.changes.loosens(dim) {
			j.ops = append(j.ops, liveOps[dim])
		}
	}
	// The syscalls loosening is the profile's change OR the filter's: one
	// the box's filter already allows is still asked (the record is what a
	// successor and every later resolution start from), and so is a filter
	// change that loosens what the profile did not (the update reconciles
	// the filter to the profile by name).
	sysLoosens := j.changes.loosens(DimSyscalls)
	if hs := b.sys.Load(); hs != nil {
		hs.mu.Lock()
		cur := hs.policy
		hs.mu.Unlock()
		want, err := runsSyscalls(nw)
		if err != nil {
			return profileJudged{}, err
		}
		if j.delta, err = syscallDelta(cur, want, false); err != nil {
			return profileJudged{}, err
		}
		if !j.delta.empty() {
			_, loosens, err := j.delta.apply(&cur)
			if err != nil {
				return profileJudged{}, err
			}
			sysLoosens = sysLoosens || loosens
		}
	}
	if sysLoosens {
		j.ops = append(j.ops, OpSyscallsLoosen)
	}
	return j, nil
}

// approvedWithin refuses an approver's answer (got, from the layers
// answer) that is wider than the update it answers (asked): an item of a
// dimension it loosens past asked (itemDirection), a system call or an
// argument rule its filter allows where asked's denies (syscallChanges:
// a rule override counts, not only a call by name), or a grant layer
// among answer that the host does not honour (its loosening would be
// silently ignored, and the approval would be applied as something it is
// not).
func approvedWithin(asked, got *profileApplied, answer []ProfileLayer) error {
	for _, dim := range ProfileDimensions {
		if dim == DimSyscalls {
			continue
		}
		for _, it := range asked.st.def.items(dim) {
			if itemDirection(dim, it, asked.st.items[dim][it].Verdict, got.st.items[dim][it].Verdict) == dirLoosen {
				return fmt.Errorf("it allows %s %s, which the update did not ask", dim, it)
			}
		}
	}
	wa, err := runsSyscalls(asked)
	if err != nil {
		return err
	}
	wg, err := runsSyscalls(got)
	if err != nil {
		return err
	}
	var wider []string
	for n, dir := range syscallChanges(wa, wg) {
		if dir == dirLoosen {
			wider = append(wider, n)
		}
	}
	if len(wider) > 0 {
		slices.Sort(wider)
		return fmt.Errorf("it allows the system call %s, which the update did not ask (by name or by an argument rule on it)", wider[0])
	}
	for _, l := range answer {
		if l.Source != SourceGrant {
			continue
		}
		hash := l.Hash()
		for _, r := range got.st.layers {
			if r.l.Source == SourceGrant && r.l.Hash() == hash && r.invalid != "" {
				return fmt.Errorf("its grant layer is not honoured here: %s", r.invalid)
			}
		}
	}
	return nil
}

// grantExpirySlack is how long after a grant's Expires its timer fires:
// the profile judges a grant expired once now is not before Expires, and
// a timer that fired a hair early would find it still valid.
const grantExpirySlack = 10 * time.Millisecond

// armGrantExpiry runs grantExpired at at (the host's clock).
func (b *localBox) armGrantExpiry(at time.Time) {
	d := at.Sub(b.h.clk.Now()) + grantExpirySlack
	if d < 0 {
		d = 0
	}
	b.afterFunc(d, func() { b.grantExpired(at) })
}

// grantExpired is a grant's expiry on a live box, at its time rather than
// at the box's next exec: under the box's syscall lock (the one every
// update and a handover hold), the profile is resolved NOW and every call
// the box's filter allows that it denies is denied again, as the box's
// owner, exactly as an exec's expireSyscallGrants does. Reading the
// profile inside the lock is what makes it race-safe: an update that
// lands a new grant either finished before (and is in what is read) or
// waits for this. A released box is left alone (its release stopped the
// timer, boxtimers.go; one already running finds the box gone). Limits a grant let a SetLimits raise
// past the profile's tight bounds are lowered back to them, as the owner
// (expireLimitGrants): a SetLimits never unsets a field, so the bounds
// are the only limits a live grant can have raised. Secrets need no
// action: they are checked at each exec against the profile as it is
// then. A "box.grant-expired" event says what was undone (Denied: why it
// could not be).
func (b *localBox) grantExpired(at time.Time) {
	h := b.h
	if h.box(b.id) != b {
		return
	}
	if h.clk.Now().Before(at) {
		b.armGrantExpiry(at) // the wall clock is behind the timer's
		return
	}
	ctx := context.Background()
	b.sysMu.Lock()
	defer b.sysMu.Unlock()
	if h.box(b.id) != b {
		return
	}
	pa, err := b.profileOf(ctx)
	if err != nil || pa == nil {
		return
	}
	ev := Event{Kind: "box.grant-expired", Access: &Access{Who: Identity{ID: b.owner, Owner: true}, Op: "box.profile", Box: b.id, Target: pa.resolved.Effective}, Profile: &pa.st.stamp}
	if err := b.expireSyscallGrantsLocked(ctx, pa); err != nil {
		ev.Denied = err.Error()
	}
	if err := b.expireLimitGrants(ctx, pa); err != nil {
		ev.Denied = strings.TrimPrefix(ev.Denied+"; "+err.Error(), "; ")
	}
	h.event(ev)
}

// lowerToProfile is cur lowered to what pa's limits dimension takes (its
// tight bounds, when it denies over-tight), and whether that changes it.
func lowerToProfile(pa *profileApplied, cur Limits) (Limits, bool) {
	t := pa.st.def.Tight
	if pa.st.items[DimLimits][itemLimOverTight].Verdict != verdictDeny {
		return cur, false
	}
	low, changed := cur, false
	if t.MemoryMax > 0 && low.MemoryMax > t.MemoryMax {
		low.MemoryMax, changed = t.MemoryMax, true
		if low.MemoryHigh > low.MemoryMax {
			low.MemoryHigh = low.MemoryMax
		}
	}
	if t.Pids > 0 && low.Pids > t.Pids {
		low.Pids, changed = t.Pids, true
	}
	return low, changed
}

// expireLimitGrants lowers the box's limits back under pa (the profile
// resolved now, an expired grant no longer in it), as the box's owner,
// through SetLimits (recorded as box.setlimits).
func (b *localBox) expireLimitGrants(ctx context.Context, pa *profileApplied) error {
	low, changed := lowerToProfile(pa, b.curLimits())
	if !changed {
		return nil
	}
	return b.setLimits(WithIdentity(ctx, Identity{ID: b.owner, Owner: true}), low)
}

// profileHost is a Host that updates a live box's profile.
type profileHost interface {
	UpdateProfile(ctx context.Context, box string, u ProfileUpdate) error
}

// UpdateProfile is host.profile: LocalHost.UpdateProfile at the far end,
// as this link's caller.
func (rh *RemoteHost) UpdateProfile(ctx context.Context, box string, u ProfileUpdate) error {
	in := rh.params(ctx)
	in.ID, in.Profile = box, &u
	return rh.call(ctx, "host.profile", in, nil)
}

// projectRoot is a Tree as this host resolves it, for ProjectTrustAsk.Root:
// cleaned, made absolute, and with symlinks resolved, so trust keyed on a
// root follows the directory, not a spelling of it. A Tree that does not
// resolve (not there yet) keeps its cleaned absolute form.
func projectRoot(tree string) string {
	if tree == "" {
		return ""
	}
	p, err := filepath.Abs(tree)
	if err != nil {
		return filepath.Clean(tree)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
