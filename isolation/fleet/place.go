package fleet

// Placement (design §8, §10b): which member takes a box, and what happens
// to the member after it.
//
// A member may take a Spec when every one of these holds, checked in this
// order so a refusal names the first rule that failed:
//
//   - it is up, not draining, not preempted, not retiring;
//   - it is not tainted (MachineRecord.Tainted, one this Manager holds
//     whose save failed (record.go, taintLocked), or its own LocalHost's);
//   - it has a free slot;
//   - its pool's limits allow another box (MaxUses, MaxAge);
//   - its probes meet the Spec's policy, with the Attestor's guarantees as
//     Attested (isolation.ResolveWith, so Policy.Accept decides provenance
//     exactly as on one machine);
//   - the after-policy can be honoured: After destroy (the default, forced
//     by Pool.Ephemeral and by KindHost, whose box is the machine) needs a
//     machine the fleet can destroy, a provider's or a Static one with
//     recreate;
//   - the Spec's Reuse admits the machine's history: fresh needs a
//     Complete history with no use (only a provider makes one), owner
//     needs every earlier tenant to be the caller, label:<key> also the
//     same value of that label. Both are always split by owner, so no
//     reuse ever crosses owners; a static machine's unknown past before
//     its agent is not a tenant (it is why the machine is never fresh).
//
// A targeted Spec (Spec.Target "pool:<name>" or "member:<id>") is checked
// against its target only, and Place is not asked: a target that cannot
// take the box is an error naming why, never a silent re-place. Every
// rule above still applies to it (taint, slots, limits, reuse, after). An
// untargeted Spec goes to Config.Place, or to the cheapest member that may
// take it.
//
// When none may take it now but a pool could grow (a provider's, not
// static, whose members fail only for capacity, reuse or after rules, or
// that has none up yet), the Acquire WAITS, bounded by its ctx, and the
// pool's desired count is raised by one per waiting Acquire not already
// covered by a machine in flight: ScaleUp is asked first (a veto fails at
// once, with the reason), and Max is never passed.

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
)

// refusal is why one member cannot take a Spec. hard: no machine of that
// pool would (its walls), so the pool does not grow for it.
type refusal struct {
	member string
	reason string
	hard   bool
}

// candidate is a member that may take the Spec.
type candidate struct {
	mb    *member
	res   isolation.Resolution
	after isolation.AfterPolicy
	fwd   isolation.Spec // what goes to the member
	gpus  []isolation.GPUHold
	gres  *gpuRes // the cards' reservation (pick with reserve)
}

// checkSpec refuses a Reuse or After value that is not one, and a Target
// that is not a fleet's.
func checkSpec(s isolation.Spec) error {
	switch r := s.Reuse; {
	case r == isolation.ReuseFresh, r == isolation.ReuseOwner:
	case strings.HasPrefix(string(r), isolation.ReuseLabelPrefix) && len(r) > len(isolation.ReuseLabelPrefix):
	default:
		return fmt.Errorf("fleet: Spec.Reuse %q is not fresh (\"\"), owner or label:<key>", r)
	}
	if s.After != isolation.AfterDestroy && s.After != isolation.AfterWipe {
		return fmt.Errorf("fleet: Spec.After %q is not destroy (\"\") or wipe", s.After)
	}
	if t := s.Target; t != "" && !strings.HasPrefix(t, "pool:") && !strings.HasPrefix(t, "member:") {
		return fmt.Errorf("fleet: Spec.Target %q is not pool:<name> or member:<id>", t)
	}
	if s.Kind == "" && s.Policy == nil {
		return errors.New("fleet: a Spec needs a Kind or a Policy")
	}
	return nil
}

// overlaid is mb's probes with the Attestor's guarantees on every
// available kind, as Attested with their basis (a probed claim of the same
// guarantee stays probed).
func overlaid(mb *member) []isolation.Probe {
	out := make([]isolation.Probe, len(mb.caps.Kinds))
	for i, p := range mb.caps.Kinds {
		p.Guarantees = slices.Clone(p.Guarantees)
		p.Provenance = maps.Clone(p.Provenance)
		p.Basis = maps.Clone(p.Basis)
		if p.Available {
			for g, basis := range mb.att.Guarantees {
				if slices.Contains(p.Guarantees, g) {
					continue
				}
				if p.Provenance == nil {
					p.Provenance = map[isolation.Guarantee]isolation.Provenance{}
				}
				if p.Basis == nil {
					p.Basis = map[isolation.Guarantee]string{}
				}
				p.Guarantees = append(p.Guarantees, g)
				p.Provenance[g] = isolation.Attested
				p.Basis[g] = basis
			}
		}
		out[i] = p
	}
	return out
}

// attest is pv with att's guarantees added as Attested (a box's Provided,
// as the Manager reports it).
func attest(pv isolation.Provided, att Attested) isolation.Provided {
	if len(att.Guarantees) == 0 {
		return pv
	}
	pv.Guarantees = slices.Clone(pv.Guarantees)
	pv.Provenance = maps.Clone(pv.Provenance)
	pv.Basis = maps.Clone(pv.Basis)
	if pv.Provenance == nil {
		pv.Provenance = map[isolation.Guarantee]isolation.Provenance{}
	}
	if pv.Basis == nil {
		pv.Basis = map[isolation.Guarantee]string{}
	}
	for g, basis := range att.Guarantees {
		if slices.Contains(pv.Guarantees, g) {
			continue
		}
		pv.Guarantees = append(pv.Guarantees, g)
		pv.Provenance[g] = isolation.Attested
		pv.Basis[g] = basis
	}
	return pv
}

// bestProvided is mb's available kind that claims the most, as Provided.
func bestProvided(mb *member) isolation.Provided {
	var best *isolation.Probe
	ps := overlaid(mb)
	for i := range ps {
		if ps[i].Available && (best == nil || len(ps[i].Guarantees) > len(best.Guarantees)) {
			best = &ps[i]
		}
	}
	if best == nil {
		return isolation.Provided{Arch: mb.caps.Arch}
	}
	return isolation.Provided{Kind: best.Kind, Version: best.Version, Arch: mb.caps.Arch,
		Guarantees: best.Guarantees, Provenance: best.Provenance, Basis: best.Basis}
}

// resolveOn is what spec gets on mb, and the Spec to send it: the kind
// pinned to the pick, Target cleared (placement was here), and from
// Require the guarantees only the Attestor meets (the member's own host
// cannot measure an attestation; the Manager has checked it).
func resolveOn(mb *member, spec isolation.Spec) (isolation.Resolution, isolation.Spec, error) {
	var pol isolation.Policy
	if spec.Policy != nil {
		pol = *spec.Policy
		pol.Require, pol.Prefer = slices.Clone(pol.Require), slices.Clone(pol.Prefer)
		pol.Providers, pol.Accept = slices.Clone(pol.Providers), slices.Clone(pol.Accept)
	}
	if spec.Kind != "" {
		pol.Providers = []isolation.Kind{spec.Kind}
	}
	res, err := isolation.ResolveWith(pol, overlaid(mb), mb.caps.Distro, isolation.InstallSteps)
	if err != nil {
		return isolation.Resolution{}, isolation.Spec{}, err
	}
	fwd := spec
	fwd.Target = ""
	fwd.Kind = res.Kind
	if spec.Policy != nil {
		var own isolation.Probe
		for _, p := range mb.caps.Kinds {
			if p.Kind == res.Kind {
				own = p
			}
		}
		np := *spec.Policy
		np.Require = nil
		for _, g := range spec.Policy.Require {
			if own.MeetsAccepting(g, spec.Policy.Accept) {
				np.Require = append(np.Require, g)
			}
		}
		fwd.Policy = &np
	}
	return res, fwd, nil
}

// destroyable reports whether the fleet can destroy mb's machine after a
// box: a provider's, or a Static one with recreate.
func (m *Manager) destroyable(mb *member) bool {
	sp := staticOf(m.pools[mb.pool].Provider)
	return mb.hostAdmin && (sp == nil || sp.recreateFn != nil)
}

func taintIDs(ts []isolation.Taint) string {
	ids := make([]string, len(ts))
	for i, t := range ts {
		ids[i] = t.Box
	}
	return strings.Join(ids, ", ")
}

// checkLocked is whether mb may take spec for a box of tenant's (m.mu
// held): the owner the new box will be, which Reuse and the GPU tenancy
// are judged by. An Acquire's is its caller; a move's is the old box's
// owner, whoever moves it (MoveWorkspace), as the box it starts is.
func (m *Manager) checkLocked(mb *member, spec isolation.Spec, tenant string) (candidate, *refusal) {
	no := func(hard bool, f string, a ...any) (candidate, *refusal) {
		return candidate{}, &refusal{member: mb.id, reason: fmt.Sprintf(f, a...), hard: hard}
	}
	p := m.pools[mb.pool]
	rec := m.records[mb.id]
	switch {
	case mb.gone:
		return no(false, "member %s is not connected", mb.id)
	case !mb.preempt.IsZero():
		return no(false, "member %s is preempted (its machine goes at %s)", mb.id, mb.preempt.UTC().Format(time.RFC3339))
	case mb.draining || mb.retiring:
		return no(false, "member %s is draining: %v", mb.id, isolation.ErrDraining)
	case len(m.taintsLocked(mb.id)) > 0:
		return no(false, "member %s is tainted by %s (a person clears it: Manager.Clear)", mb.id, taintIDs(m.taintsLocked(mb.id)))
	case mb.used+mb.held >= mb.slots:
		if mb.held > 0 {
			return no(false, "member %s is full (%d slots, %d held by its other managers' sessions)", mb.id, mb.slots, mb.held)
		}
		return no(false, "member %s is full (%d slots)", mb.id, mb.slots)
	case clock().Before(mb.diskFull):
		return no(false, "member %s is below a disk floor (at capacity until %s)", mb.id, mb.diskFull.UTC().Format(time.RFC3339))
	case p.MaxUses > 0 && rec != nil && rec.History.Uses >= p.MaxUses:
		return no(false, "member %s has run %d boxes, its pool's MaxUses", mb.id, rec.History.Uses)
	case p.MaxAge > 0 && rec != nil && clock().Sub(rec.History.Since) > p.MaxAge:
		return no(false, "member %s is older than its pool's MaxAge (%s)", mb.id, p.MaxAge)
	}
	res, fwd, err := resolveOn(mb, spec)
	if err != nil {
		return no(true, "member %s: %v", mb.id, err)
	}
	after := spec.After
	if p.Ephemeral || res.Kind == isolation.KindHost {
		after = isolation.AfterDestroy
	}
	if after == isolation.AfterDestroy && !m.destroyable(mb) {
		if !mb.hostAdmin {
			return no(true, "member %s does not grant this manager host admin: destroy is not this manager's to do on a machine others share (After destroy is the default; wipe asks for the slot back)", mb.id)
		}
		if res.Kind == isolation.KindHost {
			return no(true, "declared guarantees need destroy; member %s is static and cannot be destroyed", mb.id)
		}
		if p.Ephemeral {
			return no(true, "pool %s is Ephemeral, which needs destroy; member %s is static and cannot be destroyed", mb.pool, mb.id)
		}
		return no(true, "member %s is static: it cannot be destroyed (After destroy is the default; wipe asks for the slot back)", mb.id)
	}
	if after == isolation.AfterDestroy && mb.held > 0 {
		// Destroy ends the machine, and with it every box on it: the boxes
		// of the member's other sessions (another Manager's: a handover's
		// other half) are not this Manager's to end. Soft: they end, and
		// the member's member.load says so.
		return no(false, "member %s runs %d boxes of its other managers' sessions: After destroy would end them with the machine (wipe asks for the slot back)", mb.id, mb.held)
	}
	var tenants []Tenant
	var hist isolation.MachineHistory
	if rec != nil {
		tenants, hist = rec.Tenants, rec.History
	}
	switch r := spec.Reuse; {
	case r == isolation.ReuseFresh:
		if !hist.Complete {
			if staticOf(p.Provider) != nil {
				return no(true, "fresh needs a new machine; member %s is static", mb.id)
			}
			return no(false, "fresh needs a new machine; member %s's history is not complete", mb.id)
		}
		if hist.Uses > 0 || mb.used > 0 {
			return no(false, "fresh needs a new machine; member %s has run %d boxes", mb.id, max(hist.Uses, mb.used))
		}
	case r == isolation.ReuseOwner:
		for _, t := range tenants {
			if t.Owner != tenant {
				return no(false, "reuse owner: member %s ran another owner's box", mb.id)
			}
		}
	default:
		key := strings.TrimPrefix(string(r), isolation.ReuseLabelPrefix)
		v, ok := spec.Labels[key]
		if !ok {
			return no(true, "reuse %s: the Spec has no %s label to match", r, key)
		}
		for _, t := range tenants {
			if t.Owner != tenant {
				return no(false, "reuse %s: member %s ran another owner's box", r, mb.id)
			}
			if tv, ok := t.Labels[key]; !ok || tv != v {
				return no(false, "reuse %s: member %s ran a box of another %s", r, mb.id, key)
			}
		}
	}
	if why := m.gpuTenantLocked(mb, rec, tenant); why != "" {
		return no(false, "%s", why)
	}
	gpus, why := gpuHoldsOn(mb, spec)
	if why != "" {
		return no(true, "%s", why)
	}
	if why := gpuBusyLocked(mb, gpus); why != "" {
		return no(false, "%s", why)
	}
	return candidate{mb: mb, res: res, after: after, fwd: fwd, gpus: gpus}, nil
}

// scope is the members and pools spec may go to.
func (m *Manager) scopeLocked(spec isolation.Spec) (ms []*member, pools []string, targeted bool, err error) {
	live := m.liveLocked()
	switch t := spec.Target; {
	case t == "":
		return live, m.order, false, nil
	case strings.HasPrefix(t, "pool:"):
		name := strings.TrimPrefix(t, "pool:")
		if m.pools[name] == nil {
			return nil, nil, true, fmt.Errorf("fleet: Spec.Target %s: no such pool: %w", t, isolation.ErrNotFound)
		}
		for _, mb := range live {
			if mb.pool == name {
				ms = append(ms, mb)
			}
		}
		return ms, []string{name}, true, nil
	default:
		id := strings.TrimPrefix(t, "member:")
		mb := m.members[id]
		if mb == nil || mb.gone {
			return nil, nil, true, fmt.Errorf("fleet: Spec.Target %s: no such member is connected: %w", t, isolation.ErrNotFound)
		}
		return []*member{mb}, nil, true, nil
	}
}

// growth is a pool the Acquire may wait on.
type growth struct {
	pool  string
	n     int    // the desired count to ask for; 0: a machine is in flight already
	limit string // why it cannot grow ("" when it can)
}

// PlacementError is an Acquire no member could take: each member's
// refusal, and each pool's reason not to grow.
type PlacementError struct {
	Spec    string // the Target, or "" for an untargeted Spec
	Reasons []string
}

func (e *PlacementError) Error() string {
	what := "no member can take the box"
	if e.Spec != "" {
		what = "target " + e.Spec + " cannot take the box"
	}
	if len(e.Reasons) == 0 {
		return "fleet: " + what + ": no member is enrolled"
	}
	return "fleet: " + what + ": " + strings.Join(e.Reasons, "; ")
}

// Unwrap is ErrDraining when every refusal was a drain (a member's
// Acquire refuses the same way).
func (e *PlacementError) Unwrap() error {
	for _, r := range e.Reasons {
		if !strings.Contains(r, isolation.ErrDraining.Error()) {
			return nil
		}
	}
	if len(e.Reasons) == 0 {
		return nil
	}
	return isolation.ErrDraining
}

// pick is one placement attempt: a reserved candidate, or why not, and
// the pools that could grow for it. It reserves the slot and records the
// use (history and tenant) before the box starts, under m.mu, so two
// Acquires never both take a fresh machine.
//
// counted is the pool this Acquire is counted as waiting on already ("":
// none), so a machine in flight for it is not asked for twice.
func (m *Manager) pick(ctx context.Context, spec isolation.Spec, who isolation.Identity, reserve bool, counted string) (*candidate, []growth, error) {
	m.mu.Lock()
	ms, pools, targeted, err := m.scopeLocked(spec)
	if err != nil {
		m.mu.Unlock()
		return nil, nil, err
	}
	var cands []candidate
	var refusals []*refusal
	for _, mb := range ms {
		c, r := m.checkLocked(mb, spec, who.ID)
		if r != nil {
			refusals = append(refusals, r)
			continue
		}
		cands = append(cands, c)
	}
	var infos []MemberInfo
	if len(cands) > 0 && !targeted && m.cfg.Place != nil {
		for _, c := range cands {
			infos = append(infos, m.infoLocked(c.mb))
		}
	}
	m.mu.Unlock()

	if len(cands) > 0 {
		var chosen string
		switch {
		case targeted || m.cfg.Place == nil:
			sort.SliceStable(cands, func(i, j int) bool {
				ci := m.pools[cands[i].mb.pool].Provider.Info().CostPerHour
				cj := m.pools[cands[j].mb.pool].Provider.Info().CostPerHour
				if ci != cj {
					return ci < cj
				}
				return cands[i].mb.seq < cands[j].mb.seq
			})
			chosen = cands[0].mb.id
		default:
			id, err := m.cfg.Place(ctx, spec, infos)
			if err != nil {
				return nil, nil, fmt.Errorf("fleet: Config.Place: %w", err)
			}
			if !slices.ContainsFunc(cands, func(c candidate) bool { return c.mb.id == id }) {
				return nil, nil, fmt.Errorf("fleet: Config.Place chose %q, which is not one of the members that may take the box", id)
			}
			chosen = id
		}
		if !reserve {
			c := cands[slices.IndexFunc(cands, func(c candidate) bool { return c.mb.id == chosen })]
			return &c, nil, nil
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		mb := m.members[chosen]
		if mb == nil {
			return nil, nil, errRetry
		}
		// Checked again under the lock: the snapshot may be stale.
		c, r := m.checkLocked(mb, spec, who.ID)
		if r != nil {
			return nil, nil, errRetry
		}
		if err := m.useLocked(ctx, mb, spec, who.ID); err != nil {
			return nil, nil, err
		}
		c.reserveGPUsLocked()
		return &c, nil, nil
	}

	pe := &PlacementError{}
	if targeted {
		pe.Spec = spec.Target
	}
	for _, r := range refusals {
		pe.Reasons = append(pe.Reasons, r.reason)
	}
	if strings.HasPrefix(spec.Target, "member:") {
		return nil, nil, pe
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var grow []growth
	for _, name := range pools {
		p := m.pools[name]
		g := growth{pool: name}
		up, hard := 0, false
		for _, mb := range ms {
			if mb.pool == name {
				up++
			}
		}
		for _, r := range refusals {
			if r.hard && m.members[r.member] != nil && m.members[r.member].pool == name {
				hard = true
			}
		}
		switch {
		case staticOf(p.Provider) != nil:
			if spec.Reuse == isolation.ReuseFresh {
				g.limit = fmt.Sprintf("fresh needs a new machine; every member of %s is static", name)
			} else {
				g.limit = fmt.Sprintf("pool %s is static: it grows only when a machine dials in", name)
			}
		case hard:
			g.limit = fmt.Sprintf("pool %s: its members cannot meet the Spec, so a new one would not either", name)
		case p.desired-up >= p.waiting+boolInt(counted != name):
			// Enough machines are on their way for every waiting Acquire.
		case p.desired+1 > p.Max:
			g.limit = fmt.Sprintf("pool %s is at its Max (%d)", name, p.Max)
		default:
			g.n = p.desired + 1
		}
		if g.limit != "" {
			pe.Reasons = append(pe.Reasons, g.limit)
			continue
		}
		grow = append(grow, g)
	}
	if len(grow) == 0 {
		return nil, nil, pe
	}
	// The cheapest pool that can grow.
	sort.SliceStable(grow, func(i, j int) bool {
		return m.pools[grow[i].pool].Provider.Info().CostPerHour < m.pools[grow[j].pool].Provider.Info().CostPerHour
	})
	return nil, grow[:1], pe
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// errRetry is a reservation that lost a race: pick again.
var errRetry = errors.New("fleet: placement raced, again")

// useLocked records mb's next box, of tenant's (checkLocked): a use, a
// tenant, saved first.
//
// It is one compare-and-swap, not updateLocked's retry: the placement was
// decided on this record, so a conflict (another Manager saved it since)
// reloads it and sends the placement back to be decided again on what is
// stored now (errRetry).
func (m *Manager) useLocked(ctx context.Context, mb *member, spec isolation.Spec, tenant string) error {
	next := MachineRecord{Instance: mb.id, Pool: mb.pool, History: isolation.MachineHistory{ID: mb.id, Since: clock()}}
	if rec := m.records[mb.id]; rec != nil {
		next = cloneRecord(*rec)
	}
	next.History.Uses++
	next.Tenants = addTenant(next.Tenants, Tenant{Owner: tenant, Labels: spec.Labels})
	next.History.Owners = owners(next.Tenants)
	if len(spec.GPUs) > 0 {
		next.GPUTenants = addTenant(next.GPUTenants, Tenant{Owner: tenant})
	}
	if err := m.saveLocked(ctx, next); err != nil {
		if errors.Is(err, ErrConflict) {
			return errRetry
		}
		return fmt.Errorf("fleet: save machine %s: %w", mb.id, err)
	}
	mb.used++
	return nil
}

// unuse gives back a reservation whose box did not start. The use stays
// on the record: something may have run.
func (m *Manager) unuse(mb *member) {
	m.mu.Lock()
	mb.used--
	if mb.used == 0 {
		mb.idle = clock()
	}
	start := m.startRetireLocked(mb)
	m.notifyLocked()
	m.mu.Unlock()
	if start {
		go m.retire(mb, "emptied")
	}
}

// grow raises g's pool by one machine for a waiting Acquire: ScaleUp is
// asked, then the provider. A veto or a provider error fails the Acquire.
func (m *Manager) grow(ctx context.Context, g growth) error {
	if g.n == 0 {
		return nil
	}
	if m.cfg.ScaleUp != nil && !m.cfg.ScaleUp(ctx, g.pool, g.n) {
		return fmt.Errorf("fleet: ScaleUp refused pool %s → %d", g.pool, g.n)
	}
	p := m.pools[g.pool]
	if err := p.Provider.SetDesired(ctx, g.n); err != nil {
		return fmt.Errorf("fleet: pool %s: set desired %d: %w", g.pool, g.n, err)
	}
	m.mu.Lock()
	p.desired = max(p.desired, g.n)
	m.mu.Unlock()
	m.event(Event{Kind: "pool.scale", Pool: g.pool, Desired: g.n, Reason: "an Acquire waits"})
	return nil
}

// Resolve is a dry run of placement: what spec would get, on the member
// it would go to now. Nothing is reserved and no pool grows.
func (m *Manager) Resolve(ctx context.Context, spec isolation.Spec) (isolation.Resolution, error) {
	if err := checkSpec(spec); err != nil {
		return isolation.Resolution{}, err
	}
	c, _, err := m.pick(ctx, spec, isolation.IdentityFrom(ctx), false, "")
	if err != nil {
		return isolation.Resolution{}, err
	}
	return c.res, nil
}

// Acquire places a box on a member (or waits for one, see place.go's top)
// and starts it there, as the caller: the member records the caller's Who
// and Link, never the Manager's. The Spec's SecretRefs are each decided by
// the Manager's Authorizer (OpSecretUse); the manager ones are resolved
// here and their values sent with the box, the member ones are sent on as
// refs for the member's own resolver.
func (m *Manager) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	if err := checkSpec(spec); err != nil {
		return nil, isolation.Resolution{}, err
	}
	who := isolation.IdentityFrom(ctx)
	mgrRefs, _ := isolation.SplitSecretRefs(spec.SecretRefs)
	spec, env, files, err := m.acquireAsk(ctx, spec, "acquire", nil)
	if err != nil {
		return nil, isolation.Resolution{}, err
	}

	var c *candidate
	var waitingOn string
	defer func() {
		if waitingOn != "" {
			m.mu.Lock()
			m.pools[waitingOn].waiting--
			m.mu.Unlock()
		}
	}()
place:
	for {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, isolation.Resolution{}, isolation.ErrClosed
		}
		if m.handover {
			m.mu.Unlock()
			return nil, isolation.Resolution{}, fmt.Errorf("fleet: this manager handed over: %w", isolation.ErrDraining)
		}
		changed := m.changed
		m.mu.Unlock()
		var grow []growth
		c, grow, err = m.pick(ctx, spec, who, true, waitingOn)
		if errors.Is(err, errRetry) {
			continue
		}
		if c != nil {
			break
		}
		if len(grow) == 0 {
			return nil, isolation.Resolution{}, err
		}
		if waitingOn == "" {
			waitingOn = grow[0].pool
			m.mu.Lock()
			m.pools[waitingOn].waiting++
			m.mu.Unlock()
		}
		if gerr := m.grow(ctx, grow[0]); gerr != nil {
			return nil, isolation.Resolution{}, gerr
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, isolation.Resolution{}, fmt.Errorf("fleet: waiting for a member: %w (%v)", ctx.Err(), err)
		}
	}
	mb := c.mb
	m.event(Event{Kind: "box.place", Pool: mb.pool, Member: mb.id, Reason: string(c.res.Kind)})
	actx := ctx
	if len(env) > 0 || len(files) > 0 {
		actx = isolation.WithResolvedSecrets(ctx, env, files)
	}
	b, res, err := m.acquireAt(ctx, actx, mb, c.fwd)
	if err != nil {
		// acquireAt gave the reservation back (unuse) already; the cards'
		// reservation is given back here.
		if c.gres != nil {
			m.mu.Lock()
			delete(mb.gpus, c.gres)
			m.mu.Unlock()
		}
		var ac *isolation.AtCapacityError
		if errors.As(err, &ac) && ac.Name == slotsCapacity {
			// The member is full across its managers: another Manager's
			// box took the slot this one's hint (member.load) still
			// counted free, and the member refused past its Slots
			// (member.go, sessionHost.Acquire). It is full here until its
			// next member.load says otherwise, and the Spec is placed
			// again, elsewhere.
			m.mu.Lock()
			mb.held = max(mb.held, mb.slots-mb.used)
			m.mu.Unlock()
			m.event(Event{Kind: "box.place-retry", Pool: mb.pool, Member: mb.id, Reason: ac.Error()})
			goto place
		}
		if errors.As(err, &ac) && strings.HasPrefix(ac.Name, "disk:") {
			// The member is below a disk floor (isolation disk.go): it is
			// at capacity, not failed. It takes nothing until its hint
			// passes, and the Spec is placed again, elsewhere.
			m.mu.Lock()
			mb.diskFull = clock().Add(max(ac.RetryAfter, time.Second))
			m.mu.Unlock()
			m.event(Event{Kind: "box.place-retry", Pool: mb.pool, Member: mb.id, Reason: ac.Error()})
			goto place
		}
		return nil, isolation.Resolution{}, err
	}
	id := mb.id + "/" + b.ID()
	pb := &placed{id: id, m: mb, inner: b.ID(), owner: who.ID, labels: maps.Clone(spec.Labels), after: c.after, gres: c.gres, mgrRefs: mgrRefs}
	m.mu.Lock()
	if pb.gres != nil {
		pb.gres.box = id
	}
	m.boxes[id] = pb
	m.mu.Unlock()
	res.Guarantees = c.res.Guarantees
	res.Delivered = c.res.Delivered
	return &fleetBox{Box: b, m: m, pb: pb}, res, nil
}

// acquireAsk is a new box's asks of the fleet's Authorizer (OpAcquire
// with the Spec, OpSecretUse for each SecretRef) and its manager refs
// resolved here: the Spec to send on (member refs only, as refs) and the
// values for WithResolvedSecrets. Acquire's, and a move's new box's
// (profilemove.go). why names the box's asks ("acquire", "move").
//
// moved is the old box of a move, nil for an Acquire. A move by a caller
// Sideways to it (sidewaysFor) starts a box that is the OLD BOX'S OWNER'S,
// so its asks are Sideways with that owner (as the member's LocalHost asks
// B's: ownerIfMoved), and its manager refs may only be ones the old box
// carried (moved.mgrRefs): the member's own check (isolation's
// sidewaysExtras) never sees a manager ref, which is resolved here and
// stripped before the move is forwarded, so without this a mover the
// fleet lets use a ref of its own could put that secret into the owner's
// new box (security review, R5F-M1; isolation-security.md "Moving a
// workspace": a sideways mover may not give B a secret A did not have).
func (m *Manager) acquireAsk(ctx context.Context, spec isolation.Spec, why string, moved *placed) (isolation.Spec, []string, map[string]string, error) {
	who, link := isolation.IdentityFrom(ctx), isolation.LinkFrom(ctx)
	mgr, mem := isolation.SplitSecretRefs(spec.SecretRefs)
	sideways, owner, refOwner := false, "", who.ID
	if moved != nil && sidewaysFor(who, moved) {
		sideways, owner, refOwner = true, moved.owner, moved.owner
		var extra []string
		for _, r := range mgr {
			if !slices.ContainsFunc(moved.mgrRefs, func(x isolation.SecretRef) bool { return x.Ref == r.Ref && x.Key == r.Key }) {
				extra = append(extra, r.Ref)
			}
		}
		if len(extra) > 0 {
			return spec, nil, nil, fmt.Errorf("fleet: %s %s: a move by %s, not the box's owner (%s), cannot give the new box a manager secret the old one does not have: %s: %w",
				why, moved.id, who.ID, moved.owner, strings.Join(extra, ", "), isolation.ErrDenied)
		}
	}
	asked := spec.Redacted()
	if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: link, Op: isolation.OpAcquire,
		Owner: owner, Sideways: sideways, Policy: spec.Policy, TargetLabels: spec.Labels, Spec: &asked}); err != nil {
		return spec, nil, nil, err
	}
	for _, r := range spec.SecretRefs {
		if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: link, Op: isolation.OpSecretUse,
			Target: r.Ref, Owner: refOwner, Sideways: sideways, TargetLabels: spec.Labels}); err != nil {
			return spec, nil, nil, err
		}
	}
	// The box has no id yet: its asks name one minted for this call, so
	// they never merge with another box's (trust.Resolver refuses an ask
	// that names no box).
	env, files, err := isolation.ResolveSecretRefs(isolation.WithBoxID(ctx, m.instance+"/"+why+"-"+crand.Text()[:16]), m.cfg.Secrets, mgr)
	if err != nil {
		return spec, nil, nil, err
	}
	spec.SecretRefs = mem
	return spec, env, files, nil
}

type acquired struct {
	b   isolation.Box
	res isolation.Resolution
	err error
}

// acquireAt starts the box at mb. The member runs its acquire to the end
// whatever the caller does (the box outlives the call), so the Manager's
// call does too, on its own bounded ctx: when the caller's ctx ends first
// the caller gets its error at once and the box, once it exists, is
// released there (box.reap) and its slot given back. A box the member
// names with a "/" is released too: the Manager could not name it.
func (m *Manager) acquireAt(ctx, actx context.Context, mb *member, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	m.mu.Lock()
	mb.inflight++
	mb.acquires++
	m.mu.Unlock()
	ch := make(chan acquired, 1)
	go func() {
		bctx, cancel := context.WithTimeout(context.WithoutCancel(actx), acquireBound)
		defer cancel()
		b, res, err := mb.rh.Acquire(bctx, spec)
		ch <- acquired{b, res, err}
	}()
	// done gives the slot back BEFORE it sends box.reap. The other order
	// told a watcher "the box is gone" while the member still counted it
	// (inflight and used not yet down): an Acquire made on that event
	// found the member full (TestACanceledAcquireLeavesNoBoxOnTheMember,
	// about 3 in 40 under -race). box.reap means the slot is free.
	done := func(r acquired, why string) {
		var reap *Event
		if r.err == nil && why != "" {
			_ = r.b.Close()
			ev := m.releaseAt(mb, r.b.ID(), why)
			reap = &ev
		}
		m.mu.Lock()
		mb.inflight--
		m.mu.Unlock()
		if r.err != nil || why != "" {
			m.unuse(mb)
		}
		if reap != nil {
			m.event(*reap)
		}
	}
	select {
	case r := <-ch:
		if r.err == nil && strings.Contains(r.b.ID(), "/") {
			done(r, "its id has a /, which no Manager id can carry")
			return nil, isolation.Resolution{}, fmt.Errorf("fleet: member %s named its box %q: a box id with a / is refused", mb.id, r.b.ID())
		}
		done(r, "")
		return r.b, r.res, r.err
	case <-ctx.Done():
		go func() { done(<-ch, "its Acquire was canceled before the box was handed out") }()
		return nil, isolation.Resolution{}, fmt.Errorf("fleet: acquire at %s: %w", mb.id, ctx.Err())
	}
}

// memberOf is pb's member when it is connected, else nil.
func (m *Manager) memberOf(pb *placed) *member {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pb.m.gone {
		return nil
	}
	return pb.m
}

// placedOf is the box id names, or ErrNotFound.
func (m *Manager) placedOf(id string) (*placed, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pb := m.boxes[id]
	if pb == nil || pb.ended {
		return nil, fmt.Errorf("fleet: box %s: %w", id, isolation.ErrNotFound)
	}
	return pb, nil
}

// owns is a LocalHost's rule for the Host's own calls on a box: another
// owner's box is Sideways, for the Authorizer; with one configured, the
// same-owner calls are asked too.
func (m *Manager) owns(ctx context.Context, pb *placed, op string) error {
	who := isolation.IdentityFrom(ctx)
	sideways := sidewaysFor(who, pb)
	if !sideways && m.cfg.Authorizer == nil {
		return nil
	}
	o := isolation.OpSideways
	if !sideways {
		o = "box." + op
	}
	return authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: isolation.LinkFrom(ctx),
		Op: o, Box: pb.id, Target: op, Owner: pb.owner, Sideways: sideways, TargetLabels: pb.labels})
}

// Open is a new handle on a live box, opened at its member as the caller.
func (m *Manager) Open(ctx context.Context, id string) (isolation.Box, error) {
	pb, err := m.placedOf(id)
	if err != nil {
		return nil, err
	}
	if err := m.owns(ctx, pb, "open"); err != nil {
		return nil, err
	}
	mb := m.memberOf(pb)
	if mb == nil {
		return nil, fmt.Errorf("fleet: box %s: its member is not connected: %w", id, isolation.ErrGone)
	}
	b, err := mb.rh.Open(ctx, pb.inner)
	if err != nil {
		return nil, err
	}
	return &fleetBox{Box: b, m: m, pb: pb}, nil
}

// Release ends a box at its member (as the caller, so a pushed tree's
// Apply runs at the caller's end) and then applies its after-policy
// (ended).
func (m *Manager) Release(ctx context.Context, id string, opts isolation.ReleaseOptions) (isolation.CleanupReport, error) {
	pb, err := m.placedOf(id)
	if err != nil {
		return isolation.CleanupReport{}, err
	}
	if err := m.owns(ctx, pb, "release"); err != nil {
		return isolation.CleanupReport{}, err
	}
	mb := m.memberOf(pb)
	if mb == nil {
		// The member keeps the box, per its orphan timer, and reports its
		// end when it is back.
		member, _, _ := splitID(id)
		return isolation.CleanupReport{}, &mcpmgr.HostUnavailableError{Host: member, Err: isolation.ErrClosed}
	}
	m.mu.Lock()
	pb.releasing++
	m.mu.Unlock()
	rep, err := mb.rh.Release(ctx, pb.inner, opts)
	m.mu.Lock()
	pb.releasing--
	early := pb.endRep
	if pb.releasing == 0 {
		pb.endRep = nil
	}
	m.mu.Unlock()
	switch {
	case rep.Box != "":
		rep.Box = id
		// The member's report is for the owner; this one may be anyone's.
		full := rep
		if !isolation.IdentityFrom(ctx).Owner {
			rep = rep.Redacted()
		}
		m.ended(pb, full, "released")
	case early != nil:
		// The box ended (its member said so) while this Release waited:
		// its end is that report.
		m.ended(pb, early.Report, early.Why)
	}
	return rep, err
}

// ended applies a box's after-policy once, from whichever report arrives
// first (the Release, or the member's member.box-ended):
//
//   - a dirty report taints the member (its record) until a person
//     clears it, whatever the policy;
//   - After wipe takes the slot back only on a CLEAN report: one whose
//     checks did not run retires a provider machine, and taints a static
//     one (it cannot be retired);
//   - After destroy retires the member: it is drained, then terminated
//     (a provider's) or recreated (Static with recreate) once its last box
//     is released.
func (m *Manager) ended(pb *placed, rep isolation.CleanupReport, why string) {
	m.endBox(pb, &rep, why)
}

// endedUnknown ends a box whose end the Manager never heard (aw4's N3):
// its member stayed away past LostAfter, or no longer runs it and never
// reported it (a member restart that lost its boxes). Its slot is given
// back, but there is no report, and no report is not a dirty one: the
// member is NOT tainted for it (a restart that loses boxes must not take
// a static host out of placement until a person comes), and a person is
// told (box.unknown). A destroy box still retires its machine: that needs
// no report. The box is kept as unresolved, and its real final report,
// when the member is back and has one (member.box-report, or the
// member.box-ended its queue still holds), is applied then (lateReport).
func (m *Manager) endedUnknown(pb *placed, why string) {
	m.endBox(pb, nil, why)
}

// endBox is ended (rep set) and endedUnknown (rep nil).
func (m *Manager) endBox(pb *placed, rep *isolation.CleanupReport, why string) {
	m.mu.Lock()
	if pb.ended {
		m.mu.Unlock()
		return
	}
	pb.ended = true
	delete(m.boxes, pb.id)
	mb := pb.m
	if pb.gres != nil {
		delete(mb.gpus, pb.gres)
	}
	mb.used--
	if mb.used == 0 {
		mb.idle = clock()
	}
	taint, retire := m.policyLocked(pb, mb, rep)
	if rep == nil {
		m.unresolveLocked(pb)
	}
	taint, go1 := m.applyLocked(pb, mb, taint, retire)
	m.mu.Unlock()
	m.event(Event{Kind: "box.release", Pool: mb.pool, Member: mb.id, Box: pb.id, Reason: why})
	if rep == nil {
		m.event(Event{Kind: "box.unknown", Pool: mb.pool, Member: mb.id, Box: pb.id, Reason: why +
			"; its cleanup report never arrived, so what it left on the machine is unknown: the member is not tainted for it (a person may check the machine), and its real report is applied if the member has one when it is back"})
	}
	if taint != "" {
		m.event(Event{Kind: "member.taint", Pool: mb.pool, Member: mb.id, Box: pb.id, Reason: taint})
	}
	if go1 {
		go m.retire(mb, "after "+pb.id)
	}
}

// policyLocked is the after-policy of pb's end on mb from rep (nil: no
// report, the unknown end): why it taints the member ("" for none), and
// whether it retires it.
func (m *Manager) policyLocked(pb *placed, mb *member, rep *isolation.CleanupReport) (taint string, retire bool) {
	static := staticOf(m.pools[mb.pool].Provider) != nil
	switch {
	case rep != nil && rep.Dirty():
		taint = "its cleanup found what the box left"
		retire = pb.after == isolation.AfterDestroy || !static
	case rep != nil && pb.after == isolation.AfterWipe && !rep.Clean:
		if static {
			taint = "its cleanup did not check, and wipe needs a clean report"
		} else {
			retire = true
		}
	case pb.after == isolation.AfterDestroy:
		retire = true
	}
	if retire && !mb.hostAdmin {
		// Not this manager's machine to end: its other managers' boxes may
		// run there. Kept out of placement instead, for a person.
		retire = false
		if taint == "" {
			taint = "its after-policy retires the machine, and this manager is not the member's host admin"
		}
	}
	if m.closed {
		retire = false // a closing Manager ends no machine
	}
	return taint, retire
}

// applyLocked records taint (when not "") on mb's record and marks mb
// retiring when retire; it returns the taint's reason as the event says
// it, and whether mb's retirement starts now.
func (m *Manager) applyLocked(pb *placed, mb *member, taint string, retire bool) (string, bool) {
	if taint != "" {
		t := isolation.Taint{Box: pb.id, Owner: pb.owner, Labels: maps.Clone(pb.labels), At: clock()}
		if err := m.taintLocked(context.Background(), mb.id, t); err != nil {
			taint += " (the taint is NOT saved yet: " + err.Error() + "; it is held here and the save is retried)"
		}
	}
	if retire {
		mb.retiring = true
	}
	start := m.startRetireLocked(mb)
	m.notifyLocked()
	return taint, start
}

// maxUnresolved bounds the boxes ended as unknown whose report is still
// awaited.
const maxUnresolved = 1024

// unresolveLocked keeps pb, ended as unknown, for its late report.
func (m *Manager) unresolveLocked(pb *placed) {
	if _, had := m.unresolved[pb.id]; !had {
		m.unresolvedOrder = append(m.unresolvedOrder, pb.id)
	}
	m.unresolved[pb.id] = pb
	for len(m.unresolvedOrder) > maxUnresolved {
		delete(m.unresolved, m.unresolvedOrder[0])
		m.unresolvedOrder = m.unresolvedOrder[1:]
	}
}

// lateReport is the real final report of a box ended as unknown: its
// after-policy runs now, on the member's live session (when it has one),
// once. A dirty report taints the member as it would have at the end.
func (m *Manager) lateReport(pb *placed, rep isolation.CleanupReport, why string) {
	m.mu.Lock()
	if m.unresolved[pb.id] != pb {
		m.mu.Unlock()
		return // applied already (the ask and the member's queue both brought it)
	}
	delete(m.unresolved, pb.id)
	m.unresolvedOrder = slices.DeleteFunc(m.unresolvedOrder, func(id string) bool { return id == pb.id })
	mb := pb.m
	if cur := m.members[mb.id]; cur != nil && !cur.gone {
		mb = cur
	}
	rep.Box = pb.id
	taint, retire := m.policyLocked(pb, mb, &rep)
	if mb.gone {
		retire = false
	}
	taint, go1 := m.applyLocked(pb, mb, taint, retire)
	m.mu.Unlock()
	m.event(Event{Kind: "box.report", Pool: mb.pool, Member: mb.id, Box: pb.id, Reason: "the final report of a box ended as unknown: " + why})
	if taint != "" {
		m.event(Event{Kind: "member.taint", Pool: mb.pool, Member: mb.id, Box: pb.id, Reason: taint})
	}
	if go1 {
		go m.retire(mb, "after "+pb.id)
	}
}

// askReport asks mb for pb's final report (member.box-report), bounded by
// Config.MemberTimeout: ok when the member has one.
func (m *Manager) askReport(ctx context.Context, mb *member, pb *placed) (boxReport, bool) {
	ctx, cancel := context.WithTimeout(ctx, m.memberTimeout())
	defer cancel()
	var out boxReport
	if err := mb.rh.Peer().Call(ctx, "member.box-report", boxReportReq{Box: pb.inner}, &out); err != nil || !out.Found {
		return boxReport{}, false
	}
	return out, true
}

// askUnresolved asks a member that is back for the final report of each
// of its boxes this Manager ended as unknown, and applies the ones it has.
func (m *Manager) askUnresolved(mb *member) {
	m.mu.Lock()
	var pbs []*placed
	for _, id := range m.unresolvedOrder {
		if pb := m.unresolved[id]; pb != nil && pb.m.id == mb.id {
			pbs = append(pbs, pb)
		}
	}
	m.mu.Unlock()
	for _, pb := range pbs {
		if r, ok := m.askReport(m.ctx, mb, pb); ok {
			m.lateReport(pb, r.Report, r.Why)
		}
	}
}

// startRetireLocked reports whether mb's retirement starts now: it is
// retiring, empty and connected, and no retirement ran for it yet.
//
// Empty is every Manager's boxes, not only this one's: a slot the
// member's other sessions hold (mb.held, member.load) is a box that a
// terminate or a recreate would end, and it is not this Manager's. The
// retirement waits for the member.load that says they are gone (loadAt
// starts it then).
func (m *Manager) startRetireLocked(mb *member) bool {
	if !mb.retiring || mb.used > 0 || mb.held > 0 || mb.gone || mb.retireStarted {
		return false
	}
	mb.retireStarted = true
	return true
}

// retire ends an empty member's machine: drained, then terminated (a
// provider's: its desired count drops with it) or recreated (Static with
// recreate: see recreate).
//
// Nothing ends while any Manager's box runs there. startRetireLocked
// waited for mb.held to read 0, but that is a hint: another Manager may
// have placed a box since its last member.load. So the drain is the
// member's (an admin's host.drain stops every session taking a box), and
// the machine ends only once the member says that drain holds no box at
// all (host.drained, which the member sends after the member.load of the
// same change). A member that does not say so within the bound (another
// Manager's box runs on) is not ended: it stays retiring and drained, and
// the member.load that finds it empty starts the retirement again.
func (m *Manager) retire(mb *member, why string) {
	ctx, cancel := context.WithTimeout(m.ctx, 5*time.Minute)
	defer cancel()
	m.mu.Lock()
	mb.draining, mb.retiring = true, true
	mb.drained = false // the drain asked below is the one to hear from
	p := m.pools[mb.pool]
	m.mu.Unlock()
	m.event(Event{Kind: "member.drain", Pool: mb.pool, Member: mb.id, Reason: why})
	derr := mb.rh.Drain(ctx)
	if !m.emptied(ctx, mb, derr) {
		m.mu.Lock()
		mb.retireStarted = false
		held := mb.held
		start := m.startRetireLocked(mb)
		m.mu.Unlock()
		m.event(Event{Kind: "member.retire-wait", Pool: mb.pool, Member: mb.id, Reason: fmt.Sprintf(
			"%s: not ended while its other managers' sessions hold %d slots; it stays retiring, and ends once they are released", why, held)})
		if start {
			go m.retire(mb, why)
		}
		return
	}
	if sp := staticOf(p.Provider); sp != nil {
		if sp.recreateFn == nil {
			return
		}
		m.recreate(ctx, mb, sp, why)
		return
	}
	if err := p.Provider.Terminate(ctx, mb.id); err != nil {
		m.event(Event{Kind: "member.terminate", Pool: mb.pool, Member: mb.id, Reason: why + ": " + err.Error()})
		return
	}
	m.mu.Lock()
	p.desired = max(p.desired-1, 0)
	if m.members[mb.id] == mb {
		delete(m.members, mb.id)
	}
	mb.gone = true
	mb.dead.Store(true)
	m.notifyLocked()
	m.mu.Unlock()
	m.event(Event{Kind: "member.terminate", Pool: mb.pool, Member: mb.id, Reason: why, Desired: p.desired})
	_ = mb.rh.Close()
	mb.sess.Close(errors.New("fleet: the member was terminated"))
}

// emptied waits, bounded by ctx, for mb to hold no box of any Manager's
// after retire's drain: the member's host.drained with nothing held. A
// member whose drain failed, or whose link is gone, can say nothing more:
// the last word it said (mb.used, mb.held) decides.
func (m *Manager) emptied(ctx context.Context, mb *member, derr error) bool {
	for {
		m.mu.Lock()
		empty := mb.used == 0 && mb.held == 0
		switch {
		case mb.gone || derr != nil:
			m.mu.Unlock()
			return empty
		case mb.drained && empty:
			m.mu.Unlock()
			return true
		}
		ch := m.changed
		m.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

// The taint a recreate holds on its machine: "<member>/recreate-failed",
// Via "recreate-failed", no Owner (the fleet owner's to clear).
const (
	recreateTaint     = "recreate-failed"
	recreateFailedVia = "recreate-failed"
)

// recreate is a Static member's retirement: its recreate func, and then
// its record starts again (History and Tenants reset; taints and GPU
// tenants stay: a recreated container runs on the same card).
//
// The reset follows a recreate that SUCCEEDED, never precedes it: a
// failed one left the machine as it was, with whatever its tenants left
// there, and a record that forgot them would let another owner's Reuse
// decide on a machine it was never meant to share. A failed recreate
// taints the machine (Via "recreate-failed") for a person instead.
//
// That taint is taken BEFORE the recreate, and removed with the reset in
// one compare-and-swap: the machine dials back in while its record still
// names its old tenants, and without the taint a box placed on it before
// the reset (by this Manager or another on the Store) would have its
// tenant erased by that reset. A Manager that dies mid-recreate leaves
// the taint: whether the machine was recreated is unknown, so a person
// decides (Manager.Clear), as after a failed one.
func (m *Manager) recreate(ctx context.Context, mb *member, sp *staticProvider, why string) {
	guard := isolation.Taint{Box: mb.id + "/" + recreateTaint, Via: recreateFailedVia, At: clock()}
	m.mu.Lock()
	gerr := m.taintLocked(ctx, mb.id, guard)
	m.mu.Unlock()
	if err := sp.recreateFn(ctx, mb.id); err != nil {
		m.event(Event{Kind: "member.recreate", Pool: mb.pool, Member: mb.id, Reason: why + ": " + err.Error()})
		reason := "its recreate failed (" + err.Error() + "): the machine is as it was, its history and tenants stand, and a person clears it (Manager.Clear)"
		if gerr != nil {
			reason += " (the taint is NOT saved yet: " + gerr.Error() + "; it is held here and the save is retried)"
		}
		m.event(Event{Kind: "member.taint", Pool: mb.pool, Member: mb.id, Box: guard.Box, Reason: reason})
		return
	}
	m.mu.Lock()
	restore := m.forgetUnsavedLocked(mb.id, map[string]bool{guard.Box: true})
	_, rerr := m.updateLocked(ctx, mb.id, func(r *MachineRecord) error {
		if r.Instance == "" {
			return errUnchanged
		}
		r.Tainted = slices.DeleteFunc(r.Tainted, func(t isolation.Taint) bool { return t.Box == guard.Box })
		r.History = isolation.MachineHistory{ID: mb.id, Since: clock()}
		r.Tenants = nil
		return nil
	})
	if rerr != nil {
		restore() // the record still names its tenants: the taint stays, for a person
	}
	m.notifyLocked()
	m.mu.Unlock()
	reason := why
	if rerr != nil {
		reason += ": recreated, but its record was not reset (" + rerr.Error() + "): it stays tainted " + recreateTaint + " for a person"
	}
	m.event(Event{Kind: "member.recreate", Pool: mb.pool, Member: mb.id, Reason: reason})
}

// scaler scales each provider pool down to Min: an empty member idle past
// its pool's Idle, one past MaxAge or MaxUses, is retired (drained first).
func (m *Manager) scaler() {
	defer m.wg.Done()
	tick := time.Second
	for _, p := range m.pools {
		if p.Idle > 0 {
			tick = min(tick, max(p.Idle/4, 5*time.Millisecond))
		}
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		var retire []*member
		m.mu.Lock()
		now := clock()
		up := map[string]int{}
		for _, mb := range m.liveLocked() {
			if !mb.retiring {
				up[mb.pool]++
			}
		}
		for _, mb := range m.liveLocked() {
			p := m.pools[mb.pool]
			// Not a machine another Manager's box runs on (mb.held), nor one
			// this Manager is not the host admin of: a terminate would end
			// boxes that are not this Manager's (startRetireLocked, retire).
			if staticOf(p.Provider) != nil || mb.retiring || mb.used > 0 || mb.held > 0 || !mb.hostAdmin {
				continue
			}
			rec := m.records[mb.id]
			old := rec != nil && ((p.MaxUses > 0 && rec.History.Uses >= p.MaxUses) || (p.MaxAge > 0 && now.Sub(rec.History.Since) > p.MaxAge))
			idle := p.Idle > 0 && now.Sub(mb.idle) >= p.Idle && up[mb.pool] > p.Min && p.waiting == 0
			if old || idle {
				mb.retiring = true
				if m.startRetireLocked(mb) {
					up[mb.pool]--
					retire = append(retire, mb)
				}
			}
		}
		m.mu.Unlock()
		for _, mb := range retire {
			go m.retire(mb, "idle or spent")
		}
	}
}

// authorize is isolation's: nil fails closed (exactly the Sideways calls
// are denied), a Pending waits on ds, anything but Allow is ErrDenied.
func authorize(ctx context.Context, az isolation.Authorizer, ds *isolation.Decisions, a isolation.Access) error {
	_, err := authorizeDecision(ctx, az, ds, a)
	return err
}

// authorizeDecision is authorize, and the Allow it decided on (its
// Layers, Syscalls, Until), for an ask a member relays (profilemove.go).
func authorizeDecision(ctx context.Context, az isolation.Authorizer, ds *isolation.Decisions, a isolation.Access) (isolation.Decision, error) {
	if az == nil {
		if a.Sideways {
			return isolation.Decision{}, fmt.Errorf("%w: %s on %s: no authorizer is configured, and it crosses an owner boundary", isolation.ErrDenied, a.Op, a.Target)
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	dec, err := az(ctx, a)
	if err != nil {
		return isolation.Decision{}, fmt.Errorf("%w: %s: %v", isolation.ErrDenied, a.Op, err)
	}
	if dec.Verdict == isolation.Pending {
		if ds == nil {
			return isolation.Decision{}, fmt.Errorf("%w: %s: pending with no Decisions to wait on", isolation.ErrDenied, a.Op)
		}
		dec = ds.Await(ctx, dec.ID)
	}
	if dec.Verdict != isolation.Allow {
		if dec.Err != nil {
			// The implementor's typed cause, kept as isolation's
			// authorize keeps it (an *ApprovalDeniedError crosses a link
			// typed).
			return isolation.Decision{}, fmt.Errorf("%w: %s on %s: %w", isolation.ErrDenied, a.Op, a.Target, dec.Err)
		}
		return isolation.Decision{}, fmt.Errorf("%w: %s on %s: %s", isolation.ErrDenied, a.Op, a.Target, dec.Reason)
	}
	return dec, nil
}

// peek is authorize's verdict without waiting on a Pending, for a listing.
func peek(ctx context.Context, az isolation.Authorizer, a isolation.Access) isolation.Verdict {
	if az == nil {
		if a.Sideways {
			return isolation.Deny
		}
		return isolation.Allow
	}
	dec, err := az(ctx, a)
	if err != nil {
		return isolation.Deny
	}
	switch dec.Verdict {
	case isolation.Allow, isolation.Pending:
		return dec.Verdict
	}
	return isolation.Deny
}
