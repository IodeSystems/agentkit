package isolation

// Changing a running box's limits (Box.SetLimits), by direction.
//
// A box's limits are a decision made when it was acquired: the Spec's
// Limits, under the host's own ceiling (HostPolicy.MaxLimits), decided by
// the Authorizer as OpAcquire. box.setlimits used to set whatever was
// asked, and the Authorizer was asked only "set these values" (Target
// Limits.String), never "up or down from what": a link let resize a box
// could LIFT it past what its acquire was granted, and an Authorizer could
// tell that only by keeping its own copy of every box's limits. So the
// two directions are two ops:
//
//   - lowering (tightening) any field is OpSetLimits, as before: it can
//     starve the box (shrink its memory to an OOM), so it is still the
//     owner's, or a grant's;
//   - raising (loosening) any field is OpRaiseLimits: the same rule as
//     every loosening (the seccomp loosen op's): the owner's own call
//     passes, anyone else's is Sideways, so with no Authorizer it is
//     refused, and a fleet member's Ceiling is asked it. A request that
//     raises one field and lowers another is a raise: the op is decided by
//     the loosest thing it does.
//
// "Raise" is measured against the box's CURRENT limits, which start as the
// Acquire-time ones, so a raise past the acquired limits is always one and
// so is restoring a limit a lowering took. A field asked as 0 is left as it
// is (Limits' zero is unset), so no call removes a limit; a negative value
// is refused rather than written. Setting a limit on a field the box had
// none on is a lowering (from unlimited); for cpu_weight the unset value is
// the kernel's 100.
//
// The Access carries the direction itself, so an Authorizer (dun's
// isopolicy) can deny raises to sessions without parsing Target: for every
// field the call changes, TargetLabels has
//
//	limits.<field>      = "raise" | "lower"
//	limits.<field>.from = the current value ("max": unlimited)
//	limits.<field>.to   = the asked value
//
// with <field> memory_high, memory_max, cpu_weight, pids or cpu_max
// (Limits.String's names). cpu_max is a ceiling like the memory fields and
// pids: unset is unlimited ("max"), so setting one where there was none is
// a lowering, and HostPolicy.MaxLimits.CPUMax refuses a box with none. They are added to the box's own labels, and any box label under
// "limits." is dropped from that Access first: a box's labels are its
// acquirer's words, and must not be able to pre-answer the direction.
//
// Two refusals no Authorizer can lift, made at the host that owns the box:
//
//   - HostPolicy.MaxLimits: a value above the host's ceiling is refused for
//     everyone, the owner included (the ceiling is the person's who
//     configured the host, not a caller's);
//   - the claims the box was handed out with stay true. A memory medium
//     (the memory scratch, the box's memory dir: BoxMemory) was accepted
//     only because size <= MemoryMax - max(256 MiB, MemoryMax/10) held
//     (memoryFits, design §16 rule 4, limits.cgroup's Basis): a lowering of
//     MemoryMax that breaks it would turn the promised ENOSPC into the OOM
//     killer, so it is refused, naming the tmpfs and the sizes.
//
// Each attempt is a "box.setlimits" event on the host (OnEvent), with the
// op and the per-field from/to labels, and Denied when it was refused.

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// limitDir is the direction of one field's change.
const (
	limitRaise = "raise"
	limitLower = "lower"
)

// limitLabelPrefix is the TargetLabels namespace of a limits change.
const limitLabelPrefix = "limits."

// limitChange is one field a SetLimits changes.
type limitChange struct {
	field    string
	from, to int64
	raise    bool
}

// limitFields is Limits by field name, in Limits.String's order.
func limitFields(l Limits) [5]struct {
	name string
	v    int64
} {
	return [5]struct {
		name string
		v    int64
	}{{"memory_high", l.MemoryHigh}, {"memory_max", l.MemoryMax}, {"cpu_weight", l.CPUWeight}, {"pids", l.Pids}, {"cpu_max", l.CPUMax}}
}

// limitOrder is a field's value as a point on its "how loose" scale: unset
// is unlimited (the most) for a ceiling, and the kernel default for
// cpu.weight, a share and not a ceiling.
func limitOrder(field string, v int64) int64 {
	if v != 0 {
		return v
	}
	if field == "cpu_weight" {
		return 100
	}
	return math.MaxInt64
}

// limitText is a value as the labels spell it.
func limitText(field string, v int64) string {
	if v == 0 {
		if field == "cpu_weight" {
			return "100"
		}
		return "max"
	}
	return strconv.FormatInt(v, 10)
}

// limitChanges is what asking asked of a box whose limits are cur does:
// each field that changes, and whether any of them rises. A negative value
// is refused: it is no limit, and no call removes one.
func limitChanges(cur, asked Limits) ([]limitChange, bool, error) {
	cf, af := limitFields(cur), limitFields(asked)
	var out []limitChange
	raise := false
	for i := range af {
		to := af[i].v
		if to < 0 {
			return nil, false, fmt.Errorf("isolation: SetLimits: %s=%d: a limit is a positive value (0 leaves the field as it is; no call removes a limit)", af[i].name, to)
		}
		if to == 0 || to == cf[i].v {
			continue
		}
		c := limitChange{field: af[i].name, from: cf[i].v, to: to}
		c.raise = limitOrder(c.field, to) > limitOrder(c.field, c.from)
		raise = raise || c.raise
		out = append(out, c)
	}
	return out, raise, nil
}

// limitsOp is the op a change is decided as.
func limitsOp(raise bool) string {
	if raise {
		return OpRaiseLimits
	}
	return OpSetLimits
}

// limitLabels is box's labels with the change's direction labels, box's
// own "limits." labels dropped.
func limitLabels(box map[string]string, cs []limitChange) map[string]string {
	out := make(map[string]string, len(box)+3*len(cs))
	for k, v := range box {
		if !strings.HasPrefix(k, limitLabelPrefix) {
			out[k] = v
		}
	}
	for _, c := range cs {
		dir := limitLower
		if c.raise {
			dir = limitRaise
		}
		k := limitLabelPrefix + c.field
		out[k] = dir
		out[k+".from"] = limitText(c.field, c.from)
		out[k+".to"] = limitText(c.field, c.to)
	}
	return out
}

// mergeLimits is cur with asked's set fields.
func mergeLimits(cur, asked Limits) Limits {
	if asked.MemoryHigh != 0 {
		cur.MemoryHigh = asked.MemoryHigh
	}
	if asked.MemoryMax != 0 {
		cur.MemoryMax = asked.MemoryMax
	}
	if asked.CPUWeight != 0 {
		cur.CPUWeight = asked.CPUWeight
	}
	if asked.Pids != 0 {
		cur.Pids = asked.Pids
	}
	if asked.CPUMax != 0 {
		cur.CPUMax = asked.CPUMax
	}
	return cur
}

// limitsUnder refuses limits l (a box's whole limits: an Acquire's, or a
// SetLimits' result) with a field above the ceiling max, an unset field
// included where unset is above it (unlimited memory or pids; cpu_weight's
// kernel 100).
func limitsUnder(max, l Limits) error {
	mf, lf := limitFields(max), limitFields(l)
	for i := range mf {
		if mf[i].v <= 0 {
			continue
		}
		if limitOrder(lf[i].name, lf[i].v) > mf[i].v {
			return &HostPolicyError{Rule: "MaxLimits", Reason: fmt.Sprintf("%s=%s is above the host's ceiling %s=%d (a limit no grant lifts: the host's person sets it)",
				lf[i].name, limitText(lf[i].name, lf[i].v), mf[i].name, mf[i].v)}
		}
	}
	return nil
}

// limitsDecidedKey carries the limits a wire gate decided a SetLimits'
// direction against (withLimitsDecided).
type limitsDecidedKey struct{}

// withLimitsDecided is ctx noting that the SetLimits it carries was decided
// as a change from cur. The host that owns the box refuses it when the box's
// limits are no longer cur: two calls in flight could otherwise both be
// decided as lowerings from the same value, and the second land as a raise
// over the first.
func withLimitsDecided(ctx context.Context, cur Limits) context.Context {
	return context.WithValue(ctx, limitsDecidedKey{}, cur)
}

func limitsDecided(ctx context.Context) (Limits, bool) {
	l, ok := ctx.Value(limitsDecidedKey{}).(Limits)
	return l, ok
}

// curLimits is the box's limits now: the Spec's until a SetLimits.
func (b *localBox) curLimits() Limits {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limits != nil {
		return *b.limits
	}
	return b.spec.Limits
}

// setLimits is Box.SetLimits on the host that owns the box: the ceiling,
// the claims, then the driver, one call at a time per box, each recorded.
func (b *localBox) setLimits(ctx context.Context, asked Limits) (err error) {
	b.lmu.Lock()
	defer b.lmu.Unlock()
	cur := b.curLimits()
	cs, raise, cerr := limitChanges(cur, asked)
	a := Access{Who: IdentityFrom(ctx), Link: linkFrom(ctx), Via: viaFrom(ctx), Op: limitsOp(raise), Box: b.id,
		Target: asked.String(), Owner: b.owner, TargetLabels: limitLabels(nil, cs)}
	defer func() {
		ev := Event{Kind: "box.setlimits", Access: &a}
		if err != nil {
			ev.Denied = err.Error()
		}
		b.h.event(ev)
	}()
	if cerr != nil {
		return cerr
	}
	if d, ok := limitsDecided(ctx); ok && d != cur {
		return fmt.Errorf("isolation: box %s: its limits changed (%q, now %q) after this SetLimits was decided: ask again: %w", b.id, d.String(), cur.String(), ErrBusy)
	}
	if len(cs) == 0 {
		return nil
	}
	next := mergeLimits(cur, asked)
	if err := limitsUnder(b.h.cfg.Policy.MaxLimits, next); err != nil {
		return err
	}
	if err := b.keepsClaims(next); err != nil {
		return err
	}
	if err := b.profileLimits(ctx, next); err != nil {
		return err
	}
	if err := b.st.SetLimits(asked); err != nil {
		return err
	}
	b.mu.Lock()
	b.limits = &next
	b.mu.Unlock()
	return nil
}

// keepsClaims refuses limits l that would make what the box was handed out
// with false: a memory medium's headroom under MemoryMax (memoryFits).
func (b *localBox) keepsClaims(l Limits) error {
	if b.mem.Dir == "" || l.MemoryMax <= 0 {
		return nil
	}
	if err := memoryFits(b.mem.Size, l.MemoryMax); err != nil {
		return fmt.Errorf("isolation: box %s: MemoryMax %s would break its memory tmpfs %s (%s): %v: %w",
			b.id, humanBytes(l.MemoryMax), b.mem.Dir, humanBytes(b.mem.Size), err, ErrDenied)
	}
	return nil
}
