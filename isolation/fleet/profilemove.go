package fleet

// A live box's profile update (isolation's Host.UpdateProfile, host.profile,
// design §20) and a workspace's move into a new box (Host.MoveWorkspace,
// host.move, design §22) through the fleet: the Manager forwards each to
// the member that holds the box, and the member's host judges it there.
//
// The direction of a profile update, and what a move loosens, is known only
// where the box runs: the member's host resolves the box's profile and
// compares the two boxes. So the Manager cannot ask its own Authorizer
// about a loosening before forwarding (it would be asked blind), and the
// member's Authorizer (ManagerDecides) allows whatever the Manager forwards.
// Between the two, the loosening ops would be nobody's. They are RELAYED:
// while a forwarded host.profile or host.move (or host.syscalls,
// syscalls.go) runs, the member's session puts a relay in the call's ctx,
// and ManagerDecides, asked one of the
// relayed ops (relayedOps: box.profile with its direction labels, and the
// owner ops a loosening is asked as: OpRaiseLimits, OpSecretsLoosen,
// OpSyscallsLoosen, OpMoveLoosen), asks the member's Ceiling and then the
// Manager (member.authorize), which decides it with the fleet's Authorizer
// as the caller of the forwarded call, at the moment and with the labels
// the member's host asks it. Everything else ManagerDecides is asked in
// those calls (box.move, the new box's acquire, box.sideways) the Manager
// asked already before forwarding, as for every forwarded call.
//
// The Manager answers a relayed ask only while a forwarded call on that box
// is in flight to that member (relays): a member cannot use it to prompt
// the fleet's approver at will. The caller is the one the Manager recorded
// for that call, never one the member names; the box's labels are the
// Manager's (only the direction labels, profile.*, limits.* and move.*,
// are the member's); a loosening op is always Sideways. So with no fleet
// Authorizer, a loosening is refused unless the fleet's owner asks it (as
// a LocalHost with none refuses it).
//
// A member host with an Authorizer of its own (not ManagerDecides) decides
// these itself: the fleet's is not asked for them.
//
// A move stays on the box's member: the new box is placed there (its slot
// is the old box's, which the move releases), and a Spec.Target naming
// another member or a pool is refused (ErrNotImplemented). A move between
// two members (carrying the tree over the network) is not built.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
)

// relayedOps are the asks ManagerDecides relays to the Manager during a
// forwarded host.profile, host.move or host.syscalls (syscalls.go).
var relayedOps = map[string]bool{
	"box.profile":              true,
	isolation.OpRaiseLimits:    true,
	isolation.OpSecretsLoosen:  true,
	isolation.OpSyscallsLoosen: true,
	isolation.OpMoveLoosen:     true,
}

// relayKind is the kind of forwarded call a relay is in flight for, and
// relayKindOps the asks each can produce at the member's host: a
// host.profile asks box.profile and the live loosenings of its
// dimensions (profilehost.go), a host.syscalls only OpSyscallsLoosen
// (seccomphost.go), a host.move its liveOps and OpMoveLoosen (move.go's
// moveLoosenings), never box.profile. relayAt refuses a relayed ask its
// in-flight call cannot produce: a compromised member could otherwise show
// the fleet's approver a move-loosen ask, attributed to an honest caller,
// while that caller's host.syscalls ran (security review, R5F-L2).
type relayKind string

const (
	relayProfile  relayKind = "profile"
	relaySyscalls relayKind = "syscalls"
	relayMove     relayKind = "move"
)

var relayKindOps = map[relayKind]map[string]bool{
	relayProfile:  {"box.profile": true, isolation.OpRaiseLimits: true, isolation.OpSecretsLoosen: true, isolation.OpSyscallsLoosen: true},
	relaySyscalls: {isolation.OpSyscallsLoosen: true},
	relayMove:     {isolation.OpMoveLoosen: true, isolation.OpRaiseLimits: true, isolation.OpSecretsLoosen: true, isolation.OpSyscallsLoosen: true},
}

// relayKey carries a session's relay (sessionHost.relaying).
type relayKey struct{}

type relayFunc func(ctx context.Context, a isolation.Access) (isolation.Decision, error)

// relayed is ManagerDecides's relay for a, when ctx carries one and a is
// a relayed op.
func relayed(ctx context.Context, a isolation.Access) (relayFunc, bool) {
	r, ok := ctx.Value(relayKey{}).(relayFunc)
	return r, ok && relayedOps[a.Op]
}

// relayReq is member.authorize's: the ask, and the box (the member's id)
// whose forwarded call it is asked in.
type relayReq struct {
	From   string           `json:"from"`
	Access isolation.Access `json:"access"`
}

// ---- the member's side ----------------------------------------------

// relayResp is member.authorize's answer: the Decision, and a Deny's
// *ApprovalDeniedError (Decision.Err does not cross JSON), so the caller
// of the forwarded call can errors.As the fleet approver's "refine and
// resubmit" as from a LocalHost's own Authorizer.
type relayResp struct {
	isolation.Decision
	Denied *isolation.ApprovalDeniedError `json:"denied,omitempty"`
}

// relaying is ctx with the session's relay for the forwarded call on box
// from: a relayed ask goes to the Ceiling, then to the Manager. ceiled is
// the ops the session asked its Ceiling already for this call (with the
// call's detail): the relay does not ask those again.
func (h sessionHost) relaying(ctx context.Context, from string, ceiled ...string) context.Context {
	return context.WithValue(ctx, relayKey{}, relayFunc(func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		if !slices.Contains(ceiled, a.Op) {
			if err := h.ceil(ctx, a); err != nil {
				return isolation.Decision{Verdict: isolation.Deny, Reason: err.Error()}, nil
			}
		}
		var resp relayResp
		if err := h.ms.peer.Call(ctx, "member.authorize", relayReq{From: from, Access: a}, &resp); err != nil {
			return isolation.Decision{}, fmt.Errorf("the fleet manager: %w", err)
		}
		dec := resp.Decision
		if dec.Verdict == isolation.Pending {
			// The Manager waits on its own Decisions: a Pending that
			// crossed is not one this host can wait on.
			return isolation.Decision{Verdict: isolation.Deny, Reason: "the fleet manager answered pending"}, nil
		}
		if dec.Verdict != isolation.Allow && resp.Denied != nil {
			dec.Err = resp.Denied
		}
		return dec, nil
	}))
}

type profileUpdater interface {
	UpdateProfile(ctx context.Context, box string, u isolation.ProfileUpdate) error
}

// UpdateProfile is host.profile on the member: the session's box only, the
// Ceiling asked host.profile first, and the update's loosenings relayed.
func (h sessionHost) UpdateProfile(ctx context.Context, box string, u isolation.ProfileUpdate) error {
	if !h.mine(box) {
		return notFound(box)
	}
	up, ok := h.m.host.(profileUpdater)
	if !ok {
		return fmt.Errorf("fleet: member: host.profile: %w", isolation.ErrNotImplemented)
	}
	if err := h.ceil(ctx, isolation.Access{Op: "host.profile", Box: box, Target: box, Profile: &u}); err != nil {
		return err
	}
	return up.UpdateProfile(h.relaying(ctx, box), box, u)
}

// MoveWorkspace is host.move on the member: from the session's box, into a
// new box of the session's, which takes the old box's slot. The Ceiling is
// asked the move (OpMove) and the new box's acquire (OpAcquire), as
// Acquire is; the move's loosenings are relayed.
func (h sessionHost) MoveWorkspace(ctx context.Context, from isolation.WorkspaceRef, spec isolation.Spec, opts isolation.MoveOptions) (isolation.Box, isolation.MoveReport, error) {
	if !h.mine(from.Box) {
		return nil, isolation.MoveReport{}, notFound(from.Box)
	}
	mv, ok := h.m.host.(isolation.WorkspaceMover)
	if !ok {
		return nil, isolation.MoveReport{}, fmt.Errorf("fleet: member: host.move: %w", isolation.ErrNotImplemented)
	}
	h.m.mu.Lock()
	d := h.ms.draining || h.m.adminDrain != nil || !h.m.preempted.IsZero() || h.m.upDrain
	h.m.mu.Unlock()
	if d {
		return nil, isolation.MoveReport{}, fmt.Errorf("fleet: member: %w", isolation.ErrDraining)
	}
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpMove, Box: from.Box, Target: from.Box}); err != nil {
		return nil, isolation.MoveReport{}, err
	}
	asked := spec.Redacted()
	if err := h.ceil(ctx, isolation.Access{Op: isolation.OpAcquire, Spec: &asked, Policy: spec.Policy, TargetLabels: spec.Labels}); err != nil {
		return nil, isolation.MoveReport{}, err
	}
	// The new box is counted against Slots as an Acquire's is, less the
	// old box's slot, which the move gives it (the old box is released
	// once the new one holds the tree).
	h.m.mu.Lock()
	if n, slots := len(h.m.owners)+h.m.reserved-1, h.m.slots(); n >= slots {
		h.m.mu.Unlock()
		return nil, isolation.MoveReport{}, &isolation.AtCapacityError{Name: slotsCapacity,
			Reason: fmt.Sprintf("fleet member is full: %d of its %d slots are taken besides the moved box, across every manager", n, slots)}
	}
	h.m.reserved++
	h.m.mu.Unlock()
	b, rep, err := mv.MoveWorkspace(h.relaying(ctx, from.Box), from, spec, opts)
	h.m.mu.Lock()
	h.m.reserved--
	if b != nil {
		h.m.owners[b.ID()] = h.ms.owner()
	}
	ss := h.m.sessions
	h.m.mu.Unlock()
	if b != nil {
		for _, ms := range ss {
			if ms != h.ms {
				signal(ms.load)
			}
		}
	}
	return b, rep, err
}

// ---- the manager's side ---------------------------------------------

// relayCall is a forwarded call in flight on a member's box, for the asks
// the member relays (member.authorize): its caller, its kind (the asks it
// can produce, relayKindOps) and the denied request it refines
// (isolation.ResubmitOf of the Manager's own ctx for the call: the member's
// relayed ask does not carry it, and is not trusted to name one).
type relayCall struct {
	who, link isolation.Identity
	pb        *placed
	kind      relayKind
	resubmit  string
}

// relayBegin records a forwarded call of kind on pb at mb; the func ends it.
func (m *Manager) relayBegin(ctx context.Context, mb *member, pb *placed, kind relayKind) func() {
	rc := &relayCall{who: isolation.IdentityFrom(ctx), link: isolation.LinkFrom(ctx), pb: pb, kind: kind, resubmit: isolation.ResubmitOf(ctx)}
	m.mu.Lock()
	if mb.relays == nil {
		mb.relays = map[string][]*relayCall{}
	}
	mb.relays[pb.inner] = append(mb.relays[pb.inner], rc)
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		rs := mb.relays[pb.inner]
		for i, r := range rs {
			if r == rc {
				rs = append(rs[:i:i], rs[i+1:]...)
				break
			}
		}
		if len(rs) == 0 {
			delete(mb.relays, pb.inner)
		} else {
			mb.relays[pb.inner] = rs
		}
	}
}

// directionPrefixes are the TargetLabels a relayed ask carries from the
// member: the direction of the change, measured there.
var directionPrefixes = []string{"profile.", "limits.", "move."}

func isDirection(k string) bool {
	for _, p := range directionPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// relayAt is member.authorize from mb: the ask decided by the fleet's
// Authorizer as the caller of the forwarded call it was asked in.
func (m *Manager) relayAt(ctx context.Context, mb *member, raw json.RawMessage) (relayResp, error) {
	var in relayReq
	if err := json.Unmarshal(raw, &in); err != nil {
		return relayResp{}, err
	}
	a := in.Access
	if !relayedOps[a.Op] {
		return relayResp{}, fmt.Errorf("fleet: member.authorize: %s is not an op a member relays: %w", a.Op, isolation.ErrDenied)
	}
	m.mu.Lock()
	rs := mb.relays[in.From]
	var rc *relayCall
	fits, resubmit := false, ""
	for _, r := range rs {
		if rc != nil && (r.who != rc.who || r.link != rc.link) {
			m.mu.Unlock()
			return relayResp{Decision: isolation.Decision{Verdict: isolation.Deny, Reason: "two callers' forwarded calls are in flight on the box: the ask is not one caller's"}}, nil
		}
		rc = r
		if relayKindOps[r.kind][a.Op] {
			// The refined request is the one call's that can ask this
			// op; two such calls naming different ones name neither.
			if !fits {
				resubmit = r.resubmit
			} else if resubmit != r.resubmit {
				resubmit = ""
			}
			fits = true
		}
	}
	m.mu.Unlock()
	if rc == nil {
		return relayResp{}, fmt.Errorf("fleet: member.authorize: no forwarded call on box %s is in flight to member %s: %w", in.From, mb.id, isolation.ErrDenied)
	}
	if !fits {
		return relayResp{}, fmt.Errorf("fleet: member.authorize: %s is not an op the forwarded call in flight on box %s can ask: %w", a.Op, in.From, isolation.ErrDenied)
	}
	if resubmit != "" {
		ctx = isolation.Resubmitting(ctx, resubmit)
	}
	pb := rc.pb
	labels := map[string]string{}
	for k, v := range pb.labels {
		if !isDirection(k) {
			labels[k] = v // the acquirer's words never pre-answer a direction
		}
	}
	for k, v := range a.TargetLabels {
		if isDirection(k) {
			labels[k] = v
		}
	}
	target := a.Target
	switch {
	case target == pb.inner:
		target = pb.id
	case target != "" && a.Op != "box.profile":
		target = mb.id + "/" + target // a move's new box, as the Manager will name it
	}
	sideways := true // an owner op asked of anyone but the fleet's owner
	if a.Op == "box.profile" {
		sideways = sidewaysFor(rc.who, pb)
	}
	ask := isolation.Access{Who: rc.who, Link: rc.link, Op: a.Op, Box: pb.id, Instance: m.instance, Workspace: a.Workspace,
		Target: target, Owner: pb.owner, Sideways: sideways, TargetLabels: labels, TargetGuarantees: a.TargetGuarantees,
		TargetProvided: a.TargetProvided, Profile: a.Profile, Syscalls: a.Syscalls}
	dec, err := authorizeDecision(ctx, m.cfg.Authorizer, m.cfg.Decisions, ask)
	if err != nil {
		// The approver's typed denial (a refine-and-resubmit) goes back
		// with its fields, to reach the forwarded call's caller typed.
		var ad *isolation.ApprovalDeniedError
		errors.As(err, &ad)
		return relayResp{Decision: isolation.Decision{Verdict: isolation.Deny, Reason: "the fleet manager: " + err.Error()}, Denied: ad}, nil
	}
	return relayResp{Decision: isolation.Decision{Verdict: isolation.Allow, Reason: dec.Reason, Layers: dec.Layers, Syscalls: dec.Syscalls, Until: dec.Until}}, nil
}

// UpdateProfile is host.profile on a fleet box: forwarded to its member as
// the caller, where the box's host judges it (isolation's
// LocalHost.UpdateProfile) and asks its loosenings here (relayed). A
// caller sideways to the box is asked OpSideways first, here.
func (m *Manager) UpdateProfile(ctx context.Context, id string, u isolation.ProfileUpdate) error {
	pb, err := m.placedOf(id)
	if err != nil {
		return err
	}
	who := isolation.IdentityFrom(ctx)
	if sidewaysFor(who, pb) {
		if err := m.owns(ctx, pb, "profile"); err != nil {
			return err
		}
	}
	mb := m.memberOf(pb)
	if mb == nil {
		member, _, _ := splitID(id)
		return &mcpmgr.HostUnavailableError{Host: member, Err: isolation.ErrClosed}
	}
	defer m.relayBegin(ctx, mb, pb, relayProfile)()
	return mb.rh.UpdateProfile(ctx, pb.inner, u)
}

// MoveWorkspace is host.move on a fleet box: the new box is placed on the
// old one's member, in its slot, after the fleet's asks (the move as the
// box's owner op, and the new box's as an Acquire's: OpAcquire, each
// SecretRef's OpSecretUse, manager refs resolved here), and the move runs
// there, its loosenings asked here (relayed). The old box ends with the
// move's release report, its after-policy applied as at a Release.
func (m *Manager) MoveWorkspace(ctx context.Context, from isolation.WorkspaceRef, spec isolation.Spec, opts isolation.MoveOptions) (isolation.Box, isolation.MoveReport, error) {
	if err := checkSpec(spec); err != nil {
		return nil, isolation.MoveReport{}, err
	}
	pa, err := m.placedOf(from.Box)
	if err != nil {
		return nil, isolation.MoveReport{}, err
	}
	if err := m.owns(ctx, pa, "move"); err != nil {
		return nil, isolation.MoveReport{}, err
	}
	mb := m.memberOf(pa)
	if mb == nil {
		member, _, _ := splitID(from.Box)
		return nil, isolation.MoveReport{}, &mcpmgr.HostUnavailableError{Host: member, Err: isolation.ErrClosed}
	}
	if t := spec.Target; t != "" && t != "member:"+mb.id && t != mb.id {
		return nil, isolation.MoveReport{}, fmt.Errorf("fleet: move %s: Spec.Target %s: a move stays on the box's member (%s); a move between members is not built: %w",
			pa.id, t, mb.id, isolation.ErrNotImplemented)
	}
	spec.Target = ""
	who := isolation.IdentityFrom(ctx)
	mgrRefs, _ := isolation.SplitSecretRefs(spec.SecretRefs)
	spec, env, files, err := m.acquireAsk(ctx, spec, "move", pa)
	if err != nil {
		return nil, isolation.MoveReport{}, err
	}

	// The new box takes the old one's slot: checked as if it were free,
	// then reserved (a use, a tenant) as an Acquire's. The tenant is the
	// old box's owner, not the mover: the new box is the owner's (its asks
	// are made with that owner, acquireAsk), so Reuse is the owner's to
	// meet, on this member only, and the record names the owner as the
	// box's tenant. Judged by the mover, a Sideways move with ReuseOwner
	// was refused on the member that ran the owner's box, and one that got
	// through recorded a tenant that never owned a box there.
	var c candidate
	for tries := 0; ; tries++ {
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			return nil, isolation.MoveReport{}, isolation.ErrClosed
		}
		if m.handover {
			m.mu.Unlock()
			return nil, isolation.MoveReport{}, fmt.Errorf("fleet: this manager handed over: %w", isolation.ErrDraining)
		}
		mb.used--
		cc, r := m.checkLocked(mb, spec, pa.owner)
		mb.used++
		if r != nil {
			m.mu.Unlock()
			return nil, isolation.MoveReport{}, &PlacementError{Spec: "member:" + mb.id, Reasons: []string{r.reason}}
		}
		err := m.useLocked(ctx, mb, spec, pa.owner)
		if errors.Is(err, errRetry) && tries < 3 {
			m.mu.Unlock()
			continue
		}
		if err != nil {
			m.mu.Unlock()
			return nil, isolation.MoveReport{}, err
		}
		cc.reserveGPUsLocked()
		c = cc
		pa.releasing++
		mb.inflight++
		mb.acquires++
		m.mu.Unlock()
		break
	}
	m.event(Event{Kind: "box.place", Pool: mb.pool, Member: mb.id, Reason: "move from " + pa.id})
	actx := ctx
	if len(env) > 0 || len(files) > 0 {
		actx = isolation.WithResolvedSecrets(ctx, env, files)
	}
	done := m.relayBegin(ctx, mb, pa, relayMove)
	b, rep, err := mb.rh.MoveWorkspace(actx, isolation.WorkspaceRef{Box: pa.inner, Workspace: from.Workspace}, c.fwd, opts)
	done()
	m.mu.Lock()
	mb.inflight--
	pa.releasing--
	early := pa.endRep
	if pa.releasing == 0 {
		pa.endRep = nil
	}
	m.mu.Unlock()
	rep.From = pa.id
	// unplaced gives the new box's reservation back.
	unplaced := func() {
		if c.gres != nil {
			m.mu.Lock()
			delete(mb.gpus, c.gres)
			m.mu.Unlock()
		}
		m.unuse(mb)
	}
	endOld := func() {
		switch {
		case rep.Released != nil && rep.Released.Box != "":
			full := *rep.Released
			full.Box = pa.id
			m.ended(pa, full, "moved")
			if !who.Owner {
				full = full.Redacted()
			}
			rep.Released = &full
		case early != nil:
			m.ended(pa, early.Report, early.Why)
		}
	}
	if b == nil {
		unplaced()
		endOld()
		return nil, rep, err
	}
	if strings.Contains(b.ID(), "/") {
		_ = b.Close()
		ev := m.releaseAt(mb, b.ID(), "its id has a /, which no Manager id can carry")
		unplaced()
		m.event(ev)
		endOld()
		return nil, rep, errors.Join(err, fmt.Errorf("fleet: member %s named its box %q: a box id with a / is refused", mb.id, b.ID()))
	}
	id := mb.id + "/" + b.ID()
	pb := &placed{id: id, m: mb, inner: b.ID(), owner: pa.owner, labels: maps.Clone(spec.Labels), after: c.after, gres: c.gres, mgrRefs: mgrRefs}
	m.mu.Lock()
	if pb.gres != nil {
		pb.gres.box = id
	}
	m.boxes[id] = pb
	m.mu.Unlock()
	rep.To = id
	endOld()
	return &fleetBox{Box: b, m: m, pb: pb}, rep, err
}

var (
	_ profileUpdater           = (*Manager)(nil)
	_ isolation.WorkspaceMover = (*Manager)(nil)
	_ profileUpdater           = sessionHost{}
	_ isolation.WorkspaceMover = sessionHost{}
)
