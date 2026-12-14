package isolation

// Who may read and clear a host's taints (dun and aw4, 2026-12-13). They
// were the owner's only, so a daemon that clears its own boxes' taints had
// to run as the owner, and the owner flag also showed it every other
// client's boxes. OpTaintRead and OpTaintClear make them grants, asked of
// the Authorizer like every gated call.
//
// The owner is never asked: its reads and clears pass whatever the
// Authorizer says, as they did before there was one to ask. A non-owner is
// Sideways, so with no Authorizer, or one that does not grant, it is
// refused both: the default is exactly the old owner-only one.
//
// Redaction follows the grant. A taint's report names what the box left on
// the machine (pids, argv, paths, addresses). An identity allowed
// OpTaintClear on a box reads that box's taint UNREDACTED: a clear is a
// person saying "I looked, it is safe", and a clear made blind would say it
// without looking. One with only OpTaintRead on a box gets its taint Redacted:
// box ids, Left counts and errors, the same as a non-owner's release
// report. The per-box checks on a read are asked without waiting on a
// Pending (a read never prompts a person); a Pending there is no grant.
//
// Access: Op the Op, Who and Link as for every host call (their Kind says
// which transport), Sideways for a non-owner. A per-box ask carries the
// box: Box, Owner and TargetLabels are the tainted box's (Taint.Owner and
// Taint.Labels, taken at Acquire), so a grant can be scoped to a daemon's
// own boxes or a project's, and two daemons sharing a host each read and
// clear only their own. Target is the box for a clear, and "*" for a read
// (a grant matches a literal "*" rather than an empty Target, which every
// call that names nothing also has).
//
// The read of the whole host is filtered PER BOX, the way MCPList filters
// servers: each taint is asked OpTaintClear (granted: listed unredacted)
// and else OpTaintRead with that box's Box, Owner and labels (granted:
// listed Redacted); a box granted neither is left out. Only when nothing
// is listed is the read asked once more, unscoped (Box, Owner and labels
// empty): its allow is an empty list, its refusal the read's error. That
// ask is how a grant says "this caller may read taints at all": a daemon
// whose own boxes are clean reads [] instead of ErrDenied, and a caller
// granted nothing is refused even when nothing is tainted. An Authorizer
// tells it from a per-box ask by its empty Box.

import "context"

// TaintReadAll is OpTaintRead's Target: the read is of every taint.
const TaintReadAll = "*"

// taintHost is a Host that keeps taints (LocalHost).
type taintHost interface {
	Taints(context.Context) ([]Taint, error)
	ClearTaint(context.Context, string) error
}

// taintAccess is op's Access for who. t names the box (Box, Owner,
// Labels); the zero Taint is the unscoped read of the whole host.
func (s *hostServer) taintAccess(who Identity, op string, t Taint) Access {
	a := Access{Who: who, Link: s.link, Op: op, Target: t.Box, Box: t.Box,
		Owner: t.Owner, TargetLabels: t.Labels, Sideways: !who.Owner}
	if s.forwarding() {
		a.Via = s.link
	}
	if op == OpTaintRead {
		a.Target = TaintReadAll
	}
	return a
}

// clearTaint is host.clear-taint: the owner's, or a grant's on that box.
// The box's owner and labels come from its taint; an untainted box is
// asked with none, so the gate still runs before the host can answer
// ErrNotFound and a refused caller cannot tell an untainted box from a
// forbidden one (a grant scoped by owner refuses both).
func (s *hostServer) clearTaint(ctx context.Context, th taintHost, who Identity, box string) error {
	if !who.Owner {
		all, err := th.Taints(ctx)
		if err != nil {
			return err
		}
		t := Taint{Box: box}
		for _, x := range all {
			if x.Box == box {
				t = x
				break
			}
		}
		if err := authorize(ctx, s.az, s.ds, s.taintAccess(who, OpTaintClear, t)); err != nil {
			return err
		}
	}
	return th.ClearTaint(ctx, box)
}

// taints is host.taints: the owner's whole set; for anyone else, per box,
// the taints it may clear unredacted and those it may read Redacted. With
// none listed it is the unscoped read's answer: [] or its refusal.
func (s *hostServer) taints(ctx context.Context, th taintHost, who Identity) ([]Taint, error) {
	if who.Owner {
		return th.Taints(ctx)
	}
	all, err := th.Taints(ctx)
	if err != nil {
		return nil, err
	}
	out := []Taint{}
	for _, t := range all {
		if peek(ctx, s.az, s.taintAccess(who, OpTaintClear, t)) == Allow {
			t.Report = t.Report.counted()
			out = append(out, t)
		} else if peek(ctx, s.az, s.taintAccess(who, OpTaintRead, t)) == Allow {
			t.Report = t.Report.Redacted()
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		if err := authorize(ctx, s.az, s.ds, s.taintAccess(who, OpTaintRead, Taint{})); err != nil {
			return nil, err
		}
	}
	return out, nil
}
