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
// without looking. One with only OpTaintRead gets every taint Redacted:
// box ids, Left counts and errors, the same as a non-owner's release
// report. The per-box clear check on a read is asked without waiting on a
// Pending (a read never prompts a person); a Pending there is no grant.
//
// Access: Op the Op, Who and Link as for every host call (their Kind says
// which transport), Sideways for a non-owner. Target is the box for a
// clear (and Box too), and "*" for the read, which is of the whole host:
// a grant matches a literal "*" rather than an empty Target, which every
// call that names nothing also has.

import "context"

// TaintReadAll is OpTaintRead's Target: the read is of every taint.
const TaintReadAll = "*"

// taintHost is a Host that keeps taints (LocalHost).
type taintHost interface {
	Taints(context.Context) ([]Taint, error)
	ClearTaint(context.Context, string) error
}

func (s *hostServer) taintAccess(who Identity, op, box string) Access {
	a := Access{Who: who, Link: s.link, Op: op, Target: box, Box: box, Sideways: !who.Owner}
	if op == OpTaintRead {
		a.Target, a.Box = TaintReadAll, ""
	}
	return a
}

// clearTaint is host.clear-taint: the owner's, or a grant's on that box.
// The gate runs before the host is asked, so a refused caller cannot tell
// an untainted box from a forbidden one.
func (s *hostServer) clearTaint(ctx context.Context, th taintHost, who Identity, box string) error {
	if !who.Owner {
		if err := authorize(ctx, s.az, s.ds, s.taintAccess(who, OpTaintClear, box)); err != nil {
			return err
		}
	}
	return th.ClearTaint(ctx, box)
}

// taints is host.taints: the owner's whole set; for anyone else the taints
// it may clear, unredacted, and the rest Redacted when it may read. With
// neither grant it is the read's refusal, even when nothing is tainted.
func (s *hostServer) taints(ctx context.Context, th taintHost, who Identity) ([]Taint, error) {
	if who.Owner {
		return th.Taints(ctx)
	}
	readErr := authorize(ctx, s.az, s.ds, s.taintAccess(who, OpTaintRead, ""))
	all, err := th.Taints(ctx)
	if err != nil {
		return nil, err
	}
	out := []Taint{}
	for _, t := range all {
		if peek(ctx, s.az, s.taintAccess(who, OpTaintClear, t.Box)) == Allow {
			t.Report = t.Report.counted()
			out = append(out, t)
		} else if readErr == nil {
			t.Report = t.Report.Redacted()
			out = append(out, t)
		}
	}
	if readErr != nil && len(out) == 0 {
		return nil, readErr
	}
	return out, nil
}
