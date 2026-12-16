package trustisolation

// The grant layer (Carl's (d)): trust answers a box's owner-loosen
// request as an async Authorizer.
//
// The flow, for an UpdateProfile that loosens limits, secrets or syscalls
// (OpRaiseLimits, OpSecretsLoosen, OpSyscallsLoosen with Access.Profile)
// by anyone but the host's owner:
//
//  1. Authorize maps the asked layers to trust.Changes (diff.go), starts
//     Trust.Grant on its own goroutine and answers Pending with an id; the
//     host Awaits that id (isolation's Decisions), under the box's syscall
//     lock, bounded by the call's ctx.
//  2. A person approves, maybe narrowed (trust refuses a narrowing that
//     widens, and so does checkApproved here: two checks, so a delegated
//     trust that widened is refused too), denies, or asks to refine.
//  3. The approval's signed form (trust.ParseProfileGrant: DomainProfile,
//     a key of Options.Pins, within that pin's scope) is checked: its id, its box (the call's), its
//     changes. Each asked layer becomes, as approved, a layer of Source
//     grant whose ProfileGrant has the request id, scope
//     box:<instance>/<id> (Access.Instance: box ids restart per host
//     instance, so the scope names the instance too), the
//     signed expiry, the layer's DiffHash and the signed grant as Proof.
//     The Decision is an Allow with those Layers: the host applies them in
//     place of the asked ones, after its own check that they loosen
//     nothing the ask did not, and that each is honoured (VerifyGrant).
//  4. A denial is a Deny whose Err is a *GrantDeniedError (Resubmit, the
//     request id to name with isolation.Resubmitting), which is an
//     *isolation.ApprovalDeniedError, so it crosses a host link typed. A
//     resubmission names a denial of the same box and caller, or it is
//     refused before trust is asked (resubmitOf).
//
// VerifyGrant, at every resolution of the box's profile (each exec, each
// BoxInfo, Explain): the signature by a key of Options.Pins, the grant
// within that pin's scope; the grant's id, scope and
// expiry are the signed ones; the layer, rebuilt from the signed changes
// (its index named in the layer's Name), has the layer's DiffHash. So a
// grant layer copied to another box, edited, extended, or carrying another
// grant's proof is not honoured.
//
// A loosening UpdateSyscalls (Access.Syscalls) is asked the same way; its
// approval is Decision.Syscalls (the narrowed update) and Decision.Until
// (the signed expiry), at which the host denies the approved calls again.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// loosenOps are the owner ops trust answers.
var loosenOps = []string{isolation.OpRaiseLimits, isolation.OpSecretsLoosen, isolation.OpSyscallsLoosen}

// Authorize is the host's Authorizer: the owner-loosen ops of a live box
// to trust, every other call to Options.Authorizer (or isolation's
// default rule: Sideways denied).
func (in *Integration) Authorize(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
	if a.Sideways && slices.Contains(loosenOps, a.Op) && (a.Profile != nil || a.Syscalls != nil) {
		return in.askLoosen(ctx, a)
	}
	if in.o.Authorizer != nil {
		return in.o.Authorizer(ctx, a)
	}
	if a.Sideways {
		return isolation.Decision{Verdict: isolation.Deny, Reason: "it crosses an owner boundary, and no authorizer decides it"}, nil
	}
	return isolation.Decision{Verdict: isolation.Allow}, nil
}

// askLoosen starts the grant ask and answers Pending.
func (in *Integration) askLoosen(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
	if in.ds == nil {
		return isolation.Decision{}, errors.New("trustisolation: not applied to a host config (Apply): no Decisions to answer on")
	}
	if a.Box == "" {
		return isolation.Decision{Verdict: isolation.Deny, Reason: "a loosening that names no box"}, nil
	}
	if a.Instance == "" || strings.Contains(a.Instance, "/") {
		return isolation.Decision{Verdict: isolation.Deny, Reason: "a loosening that names no host instance (Access.Instance): box " + a.Box + " is not unique without it"}, nil
	}
	// The update is trust's own approval already (isolation asks each op
	// an update loosens, the later ones of an earlier op's answer): every
	// layer a grant signed for this box, unexpired. Asking again would
	// page the person twice for one change.
	if in.allGranted(a) {
		return isolation.Decision{Verdict: isolation.Allow, Reason: "approved by trust: every layer is a grant for this box"}, nil
	}
	var asked []trust.Change
	var err error
	if a.Profile != nil {
		asked, err = layersChanges(a.Profile.Layers)
	} else {
		asked, err = syscallChanges(*a.Syscalls)
	}
	if err != nil {
		return isolation.Decision{Verdict: isolation.Deny, Reason: err.Error(), Err: err}, nil
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	id := "trust-grant-" + hex.EncodeToString(b)
	go func() {
		dec := in.grant(ctx, a, asked)
		dec.ID = id
		if ctx.Err() == nil {
			in.ds.Decide(id, dec)
		}
	}()
	return isolation.Decision{Verdict: isolation.Pending, ID: id, Reason: "asked trust"}, nil
}

// grant runs one ask to its Decision.
func (in *Integration) grant(ctx context.Context, a isolation.Access, asked []trust.Change) isolation.Decision {
	deny := func(err error) isolation.Decision {
		return isolation.Decision{Verdict: isolation.Deny, Reason: err.Error(), Err: err}
	}
	of, err := in.resubmitOf(ctx, boxKey(a), a.Who.ID)
	if err != nil {
		return deny(err)
	}
	q := trust.GrantAsk{Diff: asked, Expiry: in.o.GrantExpiry, Reason: askReason(a), ResubmitOf: of,
		Ctx: in.askCtx(boxKey(a), a.Who), OnPending: in.o.OnPending}
	g, err := in.t.Grant(ctx, q)
	if err != nil {
		var d *trust.Denied
		if errors.As(err, &d) {
			if d.Resubmit {
				in.refinable(d.Request, boxKey(a), a.Who.ID)
			}
			return deny(&GrantDeniedError{ApprovalDeniedError: isolation.ApprovalDeniedError{Op: a.Op, Box: a.Box, Request: d.Request,
				Resubmit: d.Resubmit, Reason: d.Reason, Err: err}, Asked: asked})
		}
		return deny(fmt.Errorf("trustisolation: %s on box %s: %w", a.Op, a.Box, err))
	}
	body, exp, err := in.parseGrant(ctx, g.Signed)
	if err != nil {
		return deny(fmt.Errorf("trustisolation: grant %s: %w", g.Request, err))
	}
	switch {
	case body.ID != g.Request:
		return deny(fmt.Errorf("trustisolation: grant %s is signed as %s", g.Request, body.ID))
	case body.Box != boxKey(a):
		return deny(fmt.Errorf("trustisolation: grant %s is for box %s, not %s", g.Request, body.Box, boxKey(a)))
	case !exp.After(in.o.Now()):
		return deny(fmt.Errorf("trustisolation: grant %s expired at %s", g.Request, body.NotAfter))
	case grantNotYet(body, in.o.Now()) != nil:
		return deny(grantNotYet(body, in.o.Now()))
	case exp.After(in.o.Now().Add(in.o.GrantExpiry + time.Minute)):
		return deny(fmt.Errorf("trustisolation: grant %s runs to %s, past the %s asked", g.Request, body.NotAfter, in.o.GrantExpiry))
	}
	// The signed changes are the approval; they must be the ask, narrowed.
	if err := checkApproved(asked, body.Changes); err != nil {
		return deny(err)
	}
	if a.Syscalls != nil {
		u, err := approvedSyscalls(body.Changes)
		if err != nil {
			return deny(err)
		}
		if len(u.Layers) == 0 && u.Mode == "" {
			return deny(fmt.Errorf("trustisolation: grant %s approved none of the update", g.Request))
		}
		return isolation.Decision{Verdict: isolation.Allow, Reason: "approved by trust: grant " + g.Request, Syscalls: &u, Until: exp}
	}
	layers, err := grantLayers(body, exp, g.Signed)
	if err != nil {
		return deny(err)
	}
	if len(layers) == 0 {
		return deny(fmt.Errorf("trustisolation: grant %s approved none of the update", g.Request))
	}
	return isolation.Decision{Verdict: isolation.Allow, Reason: "approved by trust: grant " + g.Request, Layers: layers}
}

// allGranted reports whether a is a profile update whose every layer is
// a grant this host honours on a's box now: trust's signature (VerifyGrant)
// over this box's scope, unexpired.
func (in *Integration) allGranted(a isolation.Access) bool {
	if a.Profile == nil || len(a.Profile.Layers) == 0 {
		return false
	}
	for _, l := range a.Profile.Layers {
		g := l.Grant
		if l.Source != isolation.SourceGrant || g == nil || g.Scope != "box:"+boxKey(a) || !in.o.Now().Before(g.Expires) ||
			g.Diff != l.DiffHash() || in.VerifyGrant(*g, l) != nil {
			return false
		}
	}
	return true
}

// boxKey is the box an ask and a grant name: the host instance's id and
// the box's ("<instance>/box-3"). A box id alone restarts at box-1 in
// every LocalHost instance, so a grant scoped to it would be honoured on
// another host's box-1, or the same host's after a restart, and a new
// box's ask would merge with an old same-named box's waiting one.
func boxKey(a isolation.Access) string { return a.Instance + "/" + a.Box }

// askReason is what the person reads first: the op, the box, the layers'
// own reasons, kept to one printable line.
func askReason(a isolation.Access) string {
	s := fmt.Sprintf("%s on box %s", a.Op, a.Box)
	var why []string
	if a.Profile != nil {
		for _, l := range a.Profile.Layers {
			if r := strings.TrimSpace(l.Reason); r != "" {
				why = append(why, r)
			}
		}
	} else if a.Syscalls != nil {
		for _, l := range a.Syscalls.Layers {
			if r := strings.TrimSpace(l.Reason); r != "" {
				why = append(why, r)
			}
		}
	}
	if len(why) > 0 {
		s += ": " + strings.Join(why, "; ")
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "…"
	}
	return s
}

// grantName is the Name of layer i of grant id: VerifyGrant reads the
// index back from it (a renamed layer is checked against the approved
// layer it names, so a rename buys nothing).
func grantName(id string, i int) string { return fmt.Sprintf("trust grant %s #%d", id, i) }

func grantIndex(id, name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "trust grant "+id+" #")
	if !ok {
		return 0, false
	}
	return strictIndex(rest)
}

// grantLayers is the signed approval as grant layers, in the update's
// order.
func grantLayers(body trust.ProfileGrantBody, exp time.Time, signed string) ([]isolation.ProfileLayer, error) {
	by, err := approvedLayers(body.Changes)
	if err != nil {
		return nil, err
	}
	idx := make([]int, 0, len(by))
	for i := range by {
		idx = append(idx, i)
	}
	slices.Sort(idx)
	var out []isolation.ProfileLayer
	for _, i := range idx {
		l := by[i]
		l.Name = grantName(body.ID, i)
		l.Grant = &isolation.ProfileGrant{ID: body.ID, Scope: "box:" + body.Box, Expires: exp, Diff: l.DiffHash(), Proof: signed}
		out = append(out, l)
	}
	return out, nil
}

// VerifyGrant is HostPolicy.VerifyGrant: a grant layer is honoured only
// when its Proof is signed by a pinned key (Options.Pins, or Keys: a key
// the ring does not pin refreshes it once, within keys.go's limits), within
// that pin's scope, over the same id, scope
// and expiry, and over changes that make exactly this layer. (isolation
// checks the rest itself: the expiry against its clock, the scope against
// the box, Diff against the layer.)
func (in *Integration) VerifyGrant(g isolation.ProfileGrant, l isolation.ProfileLayer) error {
	ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
	defer cancel()
	body, exp, err := in.parseGrant(ctx, g.Proof)
	if err != nil {
		return err
	}
	switch {
	case g.ID != body.ID:
		return fmt.Errorf("the proof is grant %s's", body.ID)
	case g.Scope != "box:"+body.Box:
		return fmt.Errorf("the proof is for box %s, not %s", body.Box, g.Scope)
	case !strings.Contains(body.Box, "/"):
		return fmt.Errorf("the proof names box %s with no host instance", body.Box)
	case !g.Expires.Equal(exp):
		return fmt.Errorf("the proof expires at %s, not %s", body.NotAfter, g.Expires.UTC().Format(time.RFC3339))
	case grantNotYet(body, in.o.Now()) != nil:
		return grantNotYet(body, in.o.Now())
	}
	i, ok := grantIndex(body.ID, l.Name)
	if !ok {
		return fmt.Errorf("the layer's name %q names no layer of grant %s", l.Name, body.ID)
	}
	by, err := approvedLayers(body.Changes)
	if err != nil {
		return err
	}
	want, ok := by[i]
	if !ok {
		return fmt.Errorf("grant %s approved no layer %d", body.ID, i)
	}
	if want.DiffHash() != l.DiffHash() {
		return fmt.Errorf("the layer is not what grant %s approved (diff %s, approved %s)", body.ID, l.DiffHash(), want.DiffHash())
	}
	return nil
}
