package fleet

// A box placed on a member, as the Manager hands it out: the member's box
// (a RemoteHost handle opened for the caller) with the Manager's id, its
// machine's history, the Attestor's guarantees in Provided, the manager's
// secret refs resolved at each exec, and box.preempted in its events when
// the member's machine is going away.

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

type fleetBox struct {
	isolation.Box
	m  *Manager
	pb *placed
}

var _ isolation.Dropper = (*fleetBox)(nil)

func (b *fleetBox) ID() string { return b.pb.id }

// Drop is the caller's drop carried to the member (isolation.Dropper):
// the member's box is a RemoteHost one, which sends box.drop, so the
// member's LocalHost does what it does when a direct client's link drops
// (jobs killed unless Spec.Reattach). Without it, a ServeHost serving the
// Manager could only Close the box, and the jobs ran on.
func (b *fleetBox) Drop() error { return isolation.DropBox(b.Box) }

func (b *fleetBox) Info(ctx context.Context) (isolation.BoxInfo, error) {
	bi, err := b.Box.Info(ctx)
	if err != nil {
		return isolation.BoxInfo{}, err
	}
	b.m.mu.Lock()
	mb := b.pb.m
	b.m.mu.Unlock()
	return b.m.boxInfo(mb, bi), nil
}

// Exec resolves the exec's manager refs here and sends their values; the
// member refs go on as refs, to the member's own resolver.
func (b *fleetBox) Exec(ctx context.Context, spec isolation.ExecSpec) (isolation.Process, error) {
	spec, err := b.m.execSecrets(ctx, b.pb, "", spec)
	if err != nil {
		return nil, err
	}
	return b.Box.Exec(ctx, spec)
}

func (b *fleetBox) Workspace(ctx context.Context, spec isolation.WorkspaceSpec) (isolation.Workspace, error) {
	w, err := b.Box.Workspace(ctx, spec)
	if err != nil {
		return nil, err
	}
	return &fleetWorkspace{Workspace: w, b: b}, nil
}

// Events is the member's record of the box, with a box.preempted (its
// Deadline when the machine goes) when the member is preempted: now, if
// it was already, else when it is. The notice is the fleet's, not the
// box's record: its Seq is 0.
func (b *fleetBox) Events(ctx context.Context, from int64, fn func(isolation.Event)) error {
	var mu sync.Mutex
	safe := func(ev isolation.Event) {
		mu.Lock()
		defer mu.Unlock()
		fn(ev)
	}
	b.m.mu.Lock()
	mb := b.pb.m
	b.m.mu.Unlock()
	unsub := b.m.onPreempt(mb, func(dl time.Time) {
		safe(isolation.Event{Kind: "box.preempted", Time: clock(), Deadline: dl, Access: &isolation.Access{Box: b.pb.id}})
	})
	defer unsub()
	return b.Box.Events(ctx, from, safe)
}

type fleetWorkspace struct {
	isolation.Workspace
	b *fleetBox
}

func (w *fleetWorkspace) Exec(ctx context.Context, spec isolation.ExecSpec) (isolation.Process, error) {
	spec, err := w.b.m.execSecrets(ctx, w.b.pb, w.Name(), spec)
	if err != nil {
		return nil, err
	}
	return w.Workspace.Exec(ctx, spec)
}

// execSecrets is ex with every SecretRef decided (OpSecretUse, by the
// Manager's Authorizer, unless a served exec.start decided it already) and
// its manager refs resolved into Secrets and SecretFiles: what goes on to
// the member, with only member refs left as refs.
func (m *Manager) execSecrets(ctx context.Context, pb *placed, ws string, ex isolation.ExecSpec) (isolation.ExecSpec, error) {
	if len(ex.SecretRefs) == 0 {
		return ex, nil
	}
	if !isolation.SecretRefsAuthorized(ctx) {
		who := isolation.IdentityFrom(ctx)
		sideways := sidewaysFor(who, pb)
		for _, r := range ex.SecretRefs {
			if err := authorize(ctx, m.cfg.Authorizer, m.cfg.Decisions, isolation.Access{Who: who, Link: isolation.LinkFrom(ctx),
				Op: isolation.OpSecretUse, Box: pb.id, Workspace: ws, Target: r.Ref, Owner: pb.owner, Sideways: sideways,
				TargetLabels: pb.labels}); err != nil {
				return isolation.ExecSpec{}, err
			}
		}
	}
	mgr, mem := isolation.SplitSecretRefs(ex.SecretRefs)
	env, files, err := isolation.ResolveSecretRefs(isolation.WithBoxID(ctx, m.instance+"/"+pb.id), m.cfg.Secrets, mgr)
	if err != nil {
		return isolation.ExecSpec{}, err
	}
	out := ex
	out.SecretRefs = mem
	out.Secrets = append(slices.Clone(ex.Secrets), env...)
	if len(files) > 0 {
		out.SecretFiles = maps.Clone(ex.SecretFiles)
		if out.SecretFiles == nil {
			out.SecretFiles = map[string]string{}
		}
		for p, v := range files {
			if _, dup := out.SecretFiles[p]; dup {
				return isolation.ExecSpec{}, fmt.Errorf("fleet: secret file %s is both a SecretRef's and in SecretFiles", p)
			}
			out.SecretFiles[p] = v
		}
	}
	return out, nil
}
