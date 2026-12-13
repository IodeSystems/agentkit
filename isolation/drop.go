package isolation

// The drop kill (design §8, Spec.Reattach off): when a box's LAST handle
// goes because the link it was served on ended (a drop, host.go's "Drop
// and close"), nobody is left to see the box's jobs, and aw4's default is
// that nothing runs unattended. So every running job is killed: the box's
// own and each workspace's, strays included (Jobs lists them).
//
// It goes through the box's Scope (Jobs, Job, Signal, Wait), the calls any
// box agent already answers, not a new box-agent method: a pinned docker
// image or a lima guest may carry an older agent, and a kill that needed
// a newer one would silently kill nothing there. SIGKILL, not the
// SIGTERM ladder: the job's owner is gone, so there is nobody a graceful
// exit could report to, and Release kills the same way (killAll).
//
// Each job is marked gone BEFORE it is signalled, so its job.main-exit
// (if it is the main job) is already known for what it is when watch
// reads it, and a new handle's Job on it is ErrGone, never a replay of
// a job the caller did not see end.

import (
	"context"
	"fmt"
	"io"
	"slices"
	"syscall"
	"time"
)

// dropKillTimeout bounds one drop kill. A SIGKILLed job is gone in
// milliseconds; what can stall is the box agent's link, and Release (the
// orphan timer's) kills everything anyway.
const dropKillTimeout = 30 * time.Second

func goneKey(ws, job string) string { return ws + "\x00" + job }

// goneErr is ErrGone for a job a drop killed, else nil.
func (b *localBox) goneErr(ws, job string) error {
	b.mu.Lock()
	gone := b.gone[goneKey(ws, job)]
	b.mu.Unlock()
	if !gone {
		return nil
	}
	return fmt.Errorf("isolation: job %s was killed when the box's last link dropped (Spec.Reattach is off): %w", job, ErrGone)
}

// killDropped kills every running job in b, its workspaces' too.
func (b *localBox) killDropped() {
	ctx, cancel := context.WithTimeout(context.Background(), dropKillTimeout)
	defer cancel()
	b.mu.Lock()
	ws := slices.Clone(b.wsOrder)
	b.mu.Unlock()
	b.killJobsIn(ctx, "", b.scope)
	for _, w := range ws {
		b.killJobsIn(ctx, w.spec.Name, w.RemoteScope)
	}
}

// killJobsIn kills sc's running jobs and waits for each (bounded by ctx),
// recording each as job.drop-kill (Job, and Workspace when it is one's).
func (b *localBox) killJobsIn(ctx context.Context, ws string, sc Scope) {
	js, err := sc.Jobs(ctx)
	if err != nil {
		return // a workspace closed meanwhile, or the box is ending
	}
	for _, j := range js {
		if j.Exit != nil {
			continue
		}
		b.mu.Lock()
		if b.gone == nil {
			b.gone = map[string]bool{}
		}
		b.gone[goneKey(ws, j.ID)] = true
		b.mu.Unlock()
		p, err := sc.Job(ctx, j.ID, 0, nil)
		if err != nil {
			continue // it ended meanwhile
		}
		b.h.event(Event{Kind: "job.drop-kill", Access: &Access{Box: b.id}, Job: &j, Workspace: ws})
		_ = p.Signal(syscall.SIGKILL)
		waited := make(chan struct{})
		go func() {
			defer close(waited)
			_, _ = p.Wait()
		}()
		select {
		case <-waited:
		case <-ctx.Done():
		}
		_ = p.Detach()
	}
}

// Job is ErrGone for a workspace job a drop killed, as boxHandle.Job.
func (w *hostWorkspace) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	if err := w.b.goneErr(w.spec.Name, id); err != nil {
		return nil, err
	}
	return w.RemoteScope.Job(ctx, id, from, out)
}
