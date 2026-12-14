package isolation

// Removing a container that another remover may be removing too.
//
// More than one remover can reach the same container on one daemon: the
// reaper of every Driver on it (reapDead) and every prune pass take a dead
// instance's containers, a box's release removes its own while its --rm
// is in flight, and two hosts (dun and aw4, or two test binaries) share a
// rootless daemon. The daemon answers the second "rm" of a container it
// is already removing with "removal of container X is already in
// progress", and the one after that with "no such container". Both are
// the outcome the caller asked for, reached by someone else: what the
// caller wants is "gone", not "I was the one who removed it". Reporting
// the first as an error made a prune or a reap fail (and a release report
// a leak) because a peer was faster; ignoring it outright would report a
// container gone that is not yet (the removal can still fail, and a
// volume it holds is still in use). So an in-progress answer is waited
// out: the container is asked about until the daemon says it is not
// there, bounded by removeWait, and only one that outlives the bound (or
// any other refusal) is an error.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// removeWait bounds how long a remover waits for another's removal of the
// same container to finish. A removal deletes the writable layer, which
// on a slow disk takes seconds; past this it is stuck, and saying so is
// the useful answer.
const removeWait = 30 * time.Second

// removePoll is how often a waited-out removal is checked.
const removePoll = 100 * time.Millisecond

// removalInProgress reports whether err is docker saying another removal
// of the container is under way.
func removalInProgress(err error) bool {
	var de *dockerError
	return errors.As(err, &de) && strings.Contains(strings.ToLower(de.Msg), "already in progress")
}

// removeContainers runs `docker rm [-f] ids...` and returns nil once every
// id is gone, whoever removed it. A "no such container" is gone; an
// "already in progress" is waited out (awaitContainersGone, bounded by
// wait); any other error is returned as is. With several ids one answer
// can mix them (one in progress, one refused), so the wait checks every
// id: one still there at the bound keeps the error.
func (c dockerCLI) removeContainers(ctx context.Context, wait time.Duration, force bool, ids ...string) error {
	args := []string{"rm"}
	if force {
		args = append(args, "-f")
	}
	_, err := c.run(ctx, nil, append(args, ids...)...)
	switch {
	case err == nil:
		return nil
	case !noSuch(err) && !removalInProgress(err):
		return err
	case noSuch(err) && len(ids) == 1:
		return nil
	}
	// In progress, or a "no such" among several ids (the answer is one
	// stderr for all of them, and may hide another id's refusal): ask the
	// daemon which are gone.
	left, werr := c.awaitContainersGone(ctx, wait, ids)
	if werr != nil {
		return fmt.Errorf("%w (waiting for it to go: %v)", err, werr)
	}
	if len(left) > 0 {
		return fmt.Errorf("%w (still there after %s: %s)", err, wait, strings.Join(left, " "))
	}
	return nil
}

// awaitContainersGone asks about ids until the daemon says none is there,
// or until wait passes; it returns the ids still there. An inspect error
// other than "no such" counts as still there (the daemon did not say it
// is gone).
func (c dockerCLI) awaitContainersGone(ctx context.Context, wait time.Duration, ids []string) ([]string, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(removePoll)
	defer tick.Stop()
	for {
		var left []string
		for _, id := range ids {
			if _, err := c.run(ctx, nil, "inspect", "--type", "container", "--format", "{{.Id}}", id); !noSuch(err) {
				left = append(left, id)
			}
		}
		if len(left) == 0 {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return left, ctx.Err()
		case <-deadline.C:
			return left, nil
		case <-tick.C:
		}
	}
}
