package isolation

// A box's release runs once, and every caller gets its report (dun's
// report). A Release that arrived while the box's own release was already
// running (its main job exited and the host was releasing it) used to get
// an all-NotChecked report and no error: told nothing was checked while a
// real check was in flight, it could neither trust the box clean nor act on
// what the check found. Now:
//
//   - the caller that starts the release gets its report and its own
//     error, as before (ErrDirty, an Apply error, ...);
//   - a caller that arrives while it runs waits for it, up to its own ctx,
//     and gets the SAME report with a releasedError: ErrGone (and
//     ErrNotFound), so it can tell it did not run the release;
//   - a caller after it finished gets the same, for as long as the host
//     remembers the box (releasedKept boxes, the newest);
//   - a caller whose ctx ends while it waits gets ctx.Err() and no report:
//     a report it did not see finish would be made up;
//   - a box the host never knew (or no longer remembers) is ErrNotFound.
//
// An Apply that fails does not release the box (it is kept so nothing is
// lost): whoever waited on that run tries its own release instead.
//
// Over a link (hostwire.go) the late caller's report rides beside its
// error as the first caller's does, redacted the same way for a
// non-owner; ErrGone crosses as itself.

import "context"

// releasedKept is how many released boxes a LocalHost remembers for a late
// Release. A count, not a time: a host that releases a box a second never
// holds more than this, and one that releases few remembers them for good.
const releasedKept = 256

// releaseRun is one run of a box's release. done closes when it ends;
// rep and err are set before, and ran says the box was released (false:
// an Apply failed and the box was kept).
type releaseRun struct {
	done chan struct{}
	ran  bool
	rep  CleanupReport
	err  error
}

// releasedError is a Release that found the box's release run by another
// caller: the report is that release's, and err its error. It matches
// ErrGone and ErrNotFound, not err's sentinels: a caller tells "my release
// was dirty" from "someone's was" by ErrGone, and reads the report.
type releasedError struct {
	id  string
	err error
}

func (e releasedError) Error() string {
	msg := "isolation: box " + e.id + ": released by another caller"
	if e.err != nil {
		msg += ": " + e.err.Error()
	}
	return msg
}

func (e releasedError) Is(t error) bool { return t == ErrGone || t == ErrNotFound }

// waitRelease waits for r, b's release in flight or done, up to ctx.
// again: r did not release b (an Apply failed), so the caller tries its
// own.
func (h *LocalHost) waitRelease(ctx context.Context, b *localBox, r *releaseRun, why string) (rep CleanupReport, err error, again bool) {
	select {
	case <-r.done:
	default:
		if h.releaseHook != nil {
			h.releaseHook(b.id, why, false)
		}
		select {
		case <-r.done:
		case <-ctx.Done():
			return CleanupReport{}, ctx.Err(), false
		}
	}
	if !r.ran {
		return CleanupReport{}, nil, true
	}
	return r.rep, releasedError{id: b.id, err: r.err}, false
}

// forget takes b out of the live boxes and into the released ones, in one
// step: a Release finds it in one or the other, never in neither. What is
// kept is what Release's ownership check reads and the run, not the box's
// link or driver.
func (h *LocalHost) forget(b *localBox, r *releaseRun) {
	kept := &localBox{h: h, id: b.id, spec: Spec{Labels: b.spec.Labels}, pv: b.pv, owner: b.owner, released: true, run: r}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.boxes, b.id)
	if h.released == nil {
		h.released = map[string]*localBox{}
	}
	if _, ok := h.released[b.id]; !ok {
		h.releasedOrder = append(h.releasedOrder, b.id)
	}
	h.released[b.id] = kept
	for len(h.releasedOrder) > releasedKept {
		delete(h.released, h.releasedOrder[0])
		h.releasedOrder = h.releasedOrder[1:]
	}
}

// releasedBox is id's box when the host still remembers its release.
func (h *LocalHost) releasedBox(id string) *localBox {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.released[id]
}
