package isolation

// Moving a workspace into a NEW box with a different Spec (Carl, v0.50.0;
// design §22). A session's work lives in box A, with Spec A; the host
// wants it in box B, with Spec B (a tighter or looser network, more
// memory, another profile, a GPU), without losing it. The model's rule
// still holds (Host's doc: only Acquire and Release, never a move): a move
// IS acquire B, carry the tree, release A, done by the host agent as one
// step so that nothing is lost between them.
//
// What moves:
//
//   - The tree, as files: the workspace's own Dir when it lives in A's
//     private scratch (bwrap's, docker's and lima's /tmp; a test box's own
//     scratch), and every tree pushed into A or the workspace (Box.PushTree,
//     Workspace.PushTree), empty directories included. A pushed tree keeps
//     its manifest, and each change reaches an Apply ONCE: with
//     MoveOptions.Release.Apply, A's release applies A's changes and B's
//     manifests are then rebased to what B holds (B's Release reports what
//     changed since the move); with Discard, nothing is applied at the
//     move and B's Release brings back A's work and B's against the
//     ORIGINAL push (movetree.go).
//   - By reference, never copied: A's Tree (a host directory; B binds the
//     same one, so a Spec naming another Tree is refused), A's Mounts (B's
//     Spec must mount the same Src at the same place for a tree inside one),
//     named mounts and caches (the host's, keyed by owner: B is acquired as
//     A's owner), and the workspace's leases: its grants are HANDED to B
//     (a forked worktree is the work itself; re-asking would fork afresh),
//     their mounts B's binds, never released and re-acquired.
//   - Nothing else implicitly. Env, SecretRefs, resources and profile
//     grants are what B's Spec says: B's Acquire asks for them again (a
//     profile grant is box-scoped, "box:<A's id>" is not B).
//
// What does not move: running processes. A's jobs (its own and the
// workspace's) stop when A is released; MoveReport.Jobs lists the ones
// that were running, with their argv, so the host restarts them in B. The
// workspace's tmp ($TMPDIR) and the rest of A's scratch are not carried.
//
// Atomicity: B is judged before it starts (the loosening rules below, on
// its Spec and the pick: a refused loosening starts nothing), started,
// judged again on what it IS (only what the first could not see), the trees
// copied with A's other processes stopped (quiesce.go) and VERIFIED (B's
// agent sums what landed, read back from its disk; the host sums what it
// sent), and only then is A released, with its normal Release semantics
// (MoveOptions.Release: Apply brings A's pushed trees back as at any
// release, Discard drops them; B holds a copy either way). Any failure
// before that releases B (Discard; the handed grants taken back first) and
// leaves A as it was: running, its workspace, grants and trees its own. A
// failure of A's release after B holds the tree returns B AND the error,
// MoveReport.Released saying what A's release did.
//
// Policy: a move is an owner op (OpMove, Host.owns: the box's holder or
// the host's owner; anyone else is Sideways). Moving into a LOOSER Spec is
// a loosening, judged from what A and B are (their records after the
// Filter and the profile, their measured guarantees, limits and filters),
// per dimension, with the op that loosens it live (OpRaiseLimits,
// OpSyscallsLoosen, OpSecretsLoosen: profileexplain.go's liveOps) or, for
// a dimension a running box cannot change (network, filesystem, GPUs, the
// kind, a guarantee), OpMoveLoosen. The host's owner is never asked;
// anyone else is asked Sideways, so without an Authorizer that grants it
// the move is refused, and a trust grant can answer it like any other
// (TargetLabels "move.<dimension>.<item>" = "loosen"; limits' own
// "limits.<field>" labels). A move that only tightens needs no approval.
//
// Never-allowed rules: a .git the box wrote never reaches the host, and a
// move must not launder one. Every entry A's box wrote (all of a tree that
// was never pushed; a pushed tree's changed and new entries) is judged by
// the profile apply rules (applyNever: an entry in a .git, a link that is
// absolute, leaves the tree or points into a .git) and a deletion in a .git
// is dropped: none is carried, each is in MoveReport.Refused (with its
// tree) and a "box.move-refused" event. A's release still brings them back
// (or refuses them) under the engine's own Apply. B's Tree is bound with
// fs.git-ro as A's was (gitro.go), and what B later changes goes through
// Apply's refusals as any box's.

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	crand "crypto/rand"
)

// The move's ops.
const (
	// OpMove: a Host.MoveWorkspace, asked as the box's owner op (Host.owns:
	// "box.move" for its holder when an Authorizer is set; OpSideways for
	// anyone else). Box the box moved from.
	OpMove = "box.move"
	// OpMoveLoosen: a move whose new box is looser than the old one in a
	// dimension a running box cannot change (network, filesystem, GPUs, a
	// guarantee the old box had, a profile item that has no live op). Box
	// the old box, Target the new one, TargetLabels the old box's plus
	// move.from, move.to and move.<dimension>.<item> = "loosen" per
	// loosening. The host's owner is never asked; anyone else is Sideways.
	OpMoveLoosen = "box.move-loosen"
)

// WorkspaceRef names a workspace of a box: Workspace "" is the box's own
// scope (its Tree and the trees pushed into it).
type WorkspaceRef struct {
	Box       string `json:"box"`
	Workspace string `json:"workspace,omitempty"`
}

// MoveOptions are a move's.
type MoveOptions struct {
	// Release is how the old box is released once the new one holds the
	// tree (a box with a pushed tree and neither Apply nor Discard is
	// refused before anything starts). Apply: A's changes are applied at
	// A's release, and the new box's manifests are rebased, so its release
	// reports only what changed since the move. Discard: nothing is applied
	// at the move; the new box's release brings A's changes and its own,
	// since the original push. Either way, each change once.
	Release ReleaseOptions `json:"release"`
}

// MovedTree is one tree a move carried.
type MovedTree struct {
	// From is the tree in the old box, To in the new.
	From TreeRef `json:"from"`
	To   TreeRef `json:"to"`
	// Pushed: its manifest was carried (the new box's Release wants Apply
	// or Discard for it).
	Pushed bool `json:"pushed,omitempty"`
	// Copied: its files were copied; false is a tree moved by reference
	// (the same host directory in both boxes), or one inside a copied tree.
	Copied bool `json:"copied,omitempty"`
	// Entries and Bytes are the files, links and empty directories copied, Digest their sum
	// as the new box read them back (equal to what the host sent).
	Entries int    `json:"entries,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// MovedJob is a job that was running in the old box: stopped by the move
// (the old box's release kills it), for the host to restart in the new.
type MovedJob struct {
	Workspace string `json:"workspace,omitempty"`
	JobInfo
}

// MoveLoosening is one way the new box is looser than the old.
type MoveLoosening struct {
	Dimension string `json:"dimension"`
	Item      string `json:"item"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	// Op is the op it was decided as (OpRaiseLimits, OpSyscallsLoosen,
	// OpSecretsLoosen, OpMoveLoosen).
	Op string `json:"op"`
}

// MoveReport is what a move did.
type MoveReport struct {
	From       string      `json:"from"`
	To         string      `json:"to,omitempty"`
	Workspace  string      `json:"workspace,omitempty"`
	Resolution Resolution  `json:"resolution"`
	Trees      []MovedTree `json:"trees,omitempty"`
	// References is what the new box shares with the old by reference,
	// never copied: "tree:<path>", "mount:<src>:<dst>", "named:<name>",
	// "lease:<name>" (a handed grant).
	References []string `json:"references,omitempty"`
	// Jobs is the jobs that were running in the old box.
	Jobs []MovedJob `json:"jobs,omitempty"`
	// Refused is the box-written entries not carried (a .git, an escaping
	// link), each with its tree.
	Refused []RefusedChange `json:"refused,omitempty"`
	// Loosened is every way the new box is looser, each decided as its Op.
	Loosened []MoveLoosening `json:"loosened,omitempty"`
	// Released is the old box's release (nil when the move failed first).
	Released *CleanupReport `json:"released,omitempty"`
}

// WorkspaceMover is a Host that moves a workspace into a new box:
// *LocalHost, and *RemoteHost over a link to one (host.move).
type WorkspaceMover interface {
	MoveWorkspace(ctx context.Context, from WorkspaceRef, spec Spec, opts MoveOptions) (Box, MoveReport, error)
}

var (
	_ WorkspaceMover = (*LocalHost)(nil)
	_ WorkspaceMover = (*RemoteHost)(nil)
)

// movedGrantsKey carries a moved workspace's grants into the new box's
// Acquire: they are handed over, not acquired, and a failed Acquire does
// not release them (they are still the old box's).
type movedGrantsKey struct{}

type movedGrants struct {
	ws   string
	held heldGrants
}

func withMovedGrants(ctx context.Context, ws string, held heldGrants) context.Context {
	return context.WithValue(ctx, movedGrantsKey{}, &movedGrants{ws: ws, held: held})
}

// movedGrantsFor is the grants a move hands to ws's Acquire, if any.
func movedGrantsFor(ctx context.Context, ws string) (heldGrants, bool) {
	if m, _ := ctx.Value(movedGrantsKey{}).(*movedGrants); m != nil && m.ws == ws {
		return m.held, true
	}
	return heldGrants{}, false
}

// disownWorkspace takes w out of b without ending it at the box agent or
// releasing its grants (they are handed on): false when w had already
// ended (its grants released meanwhile).
func (b *localBox) disownWorkspace(w *hostWorkspace) bool {
	took := false
	w.once.Do(func() { took = true })
	b.mu.Lock()
	if b.ws[w.spec.Name] == w {
		delete(b.ws, w.spec.Name)
	}
	b.wsOrder = slices.DeleteFunc(b.wsOrder, func(x *hostWorkspace) bool { return x == w })
	b.mu.Unlock()
	return took
}

// moveTree is one tree of a move's plan.
type moveTree struct {
	from TreeRef
	rel  string // under the workspace's Dir (wsRel), else ""
	ws   bool   // To is the new box's workspace Dir joined with rel
	// pushed: carry its manifest; files: copy its files; neither: a
	// reference, checked to be there in the new box.
	pushed, files bool
	// under is the copied tree already carrying its files ("" none).
	under string
}

// MoveWorkspace moves from (a box's workspace, or its own scope) into a
// new box started from spec, and releases the old box (move.go's doc).
func (h *LocalHost) MoveWorkspace(ctx context.Context, from WorkspaceRef, spec Spec, opts MoveOptions) (_ Box, rep MoveReport, err error) {
	a := h.box(from.Box)
	if a == nil {
		return nil, MoveReport{}, fmt.Errorf("isolation: box %s: %w", from.Box, ErrNotFound)
	}
	if err := h.owns(ctx, a, "move"); err != nil {
		return nil, MoveReport{}, err
	}
	who := IdentityFrom(ctx)
	rep = MoveReport{From: a.id, Workspace: from.Workspace}
	defer func() {
		ev := Event{Kind: "box.move", Access: &Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpMove, Box: a.id, Target: rep.To}}
		if err != nil && rep.Released == nil {
			ev.Denied = err.Error()
		}
		h.event(ev)
	}()

	a.mu.Lock()
	if a.released {
		a.mu.Unlock()
		return nil, rep, fmt.Errorf("isolation: box %s: %w", a.id, ErrNotFound)
	}
	var wa *hostWorkspace
	var others []string
	for _, w := range a.wsOrder {
		if w.spec.Name == from.Workspace {
			wa = w
		} else {
			others = append(others, w.spec.Name)
		}
	}
	for n := range a.wsPending {
		others = append(others, n+" (starting)")
	}
	var pushed []TreeRef
	for r := range a.pushed {
		pushed = append(pushed, r)
	}
	aspec := a.spec
	a.mu.Unlock()
	if from.Workspace != "" && wa == nil {
		return nil, rep, fmt.Errorf("isolation: box %s: workspace %s: %w", a.id, from.Workspace, ErrNotFound)
	}
	if len(others) > 0 {
		sort.Strings(others)
		return nil, rep, fmt.Errorf("isolation: move %s: the box holds other workspaces (%s), which would end with it: close them first: %w", a.id, strings.Join(others, ", "), ErrBusy)
	}
	if len(pushed) > 0 && !opts.Release.Discard && opts.Release.Apply == nil {
		return nil, rep, fmt.Errorf("isolation: move %s: the box has a pushed tree: release it with Apply to keep its changes or Discard to drop them (MoveOptions.Release): %w", a.id, ErrBusy)
	}

	// B's Spec: the Tree is a host directory, moved by reference; the
	// workspace's spec moves with it, its leases as they are (handed on).
	switch {
	case spec.Tree == "":
		spec.Tree = aspec.Tree
	case aspec.Tree != "" && filepath.Clean(spec.Tree) != filepath.Clean(aspec.Tree):
		return nil, rep, fmt.Errorf("isolation: move %s: the box's Tree %s is a host directory, moved by reference: the new Spec cannot name another (%s): %w", a.id, aspec.Tree, spec.Tree, ErrDenied)
	}
	if wa != nil {
		ws := wa.spec
		if spec.Workspace != nil {
			if spec.Workspace.Name != ws.Name || spec.Workspace.Owner != ws.Owner || !slices.EqualFunc(spec.Workspace.Leases, ws.Leases, leaseEqual) {
				return nil, rep, fmt.Errorf("isolation: move %s: Spec.Workspace must be the moved workspace (%s, owner %s, its leases): its leases are handed on, not asked again: %w", a.id, ws.Name, ws.Owner, ErrDenied)
			}
			ws = *spec.Workspace
		}
		ws.Leases = slices.Clone(ws.Leases)
		spec.Workspace = &ws
	}
	plan, refs, err := movePlan(a, aspec, wa, spec, pushed)
	if err != nil {
		return nil, rep, err
	}
	rep.References = refs
	rep.Jobs = moveJobs(ctx, a, wa)

	// B, acquired as A's owner (the same owner-keyed caches, and B is
	// theirs) with A's grants handed to its workspace. B outlives this
	// call: handles end it, not ctx.
	actx := context.WithoutCancel(ctx)
	if a.owner != "" && who.ID != a.owner {
		actx = WithIdentity(actx, Identity{ID: a.owner})
	}
	if wa != nil {
		actx = withMovedGrants(actx, wa.spec.Name, wa.held)
	}
	// B is judged twice. Before it starts (the precheck, in B's Acquire:
	// its record, the pick's guarantees and GPUs, its Spec's limits, filter
	// and profile), so that a refused loosening never starts a box; and
	// after, on what B IS, for what only a running box reveals (a measured
	// guarantee, the filter's canary). The second asks only what the first
	// did not.
	as, err := sideOf(ctx, a)
	if err != nil {
		return nil, rep, err
	}
	var pre []MoveLoosening
	actx = withMovePrecheck(actx, func(id string, bspec Spec, res Resolution, fresh Probe, gpus []GPUHold) error {
		bs, err := h.sideBefore(ctx, id, bspec, fresh, gpus)
		if err != nil {
			return err
		}
		asNow := as // the start measures some guarantees: judged after it, on both sides
		asNow.guarantees = slices.DeleteFunc(slices.Clone(as.guarantees), func(g Guarantee) bool { return slices.Contains(startMeasured, g) })
		ls, lc, err := moveLoosenings(asNow, bs)
		if err != nil {
			return err
		}
		rep.Loosened = ls
		pv := provided(fresh)
		if err := h.authorizeMove(ctx, a, id, pv.copy(), ls, lc); err != nil {
			return err
		}
		pre = ls
		return nil
	})
	bx, res, err := h.Acquire(actx, spec)
	if err != nil {
		if errors.Is(err, errMoveLoosening) {
			return nil, rep, err
		}
		return nil, rep, fmt.Errorf("isolation: move %s: the new box: %w", a.id, err)
	}
	handle, ok := bx.(*boxHandle)
	if !ok {
		_ = bx.Close()
		return nil, rep, fmt.Errorf("isolation: move %s: the new box is not this host's", a.id)
	}
	b := handle.b
	rep.To, rep.Resolution = b.id, res
	committed := false
	defer func() {
		if committed {
			return
		}
		if wa != nil {
			if wb, _ := b.workspaceNamed(wa.spec.Name); wb != nil {
				b.disownWorkspace(wb.(*hostWorkspace)) // A's grants, not B's to release
			}
		}
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "move failed")
	}()

	bs, err := sideOf(ctx, b)
	if err != nil {
		return nil, rep, err
	}
	ls, lc, err := moveLoosenings(as, bs)
	if err != nil {
		return nil, rep, err
	}
	rep.Loosened = ls
	var late []MoveLoosening
	for _, l := range ls {
		if !slices.ContainsFunc(pre, func(p MoveLoosening) bool { return p == l }) {
			late = append(late, l)
		}
	}
	if err := h.authorizeMove(ctx, a, b.id, b.provided(), late, lc); err != nil {
		return nil, rep, err
	}
	var wsB string
	if wa != nil {
		w, err := b.workspaceNamed(wa.spec.Name)
		if err != nil {
			return nil, rep, err
		}
		wsB = w.(*hostWorkspace).info.Dir
	}
	moved, err := h.moveTrees(ctx, a, b, plan, wsB, &rep)
	if err != nil {
		return nil, rep, err
	}

	// Commit: B holds the trees (its Release wants them), A's workspace
	// hands its grants on, and A is released as any box is.
	if wa != nil && !a.disownWorkspace(wa) {
		return nil, rep, fmt.Errorf("isolation: move %s: workspace %s ended during the move: %w", a.id, wa.spec.Name, ErrGone)
	}
	b.mu.Lock()
	for _, r := range moved {
		b.pushed[r] = true
	}
	b.mu.Unlock()
	committed = true
	crep, rerr := h.release(ctx, a, opts.Release, "moved")
	rep.Released = &crep
	if rerr != nil {
		return bx, rep, fmt.Errorf("isolation: move %s: moved to %s; releasing %s: %w", a.id, b.id, a.id, rerr)
	}
	if opts.Release.Apply != nil && !opts.Release.Discard {
		// A's changes reached the Apply at A's release: B's manifests start
		// from what B holds now, so B's release reports only what changed
		// since the move and no change is applied twice. (With Discard
		// nothing was applied: B keeps the original push's manifests and its
		// release brings A's work and B's back, once.) Only after A's release
		// succeeded: a failed one leaves B reporting since the original
		// push, the safe side (seen twice, never lost).
		if err := rebaseMoved(ctx, b, moved); err != nil {
			return bx, rep, fmt.Errorf("isolation: move %s: moved to %s and %s released; %w", a.id, b.id, a.id, err)
		}
	}
	return bx, rep, nil
}

// rebaseMoved makes each moved pushed tree's manifest in b what is on b's
// disk now (tree.import with no stream: the dir checked, the manifest
// stamped from it).
func rebaseMoved(ctx context.Context, b *localBox, moved []TreeRef) error {
	for _, r := range moved {
		if _, err := b.scope.treeImport(ctx, treeImportParams{Dir: r.Dir, Pushed: true}, nil); err != nil {
			return fmt.Errorf("its changes were applied, but %s in %s could not be rebased (its release will report them again): %w", r.Dir, b.id, err)
		}
	}
	return nil
}

// leaseEqual compares two leases by value.
func leaseEqual(x, y Lease) bool {
	return x.Name == y.Name && x.Provider == y.Provider && x.Mode == y.Mode && x.Wait == y.Wait && string(x.Params) == string(y.Params)
}

// movePlan is the trees to carry, in order (the workspace's Dir first, then
// the pushed trees by path), and what the new box shares by reference.
func movePlan(a *localBox, aspec Spec, wa *hostWorkspace, spec Spec, pushed []TreeRef) ([]moveTree, []string, error) {
	var refs []string
	var roots []string // host directories the box sees: moved by reference
	if aspec.Tree != "" {
		roots = append(roots, filepath.Clean(aspec.Tree))
		if a.treeResolved != "" {
			roots = append(roots, a.treeResolved)
		}
		refs = append(refs, "tree:"+aspec.Tree)
	}
	mountOf := map[string]Mount{}
	for _, m := range aspec.Mounts {
		d := mountDst(m)
		roots = append(roots, d)
		mountOf[d] = m
	}
	if wa != nil {
		for _, g := range wa.held.gs {
			for _, m := range g.Mounts {
				roots = append(roots, mountDst(m))
			}
			refs = append(refs, "lease:"+g.Name)
		}
	}
	for _, m := range spec.Mounts {
		if am, ok := mountOf[mountDst(m)]; ok && am.Src == m.Src {
			refs = append(refs, "mount:"+m.Src+":"+mountDst(m))
		}
	}
	for _, n := range spec.Named {
		if slices.Contains(aspec.Named, n) {
			refs = append(refs, "named:"+n)
		}
	}
	// needMount refuses a reference inside one of A's Mounts that B's Spec
	// does not mount the same way: B would not see that directory.
	needMount := func(dir string) error {
		for d, m := range mountOf {
			if !underAny(dir, []string{d}) {
				continue
			}
			if !slices.ContainsFunc(spec.Mounts, func(x Mount) bool { return x.Src == m.Src && mountDst(x) == d }) {
				return fmt.Errorf("isolation: move %s: %s is in the box's mount of %s at %s: the new Spec must mount it at the same place: %w", a.id, dir, m.Src, d, ErrDenied)
			}
		}
		return nil
	}
	scratch := boxScratchOf(a.pv.Kind)
	private := func(dir string) bool { return scratch != "" && underAny(dir, []string{scratch}) }
	var plan []moveTree
	wsDir, wsCopied := "", false
	if wa != nil {
		wsDir = wa.info.Dir
		t := moveTree{from: TreeRef{Workspace: wa.spec.Name, Dir: wsDir}, ws: true, pushed: a.pushedHas(TreeRef{Workspace: wa.spec.Name, Dir: wsDir})}
		if underAny(wsDir, roots) {
			if err := needMount(wsDir); err != nil {
				return nil, nil, err
			}
		} else {
			// The workspace's own Dir (its box scratch's ws/<name>): its
			// files are the work.
			t.files, wsCopied = true, true
		}
		plan = append(plan, t)
	}
	slices.SortFunc(pushed, func(x, y TreeRef) int { return strings.Compare(x.Dir, y.Dir) })
	for _, r := range pushed {
		if wa != nil && r == plan[0].from {
			continue
		}
		t := moveTree{from: r, pushed: true}
		switch {
		case wa != nil && r.Workspace == wa.spec.Name:
			rel, err := filepath.Rel(wsDir, r.Dir)
			if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
				return nil, nil, fmt.Errorf("isolation: move %s: pushed tree %s is outside workspace %s's dir", a.id, r.Dir, wa.spec.Name)
			}
			t.ws, t.rel = true, rel
			if wsCopied {
				t.under = wsDir
			} else if err := needMount(r.Dir); err != nil {
				return nil, nil, err
			}
		case underAny(r.Dir, roots):
			if err := needMount(r.Dir); err != nil {
				return nil, nil, err
			}
		case private(r.Dir):
			t.files = true
		}
		// Anything else is a path the box sees on the host (a box with no
		// namespace of its own): a reference the new box must see too.
		plan = append(plan, t)
	}
	return plan, refs, nil
}

// pushedHas reports whether r was pushed into b.
func (b *localBox) pushedHas(r TreeRef) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pushed[r]
}

// moveJobs is the jobs running in a (its own scope and the workspace's).
func moveJobs(ctx context.Context, a *localBox, wa *hostWorkspace) []MovedJob {
	var out []MovedJob
	if js, err := a.scope.Jobs(ctx); err == nil {
		for _, j := range js {
			if j.Exit == nil {
				out = append(out, MovedJob{JobInfo: j})
			}
		}
	}
	if wa != nil {
		if js, err := wa.Jobs(ctx); err == nil {
			for _, j := range js {
				if j.Exit == nil {
					out = append(out, MovedJob{Workspace: wa.spec.Name, JobInfo: j})
				}
			}
		}
	}
	return out
}

// noEntriesTar is a tar with no entries: its two zero blocks.
var noEntriesTar = make([]byte, 1024)

// moveNever is why a box-written entry is not carried, "" when it is: the
// profile apply rules (applyNever), worded for a move.
func moveNever(h *tar.Header) string {
	why := applyNever(h)
	if why == "" {
		return ""
	}
	return strings.TrimSuffix(why, ": never allowed under a profile") + ": box-written, never carried by a move"
}

// moveTrees copies plan from a into b, with a's other processes stopped
// while it is read, and verifies each copy. It returns the trees b must
// bring back at its Release (the pushed ones, as b names them).
func (h *LocalHost) moveTrees(ctx context.Context, a, b *localBox, plan []moveTree, wsB string, rep *MoveReport) ([]TreeRef, error) {
	if a.scope.quiesce(ctx, true) == nil {
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = a.scope.quiesce(cctx, false)
			cancel()
		}()
	}
	// Each pushed tree's state first: which of its entries the box wrote.
	states := map[string]treeState{}
	for _, t := range plan {
		if !t.pushed {
			continue
		}
		st, err := a.scope.treeExport(ctx, t.from.Dir, false, nil)
		if err != nil {
			return nil, fmt.Errorf("isolation: move %s: read %s: %w", a.id, t.from.Dir, err)
		}
		states[t.from.Dir] = st
	}
	// boxWritten: an entry under a pushed tree is the box's when it changed
	// since the push (or is new); anything else under no push is the box's.
	boxWritten := func(abs string) bool {
		best := ""
		for d := range states {
			if underAny(abs, []string{d}) && len(d) > len(best) {
				best = d
			}
		}
		if best == "" {
			return true
		}
		rel, _ := filepath.Rel(best, abs)
		return slices.Contains(states[best].Changed, rel)
	}
	refuse := func(where TreeRef, path, why string) {
		w := where
		rep.Refused = append(rep.Refused, RefusedChange{Path: path, Why: why, Where: &w})
		h.event(Event{Kind: "box.move-refused", Access: &Access{Box: a.id, Target: path}, Denied: why})
	}
	var moved []TreeRef
	for _, t := range plan {
		to := t.from
		if t.ws {
			to.Dir = filepath.Join(wsB, t.rel)
		}
		st := states[t.from.Dir]
		imp := treeImportParams{Dir: to.Dir, Pushed: t.pushed, Changed: st.Changed}
		for _, d := range st.Deleted {
			if gitComponent(filepath.Clean(d)) {
				refuse(t.from, d, "a deletion in a .git: box-written, never carried by a move")
				continue
			}
			imp.Deleted = append(imp.Deleted, d)
		}
		mt := MovedTree{From: t.from, To: to, Pushed: t.pushed, Copied: t.files}
		if !t.files {
			// A reference must be there in B (no stream: a stat); a tree
			// inside a copied one is made if it was empty (an empty tar).
			var body io.Reader
			if t.under != "" {
				body = bytes.NewReader(noEntriesTar)
			}
			if _, err := b.scope.treeImport(ctx, imp, body); err != nil {
				return nil, fmt.Errorf("isolation: move %s: %s in %s: %w", a.id, to.Dir, b.id, err)
			}
		} else {
			res, sent, err := h.copyTree(ctx, a, b, t.from, imp, boxWritten, refuse)
			if err != nil {
				return nil, err
			}
			if res.Digest != sent.Digest || res.Entries != sent.Entries {
				return nil, fmt.Errorf("isolation: move %s: %s did not land whole in %s: %d entries sent (%s), %d read back (%s)", a.id, t.from.Dir, b.id, sent.Entries, sent.Digest, res.Entries, res.Digest)
			}
			mt.Entries, mt.Bytes, mt.Digest = res.Entries, res.Bytes, res.Digest
		}
		rep.Trees = append(rep.Trees, mt)
		if t.pushed {
			moved = append(moved, to)
		}
	}
	return moved, nil
}

// moveImportHook, when set (tests only), sits between the host's filter
// and the new box's import: what it returns is what B unpacks, while the
// host's digest is of what the filter sent. A test corrupts a copy with
// it to show the digest comparison is what refuses it.
var moveImportHook func(io.Reader) io.Reader

// copyTree streams from's files out of a, through the never-carried
// filter, into b: what b read back, and what was sent.
func (h *LocalHost) copyTree(ctx context.Context, a, b *localBox, from TreeRef, imp treeImportParams,
	boxWritten func(string) bool, refuse func(TreeRef, string, string)) (got, sent treeImportResult, err error) {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// first is the failure that came first, of the three stages: each
	// stage records its own BEFORE it stops the others, so the teardown it
	// starts (a cancel, a closed pipe) is never what is reported. B's
	// import refused (a file where A has a directory) and then the export
	// canceled for it is the import's error, not "context canceled".
	var fmu sync.Mutex
	var first error
	fail := func(e error) {
		fmu.Lock()
		if first == nil {
			first = e
		}
		fmu.Unlock()
	}
	er, ew := io.Pipe()
	fr, fw := io.Pipe()
	exported := make(chan struct{})
	go func() {
		defer close(exported)
		_, err := a.scope.treeExport(cctx, from.Dir, true, ew)
		if err != nil {
			fail(fmt.Errorf("isolation: move %s: read %s: %w", a.id, from.Dir, err))
		}
		ew.CloseWithError(err)
	}()
	var d treeDigest
	filtered := make(chan struct{})
	go func() {
		defer close(filtered)
		err := func() error {
			tr, tw := tar.NewReader(er), tar.NewWriter(fw)
			for {
				hd, err := tr.Next()
				if err == io.EOF {
					return tw.Close()
				}
				if err != nil {
					return err
				}
				if boxWritten(filepath.Join(from.Dir, filepath.Clean(hd.Name))) {
					if why := moveNever(hd); why != "" {
						refuse(from, strings.TrimSuffix(hd.Name, "/"), why)
						continue
					}
				}
				if err := tw.WriteHeader(hd); err != nil {
					return err
				}
				if err := d.addEntry(hd, io.TeeReader(tr, tw)); err != nil {
					return err
				}
			}
		}()
		if err != nil {
			fail(fmt.Errorf("isolation: move %s: carry %s: %w", a.id, from.Dir, err))
			er.CloseWithError(err) // stop the export
		}
		fw.CloseWithError(err)
	}()
	var into io.Reader = fr
	if moveImportHook != nil {
		into = moveImportHook(fr)
	}
	got, err = b.scope.treeImport(cctx, imp, into)
	if err != nil {
		fail(fmt.Errorf("isolation: move %s: write %s in %s: %w", a.id, imp.Dir, b.id, err))
		cancel()
		fr.CloseWithError(err)
	}
	<-filtered
	<-exported
	if first != nil {
		return got, sent, first
	}
	return got, d.result(), nil
}

// ---- loosening ------------------------------------------------------

// netRank orders the network presets, tightest first.
func netRank(n Network) int {
	switch n {
	case NetNone:
		return 0
	case NetFull:
		return 2
	}
	return 1
}

// movePrecheckKey carries a move's judge of the new box into its
// Acquire, called once the pick, the record and the GPUs are known and
// before anything is asked for or started (host.go).
type movePrecheckKey struct{}

type movePrecheck func(id string, spec Spec, res Resolution, fresh Probe, gpus []GPUHold) error

func withMovePrecheck(ctx context.Context, f movePrecheck) context.Context {
	return context.WithValue(ctx, movePrecheckKey{}, f)
}

func movePrecheckFor(ctx context.Context) movePrecheck {
	f, _ := ctx.Value(movePrecheckKey{}).(movePrecheck)
	return f
}

// errMoveLoosening marks a move refused for loosening (its message says
// how): the precheck's refusal comes back through Acquire unwrapped.
var errMoveLoosening = errors.New("a loosening not granted")

// startMeasured are the guarantees a box's start measures (the filter's
// canary, the GPU check): before the start they are not judged, the
// check after the start is.
var startMeasured = []Guarantee{GProcSyscalls, GDevGPU, GDevGPUScoped}

// sideBefore is the new box's side before it starts: its record, the
// pick's guarantees (less those the start measures), the GPUs held, the
// Spec's limits, its effective filter and its profile as it would resolve
// for this box.
func (h *LocalHost) sideBefore(ctx context.Context, id string, spec Spec, fresh Probe, gpus []GPUHold) (moveSide, error) {
	sd := moveSide{spec: spec, gpus: slices.Clone(gpus), limits: spec.Limits}
	sd.guarantees = slices.DeleteFunc(slices.Clone(provided(fresh).Guarantees), func(g Guarantee) bool { return slices.Contains(startMeasured, g) })
	sp, err := effectiveSyscalls(spec.Syscalls, spec)
	if err != nil {
		return moveSide{}, err
	}
	sd.sys = sp
	if spec.Profile != nil {
		pa, err := applyProfile(spec, h.profileOptions(ctx, spec, id))
		if err != nil {
			return moveSide{}, err
		}
		sd.prof = pa
	}
	return sd, nil
}

// moveSide is what a loosening is judged on, of one box: the record
// after the Filter and the profile, its guarantees, GPUs, limits, filter
// and profile. Of a running box (sideOf) every field is what it IS; of the
// new box before it starts (the move's precheck, from the Spec and the
// pick) the guarantees are the pick's claim and the filter the Spec's.
type moveSide struct {
	spec       Spec
	guarantees []Guarantee
	gpus       []GPUHold
	limits     Limits
	sys        *SyscallPolicy // nil: no filter
	prof       *profileApplied
}

// sideOf is a running box's side.
func sideOf(ctx context.Context, b *localBox) (moveSide, error) {
	b.mu.Lock()
	sd := moveSide{spec: b.spec, guarantees: slices.Clone(b.pv.Guarantees), gpus: slices.Clone(b.gpus)}
	b.mu.Unlock()
	sd.limits = b.curLimits()
	if hs := b.sys.Load(); hs != nil {
		hs.mu.Lock()
		p := hs.policy
		hs.mu.Unlock()
		sd.sys = &p
	}
	pa, err := b.profileOf(ctx)
	if err != nil {
		return moveSide{}, err
	}
	sd.prof = pa
	return sd, nil
}

// moveLoosenings is every way b is looser than a, judged on what each
// side says (moveSide). Limits come back as limitChanges too, for their
// labels.
func moveLoosenings(as, bs moveSide) ([]MoveLoosening, []limitChange, error) {
	var out []MoveLoosening
	add := func(dim, item, from, to, op string) {
		out = append(out, MoveLoosening{Dimension: dim, Item: item, From: from, To: to, Op: op})
	}

	// The kind and every wall: a guarantee A had that B lacks.
	for _, g := range as.guarantees {
		if !slices.Contains(bs.guarantees, g) {
			add("guarantees", string(g), "met", "not met", OpMoveLoosen)
		}
	}

	// Network.
	netName := func(n Network) string {
		if n == "" {
			return string(NetEgress)
		}
		return string(n)
	}
	if netRank(bs.spec.Network) > netRank(as.spec.Network) {
		add(DimNetwork, "preset", netName(as.spec.Network), netName(bs.spec.Network), OpMoveLoosen)
	}
	for _, p := range bs.spec.HostPorts {
		if !slices.Contains(as.spec.HostPorts, p) {
			add(DimNetwork, "host-port:"+strconv.Itoa(p), "", "allowed", OpMoveLoosen)
		}
	}
	if !rulesTighten(as.spec.Rules, bs.spec.Rules) {
		add(DimNetwork, "rules", strconv.Itoa(len(as.spec.Rules))+" rule(s)", strconv.Itoa(len(bs.spec.Rules))+" rule(s)", OpMoveLoosen)
	}

	// File system.
	if as.spec.Tree == "" && bs.spec.Tree != "" {
		add(DimFilesystem, "tree", "", bs.spec.Tree, OpMoveLoosen)
	}
	for _, m := range bs.spec.Mounts {
		if !slices.ContainsFunc(as.spec.Mounts, func(x Mount) bool { return x.Src == m.Src && mountDst(x) == mountDst(m) && (x.RW || !m.RW) }) {
			mode := "ro"
			if m.RW {
				mode = "rw"
			}
			add(DimFilesystem, "mount:"+mountDst(m), "", mode, OpMoveLoosen)
		}
	}
	for _, o := range bs.spec.Overlays {
		if !slices.Contains(as.spec.Overlays, o) {
			add(DimFilesystem, "overlay:"+o.Dst, "", o.Lower, OpMoveLoosen)
		}
	}
	for _, n := range bs.spec.Named {
		if !slices.Contains(as.spec.Named, n) {
			add(DimFilesystem, "named:"+n, "", "mounted", OpMoveLoosen)
		}
	}
	for _, p := range as.spec.Hide {
		if !slices.Contains(bs.spec.Hide, p) {
			add(DimFilesystem, "hide:"+p, "hidden", "visible", OpMoveLoosen)
		}
	}

	// GPUs.
	for _, g := range bs.gpus {
		if !slices.ContainsFunc(as.gpus, func(x GPUHold) bool { return x.UUID == g.UUID }) {
			add(DimGPUs, "gpu:"+g.UUID, "", "held", OpMoveLoosen)
		}
	}
	if bs.spec.GPUProfiling && !as.spec.GPUProfiling {
		add(DimGPUs, itemGPUProfiling, "off", "on", OpMoveLoosen)
	}

	// Limits: a field above A's current value (an unset one is unlimited).
	var lc []limitChange
	af, bf := limitFields(as.limits), limitFields(bs.limits)
	for i := range af {
		if limitOrder(bf[i].name, bf[i].v) > limitOrder(af[i].name, af[i].v) {
			lc = append(lc, limitChange{field: af[i].name, from: af[i].v, to: bf[i].v, raise: true})
			add(DimLimits, af[i].name, limitText(af[i].name, af[i].v), limitText(bf[i].name, bf[i].v), OpRaiseLimits)
		}
	}

	// System calls: the filter dropped, put in observe, or a call allowed
	// that A's denied.
	if ap := as.sys; ap != nil {
		if bs.sys == nil {
			add(DimSyscalls, "filter", ap.Label(), "none", OpSyscallsLoosen)
		} else {
			bp := *bs.sys
			if ap.mode() == SysEnforce && bp.mode() != SysEnforce {
				add(DimSyscalls, "mode", string(SysEnforce), string(bp.mode()), OpSyscallsLoosen)
			}
			br, _, err := bp.resolve()
			if err != nil {
				return nil, nil, err
			}
			ar, _, err := ap.resolve()
			if err != nil {
				return nil, nil, err
			}
			// By call, its base verdict and its argument rules both
			// (syscallChanges): a rule B allows where A's denied (secure's
			// CLONE_NEWUSER overridden) is a loosening too, not only a call
			// allowed by name.
			var allowed []string
			for n, dir := range syscallChanges(ar, br) {
				if dir == dirLoosen {
					allowed = append(allowed, n)
				}
			}
			if len(allowed) > 0 {
				sort.Strings(allowed)
				shown := allowed
				if len(shown) > 8 {
					shown = append(slices.Clone(shown[:8]), fmt.Sprintf("and %d more", len(allowed)-8))
				}
				add(DimSyscalls, "allow", "denied", strings.Join(shown, " "), OpSyscallsLoosen)
			}
		}
	}

	// The profile (§20's diff): an item A's profile denies that B's
	// allows, or B has no profile to deny it. Syscalls are judged above,
	// on the filters themselves.
	if pa, pb := as.prof, bs.prof; pa != nil {
		if pb == nil {
			add("profile", pa.st.stamp.Name, pa.st.stamp.Name+"@"+pa.st.stamp.Revision, "none", OpMoveLoosen)
		}
		for _, dim := range ProfileDimensions {
			if dim == DimSyscalls {
				continue
			}
			for _, it := range profileItems[dim] {
				// No profile on B denies nothing: every item is allowed there.
				to := verdictAllow
				if pb != nil {
					to = pb.st.items[dim][it].Verdict
				}
				if itemDirection(dim, it, pa.st.items[dim][it].Verdict, to) != dirLoosen {
					continue
				}
				op := liveOps[dim]
				if op == "" {
					op = OpMoveLoosen
				}
				add(dim, it, verdictDeny, verdictAllow, op)
			}
		}
	}
	return out, lc, nil
}

// rulesTighten reports whether network rules b are a's or tighter: equal,
// or a's with deny rules put in front of them.
func rulesTighten(a, b []Rule) bool {
	if len(b) < len(a) {
		return false
	}
	n := len(b) - len(a)
	for i := 0; i < n; i++ {
		if b[i].Action != "deny" {
			return false
		}
	}
	for i := range a {
		if fmt.Sprintf("%+v", a[i]) != fmt.Sprintf("%+v", b[n+i]) {
			return false
		}
	}
	return true
}

// moveLabelPrefix is the TargetLabels namespace of a move's loosening.
const moveLabelPrefix = "move."

// authorizeMove asks the Authorizer about each op ls loosens, once per op,
// for anyone but the host's owner (Sideways: refused without a grant).
func (h *LocalHost) authorizeMove(ctx context.Context, a *localBox, bID string, bProvided *Provided, ls []MoveLoosening, lc []limitChange) error {
	who := IdentityFrom(ctx)
	if who.Owner || len(ls) == 0 {
		return nil
	}
	byOp := map[string][]MoveLoosening{}
	var ops []string
	for _, l := range ls {
		if byOp[l.Op] == nil {
			ops = append(ops, l.Op)
		}
		byOp[l.Op] = append(byOp[l.Op], l)
	}
	sort.Strings(ops)
	for _, op := range ops {
		var labels map[string]string
		if op == OpRaiseLimits {
			labels = limitLabels(a.spec.Labels, lc)
		} else {
			labels = map[string]string{}
			for k, v := range a.spec.Labels {
				if !strings.HasPrefix(k, limitLabelPrefix) {
					labels[k] = v
				}
			}
		}
		for k := range labels {
			if strings.HasPrefix(k, moveLabelPrefix) {
				delete(labels, k) // the acquirer's words, never the move's
			}
		}
		labels[moveLabelPrefix+"from"], labels[moveLabelPrefix+"to"] = a.id, bID
		for _, l := range byOp[op] {
			labels[moveLabelPrefix+l.Dimension+"."+l.Item] = "loosen"
		}
		if err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: op,
			Box: a.id, Target: bID, Owner: a.owner, Sideways: true, TargetLabels: labels, TargetProvided: bProvided}); err != nil {
			return fmt.Errorf("isolation: move %s to %s loosens it (%s): %w: %w", a.id, bID, describeLoosenings(byOp[op]), errMoveLoosening, err)
		}
	}
	return nil
}

func describeLoosenings(ls []MoveLoosening) string {
	parts := make([]string, 0, len(ls))
	for _, l := range ls {
		s := l.Dimension + " " + l.Item
		if l.From != "" || l.To != "" {
			s += " " + l.From + " -> " + l.To
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// ---- over a link ----------------------------------------------------

// moveParams are host.move's beside hostParams.Spec (the new box's).
type moveParams struct {
	From         WorkspaceRef  `json:"from"`
	Discard      bool          `json:"discard,omitempty"`
	Apply        string        `json:"apply,omitempty"` // the client's token for host.apply
	ApplyTimeout time.Duration `json:"apply_timeout,omitempty"`
}

// moveResult is host.move's answer: the new box's handle and the report,
// with the old box's release error beside them (as releaseResult's).
type moveResult struct {
	Open   openResult `json:"open"`
	Report MoveReport `json:"report"`
	Error  *rpcError  `json:"error,omitempty"`
}

// move serves host.move: the served Host's MoveWorkspace, as the caller;
// the old box's Apply runs at the client (host.apply), as at host.release.
func (s *hostServer) move(ctx, hctx context.Context, p *Peer, who Identity, in hostParams) (any, error) {
	mv, ok := s.h.(WorkspaceMover)
	if !ok {
		return nil, fmt.Errorf("%w: host.move", ErrNotImplemented)
	}
	if in.Spec == nil || in.Move == nil {
		return nil, errors.New("isolation: host.move needs a spec and a box")
	}
	opts := MoveOptions{Release: ReleaseOptions{Discard: in.Move.Discard, ApplyTimeout: in.Move.ApplyTimeout}}
	if in.Move.Apply != "" {
		opts.Release.Apply = s.applyBack(ctx, p, in.Move.Apply)
	}
	b, rep, err := mv.MoveWorkspace(hctx, in.Move.From, *in.Spec, opts)
	if rep.Released != nil {
		r := rep.Released.counted()
		if !who.Owner {
			r = r.Redacted() // what was left on the machine is the owner's to see
		}
		rep.Released = &r
	}
	if b == nil {
		return nil, err
	}
	o, kerr := s.keep(hctx, b, who, false, nil)
	if kerr != nil {
		return nil, errors.Join(err, kerr)
	}
	out := moveResult{Open: o, Report: rep}
	if err != nil {
		out.Error = encodeErr(err)
	}
	return out, nil
}

// applyBack is an Apply that runs at the client: each tree's changes sent
// on a stream with host.apply, the client's token naming its Apply.
func (s *hostServer) applyBack(ctx context.Context, p *Peer, token string) func(TreeRef, io.Reader, []string) error {
	return func(where TreeRef, tar io.Reader, deleted []string) error {
		enc := treeEncoding(p)
		st := p.OpenStream(false)
		go func() {
			w := treeWriter(st, enc)
			_, err := io.Copy(w, tar)
			if err == nil {
				err = w.Close()
			}
			if err != nil {
				_ = st.CloseWithError(err)
				return
			}
			_ = st.CloseWrite()
		}()
		err := p.Call(ctx, "host.apply", applyParams{Token: token, Stream: st.ID(), Where: where, Deleted: deleted, Encoding: enc, Refused: RefusedOf(tar)}, nil)
		st.Close()
		return err
	}
}

// MoveWorkspace is host.move: LocalHost.MoveWorkspace at the far end, as
// this link's caller. opts.Release.Apply runs HERE, as at Release.
func (rh *RemoteHost) MoveWorkspace(ctx context.Context, from WorkspaceRef, spec Spec, opts MoveOptions) (Box, MoveReport, error) {
	in := rh.params(ctx).setSpec(&spec)
	mp := &moveParams{From: from, Discard: opts.Release.Discard, ApplyTimeout: opts.Release.ApplyTimeout}
	if opts.Release.Apply != nil && !opts.Release.Discard {
		mp.Apply = crand.Text()
		rh.mu.Lock()
		rh.applies[mp.Apply] = opts.Release.Apply
		rh.mu.Unlock()
		defer func() { rh.mu.Lock(); delete(rh.applies, mp.Apply); rh.mu.Unlock() }()
	}
	in.Move = mp
	var out moveResult
	p := rh.peer()
	if err := p.Call(ctx, "host.move", in, &out); err != nil {
		return nil, MoveReport{}, rh.unavailable(p, err)
	}
	b := rh.track(p, out.Open, rh.as(ctx), false)
	if out.Error != nil {
		return b, out.Report, decodeErr(out.Error)
	}
	return b, out.Report, nil
}
