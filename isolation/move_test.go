package isolation

// Moving a workspace into a new box (move.go). Most run on a test-proc box
// (the test binary as the box agent, no walls); the end-to-end move, where
// the new box's limits and network are the kernel's, runs in bwrap.

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// treeOf reads a changes tar into path → content (a link: "-> target").
func treeOf(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeSymlink {
			out[h.Name] = "-> " + h.Linkname
			continue
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

// applied collects what a Release's Apply was given, per tree.
type applied struct {
	mu      sync.Mutex
	where   []TreeRef
	files   map[string]string
	deleted []string
	refused []RefusedChange
}

func (a *applied) apply(t *testing.T) func(TreeRef, io.Reader, []string) error {
	return func(w TreeRef, r io.Reader, del []string) error {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.where = append(a.where, w)
		a.refused = append(a.refused, RefusedOf(r)...)
		if a.files == nil {
			a.files = map[string]string{}
		}
		for k, v := range treeOf(t, r) {
			a.files[k] = v
		}
		a.deleted = append(a.deleted, del...)
		return nil
	}
}

// find is the last event of kind, all every one.
func (e *hostEvents) find(kind string) *Event {
	evs := e.all(kind)
	if len(evs) == 0 {
		return nil
	}
	return &evs[len(evs)-1]
}

func (e *hostEvents) all(kind string) []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Event
	for _, ev := range e.evs {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func boxIDs(t *testing.T, h Host) []string {
	t.Helper()
	bs, err := h.List(t.Context(), ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, b := range bs {
		ids = append(ids, b.ID)
	}
	slices.Sort(ids)
	return ids
}

// TestAMoveOverTheLinkCarriesAPushedWorkspaceTreeAndItsManifest: a
// workspace pushed into box A, changed there, moved over a link into B:
// A's release brings A's changes back to the client's Apply, the workspace
// in B has A's files, and B's release brings back only what changed since
// the move (A's work was applied once, at A's release).
func TestAMoveOverTheLinkCarriesAPushedWorkspaceTreeAndItsManifest(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	lp := fakeLeases{name: "port", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Env: []string{"PORT=4000"}}, nil
	}}
	h, evs := procHost(t, d, lp)
	rh := serveOver(t, h)
	ws := &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "web", Provider: "port", Mode: Exclusive}}}
	a, _, err := rh.Acquire(t.Context(), procSpec(d, "", ws))
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PushTree(t.Context(), "", tarOf(t, map[string]string{"a.txt": "one\n", "gone.txt": "x", "keep.txt": "same\n", "sub/s.txt": "s\n"}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, "echo two > a.txt; echo new > b.txt; rm gone.txt")

	var fromA applied
	b, rep, err := rh.MoveWorkspace(t.Context(), WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil),
		MoveOptions{Release: ReleaseOptions{Apply: fromA.apply(t)}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.From != a.ID() || rep.To != b.ID() || rep.Released == nil {
		t.Fatalf("report %+v", rep)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{b.ID()}) {
		t.Fatalf("boxes after the move: %v, want only %s", got, b.ID())
	}
	// A's release was a release: its changes reached the client's Apply.
	if fromA.files["a.txt"] != "two\n" || fromA.files["b.txt"] != "new\n" || !slices.Equal(fromA.deleted, []string{"gone.txt"}) {
		t.Errorf("A's release applied %v, deleted %v", fromA.files, fromA.deleted)
	}
	// The lease was handed over, never released and asked again.
	if got := log.get(); !slices.Equal(got, []string{"acquire:web"}) {
		t.Errorf("leases: %v, want the one grant handed on", got)
	}
	w2, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, w2, "cat a.txt b.txt keep.txt sub/s.txt; test -e gone.txt || echo nogone; echo $PORT"); out != "two\nnew\nsame\ns\nnogone\n4000\n" {
		t.Errorf("in B: %q", out)
	}
	if len(rep.Trees) != 1 || !rep.Trees[0].Copied || !rep.Trees[0].Pushed || rep.Trees[0].Entries != 4 || rep.Trees[0].Digest == "" {
		t.Errorf("trees %+v", rep.Trees)
	}
	runIn(t, w2, "echo three > keep.txt")
	if _, err := rh.Release(t.Context(), b.ID(), ReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("B's release without Apply or Discard: %v (the moved tree is B's to bring back)", err)
	}
	var fromB applied
	if _, err := rh.Release(t.Context(), b.ID(), ReleaseOptions{Apply: fromB.apply(t)}); err != nil {
		t.Fatal(err)
	}
	if len(fromB.files) != 1 || fromB.files["keep.txt"] != "three\n" || len(fromB.deleted) != 0 {
		t.Errorf("B brought back %v, deleted %v: want keep.txt only (A's changes were applied at A's release)", fromB.files, fromB.deleted)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:web", "release:web"}) {
		t.Errorf("leases: %v, want the grant released once, with B", got)
	}
	if ev := evs.find("box.move"); ev == nil || ev.Access.Box != a.ID() || ev.Access.Target != b.ID() || ev.Access.Op != OpMove || ev.Denied != "" {
		t.Errorf("box.move event %+v", ev)
	}
}

// TestAMoveReportsTheJobsItStops: the jobs running in A (its own and the
// workspace's) are listed in the report with their argv, and are gone
// with A: processes do not move.
func TestAMoveReportsTheJobsItStops(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(ctx, ExecSpec{Argv: []string{"sleep", "601"}, Background: true, Name: "box-sleeper"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(ctx, ExecSpec{Argv: []string{"sleep", "602"}, Background: true, Name: "ws-sleeper"}); err != nil {
		t.Fatal(err)
	}
	done, err := w.Exec(ctx, ExecSpec{Argv: []string{"true"}, Background: true, Name: "finished"})
	if err != nil {
		t.Fatal(err)
	}
	done.Wait()
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	got := map[string]string{}
	for _, j := range rep.Jobs {
		got[j.Workspace+"/"+j.Name] = strings.Join(j.Argv, " ")
	}
	if len(got) != 2 || got["/box-sleeper"] != "sleep 601" || got["w/ws-sleeper"] != "sleep 602" {
		t.Errorf("jobs reported %v, want the two running ones with their argv", got)
	}
	if js, _ := b.Jobs(ctx); len(js) != 0 {
		t.Errorf("B runs jobs it was never asked to: %+v", js)
	}
	if hostHasProcess("sleep\x00601\x00") || hostHasProcess("sleep\x00602\x00") {
		t.Error("a job of the old box outlived the move")
	}
}

// TestAFailedMoveLeavesTheOldBoxAsItWas: a copy that fails in B (B's
// grant renders a file where A's tree has a directory) releases B and
// leaves A running: its workspace, its files, its job, its lease.
func TestAFailedMoveLeavesTheOldBoxAsItWas(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	lp := fakeLeases{name: "cfg", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Files: []RenderedFile{{Path: "conf", Content: []byte("rendered\n")}}}, nil
	}}
	h, evs := procHost(t, d, lp)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "c", Provider: "cfg", Mode: Shared}}}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	w, err := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	// zz.bin sorts after conf/: the export is still streaming it when B's
	// import refuses conf/x, so the move's teardown cancels the export, and
	// the error reported must be the import's (the first), not the cancel.
	runIn(t, w, "rm conf; mkdir conf; echo mine > conf/x; echo work > work.txt; head -c 33554432 /dev/zero > zz.bin")
	if _, err := w.Exec(ctx, ExecSpec{Argv: []string{"sleep", "603"}, Background: true, Name: "s"}); err != nil {
		t.Fatal(err)
	}
	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a move whose copy fails in the new box: %v", err)
	}
	if rep.To == "" || rep.Released != nil {
		t.Fatalf("report %+v: want B started and A not released", rep)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes after the failed move: %v, want only A (%s)", got, a.ID())
	}
	if d.starts.Load() != 2 {
		t.Errorf("starts %d: B never started, so nothing was mid-move", d.starts.Load())
	}
	if out := runIn(t, w, "cat work.txt conf/x"); out != "work\nmine\n" {
		t.Errorf("A's workspace after the failed move: %q", out)
	}
	js, _ := w.Jobs(ctx)
	if len(js) != 1 || js[0].Exit != nil {
		t.Errorf("A's job after the failed move: %+v", js)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:c"}) {
		t.Errorf("leases %v: the grant must still be A's", got)
	}
	if ev := evs.find("box.move"); ev == nil || ev.Denied == "" {
		t.Errorf("box.move event %+v, want the failure", ev)
	}
	// A's own release still gives the grant back, once.
	if _, err := h.Release(ctx, a.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:c", "release:c"}) {
		t.Errorf("leases %v", got)
	}
}

// recordingAuthorizer allows ops and records what it was asked.
type recordingAuthorizer struct {
	mu    sync.Mutex
	asked []Access
	allow map[string]bool
}

func (r *recordingAuthorizer) authorize(_ context.Context, a Access) (Decision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, a)
	if !a.Sideways || r.allow[a.Op] {
		return Decision{Verdict: Allow}, nil
	}
	return Decision{Verdict: Deny, Reason: "not granted"}, nil
}

func (r *recordingAuthorizer) of(op string) []Access {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Access
	for _, a := range r.asked {
		if a.Op == op {
			out = append(out, a)
		}
	}
	return out
}

// TestALooserMoveWithoutTheOpIsRefusedAndATighterOneIsAllowed: a session
// moving its box into a looser network (none to egress, a host port) is
// asked OpMoveLoosen, Sideways: refused with no grant (A untouched, B
// gone), allowed with one (the labels name each loosening); a move that
// only tightens is asked nothing; the host's owner is never asked.
func TestALooserMoveWithoutTheOpIsRefusedAndATighterOneIsAllowed(t *testing.T) {
	d := registerProc(t, false)
	az := &recordingAuthorizer{allow: map[string]bool{}}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), Authorizer: az.authorize})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	ctx := WithIdentity(t.Context(), me)
	tight := procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"})
	tight.Network = NetNone
	tight.Labels = map[string]string{"project": "p", "move.network.preset": "spoofed"}
	loose := procSpec(d, "", nil)
	loose.Network, loose.HostPorts = NetEgress, []int{5432}

	a, _, err := h.Acquire(ctx, tight)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	runIn(t, w, "echo kept > k.txt")
	starts := d.starts.Load()
	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, loose, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "network preset none -> egress") {
		t.Fatalf("a looser move with no grant: %v", err)
	}
	if n := d.starts.Load() - starts; n != 0 {
		t.Errorf("a refused loosening started %d box(es): it is judged before B starts", n)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes after the refusal: %v, want only A", got)
	}
	if out := runIn(t, w, "cat k.txt"); out != "kept\n" {
		t.Errorf("A after the refusal: %q", out)
	}
	if len(rep.Loosened) != 2 {
		t.Errorf("loosened %+v, want the preset and the host port", rep.Loosened)
	}
	asked := az.of(OpMoveLoosen)
	if len(asked) != 1 || !asked[0].Sideways || asked[0].Box != a.ID() {
		t.Fatalf("OpMoveLoosen asked %+v", asked)
	}
	if l := asked[0].TargetLabels; l["move.network.preset"] != "loosen" || l["move.network.host-port:5432"] != "loosen" || l["project"] != "p" || l["move.from"] != a.ID() {
		t.Errorf("labels %v", l)
	}
	if len(az.of(OpMove)) == 0 {
		t.Error("the move was not asked as the box's owner op")
	}

	// With the grant, the same move goes through.
	az.allow[OpMoveLoosen] = true
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, loose, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, mustWS(t, b, "w"), "cat k.txt"); out != "kept\n" {
		t.Errorf("B: %q", out)
	}

	// Back to none: tighter, nothing asked.
	az.allow[OpMoveLoosen] = false
	n := len(az.of(OpMoveLoosen))
	c, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: b.ID(), Workspace: "w"}, tight, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("a tighter move: %v", err)
	}
	if len(rep.Loosened) != 0 || len(az.of(OpMoveLoosen)) != n {
		t.Errorf("a tighter move was judged loose: %+v", rep.Loosened)
	}

	// The host's owner moves looser without being asked.
	owner := WithIdentity(t.Context(), Identity{ID: "unix:me", Owner: true})
	e, _, err := h.MoveWorkspace(owner, WorkspaceRef{Box: c.ID(), Workspace: "w"}, loose, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("the owner's looser move: %v", err)
	}
	if len(az.of(OpMoveLoosen)) != n {
		t.Error("the host's owner was asked")
	}
	if info, _ := e.Info(t.Context()); info.Owner != me.ID {
		t.Errorf("the new box's owner is %q, want the old box's (%s)", info.Owner, me.ID)
	}
	h.Release(ctx, e.ID(), ReleaseOptions{Discard: true})
}

func mustWS(t *testing.T, b Box, name string) Workspace {
	t.Helper()
	list, err := b.Workspaces(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if i.Name == name {
			w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: name, Owner: i.Owner})
			if err != nil {
				t.Fatal(err)
			}
			return w
		}
	}
	t.Fatalf("no workspace %s", name)
	return nil
}

// TestAMoveDoesNotCarryABoxWrittenGit: what A's box wrote into a .git
// (a hook, a changed config, a deletion) and its escaping links are not
// carried, each reported with its tree; the engine's own pushed .git
// entries the box left alone are. B's release then brings back nothing
// in a .git, and A's release still reports the box's to its Apply (with
// A's other changes: B reports only what changed since the move).
func TestAMoveDoesNotCarryABoxWrittenGit(t *testing.T) {
	d := registerProc(t, false)
	h, evs := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	pushed := map[string]string{".git/config": "[core]\n", ".git/HEAD": "ref: refs/heads/main\n", ".git/description": "repo\n", "src.go": "package x\n"}
	if err := w.PushTree(ctx, "", tarOf(t, pushed, map[string]string{"rel": "src.go"})); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, `mkdir -p .git/hooks; echo evil > .git/hooks/pre-commit; echo '[core] fsmonitor=evil' > .git/config; rm .git/HEAD
ln -s /etc/passwd abs; ln -s .git/config cfg; ln -s ../../outside up; echo ok > new.go`)
	var fromA applied
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Apply: fromA.apply(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	var refused []string
	for _, r := range rep.Refused {
		if r.Where == nil || r.Where.Workspace != "w" {
			t.Errorf("refusal %+v names no tree", r)
		}
		refused = append(refused, r.Path)
	}
	slices.Sort(refused)
	if want := []string{".git/HEAD", ".git/config", ".git/hooks/pre-commit", "abs", "cfg", "up"}; !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
	if n := len(evs.all("box.move-refused")); n != 6 {
		t.Errorf("%d box.move-refused events, want 6", n)
	}
	w2 := mustWS(t, b, "w")
	out := runIn(t, w2, "cat src.go new.go .git/description; readlink rel; for f in .git/hooks/pre-commit .git/config abs cfg up; do test -e $f -o -L $f && echo HAS $f; done; true")
	if out != "package x\nok\nrepo\nsrc.go\n" {
		t.Errorf("in B: %q", out)
	}
	// B's changes since the push hold nothing in a .git: the box's .git
	// writes were never carried, and the engine's are unchanged.
	dir := t.TempDir()
	var refusedAtB []RefusedChange
	if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: func(_ TreeRef, r io.Reader, del []string) error {
		for _, dl := range del {
			if gitComponent(dl) {
				t.Errorf("B's release deletes %s", dl)
			}
		}
		return ApplyChangesWith(dir, r, del, ApplyOptions{Git: true, OnRefused: func(p, why string) { refusedAtB = append(refusedAtB, RefusedChange{Path: p, Why: why}) }})
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("B's release wrote a .git into the host even with ApplyOptions.Git: %v", err)
	}
	// new.go was A's change, applied at A's release: B reports since the move.
	if _, err := os.Stat(filepath.Join(dir, "new.go")); !errors.Is(err, os.ErrNotExist) || fromA.files["new.go"] != "ok\n" {
		t.Errorf("new.go: at B's release %v, at A's %q: want it applied once, at A's", err, fromA.files["new.go"])
	}
	// A's release reported the box's own .git writes to its Apply, as any
	// release does: the move did not hide them.
	if fromA.files[".git/hooks/pre-commit"] != "evil\n" {
		t.Errorf("A's release did not hand its Apply the box's .git write: %v", fromA.files)
	}
}

// TestAMoveRefusesWhatItCannotCarry: another workspace in A (it would end
// with A), a pushed tree with no Apply or Discard, another Tree, and a
// changed workspace spec are refused before anything starts.
func TestAMoveRefusesWhatItCannotCarry(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	tree := t.TempDir()
	a, _, err := h.Acquire(ctx, procSpec(d, tree, &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	starts := d.starts.Load()
	other := procSpec(d, t.TempDir(), nil)
	if _, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, other, MoveOptions{}); !errors.Is(err, ErrDenied) {
		t.Errorf("another Tree: %v", err)
	}
	changed := procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "someone-else"})
	if _, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, changed, MoveOptions{}); !errors.Is(err, ErrDenied) {
		t.Errorf("another workspace owner: %v", err)
	}
	if _, err := a.Workspace(ctx, WorkspaceSpec{Name: "x", Owner: "o"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{}); !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "x") {
		t.Errorf("another workspace: %v", err)
	}
	wx, _ := a.Workspace(ctx, WorkspaceSpec{Name: "x", Owner: "o"})
	wx.Close(ctx)
	if err := a.PushTree(ctx, filepath.Join(tree, "p"), tarOf(t, map[string]string{"f": "1"}, nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{}); !errors.Is(err, ErrBusy) {
		t.Errorf("a pushed tree with neither Apply nor Discard: %v", err)
	}
	if _, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "nope"}, procSpec(d, "", nil), MoveOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such workspace: %v", err)
	}
	if d.starts.Load() != starts {
		t.Errorf("a refused move started a box")
	}
	// The Tree moves by reference: the pushed tree in it is not copied,
	// its manifest is, and B's release brings back the change made in A.
	if err := os.WriteFile(filepath.Join(tree, "p", "f"), []byte("2"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rep.References, "tree:"+tree) {
		t.Errorf("references %v", rep.References)
	}
	for _, tr := range rep.Trees {
		if tr.Copied {
			t.Errorf("a tree in the Tree was copied: %+v", tr)
		}
	}
	var fromB applied
	if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: fromB.apply(t)}); err != nil {
		t.Fatal(err)
	}
	if fromB.files["f"] != "2" {
		t.Errorf("B brought back %v", fromB.files)
	}
}

// ---- in bwrap ----

// TestABwrapMoveCarriesTheWorkspaceIntoABoxWithItsOwnLimitsAndNetwork:
// files written in A are in B, B runs under B's memory.max and pids.max
// with B's network (none: loopback only), and A is gone, cgroup and all.
func TestABwrapMoveCarriesTheWorkspaceIntoABoxWithItsOwnLimitsAndNetwork(t *testing.T) {
	parent := cgroupParent(t)
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: parent})
	ctx := WithIdentity(t.Context(), me)
	specA := Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Network: NetEgress,
		Limits: Limits{MemoryMax: 768 << 20, Pids: 512}, Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}}
	a, _, err := h.Acquire(ctx, specA)
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	w, err := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	wi, _ := w.Info(ctx)
	runIn(t, w, "mkdir -p sub .git; echo one > a.txt; echo two > sub/b.txt; ln -s a.txt link; head -c 300000 /dev/urandom > blob; echo '[core]' > .git/config")
	sumA := runIn(t, w, "sha256sum blob")
	if err := a.PushTree(ctx, "/tmp/p", tarOf(t, map[string]string{"x.txt": "x\n"}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, a, "echo y > /tmp/p/x.txt; echo n > /tmp/p/new.txt")
	if out := runIn(t, a, "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d \" \""); strings.TrimSpace(out) == "lo" {
		t.Fatalf("A (egress) has only loopback: the network check below proves nothing")
	}

	specB := Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Network: NetNone, Limits: Limits{MemoryMax: 512 << 20, Pids: 256}}
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, specB, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Loosened) != 0 {
		t.Errorf("a tighter move loosened %+v", rep.Loosened)
	}
	// The workspace's Dir was never pushed: every entry in it is the
	// box's, so its .git is not carried.
	if len(rep.Refused) != 1 || rep.Refused[0].Path != ".git/config" {
		t.Errorf("refused %+v, want the box-written .git/config", rep.Refused)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{b.ID()}) {
		t.Fatalf("boxes after the move: %v", got)
	}
	w2 := mustWS(t, b, "w")
	wi2, _ := w2.Info(ctx)
	if wi2.Dir != wi.Dir {
		t.Errorf("the workspace's dir is %s in B, %s in A", wi2.Dir, wi.Dir)
	}
	if out := runIn(t, w2, "cat a.txt sub/b.txt; readlink link; test -e .git/config && echo HAS-GIT; true"); out != "one\ntwo\na.txt\n" {
		t.Errorf("in B: %q", out)
	}
	if got := runIn(t, w2, "sha256sum blob"); got != sumA {
		t.Errorf("blob in B %q, in A %q", got, sumA)
	}
	if out := runIn(t, b, "cat /tmp/p/x.txt /tmp/p/new.txt"); out != "y\nn\n" {
		t.Errorf("the pushed tree in B: %q", out)
	}
	if out := strings.TrimSpace(runIn(t, b, "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d \" \"")); out != "lo" {
		t.Errorf("B's network devices %q, want loopback only (none)", out)
	}
	var cgs []string
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if e.IsDir() {
			cgs = append(cgs, filepath.Join(parent, e.Name()))
		}
	}
	if len(cgs) != 1 {
		t.Fatalf("cgroups under the parent after the move: %v, want B's only", cgs)
	}
	read := func(f string) string { return strings.TrimSpace(string(must(os.ReadFile(filepath.Join(cgs[0], f))))) }
	if got := read("memory.max"); got != strconv.Itoa(512<<20) {
		t.Errorf("B's memory.max = %s", got)
	}
	if got := read("pids.max"); got != "256" {
		t.Errorf("B's pids.max = %s", got)
	}
	if bi, _ := b.Info(ctx); bi.Limits.MemoryMax != 512<<20 {
		t.Errorf("B's limits %+v", bi.Limits)
	}
	var fromB applied
	if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: fromB.apply(t)}); err != nil {
		t.Fatal(err)
	}
	if fromB.files["x.txt"] != "y\n" || fromB.files["new.txt"] != "n\n" || len(fromB.files) != 2 {
		t.Errorf("B's release brought back %v, want A's changes since the push", fromB.files)
	}
}

// TestABwrapMoveToAWeakerProfileIsAskedPerDimension: moving a box under
// balanced into one under open is §20's diff, each item balanced denies
// and open allows a loosening, asked with its dimension's op (limits as
// OpRaiseLimits, the fixed ones as OpMoveLoosen): refused for a session
// with no grant; the same profile again is no loosening at all.
func TestABwrapMoveToAWeakerProfileIsAskedPerDimension(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t)})
	ctx := WithIdentity(t.Context(), me)
	spec := func(p string) Spec {
		return Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Profile: &ProfileSpec{Name: p},
			Limits:    Limits{MemoryMax: 1 << 30, Pids: 512, CPUWeight: 100},
			Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}}
	}
	a, _, err := h.Acquire(ctx, spec(ProfileBalanced))
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) || errors.Is(err, ErrUnavailable) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	open := spec(ProfileOpen)
	open.Workspace = nil
	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, open, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("balanced to open with no grant: %v", err)
	}
	var profileItems int
	for _, l := range rep.Loosened {
		if l.From == verdictDeny && l.To == verdictAllow {
			profileItems++
			if want := liveOps[l.Dimension]; want != "" && l.Op != want {
				t.Errorf("%s %s asked as %s, want %s", l.Dimension, l.Item, l.Op, want)
			} else if want == "" && l.Op != OpMoveLoosen {
				t.Errorf("%s %s asked as %s, want %s", l.Dimension, l.Item, l.Op, OpMoveLoosen)
			}
		}
	}
	if profileItems == 0 {
		t.Errorf("no profile item judged loosened: %+v", rep.Loosened)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes after the refusal: %v", got)
	}
	same := spec(ProfileBalanced)
	same.Workspace = nil
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, same, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("balanced to balanced: %v (loosened %+v)", err, rep.Loosened)
	}
	h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
}

// countingApply counts, per path, how many times an Apply was given it
// (a file or a deletion), across every release it is passed to.
type countingApply struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *countingApply) apply(t *testing.T) func(TreeRef, io.Reader, []string) error {
	return func(_ TreeRef, r io.Reader, del []string) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.n == nil {
			c.n = map[string]int{}
		}
		for k := range treeOf(t, r) {
			c.n[k]++
		}
		for _, d := range del {
			c.n["-"+d]++
		}
		return nil
	}
}

// TestAMoveAppliesEachChangeOnce: across a move and B's release, every
// change since the original push reaches the caller's Apply exactly once.
// With Apply at the move, A's changes come back at A's release and B's
// manifest is rebased (B reports what changed since the move); with
// Discard, nothing comes back at the move and B's release brings A's work
// and B's, against the original push. Before the rebase, A's changes rode
// in B's manifest too and came back twice.
func TestAMoveAppliesEachChangeOnce(t *testing.T) {
	for _, mode := range []string{"apply", "discard"} {
		t.Run(mode, func(t *testing.T) {
			d := registerProc(t, false)
			h, _ := procHost(t, d)
			ctx := WithIdentity(t.Context(), me)
			a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
			if err != nil {
				t.Fatal(err)
			}
			w := mustWS(t, a, "w")
			if err := w.PushTree(ctx, "", tarOf(t, map[string]string{"a.txt": "one\n", "gone.txt": "x", "keep.txt": "same\n", "later.txt": "l\n"}, nil)); err != nil {
				t.Fatal(err)
			}
			runIn(t, w, "echo two > a.txt; echo new > b.txt; rm gone.txt")
			var c countingApply
			opts := MoveOptions{Release: ReleaseOptions{Apply: c.apply(t)}}
			if mode == "discard" {
				opts.Release = ReleaseOptions{Discard: true}
			}
			b, _, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), opts)
			if err != nil {
				t.Fatal(err)
			}
			atMove := len(c.n)
			runIn(t, mustWS(t, b, "w"), "echo three > keep.txt; rm later.txt")
			if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: c.apply(t)}); err != nil {
				t.Fatal(err)
			}
			want := map[string]int{"a.txt": 1, "b.txt": 1, "-gone.txt": 1, "keep.txt": 1, "-later.txt": 1}
			if !maps.Equal(c.n, want) {
				t.Errorf("applied %v, want each change once: %v", c.n, want)
			}
			if mode == "discard" && atMove != 0 {
				t.Errorf("a Discard move applied %d paths at A's release", atMove)
			}
			if mode == "apply" && atMove != 3 {
				t.Errorf("an Apply move applied %d paths at A's release, want A's 3", atMove)
			}
		})
	}
}

// TestAMoveWhoseCopyIsCorruptedOnTheWayFails: a tree that lands in B
// other than it was sent (one byte of one file changed between the host's
// filter and B's import, the tar still well formed) fails the move on
// the digests: B is released, A runs on with its workspace, its files and
// its job, and nothing was applied. Without the comparison the move
// succeeds with the corrupted file in B.
func TestAMoveWhoseCopyIsCorruptedOnTheWayFails(t *testing.T) {
	d := registerProc(t, false)
	h, evs := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, a.ID(), ReleaseOptions{Discard: true})
	w := mustWS(t, a, "w")
	runIn(t, w, "echo precious > work.txt; echo other > other.txt")
	if _, err := w.Exec(ctx, ExecSpec{Argv: []string{"sleep", "604"}, Background: true, Name: "s"}); err != nil {
		t.Fatal(err)
	}
	moveImportHook = func(r io.Reader) io.Reader { return corruptTar(r, "work.txt") }
	t.Cleanup(func() { moveImportHook = nil })
	var c countingApply
	_, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Apply: c.apply(t)}})
	if err == nil || !strings.Contains(err.Error(), "did not land whole") {
		t.Fatalf("a move whose copy was corrupted: %v", err)
	}
	if rep.To == "" || rep.Released != nil || len(c.n) != 0 {
		t.Fatalf("report %+v, applied %v: want B started, A not released, nothing applied", rep, c.n)
	}
	if got := boxIDs(t, h); !slices.Equal(got, []string{a.ID()}) {
		t.Errorf("boxes after the failed move: %v, want only A (%s)", got, a.ID())
	}
	if out := runIn(t, w, "cat work.txt other.txt"); out != "precious\nother\n" {
		t.Errorf("A's workspace after the failed move: %q", out)
	}
	if js, _ := w.Jobs(ctx); len(js) != 1 || js[0].Exit != nil {
		t.Errorf("A's job after the failed move: %+v", js)
	}
	if ev := evs.find("box.move"); ev == nil || ev.Denied == "" {
		t.Errorf("box.move event %+v, want the failure", ev)
	}
}

// corruptTar is r with the first byte of name's content changed.
func corruptTar(r io.Reader, name string) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		err := func() error {
			tr, tw := tar.NewReader(r), tar.NewWriter(pw)
			for {
				hd, err := tr.Next()
				if err == io.EOF {
					return tw.Close()
				}
				if err != nil {
					return err
				}
				body, err := io.ReadAll(tr)
				if err != nil {
					return err
				}
				if hd.Name == name && len(body) > 0 {
					body[0] ^= 0x20
				}
				if err := tw.WriteHeader(hd); err != nil {
					return err
				}
				if _, err := tw.Write(body); err != nil {
					return err
				}
			}
		}()
		pw.CloseWithError(err)
	}()
	return pr
}

// TestAMoveCarriesEmptyDirectoriesAndNotTheWorkspacesTmp: a tree's
// empty directories land in B (a build's output dir, a nested one, an
// empty dir beside files), counted in the digest; a box-written empty
// directory in a .git is refused like any .git entry; and the workspace's
// $TMPDIR is not carried (it is outside the workspace's Dir: B's is new).
func TestAMoveCarriesEmptyDirectoriesAndNotTheWorkspacesTmp(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	runIn(t, mustWS(t, a, "w"), `mkdir -p build/out deep/a/b src .git/refs/tags; echo x > src/x.go; echo scratch > "$TMPDIR/t"`)
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	out := runIn(t, mustWS(t, b, "w"), `for d in build/out deep/a/b src .git/refs/tags; do test -d $d && echo has $d; done; cat src/x.go; test -e "$TMPDIR/t" && echo HAS-TMP; true`)
	if out != "has build/out\nhas deep/a/b\nhas src\nx\n" {
		t.Errorf("in B: %q", out)
	}
	if len(rep.Trees) != 1 || rep.Trees[0].Entries != 3 {
		t.Errorf("trees %+v: want 3 entries (src/x.go, build/out, deep/a/b)", rep.Trees)
	}
	if len(rep.Refused) != 1 || rep.Refused[0].Path != ".git/refs/tags" {
		t.Errorf("refused %+v, want the box-written empty .git/refs/tags", rep.Refused)
	}
}
