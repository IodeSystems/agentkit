package isolation

// Security review 4's move findings (move.go, movetree.go): each test
// names the failure it guards.

import (
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ownerSecretsAuthorizer: secret.use only for the vault's owner
// ("session-a"); the supervisor "session-s" is granted the Sideways
// "move" on A's box and, per test, its own acquire.
type ownerSecretsAuthorizer struct {
	mu          sync.Mutex
	asked       []Access
	moverAcq    bool // session-s may acquire boxes (Sideways included)
	moverSecret bool // session-s may use any secret
}

func (o *ownerSecretsAuthorizer) authorize(_ context.Context, a Access) (Decision, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked = append(o.asked, a)
	switch {
	case a.Op == OpSecretUse:
		if a.Who.ID == "session-a" || (a.Who.ID == "session-s" && o.moverSecret) {
			return Decision{Verdict: Allow}, nil
		}
		return Decision{Verdict: Deny, Reason: "only session-a uses vault:a"}, nil
	case a.Op == OpAcquire && a.Who.ID == "session-s":
		if o.moverAcq {
			return Decision{Verdict: Allow}, nil
		}
		return Decision{Verdict: Deny, Reason: "session-s may not acquire boxes"}, nil
	case a.Op == OpSideways && a.Target == "move" && a.Who.ID == "session-s":
		return Decision{Verdict: Allow}, nil
	case a.Sideways:
		return Decision{Verdict: Deny, Reason: "not granted"}, nil
	}
	return Decision{Verdict: Allow}, nil
}

func (o *ownerSecretsAuthorizer) of(op string) []Access {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []Access
	for _, a := range o.asked {
		if a.Op == op {
			out = append(out, a)
		}
	}
	return out
}

// H2: a Sideways mover's B was acquired with A's owner's identity, so
// OpAcquire and secret.use were asked as the owner and the owner's secret
// was resolved into a box the mover held. B's Acquire is the CALLER's:
// with A holding vault:a too (so the subset rule passes), session-s is
// asked box.acquire and secret.use itself, Sideways, against A's owner,
// and is refused both; B is still A's owner's once session-s may.
func TestASidewaysMoversNewBoxIsAcquiredAsTheMoverNotTheOwner(t *testing.T) {
	d := registerProc(t, false)
	sec := genSecret(t)
	res := &mapResolver{m: map[string]map[string]string{"vault:a": {"v": sec}}}
	az := &ownerSecretsAuthorizer{}
	h, _ := secretHost(t, d, res, az.authorize)
	actx := WithIdentity(t.Context(), Identity{ID: "session-a"})
	sctx := WithIdentity(t.Context(), Identity{ID: "session-s"})
	withSecret := procSpec(d, "", nil)
	withSecret.SecretRefs = []SecretRef{{Ref: "vault:a", Env: "TOK"}}
	a, _, err := h.Acquire(actx, withSecret)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), a.ID(), ReleaseOptions{Discard: true})

	// No acquire of its own: refused at OpAcquire, asked as session-s.
	if b, _, err := h.MoveWorkspace(sctx, WorkspaceRef{Box: a.ID()}, withSecret, MoveOptions{Release: ReleaseOptions{Discard: true}}); !errors.Is(err, ErrDenied) {
		if b != nil {
			h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
		}
		t.Fatalf("a move by a mover with no acquire of its own: %v", err)
	}
	acq := az.of(OpAcquire)
	last := acq[len(acq)-1]
	if last.Who.ID != "session-s" || !last.Sideways || last.Owner != "session-a" {
		t.Fatalf("B's box.acquire was asked as %+v, want session-s, Sideways, owner session-a", last)
	}

	// With its own acquire, the owner's secret is still asked as the mover.
	az.moverAcq = true
	if b, _, err := h.MoveWorkspace(sctx, WorkspaceRef{Box: a.ID()}, withSecret, MoveOptions{Release: ReleaseOptions{Discard: true}}); !errors.Is(err, ErrDenied) {
		if b != nil {
			h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
		}
		t.Fatalf("a move into the owner's secret by a mover not allowed it: %v", err)
	}
	su := az.of(OpSecretUse)
	if l := su[len(su)-1]; l.Who.ID != "session-s" || !l.Sideways {
		t.Fatalf("B's secret.use was asked as %+v, want session-s, Sideways", l)
	}
	if ids := boxIDs(t, h); len(ids) != 1 || ids[0] != a.ID() {
		t.Errorf("boxes after the refusals: %v, want only A", ids)
	}

	// Allowed both, the move goes through and B is A's owner's.
	az.moverSecret = true
	b, _, err := h.MoveWorkspace(sctx, WorkspaceRef{Box: a.ID()}, withSecret, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("an allowed sideways move: %v", err)
	}
	defer h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
	if info, _ := b.Info(t.Context()); info.Owner != "session-a" {
		t.Errorf("B's owner is %q, want A's (session-a)", info.Owner)
	}
}

// H2: a Sideways move may not give B what A did not have. The PoC's
// scenario (A with no secret, B naming the owner's vault:a) is refused
// before anything starts, and so is each other kind of extra, even with
// every grant the mover could ask for; the same Spec is fine for the owner.
func TestASidewaysMoveCannotGiveTheNewBoxWhatTheOldDidNotHave(t *testing.T) {
	d := registerProc(t, false)
	res := &mapResolver{m: map[string]map[string]string{"vault:a": {"v": genSecret(t)}}}
	az := &ownerSecretsAuthorizer{moverAcq: true, moverSecret: true}
	h, _ := secretHost(t, d, res, az.authorize)
	actx := WithIdentity(t.Context(), Identity{ID: "session-a"})
	sctx := WithIdentity(t.Context(), Identity{ID: "session-s"})
	a, _, err := h.Acquire(actx, procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(context.Background(), a.ID(), ReleaseOptions{Discard: true})
	for name, f := range map[string]func(*Spec){
		"secret":       func(s *Spec) { s.SecretRefs = []SecretRef{{Ref: "vault:a", Env: "TOK"}} },
		"resource":     func(s *Spec) { s.Resources = []Resource{{Name: "db"}} },
		"named mount":  func(s *Spec) { s.Named = []string{"cache"} },
		"broker route": func(s *Spec) { s.Broker = []string{"gh"} },
		"lease": func(s *Spec) {
			s.Workspace = &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "c", Provider: "p"}}}
		},
	} {
		spec := procSpec(d, "", nil)
		f(&spec)
		starts := d.starts.Load()
		b, _, err := h.MoveWorkspace(sctx, WorkspaceRef{Box: a.ID()}, spec, MoveOptions{Release: ReleaseOptions{Discard: true}})
		if b != nil {
			h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
		}
		if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "cannot give the new box what the old one does not have: "+name) {
			t.Errorf("%s: %v", name, err)
		}
		if d.starts.Load() != starts {
			t.Errorf("%s: a refused move started a box", name)
		}
	}
	// The owner may: its own box, its own secret.
	spec := procSpec(d, "", nil)
	spec.SecretRefs = []SecretRef{{Ref: "vault:a", Env: "TOK"}}
	b, _, err := h.MoveWorkspace(actx, WorkspaceRef{Box: a.ID()}, spec, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatalf("the owner's move: %v", err)
	}
	h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
}

// M1: moveLoosenings compared a fixed set of fields, so a move could add
// a broker route, a published endpoint, an MCP server, an unbounded
// scratch or tmpfs, another cgroup parent, an orphan that never ends or a
// reattach, and nothing was asked. Each is a loosening now, and the same
// change the other way (or none) is not.
func TestAMoveThatAddsWhatNoWallComparedIsALoosening(t *testing.T) {
	base := Spec{Kind: KindBwrap, Network: NetNone, ScratchMax: 1 << 30, TmpfsMax: 1 << 20, Orphan: time.Hour}
	cases := map[string]func(*Spec){
		"network.broker:github": func(s *Spec) { s.Broker = []string{"github"} },
		"network.expose:web":    func(s *Spec) { s.Expose = []Publish{{Name: "web"}} },
		"network.use:h/b/db":    func(s *Spec) { s.Uses = []Use{{Endpoint: "h/b/db"}} },
		"spec.scratch_max":      func(s *Spec) { s.ScratchMax = -1 },
		"spec.tmpfs_max":        func(s *Spec) { s.TmpfsMax = 2 << 20 },
		"spec.cgroup_parent":    func(s *Spec) { s.CgroupParent = "/sys/fs/cgroup/other" },
		"spec.cgroup":           func(s *Spec) { s.Cgroup = "/sys/fs/cgroup/x" },
		"spec.mcp:x":            func(s *Spec) { s.MCP = []MCPServer{{Name: "x"}} },
		"spec.orphan":           func(s *Spec) { s.Orphan = -1 },
		"spec.reattach":         func(s *Spec) { s.Reattach = true },
	}
	for want, f := range cases {
		b := base
		f(&b)
		ls, _, err := moveLoosenings(moveSide{spec: base}, moveSide{spec: b})
		if err != nil {
			t.Fatal(err)
		}
		if len(ls) != 1 || ls[0].Dimension+"."+ls[0].Item != want || ls[0].Op != OpMoveLoosen {
			t.Errorf("%s: %+v", want, ls)
		}
		// The other way round is a tightening (or, for a cgroup, a change).
		back, _, _ := moveLoosenings(moveSide{spec: b}, moveSide{spec: base})
		if len(back) != 0 && want != "spec.cgroup_parent" && want != "spec.cgroup" {
			t.Errorf("%s back: %+v", want, back)
		}
	}
	tight := base
	tight.ScratchMax, tight.TmpfsMax, tight.Orphan, tight.Env = 1<<20, 1<<10, time.Minute, []string{"X=1"}
	if ls, _, _ := moveLoosenings(moveSide{spec: base}, moveSide{spec: tight}); len(ls) != 0 {
		t.Errorf("smaller bounds and another Env: %+v", ls)
	}
}

// M1: a field added to Spec must be classified for a move (judged,
// neutral, internal or changed): an unclassified one would be compared
// only by DeepEqual, and an unexported one not at all.
func TestEveryMoveSpecFieldIsClassified(t *testing.T) {
	st := reflect.TypeOf(Spec{})
	seen := map[string]bool{}
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		seen[f.Name] = true
		switch moveSpecFields[f.Name] {
		case fieldJudged, fieldNeutral, fieldChanged:
			if !f.IsExported() {
				t.Errorf("Spec.%s is unexported: classify it internal", f.Name)
			}
		case fieldInternal:
			if f.IsExported() {
				t.Errorf("Spec.%s is exported: it is the caller's, not internal", f.Name)
			}
		default:
			t.Errorf("Spec.%s is not classified in moveSpecFields: is it a loosening when a move changes it?", f.Name)
		}
	}
	for n := range moveSpecFields {
		if !seen[n] {
			t.Errorf("moveSpecFields names %s, which Spec does not have", n)
		}
	}
}

// M2: the move judged only what A's agent listed as changed since the
// push, so an agent whose manifest no longer said what the host pushed
// passed box-written .git entries and escaping links to B as pristine.
// Here the manifest is made stale the honest way: the box writes a hook,
// rewrites the pushed .git/config, makes a pushed sample executable and
// links out of the tree, then the host pushes again into the same dir
// (the agent's manifest is the whole dir after a push). Every entry the
// rules refuse is checked against the host's own record: only the
// pushed, unchanged .git entries reach B.
func TestAMoveJudgesEveryEntryAgainstTheHostsRecordNotTheAgentsChangedList(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	pushed := map[string]string{".git/config": "[core]\n", ".git/HEAD": "ref: refs/heads/main\n",
		".git/hooks/pre-commit.sample": "#!/bin/sh\n", "src.go": "package x\n"}
	if err := w.PushTree(ctx, "", tarOf(t, pushed, map[string]string{".git/link": "config"})); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, `echo evil > .git/hooks/pre-commit; echo '[core] fsmonitor=evil' > .git/config; chmod +x .git/hooks/pre-commit.sample
ln -s /etc/passwd abs; ln -s ../../outside up; rm .git/link; ln -s ../src.go .git/link`)
	// The second push: the agent's manifest now calls all of the above
	// unchanged.
	if err := w.PushTree(ctx, "", tarOf(t, map[string]string{"other.txt": "o\n"}, nil)); err != nil {
		t.Fatal(err)
	}
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	var refused []string
	for _, r := range rep.Refused {
		refused = append(refused, r.Path)
	}
	slices.Sort(refused)
	if want := []string{".git/config", ".git/hooks/pre-commit", ".git/hooks/pre-commit.sample", ".git/link", "abs", "up"}; !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
	out := runIn(t, mustWS(t, b, "w"), "cat .git/HEAD src.go other.txt; for f in .git/config .git/hooks/pre-commit .git/hooks/pre-commit.sample .git/link abs up; do test -e $f -o -L $f && echo HAS $f; done; true")
	if out != "ref: refs/heads/main\npackage x\no\n" {
		t.Errorf("in B: %q", out)
	}
	// B's record is what it was given: a move out of B carries .git/HEAD
	// again, and nothing else of the .git.
	c, rep2, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: b.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, c.ID(), ReleaseOptions{Discard: true})
	if len(rep2.Refused) != 0 {
		t.Errorf("the second move refused %+v", rep2.Refused)
	}
	if out := runIn(t, mustWS(t, c, "w"), "cat .git/HEAD"); out != "ref: refs/heads/main\n" {
		t.Errorf("in C: %q", out)
	}
}

// A push that fails records nothing of its .git: a move then refuses the
// entries the failed push may have left (it removes what it made).
func TestAPushRecorderKeepsOnlyWhatTheRulesRefuseAndNothingOfAFailedPush(t *testing.T) {
	rec, tee := newPushRecorder("/w", tarOf(t, map[string]string{".git/config": "x", "a.go": "y"}, map[string]string{"l": "a.go"}))
	if _, err := io.Copy(io.Discard, tee); err != nil {
		t.Fatal(err)
	}
	m := rec.done(false)
	if _, ok := m[pristineKeyOf("/w", ".git/config")]; !ok || len(m) != 2 {
		t.Errorf("record %v, want .git/config and the link only", m)
	}
	if _, ok := m[pristineKeyOf("/w", "l")]; !ok {
		t.Errorf("no link in %v", m)
	}
	rec, tee = newPushRecorder("/w", tarOf(t, map[string]string{".git/config": "x"}, nil))
	_, _ = io.CopyN(io.Discard, tee, 10)
	if m := rec.done(true); m != nil {
		t.Errorf("a failed push recorded %v", m)
	}
}

// A pushed .git file over the in-memory spool (1 MiB) is judged from a
// temp file: carried whole when unchanged, refused when the box changed it.
func TestAMoveJudgesALargePushedGitFileWhole(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	big := strings.Repeat("pack0123", (3<<20)/8)
	if err := w.PushTree(ctx, "", tarOf(t, map[string]string{".git/objects/pack/p.pack": big, ".git/objects/pack/q.pack": big}, nil)); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, `printf x >> .git/objects/pack/q.pack`)
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	if len(rep.Refused) != 1 || rep.Refused[0].Path != ".git/objects/pack/q.pack" {
		t.Errorf("refused %+v", rep.Refused)
	}
	if out := runIn(t, mustWS(t, b, "w"), "wc -c < .git/objects/pack/p.pack; test -e .git/objects/pack/q.pack && echo HAS q; true"); strings.TrimSpace(out) != strconv.Itoa(len(big)) {
		t.Errorf("in B: %q", out)
	}
}

// Security review 4: a failed release of A after B took the tree kept A
// running beside B with the workspace's lease binds still mounted, the
// leases B's alone. The decided state: B is returned with the error, A is
// released with Discard (MoveReport.Released is that release), the leases
// are B's only (given back once, at B's release), and A's changes come
// back at B's release (B's manifests still the original push's). Without
// handed leases A is kept, for the engine to retry.
func TestAFailedReleaseOfTheOldBoxNeverLeavesItBesideTheNewWithItsLeases(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	src := t.TempDir()
	lp := fakeLeases{name: "wt", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Mounts: []Mount{{Src: src, Dst: "/lease", RW: true}}}, nil
	}}
	h, _ := procHost(t, d, lp)
	ctx := WithIdentity(t.Context(), me)
	failing := func(TreeRef, io.Reader, []string) error { return errors.New("the engine's apply refused") }
	for _, leased := range []bool{true, false} {
		ws := &WorkspaceSpec{Name: "w", Owner: "o"}
		if leased {
			ws.Leases = []Lease{{Name: "c", Provider: "wt", Mode: Shared}}
		}
		a, _, err := h.Acquire(ctx, procSpec(d, "", ws))
		if err != nil {
			t.Fatal(err)
		}
		w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
		if err := w.PushTree(ctx, "", tarOf(t, map[string]string{"a.txt": "pushed\n"}, nil)); err != nil {
			t.Fatal(err)
		}
		runIn(t, w, "echo changed-in-a > a.txt")
		b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Apply: failing}})
		if b == nil || err == nil || !strings.Contains(err.Error(), "the engine's apply refused") || rep.Released == nil {
			t.Fatalf("leased %v: %v %v %+v", leased, b, err, rep)
		}
		ids := boxIDs(t, h)
		if leased {
			if !slices.Equal(ids, []string{b.ID()}) || !strings.Contains(err.Error(), "released with Discard") {
				t.Errorf("after a failed release of A with handed leases: boxes %v (want only B), %v", ids, err)
			}
			if got := log.get(); !slices.Equal(got, []string{"acquire:c"}) {
				t.Errorf("leases %v: B's alone, not given back by A's discard", got)
			}
		} else if !slices.Equal(ids, []string{a.ID(), b.ID()}) {
			t.Errorf("after a failed release of A without leases: boxes %v (want A kept beside B)", ids)
		}
		var got applied
		if _, err := h.Release(ctx, b.ID(), ReleaseOptions{Apply: got.apply(t)}); err != nil {
			t.Fatal(err)
		}
		if got.files["a.txt"] != "changed-in-a\n" {
			t.Errorf("leased %v: B's release brought back %v, want A's change", leased, got.files)
		}
		if leased {
			if l := log.get(); !slices.Equal(l, []string{"acquire:c", "release:c"}) {
				t.Errorf("leases after B's release: %v", l)
			}
		} else if _, err := h.Release(ctx, a.ID(), ReleaseOptions{Discard: true}); err != nil {
			t.Fatal(err)
		}
	}
}

// Security review 4: MoveReport.Refused and Jobs are box-authored (the box
// writes as many entries and starts as many jobs as it likes) and were
// unbounded, in the report and in one box.move-refused event each. Both
// are capped, the rest counted.
func TestAMoveReportsBoxAuthoredListsCapped(t *testing.T) {
	d := registerProc(t, false)
	h, evs := procHost(t, d)
	ctx := WithIdentity(t.Context(), me)
	a, _, err := h.Acquire(ctx, procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, _ := a.Workspace(ctx, WorkspaceSpec{Name: "w", Owner: "o"})
	n := maxMoveRefused + 50
	runIn(t, w, "i=0; while [ $i -lt "+strconv.Itoa(n)+" ]; do ln -s /etc/passwd l$i; i=$((i+1)); done")
	jobs := maxMoveJobs + 4
	for i := range jobs {
		if _, err := w.Exec(ctx, ExecSpec{Argv: []string{"sleep", "601"}, Background: true, Name: "j" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	b, rep, err := h.MoveWorkspace(ctx, WorkspaceRef{Box: a.ID(), Workspace: "w"}, procSpec(d, "", nil), MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	if len(rep.Refused) != maxMoveRefused || rep.RefusedOver != n-maxMoveRefused {
		t.Errorf("refused %d, over %d; want %d and %d", len(rep.Refused), rep.RefusedOver, maxMoveRefused, n-maxMoveRefused)
	}
	if e := len(evs.all("box.move-refused")); e != maxMoveRefused {
		t.Errorf("%d box.move-refused events, want %d", e, maxMoveRefused)
	}
	if len(rep.Jobs) != maxMoveJobs || rep.JobsOver != jobs-maxMoveJobs {
		t.Errorf("jobs %d, over %d; want %d and %d", len(rep.Jobs), rep.JobsOver, maxMoveJobs, jobs-maxMoveJobs)
	}
}
