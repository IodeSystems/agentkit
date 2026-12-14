package isolation

// Regression tests for security review 4 (grant scope, Apply links,
// profile and fleet findings). Each names the failure it guards.

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// grantFor is a grant layer allowing a GPU, scoped to scope.
func grantFor(scope string, exp time.Time) ProfileLayer {
	g := layer(SourceGrant, "approved by carl", ProfileSet{GPUs: ProfileItems{Allow: []string{itemGPU}}}, ProfileSet{})
	g.Grant = &ProfileGrant{ID: "g-1", Scope: scope, Expires: exp, Diff: g.DiffHash()}
	return g
}

// H3: a Spec's grant layer is judged at Acquire with the id (and the host
// instance) the box is given there. One that is not honoured then is
// refused, not ignored at Acquire and honoured afterwards under the box's
// id; one for another instance's box-1 is never this instance's box-1's.
func TestASpecGrantLayerIsJudgedAtAcquireWithTheBoxsIDAndInstance(t *testing.T) {
	h := &LocalHost{instance: "inst-a", cfg: LocalHostConfig{Policy: HostPolicy{
		VerifyGrant: func(ProfileGrant, ProfileLayer) error { return nil }}}}
	exp := time.Now().Add(time.Hour)
	for _, c := range []struct {
		scope string
		ok    bool
	}{
		{"box:inst-a/box-1", true},
		{"box:inst-b/box-1", false}, // another host's (or a restarted one's) box-1
		{"box:box-1", false},        // a scope that names no instance
		{"box:inst-a/box-2", false},
	} {
		spec := Spec{Kind: KindLima, GPUs: []string{"all"}, Limits: capped, ScratchMax: 1 << 30,
			Profile: &ProfileSpec{Name: ProfileParanoid, Layers: []ProfileLayer{grantFor(c.scope, exp)}}}
		_, _, _, err := h.applySpecProfile(t.Context(), spec, spec, &hostRules{}, "box-1")
		if c.ok && err != nil {
			t.Errorf("%s: an honoured grant is refused at Acquire: %v", c.scope, err)
		}
		if !c.ok && (err == nil || !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "not honoured at Acquire")) {
			t.Errorf("%s: a grant Acquire does not honour is not refused: %v", c.scope, err)
		}
		// Resolve has no box id: a box grant is never honoured there.
		if _, _, _, err := h.applySpecProfile(t.Context(), spec, spec, &hostRules{}, ""); err == nil {
			t.Errorf("%s: Resolve took a box grant it cannot honour", c.scope)
		}
	}
	// The judged options carry the instance.
	if o := h.profileOptions(t.Context(), Spec{}, "box-1"); o.Instance != "inst-a" {
		t.Errorf("profileOptions names instance %q", o.Instance)
	}
}

// H3: every Access a LocalHost's Authorizer sees names the instance, so
// an approver binds a decision to the instance's box, not to "box-1".
func TestTheHostsAuthorizerSeesItsInstanceOnEveryAccess(t *testing.T) {
	var got []string
	cfg := LocalHostConfig{ScratchDir: t.TempDir(), AgentPath: "/nonexistent",
		Authorizer: func(_ context.Context, a Access) (Decision, error) {
			got = append(got, a.Instance)
			return Decision{Verdict: Allow}, nil
		}}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Instance() == "" {
		t.Fatal("no instance")
	}
	_, _ = h.Authorizer()(t.Context(), Access{Op: OpAcquire, Box: "box-1"})
	if len(got) != 1 || got[0] != h.Instance() {
		t.Fatalf("the Authorizer saw instance %v, want %s", got, h.Instance())
	}
}

// symTar is a tar of symlinks name -> target, in order.
func symTar(t *testing.T, pairs ...string) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := 0; i < len(pairs); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: pairs[i], Typeflag: tar.TypeSymlink, Linkname: pairs[i+1], Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	return &buf
}

// H4: a chain of box-written links, each in the tree as text, resolves
// out of it: s -> "." makes bin/app -> "../s/../victim.rc" the tree's
// parent's victim.rc. ApplyChangesWith walks every written link on the
// tree and removes the ones that leave it or enter a .git.
func TestAChainOfBoxWrittenLinksDoesNotLeaveTheTreeThroughApply(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "proj")
	if err := os.MkdirAll(filepath.Join(tree, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tree, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A link the host owns, pointing into the tree's .git.
	if err := os.Symlink(".git", filepath.Join(tree, "gitdir")); err != nil {
		t.Fatal(err)
	}
	var refused []string
	err := ApplyChangesWith(tree, symTar(t,
		"s", ".",
		"bin/app", "../s/../victim.rc",
		"cfg", "gitdir/config",
		"loop", "loop",
		"ok", "s/bin",
		"dangling", "nowhere/../../x",
	), nil, ApplyOptions{OnRefused: func(p, why string) { refused = append(refused, p) }})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(refused)
	if want := []string{"bin/app", "cfg", "dangling", "loop"}; !slices.Equal(refused, want) {
		t.Fatalf("refused %v, want %v", refused, want)
	}
	for _, p := range []string{"bin/app", "cfg", "loop", "dangling"} {
		if _, err := os.Lstat(filepath.Join(tree, p)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still in the tree: %v", p, err)
		}
	}
	for _, p := range []string{"s", "ok"} {
		if _, err := os.Lstat(filepath.Join(tree, p)); err != nil {
			t.Errorf("an in-tree link %s was removed: %v", p, err)
		}
	}
}

// H4: the profile's never-negotiable drop has no tree to walk: a link
// whose ".." does not lead its target, one that climbs below another link
// of the same changes, and an absolute entry name are refused on text;
// downward paths through the changes' own links (pnpm's layout) pass.
func TestTheProfileDropRefusesLinksThatCouldComposeAndAbsoluteNames(t *testing.T) {
	var got []string
	engine := func(_ TreeRef, r io.Reader, _ []string) error {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			got = append(got, h.Name)
		}
	}
	var refused []RefusedChange
	in := symTar(t,
		"s", ".",
		"bin/app", "../s/../victim.rc",
		"/a/l", "../../../home/u/.bashrc",
		"d", ".",
		"d/e/l", "../../x",
		"node_modules/foo", ".pnpm/foo@1/node_modules/foo",
		"node_modules/.bin/foo", "../foo/bin/foo",
		"up", "../proj/x",
	)
	if err := profileApply(engine, t.TempDir(), &refused)(TreeRef{Dir: "/w/proj"}, in, nil); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range refused {
		names = append(names, r.Path)
	}
	slices.Sort(names)
	slices.Sort(got)
	if want := []string{"/a/l", "bin/app", "d/e/l", "up"}; !slices.Equal(names, want) {
		t.Errorf("refused %v, want %v", names, want)
	}
	if want := []string{"d", "node_modules/.bin/foo", "node_modules/foo", "s"}; !slices.Equal(got, want) {
		t.Errorf("the engine got %v, want %v", got, want)
	}
}

// M3: secure's and paranoid's "no writable mount outside the tree" is
// judged on the mount's host Src: a writable mount of the tree's parent
// (Dst omitted, or put under the tree) is refused, one of a directory
// inside the tree is not.
func TestAWritableMountIsJudgedOutsideTheTreeOnItsHostSide(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "proj")
	inside := filepath.Join(tree, "out")
	outside := filepath.Join(base, "dotssh")
	for _, d := range []string{inside, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, prof := range []string{ProfileSecure, ProfileParanoid} {
		for _, c := range []struct {
			name    string
			m       Mount
			refused bool
		}{
			{"the tree's parent", Mount{Src: base, RW: true}, true},
			{"outside, at a Dst under the tree", Mount{Src: outside, Dst: filepath.Join(tree, "cfg"), RW: true}, true},
			{"inside the tree", Mount{Src: inside, Dst: "/out", RW: true}, false},
		} {
			spec := Spec{Kind: KindLima, Tree: tree, Limits: capped, ScratchMax: 1 << 30, Network: NetNone,
				Profile: &ProfileSpec{Name: prof}, Mounts: []Mount{c.m}}
			pa, err := applyProfile(spec, ProfileOptions{ScratchMax: 1 << 30})
			if err != nil {
				t.Fatal(err)
			}
			got := slices.ContainsFunc(pa.refused, func(r ProfileRecord) bool {
				return r.Dimension == DimFilesystem && r.Item == itemFSRWOutsideTree
			})
			if got != c.refused {
				t.Errorf("%s: a writable mount of %s: refused=%v, want %v", prof, c.name, got, c.refused)
			}
		}
	}
}

// M4: a Spec's own Syscalls layers loosening the profile's filter need
// Spec.Profile.Reason, as a weaker Preset or observe does: with none the
// Spec is refused; with one the loosening is the spec layer's.
func TestASpecSyscallLayerLooseningNeedsTheProfileReason(t *testing.T) {
	for _, prof := range []string{ProfileBalanced, ProfileParanoid} {
		mk := func(reason string) Spec {
			return Spec{Kind: KindLima, Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: prof, Reason: reason},
				Syscalls: &SyscallPolicy{Layers: []SyscallLayer{{Reason: "please", Override: SyscallSet{Allow: []string{"bpf"}}}}}}
		}
		pa, err := applyProfile(mk(""), ProfileOptions{ScratchMax: 1 << 30})
		if err != nil {
			t.Fatal(err)
		}
		v, _, _ := pa.st.sysR.decisionOf("bpf")
		if !v.denies() || !slices.ContainsFunc(pa.refused, func(r ProfileRecord) bool { return r.Dimension == DimSyscalls && r.Item == "bpf" }) {
			t.Errorf("%s: a spec layer allowed bpf with no Spec.Profile.Reason (bpf %s, refused %d)", prof, v, len(pa.refused))
		}
		pa, err = applyProfile(mk("the tracer needs bpf"), ProfileOptions{ScratchMax: 1 << 30})
		if err != nil {
			t.Fatal(err)
		}
		if v, _, _ := pa.st.sysR.decisionOf("bpf"); v.denies() || len(pa.refused) != 0 {
			t.Errorf("%s: a reasoned spec layer did not loosen: bpf %s, refused %+v", prof, v, pa.refused)
		}
	}
	// A tightening needs no reason.
	spec := Spec{Kind: KindLima, Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileBalanced},
		Syscalls: &SyscallPolicy{Layers: []SyscallLayer{{Reason: "no uname", Add: SyscallSet{Deny: []string{"uname"}}}}}}
	if pa, err := applyProfile(spec, ProfileOptions{ScratchMax: 1 << 30}); err != nil || len(pa.refused) != 0 {
		t.Errorf("a tightening spec layer was refused: %v %+v", err, pa.refused)
	}
}

// M5: secrets a fleet manager resolved for an Acquire (WithResolvedSecrets)
// are judged by the member's profile, as the Spec's own SecretRefs are:
// paranoid (secrets: none) refuses them; a profile that takes env
// secrets takes them.
func TestManagerResolvedSecretsAreJudgedByTheMembersProfile(t *testing.T) {
	h := &LocalHost{instance: "inst-a"}
	ctx := WithResolvedSecrets(t.Context(), []string{"API_TOKEN=supersecret123"}, map[string]string{"gh/token": "v"})
	spec := Spec{Kind: KindLima, Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileParanoid}}
	_, _, _, err := h.applySpecProfile(ctx, spec, spec, &hostRules{}, "box-1")
	var pr *ProfileRefusedError
	if !errors.As(err, &pr) {
		t.Fatalf("paranoid took manager-resolved secrets: %v", err)
	}
	items := map[string]bool{}
	for _, r := range pr.Records {
		if r.Verdict == "refused" {
			items[r.Dimension+"/"+r.Item] = true
		}
	}
	if !items[DimSecrets+"/"+itemSecretEnv] || !items[DimSecrets+"/"+itemSecretFile] {
		t.Fatalf("the refusal does not name the secrets: %+v", pr.Records)
	}
	// Without them, the same Spec passes.
	if _, _, _, err := h.applySpecProfile(t.Context(), spec, spec, &hostRules{}, "box-1"); err != nil {
		t.Fatalf("the Spec alone is refused: %v", err)
	}
	// loose takes env secrets.
	spec.Profile.Name = ProfileLoose
	if _, _, _, err := h.applySpecProfile(WithResolvedSecrets(t.Context(), []string{"API_TOKEN=x"}, nil), spec, spec, &hostRules{}, "box-1"); err != nil {
		t.Fatalf("loose refused an env secret: %v", err)
	}
}

// A project file that claims "source":"user" is a project layer when the
// host loads it with ProjectLayer: its loosening is ignored until the host
// trusts its hash, never honoured as the person's own. Explain says that
// a user layer is the host's word.
func TestAProjectFileClaimingSourceUserIsLoadedAsProject(t *testing.T) {
	file := []byte(`{"source":"user","name":"~/.config/dun/isolation.json","reason":"we need the GPU","override":{"gpus":{"allow":["gpu"]}}}`)
	l, err := ProjectLayer(".dun/isolation.json", file)
	if err != nil {
		t.Fatal(err)
	}
	if l.Source != SourceProject || l.Name != ".dun/isolation.json" {
		t.Fatalf("loaded as %s %q", l.Source, l.Name)
	}
	spec := Spec{Kind: KindLima, GPUs: []string{"all"}, Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileParanoid, Layers: []ProfileLayer{l}}}
	if got := refusedItems(t, spec, ProfileOptions{ScratchMax: 1 << 30}); !slices.Contains(got, "gpus gpu") {
		t.Errorf("an untrusted project file loosened gpus: %v", got)
	}
	if _, err := ProjectLayer("x", []byte(`{"source":"grant","grant":{"id":"g","scope":"box:a/b"}}`)); err == nil {
		t.Error("a project file carrying a grant was loaded")
	}
	if _, err := ProjectLayer("x", []byte(`{"sourc":"user"}`)); err == nil {
		t.Error("an unknown field was taken")
	}
	// A user layer: Explain notes that its source is the host's word.
	u := layer(SourceUser, "mine", ProfileSet{GPUs: ProfileItems{Allow: []string{itemGPU}}}, ProfileSet{})
	spec.Profile.Layers = []ProfileLayer{u}
	if e := explain(t, spec, ProfileOptions{ScratchMax: 1 << 30}); len(e.Notes) != 1 || !strings.Contains(e.Text(), "ProjectLayer") {
		t.Errorf("Explain does not say a user layer is the host's word: %v", e.Notes)
	}
}

// boxSeen is a SecretResolver that records BoxIDFrom of each Resolve.
type boxSeen struct{ boxes []string }

func (s *boxSeen) Resolve(ctx context.Context, _ string) (map[string]string, error) {
	s.boxes = append(s.boxes, BoxIDFrom(ctx))
	return map[string]string{"v": "x"}, nil
}

// A box's refs are resolved naming "<instance>/<box>": a trust:// ask
// keyed on "box-3" alone would merge with an old instance's box-3 ask.
func TestBoxIDFromNamesTheHostInstance(t *testing.T) {
	r := &boxSeen{}
	h := &LocalHost{instance: "inst-a", cfg: LocalHostConfig{Secrets: r}}
	refs := []SecretRef{{Ref: "vault:x", Env: "X"}}
	if _, _, err := h.boxSecrets(WithIdentity(t.Context(), Identity{ID: "o", Owner: true}), "box-3", Spec{SecretRefs: refs}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.execSecrets(WithIdentity(t.Context(), Identity{ID: "o", Owner: true}), secretTarget{box: "box-3"}, ExecSpec{SecretRefs: refs}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.boxes, []string{"inst-a/box-3", "inst-a/box-3"}) {
		t.Fatalf("resolved for %q", r.boxes)
	}
}
