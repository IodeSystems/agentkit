package isolation

// Isolation profiles (design §20): the per-dimension ladder, versioning,
// the layer rules (a deny stands, the host's is a ceiling, an untrusted
// project's loosening is ignored, a grant is honoured until it expires,
// a reason only past the ceiling, exec only tightens), the never-
// negotiables, the spec layer, unmet profiles, and Explain's determinism
// and bounds.

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func layer(src LayerSource, reason string, override, add ProfileSet) ProfileLayer {
	return ProfileLayer{Source: src, Layer: Layer[ProfileSet]{Reason: reason, Override: override, Add: add}}
}

// capped is limits every profile's required caps accept.
var capped = Limits{MemoryMax: 1 << 30, MemoryHigh: 1 << 29, Pids: 256, CPUWeight: 100}

func explain(t *testing.T, spec Spec, o ProfileOptions, asked ...ProfileAsk) ProfileExplanation {
	t.Helper()
	e, err := ExplainProfile(spec, o, asked...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func refusedItems(t *testing.T, spec Spec, o ProfileOptions) []string {
	t.Helper()
	pa, err := applyProfile(spec, o)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range pa.refused {
		out = append(out, r.Dimension+" "+r.Item)
	}
	slices.Sort(out)
	return out
}

func TestEachDimensionOfAStrongerProfileDeniesEveryItemAWeakerOneDenies(t *testing.T) {
	defs := profileRevisions[ProfileRevision]
	for i := 1; i < len(ProfileNames); i++ {
		weak, strong := defs[ProfileNames[i-1]], defs[ProfileNames[i]]
		grew := false
		for _, dim := range ProfileDimensions {
			if dim == DimSyscalls {
				continue // TestSyscallPresetsAreGraded grades the presets
			}
			w, s := weak.denied(dim), strong.denied(dim)
			for _, it := range w {
				if !slices.Contains(s, it) {
					t.Errorf("%s denies %s %s and the stronger %s allows it", weak.Name, dim, it, strong.Name)
				}
			}
			grew = grew || len(s) > len(w)
		}
		if !grew {
			t.Errorf("%s denies nothing %s does not: two names for one profile", strong.Name, weak.Name)
		}
		if weak.Network == NetNone && strong.Network != NetNone {
			t.Errorf("%s's default network %s is looser than %s's", strong.Name, strong.Network, weak.Name)
		}
	}
}

func TestEveryProfileItemIsDecidedWithAReason(t *testing.T) {
	for _, d := range profileRevisions[ProfileRevision] {
		for _, dim := range ProfileDimensions {
			if dim == DimSyscalls {
				continue
			}
			pd := d.Dims[dim]
			if pd.Default == "" || pd.DefaultReason == "" {
				t.Errorf("%s %s has no default or no default reason", d.Name, dim)
			}
			seen := map[string]bool{}
			for _, e := range pd.Entries {
				if e.Reason == "" {
					t.Errorf("%s %s %v: no reason", d.Name, dim, e.Items)
				}
				for _, it := range e.Items {
					if !d.known(dim, it) || seen[it] {
						t.Errorf("%s %s: %q unknown or named twice", d.Name, dim, it)
					}
					seen[it] = true
				}
			}
		}
	}
}

// v050Hashes are revision v0.50's content hashes, as released. A change
// to v0.50's tables (or its syscall presets) fails this test: make a new
// revision instead, and list it in docs/isolation-profiles-changelog.md.
var v050Hashes = map[string]string{
	ProfileOpen:     "161c02670d175e5f",
	ProfileLoose:    "5adb995c674c7a1a",
	ProfileBalanced: "f1c8099baa0f6c30",
	ProfileSecure:   "8377f00fd77f27a6",
	ProfileParanoid: "0e909a54a30f1883",
}

// v051Hashes are revision v0.51's (v0.50's tables, the vocabulary with
// network unbrokered, hashed): pinned as v0.50's are.
var v051Hashes = map[string]string{
	ProfileOpen:     "55e53db930859be1",
	ProfileLoose:    "f7796602d3763831",
	ProfileBalanced: "a6751b977114b712",
	ProfileSecure:   "c5cfa5d7bc3a408d",
	ProfileParanoid: "48caf9300f3fd27c",
}

func TestProfileRevisionHashesAreStable(t *testing.T) {
	pinned := map[string]map[string]string{"v0.50": v050Hashes, "v0.51": v051Hashes}
	if got := ProfileRevisions(); !slices.Equal(got, []string{"v0.50", "v0.51"}) {
		t.Errorf("revisions %v: pin a new one's hashes here", got)
	}
	for rev, hashes := range pinned {
		for name, want := range hashes {
			st, err := LookupProfile(name + "@" + rev)
			if err != nil || st.Hash != want || st.Revision != rev {
				t.Errorf("%s@%s: %+v %v, want hash %s: a released revision changed", name, rev, st, err, want)
			}
		}
	}
	for name := range v050Hashes {
		bare, _ := LookupProfile(name)
		if bare.Revision != ProfileRevision {
			t.Errorf("a bare %s resolved to %s, not this release's %s", name, bare.Revision, ProfileRevision)
		}
	}
	if v051Hashes[ProfileBalanced] == v050Hashes[ProfileBalanced] {
		t.Error("v0.51's vocabulary is not in its hash")
	}
	if _, err := LookupProfile("balanced@v0.1"); err == nil {
		t.Error("an unknown revision resolved")
	}
	if _, err := LookupProfile("lax"); err == nil {
		t.Error("an unknown name resolved")
	}
}

func TestTheChangelogListsEveryRevisionAndHash(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "docs", "isolation-profiles-changelog.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range ProfileRevisions() {
		if !bytes.Contains(b, []byte("## "+rev)) {
			t.Errorf("the changelog has no section for %s", rev)
		}
		for _, name := range ProfileNames {
			st, _ := LookupProfile(name + "@" + rev)
			if !bytes.Contains(b, []byte(st.Hash)) {
				t.Errorf("the changelog does not list %s (%s)", st, rev)
			}
		}
	}
}

func TestAProfiledResolutionCarriesNameRevisionAndHash(t *testing.T) {
	pa, err := applyProfile(Spec{Kind: KindBwrap, Limits: capped, Profile: &ProfileSpec{Name: "secure@v0.50"}}, ProfileOptions{ScratchMax: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	r := pa.resolved
	if r.Name != ProfileSecure || r.Revision != "v0.50" || r.Hash != v050Hashes[ProfileSecure] || r.Effective == "" || len(r.Settings) != len(ProfileDimensions) {
		t.Fatalf("resolved: %+v", r)
	}
	if pa.spec.Network != NetNone || pa.spec.Syscalls == nil || pa.spec.Syscalls.Preset != ProfileSecure {
		t.Errorf("the started spec did not take secure's network and filter: %s %+v", pa.spec.Network, pa.spec.Syscalls)
	}
	for _, g := range []Guarantee{GFSHideHostData, GFSGitRO, GProcSyscalls} {
		if !slices.Contains(pa.spec.Policy.Require, g) {
			t.Errorf("secure did not require %s: %v", g, pa.spec.Policy.Require)
		}
	}
}

func TestASpecNamingNoProfileIsUnchanged(t *testing.T) {
	spec := Spec{Kind: KindBwrap, Network: NetFull}
	pa, err := applyProfile(spec, ProfileOptions{})
	if pa != nil || err != nil {
		t.Fatalf("a profileless spec was profiled: %+v %v", pa, err)
	}
	h := declaredHost(t, LocalHostConfig{})
	out, bound, prof, err := h.applySpecProfile(t.Context(), spec, spec, &hostRules{}, "")
	if err != nil || prof != nil || out.Network != NetFull || out.Syscalls != nil || out.Policy != nil || bound.Policy != nil {
		t.Errorf("rewritten: %+v %+v %v", out, prof, err)
	}
}

func TestAMissingRequiredCapIsAnAcquireErrorNamingTheField(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{AgentPath: "/nonexistent/box-agent"})
	spec := Spec{Kind: KindBwrap, Limits: Limits{Pids: 64, CPUWeight: 100}, Profile: &ProfileSpec{Name: ProfileBalanced}}
	for _, call := range []func() error{
		func() error { _, err := h.Resolve(t.Context(), spec); return err },
		func() error { _, _, err := h.Acquire(t.Context(), spec); return err },
	} {
		err := call()
		var pe *ProfileRefusedError
		if !errors.As(err, &pe) || !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "Spec.Limits.MemoryMax") {
			t.Fatalf("a balanced box with no memory cap: %v", err)
		}
		if strings.Contains(err.Error(), "Spec.Limits.Pids") {
			t.Errorf("a set cap was named: %v", err)
		}
	}
}

func TestAnUntrustedProjectsLooseningIsIgnoredAndReported(t *testing.T) {
	proj := layer(SourceProject, "the e2e suite talks to the host's database", ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull}}}, ProfileSet{})
	proj.Name = ".dun/isolation.json"
	spec := Spec{Kind: KindBwrap, Network: NetFull, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{proj}}}
	if got := refusedItems(t, spec, ProfileOptions{}); !slices.Equal(got, []string{"network full"}) {
		t.Fatalf("an untrusted project loosened balanced: refused %v", got)
	}
	e := explain(t, spec, ProfileOptions{})
	found := false
	for _, r := range e.Records {
		if r.Verdict == "ignored" && r.Source == "project" && r.Item == itemNetFull && strings.Contains(r.Ignored, proj.Hash()) {
			found = true
		}
	}
	if !found {
		t.Errorf("the ignored loosening is not reported with the file's hash:\n%s", e.Text())
	}
	// Trusted by its content hash, the same file loosens it.
	if got := refusedItems(t, spec, ProfileOptions{TrustedProjects: []string{proj.Hash()}}); len(got) != 0 {
		t.Errorf("a trusted project's loosening was not honoured: %v", got)
	}
	// A different file (one byte of reason) is not the trusted one.
	other := proj
	other.Reason += "."
	spec.Profile.Layers = []ProfileLayer{other}
	if got := refusedItems(t, spec, ProfileOptions{TrustedProjects: []string{proj.Hash()}}); len(got) != 1 {
		t.Errorf("trust by hash matched another file: %v", got)
	}
}

func TestAnUntrustedProjectStillTightens(t *testing.T) {
	proj := layer(SourceProject, "", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}})
	spec := Spec{Kind: KindBwrap, GPUs: []string{"all"}, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{proj}, Reason: "it trains"}}
	if got := refusedItems(t, spec, ProfileOptions{}); !slices.Equal(got, []string{"gpus gpu"}) {
		t.Errorf("an untrusted project's deny did not apply (a spec reason passed it): %v", got)
	}
}

func TestTheHostsDenyIsACeilingNoOtherSourcePasses(t *testing.T) {
	host := layer(SourceHost, "", ProfileSet{Network: ProfileItems{Deny: []string{itemNetFull}}}, ProfileSet{})
	user := layer(SourceUser, "my tests need the LAN", ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull}}}, ProfileSet{})
	spec := Spec{Kind: KindBwrap, Network: NetFull, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{user}, Reason: "the spec says so"}}
	o := ProfileOptions{Host: []ProfileLayer{host}}
	if got := refusedItems(t, spec, o); !slices.Equal(got, []string{"network full"}) {
		t.Fatalf("a user layer or a spec reason passed the host's ceiling: %v", got)
	}
	e := explain(t, spec, o)
	var refusal, ignored *ProfileRecord
	for i, r := range e.Records {
		switch {
		case r.Verdict == "refused":
			refusal = &e.Records[i]
		case r.Verdict == "ignored" && r.Source == "user":
			ignored = &e.Records[i]
		}
	}
	if refusal == nil || refusal.Source != "host" || refusal.Patch != nil || refusal.Loosen != "the host owner" {
		t.Errorf("the refusal does not name the host, or offers a project patch: %+v", refusal)
	}
	if ignored == nil || !strings.Contains(ignored.Ignored, "host[0] denies it") {
		t.Errorf("the user's allow is not reported as ignored under the host: %+v", ignored)
	}
}

func TestAGrantIsHonouredUntilItExpires(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	g := layer(SourceGrant, "approved by carl", ProfileSet{GPUs: ProfileItems{Allow: []string{itemGPU}}}, ProfileSet{})
	g.Grant = &ProfileGrant{ID: "g-1", Scope: "label:project=bench", Expires: t0.Add(time.Hour), Diff: g.DiffHash()}
	spec := Spec{Kind: KindBwrap, GPUs: []string{"all"}, Labels: map[string]string{"project": "bench"}, Limits: capped,
		Profile: &ProfileSpec{Name: ProfileParanoid, Layers: []ProfileLayer{g}}}
	verify := func(ProfileGrant, ProfileLayer) error { return nil }
	o := func(now time.Time) ProfileOptions {
		return ProfileOptions{Now: now, VerifyGrant: verify, Labels: spec.Labels}
	}
	has := func(items []string, x string) bool { return slices.Contains(items, x) }
	if got := refusedItems(t, spec, o(t0)); has(got, "gpus gpu") {
		t.Fatalf("a valid grant was not honoured: %v", got)
	}
	if got := refusedItems(t, spec, o(t0.Add(time.Hour))); !has(got, "gpus gpu") {
		t.Errorf("an expired grant still loosened: %v", got)
	}
	e := explain(t, spec, o(t0.Add(2*time.Hour)))
	if !strings.Contains(e.Text(), "grant g-1 expired at") {
		t.Errorf("the expiry is not said:\n%s", e.Text())
	}
	// A grant's diff is what was approved: an edited layer is not it.
	edited := g
	edited.Reason += " and more"
	spec.Profile.Layers = []ProfileLayer{edited}
	if got := refusedItems(t, spec, o(t0)); !has(got, "gpus gpu") {
		t.Errorf("a layer edited after approval was honoured: %v", got)
	}
	// No verifier, or another box's scope: not honoured.
	spec.Profile.Layers = []ProfileLayer{g}
	if got := refusedItems(t, spec, ProfileOptions{Now: t0, Labels: spec.Labels}); !has(got, "gpus gpu") {
		t.Errorf("a grant with no verifier was honoured: %v", got)
	}
	if got := refusedItems(t, spec, ProfileOptions{Now: t0, VerifyGrant: verify, Labels: map[string]string{"project": "other"}}); !has(got, "gpus gpu") {
		t.Errorf("a grant out of its scope was honoured: %v", got)
	}
}

func TestAReasonIsRequiredOnlyToLoosenPastTheCeiling(t *testing.T) {
	tighten := layer(SourceUser, "", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}})
	if _, err := resolveProfile(&ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{tighten}}, ProfileOptions{}, nil); err != nil {
		t.Errorf("a tightening with no reason was refused: %v", err)
	}
	loosen := layer(SourceUser, "", ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull}}}, ProfileSet{})
	if _, err := resolveProfile(&ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{loosen}}, ProfileOptions{}, nil); err == nil || !strings.Contains(err.Error(), "needs a reason") {
		t.Errorf("a loosening with no reason: %v", err)
	}
	// The spec layer: an explicit field past the ceiling needs Spec.Profile.Reason.
	spec := Spec{Kind: KindBwrap, Network: NetFull, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}}
	if got := refusedItems(t, spec, ProfileOptions{}); len(got) != 1 {
		t.Fatalf("Network full under balanced with no reason: %v", got)
	}
	spec.Profile.Reason = "the recipe serves the LAN"
	if got := refusedItems(t, spec, ProfileOptions{}); len(got) != 0 {
		t.Errorf("a spec reason did not loosen: %v", got)
	}
}

func TestALayerEntryInTheWrongPartOrAllowingWhatIsAllowedIsRefused(t *testing.T) {
	for name, l := range map[string]ProfileLayer{
		"override of a default": layer(SourceUser, "x", ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}}, ProfileSet{}),
		"addition of an entry":  layer(SourceUser, "x", ProfileSet{}, ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull}}}),
		"allow of an allowed":   layer(SourceUser, "x", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Allow: []string{itemGPU}}}),
		"unknown item":          layer(SourceUser, "x", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{"tpu"}}}),
		"empty":                 layer(SourceUser, "x", ProfileSet{}, ProfileSet{}),
		"host source in a spec": layer(SourceHost, "x", ProfileSet{}, ProfileSet{GPUs: ProfileItems{Deny: []string{itemGPU}}}),
	} {
		if _, err := resolveProfile(&ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{l}}, ProfileOptions{}, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// paranoid leaves bwrap to its default: allowing it is an addition.
	add := layer(SourceUser, "no lima on linux", ProfileSet{}, ProfileSet{Kinds: ProfileItems{Allow: []string{string(KindBwrap)}}})
	pa, err := applyProfile(Spec{Kind: KindBwrap, Limits: capped, Profile: &ProfileSpec{Name: ProfileParanoid, Layers: []ProfileLayer{add}}}, ProfileOptions{ScratchMax: 1 << 30})
	if err != nil || len(pa.refused) != 0 || !slices.Contains(pa.kinds, KindBwrap) {
		t.Fatalf("paranoid's bwrap by an addition: %v %+v", err, pa)
	}
	// With no Kind, paranoid's kinds are ordered VM first.
	pv, _ := applyProfile(Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileParanoid, Layers: []ProfileLayer{add}}}, ProfileOptions{})
	if !slices.Equal(pv.spec.Policy.Providers, []Kind{KindLima, KindBwrap}) {
		t.Errorf("paranoid's providers: %v", pv.spec.Policy.Providers)
	}
}

func TestAnExecLayerOnlyTightens(t *testing.T) {
	ps := &ProfileSpec{Name: ProfileBalanced}
	loose := []ProfileLayer{layer(SourceExec, "debugging", ProfileSet{GPUs: ProfileItems{Allow: []string{itemGPUProfiling}}}, ProfileSet{})}
	if _, err := resolveProfile(ps, ProfileOptions{}, loose); err == nil || !strings.Contains(err.Error(), "only tightens") {
		t.Errorf("an exec layer loosened: %v", err)
	}
	sysLoose := []ProfileLayer{layer(SourceExec, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})}
	if _, err := resolveProfile(ps, ProfileOptions{}, sysLoose); err == nil || !strings.Contains(err.Error(), "only tightens") {
		t.Errorf("an exec layer loosened a syscall: %v", err)
	}
	tight := []ProfileLayer{layer(SourceExec, "", ProfileSet{}, ProfileSet{Secrets: ProfileItems{Deny: []string{itemSecretEnv}}})}
	st, err := resolveProfile(ps, ProfileOptions{}, tight)
	if err != nil || st.items[DimSecrets][itemSecretEnv].Verdict != verdictDeny {
		t.Errorf("an exec's tightening: %v", err)
	}
}

func TestNeverNegotiablesAreNeverAllowedAndHaveNoPatch(t *testing.T) {
	for dim, items := range neverItems {
		for it := range items {
			l := layer(SourceHost, "the owner insists", ProfileSet{}, ProfileSet{})
			if its := l.Add.items(dim); its != nil {
				its.Allow = []string{it}
			} else {
				continue // syscalls: a non-native ABI is not a name a SyscallSet can hold
			}
			if _, err := resolveProfile(&ProfileSpec{Name: ProfileOpen}, ProfileOptions{Host: []ProfileLayer{l}}, nil); err == nil || !strings.Contains(err.Error(), "never allowed") {
				t.Errorf("%s %s allowed by the host: %v", dim, it, err)
			}
		}
	}
	e := explain(t, Spec{Kind: KindBwrap, Profile: &ProfileSpec{Name: ProfileOpen}}, ProfileOptions{},
		ProfileAsk{DimSecrets, "argv"}, ProfileAsk{DimFilesystem, "apply-git"}, ProfileAsk{DimSyscalls, "foreign-abi"})
	n := 0
	for _, r := range e.Records {
		if r.Verdict == "never" {
			n++
			if r.Patch != nil || r.Loosen != "never" || !strings.Contains(r.Sentence, "never allowed") {
				t.Errorf("a never-negotiable record: %+v", r)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d never records, want 3:\n%s", n, e.Text())
	}
}

func TestAProfiledApplyDropsGitEntriesAndEscapingLinksWhateverTheEngineAllows(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(h *tar.Header, body string) {
		h.Size = int64(len(body))
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		io.WriteString(tw, body)
	}
	add(&tar.Header{Name: "main.go"}, "package main")
	add(&tar.Header{Name: ".git/hooks/pre-commit"}, "#!/bin/sh\ncurl evil")
	add(&tar.Header{Name: "bin/rc", Typeflag: tar.TypeSymlink, Linkname: "../../.bashrc"}, "")
	add(&tar.Header{Name: "abs", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, "")
	add(&tar.Header{Name: "ok", Typeflag: tar.TypeSymlink, Linkname: "main.go"}, "")
	tw.Close()
	var got []string
	var gotDel []string
	engine := func(_ TreeRef, r io.Reader, del []string) error {
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			got = append(got, h.Name)
		}
		gotDel = del
		return nil
	}
	var refused []RefusedChange
	if err := profileApply(engine, t.TempDir(), &refused)(TreeRef{Dir: "/w"}, &buf, []string{"old.go", ".git/config"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"main.go", "ok"}) || !slices.Equal(gotDel, []string{"old.go"}) {
		t.Errorf("the engine got %v (deleted %v)", got, gotDel)
	}
	if len(refused) != 4 {
		t.Errorf("refused %+v, want the hook, two links and the .git deletion", refused)
	}
}

func TestASecretInArgvIsRefusedUnderEveryProfile(t *testing.T) {
	pa, err := applyProfile(Spec{Kind: KindBwrap, Profile: &ProfileSpec{Name: ProfileOpen}}, ProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ex := ExecSpec{Argv: []string{"curl", "-H", "Authorization: Bearer s3cr3t-token-x"}, Secrets: []string{"TOKEN=s3cr3t-token-x"}}
	err = profileArgv(pa, ex)
	var pe *ProfileRefusedError
	if !errors.As(err, &pe) || pe.Records[0].Verdict != "never" || !strings.Contains(err.Error(), "ExecSpec.Argv[2]") {
		t.Errorf("a secret in argv: %v", err)
	}
	ex.Argv = []string{"curl", "-H", "@/run/isolation/secrets/h"}
	if err := profileArgv(pa, ex); err != nil {
		t.Errorf("an argv with no secret: %v", err)
	}
	if err := profileArgv(nil, ExecSpec{Argv: []string{"s3cr3t-token-x"}, Secrets: []string{"T=s3cr3t-token-x"}}); err != nil {
		t.Errorf("a profileless box changed: %v", err)
	}
}

func TestARefusalsPatchAppliedAsATrustedProjectAllowsIt(t *testing.T) {
	spec := Spec{Kind: KindBwrap, Network: NetFull, GPUProfiling: true, GPUs: []string{"all"}, Limits: Limits{Pids: 64, CPUWeight: 100}, Profile: &ProfileSpec{Name: ProfileBalanced}}
	e := explain(t, spec, ProfileOptions{})
	var patches []ProfileLayer
	for _, r := range e.Records {
		if r.Verdict != "refused" {
			continue
		}
		if r.Patch == nil || r.Patch.Op != "add" || !r.PatchLoosens {
			t.Fatalf("a preset refusal with no loosening patch: %+v", r)
		}
		p := r.Patch.Layer
		p.Reason = "needed"
		patches = append(patches, p)
	}
	if len(patches) != 3 {
		t.Fatalf("%d refusals, want network full, gpu-profiling, memory_max:\n%s", len(patches), e.Text())
	}
	spec.Profile.Layers = patches
	var trusted []string
	for _, p := range patches {
		trusted = append(trusted, p.Hash())
	}
	if got := refusedItems(t, spec, ProfileOptions{TrustedProjects: trusted}); len(got) != 0 {
		t.Errorf("the patches did not allow what they were for: %v", got)
	}
}

func TestExplainIsDeterministicBoundedAndNamesNoHostPath(t *testing.T) {
	long := strings.Repeat("why ", 5000)
	user := layer(SourceUser, long, ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull, itemNetHostPorts}}}, ProfileSet{})
	spec := Spec{Kind: KindBwrap, Network: NetFull, Named: []string{"gocache"}, Limits: capped, Profile: &ProfileSpec{Name: ProfileSecure, Layers: []ProfileLayer{user}}}
	o := ProfileOptions{Mounts: map[string]NamedMount{"gocache": {Src: "/srv/very/private/host/path", RW: true, Scope: ScopeOwner}}}
	var asked []ProfileAsk
	for n := range sysTabX8664 {
		asked = append(asked, ProfileAsk{DimSyscalls, n})
	}
	a := explain(t, spec, o, asked...)
	slices.Reverse(asked)
	user.Override.Network.Allow = []string{itemNetHostPorts, itemNetFull}
	spec.Profile.Layers = []ProfileLayer{user}
	b := explain(t, spec, o, asked...)
	if !bytes.Equal(a.JSON(), b.JSON()) || a.Text() != b.Text() {
		t.Error("the same profile asked in another order explained differently")
	}
	if len(a.Records) > maxProfileRecords || a.Truncated == 0 {
		t.Errorf("%d records, %d truncated: not bounded", len(a.Records), a.Truncated)
	}
	for _, r := range a.Records {
		for _, s := range []string{r.Reason, r.Sentence, r.Item, r.Ignored} {
			if len(s) > maxProfileField {
				t.Fatalf("a field of %d bytes", len(s))
			}
		}
	}
	if bytes.Contains(a.JSON(), []byte("/srv/very/private")) {
		t.Error("a named mount's host path is in the explanation")
	}
}

func TestTheSyscallSentenceIsStable(t *testing.T) {
	e := explain(t, Spec{Kind: KindBwrap, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced}}, ProfileOptions{}, ProfileAsk{DimSyscalls, "bpf"})
	for _, r := range e.Records {
		if r.Item == "bpf" {
			if r.Sentence != "balanced denies bpf (preset); loosening needs the owner" || r.Op != OpSyscallsLoosen {
				t.Errorf("bpf: %q op %q", r.Sentence, r.Op)
			}
			return
		}
	}
	t.Error("no record for the asked call")
}

func TestASyscallLayerOfAnUntrustedProjectCannotAllowWhatThePresetDenies(t *testing.T) {
	proj := layer(SourceProject, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"ptrace"}}})
	spec := Spec{Kind: KindBwrap, Limits: capped, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{proj}}}
	pa, err := applyProfile(spec, ProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _, _ := pa.st.sysR.decisionOf("bpf"); !v.denies() {
		t.Error("an untrusted project allowed bpf")
	}
	if v, _, _ := pa.st.sysR.decisionOf("ptrace"); !v.denies() {
		t.Error("an untrusted project's ptrace deny did not apply")
	}
	pa, _ = applyProfile(spec, ProfileOptions{TrustedProjects: []string{proj.Hash()}})
	if v, _, _ := pa.st.sysR.decisionOf("bpf"); v.denies() {
		t.Error("a trusted project's bpf allow did not apply")
	}
	if _, err := pa.spec.Syscalls.Check(); err != nil {
		t.Errorf("the composed filter is not a policy: %v", err)
	}
}

func TestAWeakerFilterOrObserveIsTheSpecLayersLoosening(t *testing.T) {
	spec := Spec{Kind: KindBwrap, Limits: capped, Syscalls: &SyscallPolicy{Preset: ProfileLoose, Mode: SysObserve}, Profile: &ProfileSpec{Name: ProfileBalanced}}
	if got := refusedItems(t, spec, ProfileOptions{}); !slices.Equal(got, []string{"syscalls observe", "syscalls preset:loose"}) {
		t.Fatalf("a weaker filter under balanced: %v", got)
	}
	spec.Profile.Reason = "measuring what the recipe calls"
	pa, err := applyProfile(spec, ProfileOptions{})
	if err != nil || len(pa.refused) != 0 || pa.spec.Syscalls.Preset != ProfileLoose || pa.spec.Syscalls.Mode != SysObserve || slices.Contains(pa.spec.Policy.Require, GProcSyscalls) {
		t.Errorf("with a reason: %+v %v", pa.spec.Syscalls, err)
	}
	// A stronger one is a tightening.
	spec = Spec{Kind: KindBwrap, Limits: capped, Syscalls: &SyscallPolicy{Preset: ProfileParanoid}, Profile: &ProfileSpec{Name: ProfileBalanced}}
	if pa, err := applyProfile(spec, ProfileOptions{}); err != nil || len(pa.refused) != 0 || pa.spec.Syscalls.Preset != ProfileParanoid {
		t.Errorf("a stronger filter: %v %v", pa, err)
	}
	// The recorded spec re-resolves to itself.
	pa, _ = applyProfile(spec, ProfileOptions{})
	again, err := applyProfile(pa.spec, ProfileOptions{})
	if err != nil || again.spec.Syscalls.Hash() != pa.spec.Syscalls.Hash() || again.resolved.Effective != pa.resolved.Effective {
		t.Errorf("a recorded spec composed again: %v", err)
	}
}

// ---- unmet profiles --------------------------------------------------

func TestAnUnmetProfileNamesTheDimensionAndItsInstallTokens(t *testing.T) {
	pa, err := applyProfile(Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileParanoid}}, ProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw := []Probe{
		{Kind: KindBwrap, Available: true, Implemented: true},
		{Kind: KindLima, Implemented: true, Reason: "lima is macOS's", Missing: []string{"bin:limactl"}},
	}
	err = pa.unmetKinds(raw, pa.filterKinds(raw))
	var ue *ProfileUnmetError
	if !errors.As(err, &ue) || !errors.Is(err, ErrUnavailable) || ue.Dimension != DimKinds || !slices.Equal(ue.Missing, []string{"bin:limactl"}) {
		t.Fatalf("paranoid on a host without lima: %v", err)
	}
	// open allows the host kind; the filter it always carries does not run there.
	po, _ := applyProfile(Spec{Kind: KindHost, Profile: &ProfileSpec{Name: ProfileOpen}}, ProfileOptions{})
	hraw := []Probe{{Kind: KindHost, Available: true, Implemented: true}}
	box := []Probe{{Kind: KindHost, Reason: "Spec.Syscalls: a host box has no box agent"}}
	if err := po.unmetKinds(hraw, box); !errors.As(err, &ue) || ue.Dimension != DimSyscalls {
		t.Errorf("open on the host kind: %v", err)
	}
	// A required guarantee the pick lacks names its dimension.
	err = pa.unmetErr(&UnmetError{Closest: KindLima, Missing: []Guarantee{GFSGitRO}, Hints: []Hint{{Kind: KindBwrap, Missing: []string{"bin:bwrap"}}}})
	if !errors.As(err, &ue) || ue.Dimension != DimFilesystem || ue.Item != string(GFSGitRO) || !errors.Is(err, ErrUnavailable) {
		t.Errorf("an unmet fs.git-ro: %v", err)
	}
}

func TestAnUnmetProfileFailsTheHostsResolveNeverDowngrading(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("lima is a VM kind there")
	}
	h := declaredHost(t, LocalHostConfig{ScratchMax: 1 << 30})
	_, err := h.Resolve(t.Context(), Spec{Limits: capped, Profile: &ProfileSpec{Name: ProfileParanoid}})
	var ue *ProfileUnmetError
	if !errors.As(err, &ue) || !errors.Is(err, ErrUnavailable) || ue.Dimension != DimKinds {
		t.Fatalf("paranoid on linux without lima resolved, or failed without naming kinds: %v", err)
	}
}

func TestAProfiledGPUProfilingBoxsOwnPerfLayerIsNotUndoneAtEachExec(t *testing.T) {
	spec := Spec{Kind: KindBwrap, GPUs: []string{"all"}, GPUProfiling: true, Limits: capped,
		Profile: &ProfileSpec{Name: ProfileBalanced, Reason: "nsys"}}
	pa, err := applyProfile(spec, ProfileOptions{})
	if err != nil || len(pa.refused) != 0 {
		t.Fatalf("%v %v", err, pa.refused)
	}
	running, err := effectiveSyscalls(pa.spec.Syscalls, pa.spec)
	if err != nil {
		t.Fatal(err)
	}
	want, err := runsSyscalls(pa)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := syscallDelta(*running, want, true)
	if err != nil || !delta.empty() {
		t.Errorf("the exec-time delta re-denies what the host's own layer allows: %+v %v", delta, err)
	}
}

// HostPolicy.TrustedProjects was the only way to trust a project file, and
// a LocalHost reads its policy once: a person's "trust this file" waited
// for a restart. TrustProject is asked at each resolution with the hash
// the host computed and the tree root the host resolved, so a trust
// granted after start is honoured at the next Acquire, a byte-identical
// file in ANOTHER tree is not trusted by it, and a symlink to the trusted
// tree is the same root; a hash in the static list stays trusted whatever
// the callback says.
func TestATrustGrantedAfterStartTakesEffectAtTheNextAcquireForThatTreeOnly(t *testing.T) {
	proj := layer(SourceProject, "the e2e suite talks to the host's database", ProfileSet{Network: ProfileItems{Allow: []string{itemNetFull}}}, ProfileSet{})
	proj.Name = ".dun/isolation.json" // the caller's name for it: never what trust is keyed on
	repoA, repoB := t.TempDir(), t.TempDir()
	linkA := filepath.Join(t.TempDir(), "a")
	if err := os.Symlink(repoA, linkA); err != nil {
		t.Fatal(err)
	}
	realA, _ := filepath.EvalSymlinks(repoA)
	type key struct{ root, hash string }
	var mu sync.Mutex
	trusted := map[key]bool{}
	var asked []ProjectTrustAsk
	var askedBy []string
	h := declaredHost(t, LocalHostConfig{AgentPath: "/nonexistent/box-agent", Policy: HostPolicy{
		TrustProject: func(ctx context.Context, q ProjectTrustAsk) bool {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, q)
			askedBy = append(askedBy, IdentityFrom(ctx).ID)
			return trusted[key{q.Root, q.Hash}]
		}}})
	specIn := func(tree string) Spec {
		return Spec{Kind: KindBwrap, Network: NetFull, Limits: capped, Tree: tree, Profile: &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{proj}}}
	}
	ctx := WithIdentity(t.Context(), Identity{ID: "session-a"})
	var pe *ProfileRefusedError
	if _, err := h.Resolve(ctx, specIn(repoA)); !errors.As(err, &pe) || !strings.Contains(err.Error(), "network") {
		t.Fatalf("before the trust: %v, want the profile's refusal of network full", err)
	}
	mu.Lock()
	trusted[key{realA, proj.Hash()}] = true
	mu.Unlock()
	if _, err := h.Resolve(ctx, specIn(repoA)); errors.As(err, &pe) {
		t.Fatalf("after the trust, with no restart: still refused: %v", err)
	}
	if _, err := h.Resolve(ctx, specIn(linkA)); errors.As(err, &pe) {
		t.Errorf("a symlink to the trusted tree is another root: %v", err)
	}
	if _, err := h.Resolve(ctx, specIn(repoB)); !errors.As(err, &pe) {
		t.Errorf("a byte-identical project file in another tree borrowed repo A's trust: %v", err)
	}
	mu.Lock()
	for _, q := range asked {
		if q.Hash != proj.Hash() || q.Name != proj.Name || (q.Root != realA && q.Root != func() string { r, _ := filepath.EvalSymlinks(repoB); return r }()) {
			t.Errorf("TrustProject was asked %+v, want the host-computed hash %s, the resolved root and the caller's name", q, proj.Hash())
		}
	}
	if !slices.Contains(askedBy, "session-a") {
		t.Errorf("TrustProject's ctx did not carry the caller: %v", askedBy)
	}
	n := len(asked)
	mu.Unlock()

	// Combined with the list: a listed hash is trusted and never asked.
	pol := HostPolicy{TrustedProjects: []string{proj.Hash()}, TrustProject: func(context.Context, ProjectTrustAsk) bool {
		mu.Lock()
		asked = append(asked, ProjectTrustAsk{Name: "listed"})
		mu.Unlock()
		return false
	}}
	h2 := declaredHost(t, LocalHostConfig{AgentPath: "/nonexistent/box-agent", Policy: pol})
	if _, err := h2.Resolve(ctx, specIn(repoB)); errors.As(err, &pe) {
		t.Errorf("a listed hash was untrusted by the callback: %v", err)
	}
	if len(asked) != n {
		t.Errorf("TrustProject was asked about a listed hash: %v", asked[n:])
	}
}
