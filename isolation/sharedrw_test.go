package isolation

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Gap 4: a named mount may be the user's own warm build cache, shared and
// writable, but only as the host owner's explicit opt-in.
func TestASharedRWNamedMountIsTheHostOwnersExplicitOptIn(t *testing.T) {
	for name, m := range map[string]NamedMount{
		"keyed":    {Src: "/srv/c", RW: true, SharedRW: true, Scope: ScopeOwner},
		"label":    {Src: "/srv/c", RW: true, SharedRW: true, Scope: "label:project"},
		"ro":       {Src: "/srv/c", SharedRW: true, Scope: ScopeShared},
		"overlay":  {Src: "/srv/c", RW: true, Overlay: true, SharedRW: true, Scope: ScopeShared},
		"verified": {Src: "/srv/c", RW: true, SharedRW: true, Scope: ScopeShared, Verified: "trust me"},
	} {
		if _, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{"c": m}}}); err == nil || !strings.Contains(err.Error(), "SharedRW") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{
		"gocache": {Src: "/srv/c", RW: true, SharedRW: true, Scope: ScopeShared}}}}); err != nil {
		t.Fatal(err)
	}
}

// The box's claim: a SharedRW mount drops cache.no-poison wherever its Src
// is (not under any of this process's cache paths here), never kept as
// declared, and Narrowed says which mount took it.
func TestASharedRWNamedMountDropsNoPoisonAndSaysWhich(t *testing.T) {
	src := t.TempDir()
	pol := HostPolicy{Mounts: map[string]NamedMount{"gocache": {Src: src, RW: true, SharedRW: true, Scope: ScopeShared}}}
	spec, rw, err := resolveNamed(pol, "", Spec{Named: []string{"gocache"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Mounts) != 1 || spec.Mounts[0].Src != src || !spec.Mounts[0].RW {
		t.Fatalf("not the host's directory itself, read-write: %+v", spec.Mounts)
	}
	p := narrow(bwrapHere, spec, rw)
	if slices.Contains(p.Guarantees, GCacheNoPoison) || p.Provenance[GCacheNoPoison] != "" {
		t.Fatalf("a SharedRW mount kept cache.no-poison: %+v", p.Provenance)
	}
	if why := p.Narrowed[GCacheNoPoison]; !strings.Contains(why, "gocache") || !strings.Contains(why, "SharedRW") || strings.Contains(why, src) {
		t.Errorf("Narrowed does not name the mount (and only the mount): %q", why)
	}
	// Even a Verified statement that slipped past the config check keeps
	// nothing for it.
	rw2 := map[int]namedRW{0: {name: "gocache", verified: "go.sum", shared: true}}
	if p := narrow(bwrapHere, spec, rw2); slices.Contains(p.Guarantees, GCacheNoPoison) {
		t.Errorf("a Verified SharedRW mount kept cache.no-poison as %q", p.Provenance[GCacheNoPoison])
	}
}

func TestABoxWritesTheSharedRWCacheAndTheHostSeesIt(t *testing.T) {
	needBwrap(t, NetEgress)
	src := t.TempDir()
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{Mounts: map[string]NamedMount{
		"gocache": {Src: src, RW: true, SharedRW: true, Scope: ScopeShared},
	}}})
	ctx := t.Context()
	// No identity: a shared mount is keyed by nobody.
	b, _, err := h.Acquire(ctx, Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Named: []string{"gocache"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	p, err := b.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo built > " + filepath.Join(src, "entry")}})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil || st.Code != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	if got, err := os.ReadFile(filepath.Join(src, "entry")); err != nil || string(got) != "built\n" {
		t.Fatalf("the host does not see the box's write at Src itself: %q %v", got, err)
	}
	if slices.Contains(st.Provided.Guarantees, GCacheNoPoison) {
		t.Errorf("the exit claims cache.no-poison: %+v", st.Provided.Guarantees)
	}
	info, err := b.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(info.Provided.Guarantees, GCacheNoPoison) {
		t.Errorf("the box claims cache.no-poison: %+v", info.Provided.Guarantees)
	}
	// A Require of it is unmet, and the refusal says which mount.
	_, err = h.Resolve(ctx, Spec{Kind: KindBwrap, Named: []string{"gocache"}, Policy: &Policy{Require: []Guarantee{GCacheNoPoison}}})
	var ue *UnmetError
	if !errors.As(err, &ue) || !strings.Contains(ue.Narrowed[GCacheNoPoison], "SharedRW") {
		t.Fatalf("got %v, want an unmet cache.no-poison naming SharedRW", err)
	}
}

// Under a profile a SharedRW mount is the caches dimension's shared-rw:
// open and loose allow it; balanced and stronger refuse it unless a layer
// allows it (and secure's own denials still stand).
func TestASharedRWNamedMountIsTheSharedRWItemOfTheProfiles(t *testing.T) {
	o := ProfileOptions{Mounts: map[string]NamedMount{"gocache": {Src: "/srv/c", RW: true, SharedRW: true, Scope: ScopeShared}}}
	spec := func(name string, ls ...ProfileLayer) Spec {
		return Spec{Named: []string{"gocache"}, Limits: capped, Profile: &ProfileSpec{Name: name, Layers: ls}}
	}
	for _, name := range []string{"open", "loose"} {
		if got := refusedItems(t, spec(name), o); slices.Contains(got, "caches shared-rw") {
			t.Errorf("%s refuses a SharedRW cache: %v", name, got)
		}
	}
	for _, name := range []string{"balanced", "secure", "paranoid"} {
		if got := refusedItems(t, spec(name), o); !slices.Contains(got, "caches shared-rw") {
			t.Errorf("%s allows a SharedRW cache with no layer: %v", name, got)
		}
	}
	allow := layer(SourceUser, "the warm go-build cache is mine", ProfileSet{Caches: ProfileItems{Allow: []string{itemCacheSharedRW}}}, ProfileSet{})
	if got := refusedItems(t, spec("balanced", allow), o); len(got) != 0 {
		t.Errorf("balanced with a user layer allowing shared-rw still refuses: %v", got)
	}
	// Explain names the mount and the item, never the path.
	e := explain(t, spec("balanced"), o)
	found := false
	for _, r := range e.Records {
		if r.Dimension == DimCaches && r.Item == itemCacheSharedRW && r.Verdict == "refused" {
			found = true
			if r.Field != "Spec.Named[gocache]" {
				t.Errorf("the record's field is %q", r.Field)
			}
		}
	}
	if !found {
		t.Fatalf("Explain has no refused shared-rw record:\n%s", e.Text())
	}
	if strings.Contains(e.Text(), "/srv/c") {
		t.Errorf("Explain names the host path:\n%s", e.Text())
	}
}
