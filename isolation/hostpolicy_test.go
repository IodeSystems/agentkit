package isolation

// Host-owner policy (design §6): the Floor binds every Acquire, Kind specs
// included, under its own Accept; Floor.Providers fixes the profile; named
// mounts are keyed so a writable cache never crosses owners; the Filter
// runs before the Floor, so it cannot loosen it; every refusal names the
// rule.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTheFloorBindsAKindSpec(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{Floor: Policy{Require: []Guarantee{GProcPidNS}}}})
	// A Kind spec has no Policy of its own: the floor is still its.
	_, err := h.Resolve(t.Context(), Spec{Kind: KindHost})
	var ue *UnmetError
	if !errors.As(err, &ue) || !slices.Equal(ue.Floor, []Guarantee{GProcPidNS}) || !strings.Contains(err.Error(), "HostPolicy.Floor") {
		t.Fatalf("a Kind spec escaped the floor: %v", err)
	}
	_, _, err = h.Acquire(WithIdentity(t.Context(), Identity{ID: "me"}), Spec{Kind: KindHost})
	if !errors.As(err, &ue) {
		t.Fatalf("Acquire: %v", err)
	}
}

func TestTheFloorIsMetUnderItsOwnAcceptNotTheCallers(t *testing.T) {
	floor := Policy{Require: []Guarantee{GProcPidNS}}
	h := declaredHost(t, LocalHostConfig{Declared: k8sSmall, Policy: HostPolicy{Floor: floor}})
	// The caller accepts declared claims for its own needs; the owner did not.
	spec := Spec{Kind: KindHost, Policy: &Policy{Accept: []Provenance{Declared}}}
	_, err := h.Resolve(t.Context(), spec)
	var ue *UnmetError
	if !errors.As(err, &ue) || ue.Unaccepted[GProcPidNS] != Declared || !slices.Contains(ue.Floor, GProcPidNS) {
		t.Fatalf("the caller's Accept met the owner's floor: %v", err)
	}
	floor.Accept = []Provenance{Declared}
	h2 := declaredHost(t, LocalHostConfig{Declared: k8sSmall, Policy: HostPolicy{Floor: floor}})
	if r, err := h2.Resolve(t.Context(), Spec{Kind: KindHost}); err != nil || r.Kind != KindHost {
		t.Fatalf("an owner who accepts declared: %+v %v", r, err)
	}
}

func TestFloorProvidersFixTheProfile(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{Declared: k8sSmall, Policy: HostPolicy{Floor: Policy{Providers: []Kind{KindHost}}}})
	// A spec that names nothing gets the owner's profile.
	if r, err := h.Resolve(t.Context(), Spec{}); err != nil || r.Kind != KindHost {
		t.Fatalf("fixed profile: %+v %v", r, err)
	}
	for _, spec := range []Spec{{Kind: KindBwrap}, {Policy: &Policy{Providers: []Kind{KindBwrap, KindLandlock}}}} {
		_, err := h.Resolve(t.Context(), spec)
		var pe *HostPolicyError
		if !errors.As(err, &pe) || pe.Rule != "Floor.Providers" || !errors.Is(err, ErrDenied) {
			t.Errorf("%+v: got %v, want a denial naming Floor.Providers", spec, err)
		}
	}
	// Within the profile the spec's choice stands.
	if r, err := h.Resolve(t.Context(), Spec{Policy: &Policy{Providers: []Kind{KindBwrap, KindHost}}}); err != nil || r.Kind != KindHost {
		t.Errorf("%+v %v", r, err)
	}
}

func TestANamedMountConfigThatWouldNotMeanWhatItSaysIsRefused(t *testing.T) {
	for name, m := range map[string]NamedMount{
		"no scope":     {Src: "/srv/c"},
		"bad scope":    {Src: "/srv/c", Scope: "everyone"},
		"empty label":  {Src: "/srv/c", Scope: "label:"},
		"relative src": {Src: "srv/c", Scope: ScopeOwner},
		"relative dst": {Src: "/srv/c", Dst: "c", Scope: ScopeOwner},
	} {
		_, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{"c": m}}})
		if err == nil || !strings.Contains(err.Error(), "Mounts[c]") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Floor: Policy{Require: []Guarantee{"fs.all"}}}}); err == nil {
		t.Error("an unknown floor guarantee was accepted")
	}
}

func TestASharedRWMountIsAConfigError(t *testing.T) {
	_, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{
		"gomod": {Src: "/srv/gomod", RW: true, Scope: ScopeShared}}}})
	if err == nil || !strings.Contains(err.Error(), "writable only with SharedRW") {
		t.Fatalf("got %v", err)
	}
	for _, m := range []NamedMount{{Src: "/srv/gomod", Scope: ScopeShared}, {Src: "/srv/gomod", RW: true, Overlay: true, Scope: ScopeShared}} {
		if _, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Mounts: map[string]NamedMount{"gomod": m}}}); err != nil {
			t.Errorf("%+v: %v", m, err)
		}
	}
}

// cacheHere makes dir the owner's GOMODCACHE for the test, so narrowing
// sees it as an owner's cache.
func cacheHere(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GOMODCACHE", dir)
	return dir
}

func TestASharedOverlayCacheKeepsNoPoison(t *testing.T) {
	cache := cacheHere(t)
	pol := HostPolicy{Mounts: map[string]NamedMount{
		"gomod": {Src: cache, Scope: ScopeShared, Overlay: true, Verified: "go.sum + sumdb"},
		"raw":   {Src: cache, Scope: ScopeOwner, RW: true},
	}}
	spec, verified, err := resolveNamed(pol, "me", Spec{Named: []string{"gomod"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Overlays) != 1 || spec.Overlays[0].Lower != cache || len(spec.Mounts) != 0 {
		t.Fatalf("a shared overlay did not bind as an overlay of its Src: %+v", spec)
	}
	p := narrow(bwrapHere, spec, verified)
	if p.Provenance[GCacheNoPoison] != Probed || p.Basis[GCacheNoPoison] != "" {
		t.Errorf("a read-only lower lost cache.no-poison, or its probed word: %q %q", p.Provenance[GCacheNoPoison], p.Basis[GCacheNoPoison])
	}
	// The contrast: the same cache, writable, is written from inside.
	spec, verified, _ = resolveNamed(pol, "me", Spec{Named: []string{"raw"}}, false)
	if p := narrow(bwrapHere, spec, verified); slices.Contains(p.Guarantees, GCacheNoPoison) {
		t.Errorf("a writable owner cache kept cache.no-poison: %+v", p.Provenance)
	}
}

func TestVerifiedIsDeclaredNotProbed(t *testing.T) {
	cache := cacheHere(t)
	pol := HostPolicy{Mounts: map[string]NamedMount{
		"gomod": {Src: cache, Scope: ScopeOwner, RW: true, Verified: "go.sum + sumdb"},
	}}
	spec, verified, err := resolveNamed(pol, "me", Spec{Named: []string{"gomod"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	p := narrow(bwrapHere, spec, verified)
	if p.Provenance[GCacheNoPoison] != Declared || !strings.Contains(p.Basis[GCacheNoPoison], "go.sum + sumdb") {
		t.Fatalf("a verified cache is not a declared claim with its basis: %q %q", p.Provenance[GCacheNoPoison], p.Basis[GCacheNoPoison])
	}
	req := Policy{Require: []Guarantee{GCacheNoPoison}, Providers: []Kind{KindBwrap}}
	if _, err := Resolve(req, []Probe{p}, ubuntu2404); err == nil {
		t.Error("a Verified statement met a Require without Accept declared")
	}
	req.Accept = []Provenance{Probed, Declared}
	if _, err := Resolve(req, []Probe{p}, ubuntu2404); err != nil {
		t.Errorf("with Accept declared: %v", err)
	}
	// A raw writable mount of the cache beside it is no one's statement:
	// the claim goes.
	spec.Mounts = append(spec.Mounts, Mount{Src: cache, Dst: "/x", RW: true})
	if p := narrow(bwrapHere, spec, verified); slices.Contains(p.Guarantees, GCacheNoPoison) {
		t.Errorf("a Verified statement covered an unverified mount: %+v", p.Provenance)
	}
	// A statement never adds a claim the provider does not make.
	bare := bwrapHere
	bare.Guarantees = slices.DeleteFunc(slices.Clone(bare.Guarantees), func(g Guarantee) bool { return g == GCacheNoPoison })
	bare.Provenance = probedAll(bare.Guarantees)
	spec, verified, _ = resolveNamed(pol, "me", Spec{Named: []string{"gomod"}}, false)
	if p := narrow(bare, spec, verified); slices.Contains(p.Guarantees, GCacheNoPoison) {
		t.Errorf("a Verified statement made a claim the provider does not: %+v", p.Provenance)
	}
}

func TestALabelScopedCacheIsSplitByOwner(t *testing.T) {
	src := t.TempDir()
	m := NamedMount{Src: src, Scope: "label:project", RW: true}
	dir := func(owner, project string) string {
		d, err := namedDir("gocache", m, owner, map[string]string{"project": project})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if dir("alice", "x") == dir("bob", "x") {
		t.Error("two owners share a writable label-scoped cache")
	}
	if dir("alice", "x") == dir("alice", "y") {
		t.Error("two projects share one")
	}
	if dir("alice", "x") != dir("alice", "x") || filepath.Dir(dir("alice", "x")) != src {
		t.Error("a key is not stable, or not under Src")
	}
	// No identity, no label: refused, naming the mount.
	for _, c := range []struct{ owner, label string }{{"", "x"}, {"alice", ""}} {
		labels := map[string]string{}
		if c.label != "" {
			labels["project"] = c.label
		}
		_, err := namedDir("gocache", m, c.owner, labels)
		var pe *HostPolicyError
		if !errors.As(err, &pe) || pe.Rule != "Mounts[gocache]" {
			t.Errorf("%+v: got %v", c, err)
		}
	}
	// Acquire makes the keyed directory, owner-only, under the owner's Src.
	pol := HostPolicy{Mounts: map[string]NamedMount{"gocache": m}}
	spec, _, err := resolveNamed(pol, "alice", Spec{Named: []string{"gocache"}, Labels: map[string]string{"project": "x"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(spec.Mounts[0].Src)
	if err != nil || fi.Mode().Perm() != 0o700 || spec.Mounts[0].Dst != src || !spec.Mounts[0].RW {
		t.Errorf("%+v %v %v", spec.Mounts, fi, err)
	}
}

func TestAnUnknownNamedMountIsRefusedNamingIt(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t)})
	_, err := h.Resolve(t.Context(), Spec{Kind: KindHost, Named: []string{"gocache"}})
	var pe *HostPolicyError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), `"gocache"`) || !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
	if _, err := Command(t.Context(), Spec{Kind: KindHost, Named: []string{"gocache"}}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Error("Command took a named mount: a one-shot has no host policy")
	}
}

func TestTheFilterCannotLoosenTheFloor(t *testing.T) {
	var saw Identity
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Declared: k8sSmall, Policy: HostPolicy{
		Floor: Policy{Require: []Guarantee{GProcPidNS}},
		Filter: func(_ context.Context, who Identity, s *Spec) error {
			saw = who
			// Everything a Spec can say to loosen a policy.
			s.Kind = KindHost
			s.Policy = &Policy{Accept: []Provenance{Probed, Declared, Attested}}
			return nil
		},
	}})
	ctx := WithIdentity(t.Context(), Identity{ID: "me"})
	_, _, err := h.Acquire(ctx, Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}})
	var ue *UnmetError
	if !errors.As(err, &ue) || !slices.Contains(ue.Floor, GProcPidNS) {
		t.Fatalf("the Filter's rewrite loosened the floor: %v", err)
	}
	if saw.ID != "me" {
		t.Errorf("the Filter did not see who: %+v", saw)
	}
}

func TestAFilterRefusalNamesTheRuleAndKeepsItsError(t *testing.T) {
	no := errors.New("project x may not run here")
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{
		Filter: func(context.Context, Identity, *Spec) error { return no },
	}})
	_, _, err := h.Acquire(WithIdentity(t.Context(), Identity{ID: "me"}), Spec{Kind: KindHost})
	var pe *HostPolicyError
	if !errors.As(err, &pe) || pe.Rule != "Filter" || !errors.Is(err, no) || !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
}

func TestAFilterRewriteIsTheBoxsRecordAndNeverTheCallers(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{
		Filter: func(_ context.Context, _ Identity, s *Spec) error {
			s.Labels["filtered"] = "yes"
			s.Env = append(s.Env[:0], "PATH=/bin:/usr/bin")
			return nil
		},
	}})
	asked := Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}, Labels: map[string]string{"project": "x"}}
	ctx := WithIdentity(t.Context(), Identity{ID: "me"})
	b, _, err := h.Acquire(ctx, asked)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	if _, ok := asked.Labels["filtered"]; ok || asked.Env[0] != "PATH=/usr/bin:/bin" {
		t.Errorf("the Filter's rewrite reached the caller's Spec: %+v", asked)
	}
	info, _ := b.Info(ctx)
	if info.Spec.Labels["filtered"] != "yes" {
		t.Errorf("the box's record is not the rewrite: %+v", info.Spec.Labels)
	}
}

func TestANamedMountReachesTheBoxKeyedByOwner(t *testing.T) {
	needBwrap(t, NetEgress)
	src := t.TempDir()
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{Mounts: map[string]NamedMount{
		"cache": {Src: src, Dst: "/srv/cache", Scope: ScopeOwner, RW: true},
	}}})
	ctx := WithIdentity(t.Context(), Identity{ID: "alice"})
	b, _, err := h.Acquire(ctx, Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}, Named: []string{"cache"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(ctx, b.ID(), ReleaseOptions{Discard: true})
	p, err := b.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo hi > /srv/cache/f"}})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := p.Wait(); err != nil || st.Code != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	got, err := os.ReadFile(filepath.Join(src, keyOf("alice"), "f"))
	if err != nil || string(got) != "hi\n" {
		t.Fatalf("the write did not land in alice's key: %q %v", got, err)
	}
	info, _ := b.Info(ctx)
	if !slices.Equal(info.Spec.Named, []string{"cache"}) || len(info.Spec.Mounts) != 0 {
		t.Errorf("the record holds paths, not the name: %+v", info.Spec)
	}
}

// (Short name: macOS caps a socket path, and t.TempDir holds the name.)
func TestFloorOverALink(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Policy: HostPolicy{Floor: Policy{Require: []Guarantee{GProcPidNS}}}})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{})
	_, _, err := rh.Acquire(t.Context(), Spec{Kind: KindHost})
	var ue *UnmetError
	if !errors.As(err, &ue) || !slices.Contains(ue.Floor, GProcPidNS) {
		t.Fatalf("the floor's refusal lost its rule over the link: %v", err)
	}
}
