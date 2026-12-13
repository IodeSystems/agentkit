package isolation

// Guarantee provenance (design §7): a declared or attested claim never
// meets a Require its policy does not accept, narrowing drops it like a
// probed one, and KindHost is a real provider that claims what it measures
// plus exactly the host's Declaration.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

var k8sSmall = &Declaration{Guarantees: []Guarantee{GProcPidNS, GFSHideHostData, GNetPolicy}, By: "k8s/agents-small"}

func declaredHost(t *testing.T, cfg LocalHostConfig) *LocalHost {
	t.Helper()
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func TestADeclaredHostGuaranteeNeverMeetsRequireUnlessAccepted(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{Declared: k8sSmall})
	spec := Spec{Kind: KindHost, Policy: &Policy{Require: []Guarantee{GProcPidNS}}}
	_, err := h.Resolve(t.Context(), spec)
	var ue *UnmetError
	if !errors.As(err, &ue) {
		t.Fatalf("a declared proc.pid-ns met a Require that accepts only probed: %v", err)
	}
	if ue.Unaccepted[GProcPidNS] != Declared || !strings.Contains(err.Error(), "Policy.Accept") {
		t.Errorf("the refusal does not say the claim was declared and unaccepted: %+v %v", ue, err)
	}
	spec.Policy.Accept = []Provenance{Declared}
	r, err := h.Resolve(t.Context(), spec)
	if err != nil || r.Kind != KindHost || !slices.Contains(r.Guarantees, GProcPidNS) {
		t.Fatalf("with Accept declared: %+v %v", r, err)
	}
}

func TestAttestedAndDeclaredAreAcceptedSeparately(t *testing.T) {
	p := Probe{Kind: KindHost, Available: true, Implemented: true, Guarantees: []Guarantee{GProcPidNS, GEnvClean},
		Provenance: map[Guarantee]Provenance{GProcPidNS: Attested, GEnvClean: Declared}}
	host := []Kind{KindHost}
	for _, c := range []struct {
		accept []Provenance
		need   Guarantee
		met    bool
	}{
		{nil, GProcPidNS, false},
		{[]Provenance{Declared}, GProcPidNS, false},
		{[]Provenance{Attested}, GProcPidNS, true},
		{[]Provenance{Attested}, GEnvClean, false},
		{[]Provenance{Probed, Declared}, GEnvClean, true},
	} {
		_, err := Resolve(Policy{Require: []Guarantee{c.need}, Providers: host, Accept: c.accept}, []Probe{p}, ubuntu2404)
		if (err == nil) != c.met {
			t.Errorf("Accept %v, Require %s (%s): err %v, want met %v", c.accept, c.need, p.Provenance[c.need], err, c.met)
		}
	}
}

func TestAnUnacceptedPreferIsAMissThatSaysWhy(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{Declared: k8sSmall})
	r, err := h.Resolve(t.Context(), Spec{Kind: KindHost, Policy: &Policy{Prefer: []Guarantee{GFSHideHostData, GLimitsCgroup}}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.Missed, GFSHideHostData) || r.Unaccepted[GFSHideHostData] != Declared {
		t.Errorf("a declared Prefer was not a miss marked declared: %+v", r)
	}
	if _, ok := r.Unaccepted[GLimitsCgroup]; !ok && !slices.Contains(r.Missed, GLimitsCgroup) {
		t.Errorf("limits.cgroup not missed: %+v", r)
	} else if ok {
		t.Errorf("a guarantee the host does not claim at all is marked unaccepted: %+v", r.Unaccepted)
	}
}

func TestNarrowingDropsADeclaredClaimLikeAProbedOne(t *testing.T) {
	p := declare(hostDriver{}.Probe(), k8sSmall)
	if p.Provenance[GNetPolicy] != Declared {
		t.Fatalf("not declared: %+v", p)
	}
	n := forSpec(p, Spec{Network: NetFull})
	if slices.Contains(n.Guarantees, GNetPolicy) || n.Provenance[GNetPolicy] != "" || n.Basis[GNetPolicy] != "" {
		t.Fatalf("a declared net.policy survived a NetFull box: %+v", n)
	}
	if n.Provenance[GProcPidNS] != Declared || n.Basis[GProcPidNS] != "declared by k8s/agents-small" {
		t.Errorf("narrowing touched what it did not drop: %+v", n)
	}
}

func TestADeclarationNeverDowngradesWhatTheHostMeasures(t *testing.T) {
	p := declare(hostDriver{}.Probe(), &Declaration{Guarantees: []Guarantee{GEnvClean, GProcReap}, By: "ops"})
	if p.Provenance[GEnvClean] != Probed || p.Basis[GEnvClean] != "" {
		t.Errorf("env.clean is measured, yet recorded %q (%q)", p.Provenance[GEnvClean], p.Basis[GEnvClean])
	}
	if p.Provenance[GProcReap] != Declared {
		t.Errorf("proc.reap: %q", p.Provenance[GProcReap])
	}
	if b := declare(bwrapHere, k8sSmall); b.Provenance[GProcPidNS] != Probed || b.Basis != nil {
		t.Errorf("a declaration spoke for another kind: %+v", b)
	}
}

func TestADeclarationNobodyStandsBehindIsRefused(t *testing.T) {
	for name, d := range map[string]*Declaration{
		"no By":   {Guarantees: []Guarantee{GProcPidNS}},
		"unknown": {Guarantees: []Guarantee{"fs.everything"}, By: "ops"},
	} {
		if _, err := NewLocalHost(LocalHostConfig{Declared: d}); err == nil || !strings.Contains(err.Error(), "Declared") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestKindHostIsNeverPickedByRanking(t *testing.T) {
	h := declaredHost(t, LocalHostConfig{Declared: &Declaration{Guarantees: AllGuarantees, By: "ops"}})
	r, err := h.Resolve(t.Context(), Spec{Policy: &Policy{Prefer: AllGuarantees, Accept: []Provenance{Probed, Declared}}})
	if r.Kind == KindHost {
		t.Fatalf("KindHost was ranked in, declaring everything: %+v (%v)", r, err)
	}
}

func TestTheHostProviderRefusesAWallItLacks(t *testing.T) {
	for field, spec := range map[string]Spec{
		"Mounts":    {Mounts: []Mount{{Src: "/usr"}}},
		"Overlays":  {Overlays: []Overlay{{Lower: "/usr", Dst: "/x"}}},
		"Hide":      {Hide: []string{"/srv"}},
		"Network":   {Network: NetNone},
		"Rules":     {Rules: []Rule{{}}},
		"HostPorts": {HostPorts: []int{5432}},
		// Limits and Cgroup are taken through a cgroup now (hostdriver.go);
		// Limits with no cgroup to put them on fail closed
		// (TestAHostKindRunTakesLimitsThroughADelegatedCgroup).
	} {
		spec.Kind = KindHost
		_, err := Command(t.Context(), spec, ExecSpec{Argv: []string{"true"}})
		var ue *UnavailableError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: got %v, want an UnavailableError naming it", field, err)
		}
	}
}

func TestAKindHostOneShotRunsWithOnlyItsEnv(t *testing.T) {
	one, err := Command(t.Context(), Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin", "A=1"}},
		ExecSpec{Argv: []string{"sh", "-c", `echo "$A ${HOME-unset} $B"`}, Env: []string{"B=2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	out, err := one.Cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != "1 unset 2" {
		t.Errorf("got %q: the host agent's environment leaked in", got)
	}
	if one.Provided.Kind != KindHost || one.Provided.Provenance[GEnvClean] != Probed || len(one.Provided.Guarantees) != 1 {
		t.Errorf("a one-shot with no host claims only env.clean: %+v", one.Provided)
	}
}

func TestAKindHostBoxReportsDeclaredWithItsBasis(t *testing.T) {
	var mu sync.Mutex
	var seen []Access
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Declared: k8sSmall,
		Authorizer: func(_ context.Context, a Access) (Decision, error) {
			mu.Lock()
			seen = append(seen, a)
			mu.Unlock()
			return Decision{Verdict: Allow}, nil
		}})
	ctx := WithIdentity(t.Context(), Identity{ID: "me"})
	b, _, err := h.Acquire(ctx, Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"},
		Policy: &Policy{Require: []Guarantee{GProcPidNS, GEnvClean}, Accept: []Provenance{Probed, Declared}}})
	if err != nil {
		t.Fatal(err)
	}
	info, err := b.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pv := info.Provided
	if pv.Kind != KindHost || pv.Provenance[GProcPidNS] != Declared || pv.Basis[GProcPidNS] != "declared by k8s/agents-small" {
		t.Errorf("the box's record lost the declaration: %+v", pv)
	}
	if pv.Provenance[GEnvClean] != Probed || pv.Basis[GEnvClean] != "" {
		t.Errorf("env.clean is measured: %+v", pv)
	}
	var out syncBuf
	p, err := b.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", `echo ${HOME-unset}`}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil || st.Code != 0 || strings.TrimSpace(out.String()) != "unset" {
		t.Fatalf("%+v %v %q", st, err, out.String())
	}
	if st.Provided.Provenance[GProcPidNS] != Declared {
		t.Errorf("an exit status lost the provenance: %+v", st.Provided)
	}
	// The Authorizer sees the target's provenance, and the acquire's Spec.
	if _, err := h.Open(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	var acq, open *Access
	for i := range seen {
		switch seen[i].Op {
		case OpAcquire:
			acq = &seen[i]
		case "box.open":
			open = &seen[i]
		}
	}
	mu.Unlock()
	if acq == nil || acq.Spec == nil || acq.Spec.Kind != KindHost {
		t.Errorf("the acquire's Access has no Spec: %+v", acq)
	}
	if open == nil || open.TargetProvided == nil || open.TargetProvided.Provenance[GProcPidNS] != Declared {
		t.Errorf("the open's Access has no TargetProvided with provenance: %+v", open)
	}
	rep, err := h.Release(ctx, info.ID, ReleaseOptions{})
	if err != nil || rep.Dirty() || rep.Clean || len(rep.NotChecked) == 0 {
		t.Errorf("a host box's report checks nothing, and says so: %+v %v", rep, err)
	}
	if ts, _ := h.Taints(WithIdentity(t.Context(), Identity{ID: "me", Owner: true})); len(ts) != 0 {
		t.Errorf("a not-checked report tainted the host: %+v", ts)
	}
}
