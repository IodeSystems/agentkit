package isolation

// Tests for the v0.50 types (design §11, wave 1): what is not built fails
// closed, provenance is never assumed, and a release says it did not check.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAGuaranteeWithNoProvenanceIsNotMet(t *testing.T) {
	p := Probe{Kind: KindBwrap, Available: true, Implemented: true, Guarantees: []Guarantee{GFSWriteScoped, GProcReap}}
	if p.Meets(GProcReap) {
		t.Fatal("a guarantee with no provenance was met")
	}
	_, err := Resolve(Policy{Require: []Guarantee{GProcReap}}, []Probe{p}, ubuntu2404)
	var ue *UnmetError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v, want an UnmetError", err)
	}
	if pv := provided(p); len(pv.Guarantees) != 0 {
		t.Errorf("a box was delivered claims with no provenance: %v", pv.Guarantees)
	}
}

func TestADeclaredGuaranteeNeverMeetsRequireUnlessAccepted(t *testing.T) {
	p := Probe{Kind: KindHost, Available: true, Implemented: true, Guarantees: []Guarantee{GProcPidNS, GEnvClean},
		Provenance: map[Guarantee]Provenance{GProcPidNS: Declared, GEnvClean: Probed},
		Basis:      map[Guarantee]string{GProcPidNS: "declared by k8s/agents-small"}}
	pol := Policy{Require: []Guarantee{GProcPidNS}, Providers: []Kind{KindHost}}
	if _, err := Resolve(pol, []Probe{p}, ubuntu2404); err == nil {
		t.Fatal("a declared guarantee met a Require that accepts only probed")
	}
	pol.Accept = []Provenance{Declared}
	r, err := Resolve(pol, []Probe{p}, ubuntu2404)
	if err != nil || r.Kind != KindHost {
		t.Fatalf("with Accept declared: %+v %v", r, err)
	}
	// A Prefer is decided the same way: unaccepted, it is a miss, said.
	r, err = Resolve(Policy{Prefer: []Guarantee{GProcPidNS}, Providers: []Kind{KindHost}}, []Probe{p}, ubuntu2404)
	if err != nil || !slices.Contains(r.Missed, GProcPidNS) {
		t.Fatalf("an unaccepted declared Prefer was not a miss: %+v %v", r, err)
	}
	pv := provided(p)
	if pv.Provenance[GProcPidNS] != Declared || pv.Basis[GProcPidNS] == "" {
		t.Errorf("the box's record lost the declaration: %+v", pv)
	}
}

func TestAnUnknownProvenanceInAcceptIsRefused(t *testing.T) {
	_, err := Resolve(Policy{Accept: []Provenance{"trusted"}}, []Probe{bwrapHere}, ubuntu2404)
	if err == nil || !strings.Contains(err.Error(), "provenance") {
		t.Fatalf("got %v", err)
	}
}

func TestNarrowingDropsTheProvenanceOfWhatItDrops(t *testing.T) {
	p := forSpec(bwrapHere, Spec{Network: NetFull})
	if _, ok := p.Provenance[GNetPolicy]; ok || slices.Contains(p.Guarantees, GNetPolicy) {
		t.Fatalf("net.policy kept on a NetFull box: %+v", p)
	}
	if _, ok := bwrapHere.Provenance[GNetPolicy]; !ok {
		t.Fatal("narrowing changed the probe it was given")
	}
	for _, g := range p.Guarantees {
		if p.Provenance[g] != Probed {
			t.Errorf("%s lost its provenance", g)
		}
	}
}

func TestTheBwrapProbeMarksEveryClaimProbed(t *testing.T) {
	p := bwrapDriver{}.Reprobe()
	for _, g := range p.Guarantees {
		if p.Provenance[g] != Probed {
			t.Errorf("bwrap claims %s with provenance %q", g, p.Provenance[g])
		}
	}
}

func TestANotCheckedReportIsNeitherCleanNorDirty(t *testing.T) {
	r := notChecked("box-1")
	if r.Clean || r.Dirty() {
		t.Fatalf("clean %v, dirty %v; want neither", r.Clean, r.Dirty())
	}
	if !slices.Equal(r.NotChecked, AllChecks) {
		t.Errorf("not checked: %v", r.NotChecked)
	}
	ran := CleanupReport{Box: "box-1", Reaped: false, ScratchRemoved: true, NotChecked: []string{CheckCgroup, CheckListeners}}
	if !ran.Dirty() {
		t.Error("a reaped check that ran and failed was not dirty")
	}
}

func TestARedactedReportKeepsCountsAndDropsWhatIsLeft(t *testing.T) {
	r := CleanupReport{Box: "b", Killed: 2, ProcessesLeft: []LeftProcess{{PID: 9, Argv: []string{"x"}}},
		PathsLeft: []string{"/home/me/scratch"}, ListenersLeft: []Listener{{Proto: "tcp", Addr: "127.0.0.1:1"}},
		ResourcesLeft: []string{"vol"}, Errors: []string{"e"}}
	x := r.Redacted()
	if x.ProcessesLeft != nil || x.PathsLeft != nil || x.ListenersLeft != nil || x.ResourcesLeft != nil {
		t.Fatalf("a non-owner sees what is left: %+v", x)
	}
	if x.Killed != 2 || len(x.Errors) != 1 {
		t.Errorf("redaction lost the counts: %+v", x)
	}
}

func TestEveryUnbuiltHostSettingIsRefused(t *testing.T) {
	for field, cfg := range map[string]LocalHostConfig{
		"Leases":           {Leases: []LeaseProvider{nil}},
		"AllowWhenTainted": {AllowWhenTainted: true},
		"Taints":           {Taints: taintStore{}},
		"Docker":           {Docker: DockerConfig{NetHelper: "x@sha256:0"}},
		"ResourceSample":   {ResourceSample: time.Second},
		"Lima":             {Lima: LimaConfig{Instance: "default"}},
		"Policy":           {Policy: HostPolicy{Floor: Policy{Require: []Guarantee{GProcReap}}}},
		"Declared":         {Declared: &Declaration{By: "k8s"}},
		"Secrets":          {Secrets: resolver{}},
		"MCPAuth":          {MCPAuth: mcpAuth{}},
	} {
		_, err := NewLocalHost(cfg)
		if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: got %v, want ErrNotImplemented naming it", field, err)
		}
	}
}

func TestEveryUnbuiltSpecFieldIsRefusedBeforeAProbe(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for field, spec := range map[string]Spec{
		"Image":      {Image: "x@sha256:0"},
		"Resources":  {Resources: []Resource{{Name: "db"}}},
		"Named":      {Named: []string{"gocache"}},
		"SecretRefs": {SecretRefs: []SecretRef{{Ref: "env:X", Env: "X"}}},
		"Reattach":   {Reattach: true},
		"Target":     {Target: "pool:gpu"},
	} {
		spec.Kind = Kind("no-such-kind") // a probe would fail differently
		if _, err := h.Resolve(t.Context(), spec); !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), field) {
			t.Errorf("Resolve %s: got %v", field, err)
		}
		if _, _, err := h.Acquire(t.Context(), spec); err == nil {
			t.Errorf("Acquire %s: accepted", field)
		}
	}
}

func TestAnInvalidReuseOrAfterIsRefusedAndTheValidOnesPass(t *testing.T) {
	for _, s := range []Spec{{Reuse: "any"}, {Reuse: "label:"}, {After: "keep"}} {
		if err := unbuiltSpec(s); err == nil {
			t.Errorf("%+v accepted", s)
		}
	}
	for _, s := range []Spec{{}, {Reuse: ReuseOwner, After: AfterWipe}, {Reuse: "label:project"}} {
		if err := unbuiltSpec(s); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
}

func TestCommandRefusesResourcesAndUnbuiltExecFields(t *testing.T) {
	spec := Spec{Kind: KindBwrap}
	if _, err := Command(t.Context(), Spec{Kind: KindBwrap, Resources: []Resource{{Name: "db"}}}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Error("Command took a Spec with Resources")
	}
	for name, ex := range map[string]ExecSpec{
		"NoMask":     {Argv: []string{"true"}, NoMask: true},
		"SecretRefs": {Argv: []string{"true"}, SecretRefs: []SecretRef{{Ref: "env:X", Env: "X"}}},
	} {
		if _, err := Command(t.Context(), spec, ex); !errors.Is(err, ErrNotImplemented) {
			t.Errorf("Command %s: got %v", name, err)
		}
	}
}

func TestAnUnbuiltExecFieldIsRefusedBeforeAnythingRuns(t *testing.T) {
	s := NewLocalScope(LocalConfig{})
	defer s.Close()
	_, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "exit 0"}, NoMask: true})
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("got %v", err)
	}
}

func TestAnHTTPMCPServerIsNotImplementedAndNeverDialed(t *testing.T) {
	s := NewLocalScope(LocalConfig{})
	defer s.Close()
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "x", URL: "http://127.0.0.1:1/mcp", Transport: MCPStdio}}); err == nil {
		t.Error("a stdio transport with a url was accepted")
	}
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "x", URL: "http://127.0.0.1:1/mcp", Transport: "grpc"}}); err == nil {
		t.Error("an unknown transport was accepted")
	}
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "corp", URL: "http://127.0.0.1:1/mcp", Transport: MCPHTTP}}); err != nil {
		t.Fatal(err)
	}
	c, err := s.MCP(t.Context(), "corp")
	if !errors.Is(err, ErrNotImplemented) || c.Dial != nil || c.Stdio != nil {
		t.Fatalf("got %+v %v: an http server fell back to something", c, err)
	}
}

// (Short name: macOS caps a socket path, and t.TempDir holds the name.)
func TestTaintsAreOwnerOnly(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{})
	ts, err := rh.Taints(t.Context())
	if err != nil || len(ts) != 0 {
		t.Fatalf("owner: %v %v", ts, err)
	}
	if err := rh.ClearTaint(t.Context(), "box-9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("clearing an untainted box: %v", err)
	}
	sess := WithSession(t.Context(), "s1")
	if _, err := rh.Taints(sess); !errors.Is(err, ErrDenied) {
		t.Errorf("a session read the taints: %v", err)
	}
	if err := rh.ClearTaint(sess, "box-9"); !errors.Is(err, ErrDenied) {
		t.Errorf("a session cleared a taint: %v", err)
	}
}

func TestAnInvalidLinkOptionIsRefusedBeforeAnyDial(t *testing.T) {
	for _, l := range []LinkOptions{{Window: 64 << 20}, {Window: 1024}, {Window: -1}, {TreeMaxBytes: -1}, {TreeMaxFiles: -1}} {
		dialed := false
		_, err := NewRemoteHost(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
			dialed = true
			return nil, errors.New("no")
		}, RemoteHostOptions{Link: l})
		if err == nil || !strings.Contains(err.Error(), "RemoteHostOptions.Link") || dialed {
			t.Errorf("%+v: got %v, dialed %v", l, err, dialed)
		}
	}
}

func TestABoxResourceCallIsNotImplemented(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b, err := h.Root(WithIdentity(t.Context(), Identity{ID: "me", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcquireResource(t.Context(), "db", nil); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("acquire: %v", err)
	}
	if err := b.ReleaseResource(t.Context(), "db", ResourceReleaseOptions{Force: true}); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("release: %v", err)
	}
	p := NewManifestProvider("db", Manifest{Where: "box"})
	if _, _, err := p.Acquire(t.Context(), ResourceRequest{}); !errors.Is(err, ErrNotImplemented) {
		t.Errorf("manifest acquire: %v", err)
	}
}

func TestHostUnavailableIsItsSentinel(t *testing.T) {
	err := error(&HostUnavailableError{Host: "laptop", Err: ErrClosed})
	if !errors.Is(err, ErrHostUnavailable) || !errors.Is(err, ErrClosed) || !strings.Contains(err.Error(), "laptop") {
		t.Fatalf("%v", err)
	}
}

// A release reports, and until the checks are built it says it checked
// nothing: never Clean, never ErrDirty.
func TestAReleaseReportsItsChecksAsNotChecked(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	rep, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Box != b.ID() || rep.Clean || !slices.Equal(rep.NotChecked, AllChecks) {
		t.Fatalf("report %+v", rep)
	}
	evs.mu.Lock()
	defer evs.mu.Unlock()
	if !slices.ContainsFunc(evs.evs, func(ev Event) bool { return ev.Kind == "box.release" && ev.Cleanup != nil && ev.Cleanup.Box == b.ID() }) {
		t.Error("the box.release event has no report")
	}
}

func TestAOneShotReleaseReportsNotChecked(t *testing.T) {
	needBwrap(t, NetEgress)
	one, err := Command(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	_, rep, err := one.Release()
	if err != nil || rep.Clean || !slices.Equal(rep.NotChecked, AllChecks) {
		t.Fatalf("report %+v, %v", rep, err)
	}
	for _, g := range one.Provided.Guarantees {
		if one.Provided.Provenance[g] != Probed {
			t.Errorf("%s delivered with provenance %q", g, one.Provided.Provenance[g])
		}
	}
}

type taintStore struct{}

func (taintStore) Load(context.Context) ([]Taint, error) { return nil, nil }
func (taintStore) Save(context.Context, []Taint) error   { return nil }

type resolver struct{}

func (resolver) Resolve(context.Context, string) (map[string]string, error) { return nil, nil }

type mcpAuth struct{}

func (mcpAuth) Headers(context.Context, string) (http.Header, error) { return nil, nil }
func (mcpAuth) Reauth(context.Context, string, Challenge) error      { return nil }
