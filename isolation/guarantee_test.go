package isolation

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var (
	bwrapHere    = Probe{Kind: KindBwrap, Available: true, Implemented: true, StartCost: 100e6, Guarantees: kindCan[KindBwrap], Provenance: probedAll(kindCan[KindBwrap])}
	landlockHere = Probe{Kind: KindLandlock, Available: true, Implemented: true, StartCost: 1e6, Guarantees: landlockGuarantees(4), Provenance: probedAll(landlockGuarantees(4))}
	bwrapMissing = Probe{Kind: KindBwrap, Implemented: true, Reason: "bwrap (bubblewrap) is not installed", Missing: []string{"bin:bwrap"}}
	hostHere     = Probe{Kind: KindHost, Available: true, Implemented: true, Guarantees: []Guarantee{GEnvClean, GLinuxSame}, Provenance: probedAll([]Guarantee{GEnvClean, GLinuxSame})}
	ubuntu2404   = Distro{ID: "ubuntu", Like: []string{"debian"}, Version: "24.04"}
)

func TestResolvePicksTheProviderMeetingMostPrefersThenTheCheapest(t *testing.T) {
	pol := Policy{Require: []Guarantee{GFSWriteScoped, GEnvClean}, Prefer: []Guarantee{GFSHideHostData, GProcPidNS}}
	r, err := Resolve(pol, []Probe{landlockHere, bwrapHere}, ubuntu2404)
	if err != nil || r.Kind != KindBwrap || len(r.Missed) != 0 {
		t.Fatalf("got %+v %v, want bwrap missing nothing", r, err)
	}
	// With no Prefer, the cheaper landlock wins.
	r, _ = Resolve(Policy{Require: pol.Require}, []Probe{bwrapHere, landlockHere}, ubuntu2404)
	if r.Kind != KindLandlock {
		t.Errorf("got %s, want the cheaper landlock", r.Kind)
	}
}

// A Prefer miss runs, and says which provider would add it and how to get
// it on this distro.
func TestAPreferMissRunsWithAHintNamingTheFix(t *testing.T) {
	pol := Policy{Require: []Guarantee{GFSWriteScoped}, Prefer: []Guarantee{GFSHideHostData, GProcPidNS}}
	r, err := Resolve(pol, []Probe{landlockHere, bwrapMissing}, ubuntu2404)
	if err != nil || r.Kind != KindLandlock {
		t.Fatalf("got %+v %v", r, err)
	}
	if !slices.Equal(r.Missed, pol.Prefer) || len(r.Hints) != 1 || r.Hints[0].Kind != KindBwrap {
		t.Fatalf("hints: %+v", r)
	}
	h := r.Hints[0]
	s := strings.Join(append(append(slices.Clone(h.Install), h.Notes...), joinG(h.Adds)), "\n")
	for _, want := range []string{"fs.hide-host-data", "apt-get install -y bubblewrap passt", "apparmor_restrict_unprivileged_userns"} {
		if !strings.Contains(s, want) {
			t.Errorf("hint lacks %q:\n%s", want, s)
		}
	}
	if !slices.Equal(h.Missing, []string{"bin:bwrap"}) || h.Distro.ID != "ubuntu" {
		t.Errorf("a hint carries the probe's Missing and the distro as data: %+v", h)
	}
}

// dun: a hint for lima on Linux, or for a provider that is not built yet,
// sends the person to install something that cannot help.
func TestHintsOfferOnlyBuiltProvidersThatRunOnThisOS(t *testing.T) {
	pol := Policy{Require: []Guarantee{GFSWriteScoped}, Prefer: []Guarantee{GFSHideHostData}}
	lima := Probe{Kind: KindLima, Implemented: true, Reason: "limactl is not installed", Missing: []string{"bin:limactl"}}
	stub := Probe{Kind: KindDocker, Reason: "not built"}
	r, err := Resolve(pol, []Probe{landlockHere, lima, stub, bwrapMissing}, ubuntu2404)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hints) != 1 || r.Hints[0].Kind != KindBwrap {
		t.Errorf("only bwrap helps here: %+v", r.Hints)
	}
	r, _ = Resolve(pol, []Probe{landlockHere, lima, bwrapMissing}, Distro{ID: "darwin"})
	if len(r.Hints) != 1 || r.Hints[0].Kind != KindLima {
		t.Errorf("only lima helps on a Mac: %+v", r.Hints)
	}
}

func TestEveryRegisteredProbeSaysWhetherItIsBuilt(t *testing.T) {
	for _, p := range Probes() {
		built := p.Kind == KindBwrap || p.Kind == KindHost || p.Kind == KindDocker || p.Kind == KindLima
		if p.Implemented != built {
			t.Errorf("%s: Implemented %v, want %v (%s)", p.Kind, p.Implemented, built, p.Reason)
		}
	}
}

// Nothing meets Require: refuse, naming each missing guarantee.
// aw4Baseline is what aw4's sandbox claims: aw4's to declare, in aw4; the
// test only needs a strict policy. (net.policy is not met by bwrap here
// until the netns firewall exists: the LAN is reachable.)
var aw4Baseline = Policy{
	Require: []Guarantee{GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GEnvClean},
	Prefer:  []Guarantee{GLimitsCgroup},
}

func TestAnUnmetRequireFailsClosedNamingWhatIsMissing(t *testing.T) {
	_, err := Resolve(aw4Baseline, []Probe{landlockHere, bwrapMissing, hostHere}, Distro{ID: "fedora"})
	var ue *UnmetError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v, want *UnmetError", err)
	}
	if ue.Closest != KindLandlock || !slices.Contains(ue.Missing, GProcPidNS) || !slices.Contains(ue.Missing, GNetPolicy) {
		t.Errorf("%+v", ue)
	}
	// The fix is data on the hint, for the host to word; the error states
	// the facts only.
	if len(ue.Hints) == 0 || !slices.Contains(ue.Hints[0].Install, "sudo dnf install bubblewrap passt") {
		t.Errorf("no fedora fix in the hints: %+v", ue.Hints)
	}
	if !strings.Contains(err.Error(), "bwrap adds") || !strings.Contains(err.Error(), "missing bin:bwrap") {
		t.Errorf("the error does not state the facts:\n%v", err)
	}
}

// Landlock's TCP port confinement is not net.policy: a require of net.policy
// is never met by it.
func TestAGuaranteeMetInPartNeverSatisfiesARequire(t *testing.T) {
	_, err := Resolve(Policy{Require: []Guarantee{GNetPolicy}}, []Probe{landlockHere}, ubuntu2404)
	if err == nil {
		t.Fatal("landlock met net.policy")
	}
	if _, err := Resolve(Policy{Require: []Guarantee{GNetTCPPorts}}, []Probe{landlockHere}, ubuntu2404); err != nil {
		t.Errorf("net.tcp-ports: %v", err)
	}
}

func TestTheHostIsPickedOnlyWhenTheOwnerNamesIt(t *testing.T) {
	pol := Policy{Require: []Guarantee{GEnvClean}}
	r, err := Resolve(pol, []Probe{hostHere, bwrapMissing}, ubuntu2404)
	if err == nil {
		t.Fatalf("picked %s without the owner naming host", r.Kind)
	}
	pol.Providers = []Kind{KindHost}
	if r, err := Resolve(pol, []Probe{hostHere}, ubuntu2404); err != nil || r.Kind != KindHost {
		t.Errorf("named host: %+v %v", r, err)
	}
}

func TestAnUnknownGuaranteeIsRefused(t *testing.T) {
	if _, err := Resolve(Policy{Require: []Guarantee{"fs.hide-home"}}, []Probe{bwrapHere}, ubuntu2404); err == nil {
		t.Error("accepted fs.hide-home")
	}
}

// The one-shot path records what it ran under.
func TestACommandRecordsItsProviderVersionArchAndGuarantees(t *testing.T) {
	needBwrap(t, NetEgress)
	fsOnly := Policy{Require: []Guarantee{GFSWriteScoped, GFSHideHostData, GProcPidNS, GProcReap, GEnvClean}}
	one, err := Command(t.Context(), Spec{Policy: &fsOnly}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	p := one.Provided
	if p.Kind != KindBwrap || p.Version == "" || p.Arch != runtime.GOARCH || !slices.Contains(p.Guarantees, GProcReap) {
		t.Errorf("%+v", p)
	}
}

func TestRedactEnvHidesSecretsAndDSNPasswords(t *testing.T) {
	got := RedactEnv([]string{"PORT=3000", "PGPASSWORD=x", "API_KEY=y", "DATABASE_URL=postgres://u:pw@h/db"})
	want := []string{"PORT=3000", "PGPASSWORD=<redacted>", "API_KEY=<redacted>", "DATABASE_URL=postgres://<redacted>@h/db"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestASpecWithNeitherKindNorPolicyIsRefused(t *testing.T) {
	if _, err := Command(t.Context(), Spec{}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Error("a spec with no kind and no policy ran: there is no default policy")
	}
}

func TestAnImplementorsInstallTableReplacesTheDefault(t *testing.T) {
	steps := []InstallStep{{Kind: KindBwrap, When: "debian", Install: []string{"our-installer bwrap"}}}
	r, _ := ResolveWith(Policy{Require: []Guarantee{GFSWriteScoped}, Prefer: []Guarantee{GProcPidNS}},
		[]Probe{landlockHere, bwrapMissing}, ubuntu2404, steps)
	if len(r.Hints) != 1 || len(r.Hints[0].Install) != 1 || r.Hints[0].Install[0] != "our-installer bwrap" {
		t.Errorf("%+v", r.Hints)
	}
}

// net.policy is claimed exactly where the firewall can be loaded: with
// nft, a policy that requires it runs; without, it fails closed.
func TestRequiringNetPolicyRunsOnlyWhereNftIs(t *testing.T) {
	needBwrap(t, NetEgress)
	one, err := Command(t.Context(), Spec{Policy: &aw4Baseline}, ExecSpec{Argv: []string{"true"}})
	if err == nil {
		defer one.Release()
	}
	var ue *UnmetError
	if findNft() == "" {
		if !errors.As(err, &ue) || !slices.Contains(ue.Missing, GNetPolicy) {
			t.Errorf("no nft: got %v", err)
		}
		return
	}
	if err != nil {
		t.Errorf("with nft: %v", err)
	}
}
