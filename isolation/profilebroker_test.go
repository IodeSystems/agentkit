package isolation

// The broker-only network (profile revision v0.51): network unbrokered
// denied by a layer, net.broker required and claimed. The real box is
// profilebroker_bwrap_test.go's.

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// brokerOnlyLayer opts a box into the broker-only network: an addition
// (no profile names unbrokered), a tightening (no reason needed).
var brokerOnlyLayer = layer(SourceUser, "", ProfileSet{}, ProfileSet{Network: ProfileItems{Deny: []string{itemNetUnbrokered}}})

// brokerSpec is a bwrap box every profile's caps accept, with route gh.
var brokerSpec = Spec{Kind: KindBwrap, Limits: capped, ScratchMax: 1 << 30, Broker: []string{"gh"}}

func TestABrokerOnlyBoxDefaultsToNoneAndRequiresNetBroker(t *testing.T) {
	for _, name := range ProfileNames[:4] { // paranoid needs a VM kind
		pa := profiled(t, brokerSpec, name, ProfileOptions{}, brokerOnlyLayer)
		if pa.spec.Network != NetNone {
			t.Errorf("%s: a broker-only box's default network is %q, want none", name, pa.spec.Network)
		}
		if !slices.Contains(pa.requires, GNetBroker) || pa.reqDim[GNetBroker] != DimNetwork {
			t.Errorf("%s: net.broker is not required (%v)", name, pa.requires)
		}
		if !slices.Contains(pa.spec.Policy.Require, GNetBroker) {
			t.Errorf("%s: the Spec the box starts with does not require net.broker: %v", name, pa.spec.Policy.Require)
		}
		if d := pa.st.items[DimNetwork][itemNetUnbrokered]; d.Verdict != verdictDeny || d.Source != SourceUser || d.Kind != "addition" {
			t.Errorf("%s: unbrokered decided %+v", name, d)
		}
	}
	// No layer: a v0.51 box is a v0.50 box, nothing required, the
	// profile's own default network.
	for _, name := range ProfileNames[:4] {
		pa := profiled(t, Spec{Kind: KindBwrap, Limits: capped, ScratchMax: 1 << 30}, name, ProfileOptions{})
		def, _, _ := profileDefOf(name)
		if pa.spec.Network != def.Network || slices.Contains(pa.requires, GNetBroker) {
			t.Errorf("%s with no layer: network %q, requires %v", name, pa.spec.Network, pa.requires)
		}
		if v := pa.st.items[DimNetwork][itemNetUnbrokered].Verdict; v != verdictAllow {
			t.Errorf("%s denies unbrokered by default: it is opt-in", name)
		}
	}
	// An Override of it is the wrong part: no table names it.
	over := layer(SourceUser, "", ProfileSet{Network: ProfileItems{Deny: []string{itemNetUnbrokered}}}, ProfileSet{})
	spec := brokerSpec
	spec.Profile = &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{over}}
	if _, err := applyProfile(spec, ProfileOptions{}); err == nil {
		t.Error("an override of unbrokered (no table names it) was taken")
	}
}

func TestABrokerOnlyBoxRefusesEveryOtherWayInOrOut(t *testing.T) {
	for _, c := range []struct {
		field string
		set   func(*Spec)
	}{
		{"Spec.Network", func(s *Spec) { s.Network = NetEgress }},
		{"Spec.Network", func(s *Spec) { s.Network = NetFull }},
		{"Spec.HostPorts", func(s *Spec) { s.Network, s.HostPorts = NetEgress, []int{5432} }},
		{"Spec.Rules[0]", func(s *Spec) {
			s.Rules = []Rule{{Dir: "egress", Action: "deny", To: "10.0.0.0/8"}, {Dir: "egress", Action: "allow", To: "192.0.2.1/32"}}
		}},
		// A deny rule too (security review 5, M1): a deny DOMAIN rule
		// moved a docker box off --network none onto the bridge.
		{"Spec.Rules[0]", func(s *Spec) { s.Rules = []Rule{{Dir: "egress", Action: "deny", To: "example.com"}} }},
		{"Spec.Rules[0]", func(s *Spec) { s.Rules = []Rule{{Dir: "egress", Action: "deny", To: "10.0.0.0/8"}} }},
		{"Spec.Rules[0]", func(s *Spec) { s.Rules = []Rule{allowRule("example.com", 443)} }},
		{"Spec.Rules[0]", func(s *Spec) { s.Rules = []Rule{{Dir: "egress", Action: "allow", To: "endpoint:db"}} }},
		{"Spec.Uses[0]", func(s *Spec) { s.Uses = []Use{{Endpoint: "db"}} }},
		{"Spec.Expose[0]", func(s *Spec) { s.Expose = []Publish{{Name: "web"}} }},
	} {
		spec := brokerSpec
		c.set(&spec)
		spec.Profile = &ProfileSpec{Name: ProfileLoose, Layers: []ProfileLayer{brokerOnlyLayer}, Reason: "the spec layer cannot pass a layer's deny"}
		pa, err := applyProfile(spec, ProfileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(pa.refused, func(r ProfileRecord) bool { return r.Item == itemNetUnbrokered && r.Field == c.field })
		if i < 0 {
			t.Errorf("%s: not refused as network unbrokered: %+v", c.field, pa.refused)
			continue
		}
		recs := pa.st.finish(pa.refused)
		if r := recs[slices.IndexFunc(recs, func(r ProfileRecord) bool { return r.Item == itemNetUnbrokered })]; r.Fix == "" || !strings.Contains(r.Sentence, "unbrokered") {
			t.Errorf("%s: the record says no fix: %+v", c.field, r)
		}
		// The control: the same Spec with no layer is not refused for it.
		spec.Profile.Layers = nil
		pa, _ = applyProfile(spec, ProfileOptions{})
		if slices.ContainsFunc(pa.refused, func(r ProfileRecord) bool { return r.Item == itemNetUnbrokered }) {
			t.Errorf("%s: refused as unbrokered with no layer denying it", c.field)
		}
	}
	// None with no rule, use or exposure: nothing refused.
	profiled(t, brokerSpec, ProfileSecure, ProfileOptions{}, brokerOnlyLayer)
}

func TestABrokerOnlyProfileWithoutRoutesIsRefusedClearly(t *testing.T) {
	spec := brokerSpec
	spec.Broker = nil
	spec.Profile = &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{brokerOnlyLayer}}
	pa, err := applyProfile(spec, ProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.refused) != 1 || pa.refused[0].Field != fieldNoBroker || pa.refused[0].Item != itemNetUnbrokered {
		t.Fatalf("a broker-only box with no route: %+v", pa.refused)
	}
	// Through a host's Resolve: a *ProfileRefusedError (ErrDenied) whose
	// sentence says what is missing, before any kind is picked.
	b, err := NewBroker(BrokerConfig{Routes: []BrokerRoute{testRoute(newUpstream(t, nil), "gh")}})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewLocalHost(LocalHostConfig{Broker: b})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	_, err = h.Resolve(t.Context(), spec)
	var pe *ProfileRefusedError
	if !errors.As(err, &pe) || !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "Spec.Broker names none") ||
		pe.Records[0].Fix == "" || pe.Profile.Revision != ProfileRevision {
		t.Fatalf("Resolve of a broker-only box with no route: %v (%+v)", err, pe)
	}
	// The control: the same Spec with no layer resolves past the profile.
	spec.Profile.Layers = nil
	if _, err := h.Resolve(t.Context(), spec); errors.As(err, &pe) {
		t.Errorf("with no layer: %v", err)
	}
}

// v0.50 does not have the word: a layer naming it is refused for that,
// naming the revision that does, and a v0.50 resolution is what it was.
func TestAV050ProfileDoesNotKnowUnbrokered(t *testing.T) {
	spec := brokerSpec
	spec.Profile = &ProfileSpec{Name: ProfileBalanced + "@v0.50", Layers: []ProfileLayer{brokerOnlyLayer}}
	_, err := applyProfile(spec, ProfileOptions{})
	var le *profileLayerError
	if !errors.As(err, &le) || !strings.Contains(err.Error(), "v0.51") || !strings.Contains(err.Error(), "balanced@v0.51") {
		t.Fatalf("a v0.50 layer naming unbrokered: %v", err)
	}
	spec.Profile.Layers = nil
	spec.Network = NetEgress
	pa, err := applyProfile(spec, ProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pa.st.items[DimNetwork][itemNetUnbrokered]; ok || slices.Contains(pa.requires, GNetBroker) || len(pa.refused) != 0 {
		t.Errorf("a v0.50 resolution decides unbrokered: %+v %v %v", pa.st.items[DimNetwork], pa.requires, pa.refused)
	}
	for _, s := range pa.resolved.Settings {
		if strings.Contains(s.Setting, itemNetUnbrokered) {
			t.Errorf("a v0.50 setting names unbrokered: %+v", s)
		}
	}
	if e := pa.explain([]ProfileAsk{{Dimension: DimNetwork, Item: itemNetUnbrokered}}); !slices.ContainsFunc(e.Records, func(r ProfileRecord) bool { return r.Item == itemNetUnbrokered && r.Verdict == "unknown" }) {
		t.Errorf("explain at v0.50 knows unbrokered: %+v", e.Records)
	}
}

// Into broker-only is a tightening of network, out of it a loosening:
// the direction a box.profile ask and a move judge read.
func TestTheDirectionOfTheBrokerOnlyNetwork(t *testing.T) {
	plain := profiled(t, brokerSpec, ProfileBalanced, ProfileOptions{})
	only := profiled(t, brokerSpec, ProfileBalanced, ProfileOptions{}, brokerOnlyLayer)
	into := profileChanges(plain, only).labels(nil)
	out := profileChanges(only, plain)
	if into["profile.network"] != dirTighten || into["profile.network.unbrokered"] != dirTighten {
		t.Errorf("into broker-only: %v", into)
	}
	if l := out.labels(nil); l["profile.network"] != dirLoosen || l["profile.network.unbrokered"] != dirLoosen || !out.loosens(DimNetwork) {
		t.Errorf("out of broker-only: %v", l)
	}
	for _, dim := range ProfileDimensions {
		if dim != DimNetwork && into[profileLabelPrefix+dim] != dirSame {
			t.Errorf("into broker-only moves %s: %v", dim, into)
		}
	}
	// A move out of it, to another box of the same revision or to a
	// v0.50 box (which has no such item: it never denied it), is a
	// network loosening asked as OpMoveLoosen; a move into it is none.
	old := profiled(t, brokerSpec, ProfileBalanced+"@v0.50", ProfileOptions{})
	for name, to := range map[string]*profileApplied{"v0.51": plain, "v0.50": old} {
		ls, _, err := moveLoosenings(moveSide{spec: only.spec, prof: only}, moveSide{spec: to.spec, prof: to})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(ls, func(l MoveLoosening) bool {
			return l.Dimension == DimNetwork && l.Item == itemNetUnbrokered && l.Op == OpMoveLoosen
		}) {
			t.Errorf("a move from broker-only to %s: %+v", name, ls)
		}
	}
	for name, from := range map[string]*profileApplied{"v0.51": plain, "v0.50": old} {
		ls, _, err := moveLoosenings(moveSide{spec: from.spec, prof: from}, moveSide{spec: only.spec, prof: only})
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(ls, func(l MoveLoosening) bool { return l.Item == itemNetUnbrokered }) {
			t.Errorf("a move from %s into broker-only is a loosening: %+v", name, ls)
		}
	}
}

func TestNetBrokerIsClaimedOnlyForABoxWhoseOnlyNetworkIsItsRoutes(t *testing.T) {
	probe := func(k Kind, pv Provenance) Probe {
		return Probe{Kind: k, Available: true, Guarantees: []Guarantee{GNetPolicy, GProcPidNS},
			Provenance: map[Guarantee]Provenance{GNetPolicy: pv, GProcPidNS: Probed}, Basis: map[Guarantee]string{GNetPolicy: "pasta and nft"}}
	}
	only := Spec{Network: NetNone, Broker: []string{"gh"}}
	for _, k := range []Kind{KindBwrap, KindDocker, KindLima} {
		p := brokerClaim(probe(k, Probed), only)
		if claimedAs(p, GNetBroker) != Probed || !strings.Contains(p.Basis[GNetBroker], "pasta and nft") {
			t.Errorf("%s: net.broker %q (%q)", k, claimedAs(p, GNetBroker), p.Basis[GNetBroker])
		}
	}
	if p := brokerClaim(probe(KindBwrap, Declared), only); claimedAs(p, GNetBroker) != Declared {
		t.Errorf("net.broker's provenance is not net.policy's: %q", claimedAs(p, GNetBroker))
	}
	for why, spec := range map[string]Spec{
		"no route":    {Network: NetNone},
		"egress":      {Network: NetEgress, Broker: []string{"gh"}},
		"default":     {Broker: []string{"gh"}},
		"allow rule":  {Network: NetNone, Broker: []string{"gh"}, Rules: []Rule{{Dir: "egress", Action: "allow", To: "192.0.2.1/32"}}},
		"deny domain": {Network: NetNone, Broker: []string{"gh"}, Rules: []Rule{{Dir: "egress", Action: "deny", To: "example.com"}}},
		"deny rule":   {Network: NetNone, Broker: []string{"gh"}, Rules: []Rule{{Dir: "egress", Action: "deny", To: "10.0.0.0/8"}}},
		"host port":   {Network: NetNone, Broker: []string{"gh"}, HostPorts: []int{1}},
		"a use":       {Network: NetNone, Broker: []string{"gh"}, Uses: []Use{{Endpoint: "db"}}},
		"an exposure": {Network: NetNone, Broker: []string{"gh"}, Expose: []Publish{{Name: "web"}}},
	} {
		if p := brokerClaim(probe(KindBwrap, Probed), spec); slices.Contains(p.Guarantees, GNetBroker) {
			t.Errorf("%s: net.broker claimed", why)
		}
	}
	if p := brokerClaim(probe(KindHost, Probed), only); slices.Contains(p.Guarantees, GNetBroker) {
		t.Error("host (no namespace of its own): net.broker claimed")
	}
	noPolicy := probe(KindBwrap, Probed)
	noPolicy.Guarantees = []Guarantee{GProcPidNS}
	if p := brokerClaim(noPolicy, only); slices.Contains(p.Guarantees, GNetBroker) {
		t.Error("no net.policy: net.broker claimed")
	}
	src := probe(KindBwrap, Probed)
	brokerClaim(src, only)
	if src.Provenance[GNetBroker] != "" || src.Basis[GNetBroker] != "" {
		t.Error("the claim wrote into the cached probe's maps")
	}
}

// Security review 5, L1: an operator's declared net.broker (or one any
// earlier step left) is not kept where its conditions fail: a full-network
// box is never claimed broker-only, whatever is declared.
func TestADeclaredNetBrokerIsDroppedWhereItsConditionsFail(t *testing.T) {
	declared := func(k Kind) Probe {
		return Probe{Kind: k, Available: true, Guarantees: []Guarantee{GNetPolicy, GNetBroker},
			Provenance: map[Guarantee]Provenance{GNetPolicy: Probed, GNetBroker: Declared},
			Basis:      map[Guarantee]string{GNetBroker: "declared by ops"}}
	}
	for why, c := range map[string]struct {
		k    Kind
		spec Spec
	}{
		"docker full":    {KindDocker, Spec{Network: NetFull, Broker: []string{"gh"}}},
		"bwrap full":     {KindBwrap, Spec{Network: NetFull, Broker: []string{"gh"}}},
		"egress":         {KindBwrap, Spec{Network: NetEgress, Broker: []string{"gh"}}},
		"no route":       {KindBwrap, Spec{Network: NetNone}},
		"a deny rule":    {KindDocker, Spec{Network: NetNone, Broker: []string{"gh"}, Rules: []Rule{{Dir: "egress", Action: "deny", To: "example.com"}}}},
		"host namespace": {KindHost, Spec{Network: NetNone, Broker: []string{"gh"}}},
	} {
		src := declared(c.k)
		p := brokerClaim(src, c.spec)
		if slices.Contains(p.Guarantees, GNetBroker) || p.Provenance[GNetBroker] != "" || p.Basis[GNetBroker] != "" {
			t.Errorf("%s: a declared net.broker was kept: %+v", why, p)
		}
		if !slices.Contains(src.Guarantees, GNetBroker) || src.Provenance[GNetBroker] != Declared {
			t.Errorf("%s: the drop wrote into the cached probe", why)
		}
	}
	// Where the conditions hold, the claim is net.policy's, not the
	// declaration's.
	p := brokerClaim(declared(KindDocker), Spec{Network: NetNone, Broker: []string{"gh"}})
	if claimedAs(p, GNetBroker) != Probed || strings.Contains(p.Basis[GNetBroker], "declared by ops") ||
		len(slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return g != GNetBroker })) != 1 {
		t.Errorf("a box whose only network is its routes: %+v", p)
	}
}

// Security review 5, M1, docker's half: a none box with a domain rule is
// fenced (the bridge, an output chain only), not the --network none its
// probe measured, so it keeps no net.policy from that measurement.
func TestAFencedDockerNoneBoxDoesNotInheritNetNonesClaim(t *testing.T) {
	d := &dockerDriver{cfg: DockerConfig{NetHelper: "nft@sha256:" + strings.Repeat("b", 64)}}
	p := Probe{Kind: KindDocker, Available: true, Guarantees: []Guarantee{GNetPolicy, GNetDomains},
		Provenance: map[Guarantee]Provenance{GNetPolicy: Probed, GNetDomains: Probed},
		Detail:     map[string]string{"net.none": dockerMeasured, "net.egress": dockerMeasured}}
	base := Spec{Kind: KindDocker, Image: "busybox@sha256:" + strings.Repeat("a", 64), Network: NetNone}
	if q := d.narrowBox(p, base); !slices.Contains(q.Guarantees, GNetPolicy) {
		t.Fatalf("a plain none box lost net.policy: %+v", q)
	}
	for _, r := range []Rule{{Dir: "egress", Action: "deny", To: "example.com"}, allowRule("example.com", 443)} {
		spec := base
		spec.Rules, spec.Broker = []Rule{r}, []string{"gh"}
		q := d.narrowBox(p, spec)
		if !q.Available {
			t.Fatalf("%s %s: %s", r.Action, r.To, q.Reason)
		}
		if slices.Contains(q.Guarantees, GNetPolicy) || q.Provenance[GNetPolicy] != "" {
			t.Errorf("a fenced none box (%s %s) keeps net.policy: %+v", r.Action, r.To, q)
		}
		if q = brokerClaim(q, spec); slices.Contains(q.Guarantees, GNetBroker) {
			t.Errorf("net.broker on a fenced box's probe")
		}
	}
}

// Security review 5, M2: Box.Expose (net.expose) and Box.Dial (net.dial)
// are a way out of and into a box other than its broker routes, and no
// Spec.Rules decide them: a broker-only box refuses both, by its claim
// or by its profile now.
func TestABrokerOnlyBoxRefusesExposeAndDial(t *testing.T) {
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	prof := brokerSpec
	prof.Profile = &ProfileSpec{Name: ProfileBalanced, Layers: []ProfileLayer{brokerOnlyLayer}}
	for why, b := range map[string]*localBox{
		"the profile": {h: h, id: "b1", spec: prof},
		"the claim":   {h: h, id: "b2", spec: brokerSpec, pv: Provided{Guarantees: []Guarantee{GNetBroker}}},
	} {
		x := &boxHandle{b: b}
		if _, err := x.Expose(t.Context(), "tcp", "127.0.0.1:0", nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: Expose: %v", why, err)
		}
		if _, err := x.Dial(t.Context(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: Dial: %v", why, err)
		}
		w := &hostWorkspace{b: b}
		if _, err := w.Expose(t.Context(), "tcp", "127.0.0.1:0", nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: a workspace's Expose: %v", why, err)
		}
		if _, err := w.Dial(t.Context(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: a workspace's Dial: %v", why, err)
		}
	}
	// The controls: the same box with no layer, or a balanced box with no
	// broker, is not refused.
	plain := brokerSpec
	plain.Profile = &ProfileSpec{Name: ProfileBalanced}
	for _, b := range []*localBox{{h: h, id: "c1", spec: plain}, {h: h, id: "c2", spec: Spec{Kind: KindBwrap}}} {
		if err := b.brokerOnlyRefuse(t.Context(), "expose"); err != nil {
			t.Errorf("%s: %v", b.id, err)
		}
	}
}
