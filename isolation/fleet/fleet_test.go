package fleet

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// A member that names a pool the person never recorded is refused, told
// why, and never listed: there is no trust on first use.
func TestAMemberOfAnUnrecordedPoolIsRefused(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "static", Provider: Static(nil), Attestor: att}}, nil)
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "m1")
	f.startMember(memberOpt{pool: "nope", key: &kp})
	ev, _ := f.ev.waitFor(t, 0, "member.refuse", "")
	if !strings.Contains(ev.Reason, `pool "nope" is not recorded`) {
		t.Errorf("refusal reason: %q", ev.Reason)
	}
	if ms, _ := f.m.Members(t.Context()); len(ms) != 0 {
		t.Errorf("a refused member is listed: %+v", ms)
	}
}

// Paired is a LIVE lookup: an unpaired key is refused, and pairing it
// later enrolls the same member on its next hello, with no restart.
func TestAPairedMemberEnrollsOnlyOnceItsKeyIsPaired(t *testing.T) {
	var mu sync.Mutex
	pairs := map[string]string{}
	att := Paired(func(key []byte) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		m, ok := pairs[securelink.KeyID(key)]
		return m, ok
	})
	f := newFixture(t, []Pool{{Name: "dun", Provider: Static(nil), Attestor: att}}, nil)
	kp, _ := securelink.GenerateKeypair()
	f.startMember(memberOpt{pool: "dun", key: &kp})
	ev, i := f.ev.waitFor(t, 0, "member.refuse", "")
	if !strings.Contains(ev.Reason, "not a paired member") {
		t.Errorf("refusal reason: %q", ev.Reason)
	}
	mu.Lock()
	pairs[securelink.KeyID(kp.Public)] = "laptop"
	mu.Unlock()
	f.ev.waitFor(t, i, "member.enroll", "laptop")
	ms, _ := f.m.Members(t.Context())
	if len(ms) != 1 || ms[0].ID != "laptop" || ms[0].History.Complete {
		t.Errorf("members: %+v (a static machine's history is never complete)", ms)
	}
}

// A member presenting a declaration its pool does not record is refused:
// a member never self-labels its guarantees.
func TestAnUnrecordedDeclarationIsRefused(t *testing.T) {
	att := &keyed{}
	rec := isolation.Declaration{Guarantees: []isolation.Guarantee{isolation.GProcPidNS}, By: "k8s/agents-small"}
	f := newFixture(t, []Pool{{Name: "k8s", Provider: Static(nil), Attestor: att, Declared: []isolation.Declaration{rec}}}, nil)
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "pod-1")
	more := isolation.Declaration{Guarantees: []isolation.Guarantee{isolation.GProcPidNS, isolation.GNetPolicy}, By: "k8s/agents-small"}
	f.startMember(memberOpt{pool: "k8s", key: &kp, declared: &more})
	ev, _ := f.ev.waitFor(t, 0, "member.refuse", "")
	if !strings.Contains(ev.Reason, "never self-labels") {
		t.Errorf("refusal reason: %q", ev.Reason)
	}
}

// Placement reads provenance as Policy.Accept says: a declared or an
// attested guarantee meets a Require only when the policy accepts that
// provenance, and the box lands on the member that has it that way.
func TestPlacementHonoursGuaranteeAndProvenance(t *testing.T) {
	att := &keyed{}
	attested := &keyed{gs: map[isolation.Guarantee]string{isolation.GFSHideHostData: "test cloud, i-9"}}
	decl := isolation.Declaration{Guarantees: []isolation.Guarantee{isolation.GProcPidNS}, By: "k8s/agents-small"}
	var f *fixture
	f = newFixture(t, []Pool{
		{Name: "plain", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att},
		{Name: "k8s", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att, Declared: []isolation.Declaration{decl}},
		{Name: "cloud", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: attested},
	}, nil)
	f.enroll(att, "plain-1", memberOpt{pool: "plain"})
	f.enroll(att, "pod-1", memberOpt{pool: "k8s", declared: &decl})
	f.enroll(attested, "vm-1", memberOpt{pool: "cloud"})

	need := func(g isolation.Guarantee, accept ...isolation.Provenance) isolation.Spec {
		s := hostSpec(nil)
		s.Reuse = isolation.ReuseOwner
		s.Policy = &isolation.Policy{Require: []isolation.Guarantee{g}, Accept: accept}
		return s
	}
	for _, c := range []struct {
		name   string
		spec   isolation.Spec
		member string // "" = refused
	}{
		{"declared, probed only", need(isolation.GProcPidNS), ""},
		{"declared, declared accepted", need(isolation.GProcPidNS, isolation.Declared), "pod-1"},
		{"declared, attested accepted", need(isolation.GProcPidNS, isolation.Attested), ""},
		{"attested, probed only", need(isolation.GFSHideHostData), ""},
		{"attested, declared accepted", need(isolation.GFSHideHostData, isolation.Declared), ""},
		{"attested, attested accepted", need(isolation.GFSHideHostData, isolation.Attested), "vm-1"},
	} {
		res, err := f.m.Resolve(t.Context(), c.spec)
		if c.member == "" {
			if err == nil {
				t.Errorf("%s: placed (%+v), want refused", c.name, res)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		b, _, err := f.m.Acquire(t.Context(), c.spec)
		if err != nil {
			t.Errorf("%s: acquire: %v", c.name, err)
			continue
		}
		info, err := b.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(b.ID(), c.member+"/") || info.ID != b.ID() {
			t.Errorf("%s: placed on %s, want %s", c.name, b.ID(), c.member)
		}
		g := c.spec.Policy.Require[0]
		if !slices.Contains(info.Provided.Guarantees, g) || info.Provided.Provenance[g] != c.spec.Policy.Accept[0] {
			t.Errorf("%s: the box's Provided does not say %s is %s: %+v", c.name, g, c.spec.Policy.Accept[0], info.Provided)
		}
		b.Close()
		if _, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
			t.Errorf("%s: release: %v", c.name, err)
		}
	}
}

// KindHost's box is the machine, so it needs After destroy: a Static
// member with no recreate refuses it, naming both rules; with recreate it
// takes it and is recreated after.
func TestAStaticMemberRefusesADestroyPlacement(t *testing.T) {
	att := &keyed{}
	var f *fixture
	f = newFixture(t, []Pool{
		{Name: "bare", Provider: Static(nil), Attestor: att},
		{Name: "compose", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att},
	}, nil)
	f.enroll(att, "bare-1", memberOpt{pool: "bare"})
	spec := hostSpec(nil)
	spec.Reuse, spec.Target = isolation.ReuseOwner, "pool:bare"
	_, _, err := f.m.Acquire(t.Context(), spec)
	if err == nil || !strings.Contains(err.Error(), "declared guarantees need destroy; member bare-1 is static and cannot be destroyed") {
		t.Fatalf("a static member took a KindHost box it cannot destroy: %v", err)
	}

	f.enroll(att, "compose-1", memberOpt{pool: "compose"})
	spec.Target = "pool:compose"
	_, from := f.ev.last()
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if _, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	f.ev.waitFor(t, from, "member.recreate", "compose-1")
	f.ev.waitFor(t, from, "member.enroll", "compose-1")
	if rec := f.store.get("compose-1"); rec.History.Uses != 0 || len(rec.Tenants) != 0 {
		t.Errorf("a recreated machine kept its history: %+v", rec)
	}
}

// Fresh, the default, needs a machine nobody used: an all-static fleet
// never has one, and the refusal names both rules.
func TestFreshOnAnAllStaticFleetNamesBothRules(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, nil)
	f.enroll(att, "bare-1", memberOpt{pool: "bare", fake: isolation.KindLandlock})
	spec := isolation.Spec{Kind: isolation.KindLandlock, After: isolation.AfterWipe}
	_, _, err := f.m.Acquire(t.Context(), spec)
	if err == nil || !strings.Contains(err.Error(), "fresh needs a new machine; every member of bare is static") {
		t.Fatalf("fresh on a static fleet: %v", err)
	}
}

// Wipe-reuse is split by owner: after alice's box, bob's owner-reuse box
// is refused on that machine, and alice's is not; label reuse also splits
// by the label's value.
func TestWipeNeverReusesAcrossOwners(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, nil)
	f.enroll(att, "bare-1", memberOpt{pool: "bare", fake: isolation.KindLandlock})
	spec := func(reuse isolation.ReuseScope, labels map[string]string) isolation.Spec {
		return isolation.Spec{Kind: isolation.KindLandlock, Reuse: reuse, After: isolation.AfterWipe, Labels: labels, Orphan: -1}
	}
	use := func(who string, s isolation.Spec) error {
		ctx := as(t.Context(), who)
		b, _, err := f.m.Acquire(ctx, s)
		if err != nil {
			return err
		}
		b.Close()
		rep, err := f.m.Release(ctx, b.ID(), isolation.ReleaseOptions{Discard: true})
		if err != nil {
			t.Fatalf("release: %v", err)
		}
		if !rep.Clean {
			t.Fatalf("not clean: %+v", rep)
		}
		return nil
	}
	if err := use("alice", spec(isolation.ReuseOwner, map[string]string{"project": "x"})); err != nil {
		t.Fatal(err)
	}
	err := use("bob", spec(isolation.ReuseOwner, nil))
	if err == nil || !strings.Contains(err.Error(), "ran another owner's box") {
		t.Fatalf("bob reused alice's machine: %v", err)
	}
	if err := use("bob", spec(isolation.ReuseLabelPrefix+"project", map[string]string{"project": "x"})); err == nil {
		t.Fatal("bob reused alice's machine through a label of the same value")
	}
	if err := use("alice", spec(isolation.ReuseOwner, nil)); err != nil {
		t.Fatalf("alice could not reuse her own machine: %v", err)
	}
	err = use("alice", spec(isolation.ReuseLabelPrefix+"project", map[string]string{"project": "y"}))
	if err == nil || !strings.Contains(err.Error(), "ran a box of another project") {
		t.Fatalf("alice's project y reused project x's machine: %v", err)
	}
	if rec := f.store.get("bare-1"); rec.History.Uses != 2 || rec.History.Owners != 1 {
		t.Errorf("history: %+v", rec.History)
	}
}

// A dirty cleanup under wipe taints the member: it takes no box until a
// person clears it. A clean one gives the slot back.
func TestADirtyWipeTaintsTheMemberUntilCleared(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, nil)
	f.enroll(att, "clean-1", memberOpt{pool: "bare", fake: isolation.KindLandlock, slots: 1})
	f.enroll(att, "dirty-1", memberOpt{pool: "bare", fake: isolation.KindLandlock, slots: 1, dirty: true})
	spec := func(target string) isolation.Spec {
		return isolation.Spec{Kind: isolation.KindLandlock, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Target: target, Orphan: -1}
	}
	b, _, err := f.m.Acquire(t.Context(), spec("member:clean-1"))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	if _, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	ms, _ := f.m.Members(t.Context())
	for _, mi := range ms {
		if mi.ID == "clean-1" && (mi.Free != 1 || mi.State != "ready") {
			t.Errorf("a clean wipe did not give the slot back: %+v", mi)
		}
	}

	_, from := f.ev.last()
	b, _, err = f.m.Acquire(t.Context(), spec("member:dirty-1"))
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	rep, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true})
	if !errors.Is(err, isolation.ErrDirty) || !rep.Dirty() {
		t.Fatalf("dirty release: %+v %v", rep, err)
	}
	f.ev.waitFor(t, from, "member.taint", "dirty-1")
	_, _, err = f.m.Acquire(t.Context(), spec("member:dirty-1"))
	if err == nil || !strings.Contains(err.Error(), "member dirty-1 is tainted by "+b.ID()) {
		t.Fatalf("a tainted member took a box: %v", err)
	}
	// Untargeted, the box goes to the clean member.
	nb, _, err := f.m.Acquire(t.Context(), spec(""))
	if err != nil || !strings.HasPrefix(nb.ID(), "clean-1/") {
		t.Fatalf("untargeted with one member tainted: %v %v", nb, err)
	}
	nb.Close()
	f.m.Release(t.Context(), nb.ID(), isolation.ReleaseOptions{Discard: true})
	ts, _ := f.m.Taints(ownerCtx(t))
	if len(ts) != 1 || ts[0].Box != b.ID() {
		t.Errorf("taints: %+v", ts)
	}
	if err := f.m.Clear(ownerCtx(t), "dirty-1"); err != nil {
		t.Fatal(err)
	}
	b, _, err = f.m.Acquire(t.Context(), spec("member:dirty-1"))
	if err != nil {
		t.Fatalf("a cleared member took no box: %v", err)
	}
	b.Close()
}

// memTaints is a TaintStore with taints already in it: a member whose own
// LocalHost was tainted before it enrolled.
type memTaints struct {
	mu sync.Mutex
	ts []isolation.Taint
}

func (s *memTaints) Load(context.Context) ([]isolation.Taint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ts), nil
}

func (s *memTaints) Save(_ context.Context, ts []isolation.Taint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ts = slices.Clone(ts)
	return nil
}

// A member whose own host is tainted enrolls tainted: the Manager reads
// the member's taints, places nothing on it, and lists them under its
// own ids; ClearTaint clears it at the member.
func TestAMemberTaintedOnItsOwnTakesNoBox(t *testing.T) {
	att := &keyed{}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}}, nil)
	store := &memTaints{ts: []isolation.Taint{{Box: "box-7", Owner: "alice", Report: isolation.CleanupReport{Box: "box-7", Left: isolation.LeftCounts{Processes: 1}}}}}
	tm := f.enroll(att, "c-1", memberOpt{pool: "c", taints: store})
	spec := hostSpec(nil)
	spec.Reuse = isolation.ReuseOwner
	_, _, err := f.m.Acquire(t.Context(), spec)
	if err == nil || !strings.Contains(err.Error(), "tainted by c-1/box-7") {
		t.Fatalf("a member tainted on its own took a box: %v", err)
	}
	ts, _ := f.m.Taints(ownerCtx(t))
	if len(ts) != 1 || ts[0].Box != "c-1/box-7" || ts[0].Owner != "alice" {
		t.Errorf("taints: %+v", ts)
	}
	if h, _ := f.m.Health(ownerCtx(t)); !slices.Contains(h.Tainted, "c-1/box-7") {
		t.Errorf("health: %+v", h)
	}
	if err := f.m.ClearTaint(ownerCtx(t), "c-1/box-7"); err != nil {
		t.Fatal(err)
	}
	if left, _ := tm.host.Taints(t.Context()); len(left) != 0 {
		t.Errorf("the member's own taint was not cleared: %+v", left)
	}
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatalf("after ClearTaint: %v", err)
	}
	b.Close()
}

// fakeProvider is a cloud in a test: SetDesired calls onSet, which the
// test answers by "launching" a member.
type fakeProvider struct {
	mu       sync.Mutex
	desired  []int
	ins      []Instance
	terms    []string
	info     ProviderInfo
	onSet    func(n int)
	onTerm   func(id string)
	refusals int
}

func (p *fakeProvider) SetDesired(ctx context.Context, n int) error {
	p.mu.Lock()
	p.desired = append(p.desired, n)
	fn := p.onSet
	p.mu.Unlock()
	if fn != nil {
		fn(n)
	}
	return nil
}

func (p *fakeProvider) Terminate(ctx context.Context, id string) error {
	p.mu.Lock()
	p.terms = append(p.terms, id)
	p.ins = slices.DeleteFunc(p.ins, func(i Instance) bool { return i.ID == id })
	fn := p.onTerm
	p.mu.Unlock()
	if fn != nil {
		fn(id)
	}
	return nil
}

func (p *fakeProvider) Instances(ctx context.Context) ([]Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.ins), nil
}

func (p *fakeProvider) Info() ProviderInfo { return p.info }

func (p *fakeProvider) launch(id string) {
	p.mu.Lock()
	p.ins = append(p.ins, Instance{ID: id, State: "running", Launched: time.Now()})
	p.mu.Unlock()
}

// A targeted Acquire on a pool at zero waits while the pool grows by one
// (through ScaleUp, then the Provider), takes the new machine (fresh: a
// provider's, complete history, no use), and the machine is destroyed
// after the box: drained first, then terminated.
func TestScaleUpFromZeroThroughAFakeProvider(t *testing.T) {
	att := &keyed{}
	prov := &fakeProvider{info: ProviderInfo{CostPerHour: 0.1, Arch: "amd64"}}
	var asked []int
	var f *fixture
	f = newFixture(t, []Pool{{Name: "cloud", Provider: prov, Attestor: att, Min: 0, Max: 1}}, func(c *Config) {
		c.ScaleUp = func(ctx context.Context, pool string, n int) bool { asked = append(asked, n); return true }
	})
	prov.onSet = func(n int) {
		go func() {
			prov.launch("i-1")
			kp, _ := securelink.GenerateKeypair()
			att.add(kp.Public, "i-1")
			tm := f.startMember(memberOpt{pool: "cloud", key: &kp, slots: 1})
			f.mu.Lock()
			f.members["i-1"] = tm
			f.mu.Unlock()
		}()
	}
	spec := hostSpec(nil)
	spec.Target = "pool:cloud"
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	b, _, err := f.m.Acquire(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []int{1}) {
		t.Errorf("ScaleUp was asked %v, want [1]", asked)
	}
	info, _ := b.Info(t.Context())
	if !info.Machine.Complete || info.Machine.ID != "i-1" || info.Machine.Uses != 1 {
		t.Errorf("a provider's machine's history: %+v", info.Machine)
	}
	code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}})
	if code != 0 {
		t.Errorf("exec: %d", code)
	}

	// At Max: a second Acquire fails at once, naming it; ScaleUp is not
	// asked past Max.
	_, _, err = f.m.Acquire(ctx, spec)
	if err == nil || !strings.Contains(err.Error(), "pool cloud is at its Max (1)") {
		t.Fatalf("an Acquire past Max: %v", err)
	}
	if len(asked) != 1 {
		t.Errorf("ScaleUp was asked past Max: %v", asked)
	}

	_, from := f.ev.last()
	b.Close()
	if _, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	_, di := f.ev.waitFor(t, from, "member.drain", "i-1")
	_, ti := f.ev.waitFor(t, from, "member.terminate", "i-1")
	if di > ti {
		t.Error("terminated before it was drained")
	}
	prov.mu.Lock()
	terms := slices.Clone(prov.terms)
	prov.mu.Unlock()
	if !slices.Equal(terms, []string{"i-1"}) {
		t.Errorf("terminated: %v", terms)
	}
	ps, _ := f.m.Pools(t.Context())
	if ps[0].Desired != 0 || ps[0].Up != 0 {
		t.Errorf("after terminate: %+v", ps[0])
	}
}

// A veto from ScaleUp fails the waiting Acquire at once, with the reason;
// nothing is launched.
func TestAScaleUpVetoFailsAtOnce(t *testing.T) {
	prov := &fakeProvider{}
	f := newFixture(t, []Pool{{Name: "cloud", Provider: prov, Attestor: &keyed{}, Max: 3}}, func(c *Config) {
		c.ScaleUp = func(context.Context, string, int) bool { return false }
	})
	spec := hostSpec(nil)
	spec.Target = "pool:cloud"
	_, _, err := f.m.Acquire(t.Context(), spec)
	if err == nil || !strings.Contains(err.Error(), "ScaleUp refused pool cloud → 1") {
		t.Fatalf("a vetoed scale-up: %v", err)
	}
	if len(prov.desired) != 0 {
		t.Errorf("SetDesired was called after a veto: %v", prov.desired)
	}
}

// The scaler takes an idle pool down to Min, and drains each member before
// it terminates it.
func TestScaleToZeroDrainsFirst(t *testing.T) {
	att := &keyed{}
	prov := &fakeProvider{}
	f := newFixture(t, []Pool{{Name: "cloud", Provider: prov, Attestor: att, Max: 2, Idle: 30 * time.Millisecond}}, nil)
	drainedFirst := make(chan bool, 1)
	var tm *testMember
	prov.onTerm = func(id string) {
		drainedFirst <- tm.draining()
	}
	prov.launch("i-7")
	tm = f.enroll(att, "i-7", memberOpt{pool: "cloud"})
	f.ev.waitFor(t, 0, "member.terminate", "i-7")
	select {
	case d := <-drainedFirst:
		if !d {
			t.Error("the member was terminated without a drain")
		}
	case <-time.After(wait):
		t.Fatal("not terminated")
	}
}

// A targeted Acquire never asks Place, and a target that cannot take the
// box is an error, not a placement elsewhere.
func TestATargetedAcquireBypassesPlace(t *testing.T) {
	att := &keyed{}
	var f *fixture
	placeCalls := 0
	f = newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, func(c *Config) {
		c.Place = func(ctx context.Context, s isolation.Spec, ms []MemberInfo) (string, error) {
			placeCalls++
			return ms[len(ms)-1].ID, nil
		}
	})
	f.enroll(att, "a", memberOpt{pool: "bare", fake: isolation.KindLandlock, slots: 1})
	f.enroll(att, "b", memberOpt{pool: "bare", fake: isolation.KindLandlock, slots: 1})
	spec := isolation.Spec{Kind: isolation.KindLandlock, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Target: "member:a", Orphan: -1}
	b1, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil || !strings.HasPrefix(b1.ID(), "a/") {
		t.Fatalf("targeted: %v %v", b1, err)
	}
	defer b1.Close()
	_, _, err = f.m.Acquire(t.Context(), spec)
	if err == nil || !strings.Contains(err.Error(), "target member:a cannot take the box: member a is full") {
		t.Fatalf("a full target: %v", err)
	}
	if placeCalls != 0 {
		t.Errorf("Place was asked %d times for a targeted Spec", placeCalls)
	}
	spec.Target = ""
	b2, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil || !strings.HasPrefix(b2.ID(), "b/") || placeCalls != 1 {
		t.Fatalf("untargeted: %v %v (place %d)", b2, err, placeCalls)
	}
	b2.Close()
}

// A drained member takes no new box (ErrDraining), its box runs on and is
// released with its report, and then the member says it is drained.
func TestADrainedMemberTakesNoBoxButFinishesItsOwn(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, nil)
	f.enroll(att, "a", memberOpt{pool: "bare", fake: isolation.KindLandlock})
	spec := isolation.Spec{Kind: isolation.KindLandlock, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Target: "member:a", Orphan: -1}
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, from := f.ev.last()
	if err := f.m.Drain(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.m.Acquire(t.Context(), spec); !errors.Is(err, isolation.ErrDraining) {
		t.Fatalf("a draining member took a box: %v", err)
	}
	if code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Errorf("the drained member's box stopped running: %d", code)
	}
	b.Close()
	rep, err := f.m.Release(t.Context(), b.ID(), isolation.ReleaseOptions{Discard: true})
	if err != nil || rep.Box != b.ID() {
		t.Fatalf("release: %+v %v", rep, err)
	}
	f.ev.waitFor(t, from, "member.drained", "a")
}

// A member whose link drops keeps its box (the orphan timer decides), the
// Manager stops placing on it, and the box's cleanup report reaches the
// Manager when the member is back, so the after-policy still runs.
func TestAMemberDropDeliversTheBoxReportWhenItIsBack(t *testing.T) {
	att := &keyed{}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}}, nil)
	tm := f.enroll(att, "c-1", memberOpt{pool: "c"})
	spec := hostSpec(nil)
	spec.Reuse, spec.Orphan = isolation.ReuseOwner, time.Millisecond
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	_, from := f.ev.last()
	tm.dropSession()
	f.ev.waitFor(t, from, "member.drop", "c-1")
	// The member dials again on its own; the box ended meanwhile.
	f.ev.waitFor(t, from, "member.enroll", "c-1")
	ev, _ := f.ev.waitFor(t, from, "box.release", "c-1")
	if ev.Box != b.ID() {
		t.Errorf("released %s, want %s", ev.Box, b.ID())
	}
	// KindHost: destroy, so the member is recreated after its report.
	f.ev.waitFor(t, from, "member.recreate", "c-1")
	if _, err := b.Info(t.Context()); err == nil {
		t.Error("the dropped link's handle still answers")
	}
}

// staticSecrets is a resolver that records what it was asked.
type staticSecrets struct {
	mu    sync.Mutex
	vals  map[string]string
	asked []string
	boxes []string // isolation.BoxIDFrom of each Resolve
}

func (s *staticSecrets) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, ref)
	s.boxes = append(s.boxes, isolation.BoxIDFrom(ctx))
	v, ok := s.vals[ref]
	if !ok {
		return nil, errors.New("no such secret")
	}
	return map[string]string{"value": v}, nil
}

func (s *staticSecrets) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

// Refs are split by At: the manager resolves its own (the default) and
// sends values; the member's go on as refs to the member's resolver. Each
// resolver sees only its refs, and the box gets both values, at Acquire
// (box lifetime) and at an exec.
func TestSecretRefsAreSplitBetweenManagerAndMember(t *testing.T) {
	att := &keyed{}
	mgr := &staticSecrets{vals: map[string]string{"op://mgr/a": "manager-secret-1", "op://mgr/c": "manager-secret-3"}}
	mem := &staticSecrets{vals: map[string]string{"op://mem/b": "member-secret-22", "op://mem/d": "member-secret-44"}}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}},
		func(c *Config) { c.Secrets = mgr })
	f.enroll(att, "c-1", memberOpt{pool: "c", secrets: mem})
	spec := hostSpec(nil)
	spec.Reuse = isolation.ReuseOwner
	spec.SecretRefs = []isolation.SecretRef{{Ref: "op://mgr/c", Env: "C"}, {Ref: "op://mem/d", Env: "D", At: isolation.SecretAtMember}}
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	code, out := run(t, t.Context(), b, isolation.ExecSpec{
		Argv:       []string{"sh", "-c", `test "$A" = manager-secret-1 && test "$B" = member-secret-22 && test "$C" = manager-secret-3 && test "$D" = member-secret-44 && echo "$A"`},
		SecretRefs: []isolation.SecretRef{{Ref: "op://mgr/a", Env: "A"}, {Ref: "op://mem/b", Env: "B", At: isolation.SecretAtMember}},
	})
	if code != 0 {
		t.Fatalf("the box did not get every value: exit %d", code)
	}
	if strings.Contains(out, "manager-secret-1") {
		t.Errorf("a manager-resolved value was not masked: %q", out)
	}
	if got := mgr.seen(); !slices.Equal(got, []string{"op://mgr/c", "op://mgr/a"}) {
		t.Errorf("the manager resolved %v", got)
	}
	if got := mem.seen(); !slices.Equal(got, []string{"op://mem/d", "op://mem/b"}) {
		t.Errorf("the member resolved %v", got)
	}
	// Every resolve names its box (a trust:// ask would otherwise merge
	// with any other box's): the Acquire's a box minted for it, the exec's
	// the box, both under the Manager's instance.
	mgr.mu.Lock()
	boxes := slices.Clone(mgr.boxes)
	mgr.mu.Unlock()
	if len(boxes) != 2 || boxes[0] == "" || boxes[0] == boxes[1] || !strings.HasSuffix(boxes[1], "/"+b.ID()) {
		t.Errorf("the manager's resolves named boxes %q (box %s)", boxes, b.ID())
	}
	mem.mu.Lock()
	mboxes := slices.Clone(mem.boxes)
	mem.mu.Unlock()
	if len(mboxes) != 2 || mboxes[0] == "" || mboxes[1] == "" {
		t.Errorf("the member's resolves named boxes %q", mboxes)
	}
}

// A member with no resolver refuses a member ref: the value never comes
// from the manager instead.
func TestAMemberRefWithNoMemberResolverIsRefused(t *testing.T) {
	att := &keyed{}
	mgr := &staticSecrets{vals: map[string]string{"op://mem/b": "would-leak-1"}}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}},
		func(c *Config) { c.Secrets = mgr })
	f.enroll(att, "c-1", memberOpt{pool: "c"})
	spec := hostSpec(nil)
	spec.Reuse = isolation.ReuseOwner
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_, err = b.Exec(t.Context(), isolation.ExecSpec{Argv: []string{"true"},
		SecretRefs: []isolation.SecretRef{{Ref: "op://mem/b", Env: "B", At: isolation.SecretAtMember}}})
	if !errors.Is(err, isolation.ErrDenied) {
		t.Fatalf("a member ref with no member resolver: %v", err)
	}
	if len(mgr.seen()) != 0 {
		t.Errorf("the manager resolved a member ref: %v", mgr.seen())
	}
}

// serveManager serves f's Manager on a pipe as identity id and returns a
// RemoteHost for it: a client of the fleet over a link.
func serveManager(t *testing.T, f *fixture, id isolation.Identity) *isolation.RemoteHost {
	t.Helper()
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		isolation.ServeHost(b, id, f.m, isolation.ServeHostConfig{})
		return a, nil
	}
	rh, err := isolation.NewRemoteHost(t.Context(), dial, isolation.RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

// The Manager is a Host wrapper served by ServeHost: its Authorizer is
// what the link gates with (AuthorizerSource), so a non-owner's Acquire,
// its own box's calls, and another non-owner's sideways Open are all
// decided by it; and the member records the real caller, not the Manager.
func TestANonOwnerIsGatedThroughTheManagersAuthorizer(t *testing.T) {
	att := &keyed{}
	var mu sync.Mutex
	var asked []isolation.Access
	allowBob := false
	az := func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, a)
		if a.Sideways && !(allowBob && a.Who.ID == "bob") {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "the fleet's policy says no"}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}},
		func(c *Config) { c.Authorizer = az })
	tm := f.enroll(att, "c-1", memberOpt{pool: "c"})
	alice := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	bob := serveManager(t, f, isolation.Identity{ID: "bob", Kind: isolation.SecureKey})

	spec := hostSpec(map[string]string{"project": "p"})
	spec.Reuse = isolation.ReuseOwner
	b, _, err := alice.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if code, _ := run(t, t.Context(), b, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("alice's own exec: %d", code)
	}
	mu.Lock()
	sawAcquire := slices.ContainsFunc(asked, func(a isolation.Access) bool { return a.Op == isolation.OpAcquire && a.Who.ID == "alice" })
	sawExec := slices.ContainsFunc(asked, func(a isolation.Access) bool { return a.Op == "exec.start" && a.Who.ID == "alice" && !a.Sideways })
	mu.Unlock()
	if !sawAcquire || !sawExec {
		t.Errorf("the Manager's Authorizer was not asked about alice's calls: %+v", asked)
	}
	// The member saw alice, not the manager's key.
	var who string
	for _, ev := range tm.hostEvents() {
		if ev.Kind == "box.acquire" {
			who = ev.Access.Who.ID
		}
	}
	if who != "alice" {
		t.Errorf("the member recorded the acquire as %q, not the original caller", who)
	}

	_, err = bob.Open(t.Context(), b.ID())
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "the fleet's policy says no") {
		t.Fatalf("bob's sideways open: %v (want the Manager's Authorizer's refusal)", err)
	}
	mu.Lock()
	allowBob = true
	mu.Unlock()
	bb, err := bob.Open(t.Context(), b.ID())
	if err != nil {
		t.Fatalf("bob's granted open: %v", err)
	}
	defer bb.Close()
	if code, _ := run(t, t.Context(), bb, isolation.ExecSpec{Argv: []string{"true"}}); code != 0 {
		t.Fatalf("bob's granted exec: %d", code)
	}
	if bs, _ := bob.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("bob lists alice's box: %+v", bs)
	}
}

// A member's preempt notice reaches every holder of its boxes as
// box.preempted with the deadline, and the member takes no new box.
func TestAPreemptReachesTheHolderWithItsDeadline(t *testing.T) {
	att := &keyed{}
	notice := make(chan time.Time)
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}}, nil)
	f.enroll(att, "c-1", memberOpt{pool: "c", preempt: func(ctx context.Context) (time.Time, error) {
		select {
		case dl := <-notice:
			return dl, nil
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		}
	}})
	spec := hostSpec(nil)
	spec.Reuse = isolation.ReuseOwner
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := make(chan isolation.Event, 4)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go b.Events(ctx, 0, func(ev isolation.Event) {
		if ev.Kind == "box.preempted" {
			got <- ev
		}
	})
	dl := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
	notice <- dl
	select {
	case ev := <-got:
		if !ev.Deadline.Equal(dl) || ev.Access == nil || ev.Access.Box != b.ID() {
			t.Errorf("box.preempted: %+v, want deadline %s", ev, dl)
		}
	case <-time.After(wait):
		t.Fatal("the holder was never told")
	}
	spec.Target = "member:c-1"
	if _, _, err := f.m.Acquire(t.Context(), spec); err == nil || !strings.Contains(err.Error(), "preempted") {
		t.Errorf("a preempted member took a box: %v", err)
	}
	ms, _ := f.m.Members(t.Context())
	if len(ms) != 1 || !ms[0].Preempted.Equal(dl) {
		t.Errorf("members: %+v", ms)
	}
}

// optsBox is a member's box as its host would answer AcquireResource at
// capacity, from the options that reached it: NoWait is *AtCapacityError
// at once, anything else waits for a slot that never comes (until ctx);
// the facts carry the TTL asked. What the fleet forwards is all it sees.
type optsBox struct {
	isolation.Box
	mu   sync.Mutex
	seen []isolation.ResourceAcquireOptions
}

func (b *optsBox) AcquireResource(ctx context.Context, name string, opts isolation.ResourceAcquireOptions) (isolation.ResourceFacts, error) {
	b.mu.Lock()
	b.seen = append(b.seen, opts)
	b.mu.Unlock()
	if opts.NoWait {
		return isolation.ResourceFacts{}, &isolation.AtCapacityError{Name: name, RetryAfter: 7 * time.Second}
	}
	if opts.TTL > 0 {
		return isolation.ResourceFacts{TTL: opts.TTL, Env: maps.Clone(opts.Params)}, nil
	}
	<-ctx.Done()
	return isolation.ResourceFacts{}, ctx.Err()
}

// TTL, NoWait and Params reach the member's box through the fleet, from a
// client in process and from one over a link to the Manager, and come
// back honored: NoWait is *AtCapacityError at once (not a wait), the TTL
// is in the facts. They are AcquireResource arguments; as ctx values
// they were lost at the first hop that built a fresh ctx, with no error.
// (That the member's LocalHost honors them over a link is
// TestATTLAskedOverTheLinkIsTheExpiryTheHostRecordsAndKeeps and
// TestNoWaitAskedOverTheLinkFailsAtOnceInsteadOfQueueing.)
func TestTTLAndNoWaitReachTheMemberThroughTheFleet(t *testing.T) {
	att := &keyed{}
	var mu sync.Mutex
	var boxes []*optsBox
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}}, nil)
	f.enroll(att, "a", memberOpt{pool: "c", wrap: func(b isolation.Box) isolation.Box {
		ob := &optsBox{Box: b}
		mu.Lock()
		boxes = append(boxes, ob)
		mu.Unlock()
		return ob
	}})
	spec := hostSpec(nil)
	spec.Reuse = isolation.ReuseOwner
	owner := isolation.Identity{ID: "unix:owner", Owner: true}
	direct, _, err := f.m.Acquire(isolation.WithIdentity(t.Context(), owner), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	rh := serveManager(t, f, owner)
	linked, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer linked.Close()
	for _, c := range []struct {
		name string
		b    isolation.Box
	}{{"in process", direct}, {"over a link", linked}} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, err := c.b.AcquireResource(ctx, "db", isolation.ResourceAcquireOptions{NoWait: true})
		var ac *isolation.AtCapacityError
		if !errors.As(err, &ac) || ac.RetryAfter != 7*time.Second || ctx.Err() != nil {
			t.Errorf("%s: NoWait: %v (ctx %v), want *AtCapacityError at once", c.name, err, ctx.Err())
		}
		fs, err := c.b.AcquireResource(ctx, "db", isolation.ResourceAcquireOptions{TTL: time.Hour, Params: map[string]string{"template": "t1"}})
		if err != nil || fs.TTL != time.Hour || fs.Env["template"] != "t1" {
			t.Errorf("%s: TTL: %+v %v, want the hour and the params at the member", c.name, fs, err)
		}
		cancel()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(boxes) != 2 {
		t.Fatalf("%d member boxes, want 2", len(boxes))
	}
}

// A member below a disk floor refuses an Acquire as at capacity
// (*AtCapacityError "disk:<path>"): placement moves on to the next member
// rather than failing, and the full member takes nothing until its hint.
func TestAMemberBelowADiskFloorIsSkippedNotFailed(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "bare", Provider: Static(nil), Attestor: att}}, nil)
	f.enroll(att, "a", memberOpt{pool: "bare", fake: isolation.KindLandlock, disk: isolation.DiskPolicy{MinFree: 1 << 62, Sweep: -1}})
	f.enroll(att, "b", memberOpt{pool: "bare", fake: isolation.KindLandlock})
	spec := isolation.Spec{Kind: isolation.KindLandlock, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Orphan: -1}
	b, _, err := f.m.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatalf("an Acquire with one member at a disk floor: %v", err)
	}
	defer b.Close()
	if !strings.HasPrefix(b.ID(), "b/") {
		t.Fatalf("placed on %s", b.ID())
	}
	spec.Target = "member:a"
	if _, _, err := f.m.Acquire(t.Context(), spec); err == nil || !strings.Contains(err.Error(), "below a disk floor") {
		t.Fatalf("a targeted Acquire on the full member: %v", err)
	}
	h, _ := f.m.Health(t.Context())
	if !slices.ContainsFunc(h.Disk, func(d isolation.DiskUsage) bool { return strings.HasPrefix(d.Path, "a:") }) {
		t.Errorf("the fleet's Health has no disk of member a: %+v", h.Disk)
	}
}
