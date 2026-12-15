package trustisolation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// loosen is a user layer allowing what the loose profile denies: two
// system calls and (as a deny, a pin) one it allows.
func loosen() isolation.ProfileLayer {
	l := isolation.ProfileLayer{Source: isolation.SourceUser, Name: "~/.config/dun/isolation.json"}
	l.Reason = "the build swaps and accounts"
	l.Override.Syscalls = isolation.SyscallSet{Allow: []string{"swapon", "acct"}}
	l.Add.Secrets = isolation.ProfileItems{}
	return l
}

func applied(t *testing.T, w *world, o Options) (*Integration, *isolation.LocalHostConfig) {
	t.Helper()
	if o.Pins == nil {
		o.Pins = w.pins()
	}
	in, err := New(w.t, o)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &isolation.LocalHostConfig{}
	if err := in.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	return in, cfg
}

// testInstance is the LocalHost instance the tests' boxes are on.
const testInstance = "inst-a"

func loosenAccess(box string, layers ...isolation.ProfileLayer) isolation.Access {
	return isolation.Access{Who: isolation.Identity{ID: "session-a"}, Op: isolation.OpSyscallsLoosen, Instance: testInstance, Box: box, Target: box, Owner: "session-a",
		Sideways: true, Profile: &isolation.ProfileUpdate{Layers: layers}}
}

// ask runs one loosening through the Authorizer and its Pending, as the
// host does, with the person's answer d.
func ask(t *testing.T, w *world, in *Integration, cfg *isolation.LocalHostConfig, ctx context.Context, a isolation.Access, d trust.Decision) (isolation.Decision, trust.Request) {
	t.Helper()
	dec, err := in.Authorize(ctx, a)
	if err != nil || dec.Verdict != isolation.Pending || dec.ID == "" {
		t.Fatalf("a loosening is not Pending on trust: %+v %v", dec, err)
	}
	r := w.decide(t, d)
	return cfg.Decisions.Await(ctx, dec.ID), r
}

func TestALoosenIsAskedOfTrustAndTheNarrowedApprovalIsExactlyTheGrantLayer(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{Ctx: trust.Context{Name: "agentkit host agent on hz"}})
	a := loosenAccess("box-1", loosen())
	asked, err := layersChanges(a.Profile.Layers)
	if err != nil {
		t.Fatal(err)
	}
	var allow trust.Change
	for _, c := range asked {
		if strings.Contains(c.Dimension, "syscalls.allow") {
			allow = c
		}
	}
	allow.Approved = "acct"
	dec, r := ask(t, w, in, cfg, t.Context(), a, trust.Decision{Verdict: trust.Approve, Narrowed: []trust.Change{allow,
		{Dimension: "ttl", Kind: trust.Duration, Ask: "1h0m0s", Approved: "10m"}}})
	if r.Kind != trust.KindGrant || r.Ctx.Box != testInstance+"/box-1" || r.Ctx.For != "session-a" || r.Ctx.Name != "agentkit host agent on hz" {
		t.Fatalf("the request: %+v", r)
	}
	if dec.Verdict != isolation.Allow || len(dec.Layers) != 1 {
		t.Fatalf("the decision: %+v", dec)
	}
	l := dec.Layers[0]
	g := l.Grant
	if l.Source != isolation.SourceGrant || g == nil || g.ID != r.ID || g.Scope != "box:"+testInstance+"/box-1" || g.Diff != l.DiffHash() || g.Proof == "" {
		t.Fatalf("the grant layer: %+v %+v", l, g)
	}
	if !slices.Equal(l.Override.Syscalls.Allow, []string{"acct"}) || l.Reason != "the build swaps and accounts" {
		t.Fatalf("the layer is not the narrowed approval: %+v", l.Override.Syscalls)
	}
	if d := time.Until(g.Expires); d <= 9*time.Minute || d > 10*time.Minute {
		t.Fatalf("expires in %s, want the narrowed 10m", d)
	}
	if err := in.VerifyGrant(*g, l); err != nil {
		t.Fatalf("its own grant does not verify: %v", err)
	}
}

func TestAWidenedNarrowingIsRefusedByTrustAndByThisPackage(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	a := loosenAccess("box-1", loosen())
	dec, err := in.Authorize(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	r := w.note(t)
	var allow trust.Change
	for _, c := range r.Diff {
		if strings.Contains(c.Dimension, "syscalls.allow") {
			allow = c
		}
	}
	allow.Approved = "acct,bpf"
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Approve, Narrowed: []trust.Change{allow}}); !errors.Is(err, trust.ErrWidening) {
		t.Fatalf("trust took a widening: %v", err)
	}
	if err := w.a.Decide(t.Context(), r.ID, trust.Decision{Verdict: trust.Deny}); err != nil {
		t.Fatal(err)
	}
	if d := cfg.Decisions.Await(t.Context(), dec.ID); d.Verdict != isolation.Deny {
		t.Fatalf("%+v", d)
	}

	// A trust that widens anyway (a delegated one with a bug, a lie) is
	// refused here: checkApproved, on what it signed.
	asked, _ := layersChanges(a.Profile.Layers)
	wide := slices.Clone(asked)
	for i := range wide {
		wide[i].Approved = wide[i].Ask
		if strings.Contains(wide[i].Dimension, "syscalls.allow") {
			wide[i].Approved = wide[i].Ask + ",bpf"
		}
	}
	if err := checkApproved(asked, wide); !errors.Is(err, trust.ErrWidening) {
		t.Fatalf("checkApproved took a widening: %v", err)
	}
	extra := append(slices.Clone(asked), trust.Change{Dimension: "L0.override.gpus.allow#0", Kind: trust.Subset, Ask: "gpu", Approved: "gpu"})
	for i := range extra {
		extra[i].Approved = extra[i].Ask
	}
	if err := checkApproved(asked, extra); err == nil {
		t.Fatal("checkApproved took a dimension that was not asked")
	}
	restated := slices.Clone(asked)
	for i := range restated {
		restated[i].Approved = restated[i].Ask
		if restated[i].Kind == trust.Exact {
			restated[i].Kind, restated[i].Ask, restated[i].Approved = trust.Subset, restated[i].Ask+",x", restated[i].Ask
		}
	}
	if err := checkApproved(asked, restated); !errors.Is(err, trust.ErrWidening) {
		t.Fatalf("checkApproved took an exact dimension restated as a subset: %v", err)
	}
}

// grantVia is the real trust's answer to q, approved by d's narrowing.
func grantVia(t *testing.T, w *world, q trust.GrantAsk, narrowed []trust.Change) (trust.Grant, error) {
	done := make(chan struct{})
	var g trust.Grant
	var err error
	go func() { g, err = w.t.Grant(context.Background(), q); close(done) }()
	r := w.note(t)
	if derr := w.a.Decide(context.Background(), r.ID, trust.Decision{Verdict: trust.Approve, Narrowed: narrowed}); derr != nil {
		t.Error(derr)
	}
	<-done
	return g, err
}

func TestADenialWithResubmitIsATypedErrorTheCallerRefinesFrom(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	a := loosenAccess("box-1", loosen())
	dec, first := ask(t, w, in, cfg, t.Context(), a, trust.Decision{Verdict: trust.Resubmit, Reason: "acct only, not swapon"})
	var gd *GrantDeniedError
	if dec.Verdict != isolation.Deny || !errors.As(dec.Err, &gd) || !gd.Resubmit || gd.Request != first.ID || gd.Reason != "acct only, not swapon" || !errors.Is(dec.Err, trust.ErrDenied) {
		t.Fatalf("the denial: %+v (%v)", dec, dec.Err)
	}
	// Refined, it names the request it refines.
	l := loosen()
	l.Override.Syscalls.Allow = []string{"acct"}
	dec, second := ask(t, w, in, cfg, isolation.Resubmitting(t.Context(), gd.Request), loosenAccess("box-1", l), trust.Decision{Verdict: trust.Approve})
	if second.ResubmitOf != first.ID || dec.Verdict != isolation.Allow {
		t.Fatalf("the resubmission: %+v, %+v", second, dec)
	}
	// A plain Deny is not a resubmit.
	dec, _ = ask(t, w, in, cfg, t.Context(), loosenAccess("box-2", l), trust.Decision{Verdict: trust.Deny, Reason: "no"})
	if !errors.As(dec.Err, &gd) || gd.Resubmit {
		t.Fatalf("a deny: %+v", dec)
	}
}

// approvedLayer is a grant layer for box, approved as asked.
func approvedLayer(t *testing.T, w *world, in *Integration, cfg *isolation.LocalHostConfig, box string) isolation.ProfileLayer {
	t.Helper()
	dec, _ := ask(t, w, in, cfg, t.Context(), loosenAccess(box, loosen()), trust.Decision{Verdict: trust.Approve})
	if len(dec.Layers) != 1 {
		t.Fatalf("%+v", dec)
	}
	return dec.Layers[0]
}

// honoured explains box's profile with l and reports whether l's swapon
// allow decides it. box is "<instance>/<id>"; with no instance named, it
// is judged with none (as a host that names none would).
func honoured(t *testing.T, in *Integration, box string, l isolation.ProfileLayer) (bool, string) {
	t.Helper()
	inst, id, ok := strings.Cut(box, "/")
	if !ok {
		inst, id = "", box
	}
	spec := isolation.Spec{Profile: &isolation.ProfileSpec{Name: isolation.ProfileLoose, Layers: []isolation.ProfileLayer{l}}}
	ex, err := isolation.ExplainProfile(spec, isolation.ProfileOptions{VerifyGrant: in.VerifyGrant, Instance: inst, Box: id}, isolation.ProfileAsk{Dimension: isolation.DimSyscalls, Item: "swapon"})
	if err != nil {
		t.Fatal(err)
	}
	why := ""
	for _, r := range ex.Records {
		if r.Source == string(isolation.SourceGrant) && r.Item == "swapon" {
			if r.Verdict == "allow" {
				return true, ""
			}
			why = r.Ignored
		}
	}
	return false, why
}

func TestABadGrantSignatureIsDropped(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, in, cfg, "box-1")
	if ok, why := honoured(t, in, testInstance+"/box-1", l); !ok {
		t.Fatalf("the approved layer is not honoured on its box: %s", why)
	}
	// One flipped bit of the signature.
	bad := l
	g := *l.Grant
	sig := []byte(g.Proof)
	if sig[len(sig)-2] == 'A' {
		sig[len(sig)-2] = 'B'
	} else {
		sig[len(sig)-2] = 'A'
	}
	g.Proof = string(sig)
	bad.Grant = &g
	if ok, why := honoured(t, in, testInstance+"/box-1", bad); ok || !strings.Contains(why, "signature") {
		t.Fatalf("a bad signature is honoured (%v): %s", ok, why)
	}
	// Another key's signature over the same body.
	w2 := newWorld(t)
	in2, cfg2 := applied(t, w2, Options{})
	other := approvedLayer(t, w2, in2, cfg2, "box-1")
	if ok, _ := honoured(t, in, testInstance+"/box-1", other); ok {
		t.Fatal("a grant signed by another trust key is honoured")
	}
	// A proof stripped.
	g = *l.Grant
	g.Proof = ""
	bad.Grant = &g
	if ok, _ := honoured(t, in, testInstance+"/box-1", bad); ok {
		t.Fatal("a grant with no proof is honoured")
	}
	// A layer widened after approval, its Diff recomputed to match.
	wide := l
	wide.Override.Syscalls.Allow = []string{"acct", "swapon", "reboot"}
	g = *l.Grant
	g.Diff = wide.DiffHash()
	wide.Grant = &g
	if ok, why := honoured(t, in, testInstance+"/box-1", wide); ok || !strings.Contains(why, "not what grant") {
		t.Fatalf("a widened layer is honoured (%v): %s", ok, why)
	}
}

func TestAGrantIsScopedToItsBox(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, in, cfg, "box-1")
	if ok, _ := honoured(t, in, testInstance+"/box-2", l); ok {
		t.Fatal("box-1's grant is honoured on box-2")
	}
	// Rescoped by hand: the signature binds box-1.
	g := *l.Grant
	g.Scope = "box:" + testInstance + "/box-2"
	moved := l
	moved.Grant = &g
	if ok, why := honoured(t, in, testInstance+"/box-2", moved); ok || !strings.Contains(why, testInstance+"/box-1") {
		t.Fatalf("a rescoped grant is honoured (%v): %s", ok, why)
	}
	// And the expiry is the signed one.
	g = *l.Grant
	g.Expires = g.Expires.Add(24 * time.Hour)
	longer := l
	longer.Grant = &g
	if ok, _ := honoured(t, in, testInstance+"/box-1", longer); ok {
		t.Fatal("a grant whose expiry was moved is honoured")
	}
	// The host's own answer for another box is refused at the ask: trust
	// signed box-1, the call is box-2's.
	f := &fakeTrust{grants: func(q trust.GrantAsk) (trust.Grant, error) {
		q.Ctx.Box = testInstance + "/box-1"
		return grantVia(t, w, q, nil)
	}}
	in3, err := New(f, Options{Pins: w.pins()})
	if err != nil {
		t.Fatal(err)
	}
	cfg3 := &isolation.LocalHostConfig{}
	_ = in3.Apply(cfg3)
	dec, err := in3.Authorize(t.Context(), loosenAccess("box-2", loosen()))
	if err != nil {
		t.Fatal(err)
	}
	if d := cfg3.Decisions.Await(t.Context(), dec.ID); d.Verdict != isolation.Deny || !strings.Contains(d.Reason, "for box "+testInstance+"/box-1") {
		t.Fatalf("a grant signed for box-1 answers box-2: %+v", d)
	}
}

func TestTheDiffRoundTripsAndLongListsChunk(t *testing.T) {
	var names []string
	for _, n := range []string{"acct", "swapon", "swapoff", "reboot", "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
		"iopl", "ioperm", "settimeofday", "clock_settime", "quotactl", "lookup_dcookie", "mount", "umount2", "pivot_root", "move_mount",
		"open_tree", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr", "create_module", "get_kernel_syms", "query_module"} {
		names = append(names, n)
	}
	l := isolation.ProfileLayer{Source: isolation.SourceUser}
	l.Reason = strings.Repeat("a long reason, ", 40)
	l.Override.Syscalls = isolation.SyscallSet{Allow: names, Deny: []string{"bpf"}, Errno: 1}
	l.Add.Secrets = isolation.ProfileItems{Deny: []string{"env"}}
	cs, err := layersChanges([]isolation.ProfileLayer{l})
	if err != nil {
		t.Fatal(err)
	}
	chunks := 0
	for i := range cs {
		if len(cs[i].Dimension)+len(cs[i].Ask) > trust.MaxRef {
			t.Fatalf("change %s is %d bytes", cs[i].Dimension, len(cs[i].Dimension)+len(cs[i].Ask))
		}
		if strings.HasPrefix(cs[i].Dimension, "L0.override.syscalls.allow#") {
			chunks++
		}
		cs[i].Approved = cs[i].Ask
	}
	if chunks < 2 {
		t.Fatalf("a long allow list is %d chunk(s)", chunks)
	}
	by, err := approvedLayers(cs)
	if err != nil {
		t.Fatal(err)
	}
	got := by[0]
	l.Source = isolation.SourceGrant
	if got.DiffHash() != l.DiffHash() {
		t.Fatalf("the round trip changed the layer:\n%+v\n%+v", got.Layer, l.Layer)
	}
	// An unknown dimension is refused, not dropped.
	cs = append(cs, trust.Change{Dimension: "L0.override.network.allow#0", Kind: trust.Subset, Ask: "full", Approved: "full"})
	if _, err := approvedLayers(cs); err != nil {
		t.Fatalf("network is a dimension: %v", err)
	}
	cs = append(cs, trust.Change{Dimension: "L0.override.net.domains#0", Kind: trust.Subset, Ask: "x", Approved: "x"})
	if _, err := approvedLayers(cs); err == nil {
		t.Fatal("an unknown dimension is taken")
	}
}

// A grant for box-1 of one host instance is not honoured on another
// instance's box-1: box ids restart at box-1 in every LocalHost (another
// host on the same trust key, or this one restarted), so the scope and the
// signed box name the instance.
func TestAGrantForBox1IsNotHonouredOnAnotherInstancesBox1(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	l := approvedLayer(t, w, in, cfg, "box-1")
	if ok, why := honoured(t, in, testInstance+"/box-1", l); !ok {
		t.Fatalf("not honoured on its own box: %s", why)
	}
	if ok, _ := honoured(t, in, "inst-b/box-1", l); ok {
		t.Fatal("inst-a's box-1 grant is honoured on inst-b's box-1")
	}
	if ok, _ := honoured(t, in, "box-1", l); ok {
		t.Fatal("a grant is honoured where no instance is named")
	}
	// The signed body names the instance's box and the host that asked.
	body, _, err := trust.ParseProfileGrant(w.pins(), l.Grant.Proof)
	if err != nil {
		t.Fatal(err)
	}
	if body.Box != testInstance+"/box-1" || body.Host == "" {
		t.Fatalf("the signed body: box %q host %q", body.Box, body.Host)
	}
	// An Access with no instance is not asked at all.
	a := loosenAccess("box-1", loosen())
	a.Instance = ""
	if dec, err := in.Authorize(t.Context(), a); err != nil || dec.Verdict != isolation.Deny {
		t.Fatalf("a loosening with no instance: %+v %v", dec, err)
	}
}

// A new instance's box-3 asking trust:// while an old instance's box-3 has
// the same ask waiting is two requests, never one merged approval.
func TestANewInstancesAskDoesNotMergeWithAnOldSameNamedBoxs(t *testing.T) {
	w := newWorld(t)
	in, err := New(w.t, Options{Pins: w.pins()})
	if err != nil {
		t.Fatal(err)
	}
	r := in.Resolver(nil)
	out := make(chan error, 2)
	for _, box := range []string{"old/box-3", "new/box-3"} {
		ctx := isolation.WithBoxID(t.Context(), box)
		go func() { _, err := r.Resolve(ctx, "trust://GITHUB/token"); out <- err }()
	}
	a, b := w.note(t), w.note(t)
	if a.ID == b.ID || a.Ctx.Box == b.Ctx.Box {
		t.Fatalf("two boxes' asks are one request: %s %q / %s %q", a.ID, a.Ctx.Box, b.ID, b.Ctx.Box)
	}
	for _, q := range []trust.Request{a, b} {
		if err := w.a.Decide(t.Context(), q.ID, trust.Decision{Verdict: trust.Approve}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := <-out; err != nil {
			t.Fatal(err)
		}
	}
	// An ask that names no box is refused, not asked as the host's.
	if _, err := r.Resolve(t.Context(), "trust://GITHUB/token"); err == nil {
		t.Fatal("an ask naming no box was asked")
	}
}

// A resubmission's id is the caller's claim, and trust checks only that
// the request is the host's: every box's asks are. Naming another box's
// (or another caller's) denial is refused before trust is asked, so one
// caller cannot thread its ask into another's refinement chain.
func TestAResubmissionNamingAnotherBoxsOrCallersDenialIsRefused(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	dec, first := ask(t, w, in, cfg, t.Context(), loosenAccess("box-1", loosen()), trust.Decision{Verdict: trust.Resubmit, Reason: "acct only"})
	if dec.Verdict != isolation.Deny {
		t.Fatalf("%+v", dec)
	}
	other := loosenAccess("box-1", loosen())
	other.Who = isolation.Identity{ID: "session-b"}
	for name, a := range map[string]isolation.Access{"another box": loosenAccess("box-2", loosen()), "another caller": other} {
		// Bounded: had trust been asked, nobody answers it.
		ctx, cancel := context.WithTimeout(isolation.Resubmitting(t.Context(), first.ID), 10*time.Second)
		defer cancel()
		d, err := in.Authorize(ctx, a)
		if err != nil || d.Verdict != isolation.Pending {
			t.Fatalf("%s: %+v %v", name, d, err)
		}
		got := cfg.Decisions.Await(ctx, d.ID)
		if got.Verdict != isolation.Deny || !strings.Contains(got.Reason, "not a denial for refining") {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	select {
	case r := <-w.notes:
		t.Fatalf("trust was asked: %+v", r)
	default:
	}
}
