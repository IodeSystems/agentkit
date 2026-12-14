package isolation

// SetLimits by direction (limits.go): a raise is its own op with the
// direction on TargetLabels, never past the host's ceiling, and never
// breaking a memory medium's headroom.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const mib = int64(1) << 20

// dirBox is alice's box acquired with MemoryMax 1 GiB and Pids 100, whose
// labels try to pre-answer the direction.
type dirBox struct {
	limitBox
}

func (b *dirBox) Info(context.Context) (BoxInfo, error) {
	return BoxInfo{ID: "box-a", Owner: "alice", Spec: Spec{
		Labels: map[string]string{"project": "p", "limits.memory_max": "lower", "limits.pids.to": "1"},
		Limits: Limits{MemoryMax: 1024 * mib, Pids: 100}}}, nil
}

type dirHost struct {
	Host
	b *dirBox
}

func (h dirHost) Open(context.Context, string) (Box, error) { return h.b, nil }

// azHost is a dirHost whose Authorizer records every Access and allows
// every op but OpRaiseLimits: a grant to resize that is not a grant to
// loosen.
type azHost struct {
	dirHost
	mu   sync.Mutex
	seen []Access
}

func (h *azHost) Authorizer() Authorizer {
	return func(_ context.Context, a Access) (Decision, error) {
		h.mu.Lock()
		h.seen = append(h.seen, a)
		h.mu.Unlock()
		if a.Op == OpRaiseLimits && a.Sideways {
			return Decision{Verdict: Deny, Reason: "no raise grant"}, nil
		}
		return Decision{Verdict: Allow}, nil
	}
}

func (h *azHost) last(op string) (Access, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.seen) - 1; i >= 0; i-- {
		if h.seen[i].Op == op {
			return h.seen[i], true
		}
	}
	return Access{}, false
}

// A raise was asked as OpSetLimits with only the new values in Target: an
// Authorizer that let a session shrink a box let it lift it too, and could
// tell the two apart only by keeping every box's limits itself. A raise is
// OpRaiseLimits now, with the direction, from and to per field, the box's
// own "limits." labels unable to pre-answer it; a non-owner without a
// raise grant is refused and the box is untouched.
func TestARaiseIsAskedAsItsOwnOpWithTheDirectionAndDeniedToANonOwner(t *testing.T) {
	h := &azHost{dirHost: dirHost{b: &dirBox{}}}
	ob, err := servedOver(t, h, otherLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.SetLimits(t.Context(), Limits{MemoryMax: 4096 * mib}); !errors.Is(err, ErrDenied) {
		t.Fatalf("a non-owner's raise: %v, want ErrDenied", err)
	}
	a, ok := h.last(OpRaiseLimits)
	if !ok {
		t.Fatalf("the raise was not asked as %s: %+v", OpRaiseLimits, h.seen)
	}
	want := map[string]string{"project": "p", "limits.memory_max": "raise",
		"limits.memory_max.from": strconv.FormatInt(1024*mib, 10), "limits.memory_max.to": strconv.FormatInt(4096*mib, 10)}
	if len(a.TargetLabels) != len(want) {
		t.Errorf("labels %v, want %v", a.TargetLabels, want)
	}
	for k, v := range want {
		if a.TargetLabels[k] != v {
			t.Errorf("label %s = %q, want %q (all: %v)", k, a.TargetLabels[k], v, a.TargetLabels)
		}
	}
	if !a.Sideways {
		t.Error("a non-owner's raise was not Sideways")
	}
	h.b.mu.Lock()
	n := len(h.b.got)
	h.b.mu.Unlock()
	if n != 0 {
		t.Errorf("the refused raise reached the box: %d", n)
	}
	// The owner's raise passes.
	own, err := servedOver(t, h, ownerLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := own.SetLimits(t.Context(), Limits{MemoryMax: 4096 * mib}); err != nil {
		t.Errorf("the owner's raise: %v", err)
	}
}

// A lowering stays OpSetLimits ("lower" labels), so a resize grant still
// lets a session tighten another's box.
func TestALoweringIsOpSetLimits(t *testing.T) {
	h := &azHost{dirHost: dirHost{b: &dirBox{}}}
	ob, err := servedOver(t, h, otherLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	// Pids from 100 down, and a CPU weight below the kernel's 100.
	if err := ob.SetLimits(t.Context(), Limits{Pids: 50, CPUWeight: 50}); err != nil {
		t.Fatalf("a granted lowering: %v", err)
	}
	if _, ok := h.last(OpRaiseLimits); ok {
		t.Fatal("a lowering was asked as a raise")
	}
	a, ok := h.last(OpSetLimits)
	if !ok {
		t.Fatal("the lowering was not asked as OpSetLimits")
	}
	for k, v := range map[string]string{"limits.pids": "lower", "limits.pids.from": "100", "limits.pids.to": "50",
		"limits.cpu_weight": "lower", "limits.cpu_weight.from": "100", "limits.cpu_weight.to": "50"} {
		if a.TargetLabels[k] != v {
			t.Errorf("label %s = %q, want %q (all: %v)", k, a.TargetLabels[k], v, a.TargetLabels)
		}
	}
	if _, ok := a.TargetLabels["limits.memory_max"]; ok {
		t.Errorf("an unchanged field (or the box's own label) is labeled: %v", a.TargetLabels)
	}
}

// A request that lowers one field and raises another was decided by the
// field the Authorizer happened to look at; it is a raise.
func TestAMixedLimitsRequestIsDecidedAsARaise(t *testing.T) {
	h := &azHost{dirHost: dirHost{b: &dirBox{}}}
	ob, err := servedOver(t, h, otherLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.SetLimits(t.Context(), Limits{MemoryMax: 512 * mib, Pids: 1000}); !errors.Is(err, ErrDenied) {
		t.Fatalf("a mixed request by a non-owner: %v, want ErrDenied", err)
	}
	a, ok := h.last(OpRaiseLimits)
	if !ok {
		t.Fatal("a mixed request was not asked as a raise")
	}
	if a.TargetLabels["limits.memory_max"] != "lower" || a.TargetLabels["limits.pids"] != "raise" {
		t.Errorf("labels %v: want memory_max lower, pids raise", a.TargetLabels)
	}
}

// ---- on a LocalHost (the fake driver) ----

// limitsDriver is a test-proc box whose SetLimits records what reached it.
type limitsDriver struct {
	procDriver
	smu *sync.Mutex
	set *[]Limits
}

func (d limitsDriver) Start(ctx context.Context, spec Spec, agent string) (*Started, error) {
	st, err := d.procDriver.Start(ctx, spec, agent)
	if err != nil {
		return nil, err
	}
	st.SetLimits = func(l Limits) error {
		d.smu.Lock()
		*d.set = append(*d.set, l)
		d.smu.Unlock()
		return nil
	}
	return st, nil
}

func (d limitsDriver) applied() []Limits {
	d.smu.Lock()
	defer d.smu.Unlock()
	return append([]Limits(nil), *d.set...)
}

func registerLimits(t *testing.T) limitsDriver {
	t.Helper()
	k := Kind("test-proc-limits")
	d := limitsDriver{procDriver: procDriver{kind: k, starts: &atomic.Int32{}, mu: &sync.Mutex{}, last: &Spec{}, scratches: &[]string{}},
		smu: &sync.Mutex{}, set: &[]Limits{}}
	Register(d)
	clearProbes()
	t.Cleanup(func() {
		driversMu.Lock()
		delete(drivers, k)
		driversMu.Unlock()
		clearProbes()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, s := range *d.scratches {
			_ = os.RemoveAll(s)
		}
	})
	return d
}

func limitsHost(t *testing.T, pol HostPolicy) (*LocalHost, *hostEvents) {
	t.Helper()
	evs := newHostEvents()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

// The host's ceiling was not a ceiling: SetLimits wrote whatever was
// asked, so the owner (or anyone granted a resize) lifted a box past the
// limit the host's person configured. A value above MaxLimits is refused
// for the owner too, and never reaches the driver; an Acquire above it, or
// leaving a ceilinged field unlimited, is refused.
func TestARaiseAboveTheHostCeilingIsRefusedEvenForTheOwner(t *testing.T) {
	d := registerLimits(t)
	h, _ := limitsHost(t, HostPolicy{MaxLimits: Limits{MemoryMax: 2048 * mib}})
	ctx := WithIdentity(t.Context(), Identity{ID: "unix:1000", Owner: true})
	for name, l := range map[string]Limits{"above": {MemoryMax: 4096 * mib}, "unlimited": {Pids: 10}} {
		if _, _, err := h.Acquire(ctx, Spec{Kind: d.kind, Limits: l}); !isMaxLimits(err) {
			t.Errorf("Acquire %s the ceiling: %v, want HostPolicy.MaxLimits", name, err)
		}
	}
	b, _, err := h.Acquire(ctx, Spec{Kind: d.kind, Limits: Limits{MemoryMax: 1024 * mib}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.SetLimits(ctx, Limits{MemoryMax: 4096 * mib}); !isMaxLimits(err) {
		t.Fatalf("the owner's raise above the ceiling: %v, want HostPolicy.MaxLimits", err)
	}
	// Over the wire, as the owner's link: the same.
	rb, err := servedOver(t, h, ownerLink, ServeHostConfig{}).Open(ctx, b.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := rb.SetLimits(t.Context(), Limits{MemoryMax: 3072 * mib}); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "MaxLimits") {
		t.Fatalf("the owner link's raise above the ceiling: %v", err)
	}
	if got := d.applied(); len(got) != 0 {
		t.Fatalf("a refused raise reached the driver: %+v", got)
	}
	if err := b.SetLimits(ctx, Limits{MemoryMax: 2048 * mib}); err != nil {
		t.Fatalf("a raise to the ceiling: %v", err)
	}
	if info, _ := b.Info(ctx); info.Limits.MemoryMax != 2048*mib || info.Spec.Limits.MemoryMax != 1024*mib {
		t.Errorf("Info: Limits %+v, Spec.Limits %+v: want the current and the acquired", info.Limits, info.Spec.Limits)
	}
}

func isMaxLimits(err error) bool {
	var pe *HostPolicyError
	return errors.As(err, &pe) && pe.Rule == "MaxLimits" && errors.Is(err, ErrDenied)
}

// Lowering MemoryMax under a memory tmpfs's size plus headroom turned the
// promised ENOSPC (design §16, limits.cgroup's Basis) into the OOM killer,
// silently. It is refused, naming the tmpfs and the sizes; a lowering that
// keeps the headroom passes.
func TestAMemoryMaxLoweringThatBreaksAMemoryMediumsHeadroomIsRefused(t *testing.T) {
	d := registerLimits(t)
	h, _ := limitsHost(t, HostPolicy{})
	b, _, err := h.Acquire(t.Context(), Spec{Kind: d.kind, Limits: Limits{MemoryMax: 2048 * mib}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// The test kind has no tmpfs of its own: stand in a 900 MiB memory dir,
	// as a bwrap memory scratch's is (the bwrap test below runs the real one).
	lb := h.box(b.ID())
	lb.mu.Lock()
	lb.mem = BoxMemory{Dir: "/tmp", Size: 900 * mib}
	lb.mu.Unlock()
	err = b.SetLimits(t.Context(), Limits{MemoryMax: 1024 * mib})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "/tmp") || !strings.Contains(err.Error(), "900.0 MiB") {
		t.Fatalf("a lowering under the headroom: %v, want ErrDenied naming /tmp and 900.0 MiB", err)
	}
	if got := d.applied(); len(got) != 0 {
		t.Fatalf("the refused lowering reached the driver: %+v", got)
	}
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 1536 * mib}); err != nil {
		t.Fatalf("a lowering that keeps the headroom: %v", err)
	}
}

// A SetLimits was not in the host's record at all; each one is now a
// box.setlimits event with its op and each field's from and to, a refused
// one with Denied.
func TestEachSetLimitsIsAHostEventWithFromAndToPerField(t *testing.T) {
	d := registerLimits(t)
	h, evs := limitsHost(t, HostPolicy{MaxLimits: Limits{Pids: 500}})
	b, _, err := h.Acquire(t.Context(), Spec{Kind: d.kind, Limits: Limits{MemoryMax: 1024 * mib, Pids: 100}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 768 * mib, Pids: 200}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetLimits(t.Context(), Limits{Pids: 900}); err == nil {
		t.Fatal("a raise over the ceiling passed")
	}
	evs.mu.Lock()
	var got []Event
	for _, ev := range evs.evs {
		if ev.Kind == "box.setlimits" {
			got = append(got, ev)
		}
	}
	evs.mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("%d box.setlimits events, want 2: %+v", len(got), got)
	}
	ok, refused := got[0], got[1]
	if ok.Denied != "" || ok.Access.Op != OpRaiseLimits || ok.Access.Box != b.ID() {
		t.Errorf("the first: %+v %+v", ok, ok.Access)
	}
	for k, v := range map[string]string{"limits.memory_max": "lower", "limits.memory_max.from": strconv.FormatInt(1024*mib, 10),
		"limits.memory_max.to": strconv.FormatInt(768*mib, 10), "limits.pids": "raise", "limits.pids.from": "100", "limits.pids.to": "200"} {
		if ok.Access.TargetLabels[k] != v {
			t.Errorf("label %s = %q, want %q", k, ok.Access.TargetLabels[k], v)
		}
	}
	if refused.Denied == "" || refused.Access.TargetLabels["limits.pids.from"] != "200" || refused.Access.TargetLabels["limits.pids.to"] != "900" {
		t.Errorf("the refused one: denied %q, labels %v", refused.Denied, refused.Access.TargetLabels)
	}
}

// Two calls decided against the same limits could both pass as lowerings
// and the second land as a raise over the first: a SetLimits decided
// against limits the box no longer has is refused.
func TestASetLimitsDecidedAgainstStaleLimitsIsRefused(t *testing.T) {
	d := registerLimits(t)
	h, _ := limitsHost(t, HostPolicy{})
	b, _, err := h.Acquire(t.Context(), Spec{Kind: d.kind, Limits: Limits{MemoryMax: 2048 * mib}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 1024 * mib}); err != nil {
		t.Fatal(err)
	}
	stale := withLimitsDecided(t.Context(), Limits{MemoryMax: 2048 * mib})
	if err := b.SetLimits(stale, Limits{MemoryMax: 1536 * mib}); !errors.Is(err, ErrBusy) {
		t.Fatalf("decided against stale limits: %v, want ErrBusy", err)
	}
}

// On real bwrap with a cgroup: a memory scratch of 900 MiB under MemoryMax
// 2 GiB; lowering to 1 GiB is refused and memory.max is untouched, 1.5 GiB
// is written; a raise above the host's ceiling is refused.
func TestOnBwrapAHeadroomBreakingLoweringLeavesTheCgroupAlone(t *testing.T) {
	parent := cgroupParent(t)
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: parent, Policy: HostPolicy{MaxLimits: Limits{MemoryMax: 2048 * mib}}})
	b, _, err := h.Acquire(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"},
		ScratchMedium: MediumMemory, ScratchMax: 900 * mib, Limits: Limits{MemoryMax: 2048 * mib}})
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	defer b.Close()
	var cg string
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if e.IsDir() {
			cg = filepath.Join(parent, e.Name())
		}
	}
	memMax := func() string { return strings.TrimSpace(string(must(os.ReadFile(filepath.Join(cg, "memory.max"))))) }
	if got := memMax(); got != strconv.FormatInt(2048*mib, 10) {
		t.Fatalf("memory.max at start = %s", got)
	}
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 1024 * mib}); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "/tmp") {
		t.Fatalf("a headroom-breaking lowering: %v", err)
	}
	if got := memMax(); got != strconv.FormatInt(2048*mib, 10) {
		t.Errorf("a refused lowering wrote memory.max = %s", got)
	}
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 4096 * mib}); !isMaxLimits(err) {
		t.Errorf("a raise above the ceiling: %v", err)
	}
	if err := b.SetLimits(t.Context(), Limits{MemoryMax: 1536 * mib}); err != nil {
		t.Fatal(err)
	}
	if got := memMax(); got != strconv.FormatInt(1536*mib, 10) {
		t.Errorf("memory.max = %s, want 1.5 GiB", got)
	}
}

// A handover's successor took the box's limits from its Spec: after a
// lowering, the next change's direction was decided from limits the box
// no longer had (a raise back up passed as a lowering). The handover
// record carries the current ones.
func TestAHandoverCarriesTheBoxsCurrentLimits(t *testing.T) {
	h, _ := plainHost(t)
	b, _, err := h.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	// A round trip first: the box's start-up calls are done, so the link
	// is quiet for the handover (as the thawed-handover test's job does).
	if code, _ := runSh(t, b, "true"); code != 0 {
		t.Fatalf("exec in the box: %d", code)
	}
	// A host box has no cgroup to lower: stand in a lowering's record.
	lb := h.box(b.ID())
	lb.mu.Lock()
	lb.limits = &Limits{MemoryMax: 512 * mib}
	lb.mu.Unlock()
	b.Close() // a handover takes no box with an in-process handle; it lives on its orphan timer
	if err := h.BeginHandover(t.Context()); err != nil {
		t.Fatal(err)
	}
	ho, err := h.Handover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Thaw(ho)
	enc, err := json.Marshal(ho)
	if err != nil {
		t.Fatal(err)
	}
	var back Handover
	if err := json.Unmarshal(enc, &back); err != nil || len(back.Boxes) != 1 {
		t.Fatalf("a handover's JSON: %v", err)
	}
	if l := back.Boxes[0].Limits; l == nil || l.MemoryMax != 512*mib {
		t.Fatalf("the box's limits across the handover: %+v, want MemoryMax 512 MiB", l)
	}
}
