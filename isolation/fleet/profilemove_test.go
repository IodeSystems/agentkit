package fleet

// host.profile and host.move through a Manager (profilemove.go): forwarded
// to the box's member, judged there, the loosenings asked of the fleet's
// Authorizer (relayed), and refused at the fleet for a caller it does not
// let near the box.

import (
	"archive/tar"
	"bytes"
	"context"
	crand "crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// accessLog records the Accesses an Authorizer or a Ceiling is asked.
type accessLog struct {
	mu  sync.Mutex
	all []isolation.Access
}

func (l *accessLog) add(a isolation.Access) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, a)
}

func (l *accessLog) of(op string) []isolation.Access {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []isolation.Access
	for _, a := range l.all {
		if a.Op == op {
			out = append(out, a)
		}
	}
	return out
}

func profLayer(reason string, override, add isolation.ProfileSet) isolation.ProfileLayer {
	return isolation.ProfileLayer{Source: isolation.SourceUser, Layer: isolation.Layer[isolation.ProfileSet]{Reason: reason, Override: override, Add: add}}
}

// A profile update through the Manager reaches the box's member and is
// judged there: its direction is the member host's (box.profile asked with
// it), a loosening's owner op is asked of the FLEET's Authorizer as the
// caller (relayed: before, the member's ManagerDecides allowed it and the
// fleet was never asked), a refusal by the profile comes back typed, and
// the member's Ceiling is asked too.
func TestAProfileUpdateThroughTheManagerIsJudgedAtTheMemberAndItsLooseningAskedOfTheFleet(t *testing.T) {
	var fleetLog, ceilLog accessLog
	var mu sync.Mutex
	allowLoosen := false
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
			fleetLog.add(a)
			mu.Lock()
			ok := allowLoosen
			mu.Unlock()
			if a.Op == isolation.OpSyscallsLoosen && !ok {
				return isolation.Decision{Verdict: isolation.Deny, Reason: "not this loosening"}, nil
			}
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s", ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	ctx := as(t.Context(), "alice")
	spec := bwrapSpec()
	spec.Profile = &isolation.ProfileSpec{Name: isolation.ProfileBalanced}
	spec.Limits = isolation.Limits{MemoryMax: 1 << 30, Pids: 256, CPUWeight: 100} // no MemoryHigh
	spec.CgroupParent = cgroupParent(t)
	b, _, err := f.m.Acquire(ctx, spec)
	if err != nil {
		var pe *PlacementError
		if errors.As(err, &pe) || errors.Is(err, isolation.ErrUnavailable) {
			t.Skipf("no profiled bwrap box (seccomp) here: %v", err)
		}
		t.Fatal(err)
	}
	defer b.Close()

	// A tightening: asked box.profile with the member's direction labels,
	// as alice, on the Manager's box id.
	tight := profLayer("", isolation.ProfileSet{}, isolation.ProfileSet{Secrets: isolation.ProfileItems{Deny: []string{"env"}}})
	if err := f.m.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{tight}}); err != nil {
		t.Fatalf("a tightening through the Manager: %v", err)
	}
	asked := fleetLog.of("box.profile")
	if len(asked) != 1 || asked[0].Who.ID != "alice" || asked[0].Box != b.ID() || asked[0].TargetLabels["profile.secrets"] != "tighten" {
		t.Fatalf("the fleet's box.profile asks: %+v", asked)
	}
	if len(ceilLog.of("host.profile")) != 1 {
		t.Errorf("the member's Ceiling was not asked host.profile: %+v", ceilLog.all)
	}

	// A loosening: its owner op is the fleet's, Sideways, with the update.
	loose := profLayer("bpftrace", isolation.ProfileSet{Syscalls: isolation.SyscallSet{Allow: []string{"bpf"}}}, isolation.ProfileSet{})
	err = f.m.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loose}})
	if !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "not this loosening") {
		t.Fatalf("a loosening the fleet refuses: %v", err)
	}
	ls := fleetLog.of(isolation.OpSyscallsLoosen)
	if len(ls) != 1 || !ls[0].Sideways || ls[0].Who.ID != "alice" || ls[0].Box != b.ID() || ls[0].Profile == nil ||
		ls[0].TargetLabels["profile.syscalls.bpf"] != "loosen" || ls[0].Instance != f.m.Instance() {
		t.Fatalf("the loosening's ask of the fleet: %+v", ls)
	}
	if n := len(ceilLog.of(isolation.OpSyscallsLoosen)); n != 1 {
		t.Errorf("the member's Ceiling was asked the loosening %d times", n)
	}
	info, err := b.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Spec.Profile.Layers) != 1 {
		t.Fatalf("the refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}
	mu.Lock()
	allowLoosen = true
	mu.Unlock()
	if err := f.m.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loose}}); err != nil {
		t.Fatalf("a loosening the fleet allows: %v", err)
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 2 {
		t.Fatalf("the allowed loosening is not on the record: %+v", info.Spec.Profile.Layers)
	}

	// The profile's own refusal crosses typed: the box has no
	// memory_high, and the update requires one.
	req := profLayer("", isolation.ProfileSet{}, isolation.ProfileSet{Limits: isolation.ProfileItems{Deny: []string{"memory_high"}}})
	err = f.m.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{req}})
	var pr *isolation.ProfileRefusedError
	if !errors.As(err, &pr) || !errors.Is(err, isolation.ErrDenied) || len(pr.Records) == 0 {
		t.Fatalf("a profile refusal through the Manager: %v", err)
	}
	// And over a link to the Manager (host.profile served by ServeHost),
	// as from any host peer.
	rh := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	err = rh.UpdateProfile(t.Context(), b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{req}})
	pr = nil
	if !errors.As(err, &pr) || len(pr.Records) == 0 {
		t.Fatalf("a profile refusal over a link to the Manager: %v", err)
	}
}

// A member host's minimum profile (HostPolicy.MinimumProfiles) binds a
// forwarded update there: the fleet's Authorizer allows every loosening,
// and the member still refuses one below its floor, typed, before the
// fleet's approver is asked it. The floor is the member's, not the
// fleet's to grant past.
func TestAForwardedProfileUpdateNeverTakesABoxBelowTheMembersMinimum(t *testing.T) {
	var fleetLog accessLog
	f, att := staticFixture(t, func(c *Config) {
		c.Authorizer = func(_ context.Context, a isolation.Access) (isolation.Decision, error) {
			fleetLog.add(a)
			return isolation.Decision{Verdict: isolation.Allow}, nil
		}
	})
	f.enroll(att, "s-1", memberOpt{pool: "s", policy: isolation.HostPolicy{MinimumProfiles: []string{isolation.ProfileBalanced}}})
	ctx := as(t.Context(), "alice")
	spec := bwrapSpec()
	spec.Profile = &isolation.ProfileSpec{Name: isolation.ProfileBalanced}
	spec.Limits = isolation.Limits{MemoryMax: 1 << 30, Pids: 256, CPUWeight: 100}
	spec.CgroupParent = cgroupParent(t)
	b, _, err := f.m.Acquire(ctx, spec)
	if err != nil {
		var pe *PlacementError
		if errors.As(err, &pe) || errors.Is(err, isolation.ErrUnavailable) {
			t.Skipf("no profiled bwrap box (seccomp) here: %v", err)
		}
		t.Fatal(err)
	}
	defer b.Close()

	loose := profLayer("bpftrace", isolation.ProfileSet{Syscalls: isolation.SyscallSet{Allow: []string{"bpf"}}}, isolation.ProfileSet{})
	err = f.m.UpdateProfile(ctx, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{loose}})
	var fe *isolation.ProfileFloorError
	if !errors.As(err, &fe) || !errors.Is(err, isolation.ErrDenied) || !slices.Contains(fe.LoosenedDimensions(), isolation.DimSyscalls) ||
		len(fe.Minimums()) != 1 || fe.Minimums()[0].Name != isolation.ProfileBalanced {
		t.Fatalf("a forwarded loosening below the member's minimum: %v", err)
	}
	if n := len(fleetLog.of(isolation.OpSyscallsLoosen)); n != 0 {
		t.Errorf("the fleet's approver was asked a loosening the floor refuses (%d asks)", n)
	}
	if info, _ := b.Info(t.Context()); len(info.Spec.Profile.Layers) != 0 {
		t.Errorf("the refused loosening reached the record: %+v", info.Spec.Profile.Layers)
	}
	// An Acquire through the fleet below it is refused on the member too.
	open := spec
	open.Profile = &isolation.ProfileSpec{Name: isolation.ProfileOpen}
	if _, _, err := f.m.Acquire(ctx, open); !errors.As(err, &fe) {
		t.Errorf("an open box through the fleet: %v", err)
	}
}

// A caller the fleet does not let near the box (another owner's, with no
// Authorizer to allow it Sideways) is refused at the Manager, for a profile
// update and a move: the member is never asked.
func TestAProfileUpdateOrMoveOfAnotherOwnersBoxIsRefusedAtTheFleet(t *testing.T) {
	var ceilLog accessLog
	f, att := staticFixture(t, nil)
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	b, _, err := f.m.Acquire(as(t.Context(), "alice"), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	mallory := as(t.Context(), "mallory")
	tight := profLayer("", isolation.ProfileSet{}, isolation.ProfileSet{Secrets: isolation.ProfileItems{Deny: []string{"env"}}})
	if err := f.m.UpdateProfile(mallory, b.ID(), isolation.ProfileUpdate{Layers: []isolation.ProfileLayer{tight}}); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), isolation.OpSideways) {
		t.Fatalf("another owner's profile update: %v", err)
	}
	if _, _, err := f.m.MoveWorkspace(mallory, isolation.WorkspaceRef{Box: b.ID()}, wipeSpec(""), isolation.MoveOptions{}); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), isolation.OpSideways) {
		t.Fatalf("another owner's move: %v", err)
	}
	if n := len(ceilLog.of("host.profile")) + len(ceilLog.of(isolation.OpMove)); n != 0 {
		t.Errorf("the refused calls reached the member (%d Ceiling asks)", n)
	}
	for _, ev := range tm.hostEvents() {
		if ev.Kind == "box.profile" || ev.Kind == "box.move" {
			t.Errorf("the member's host saw %s", ev.Kind)
		}
	}
}

// cgroupParent is a delegated cgroup for a box's limits, removed after.
func cgroupParent(t *testing.T) string {
	t.Helper()
	dir, err := isolation.DelegatedCgroup("fleet_test_" + crand.Text()[:12])
	if err != nil {
		t.Skipf("no delegated cgroup to make a parent in: %v", err)
	}
	t.Cleanup(func() {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
		os.Remove(dir)
	})
	return dir
}

// bwrapSpec is a real bwrap box a static member may wipe.
func bwrapSpec() isolation.Spec {
	return isolation.Spec{Kind: isolation.KindBwrap, Reuse: isolation.ReuseOwner, After: isolation.AfterWipe, Orphan: -1, Env: testEnv}
}

func tarBytes(t *testing.T, files map[string]string) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	})
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

// A move through the Manager runs on the box's member: the new box takes
// the old one's slot (a 1-slot member moves; before, the Manager answered
// ErrNotImplemented), the workspace's files are in it, the old box's
// changes reach the caller's Apply, the old box is gone from the fleet and
// the new one is the Manager's to release. A Target on another member is
// refused: a move between members is not built.
func TestAMoveThroughTheManagerRunsOnTheBoxsMemberInItsSlot(t *testing.T) {
	var ceilLog accessLog
	mgr := &staticSecrets{vals: map[string]string{"op://mgr/m": "moved-box-secret"}}
	f, att := staticFixture(t, func(c *Config) { c.Secrets = mgr })
	f.enroll(att, "s-1", memberOpt{pool: "s", slots: 1, ceiling: func(_ context.Context, a isolation.Access) error {
		ceilLog.add(a)
		return nil
	}})
	ctx := as(t.Context(), "alice")
	// A workspace needs a box with a private scratch: bwrap's (KindHost
	// has none).
	spec := bwrapSpec()
	spec.Workspace = &isolation.WorkspaceSpec{Name: "w", Owner: "o"}
	a, _, err := f.m.Acquire(ctx, spec)
	if err != nil {
		var pe *PlacementError
		if errors.As(err, &pe) || errors.Is(err, isolation.ErrUnavailable) {
			t.Skipf("no bwrap box here: %v", err)
		}
		t.Fatal(err)
	}
	w, err := a.Workspace(ctx, isolation.WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PushTree(ctx, "", tarBytes(t, map[string]string{"a.txt": "one\n", "keep.txt": "same\n"})); err != nil {
		t.Fatal(err)
	}
	if code, _ := run(t, ctx, w, isolation.ExecSpec{Argv: []string{"sh", "-c", "echo two > a.txt"}, Env: testEnv}); code != 0 {
		t.Fatalf("the change in A exited %d", code)
	}

	other := bwrapSpec()
	other.Target = "member:s-2"
	if _, _, err := f.m.MoveWorkspace(ctx, isolation.WorkspaceRef{Box: a.ID(), Workspace: "w"}, other, isolation.MoveOptions{Release: isolation.ReleaseOptions{Discard: true}}); !errors.Is(err, isolation.ErrNotImplemented) {
		t.Fatalf("a move to another member: %v", err)
	}

	var mu sync.Mutex
	got := map[string]string{}
	apply := func(_ isolation.TreeRef, r io.Reader, _ []string) error {
		mu.Lock()
		defer mu.Unlock()
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(tr)
			got[h.Name] = string(body)
		}
	}
	// The new box's manager ref is resolved here and its value sent with
	// the move, as with an Acquire.
	bspec := bwrapSpec()
	bspec.SecretRefs = []isolation.SecretRef{{Ref: "op://mgr/m", Env: "M"}}
	b, rep, err := f.m.MoveWorkspace(ctx, isolation.WorkspaceRef{Box: a.ID(), Workspace: "w"}, bspec, isolation.MoveOptions{Release: isolation.ReleaseOptions{Apply: apply}})
	if err != nil {
		t.Fatalf("a move on one member: %v", err)
	}
	if rep.From != a.ID() || rep.To != b.ID() || !strings.HasPrefix(b.ID(), "s-1/") || rep.Released == nil || rep.Released.Box != a.ID() {
		t.Fatalf("the move's report: %+v (new box %s)", rep, b.ID())
	}
	mu.Lock()
	if got["a.txt"] != "two\n" {
		t.Errorf("A's changes at its release: %v", got)
	}
	mu.Unlock()
	if len(ceilLog.of(isolation.OpMove)) != 1 || len(ceilLog.of(isolation.OpAcquire)) != 2 {
		t.Errorf("the member's Ceiling was not asked the move and the new box: %d box.move, %d acquire", len(ceilLog.of(isolation.OpMove)), len(ceilLog.of(isolation.OpAcquire)))
	}
	bs, err := f.m.List(ctx, isolation.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) != 1 || bs[0].ID != b.ID() {
		t.Fatalf("the fleet's boxes after the move: %+v, want only %s", bs, b.ID())
	}
	w2, err := b.Workspace(ctx, isolation.WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if _, out := run(t, ctx, w2, isolation.ExecSpec{Argv: []string{"cat", "a.txt", "keep.txt"}, Env: testEnv}); out != "two\nsame\n" {
		t.Errorf("the workspace in the new box: %q", out)
	}
	if code, _ := run(t, ctx, b, isolation.ExecSpec{Argv: []string{"sh", "-c", `test "$M" = moved-box-secret`}, Env: testEnv}); code != 0 {
		t.Errorf("the new box did not get its manager-resolved secret: exit %d", code)
	}
	if _, err := f.m.Release(ctx, b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
		t.Fatalf("the new box's release through the Manager: %v", err)
	}
	// Its slot is free again: the member takes a box.
	c, _, err := f.m.Acquire(ctx, bwrapSpec())
	if err != nil {
		t.Fatalf("an acquire after the moved box's release: %v", err)
	}
	c.Close()
}
