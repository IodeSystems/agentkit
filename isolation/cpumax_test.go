package isolation

// Limits.CPUMax (cpu.max), DelegatedCgroup, and KindHost's cgroup: the
// boxrun dogfooding gaps (plan.md, "Dogfooding findings from boxrun").

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// boxrun capped CPU by writing cpu.max itself, because Limits had no
// ceiling on CPU at all. CPUMax is a ceiling like memory_max and pids:
// unset is unlimited, so setting one is a lowering, and a host's
// MaxLimits.CPUMax refuses a box that leaves it unset.
func TestCPUMaxIsACeilingInTheLimitsDirectionAndTheHostsMax(t *testing.T) {
	cs, raise, err := limitChanges(Limits{}, Limits{CPUMax: 2000})
	if err != nil || raise || len(cs) != 1 {
		t.Fatalf("setting cpu_max where there was none: %+v raise %v %v", cs, raise, err)
	}
	if l := limitLabels(nil, cs); l["limits.cpu_max"] != "lower" || l["limits.cpu_max.from"] != "max" || l["limits.cpu_max.to"] != "2000" {
		t.Errorf("labels: %v", l)
	}
	if _, raise, _ := limitChanges(Limits{CPUMax: 2000}, Limits{CPUMax: 4000}); !raise {
		t.Error("cpu_max 2000 -> 4000 is not a raise")
	}
	if got := mergeLimits(Limits{Pids: 9}, Limits{CPUMax: 1500}); got != (Limits{Pids: 9, CPUMax: 1500}) {
		t.Errorf("merge: %+v", got)
	}
	if err := limitsUnder(Limits{CPUMax: 4000}, Limits{}); err == nil {
		t.Error("an unset cpu_max (unlimited) passed MaxLimits.CPUMax")
	}
	if err := limitsUnder(Limits{CPUMax: 4000}, Limits{CPUMax: 4001}); err == nil {
		t.Error("cpu_max above MaxLimits.CPUMax passed")
	}
	if err := limitsUnder(Limits{CPUMax: 4000}, Limits{CPUMax: 3000}); err != nil {
		t.Errorf("cpu_max under the ceiling: %v", err)
	}
	if s := (Limits{Pids: 5, CPUMax: 1500}).String(); s != "pids=5 cpu_max=1500" {
		t.Errorf("String: %q", s)
	}
}

// CPUMax is thousandths of a CPU; CPUMax: 2 almost always meant two CPUs.
// The kernel's least quota is 1 ms (10), so below it is refused naming the
// unit rather than written as 0.002 of a CPU.
func TestACPUMaxBelowTheKernelsLeastIsRefusedNamingTheUnit(t *testing.T) {
	if v, err := cpuMaxValue(1500); err != nil || v != "150000 100000" {
		t.Errorf("1500: %q %v", v, err)
	}
	if _, err := cpuMaxValue(2); err == nil || !strings.Contains(err.Error(), "thousandths") {
		t.Errorf("2: %v", err)
	}
	if a := dockerLimitArgs(Limits{CPUMax: 1500}); !slices.Equal(a, []string{"--cpus", "1.5"}) {
		t.Errorf("docker: %q", a)
	}
	if err := dockerRefuse(Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone, Limits: Limits{CPUMax: 2}}, DockerConfig{}); err == nil {
		t.Error("docker took CPUMax 2")
	}
}

func TestABoxCgroupWritesCPUMaxAsCpuMaxAndSetLimitsChangesIt(t *testing.T) {
	parent := cgroupParent(t)
	cg, err := newCgroup(KindBwrap, parent, Limits{CPUMax: 1500})
	if err != nil {
		t.Skipf("no cpu controller here: %v", err)
	}
	defer cg.release(false)
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(cg.dir, "cpu.max"))
		return strings.TrimSpace(string(b))
	}
	if got := read(); got != "150000 100000" {
		t.Errorf("cpu.max %q, want 150000 100000", got)
	}
	if err := cg.set(Limits{CPUMax: 500}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "50000 100000" {
		t.Errorf("after set: cpu.max %q", got)
	}
}

// The tests, docker.go and boxrun each worked out a delegated parent. One
// helper now: the same name finds the same directory, under a slice it is a
// slice (docker's --cgroup-parent takes one only), with the controllers on
// for its children.
func TestDelegatedCgroupFindsTheSameDirectoryAgainAsASliceDockerTakes(t *testing.T) {
	for _, bad := range []string{"", "a-b", "../x", "a/b", "a.slice"} {
		if _, err := DelegatedCgroup(bad); err == nil {
			t.Errorf("name %q was taken", bad)
		}
	}
	dir := cgroupParent(t)
	again, err := DelegatedCgroup(dirName(dir))
	if err != nil || again != dir {
		t.Fatalf("again: %q %v, want %q", again, err, dir)
	}
	parent := filepath.Dir(dir)
	if p, ok := strings.CutSuffix(filepath.Base(parent), ".slice"); ok {
		if !strings.HasPrefix(filepath.Base(dir), p+"-") || !strings.HasSuffix(dir, ".slice") {
			t.Errorf("%s under the slice %s is not a slice of it", dir, parent)
		}
		if strings.HasPrefix(dir, userManagerCgroup()+"/") {
			if _, err := dockerSlice(dir); err != nil {
				t.Errorf("docker would refuse it: %v", err)
			}
		}
	}
	ctl, _ := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	sub, _ := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control"))
	for _, c := range delegatedControllers {
		if contains(strings.Fields(string(ctl)), c) && !contains(strings.Fields(string(sub)), c) {
			t.Errorf("%s is offered and not enabled for children: %q", c, sub)
		}
	}
}

// A parent that offered cpu without enabling it for its children (systemd's
// app.slice before any unit asked for CPU accounting) gave a directory with
// memory and pids only: a box under it, a boxrun -nest run's nested boxes
// above all, could not set cpu.max (dun). The parent's offered controllers
// are now enabled first, io with them when offered.
func TestADelegatedCgroupUnderAParentThatOffersCPUWithoutEnablingItGetsCPU(t *testing.T) {
	top := cgroupParent(t)
	parent := filepath.Join(top, "offers")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeAllCgroups(parent) })
	offered, _ := os.ReadFile(filepath.Join(parent, "cgroup.controllers"))
	if !contains(strings.Fields(string(offered)), "cpu") {
		t.Skipf("%s offers no cpu here: %q", parent, offered)
	}
	if sub, _ := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control")); len(bytes.TrimSpace(sub)) != 0 {
		t.Fatalf("a fresh cgroup enables %q for its children", sub)
	}
	dir, err := delegatedCgroupIn([]string{parent}, "nested_run")
	if err != nil {
		t.Fatal(err)
	}
	ctl, _ := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	sub, _ := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control"))
	for _, c := range append(slices.Clone(delegatedControllers), passedControllers...) {
		if !contains(strings.Fields(string(offered)), c) {
			continue
		}
		if !contains(strings.Fields(string(ctl)), c) || !contains(strings.Fields(string(sub)), c) {
			t.Errorf("%s: offered by the parent, but the directory has %q and enables %q", c, ctl, sub)
		}
	}
	// What the nested box does with it: a cap of its own.
	box := filepath.Join(dir, "box")
	if err := os.Mkdir(box, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(box, "cpu.max"), []byte("50000 100000"), 0); err != nil {
		t.Errorf("a box under it cannot set cpu.max: %v", err)
	}
}

// removeAllCgroups removes dir and every (empty) cgroup under it.
func removeAllCgroups(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			removeAllCgroups(filepath.Join(dir, e.Name()))
		}
	}
	_ = os.Remove(dir)
}

// dirName is the name DelegatedCgroup was given for dir.
func dirName(dir string) string {
	b := strings.TrimSuffix(filepath.Base(dir), ".slice")
	if i := strings.LastIndexByte(b, '-'); i >= 0 {
		b = b[i+1:]
	}
	return b
}

// KindHost refused Limits and Cgroup outright, so boxrun -host wrote its
// own cgroup leaf. A host-kind run under a delegated parent now runs in a
// cgroup of its own with the limits, and the directory goes at release.
func TestAHostKindRunTakesLimitsThroughADelegatedCgroup(t *testing.T) {
	parent := cgroupParent(t)
	one, err := Command(t.Context(), Spec{Kind: KindHost, CgroupParent: parent, Limits: Limits{Pids: 64, CPUMax: 500}},
		ExecSpec{Argv: []string{"/bin/sh", "-c", "cat /proc/self/cgroup"}, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) && strings.Contains(ue.Reason, "controller") {
			t.Skipf("no cpu or pids controller here: %v", err)
		}
		t.Fatal(err)
	}
	var out bytes.Buffer
	one.Cmd.Stdout = &out
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	rel, _ := strings.CutPrefix(strings.TrimSpace(out.String()), "0::")
	dir := filepath.Join(cgroupRoot, rel)
	if filepath.Dir(dir) != parent {
		t.Fatalf("the run was in %s, not a cgroup of its own under %s", dir, parent)
	}
	pids, _ := os.ReadFile(filepath.Join(dir, "pids.max"))
	cpu, _ := os.ReadFile(filepath.Join(dir, "cpu.max"))
	if strings.TrimSpace(string(pids)) != "64" || strings.TrimSpace(string(cpu)) != "50000 100000" {
		t.Errorf("its cgroup: pids.max %q cpu.max %q", pids, cpu)
	}
	if _, _, err := one.Release(); err != nil {
		t.Errorf("release: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run's cgroup is still there after release: %v", err)
	}
	for name, s := range map[string]Spec{
		"limits with no parent":     {Kind: KindHost, Limits: Limits{Pids: 64}},
		"the caller's with limits":  {Kind: KindHost, Cgroup: parent, Limits: Limits{Pids: 64}},
		"the caller's and a parent": {Kind: KindHost, Cgroup: parent, CgroupParent: parent},
	} {
		if _, err := Command(t.Context(), s, ExecSpec{Argv: []string{"true"}}); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v, want unavailable", name, err)
		}
	}
}

// limits.cgroup is claimed for a host box only when it has a cgroup: the
// probe offers it, forSpec keeps it only for a Spec that names one, and a
// box acquired under a CgroupParent has it, its usage measured and its
// limits settable.
func TestAHostBoxClaimsLimitsCgroupOnlyWhenItHasOne(t *testing.T) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("no cgroup v2")
	}
	p := hostDriver{}.Probe()
	if slices.Contains(forSpec(p, Spec{Kind: KindHost}).Guarantees, GLimitsCgroup) {
		t.Error("a host box with no cgroup claims limits.cgroup")
	}
	parent := cgroupParent(t)
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), CgroupParent: parent})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}, Limits: Limits{Pids: 128}})
	if err != nil {
		t.Fatal(err)
	}
	info, _ := b.Info(t.Context())
	if !slices.Contains(info.Provided.Guarantees, GLimitsCgroup) {
		t.Errorf("a host box in a cgroup with limits does not claim limits.cgroup: %v", info.Provided.Guarantees)
	}
	var out syncBuf
	pr, err := b.Exec(WithIdentity(t.Context(), me), ExecSpec{Argv: []string{"cat", "/proc/self/cgroup"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := pr.Wait(); st.Code != 0 {
		t.Fatalf("cat: %+v", st)
	}
	if rel, _ := strings.CutPrefix(strings.TrimSpace(out.String()), "0::"); !strings.HasPrefix(filepath.Join(cgroupRoot, rel), parent+"/") {
		t.Errorf("the box's exec ran in %s, not under %s", rel, parent)
	}
	if err := b.SetLimits(WithIdentity(t.Context(), me), Limits{Pids: 100}); err != nil {
		t.Errorf("SetLimits on a host box's cgroup: %v", err)
	}
	b.Close()
	if _, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{}); err != nil {
		t.Errorf("release: %v", err)
	}
	if entries, _ := os.ReadDir(parent); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.IsDir() }) {
		t.Errorf("the box's cgroup is left in %s: %v", parent, entries)
	}
}
