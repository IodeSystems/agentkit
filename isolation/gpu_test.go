package isolation

// GPU tests. The unit tests run anywhere, on a fake driver tree and a fake
// nvidia-smi (the test binary, re-exec'd: TestMain, fakeSMIEnv). The real
// ones need this host's NVIDIA cards and skip without them. HARD RULE: they
// only QUERY a card (nvidia-smi -L / --query-*, an open of a node, a /proc
// read). Nothing here allocates GPU memory, runs CUDA work, changes a
// card's clocks, persistence or compute mode, resets one, or touches a GPU
// process: the cards may be serving models.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fakeSMIEnv makes the test binary nvidia-smi (TestMain): its value is a
// directory holding gpus.csv (--query-gpu's answer) and apps.csv
// (--query-compute-apps'); a missing file is a failing query.
const fakeSMIEnv = "ISOLATION_FAKE_NVIDIA_SMI"

func fakeSMI(dir string, args []string) int {
	for _, a := range args {
		file := ""
		switch {
		case strings.HasPrefix(a, "--query-gpu"):
			file = "gpus.csv"
		case strings.HasPrefix(a, "--query-compute-apps"):
			file = "apps.csv"
		default:
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			fmt.Fprintln(os.Stderr, "Failed to initialize NVML: Unknown Error")
			return 9
		}
		os.Stdout.Write(b)
		return 0
	}
	fmt.Fprintln(os.Stderr, "fake nvidia-smi: only queries")
	return 2
}

const (
	fakeA = "GPU-aaaaaaaa-0000-0000-0000-000000000000"
	fakeB = "GPU-bbbbbbbb-0000-0000-0000-000000000000"
)

// fakeGPUHost is a driver tree with cards A (minor 0, 0000:03:00.0) and B
// (minor 1, 0000:0a:00.0), their nodes and the control nodes as plain
// files, nvidia-caps among them, and the fake nvidia-smi answering
// gpus.csv; apps is apps.csv ("" for none, "-" for a failing query).
func fakeGPUHost(t *testing.T, apps string) gpuSource {
	t.Helper()
	root := t.TempDir()
	s := gpuSource{proc: filepath.Join(root, "proc"), dev: filepath.Join(root, "dev"), pci: filepath.Join(root, "pci"), smi: os.Args[0], anyNode: true}
	for _, c := range []struct {
		uuid, pci, model string
		minor            int
	}{{fakeA, "0000:03:00.0", "NVIDIA GeForce RTX 3080", 0}, {fakeB, "0000:0a:00.0", "NVIDIA GeForce RTX 5090", 1}} {
		d := filepath.Join(s.proc, c.pci)
		gpuMust(t, os.MkdirAll(d, 0o755))
		info := fmt.Sprintf("Model: \t\t %s\nIRQ:   \t\t 124\nGPU UUID: \t %s\nBus Type: \t PCIe\nBus Location: \t %s\nDevice Minor: \t %d\nGPU Excluded:\t No\n", c.model, c.uuid, c.pci, c.minor)
		gpuMust(t, os.WriteFile(filepath.Join(d, "information"), []byte(info), 0o644))
	}
	gpuMust(t, os.MkdirAll(filepath.Join(s.dev, "nvidia-caps"), 0o755))
	for _, n := range []string{"nvidiactl", "nvidia-uvm", "nvidia-uvm-tools", "nvidia-modeset", "nvidia0", "nvidia1", "nvidia-caps/nvidia-cap1"} {
		gpuMust(t, os.WriteFile(filepath.Join(s.dev, n), nil, 0o666))
	}
	smi := t.TempDir()
	gpuMust(t, os.WriteFile(filepath.Join(smi, "gpus.csv"), []byte(
		fakeA+", 00000000:03:00.0, NVIDIA GeForce RTX 3080, 8.6, 10240, 0\n"+
			fakeB+", 00000000:0A:00.0, NVIDIA GeForce RTX 5090, 12.0, 32607, 1\n"), 0o644))
	if apps != "-" {
		gpuMust(t, os.WriteFile(filepath.Join(smi, "apps.csv"), []byte(apps), 0o644))
	}
	t.Setenv(fakeSMIEnv, smi)
	return s
}

func gpuMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAGPURequestThatSaysTwoThingsIsRefused(t *testing.T) {
	for _, spec := range []Spec{
		{GPUs: []string{GPUAll, fakeA}},
		{GPUs: []string{fakeA, GPUAll}},
		{GPUs: []string{fakeA, fakeA}},
		{GPUs: []string{"0"}},
		{GPUs: []string{"GPU-"}},
		{GPUs: []string{"MIG-aaaaaaaa-0000-0000-0000-000000000000"}},
		{GPUs: []string{"gpu-aaaaaaaa"}},
		{GPUExclusive: true},
		{GPUProfiling: true},
	} {
		if err := unbuiltSpec(spec); err == nil {
			t.Errorf("%+v was accepted", spec)
		}
	}
	for _, spec := range []Spec{{}, {GPUs: []string{GPUAll}}, {GPUs: []string{fakeA, fakeB}, GPUExclusive: true, GPUProfiling: true}} {
		if err := unbuiltSpec(spec); err != nil {
			t.Errorf("%+v: %v", spec, err)
		}
	}
}

func TestTheHostsGPUsAreReadFromTheDriverAndCrossCheckedWithNvidiaSmi(t *testing.T) {
	s := fakeGPUHost(t, "")
	inv, err := s.inventory(t.Context())
	if err != nil || inv.smiErr != nil {
		t.Fatal(err, inv.smiErr)
	}
	want := []GPU{
		{UUID: fakeA, Name: "NVIDIA GeForce RTX 3080", ComputeCap: "8.6", Minor: 0, PCI: "0000:03:00.0", MemoryTotal: 10240 << 20, Index: 0},
		{UUID: fakeB, Name: "NVIDIA GeForce RTX 5090", ComputeCap: "12.0", Minor: 1, PCI: "0000:0a:00.0", MemoryTotal: 32607 << 20, Index: 1},
	}
	if !reflect.DeepEqual(inv.gpus, want) {
		t.Fatalf("inventory:\n%+v\nwant\n%+v", inv.gpus, want)
	}
	// nvidia-smi putting a card at another address than the driver: the
	// nodes could be the wrong card's, so the inventory fails.
	dir := os.Getenv(fakeSMIEnv)
	gpuMust(t, os.WriteFile(filepath.Join(dir, "gpus.csv"), []byte(fakeA+", 00000000:0A:00.0, x, 8.6, 1, 0\n"), 0o644))
	if _, err := s.inventory(t.Context()); err == nil {
		t.Fatal("a PCI disagreement was accepted")
	}
	// No nvidia-smi answer: the driver's facts alone, and the reason.
	gpuMust(t, os.Remove(filepath.Join(dir, "gpus.csv")))
	inv, err = s.inventory(t.Context())
	if err != nil || inv.smiErr == nil || len(inv.gpus) != 2 || inv.gpus[1].Name != "NVIDIA GeForce RTX 5090" || inv.gpus[1].Index != -1 {
		t.Fatalf("%+v %v", inv, err)
	}
}

func TestAnUnknownGPUFailsThePlanAndNeverFallsBackToAnotherCard(t *testing.T) {
	s := fakeGPUHost(t, "")
	unknown := "GPU-cccccccc-0000-0000-0000-000000000000"
	_, err := s.plan(t.Context(), Spec{GPUs: []string{unknown}})
	if err == nil || !strings.Contains(err.Error(), unknown) || !strings.Contains(err.Error(), fakeA) {
		t.Fatalf("an unknown UUID: %v", err)
	}
	if _, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB, unknown}}); err == nil {
		t.Fatal("one unknown among known ones was accepted")
	}
	empty := gpuSource{proc: t.TempDir(), dev: s.dev}
	if _, err := empty.plan(t.Context(), Spec{GPUs: []string{GPUAll}}); err == nil {
		t.Fatal("all on a host with no card was accepted")
	}
}

func TestTheGPUPlanBindsOnlyTheRequestedCardsNodes(t *testing.T) {
	s := fakeGPUHost(t, "")
	p, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}})
	if err != nil {
		t.Fatal(err)
	}
	var dsts []string
	for _, n := range p.nodes {
		dsts = append(dsts, n.dst)
	}
	// uvm-tools is profiling's; nvidia-caps (MIG) never.
	if want := []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-modeset", "/dev/nvidia1"}; !reflect.DeepEqual(dsts, want) {
		t.Fatalf("nodes %v, want %v", dsts, want)
	}
	if len(p.others) != 1 || p.others[0].UUID != fakeA {
		t.Fatalf("others %+v", p.others)
	}
	a := bwrapGPUArgs(p)
	want := []string{
		"--dev-bind", filepath.Join(s.dev, "nvidiactl"), "/dev/nvidiactl",
		"--dev-bind", filepath.Join(s.dev, "nvidia-uvm"), "/dev/nvidia-uvm",
		"--dev-bind", filepath.Join(s.dev, "nvidia-modeset"), "/dev/nvidia-modeset",
		"--dev-bind", filepath.Join(s.dev, "nvidia1"), "/dev/nvidia1",
		// the driver's list emptied, the box's card bound back
		"--tmpfs", "/proc/driver/nvidia/gpus",
		"--ro-bind", filepath.Join(s.proc, "0000:0a:00.0"), "/proc/driver/nvidia/gpus/0000:0a:00.0",
	}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("bwrap GPU args:\n%q\nwant\n%q", a, want)
	}
	if j := strings.Join(a, " "); strings.Contains(j, "nvidia0") || strings.Contains(j, "0000:03:00.0") || strings.Contains(j, "caps") {
		t.Fatalf("the other card or the caps reach the box: %s", j)
	}
	// In a box's argv the card list's tmpfs is sized like every other
	// (design §15): --size right before it, the rest in order.
	h := hostFacts{bwrap: "/usr/bin/bwrap", home: "/home/u", tmpfsSize: 1 << 20}
	full, err := bwrapArgv(h, Spec{Kind: KindBwrap, Network: NetNone, gpu: p}, ExecSpec{Argv: []string{"true"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	if j, w := strings.Join(full, " "), strings.Join(want[:len(want)-5], " ")+" --size 1048576 "+strings.Join(want[len(want)-5:], " "); !strings.Contains(j, w) {
		t.Fatalf("the GPU card list's tmpfs is not sized in place:\n%s\nwant within\n%s", j, w)
	}
	// /dev goes read-only (it cannot be sized) only AFTER every node is
	// bound into it: a remount first would leave no mount point to make.
	lastBind, ro := -1, slices.Index(full, "--remount-ro")
	for i, s := range full {
		if s == "--dev-bind" {
			lastBind = i
		}
	}
	if lastBind < 0 || ro < lastBind || full[ro+1] != "/dev" {
		t.Fatalf("/dev is remounted read-only before the GPU nodes are bound (bind %d, remount %d): %q", lastBind, ro, full)
	}
	p.libs = []gpuNode{{"/usr/lib/libcuda.so.620", dockerGPULib + "/libcuda.so.1"}}
	d := strings.Join(dockerGPUArgs(p), " ")
	if !strings.Contains(d, "--device "+filepath.Join(s.dev, "nvidia1")+":/dev/nvidia1:rw") || strings.Contains(d, "nvidia0") ||
		!strings.Contains(d, "src=/usr/lib/libcuda.so.620,dst=/usr/local/nvidia/lib64/libcuda.so.1,readonly") {
		t.Fatalf("docker GPU args: %s", d)
	}
	prof, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}, GPUProfiling: true})
	if err != nil || !slices.ContainsFunc(prof.nodes, func(n gpuNode) bool { return n.dst == "/dev/nvidia-uvm-tools" }) {
		t.Fatalf("GPUProfiling does not bind uvm-tools: %+v %v", prof, err)
	}
	all, err := s.plan(t.Context(), Spec{GPUs: []string{GPUAll}})
	if err != nil || len(all.cards) != 2 || len(all.others) != 0 || !all.all {
		t.Fatalf("all: %+v %v", all, err)
	}
}

func TestAPlanFailsWhenANodeTheBoxNeedsIsMissing(t *testing.T) {
	for _, n := range []string{"nvidiactl", "nvidia-uvm", "nvidia1"} {
		t.Run(n, func(t *testing.T) {
			s := fakeGPUHost(t, "")
			gpuMust(t, os.Remove(filepath.Join(s.dev, n)))
			if _, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}}); err == nil || !strings.Contains(err.Error(), n) {
				t.Fatalf("%s missing: %v", n, err)
			}
		})
	}
	s := fakeGPUHost(t, "")
	gpuMust(t, os.Remove(filepath.Join(s.dev, "nvidia-uvm-tools")))
	if _, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}, GPUProfiling: true}); err == nil {
		t.Fatal("GPUProfiling without uvm-tools was accepted")
	}
	if _, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}}); err != nil {
		t.Fatalf("uvm-tools is not needed without profiling: %v", err)
	}
}

// TestANoGPUBoxArgvIsByteIdentical pins today's boxes: with GPUs empty
// the argv is the one before GPU support existed (checked against the
// base commit), with no nvidia node, no driver bind, no /proc bind and no
// CUDA variable, on bwrap and on docker. One deliberate change since,
// from the disk budgets (design §15, scratch.go): every tmpfs is sized.
// Docker's /tmp and /run/isolation carry ",size=1073741824" (the 1 GiB
// default: no ScratchMax, no TmpfsMax); bwrap puts "--size 1073741824"
// before each --tmpfs when its hostFacts.tmpfsSize is set (prepareWith
// sets it when bwrap has --size) and nothing else moves; at 0 it is the
// old argv exactly.
func TestANoGPUBoxArgvIsByteIdentical(t *testing.T) {
	h := hostFacts{pasta: "/usr/bin/pasta", bwrap: "/usr/bin/bwrap", nft: "/usr/sbin/nft", home: "/home/u", uid: 1000, gid: 1000,
		resolv: "/run/systemd/resolve/stub-resolv.conf", hidden: []string{"/home", "/run", "/tmp"}, agent: "/opt/agent"}
	a, err := bwrapArgv(h, Spec{Kind: KindBwrap, Network: NetEgress, Tree: "/work", Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"/run/isolation/agent", "box"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	wantB := []string{"/usr/bin/pasta", "--config-net", "--no-map-gw", "--quiet", "-t", "none", "-u", "none", "-T", "none", "-U", "none", "--dns-forward", "169.254.53.53", "--", "/bin/sh", "-c", "exec 3>\"$1\"; \"$2\" -f \"$3\" || exit 125; shift 3; exec \"$@\"", "sh", "/s/status", "/usr/sbin/nft", "/s/egress.nft", "/usr/bin/bwrap", "--json-status-fd", "3", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--uid", "1000", "--gid", "1000", "--die-with-parent", "--new-session", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/home", "--tmpfs", "/run", "--tmpfs", "/tmp", "--tmpfs", "/home/u", "--dir", "/run/systemd/resolve", "--ro-bind", "/s/resolv.conf", "/run/systemd/resolve/stub-resolv.conf", "--bind", "/s/tmp", "/tmp", "--tmpfs", "/run/isolation", "--ro-bind", "/opt/agent", "/run/isolation/agent", "--bind", "/work", "/work", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--chdir", "/work", "--", "/run/isolation/agent", "box"}
	if !reflect.DeepEqual(a, wantB) {
		t.Fatalf("bwrap argv changed:\n%q\nwant\n%q", a, wantB)
	}
	h.tmpfsSize = 1 << 30
	sized, err := bwrapArgv(h, Spec{Kind: KindBwrap, Network: NetEgress, Tree: "/work", Env: []string{"PATH=/usr/bin:/bin"}}, ExecSpec{Argv: []string{"/run/isolation/agent", "box"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	// Sized, the argv changes in three ways and no other: --size before
	// each --tmpfs; /dev/shm a sized tmpfs of its own right after --dev
	// and --proc (bwrap's /dev takes no --size, and /dev/shm was a plain
	// directory in it); and /dev remounted read-only after the last bind,
	// before --clearenv.
	var wantSized []string
	for _, s := range wantB {
		if s == "--tmpfs" {
			wantSized = append(wantSized, "--size", "1073741824")
		}
		if s == "--clearenv" {
			wantSized = append(wantSized, "--remount-ro", "/dev")
		}
		wantSized = append(wantSized, s)
		if s == "/proc" && wantSized[len(wantSized)-2] == "--proc" {
			wantSized = append(wantSized, "--size", "1073741824", "--tmpfs", "/dev/shm")
		}
	}
	if !reflect.DeepEqual(sized, wantSized) {
		t.Fatalf("sized bwrap argv changed:\n%q\nwant\n%q", sized, wantSized)
	}
	a = append(a, sized...)
	d, err := dockerCreateArgs(Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone, Tree: "/work", Env: []string{"PATH=/usr/bin:/bin"}}, "box-x", "", "/opt/agent", []string{"--label", "k=v"})
	if err != nil {
		t.Fatal(err)
	}
	wantD := []string{"create", "-i", "--rm", "--init", "--pull", "never", "--name", "box-x", "--network", "none", "--hostname", "box-x", "--add-host", "box-x:127.0.0.1", "--add-host", "box-x:::1", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-driver", "none", "--user", "0:0", "--label", "k=v", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777,size=1073741824", "--tmpfs", "/run/isolation:rw,nosuid,nodev,mode=0755,size=1073741824", "--mount", "type=tmpfs,dst=/.isolation,readonly", "--mount", "type=bind,src=/opt/agent,dst=/.isolation/box-agent,readonly", "--mount", "type=bind,src=/work,dst=/work", "--env", "PATH=/usr/bin:/bin", "--env", "AGENTKIT_ISOLATION_ENV_KEYS=[\"PATH\"]", "--workdir", "/work", "--entrypoint", "/.isolation/box-agent", testDockerBase, "box"}
	if !reflect.DeepEqual(d, wantD) {
		t.Fatalf("docker argv changed:\n%q\nwant\n%q", d, wantD)
	}
	for _, s := range append(a, d...) {
		if strings.Contains(s, "nvidia") || strings.Contains(s, "CUDA") || strings.Contains(s, "/proc/driver") || strings.Contains(s, "--device") || strings.Contains(s, "--dev-bind") {
			t.Fatalf("a no-GPU box carries %q", s)
		}
	}
	if env := gpuEnv([]string{"PATH=/bin"}, nil, KindDocker); !reflect.DeepEqual(env, []string{"PATH=/bin"}) {
		t.Fatalf("a no-GPU box's env changed: %v", env)
	}
}

func TestAGPUBoxsEnvNamesItsCardsUnlessTheCallerDid(t *testing.T) {
	p := &gpuPlan{cards: []GPU{{UUID: fakeB}, {UUID: fakeA}}}
	env := gpuEnv([]string{"PATH=/bin"}, p, KindBwrap)
	if want := []string{"PATH=/bin", "CUDA_DEVICE_ORDER=PCI_BUS_ID", "CUDA_VISIBLE_DEVICES=" + fakeB + "," + fakeA}; !reflect.DeepEqual(env, want) {
		t.Fatalf("%v", env)
	}
	env = gpuEnv([]string{"CUDA_VISIBLE_DEVICES=0", "CUDA_DEVICE_ORDER=FASTEST_FIRST", "LD_LIBRARY_PATH=/x"}, p, KindDocker)
	if want := []string{"CUDA_VISIBLE_DEVICES=0", "CUDA_DEVICE_ORDER=FASTEST_FIRST", "LD_LIBRARY_PATH=/x"}; !reflect.DeepEqual(env, want) {
		t.Fatalf("the caller's values were overridden: %v", env)
	}
	if env := gpuEnv(nil, p, KindDocker); !slices.Contains(env, "LD_LIBRARY_PATH="+dockerGPULib) {
		t.Fatalf("docker's userspace is not on the library path: %v", env)
	}
}

func TestGPUClaimsFollowTheSpecPerBox(t *testing.T) {
	gpu := Probe{Kind: KindBwrap, Available: true, Guarantees: []Guarantee{GProcPidNS, GDevGPU, GDevGPUScoped},
		Provenance: map[Guarantee]Provenance{GProcPidNS: Probed, GDevGPU: Probed, GDevGPUScoped: Probed}}
	has := func(p Probe, g Guarantee) bool { return slices.Contains(p.Guarantees, g) }
	if p := gpuRule(gpu, Spec{}); has(p, GDevGPU) || has(p, GDevGPUScoped) || p.Provenance[GDevGPU] != "" || !has(p, GProcPidNS) {
		t.Fatalf("a box with no GPUs claims one: %+v", p)
	}
	if p := gpuRule(gpu, Spec{GPUs: []string{fakeA}}); !has(p, GDevGPU) || !has(p, GDevGPUScoped) {
		t.Fatalf("one card: %+v", p)
	}
	if p := gpuRule(gpu, Spec{GPUs: []string{GPUAll}}); !has(p, GDevGPU) || has(p, GDevGPUScoped) {
		t.Fatalf("all claims dev.gpu-scoped: %+v", p)
	}
	if p := gpuRule(gpu, Spec{GPUs: []string{fakeA}, Mounts: []Mount{{Src: "/dev"}}}); has(p, GDevGPUScoped) {
		t.Fatalf("a Mount of /dev keeps dev.gpu-scoped: %+v", p)
	}
	for _, k := range []Kind{KindLima, KindLandlock, KindHost, KindSeatbelt} {
		q := gpu
		q.Kind = k
		if p := gpuRule(q, Spec{GPUs: []string{fakeA}}); p.Available || !strings.Contains(p.Reason, "passthrough") {
			t.Fatalf("%s takes GPUs: %+v", k, p)
		}
	}
	noGPU := Probe{Kind: KindDocker, Available: true, Detail: map[string]string{"gpu": "dev.gpu needs lib:libcuda.so.1"}}
	if p := gpuRule(noGPU, Spec{GPUs: []string{fakeA}}); p.Available || !strings.Contains(p.Reason, "libcuda") {
		t.Fatalf("a driver that cannot bind GPUs here takes them: %+v", p)
	}
}

// fakeGPUScope is a box's Scope as measureGPUs uses it: nvidia-smi -L's
// output and code, and the nodes present.
type fakeGPUScope struct {
	Scope
	out   string
	code  int
	nodes []string
	argv  []string
}

func (f *fakeGPUScope) Exec(ctx context.Context, ex ExecSpec) (Process, error) {
	f.argv = ex.Argv
	if ex.Stdout != nil {
		_, _ = ex.Stdout.Write([]byte(f.out))
	}
	return fakeExited{code: f.code}, nil
}

func (f *fakeGPUScope) Stat(ctx context.Context, path string) (FileInfo, error) {
	if slices.Contains(f.nodes, path) {
		return FileInfo{Name: filepath.Base(path)}, nil
	}
	return FileInfo{}, fmt.Errorf("stat %s: %w", path, ErrNotFound)
}

type fakeExited struct {
	Process
	code int
}

func (p fakeExited) Wait() (ExitStatus, error) { return ExitStatus{Code: p.code}, nil }

func TestDevGPUScopedIsClaimedOnlyWhenTheBoxsOwnCheckMeasuredIt(t *testing.T) {
	plan := &gpuPlan{cards: []GPU{{UUID: fakeB, Minor: 1}}, others: []GPU{{UUID: fakeA, Minor: 0}}, smi: "/usr/bin/nvidia-smi"}
	line := func(i int, u string) string { return fmt.Sprintf("GPU %d: NVIDIA X (UUID: %s)\n", i, u) }
	for _, c := range []struct {
		name        string
		sc          *fakeGPUScope
		all         bool
		dev, scoped bool
	}{
		{"exactly its card", &fakeGPUScope{out: line(0, fakeB), nodes: []string{"/dev/nvidia1"}}, false, true, true},
		{"the other card's node is in the box", &fakeGPUScope{out: line(0, fakeB), nodes: []string{"/dev/nvidia0", "/dev/nvidia1"}}, false, true, false},
		{"nvidia-smi lists the other card too", &fakeGPUScope{out: line(0, fakeA) + line(1, fakeB)}, false, true, false},
		{"nvidia-smi does not list its card", &fakeGPUScope{out: line(0, fakeA)}, false, false, false},
		{"nvidia-smi fails", &fakeGPUScope{out: line(0, fakeB), code: 9}, false, false, false},
		{"all: dev.gpu, never scoped", &fakeGPUScope{out: line(0, fakeB)}, true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := *plan
			p.all = c.all
			dev, scoped, basis := measureGPUs(t.Context(), c.sc, &p, KindBwrap)
			if dev != c.dev || scoped != c.scoped {
				t.Fatalf("dev %v scoped %v (%s), want %v %v", dev, scoped, basis, c.dev, c.scoped)
			}
			if !reflect.DeepEqual(c.sc.argv, []string{"/usr/bin/nvidia-smi", "-L"}) {
				t.Fatalf("the check ran %v: only a query is allowed", c.sc.argv)
			}
			// The box's Provided is the check's, whatever the probe said.
			pv := withGPUMeasure(Provided{Guarantees: []Guarantee{GProcPidNS, GDevGPU, GDevGPUScoped},
				Provenance: map[Guarantee]Provenance{GProcPidNS: Probed, GDevGPU: Probed, GDevGPUScoped: Probed}}, dev, scoped, basis)
			if slices.Contains(pv.Guarantees, GDevGPU) != c.dev || slices.Contains(pv.Guarantees, GDevGPUScoped) != c.scoped {
				t.Fatalf("Provided %+v", pv)
			}
			for _, g := range pv.Guarantees {
				if pv.Provenance[g] == "" {
					t.Fatalf("%s has no provenance", g)
				}
			}
			if c.scoped && pv.Basis[GDevGPUScoped] == "" {
				t.Fatal("a measured claim has no basis")
			}
			if !c.scoped && (pv.Provenance[GDevGPUScoped] != "" || pv.Basis[GDevGPUScoped] != "") {
				t.Fatalf("an unmeasured claim kept its provenance: %+v", pv)
			}
		})
	}
	sc := &fakeGPUScope{out: line(0, fakeB)}
	measureGPUs(t.Context(), sc, plan, KindDocker)
	if sc.argv[0] != dockerGPUBin+"/nvidia-smi" {
		t.Fatalf("docker's check runs %v, not the bound nvidia-smi", sc.argv)
	}
}

func TestSharedAndExclusiveCardsAmongBoxes(t *testing.T) {
	s := fakeGPUHost(t, "")
	p, err := s.plan(t.Context(), Spec{GPUs: []string{fakeB}})
	if err != nil {
		t.Fatal(err)
	}
	var l gpuLedger
	if _, err := l.hold(t.Context(), s, "box-1", p, false); err != nil {
		t.Fatal(err)
	}
	if _, err := l.hold(t.Context(), s, "box-2", p, false); err != nil {
		t.Fatalf("two shared holders: %v", err)
	}
	_, err = l.hold(t.Context(), s, "box-3", p, true)
	var be *GPUBusyError
	if !errors.Is(err, ErrBusy) || !errors.As(err, &be) || !strings.Contains(err.Error(), "box-1") {
		t.Fatalf("exclusive over shared holders: %v", err)
	}
	l.free("box-1")
	l.free("box-2")
	if _, err := l.hold(t.Context(), s, "box-3", p, true); err != nil {
		t.Fatalf("exclusive on a free card: %v", err)
	}
	if _, err := l.hold(t.Context(), s, "box-4", p, false); !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "box-3") {
		t.Fatalf("shared over an exclusive holder: %v", err)
	}
	st := l.states([]GPU{{UUID: fakeA}, {UUID: fakeB}}, false)
	if len(st) != 2 || len(st[1].Holders) != 1 || st[1].Holders[0] != (GPUHolder{Box: "box-3", Exclusive: true}) || len(st[0].Holders) != 0 {
		t.Fatalf("states %+v", st)
	}
}

func TestAnExclusiveCardAHostProcessHoldsIsBusyNamingThePid(t *testing.T) {
	s := fakeGPUHost(t, "4242, 1024, "+fakeB+"\n77, 10, "+fakeA+"\n")
	p, _ := s.plan(t.Context(), Spec{GPUs: []string{fakeB}})
	var l gpuLedger
	_, err := l.hold(t.Context(), s, "box-1", p, true)
	var be *GPUBusyError
	if !errors.Is(err, ErrBusy) || !errors.As(err, &be) || !slices.Equal(be.Pids, []int{4242}) || !strings.Contains(err.Error(), "4242") {
		t.Fatalf("exclusive on a card a host process holds: %v", err)
	}
	// Shared never asks.
	if _, err := l.hold(t.Context(), s, "box-1", p, false); err != nil {
		t.Fatal(err)
	}
}

func TestAnExclusiveRequestFailsClosedWhenTheQueryCannotRun(t *testing.T) {
	s := fakeGPUHost(t, "-")
	p, _ := s.plan(t.Context(), Spec{GPUs: []string{fakeB}})
	var l gpuLedger
	_, err := l.hold(t.Context(), s, "box-1", p, true)
	if err == nil || errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "cannot be told") {
		t.Fatalf("an unanswered query: %v", err)
	}
	if len(l.holds) != 0 {
		t.Fatal("a refused request left a hold")
	}
	if _, err := l.hold(t.Context(), s, "box-1", p, false); err != nil {
		t.Fatalf("a shared request needs no query: %v", err)
	}
}

func TestABoxsGPUMemoryIsItsOwnProcessesOrNotMeasured(t *testing.T) {
	s := fakeGPUHost(t, "100, 512, "+fakeB+"\n200, 64, "+fakeB+"\n300, 7, "+fakeA+"\n")
	holds := []GPUHold{{UUID: fakeB}}
	var u Usage
	gpuUsage(t.Context(), s, holds, func() []int { return []int{100, 300} }, &u)
	if len(u.GPUs) != 1 || u.GPUs[0].Memory != (Metric{Value: 512 << 20, Prov: MetricMeasured}) || !slices.Equal(u.GPUs[0].Pids, []int{100}) {
		t.Fatalf("%+v", u)
	}
	u = Usage{}
	gpuUsage(t.Context(), s, holds, nil, &u)
	if len(u.GPUs) != 0 || !slices.Contains(u.NotMeasured, "gpu.memory") {
		t.Fatalf("no pids is measured: %+v", u)
	}
	s2 := fakeGPUHost(t, "-")
	u = Usage{}
	gpuUsage(t.Context(), s2, holds, func() []int { return nil }, &u)
	if len(u.GPUs) != 0 || !slices.Contains(u.NotMeasured, "gpu.memory") {
		t.Fatalf("a failed query is a 0: %+v", u)
	}
}

func TestHealthNamesACardThatWentMissing(t *testing.T) {
	var l gpuLedger
	l.known = []GPU{{UUID: fakeA}, {UUID: fakeB}}
	st := l.states([]GPU{{UUID: fakeA}}, true)
	if len(st) != 2 || st[1].UUID != fakeB || !st[1].Missing || st[0].Missing {
		t.Fatalf("%+v", st)
	}
}

func TestTheProbeSaysWhatTheGPUDriverLacks(t *testing.T) {
	s := fakeGPUHost(t, "")
	var p Probe
	s.probeGPUs(&p, false)
	if len(p.GPUs) != 2 || !slices.Contains(p.Guarantees, GDevGPU) || len(p.Missing) != 0 {
		t.Fatalf("a whole driver: %+v", p)
	}
	gpuMust(t, os.Remove(filepath.Join(s.dev, "nvidiactl")))
	p = Probe{}
	s.probeGPUs(&p, false)
	if slices.Contains(p.Guarantees, GDevGPU) || !slices.Contains(p.Missing, "dev:/dev/nvidiactl") {
		t.Fatalf("no nvidiactl: %+v", p)
	}
	for _, m := range p.Missing {
		if !ValidMissing(m) {
			t.Fatalf("%q is not a Missing token", m)
		}
	}
	// A card on the bus with no driver: the tokens; a host with no card:
	// nothing at all.
	pci := filepath.Join(t.TempDir(), "0000:01:00.0")
	gpuMust(t, os.MkdirAll(pci, 0o755))
	gpuMust(t, os.WriteFile(filepath.Join(pci, "vendor"), []byte("0x10de\n"), 0o644))
	gpuMust(t, os.WriteFile(filepath.Join(pci, "class"), []byte("0x030000\n"), 0o644))
	noDriver := gpuSource{proc: filepath.Join(t.TempDir(), "none"), dev: t.TempDir(), pci: filepath.Dir(pci), smi: "/nonexistent/nvidia-smi"}
	p = Probe{}
	noDriver.probeGPUs(&p, false)
	if !slices.Contains(p.Missing, "dev:/dev/nvidiactl") || !slices.Contains(p.Missing, "bin:nvidia-smi") {
		t.Fatalf("a card with no driver: %+v", p)
	}
	noCard := noDriver
	noCard.pci = t.TempDir()
	p = Probe{}
	noCard.probeGPUs(&p, false)
	if len(p.Missing) != 0 || p.Detail != nil || len(p.Guarantees) != 0 {
		t.Fatalf("a host with no card lacks something: %+v", p)
	}
	for _, tok := range []string{"lib:libcuda.so.1", "lib:libnvidia-ml.so.1", "bin:nvidia-smi", "dev:/dev/nvidia-uvm"} {
		if !ValidMissing(tok) {
			t.Fatalf("%s is not a Missing token", tok)
		}
	}
}

func TestParsersReadTheDriversOwnFormats(t *testing.T) {
	if got := normPCI("00000000:0A:00.0"); got != "0000:0a:00.0" {
		t.Fatal(got)
	}
	if got := smiListed("GPU 0: NVIDIA GeForce RTX 5090 (UUID: " + fakeB + ")\n"); !slices.Equal(got, []string{fakeB}) {
		t.Fatal(got)
	}
	ld := "3 libs found in cache `/etc/ld.so.cache'\n" +
		"\tlibcuda.so.1 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libcuda.so.1\n" +
		"\tlibcuda.so.1 (libc6) => /usr/lib/i386-linux-gnu/libcuda.so.1\n" +
		"\tlibnvidia-ml.so.1 (libc6,AArch64) => /usr/lib/aarch64-linux-gnu/libnvidia-ml.so.1\n"
	if m := parseLdconfig([]byte(ld), "amd64"); m["libcuda.so.1"] != "/usr/lib/x86_64-linux-gnu/libcuda.so.1" || m["libnvidia-ml.so.1"] != "" {
		t.Fatalf("%v", m)
	}
}

// ---- the real host ---------------------------------------------------

// realGPUs is this host's cards, skipping without NVIDIA or a driver whose
// probe would not bind them.
func realGPUs(t *testing.T) []GPU {
	t.Helper()
	var p Probe
	hostGPUs.probeGPUs(&p, false)
	if !slices.Contains(p.Guarantees, GDevGPU) {
		t.Skipf("no usable NVIDIA GPU here: %v %v", p.Detail["gpu"], p.Missing)
	}
	return p.GPUs
}

// gpuSh runs script in b under /bin/sh with its stdout, stderr and code.
func gpuSh(t *testing.T, b Scope, script string) (string, int) {
	t.Helper()
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"/bin/sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), st.Code
}

func TestABoxWithNoGPUsSeesNoNvidiaNode(t *testing.T) {
	realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	out, _ := gpuSh(t, b, "ls -d /dev/nvidia* 2>/dev/null; env | grep ^CUDA_ ; true")
	if strings.TrimSpace(out) != "" {
		t.Fatalf("a box with no GPUs has %q", out)
	}
	info, _ := b.Info(t.Context())
	if slices.Contains(info.Provided.Guarantees, GDevGPU) || slices.Contains(info.Provided.Guarantees, GDevGPUScoped) || len(info.GPUs) != 0 {
		t.Fatalf("a box with no GPUs claims one: %+v", info.Provided)
	}
}

func TestABoxWithOneCardSeesExactlyThatCard(t *testing.T) {
	gs := realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	card := gs[len(gs)-1] // this host: the 5090
	b := acquire(t, h, Spec{GPUs: []string{card.UUID}})
	out, code := gpuSh(t, b, "nvidia-smi -L")
	if code != 0 || strings.Count(out, "UUID: ") != 1 || !strings.Contains(out, card.UUID) {
		t.Fatalf("nvidia-smi -L in the box (exit %d): %s", code, out)
	}
	out, _ = gpuSh(t, b, "ls /proc/driver/nvidia/gpus; echo CUDA=$CUDA_VISIBLE_DEVICES ORDER=$CUDA_DEVICE_ORDER")
	if !strings.Contains(out, card.PCI) || !strings.Contains(out, "CUDA="+card.UUID) || !strings.Contains(out, "ORDER=PCI_BUS_ID") {
		t.Fatalf("the box's /proc and env: %s", out)
	}
	for _, o := range gs[:len(gs)-1] {
		if strings.Contains(out, o.PCI) {
			t.Fatalf("the other card's /proc entry is in the box: %s", out)
		}
		node := "/dev/nvidia" + strconv.Itoa(o.Minor)
		if out, code := gpuSh(t, b, "test -e "+node+" || : < "+node); code == 0 {
			t.Fatalf("%s (%s) opens in the box: %s", node, o.UUID, out)
		}
	}
	if out, _ := gpuSh(t, b, "ls /dev"); strings.Contains(out, "nvidia-uvm-tools") {
		t.Fatalf("uvm-tools is bound without GPUProfiling: %s", out)
	}
	info, _ := b.Info(t.Context())
	pv := info.Provided
	if !slices.Contains(pv.Guarantees, GDevGPU) || pv.Provenance[GDevGPU] != Probed || !strings.Contains(pv.Basis[GDevGPU], card.UUID) {
		t.Fatalf("dev.gpu: %+v", pv)
	}
	if len(gs) > 1 && (!slices.Contains(pv.Guarantees, GDevGPUScoped) || pv.Provenance[GDevGPUScoped] != Probed) {
		t.Fatalf("dev.gpu-scoped: %+v", pv)
	}
	if !reflect.DeepEqual(info.GPUs, []GPUHold{{UUID: card.UUID}}) {
		t.Fatalf("BoxInfo.GPUs %+v", info.GPUs)
	}
	c, _ := h.Capacity(t.Context())
	i := slices.IndexFunc(c.GPUs, func(s GPUState) bool { return s.UUID == card.UUID })
	if i < 0 || !reflect.DeepEqual(c.GPUs[i].Holders, []GPUHolder{{Box: b.ID()}}) || c.GPUs[i].MemoryTotal == 0 {
		t.Fatalf("Capacity.GPUs %+v", c.GPUs)
	}
	hl, _ := h.Health(t.Context())
	if len(hl.GPUsMissing) != 0 || len(hl.GPUs) != len(gs) {
		t.Fatalf("Health %+v", hl)
	}
	u, _ := b.Usage(t.Context())
	if len(u.GPUs) == 1 {
		// The box runs nothing on the card: a measured 0.
		if u.GPUs[0].UUID != card.UUID || u.GPUs[0].Memory != (Metric{Prov: MetricMeasured}) {
			t.Fatalf("Usage.GPUs %+v", u.GPUs)
		}
	} else if !slices.Contains(u.NotMeasured, "gpu.memory") {
		t.Fatalf("Usage %+v has neither a GPU measure nor says not measured", u)
	}
	// Released: the card is free again.
	if _, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	if c, _ := h.Capacity(t.Context()); len(c.GPUs[i].Holders) != 0 {
		t.Fatalf("a released box still holds the card: %+v", c.GPUs[i])
	}
}

func TestAllSeesEveryCardAndClaimsNoScope(t *testing.T) {
	gs := realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{GPUs: []string{GPUAll}})
	out, code := gpuSh(t, b, "nvidia-smi -L")
	if code != 0 || strings.Count(out, "UUID: ") != len(gs) {
		t.Fatalf("nvidia-smi -L (exit %d): %s", code, out)
	}
	info, _ := b.Info(t.Context())
	if !slices.Contains(info.Provided.Guarantees, GDevGPU) || slices.Contains(info.Provided.Guarantees, GDevGPUScoped) || len(info.GPUs) != len(gs) {
		t.Fatalf("all: %+v %+v", info.Provided, info.GPUs)
	}
	if _, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, GPUs: []string{GPUAll}, Policy: &Policy{Require: []Guarantee{GDevGPUScoped}}}); err == nil {
		t.Fatal("all met a Require of dev.gpu-scoped")
	}
}

func TestAnUnknownGPUFailsCreate(t *testing.T) {
	realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	unknown := "GPU-00000000-0000-0000-0000-000000000000"
	_, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, GPUs: []string{unknown}, Env: []string{"PATH=/usr/bin:/bin"}})
	if err == nil || !strings.Contains(err.Error(), unknown) {
		t.Fatalf("an unknown UUID: %v", err)
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 0 {
		t.Fatalf("a box was left: %+v", bs)
	}
	if _, err := h.Resolve(t.Context(), Spec{Kind: KindBwrap, GPUs: []string{unknown}}); err == nil {
		t.Fatal("Resolve accepted an unknown UUID")
	}
	if _, err := Command(t.Context(), Spec{Kind: KindBwrap, GPUs: []string{GPUAll}}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Fatal("Command took Spec.GPUs")
	}
	if _, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindLima, GPUs: []string{GPUAll}}); err == nil {
		t.Fatal("lima took Spec.GPUs")
	}
}

func TestAGPUBoxCannotMknodACardItWasNotGiven(t *testing.T) {
	gs := realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	card := gs[len(gs)-1]
	b := acquire(t, h, Spec{GPUs: []string{card.UUID}})
	for _, o := range gs {
		for _, at := range []string{"/tmp/nv" + strconv.Itoa(o.Minor), "/dev/nvidia-mk" + strconv.Itoa(o.Minor)} {
			out, code := gpuSh(t, b, "mknod "+at+" c 195 "+strconv.Itoa(o.Minor)+" && : < "+at)
			if code == 0 {
				t.Fatalf("mknod %s of card %s worked in the box: %s", at, o.UUID, out)
			}
		}
	}
}

func TestExclusiveRefusesACardAHostProcessHoldsHere(t *testing.T) {
	gs := realGPUs(t)
	apps, err := hostGPUs.computeApps(t.Context())
	if err != nil {
		t.Skip(err)
	}
	i := slices.IndexFunc(gs, func(g GPU) bool {
		return slices.ContainsFunc(apps, func(a computeApp) bool { return a.uuid == g.UUID })
	})
	if i < 0 {
		t.Skip("no card here has a compute process (TestAnExclusiveCardAHostProcessHoldsIsBusyNamingThePid covers it)")
	}
	pid := apps[slices.IndexFunc(apps, func(a computeApp) bool { return a.uuid == gs[i].UUID })].pid
	h, _ := newTestHost(t, LocalHostConfig{})
	_, _, err = h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, GPUs: []string{gs[i].UUID}, GPUExclusive: true, Env: []string{"PATH=/usr/bin:/bin"}})
	if !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), strconv.Itoa(pid)) {
		t.Fatalf("exclusive on %s, which pid %d holds: %v", gs[i].UUID, pid, err)
	}
	// Shared boxes do not ask, and share.
	a := acquire(t, h, Spec{GPUs: []string{gs[i].UUID}})
	acquire(t, h, Spec{GPUs: []string{gs[i].UUID}})
	c, _ := h.Capacity(t.Context())
	if j := slices.IndexFunc(c.GPUs, func(s GPUState) bool { return s.UUID == gs[i].UUID }); j < 0 || len(c.GPUs[j].Holders) != 2 {
		t.Fatalf("two shared holders: %+v", c.GPUs)
	}
	_ = a
}

func TestADockerBoxWithOneCardSeesThatCard(t *testing.T) {
	gs := realGPUs(t)
	env := needDocker(t)
	// A glibc image: the driver's userspace is glibc's. Never pulled.
	const img = "ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
	if _, err := env.cli.run(t.Context(), nil, "image", "inspect", "--format", "{{.Id}}", img); err != nil {
		t.Skip("no " + img + " here (not pulled by tests)")
	}
	if _, miss := gpuUserspace(hostGPUs.smiPath()); len(miss) > 0 {
		t.Skipf("the host's NVIDIA userspace is not all here: %v", miss)
	}
	h := dockerHost(t, env, false, nil)
	card := gs[len(gs)-1]
	spec := dockerSpec(NetNone)
	spec.Image = img
	spec.GPUs = []string{card.UUID}
	b := acquireDocker(t, h, spec)
	out, code := gpuSh(t, b, dockerGPUBin+"/nvidia-smi -L")
	if code != 0 || strings.Count(out, "UUID: ") != 1 || !strings.Contains(out, card.UUID) {
		t.Fatalf("nvidia-smi -L in the container (exit %d): %s", code, out)
	}
	for _, o := range gs[:len(gs)-1] {
		node := "/dev/nvidia" + strconv.Itoa(o.Minor)
		if out, code := gpuSh(t, b, "test -e "+node+" || : < "+node); code == 0 {
			t.Fatalf("%s opens in the container: %s", node, out)
		}
		if out, code := gpuSh(t, b, "mknod /tmp/nv c 195 "+strconv.Itoa(o.Minor)+" && : < /tmp/nv"); code == 0 {
			t.Fatalf("mknod of %s worked in the container: %s", o.UUID, out)
		}
	}
	info, _ := b.Info(t.Context())
	if !slices.Contains(info.Provided.Guarantees, GDevGPU) || (len(gs) > 1 && !slices.Contains(info.Provided.Guarantees, GDevGPUScoped)) {
		t.Fatalf("docker Provided %+v", info.Provided)
	}
	if out, _ := gpuSh(t, b, "echo $LD_LIBRARY_PATH $CUDA_VISIBLE_DEVICES"); !strings.Contains(out, dockerGPULib) || !strings.Contains(out, card.UUID) {
		t.Fatalf("the container's env: %s", out)
	}
}

// TestTheRealHostsInventoryAgreesWithNvidiaSmi reads both, query only.
func TestTheRealHostsInventoryAgreesWithNvidiaSmi(t *testing.T) {
	gs := realGPUs(t)
	out, err := exec.Command(hostGPUs.smiPath(), "-L").Output()
	if err != nil {
		t.Skip(err)
	}
	if n := bytes.Count(out, []byte("UUID: ")); n != len(gs) {
		t.Fatalf("nvidia-smi -L lists %d, the inventory %d: %s", n, len(gs), out)
	}
	for _, g := range gs {
		if !bytes.Contains(out, []byte(g.UUID)) || g.ComputeCap == "" || g.MemoryTotal == 0 || g.Index < 0 {
			t.Fatalf("%+v", g)
		}
	}
}

// TestAGPUBoxWhoseCheckCannotRunClaimsNoGPU: the box's own check is the
// only source of dev.gpu and dev.gpu-scoped. With nvidia-smi hidden in
// the box the check cannot pass, so the box claims neither (whatever the
// probe said), and a Require of either fails Acquire closed.
func TestAGPUBoxWhoseCheckCannotRunClaimsNoGPU(t *testing.T) {
	gs := realGPUs(t)
	h, _ := newTestHost(t, LocalHostConfig{})
	card := gs[len(gs)-1]
	hide := []string{filepath.Dir(hostGPUs.smiPath())}
	b := acquire(t, h, Spec{GPUs: []string{card.UUID}, Hide: hide})
	info, _ := b.Info(t.Context())
	if slices.Contains(info.Provided.Guarantees, GDevGPU) || slices.Contains(info.Provided.Guarantees, GDevGPUScoped) ||
		info.Provided.Provenance[GDevGPU] != "" || info.Provided.Provenance[GDevGPUScoped] != "" {
		t.Fatalf("an unmeasured box claims a GPU: %+v", info.Provided)
	}
	for _, g := range []Guarantee{GDevGPU, GDevGPUScoped} {
		_, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, GPUs: []string{card.UUID}, Hide: hide,
			Env: []string{"PATH=/usr/bin:/bin"}, Policy: &Policy{Require: []Guarantee{g}}})
		if err == nil || !strings.Contains(err.Error(), string(g)) {
			t.Fatalf("a Require of %s met by an unmeasured box: %v", g, err)
		}
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 1 {
		t.Fatalf("a refused box was left: %d boxes", len(bs))
	}
	c, _ := h.Capacity(t.Context())
	if i := slices.IndexFunc(c.GPUs, func(s GPUState) bool { return s.UUID == card.UUID }); i < 0 || len(c.GPUs[i].Holders) != 1 {
		t.Fatalf("a refused box kept its hold: %+v", c.GPUs)
	}
}
