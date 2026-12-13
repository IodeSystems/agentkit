package isolation

// GPU exposure (design §14, Carl: v0.50.0, query AND compute level).
//
// A box with Spec.GPUs gets the NVIDIA cards it names and no other: their
// device nodes bound into its private /dev, the driver's shared control
// nodes beside them, and (bwrap) the other cards' /proc/driver/nvidia/gpus
// entries hidden. No NVML binding is linked in (the module has no
// third-party dependency, and NVML is a C library): the host's facts come
// from /proc/driver/nvidia/gpus/<pci>/information, cross-checked with the
// nvidia-smi CLI when it is present, and nothing here ever does more than
// QUERY a card (nvidia-smi -L / --query-*, an open of a node, a /proc read):
// a host's cards may be serving models.
//
// What scopes a box to its cards. The device nodes, nothing else:
//   - bwrap's /dev is a fresh tmpfs (--dev): only the nodes this file
//     --dev-binds are in it. Under cgroup v2 there is no devices file; the
//     device controller is an eBPF program a rootless user cannot attach,
//     so no cgroup rule backs this. The box cannot make a node of its own:
//     mknod of a character device needs CAP_MKNOD in the INITIAL user
//     namespace, and a box's user namespace is a child (measured: mknod of
//     195:0 is EPERM in a bwrap box and in a rootless docker container,
//     which keeps CAP_MKNOD in its own namespace and is refused anyway;
//     TestAGPUBoxCannotMknodACardItWasNotGiven). bwrap's --bind and
//     --ro-bind mount nodev, so a Spec.Mount of the host's /dev elsewhere
//     carries nodes that do not open; a docker bind is not nodev, so a
//     Mount of /dev (or a tree holding it) drops dev.gpu-scoped (gpuRule).
//     nvidia-modprobe (setuid, which can create nodes) gains nothing: bwrap
//     and docker both set no_new_privs.
//   - /proc/driver/nvidia/gpus is global even in a new pid namespace's
//     /proc, and NVML enumerates it. bwrap mounts a tmpfs over the
//     directory and binds back only the box's cards, so nvidia-smi in the
//     box lists exactly them by construction. Docker cannot (runc refuses
//     any mount inside /proc, and a rootless container has no
//     CAP_SYS_ADMIN to make one): there the other cards' entries stay
//     readable (their model, UUID and PCI address: facts, not access), and
//     dev.gpu-scoped rests on the measured listing alone.
//
// What is SHARED, a weaker boundary than the CPU sandbox: /dev/nvidiactl
// and /dev/nvidia-uvm are the same nodes in every GPU box (the driver's
// control and unified-memory interfaces; there is one of each per host),
// so a driver bug reachable through them is reachable from every GPU box.
// GPU memory is neither accounted nor limited (no MIG, no cgroup for it): a
// box with a card can allocate all of its memory, and the driver does not
// promise to scrub memory between processes. /dev/nvidia-uvm-tools (the
// profiling and event interface: counters, and the activity of every
// process on the card) is bound only with Spec.GPUProfiling.
// /dev/nvidia-caps (MIG and fabric capabilities) is never bound: MIG is out
// of scope, and a MIG-capable driver creates it with MIG off (this host's
// nvidia-cap1/2), so the scoped check counts card nodes only.
//
// Contention: two boxes naming one card SHARE it by default.
// Spec.GPUExclusive refuses a card another box holds, a card held shared,
// and a card a host process holds (nvidia-smi --query-compute-apps at
// Acquire; a query that cannot run refuses the request). Exclusive is among
// boxes and the host processes NVML shows at Acquire: a process that opens
// the card later is not prevented. dev.gpu-scoped is not exclusivity: it
// says what the box can reach, not who else can.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GPUAll is Spec.GPUs' one non-UUID value: every card on the host.
const GPUAll = "all"

const (
	// gpuProcDir is where the driver lists its cards, one directory per
	// PCI address, inside every box's /proc as on the host.
	gpuProcDir = "/proc/driver/nvidia/gpus"
	// dockerGPULib and dockerGPUBin are where a docker box gets the host's
	// driver userspace: an image's own library directories are its own,
	// and the driver's libraries must match the host's kernel module
	// exactly, so they are never the image's.
	dockerGPULib = "/usr/local/nvidia/lib64"
	dockerGPUBin = "/usr/local/nvidia/bin"
)

// GPU is one card as the host sees it: what a caller chooses by before
// Acquire (Probe.GPUs, Capacity.GPUs).
type GPU struct {
	// UUID is nvidia-smi -L's ("GPU-…"): the name Spec.GPUs takes.
	UUID string `json:"uuid"`
	Name string `json:"name,omitempty"`
	// ComputeCap is the CUDA compute capability ("8.6"); "" when nvidia-smi
	// could not say.
	ComputeCap string `json:"compute_cap,omitempty"`
	// Minor is the card's device minor: its node is /dev/nvidia<Minor>.
	Minor int `json:"minor"`
	// PCI is the bus address as the driver's /proc names it (0000:0a:00.0).
	PCI string `json:"pci"`
	// MemoryTotal is bytes; 0 when nvidia-smi could not say.
	MemoryTotal int64 `json:"memory_total,omitempty"`
	// Index is nvidia-smi's host index, -1 when unknown. It is NOT the
	// box's: inside, the box's cards are numbered from 0 (use UUIDs).
	Index int `json:"index"`
}

// GPUHolder is one box holding a card.
type GPUHolder struct {
	Box       string `json:"box"`
	Exclusive bool   `json:"exclusive,omitempty"`
}

// GPUState is a card with who holds it: Capacity's and Health's view.
type GPUState struct {
	GPU
	Holders []GPUHolder `json:"holders,omitempty"`
	// Missing is a card the host had and the driver no longer lists (it
	// fell off the bus, the driver was unloaded): Health only.
	Missing bool `json:"missing,omitempty"`
}

// GPUHold is one card a box holds (BoxInfo.GPUs).
type GPUHold struct {
	UUID      string `json:"uuid"`
	Exclusive bool   `json:"exclusive,omitempty"`
}

// GPUUsage is one card's use by a box: the GPU memory its processes hold
// now, as nvidia-smi --query-compute-apps reports it, matched to the box's
// processes by pid. Utilization is not reported: NVML has no per-process
// utilization without a sampling window (pmon), and a card's own figure is
// every box's and host process's together.
type GPUUsage struct {
	UUID   string `json:"uuid"`
	Memory Metric `json:"memory"`
	Pids   []int  `json:"pids,omitempty"`
}

// GPUBusyError is an exclusive request for a card that is held: by boxes
// (Boxes, with their mode) or by host processes NVML shows (Pids), or a
// shared request for a card a box holds exclusively. errors.Is(err,
// ErrBusy).
type GPUBusyError struct {
	UUID    string
	Holders []GPUHolder
	Pids    []int
}

func (e *GPUBusyError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "isolation: GPU %s is busy", e.UUID)
	for _, h := range e.Holders {
		mode := "shared"
		if h.Exclusive {
			mode = "exclusively"
		}
		fmt.Fprintf(&b, "; box %s holds it %s", h.Box, mode)
	}
	if len(e.Pids) > 0 {
		s := make([]string, len(e.Pids))
		for i, p := range e.Pids {
			s[i] = strconv.Itoa(p)
		}
		fmt.Fprintf(&b, "; host process(es) %s hold it (nvidia-smi --query-compute-apps)", strings.Join(s, ", "))
	}
	return b.String()
}

func (e *GPUBusyError) Is(target error) bool { return target == ErrBusy }

// checkGPUSpec refuses a GPU request that does not say one thing: "all"
// beside UUIDs, a UUID twice, something that is not a GPU UUID, or the
// exclusive and profiling switches with no card to apply them to. Whether
// each UUID is on this host is the plan's (it reads the host).
func checkGPUSpec(spec Spec) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: Spec.GPUs: %s", fmt.Sprintf(format, a...))
	}
	if len(spec.GPUs) == 0 {
		switch {
		case spec.GPUExclusive:
			return errors.New("isolation: Spec.GPUExclusive is set and Spec.GPUs names no card")
		case spec.GPUProfiling:
			return errors.New("isolation: Spec.GPUProfiling is set and Spec.GPUs names no card")
		}
		return nil
	}
	seen := map[string]bool{}
	for _, u := range spec.GPUs {
		switch {
		case u == GPUAll:
			if len(spec.GPUs) > 1 {
				return bad("%q is every card: it takes no UUID beside it (%v)", GPUAll, spec.GPUs)
			}
		case strings.HasPrefix(u, "MIG-"):
			return bad("%s is a MIG instance: MIG is not supported, name the card's GPU- UUID", u)
		case !gpuUUID(u):
			return bad("%q is not a GPU UUID (GPU-… as nvidia-smi -L prints it) or %q", u, GPUAll)
		}
		if seen[u] {
			return bad("%s is named twice", u)
		}
		seen[u] = true
	}
	return nil
}

// gpuUUID is "GPU-" and hex digits in dashed groups.
func gpuUUID(s string) bool {
	rest, ok := strings.CutPrefix(s, "GPU-")
	if !ok || rest == "" {
		return false
	}
	for _, c := range rest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-') {
			return false
		}
	}
	return true
}

// gpuSource is where a host's GPU facts are read: the real paths, or a
// test's fake tree and nvidia-smi.
type gpuSource struct {
	proc string // the driver's card list (gpuProcDir)
	dev  string // where the nodes are (/dev)
	pci  string // the PCI bus in sysfs, for a card with no driver
	// smi is nvidia-smi's path; "" looks it up.
	smi string
	// anyNode accepts a node that is not a character device (a test's
	// fake /dev, which cannot mknod).
	anyNode bool
}

// hostGPUs is the real host's source.
var hostGPUs = gpuSource{proc: gpuProcDir, dev: "/dev", pci: "/sys/bus/pci/devices"}

// smiPath is nvidia-smi, absolute (a bwrap box runs the host's at the same
// path), or "".
func (s gpuSource) smiPath() string {
	if s.smi != "" {
		if _, err := os.Stat(s.smi); err != nil {
			return ""
		}
		return s.smi
	}
	if p, err := exec.LookPath("nvidia-smi"); err == nil {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
	}
	for _, p := range []string{"/usr/bin/nvidia-smi", "/bin/nvidia-smi"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// smiTimeout bounds one host-side nvidia-smi query: one that hangs (a card
// fallen off the bus) must not hang an Acquire or a Health.
const smiTimeout = 15 * time.Second

// runSMI runs a QUERY on the host's nvidia-smi. Only --query-* and -L are
// ever passed: nothing here changes a card's state.
func (s gpuSource) runSMI(ctx context.Context, args ...string) ([]byte, error) {
	smi := s.smiPath()
	if smi == "" {
		return nil, errors.New("nvidia-smi is not installed")
	}
	ctx, cancel := context.WithTimeout(ctx, smiTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, smi, args...)
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %v: %s", smi, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// normPCI is a PCI address as the driver's /proc names it: lower case, a
// 4-digit domain (nvidia-smi prints 00000000:0A:00.0).
func normPCI(a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	dom, rest, ok := strings.Cut(a, ":")
	if !ok {
		return a
	}
	dom = strings.TrimLeft(dom, "0")
	for len(dom) < 4 {
		dom = "0" + dom
	}
	return dom + ":" + rest
}

// parseGPUInformation reads one card's information file ("Key: \t value"
// lines): its UUID, model, minor and bus location.
func parseGPUInformation(b []byte) (g GPU, pci string, err error) {
	g.Minor, g.Index = -1, -1
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Model":
			g.Name = v
		case "GPU UUID":
			g.UUID = v
		case "Device Minor":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				g.Minor = n
			}
		case "Bus Location":
			pci = normPCI(v)
		}
	}
	if !gpuUUID(g.UUID) || g.Minor < 0 {
		return g, pci, errors.New("no GPU UUID or Device Minor")
	}
	return g, pci, nil
}

// procGPUs is the driver's own list: every card's UUID, minor and PCI
// address, from /proc alone (no process run). No directory is no card.
func (s gpuSource) procGPUs() ([]GPU, error) {
	ents, err := os.ReadDir(s.proc)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []GPU
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(s.proc, e.Name(), "information"))
		if err != nil {
			return nil, err
		}
		g, loc, err := parseGPUInformation(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", filepath.Join(s.proc, e.Name(), "information"), err)
		}
		g.PCI = normPCI(e.Name())
		if loc != "" && loc != g.PCI {
			return nil, fmt.Errorf("%s says Bus Location %s", filepath.Join(s.proc, e.Name()), loc)
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Minor < out[j].Minor })
	for i := 1; i < len(out); i++ {
		if out[i].Minor == out[i-1].Minor || slices.ContainsFunc(out[:i], func(g GPU) bool { return g.UUID == out[i].UUID }) {
			return nil, fmt.Errorf("the driver lists minor %d or UUID %s twice", out[i].Minor, out[i].UUID)
		}
	}
	return out, nil
}

// gpuInventory is the host's cards, and why nvidia-smi could not add its
// facts when it could not.
type gpuInventory struct {
	gpus   []GPU
	smiErr error
}

// inventory is procGPUs cross-checked with nvidia-smi --query-gpu: every
// card nvidia-smi lists must be the driver's, at the same PCI address, or
// the inventory is an error (the two disagree on which node is which card,
// and a bind by it could hand a box the wrong one). A card nvidia-smi does
// not list (excluded, fallen off) keeps the driver's facts, Index -1.
func (s gpuSource) inventory(ctx context.Context) (gpuInventory, error) {
	gs, err := s.procGPUs()
	if err != nil || len(gs) == 0 {
		return gpuInventory{gpus: gs}, err
	}
	out, err := s.runSMI(ctx, "--query-gpu=uuid,pci.bus_id,name,compute_cap,memory.total,index", "--format=csv,noheader,nounits")
	if err != nil {
		return gpuInventory{gpus: gs, smiErr: err}, nil
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, ",")
		if len(f) != 6 {
			continue
		}
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		i := slices.IndexFunc(gs, func(g GPU) bool { return g.UUID == f[0] })
		if i < 0 {
			return gpuInventory{}, fmt.Errorf("nvidia-smi lists %s, which %s does not", f[0], s.proc)
		}
		if p := normPCI(f[1]); p != gs[i].PCI {
			return gpuInventory{}, fmt.Errorf("nvidia-smi puts %s at %s, the driver at %s", f[0], p, gs[i].PCI)
		}
		if f[2] != "" {
			gs[i].Name = f[2]
		}
		if f[3] != "" && f[3] != "[N/A]" {
			gs[i].ComputeCap = f[3]
		}
		if mib, err := strconv.ParseInt(f[4], 10, 64); err == nil {
			gs[i].MemoryTotal = mib << 20
		}
		if n, err := strconv.Atoi(f[5]); err == nil {
			gs[i].Index = n
		}
	}
	return gpuInventory{gpus: gs}, nil
}

// computeApp is one process holding a card, as nvidia-smi sees it (host
// pids: it runs on the host).
type computeApp struct {
	pid  int
	uuid string
	mem  int64 // bytes
}

// computeApps is nvidia-smi --query-compute-apps: every process holding
// a card now. A QUERY: it never touches the processes.
func (s gpuSource) computeApps(ctx context.Context) ([]computeApp, error) {
	out, err := s.runSMI(ctx, "--query-compute-apps=pid,used_memory,gpu_uuid", "--format=csv,noheader,nounits")
	if err != nil {
		return nil, err
	}
	var apps []computeApp
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" || strings.Contains(line, "No running") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) != 3 {
			return nil, fmt.Errorf("nvidia-smi --query-compute-apps: %q is not pid, used_memory, gpu_uuid", line)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil {
			return nil, fmt.Errorf("nvidia-smi --query-compute-apps: pid %q", f[0])
		}
		mib, _ := strconv.ParseInt(strings.TrimSpace(f[1]), 10, 64) // [N/A] counts 0
		apps = append(apps, computeApp{pid: pid, mem: mib << 20, uuid: strings.TrimSpace(f[2])})
	}
	return apps, nil
}

// nvidiaOnBus reports an NVIDIA display controller on the PCI bus: a card
// whose driver is missing, which is what makes a Missing token worth
// saying (a host with no card lacks nothing).
func (s gpuSource) nvidiaOnBus() bool {
	ents, err := os.ReadDir(s.pci)
	if err != nil {
		return false
	}
	for _, e := range ents {
		v, _ := os.ReadFile(filepath.Join(s.pci, e.Name(), "vendor"))
		c, _ := os.ReadFile(filepath.Join(s.pci, e.Name(), "class"))
		if strings.TrimSpace(string(v)) == "0x10de" && strings.HasPrefix(strings.TrimSpace(string(c)), "0x03") {
			return true
		}
	}
	return false
}

// isNode reports a character device at p (any file, for a test's fake).
func (s gpuSource) isNode(p string) bool {
	fi, err := os.Stat(p)
	if err != nil {
		return false
	}
	return s.anyNode || fi.Mode()&fs.ModeCharDevice != 0
}

// gpuNode is one device node: the host's, and where the box sees it.
type gpuNode struct{ src, dst string }

// gpuPlan is a box's GPU binding, resolved on the host: which cards,
// which nodes, which /proc entries, which userspace (docker).
type gpuPlan struct {
	cards  []GPU // the box's, in the Spec's order (every card's for "all")
	others []GPU // the host's other cards: what dev.gpu-scoped checks
	all    bool
	nodes  []gpuNode
	// proc is the driver's card list on the host, for the binds back.
	proc string
	smi  string // the host's nvidia-smi
	// libs is the driver userspace bound into a docker box (gpuUserspace).
	libs []gpuNode
}

// uuids is the box's cards' UUIDs, in order.
func (p *gpuPlan) uuids() []string {
	out := make([]string, len(p.cards))
	for i, c := range p.cards {
		out[i] = c.UUID
	}
	return out
}

// plan resolves spec's GPUs on this host: nil with none. An unknown UUID,
// a host with no card, a missing control node or card node fails it,
// naming what: never another card in its place.
func (s gpuSource) plan(ctx context.Context, spec Spec) (*gpuPlan, error) {
	if err := checkGPUSpec(spec); err != nil || len(spec.GPUs) == 0 {
		return nil, err
	}
	inv, err := s.inventory(ctx)
	if err != nil {
		return nil, fmt.Errorf("isolation: Spec.GPUs: the host's GPUs: %w", err)
	}
	if len(inv.gpus) == 0 {
		return nil, fmt.Errorf("isolation: Spec.GPUs: this host has no NVIDIA GPU (%s lists none)", s.proc)
	}
	p := &gpuPlan{proc: s.proc, smi: s.smiPath(), all: spec.GPUs[0] == GPUAll}
	if p.all {
		p.cards = slices.Clone(inv.gpus)
	} else {
		for _, u := range spec.GPUs {
			i := slices.IndexFunc(inv.gpus, func(g GPU) bool { return g.UUID == u })
			if i < 0 {
				have := make([]string, len(inv.gpus))
				for j, g := range inv.gpus {
					have[j] = g.UUID
				}
				return nil, fmt.Errorf("isolation: Spec.GPUs: %s is not a GPU on this host (it has %s)", u, strings.Join(have, ", "))
			}
			p.cards = append(p.cards, inv.gpus[i])
		}
	}
	for _, g := range inv.gpus {
		if !slices.ContainsFunc(p.cards, func(c GPU) bool { return c.UUID == g.UUID }) {
			p.others = append(p.others, g)
		}
	}
	node := func(name string, need bool, why string) error {
		src := filepath.Join(s.dev, name)
		if !s.isNode(src) {
			if need {
				return fmt.Errorf("isolation: Spec.GPUs: %s is not a device node here (%s)", src, why)
			}
			return nil
		}
		p.nodes = append(p.nodes, gpuNode{src, "/dev/" + name})
		return nil
	}
	if err := node("nvidiactl", true, "the NVIDIA driver is not loaded"); err != nil {
		return nil, err
	}
	// CUDA needs the unified-memory node; it exists once nvidia-uvm is
	// loaded and its node made (nvidia-modprobe -u -c=0, or any CUDA
	// program run once on the host). A box cannot make it.
	if err := node("nvidia-uvm", true, "nvidia-uvm is not loaded or its node not made: run nvidia-modprobe -u -c=0 on the host"); err != nil {
		return nil, err
	}
	if spec.GPUProfiling {
		if err := node("nvidia-uvm-tools", true, "Spec.GPUProfiling needs it"); err != nil {
			return nil, err
		}
	}
	if err := node("nvidia-modeset", false, ""); err != nil {
		return nil, err
	}
	for _, c := range p.cards {
		if err := node("nvidia"+strconv.Itoa(c.Minor), true, "card "+c.UUID+"'s node"); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// planOf is spec's plan: the host's (Acquire resolved it and holds its
// cards), else resolved now from the real host (a driver started alone).
func planOf(spec Spec) (*gpuPlan, error) {
	if spec.gpu != nil || len(spec.GPUs) == 0 {
		return spec.gpu, nil
	}
	return hostGPUs.plan(context.Background(), spec)
}

// bwrapGPUArgs are the box's GPU binds, after --dev and --proc: each node
// --dev-bind (bwrap's --bind is nodev), then the driver's card list
// replaced by a tmpfs holding only the box's cards' entries (bound from
// the host's list: bwrap reads bind sources from the host's root). None
// without a plan: a box with no GPUs has an argv with no trace of one.
func bwrapGPUArgs(p *gpuPlan) []string {
	if p == nil {
		return nil
	}
	var a []string
	for _, n := range p.nodes {
		a = append(a, "--dev-bind", n.src, n.dst)
	}
	a = append(a, "--tmpfs", gpuProcDir)
	for _, c := range p.cards {
		a = append(a, "--ro-bind", filepath.Join(p.proc, c.PCI), filepath.Join(gpuProcDir, c.PCI))
	}
	return a
}

// dockerGPUArgs are the box container's GPU flags: --device per node and
// the host's driver userspace, read-only, at dockerGPULib/dockerGPUBin.
// There is no /proc hiding: runc refuses a mount inside /proc.
func dockerGPUArgs(p *gpuPlan) []string {
	if p == nil {
		return nil
	}
	var a []string
	for _, n := range p.nodes {
		a = append(a, "--device", n.src+":"+n.dst+":rw")
	}
	for _, l := range p.libs {
		a = append(a, "--mount", "type=bind,src="+l.src+",dst="+l.dst+",readonly")
	}
	return a
}

// gpuEnv is env with the GPU box's own variables, each only where the
// Spec does not set it (the caller wins): CUDA_DEVICE_ORDER=PCI_BUS_ID and
// CUDA_VISIBLE_DEVICES=the box's UUIDs, so CUDA's numbering is the bus
// order and names only the box's cards; for docker, LD_LIBRARY_PATH to the
// bound userspace. Inside a box the cards renumber from 0 (the only card
// is device 0): a host index passed in names the wrong card or none, so
// name cards by UUID. CUDA_VISIBLE_DEVICES is a convenience, not the
// wall: the wall is the nodes and the hidden /proc entries.
func gpuEnv(env []string, p *gpuPlan, k Kind) []string {
	if p == nil {
		return env
	}
	has := func(key string) bool {
		return slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, key+"=") })
	}
	out := slices.Clone(env)
	if !has("CUDA_DEVICE_ORDER") {
		out = append(out, "CUDA_DEVICE_ORDER=PCI_BUS_ID")
	}
	if !has("CUDA_VISIBLE_DEVICES") {
		out = append(out, "CUDA_VISIBLE_DEVICES="+strings.Join(p.uuids(), ","))
	}
	if k == KindDocker && !has("LD_LIBRARY_PATH") {
		out = append(out, "LD_LIBRARY_PATH="+dockerGPULib)
	}
	return out
}

// gpuLibs are the driver libraries a docker box gets: libcuda and NVML
// required; the libraries libcuda dlopens for JIT and compilation when the
// host has them. Their own dependencies are glibc's (libc, libm, libdl,
// libpthread, librt), which the IMAGE provides: a musl image runs none of
// it, and its box's dev.gpu check fails. libcudadebugger is left out, as
// uvm-tools is: debugging is not compute.
var gpuLibs = []struct {
	soname   string // the name the box sees; a "*" is the driver version
	required bool
}{
	{"libcuda.so.1", true},
	{"libnvidia-ml.so.1", true},
	{"libnvidia-ptxjitcompiler.so.1", false},
	{"libnvidia-nvvm.so.4", false},
	{"libnvidia-gpucomp.so.*", false},
	{"libnvidia-tileiras.so.1", false},
}

// gpuUserspace finds the host's driver userspace for a docker box:
// nvidia-container-cli list when it is installed (the toolkit's own
// list), else ldconfig -p, else the distros' library directories. missing
// is the required pieces not found, as Missing tokens (lib:, bin:).
func gpuUserspace(smi string) (files []gpuNode, missing []string) {
	found := map[string]string{} // soname → host path
	if cli, err := exec.LookPath("nvidia-container-cli"); err == nil {
		if out, err := exec.Command(cli, "list", "--libraries").Output(); err == nil {
			for _, f := range strings.Fields(string(out)) {
				addLib(found, filepath.Base(f), f)
			}
		}
	}
	if len(found) == 0 {
		for _, ld := range []string{"/sbin/ldconfig", "/usr/sbin/ldconfig"} {
			out, err := exec.Command(ld, "-p").Output()
			if err == nil {
				for name, path := range parseLdconfig(out, runtime.GOARCH) {
					addLib(found, name, path)
				}
				break
			}
		}
	}
	if len(found) == 0 {
		for _, dir := range []string{"/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib", "/lib64"} {
			ents, _ := os.ReadDir(dir)
			for _, e := range ents {
				addLib(found, e.Name(), filepath.Join(dir, e.Name()))
			}
		}
	}
	for _, l := range gpuLibs {
		path, name := "", l.soname
		if pre, ok := strings.CutSuffix(l.soname, "*"); ok {
			for n, p := range found {
				if strings.HasPrefix(n, pre) && (name == l.soname || n > name) {
					path, name = p, n
				}
			}
		} else {
			path = found[l.soname]
		}
		real, err := filepath.EvalSymlinks(path)
		if path == "" || err != nil {
			if l.required {
				missing = append(missing, "lib:"+l.soname)
			}
			continue
		}
		files = append(files, gpuNode{real, filepath.Join(dockerGPULib, name)})
	}
	if smi == "" {
		missing = append(missing, "bin:nvidia-smi")
	} else if real, err := filepath.EvalSymlinks(smi); err == nil {
		files = append(files, gpuNode{real, filepath.Join(dockerGPUBin, "nvidia-smi")})
	}
	return files, missing
}

// addLib records a library by its soname-shaped name, first one wins.
func addLib(found map[string]string, name, path string) {
	if _, ok := found[name]; !ok && strings.HasPrefix(name, "lib") && strings.Contains(name, ".so") {
		found[name] = path
	}
}

// parseLdconfig is ldconfig -p's libraries for arch ("\tlibcuda.so.1
// (libc6,x86-64) => /usr/lib/…/libcuda.so.1"): only this arch's (a
// multilib host lists i386 copies too).
func parseLdconfig(out []byte, goarch string) map[string]string {
	tag := map[string]string{"amd64": "x86-64", "arm64": "AArch64"}[goarch]
	m := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		left, path, ok := strings.Cut(line, "=>")
		if !ok {
			continue
		}
		name, attrs, _ := strings.Cut(strings.TrimSpace(left), " ")
		if tag != "" && !strings.Contains(attrs, tag) {
			continue
		}
		if _, ok := m[name]; !ok {
			m[name] = strings.TrimSpace(path)
		}
	}
	return m
}

// probeGPUs adds the host's GPU facts to a driver's probe: the cards
// (Probe.GPUs, so a caller can choose before Acquire, whatever box it
// asks for), and dev.gpu and dev.gpu-scoped when this driver could bind
// them here. The claim is the HOST's: a box gets either only after its own
// check (measureGPUs). Missing tokens only when a card is there to use: a
// host with no NVIDIA card lacks nothing.
func (s gpuSource) probeGPUs(p *Probe, docker bool) {
	detail := func(v string) {
		if p.Detail == nil {
			p.Detail = map[string]string{}
		}
		p.Detail["gpu"] = v
	}
	inv, err := s.inventory(context.Background())
	if err != nil {
		detail("the host's GPUs cannot be read: " + err.Error())
		return
	}
	p.GPUs = inv.gpus
	var miss []string
	if !s.isNode(filepath.Join(s.dev, "nvidiactl")) {
		miss = append(miss, "dev:/dev/nvidiactl")
	}
	if s.smiPath() == "" {
		miss = append(miss, "bin:nvidia-smi")
	}
	if len(inv.gpus) == 0 {
		if s.nvidiaOnBus() {
			p.Missing = append(p.Missing, miss...)
			detail("an NVIDIA card is on the PCI bus and the driver lists none: install and load the NVIDIA driver")
		}
		return
	}
	if !s.isNode(filepath.Join(s.dev, "nvidia-uvm")) {
		miss = append(miss, "dev:/dev/nvidia-uvm")
	}
	if docker {
		_, lm := gpuUserspace(s.smiPath())
		for _, m := range lm {
			if !slices.Contains(miss, m) {
				miss = append(miss, m)
			}
		}
	}
	if len(miss) > 0 {
		p.Missing = append(p.Missing, miss...)
		detail("dev.gpu needs " + strings.Join(miss, ", "))
		return
	}
	if inv.smiErr != nil {
		detail("nvidia-smi does not answer, so no box's GPU check can pass: " + inv.smiErr.Error())
		return
	}
	p.Guarantees = append(p.Guarantees, GDevGPU, GDevGPUScoped)
	detail(strconv.Itoa(len(inv.gpus)) + " NVIDIA GPU(s); a box claims dev.gpu and dev.gpu-scoped only after its own check")
}

// gpuRule is p for a box with spec as far as GPUs go (forBox): no GPUs, no
// GPU claim; GPUs on a kind with no passthrough (lima, landlock, seatbelt,
// host), or one whose probe found no way to bind them here, makes it
// unavailable for the box; "all" never claims dev.gpu-scoped (there is no
// other card to be scoped from, so the claim says nothing; the safe
// reading is no claim); and a Mount, Overlay or Tree that is or holds
// /dev drops dev.gpu-scoped (a docker bind is not nodev).
func gpuRule(p Probe, spec Spec) Probe {
	if !p.Available {
		return p
	}
	drop := func(gs ...Guarantee) {
		if !slices.ContainsFunc(p.Guarantees, func(g Guarantee) bool { return slices.Contains(gs, g) }) {
			return
		}
		p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return slices.Contains(gs, g) })
		p.Provenance = maps2Drop(p.Provenance, gs)
		p.Basis = maps2Drop(p.Basis, gs)
	}
	if len(spec.GPUs) == 0 {
		drop(GDevGPU, GDevGPUScoped)
		return p
	}
	if p.Kind != KindBwrap && p.Kind != KindDocker {
		p.Available = false
		p.Reason = fmt.Sprintf("Spec.GPUs: a %s box has no GPU passthrough (bwrap and docker-rootless do)", p.Kind)
		return p
	}
	if !slices.Contains(p.Guarantees, GDevGPU) {
		p.Available = false
		p.Reason = "Spec.GPUs: " + cmpOr(p.Detail["gpu"], "this host has no NVIDIA GPU")
		return p
	}
	if spec.GPUs[0] == GPUAll {
		drop(GDevGPUScoped)
	}
	srcs := []string{spec.Tree}
	for _, m := range spec.Mounts {
		srcs = append(srcs, m.Src)
	}
	for _, o := range spec.Overlays {
		srcs = append(srcs, o.Lower)
	}
	for _, s := range srcs {
		if s != "" && (under(real(s), "/dev") || under("/dev", real(s))) {
			drop(GDevGPUScoped)
		}
	}
	return p
}

func maps2Drop[V any](m map[Guarantee]V, gs []Guarantee) map[Guarantee]V {
	if m == nil {
		return nil
	}
	out := make(map[Guarantee]V, len(m))
	for g, v := range m {
		if !slices.Contains(gs, g) {
			out[g] = v
		}
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// gpuSMIInBox is where the box's nvidia-smi is: the host's own path in a
// bwrap box (its / is the host's, read-only), the bound copy in docker.
func gpuSMIInBox(p *gpuPlan, k Kind) string {
	if k == KindDocker {
		return filepath.Join(dockerGPUBin, "nvidia-smi")
	}
	return p.smi
}

// measureGPUs is the box's own GPU check, run in the box once it is up:
// nvidia-smi -L inside must exit 0 and list every one of the box's cards
// (dev.gpu); dev.gpu-scoped also needs the list to be EXACTLY them and no
// other card's /dev/nvidia<minor> to be in the box (absent, so it cannot
// be opened). Card nodes only: /dev/nvidia-caps is not a card. It never
// claims dev.gpu-scoped for "all". It returns what it measured and the
// basis: what it saw.
func measureGPUs(ctx context.Context, sc Scope, p *gpuPlan, k Kind) (dev, scoped bool, basis string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out, errb syncBuffer
	ex := ExecSpec{Argv: []string{gpuSMIInBox(p, k), "-L"}, Stdout: &out, Stderr: &errb, Timeout: 30 * time.Second}
	if k == KindDocker {
		ex.Env = []string{"LD_LIBRARY_PATH=" + dockerGPULib}
	}
	proc, err := sc.Exec(ctx, ex)
	if err != nil {
		return false, false, "the box could not run nvidia-smi: " + err.Error()
	}
	st, err := proc.Wait()
	if err != nil {
		return false, false, "nvidia-smi in the box: " + err.Error()
	}
	if st.Code != 0 {
		return false, false, fmt.Sprintf("nvidia-smi -L in the box exited %d: %s", st.Code, strings.TrimSpace(errb.String()+" "+out.String()))
	}
	listed := smiListed(out.String())
	want := p.uuids()
	for _, u := range want {
		if !slices.Contains(listed, u) {
			return false, false, fmt.Sprintf("nvidia-smi -L in the box does not list %s (it lists %v)", u, listed)
		}
	}
	basis = "nvidia-smi -L in the box listed " + strings.Join(listed, ", ")
	if p.all {
		return true, false, basis
	}
	if len(listed) != len(want) {
		return true, false, basis + fmt.Sprintf(", more than its %d card(s)", len(want))
	}
	for _, o := range p.others {
		node := "/dev/nvidia" + strconv.Itoa(o.Minor)
		if _, err := sc.Stat(ctx, node); !errors.Is(err, ErrNotFound) {
			return true, false, basis + "; " + node + " (" + o.UUID + ") is in the box"
		}
	}
	return true, true, basis + "; no other card's node is in the box"
}

// smiListed is the UUIDs in nvidia-smi -L's lines ("GPU 0: … (UUID: GPU-…)").
func smiListed(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		_, rest, ok := strings.Cut(line, "(UUID: ")
		if !ok {
			continue
		}
		u, _, _ := strings.Cut(rest, ")")
		out = append(out, strings.TrimSpace(u))
	}
	return out
}

// syncBuffer is a bytes.Buffer safe for the exec's stream writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// withGPUMeasure is pv with the GPU claims replaced by what the box's own
// check measured: a claim the check did not make is dropped with its
// provenance, one it made is Probed with what it saw as its Basis.
func withGPUMeasure(pv Provided, dev, scoped bool, basis string) Provided {
	keep := map[Guarantee]bool{GDevGPU: dev, GDevGPUScoped: scoped}
	pv.Guarantees = slices.DeleteFunc(slices.Clone(pv.Guarantees), func(g Guarantee) bool {
		ok, gpu := keep[g]
		return gpu && !ok
	})
	pv.Provenance = maps2Drop(pv.Provenance, nil)
	if pv.Provenance == nil {
		pv.Provenance = map[Guarantee]Provenance{}
	}
	pv.Basis = maps2Drop(pv.Basis, nil)
	for g, ok := range keep {
		if !ok || !slices.Contains(pv.Guarantees, g) {
			delete(pv.Provenance, g)
			delete(pv.Basis, g)
			continue
		}
		pv.Provenance[g] = Probed
		if pv.Basis == nil {
			pv.Basis = map[Guarantee]string{}
		}
		pv.Basis[g] = basis
	}
	return pv
}

// ---- the host's ledger: who holds which card ------------------------

// gpuLedger is a LocalHost's holds, by UUID.
type gpuLedger struct {
	mu    sync.Mutex
	holds map[string][]GPUHolder
	// known is every card the host has seen, for Health's missing ones.
	known []GPU
}

// hold takes p's cards for box, all or none. Shared (the default) is
// refused only by an exclusive holder; exclusive by any holder, and by any
// host process NVML shows on the card (src.computeApps; a query that
// cannot run refuses it: a card is never assumed free).
func (l *gpuLedger) hold(ctx context.Context, src gpuSource, box string, p *gpuPlan, exclusive bool) ([]GPUHold, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range p.cards {
		hs := l.holds[c.UUID]
		if exclusive && len(hs) > 0 || slices.ContainsFunc(hs, func(h GPUHolder) bool { return h.Exclusive }) {
			return nil, &GPUBusyError{UUID: c.UUID, Holders: slices.Clone(hs)}
		}
	}
	if exclusive {
		apps, err := src.computeApps(ctx)
		if err != nil {
			return nil, fmt.Errorf("isolation: Spec.GPUExclusive: whether a host process holds the card cannot be told (%v): an exclusive card is refused unless it is known free", err)
		}
		for _, c := range p.cards {
			var pids []int
			for _, a := range apps {
				if a.uuid == c.UUID && !slices.Contains(pids, a.pid) {
					pids = append(pids, a.pid)
				}
			}
			if len(pids) > 0 {
				return nil, &GPUBusyError{UUID: c.UUID, Pids: pids}
			}
		}
	}
	if l.holds == nil {
		l.holds = map[string][]GPUHolder{}
	}
	var out []GPUHold
	for _, c := range p.cards {
		l.holds[c.UUID] = append(l.holds[c.UUID], GPUHolder{Box: box, Exclusive: exclusive})
		out = append(out, GPUHold{UUID: c.UUID, Exclusive: exclusive})
		if !slices.ContainsFunc(l.known, func(g GPU) bool { return g.UUID == c.UUID }) {
			l.known = append(l.known, c)
		}
	}
	return out, nil
}

// free drops every hold of box (idempotent).
func (l *gpuLedger) free(box string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for u, hs := range l.holds {
		hs = slices.DeleteFunc(hs, func(h GPUHolder) bool { return h.Box == box })
		if len(hs) == 0 {
			delete(l.holds, u)
		} else {
			l.holds[u] = hs
		}
	}
}

// states is gs with their holders; known cards absent from gs are added,
// Missing (Health's).
func (l *gpuLedger) states(gs []GPU, markMissing bool) []GPUState {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, g := range gs {
		if !slices.ContainsFunc(l.known, func(k GPU) bool { return k.UUID == g.UUID }) {
			l.known = append(l.known, g)
		}
	}
	var out []GPUState
	for _, g := range gs {
		out = append(out, GPUState{GPU: g, Holders: slices.Clone(l.holds[g.UUID])})
	}
	if markMissing {
		for _, k := range l.known {
			if !slices.ContainsFunc(gs, func(g GPU) bool { return g.UUID == k.UUID }) {
				out = append(out, GPUState{GPU: k, Holders: slices.Clone(l.holds[k.UUID]), Missing: true})
			}
		}
	}
	return out
}

// gpuUsage is box's per-card GPU memory: the compute apps whose pids are
// the box's. Not measured (Usage.NotMeasured "gpu.memory"), never 0, when
// nvidia-smi cannot be asked or the box's processes cannot be listed.
func gpuUsage(ctx context.Context, src gpuSource, holds []GPUHold, pids func() []int, u *Usage) {
	if len(holds) == 0 {
		return
	}
	if pids == nil {
		u.NotMeasured = append(u.NotMeasured, "gpu.memory")
		return
	}
	apps, err := src.computeApps(ctx)
	if err != nil {
		u.NotMeasured = append(u.NotMeasured, "gpu.memory")
		return
	}
	mine := pids()
	for _, h := range holds {
		g := GPUUsage{UUID: h.UUID, Memory: Metric{Prov: MetricMeasured}}
		for _, a := range apps {
			if a.uuid == h.UUID && slices.Contains(mine, a.pid) {
				g.Memory.Value += a.mem
				g.Pids = append(g.Pids, a.pid)
			}
		}
		u.GPUs = append(u.GPUs, g)
	}
}

// requiredGPU is the GPU guarantees spec's policy or the host's floor
// requires: what a box whose own check did not measure them must not run
// with.
func requiredGPU(spec Spec, floor Policy) []Guarantee {
	var req []Guarantee
	if spec.Policy != nil {
		req = append(req, spec.Policy.Require...)
	}
	req = append(req, floor.Require...)
	return slices.DeleteFunc(req, func(g Guarantee) bool { return g != GDevGPU && g != GDevGPUScoped })
}
