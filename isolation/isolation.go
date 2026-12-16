package isolation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kind names an isolation provider. Every kind but seatbelt presents the
// same Linux interface inside.
type Kind string

const (
	// KindLandlock: the host's userland with writes scoped by Landlock (no
	// namespaces; reads stay open). ~0 start.
	KindLandlock Kind = "landlock"
	// KindBwrap: bubblewrap (user, pid, mount, ipc, uts namespaces) inside a
	// pasta network namespace. ~0.1 s start. aw4's local default.
	KindBwrap Kind = "bwrap"
	// KindDocker: rootless docker only (a root socket is refused; no docker
	// socket is ever mounted in). A container of a pinned image (docker.go);
	// ~1.5 s start, more with egress (a holder and its table first).
	KindDocker Kind = "docker-rootless"
	// KindLima: a lima/vz Linux VM (macOS), the host's own arch.
	KindLima Kind = "lima"
	// KindSeatbelt: macOS sandbox-exec. Not Linux inside.
	KindSeatbelt Kind = "seatbelt"
	// KindHost: no isolation, the owner's explicit choice: the box agent as
	// a plain child (hostdriver.go), claiming env.clean and what the host's
	// Declaration says. Resolve never picks it unless a Spec's Kind, its
	// Policy.Providers or the host owner's Floor.Providers names it.
	KindHost Kind = "host"
)

// Mount is one path the box sees from the host. Src and Dst are absolute;
// Dst defaults to Src. A missing Src is an error at Create, not a skip.
//
// A Mount under a hidden directory is the way to hand a box ONE thing
// from it, and only that (bwrap; tested by
// TestAMountUnderTheHiddenHomeShowsOnlyItself): a toolchain at
// ~/.local/go is visible at its path, read-only unless RW, while its
// siblings (~/.local/share, ~/.ssh) and the rest of $HOME stay empty. The
// hidden directory is a tmpfs mounted FIRST and the Mount is bound over it
// after (bwrapArgv: hiding, then orderedBinds), so the bind is the only
// host content on that tmpfs; the parents bwrap creates to reach it
// (~/.local) are empty directories of the box's own tmpfs, writable by
// the box and gone with it.
type Mount struct {
	Src string `json:"src"`
	Dst string `json:"dst,omitempty"`
	RW  bool   `json:"rw,omitempty"`
}

// Overlay is a read-only lower seen at Dst through an overlay whose upper is
// the box's own tmpfs: writes land in the box and are gone with it, the
// lower is never written (cache.no-poison for a module cache).
type Overlay struct {
	Lower string `json:"lower"`
	Dst   string `json:"dst"`
}

// Limits are cgroup v2 limits. Zero is unset. Sizes are bytes. Limits that
// are set and cannot be applied fail Create (fail closed).
type Limits struct {
	MemoryHigh int64 `json:"memory_high,omitempty"`
	MemoryMax  int64 `json:"memory_max,omitempty"`
	// CPUWeight is cpu.weight, 1..10000 (100 is the kernel default): a
	// SHARE among the box's cgroup's siblings when the CPU is contended,
	// not a cap. It is written on the box's own cgroup, so the siblings it
	// competes with are the other boxes made under the same CgroupParent
	// (with a docker box: the other containers in its slice). A box alone
	// under its parent gets nothing from it: to weigh a session's boxes
	// against the rest of the machine, give the session a parent of its own
	// (DelegatedCgroup) and set cpu.weight on that parent, which competes
	// with ITS siblings. For a ceiling that holds on an idle machine too,
	// use CPUMax.
	CPUWeight int64 `json:"cpu_weight,omitempty"`
	// Pids is pids.max.
	Pids int64 `json:"pids,omitempty"`
	// CPUMax is cpu.max as thousandths of a CPU: 1500 lets the box use one
	// and a half CPUs' worth of time per period, however idle the machine
	// (a quota of 150 ms per 100 ms period, spread over any number of
	// cores). Thousandths keep it an exact integer like every other field;
	// the least the kernel takes is 10 (a 1 ms quota). docker: --cpus.
	CPUMax int64 `json:"cpu_max,omitempty"`
}

// IsZero is true when no limit is set.
func (l Limits) IsZero() bool { return l == Limits{} }

// String is the limits set, as an Access Target names them
// ("memory_max=1073741824 pids=64"); "" when none is.
func (l Limits) String() string {
	var parts []string
	for _, f := range limitFields(l) {
		if f.v != 0 {
			parts = append(parts, f.name+"="+strconv.FormatInt(f.v, 10))
		}
	}
	return strings.Join(parts, " ")
}

// Spec is what an engine asks for when it creates a box: policy, decided by
// the engine, applied by a provider.
type Spec struct {
	// Kind picks the provider outright; else Policy resolves it (Resolve).
	// One of them is required: there is no library default policy (a
	// baseline is the implementor's: aw4's sandbox, dun.json).
	Kind   Kind    `json:"kind,omitempty"`
	Policy *Policy `json:"policy,omitempty"`

	// Tree is the directory the box works in, read-write at the same path.
	// When it holds .git (a directory, or a worktree's gitdir file),
	// fs.git-ro applies: hooks, config, refs and the files that redirect
	// git (.git, commondir, gitdir, config.worktree) read-only; the object
	// store and a worktree's own gitdir (index, HEAD) read-write (gitro.go,
	// which also says what a host's git must not trust in a tree a box
	// wrote). Which directory is the tree is the caller's choice.
	Tree string `json:"tree,omitempty"`
	// Mounts are extra binds, read-only unless RW.
	Mounts []Mount `json:"mounts,omitempty"`
	// Overlays are read-only lowers with a per-box upper.
	Overlays []Overlay `json:"overlays,omitempty"`
	// Hide is extra directories emptied, on top of the provider's own (for
	// bwrap: /home, /run, /tmp, /mnt, /media, /srv, /var/tmp and $HOME).
	Hide []string `json:"hide,omitempty"`

	// Network is the preset (default NetEgress); Rules refine it, first
	// match wins, the preset is the tail (network.go).
	Network Network `json:"network,omitempty"`
	Rules   []Rule  `json:"rules,omitempty"`
	// Expose is box endpoints published at start (as Box.Publish).
	Expose []Publish `json:"expose,omitempty"`
	// Uses is other boxes' (or hosts') endpoints this box consumes, each
	// a local port, a name and config inside (endpoint.go).
	Uses []Use `json:"uses,omitempty"`
	// HostPorts are host loopback TCP ports the box reaches at 127.0.0.1:
	// shorthand for egress allow rules to loopback. Only with NetEgress.
	HostPorts []int `json:"host_ports,omitempty"`
	// Broker is the egress broker routes the box may use, by name
	// (broker.go): the host defines them (LocalHostConfig.Broker), the
	// box sends plain HTTP to $ISOLATION_BROKER/<route>/... and the host
	// makes the upstream call with the credential, which the box never
	// holds. bwrap, docker and lima; a name the host lacks is refused.
	Broker []string `json:"broker,omitempty"`

	Limits Limits `json:"limits,omitempty"`
	// CgroupParent is a delegated cgroup v2 directory the box's own cgroup
	// is made IN (a child, so the parent's memory.peak still counts the box:
	// aw4 passes its session's cgroup). The box's first process is cloned
	// straight into it (clone3 CLONE_INTO_CGROUP). Empty: the host's
	// configured parent, else none, and then Limits that are set fail. A
	// host agent refuses a parent outside its own.
	CgroupParent string `json:"cgroup_parent,omitempty"`
	// Cgroup is an existing cgroup v2 directory the box is placed directly
	// INTO: no child is made, no controller enabled, and Release does not
	// remove it (aw4's session cgroup, which holds the session's own
	// processes: no controller can be enabled under it). Usage then reads
	// that cgroup, the caller's processes included. Not with CgroupParent;
	// not with Limits (the cgroup's limits are its owner's to set).
	Cgroup string `json:"cgroup,omitempty"`

	// Env is the box's base environment, KEY=VALUE: every exec starts from
	// it. An entry with no "=" (or an empty key) is an error, never skipped:
	// a caller that wants leniency filters first. Nothing of the agent's own environment is inherited. Never put a
	// secret here: it lives as long as the box (ExecSpec.Secrets).
	Env []string `json:"env,omitempty"`
	// MCP is the box's configured MCP servers (owner-set; mcp.go).
	MCP []MCPServer `json:"mcp,omitempty"`

	// Workspace, when set, is the box's initial workspace, started with it
	// by Acquire, its leases all or none.
	Workspace *WorkspaceSpec `json:"workspace,omitempty"`

	// Image is the box's root filesystem, "name@sha256:<digest>" ONLY: a
	// tag names whatever the registry says today, so it is refused, and
	// nothing is pulled at Acquire (the host's owner provisions images).
	// Docker only (docker.go); set on any other kind it is an error, and a
	// docker box without one is unavailable. The image must be the host's
	// arch: there is no emulation.
	Image string `json:"image,omitempty"`

	// GPUs are the NVIDIA cards the box gets (gpu.go): empty is none (the
	// box's /dev has no nvidia node, its argv no GPU bind, its env no CUDA
	// variable); ["all"] is every card on the host; else GPU UUIDs as
	// nvidia-smi -L prints them ("GPU-…"). An unknown or repeated UUID,
	// "all" beside a UUID, or a MIG instance fails Create, naming it: never
	// another card. bwrap and docker-rootless only (lima has no
	// passthrough). The box's env gets CUDA_DEVICE_ORDER=PCI_BUS_ID and
	// CUDA_VISIBLE_DEVICES=its UUIDs unless Env sets them; inside, cards
	// renumber from 0, so name them by UUID. Not accounted or limited: a
	// box with a card can use all of its memory. Command refuses it.
	GPUs []string `json:"gpus,omitempty"`
	// GPUExclusive refuses (ErrBusy, naming the holder) a card another box
	// on this host holds, or one a host process holds (nvidia-smi
	// --query-compute-apps at Acquire), and makes later requests for it
	// fail: exclusive among boxes and the host processes NVML shows at
	// Acquire; a process that opens the card later is not prevented.
	// Without it cards are shared. Only with GPUs.
	GPUExclusive bool `json:"gpu_exclusive,omitempty"`
	// GPUProfiling also binds /dev/nvidia-uvm-tools: the driver's
	// profiling and event interface (performance counters, and the
	// unified-memory activity of the card's processes, other boxes' and
	// the host's included). Off, a profiler in the box finds no counters.
	// Only with GPUs.
	GPUProfiling bool `json:"gpu_profiling,omitempty"`
	// Syscalls is the box's system-call filter (seccomp.go, design §18):
	// a preset (open, loose, balanced, secure, paranoid) with layers, in
	// enforce or observe. nil: no filter, the box exactly as without one.
	// bwrap, docker and lima (each in the box agent); refused elsewhere.
	// GPUProfiling adds a layer allowing perf_event_open (EffectiveSyscalls).
	Syscalls *SyscallPolicy `json:"syscalls,omitempty"`
	// Profile is the box's isolation profile (profile.go, design §20):
	// open, loose, balanced, secure or paranoid, at a revision, with
	// layers, graded across every dimension (kinds, network, filesystem,
	// caches, syscalls, limits, accepted provenance, GPUs, secrets). nil:
	// none, and the box is exactly as before profiles existed. With one,
	// the host refuses what the profile denies (ProfileRefusedError),
	// fails what it cannot meet (ProfileUnmetError, ErrUnavailable), and
	// rewrites the Spec it records: its default Network, its composed
	// Syscalls, the guarantees it requires. Command refuses it.
	Profile *ProfileSpec `json:"profile,omitempty"`
	// gpu is the host's resolved binding (Acquire): the driver binds it,
	// so the cards started are the ones the ledger holds.
	gpu *gpuPlan
	// extraNets are egress rejects beyond the ones the bwrap driver reads
	// from the machine it runs on: a lima guest's box gets the MAC's
	// addresses and on-link prefixes here (lima.go), since its traffic
	// leaves through the Mac's sockets. Set by the guest helper from its
	// request, never from JSON: an engine cannot narrow or widen them.
	extraNets hostNets

	// Resources are box-scoped services from providers (a database, a
	// cache), acquired with the box (a prestart one before it starts, its
	// mounts the box's) and removed at Release (resource.go,
	// resourcehost.go). A host provider is only NAMED (HostPolicy.
	// Resources); a box manifest may be defined here. Command refuses them
	// (a one-shot has no box agent to run or remove one).
	Resources []Resource `json:"resources,omitempty"`
	// Named are mounts by NAME from the host owner's HostPolicy.Mounts,
	// never by path: the owner decides what a name reaches and how it is
	// keyed (shared, per owner, per label; policy.go). A name the host's
	// policy does not have is refused, naming it; Command refuses any (a
	// one-shot has no host). The box's record keeps the names, not paths.
	Named []string `json:"named,omitempty"`
	// SecretRefs are secrets for the box's lifetime, by reference:
	// authorized (OpSecretUse) and resolved by the LocalHost at Acquire
	// (LocalHostConfig.Secrets; none refuses them), so the engine never
	// holds a value (secret.go). Env ones join every exec's environment
	// after Spec.Env; File ones are 0400 files on the box's tmpfs for its
	// life. Every value is masked in the box's output (mask.go). Never in
	// Redacted.
	SecretRefs []SecretRef `json:"secret_refs,omitempty"`

	// Reuse and After are FLEET PLACEMENT rules (reuse.go): which machine
	// may take the box, and what happens to it after. A LocalHost applies
	// neither (every box is destroyed at Release, the machine is never
	// retired by a box), so they matter only when a fleet places the Spec.
	// The zero values are the safe ones: a fresh machine, destroyed after.
	Reuse ReuseScope  `json:"reuse,omitempty"`
	After AfterPolicy `json:"after,omitempty"`
	// Reattach lets a NEW handle reattach the box's running jobs after its
	// link DROPPED (dun's pty session), for as long as the Orphan timer
	// lets the box wait (host.go, "Drop and close").
	//
	// A drop is a handle that was still open when the link it was served
	// on ended (ServeHost: the client crashed, its transport went away for
	// good, RemoteHost.Close, a fleet Manager's Detach; through a served
	// fleet Manager too, carried to the member by Dropper); a close is the
	// handle's own Box.Close (box.close on the wire). Only the LAST
	// handle's going counts, and either way the box's orphan timer starts.
	//
	// Default false (aw4): when the last handle goes by a drop, every job
	// in the box (its workspaces' included) is killed, Job on one of them
	// is ErrGone, and the box waits only for Release (Apply or Discard) or
	// its orphan timer; a main job killed so does not release the box.
	// True: the jobs run on and their output goes on into each job's ring,
	// so a new handle (Host.Open, the same owner rules) finds them in Jobs
	// and Job replays from the ring (up to its size: RingStart). A close
	// kills nothing with either value, as before Reattach existed: the
	// caller said it is done with the handle, not with the box's work.
	Reattach bool `json:"reattach,omitempty"`
	// Target places the box explicitly: "pool:<name>" or "member:<id>"
	// under a fleet (placement is bypassed, and a target that cannot take
	// the box is an error, never a silent re-place). A LocalHost has no
	// name of its own yet, so it accepts only "".
	Target string `json:"target,omitempty"`

	// Orphan is how long the box outlives the link that acquired it, should
	// that link drop and no one reattach (Host.Open). 0: the host's default;
	// negative: until Host.Release (a dund session box idle for days). The
	// host agent owns the timed cleanup, not the engine.
	Orphan time.Duration `json:"orphan,omitempty"`
	// Labels are the engine's own, round-tripped verbatim. They are the
	// RECOVERY KEY: an engine that lost a box's id finds it with Host.List.
	Labels map[string]string `json:"labels,omitempty"`

	// ScratchMax bounds the box's scratch (bwrap: its /tmp and overlay
	// uppers; docker: its /tmp), in bytes (scratch.go). 0: the host's
	// LocalHostConfig.ScratchMax; negative: none. On disk (the default)
	// it is MEASURED by the LocalHost, which releases a box found over it
	// (event disk.scratch-over); a memory scratch (ScratchMedium) is a
	// tmpfs of exactly this size, a hard limit. Command refuses a disk one
	// (no host samples it), and so does a lima box (its disk scratch is
	// the guest's); lima takes a memory one (the guest sizes its tmpfs).
	ScratchMax int64 `json:"scratch_max,omitempty"`
	// TmpfsMax is the size of each tmpfs the box gets ($HOME, /run, the
	// hidden dirs, Spec.Hide; a docker box's /run/isolation), in RAM. 0:
	// the host's LocalHostConfig.TmpfsMax, else min(ScratchMax, 1 GiB),
	// else 1 GiB; negative: unsized.
	TmpfsMax int64 `json:"tmpfs_max,omitempty"`
	// ScratchMedium is where the box's /tmp (and overlay uppers) live
	// (medium.go): "" or MediumDisk, the default, on disk as above;
	// MediumMemory, a tmpfs of the box's own with a hard size (ScratchMax,
	// else TmpfsMax), in RAM, gone with the box: ENOSPC at the size, and
	// with Limits.MemoryMax the size must leave max(256 MiB, 10%) of it.
	// bwrap and docker size it on the host, lima in the guest (guest
	// RAM); host and landlock, a bwrap box with Overlays (bwrap cannot
	// size a memory upper) and an unsized one are refused, never put on
	// disk instead.
	ScratchMedium Medium `json:"scratch_medium,omitempty"`
	// scratchRoot is the host's ScratchDir, set by a LocalHost on the Spec
	// a driver starts ("" = the default): never on the wire.
	scratchRoot string
	// hostTmp is a docker box's disk /tmp on the host (its Start sets it);
	// "" keeps the container's tmpfs (a memory scratch, the driver's own
	// probe boxes).
	hostTmp string
}

// Redacted is s without what a listing must not show: Env, SecretRefs
// (a ref names where a secret lives), and each MCP server's env values.
func (s Spec) Redacted() Spec {
	s.Env = nil
	s.SecretRefs = nil
	if s.MCP != nil {
		m := make([]MCPServer, len(s.MCP))
		for i, v := range s.MCP {
			m[i] = v.Redacted()
		}
		s.MCP = m
	}
	return s
}

// ListOptions selects Host.List's boxes, on the serving side.
type ListOptions struct {
	// Labels: only boxes whose Spec.Labels hold every one of these
	// key=value pairs. Empty: every box.
	Labels map[string]string `json:"labels,omitempty"`
}

// matches reports whether labels hold every pair of o's.
func (o ListOptions) matches(labels map[string]string) bool {
	for k, v := range o.Labels {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// Provided is what a box (or one run) was actually delivered by: recorded on
// BoxInfo, ExitStatus and OneShot, so a downgrade is never silent. Whether
// an engine refuses a result on it is the engine's decision.
type Provided struct {
	Kind Kind `json:"kind"`
	// Version is the provider's own (bwrap 0.11.1, a landlock ABI).
	Version string `json:"version,omitempty"`
	// Arch is the box's machine arch (GOARCH names). Never emulated.
	Arch       string      `json:"arch"`
	Guarantees []Guarantee `json:"guarantees"`
	// Provenance says how each guarantee is known: EVERY guarantee in
	// Guarantees has one. A guarantee with no provenance is NOT MET, never
	// assumed Probed (aw4): a missing entry is a bug, and it fails closed
	// (Meets, narrowing and the resolver all read it).
	Provenance map[Guarantee]Provenance `json:"provenance"`
	// Basis is who or what stands behind a non-probed claim, or a narrowed
	// one ("declared by k8s/agents-small", "pnpm integrity").
	Basis map[Guarantee]string `json:"basis,omitempty"`
	// Image is the digest that ran (docker), so a box's root filesystem is
	// on its record.
	Image string `json:"image,omitempty"`
}

// copy is p deep-copied (nil stays nil): what an Access carries, so an
// Authorizer that changes it never reaches the record.
func (p *Provided) copy() *Provided {
	if p == nil {
		return nil
	}
	c := *p
	c.Guarantees = slices.Clone(p.Guarantees)
	c.Provenance = maps.Clone(p.Provenance)
	c.Basis = maps.Clone(p.Basis)
	return &c
}

// BoxInfo is what a host says about one of its boxes. Spec is
// Spec.Redacted(): what an engine shows, and recreates the box from after a
// host reboot (which loses every box).
type BoxInfo struct {
	ID       string   `json:"id"`
	Spec     Spec     `json:"spec"`
	Provided Provided `json:"provided"`
	// Owner is the Identity.ID of the link that acquired it: same-owner
	// access passes, other owners are Sideways (access.go).
	Owner   string    `json:"owner,omitempty"`
	Created time.Time `json:"created"`
	// Attached is false while the box is orphaned and its timer runs.
	Attached   bool  `json:"attached"`
	Workspaces int   `json:"workspaces"`
	Usage      Usage `json:"usage"`
	// Uses and Published are the box's edges in the graph List draws:
	// boxes are nodes, uses (leases on endpoints) are edges.
	Uses      []UseInfo `json:"uses,omitempty"`
	Published []string  `json:"published,omitempty"`
	// TreeResolved is Spec.Tree with its symlinks resolved in the BOX's own
	// namespace (macOS: /tmp/x is /private/tmp/x), as the box's paths will
	// spell it: a caller matching paths from the box's output against its
	// tree (Lookup's Within) passes both. Empty with no Tree, or when the
	// box could not resolve it.
	TreeResolved string `json:"tree_resolved,omitempty"`
	// Reattach is Spec.Reattach as asked.
	Reattach bool `json:"reattach,omitempty"`
	// Hostname is the box's own hostname when it has one (docker: its
	// container's name), as Lookup inside the box reads it; "" when the box
	// has the host's. A server of the box gates Lookup's refs by it.
	Hostname string `json:"hostname,omitempty"`
	// Machine is the history of the machine the box runs on, as the fleet
	// knows it (reuse.go); zero on a LocalHost, which keeps none.
	Machine MachineHistory `json:"machine,omitzero"`
	// GPUs is the cards the box holds and how (Spec.GPUs resolved: "all"
	// is every card's UUID).
	GPUs []GPUHold `json:"gpus,omitempty"`
	// Limits is the box's limits now: Spec.Limits (the Acquire's) until a
	// SetLimits changes them. A setlimits' direction is decided from it.
	Limits Limits `json:"limits,omitzero"`
	// Profile is the box's profile as resolved now (Spec.Profile): name,
	// revision, content hash, each dimension's setting and its records.
	Profile *ProfileResolved `json:"profile,omitempty"`
}

// Usage is what a box, workspace or run used.
type Usage struct {
	WallMS int64 `json:"wall_ms,omitempty"`
	// CPUMS is user + system.
	CPUMS int64 `json:"cpu_ms,omitempty"`
	// MemoryPeak is the cgroup's memory.peak (it counts page cache), or for
	// an exec without a cgroup of its own the max RSS of its tree. 0 is
	// unknown.
	MemoryPeak    int64 `json:"memory_peak,omitempty"`
	MemoryCurrent int64 `json:"memory_current,omitempty"`
	// MemoryAnon and MemoryFile are memory.stat's anon and file at the
	// sample: anon is the run's own need, file the cache that inflates peak.
	MemoryAnon int64 `json:"memory_anon,omitempty"`
	MemoryFile int64 `json:"memory_file,omitempty"`
	// NotMeasured names what this sample could not measure ("memory": the
	// cgroup has no memory controller, so no memory.peak), so a 0 above is
	// never mistaken for none used.
	NotMeasured []string `json:"not_measured,omitempty"`
	// Resources is each box resource's usage by Resource.Name, with each
	// metric's provenance (resource.go).
	Resources map[string]ResourceUsage `json:"resources,omitempty"`
	// GPUs is the box's GPU memory per card it holds (Box.Usage only): its
	// processes' use, measured by nvidia-smi on the host. When it cannot
	// be measured NotMeasured says "gpu.memory" and GPUs is empty: never
	// a 0 for unknown.
	GPUs []GPUUsage `json:"gpus,omitempty"`
	// Media is the box's bytes per medium (Box.Usage only; medium.go):
	// disk, its on-disk scratch as walked now (bwrap, docker); memory,
	// its cgroup's memory.stat shmem (the tmpfs and shm pages charged to
	// it: its memory scratch, its /run, a memory workspace). NotMeasured
	// (Prov "") where there is no such scratch or no memory cgroup. A
	// memory named mount is the host's (Health.Media), never a box's.
	Media map[Medium]Metric `json:"media,omitempty"`
}

// Capacity is what a host offers. Placement reads it; this package does not
// place.
type Capacity struct {
	Arch     string `json:"arch"`
	OS       string `json:"os"`
	Distro   Distro `json:"distro"`
	Cores    int    `json:"cores"`
	MemTotal int64  `json:"mem_total"`
	// Kinds is every provider's probe here. A probe never grants a Require:
	// Create probes the picked provider again and fails closed.
	Kinds []Probe `json:"kinds"`
	// Held is the boxes live now.
	Held []BoxInfo `json:"held,omitempty"`
	// GPUs is the host's NVIDIA cards, each with its memory and the boxes
	// holding it (shared or exclusive): what a placement reads.
	GPUs []GPUState `json:"gpus,omitempty"`
}

// Health is a host's load sample.
type Health struct {
	Load1    float64 `json:"load1"`
	MemAvail int64   `json:"mem_avail"`
	// PSI some avg10 for memory and cpu; -1 when the kernel has none.
	MemPressure float64 `json:"mem_pressure"`
	CPUPressure float64 `json:"cpu_pressure"`
	Boxes       int     `json:"boxes"`
	// Tainted is the box IDs whose cleanup FAILED here (cleanup.go): a
	// tainted host refuses Acquire, naming them, until a person clears
	// them. The full Taint, with its report, is through host.taints.
	Tainted []string `json:"tainted,omitempty"`
	// Disk is each watched file system and the budgeted caches on it, as
	// their last background measure left them (disk.go): a Health call
	// is statfs only, never a walk.
	Disk []DiskUsage `json:"disk,omitempty"`
	// Warnings are the host's disk gaps a person acts on: a writable named
	// mount with no Cache budget, a bwrap that cannot size a tmpfs.
	Warnings []string `json:"warnings,omitempty"`
	// GPUs is the cards with their holders, from the driver's /proc list
	// (no process run); a card the host had and the driver no longer
	// lists is there with Missing set, and its UUID in GPUsMissing.
	GPUs        []GPUState `json:"gpus,omitempty"`
	GPUsMissing []string   `json:"gpus_missing,omitempty"`
	// Media is the bytes the host's own stores hold per medium, at their
	// last measure: every budgeted cache by its medium, a memory named
	// mount's counted against the HOST (medium.go: its pages may still be
	// charged to the zombie cgroup of the box that first wrote them).
	Media map[Medium]int64 `json:"media,omitempty"`
}

// Redacted is h as a link that is not the host's owner sees it (host.health
// over ServeHost; a fleet member's manager link without HostAdmin): each
// disk's numbers stay (free, total, medium: what placement reads), its
// path and its caches (names, budgets, reasons) go, and so do the
// warnings, which name the owner's mounts and configuration. Load,
// memory, pressure, box count, Tainted, GPUs and Media stay.
func (h Health) Redacted() Health {
	if len(h.Disk) > 0 {
		ds := make([]DiskUsage, len(h.Disk))
		for i, d := range h.Disk {
			ds[i] = DiskUsage{Free: d.Free, Total: d.Total, Medium: d.Medium}
		}
		h.Disk = ds
	}
	h.Warnings = nil
	return h
}

// Host is one machine's isolations: capacity, then boxes. A host agent
// serves it; a Client speaks it over the wire.
//
// Ownership (model §5, Carl 2026-12-12): only Acquire and Release, never a
// move. Changing isolation is acquire the new box, release the old. The
// engine's session owns its boxes (Labels carry the owner, the engine's own
// ledger is the record); the host agent is the authority on what exists and
// kills orphans on their timer. An engine restart reattaches (Open), never
// releases. A session may hold several boxes; which is "primary" is the
// engine's notion, not this package's.
type Host interface {
	Capacity(ctx context.Context) (Capacity, error)
	Health(ctx context.Context) (Health, error)
	// Resolve is a dry run: what spec's policy (or kind) would get on this
	// host, with its hints, probed now, starting nothing. A grant can be
	// decided before acquiring (the isolation MCP server's granting).
	Resolve(ctx context.Context, spec Spec) (Resolution, error)
	// Acquire starts a box, and its initial workspace and leases when
	// spec.Workspace is set (all or none). For a remote box it pushes the
	// tree. It fails closed: an unmet Require (probed again now, never from
	// the cache), a missing mount, a limit that cannot be applied, a rule
	// the provider cannot enforce, and nothing runs. A Prefer miss runs,
	// with Hints in the Resolution.
	Acquire(ctx context.Context, spec Spec) (Box, Resolution, error)
	// List is the live boxes opts selects: all of them for the host's
	// owner, the caller's own for a session.
	List(ctx context.Context, opts ListOptions) ([]BoxInfo, error)
	// Open reattaches to a live box, stopping its orphan timer.
	Open(ctx context.Context, id string) (Box, error)
	// Release kills everything in the box (proc.reap), jobs included,
	// releases its leases in reverse, and removes it: nothing a box ran
	// survives it. For a box whose tree is not the engine's own (remote,
	// pushed), it first brings the changes back through opts.Apply, unless
	// opts.Discard. A box's release runs once: a Release that finds it
	// started (by another caller, the main job's exit, the orphan timer)
	// waits for it, up to ctx (ctx.Err(), no report, when ctx ends first),
	// and gets its report with an error matching ErrGone, for as long as
	// the host remembers the box. A box the host does not know is
	// ErrNotFound. The CleanupReport says what the cleanup checked and found
	// (cleanup.go); the error wraps ErrDirty when a check RAN and failed.
	// A report whose checks did not run (NotChecked) is neither clean nor
	// dirty, and is not an error.
	//
	// Cost (dun, measured over a unix socket): a clean release is 130-200
	// ms (250-370 ms under -race). A dirty one is the fixed emptyWait (5 s)
	// the check gives a leftover to go, plus about 0.2-0.3 s: the price of
	// not calling a slow exit a leak, paid only when something IS left.
	Release(ctx context.Context, id string, opts ReleaseOptions) (CleanupReport, error)

	// Root is the host itself as a box, "<host>/root" (model §6b: one
	// model, not two): kind host, no guarantees, living as long as the
	// agent. The host's network-local MCP servers (a VPN-only service, a
	// LAN database) and its owner-declared endpoints are the root box's.
	// Its Exec and FS run UNCONFINED on the host, so they are refused
	// (ErrDenied) to every link but the owner's.
	Root(ctx context.Context) (Box, error)
	// MCP is the root box's MCP server name, and nothing else: no Root
	// handle, so a session can be granted the host's MCP servers without
	// root exec (hostmcp.go). It is gated exactly as mcp.open on the root
	// box (Op "mcp.open", Target name; a non-owner is Sideways, so it is
	// refused unless the Authorizer allows it). The conn lives until its
	// Close or the Host's: Close ends every conn it handed out. Over a
	// link, a drop ends an open conn: its reads and writes return
	// *mcpmgr.HostUnavailableError, never a hang.
	MCP(ctx context.Context, name string) (MCPConn, error)
	// MCPList is the root box's servers that MCP would open for the
	// caller, each asked of the same gate: a server it may not open is
	// never listed. No URL, no headers: names and transports only.
	MCPList(ctx context.Context) ([]MCPEntry, error)
	// Endpoints is every endpoint on this host, the root box's and those
	// its boxes published, with probed reach (endpoint.go).
	HostEndpoints

	Close() error
}

// ReleaseOptions says what happens to a box's work at Release.
type ReleaseOptions struct {
	// Discard drops the changes of a box whose tree was pushed.
	Discard bool `json:"discard,omitempty"`
	// Apply receives them otherwise (Box.Changes' tar and deletions), to
	// write into the session's worktree (ApplyChanges does that for a
	// local directory), once per pushed tree: where names which, since a
	// box can hold several (one per directory, or a workspace's). Unset
	// with Discard unset on a pushed tree: Release refuses, so work is
	// never lost by omission. Not on the wire: the client side runs it.
	//
	// What Apply gets is BOX-AUTHORED: whatever a process in the box left
	// in the tree (ApplyChangesWith says what it refuses). An Apply that
	// fails keeps the box, for a retry or a Discard; changes that cannot
	// be READ out of the box (ApplyTimeout spent, the box broke the read)
	// release it anyway, named in CleanupReport.ChangesLost.
	Apply func(where TreeRef, tar io.Reader, deleted []string) error `json:"-"`
	// ApplyTimeout bounds reading the pushed trees' changes out of the
	// box, all of them, before Apply: 0 = defaultApplyTimeout (10 min),
	// negative = none. A box can stop its own agent (same uid), and a read
	// with no deadline was a Release that never returned.
	ApplyTimeout time.Duration `json:"apply_timeout,omitempty"`
}

// defaultApplyTimeout is ReleaseOptions.ApplyTimeout's 0: the changes of a
// tree at the link's limit, over a slow link, with room to spare.
const defaultApplyTimeout = 10 * time.Minute

// TreeRef names one pushed tree of a box: the directory it was pushed to,
// and the workspace it was pushed into ("" = the box's own, Box.PushTree).
type TreeRef struct {
	Workspace string `json:"workspace,omitempty"`
	Dir       string `json:"dir"`
}

// Box is one isolation (OS + network). It is itself a Scope (the box's
// default workspace: its tree, its env), and holds named Workspaces.
type Box interface {
	ID() string
	Info(ctx context.Context) (BoxInfo, error)

	Scope

	// Workspace starts (or, with the same Name and Owner, reattaches to)
	// one agent's slice of the box: its leases acquired all or none.
	Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error)
	Workspaces(ctx context.Context) ([]WorkspaceInfo, error)

	// Publish, Unpublish, Endpoints: the box's own endpoints (endpoint.go).
	BoxEndpoints

	// PushTree unpacks a tar stream at dir (created when missing) and
	// records a manifest; Changes writes a tar of the regular files and
	// links under dir added or changed since the last PushTree to dir (all,
	// when there was none) and returns the paths deleted since.
	PushTree(ctx context.Context, dir string, tar io.Reader) error
	Changes(ctx context.Context, dir string, tar io.Writer) (deleted []string, err error)

	// SetLimits changes the running box's limits: each field set in l
	// replaces the box's (0 leaves it as it is, so no call removes a
	// limit; a negative one is refused). Over a link it is decided by
	// direction (limits.go): a change that only lowers is OpSetLimits, one
	// that raises any field above the box's current limits (Info's Limits,
	// at first the Acquire's) is OpRaiseLimits, the owner's or a grant's,
	// with TargetLabels limits.<field> = raise|lower, .from, .to per
	// changed field. Refused for everyone: a value above the host's
	// HostPolicy.MaxLimits, and a MemoryMax under which a memory tmpfs of
	// the box no longer has its headroom (size <= MemoryMax - max(256 MiB,
	// MemoryMax/10), design §16: ENOSPC, never the OOM killer). Each call
	// is a "box.setlimits" event with the op and the from/to labels.
	SetLimits(ctx context.Context, l Limits) error
	Usage(ctx context.Context) (Usage, error)

	// AcquireResource acquires a host-registered resource (HostPolicy.
	// Resources, by name) on the running box, idempotent per name: a
	// second call returns the same facts. Its Env and Secrets reach execs
	// started AFTER it (ResourceFacts.AppliesTo), and its facts file
	// ($ISOLATION_RESOURCES) the ones already running. Gated as
	// OpHostResource (the owner or the box's holder). At capacity it
	// queues FIFO until it is served or ctx ends, unless opts.NoWait;
	// opts.TTL bounds its life (ResourceAcquireOptions). The returned
	// facts never carry Secrets.
	AcquireResource(ctx context.Context, name string, opts ResourceAcquireOptions) (ResourceFacts, error)
	// ReleaseResource gives one back before the box ends. An exec that got
	// its Env or Secrets and still runs makes it ErrBusy, naming the exec,
	// unless opts.Force (those execs are killed and reaped first). A
	// failed release taints the box, as at Release, and Destroy runs at
	// once.
	ReleaseResource(ctx context.Context, name string, opts ResourceReleaseOptions) error
	// CleanResource runs the resource's Clean then Check: back to its known
	// state between uses (a database re-cloned).
	CleanResource(ctx context.Context, name string) error
	// Resources is what the box holds now, Secrets always empty, and what
	// it waits for (State "pending", with its place and estimate).
	Resources(ctx context.Context) ([]HeldResource, error)
	// ExtendResource moves a TTL resource's expiry by d, capped at now +
	// the registration's MaxTTL, and returns the new one: a success means
	// it lives to that expiry. Once its expiry has begun it is ErrGone,
	// never a success the expiry then undoes.
	ExtendResource(ctx context.Context, name string, d time.Duration) (expires time.Time, err error)
	// HeartbeatResources renews every held TTL resource to now + its TTL,
	// capped the same way (one whose expiry has begun is ErrGone in the
	// joined error; the rest are renewed). It renews TTLs only: a box's
	// liveness is its process (a box that ends is released, resources
	// and all) and its handles (the orphan timer).
	HeartbeatResources(ctx context.Context) error

	// Close drops this handle; the box keeps running (subject to its
	// orphan timer). Host.Release ends it.
	Close() error
}

// Scope is the uniform access surface (Carl, 2026-12-12: the isolation
// layer also PROVIDES ACCESS to what it isolates). A Box and a Workspace
// are both Scopes, locally or through a host agent, and every call on one
// is authorized at the agent by the caller's link identity and recorded in
// the box's event record (access.go).
type Scope interface {
	// Exec starts argv (exec.go). In a workspace the env is the box's, then
	// the workspace's leases' config, then the exec's own.
	Exec(ctx context.Context, spec ExecSpec) (Process, error)
	// Job reattaches to a background job, replaying its kept output (stdout
	// and stderr interleaved, as written) to out from byte offset from
	// (clamped to JobInfo.RingStart: what was dropped is RingStart-from),
	// then streaming it live until the job ends or the handle Detaches.
	Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error)
	Jobs(ctx context.Context) ([]JobInfo, error)

	FS

	// Dial connects to network ("tcp" or "udp") addr inside the scope's
	// network: host to box (a dev server in the desk's preview). It is an
	// INGRESS to the box. Spec.Rules do not decide it: the link's gate
	// does, and a broker-only box refuses it (ErrDenied). The box agent
	// connects from inside the box, so an address off the box meets the
	// box's firewall; its loopback does not. For udp each Write is
	// one datagram, each Read one datagram.
	Dial(ctx context.Context, network, addr string) (Conn, error)
	// Expose listens at network addr inside the box and calls dial for
	// every connection (tcp) or peer (udp): box to host (aw4's Postgres at
	// 127.0.0.1:5433 inside). It is an EGRESS from the box. Spec.Rules do
	// not decide it (the listener is on the box's loopback, which no rule
	// filters): the link's gate does, and a broker-only box refuses it
	// (ErrDenied). Close the returned io.Closer to stop.
	Expose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error)
	// Listeners is the TCP and UDP sockets listening in the box's network
	// namespace, with the owner when known (the desk's preview finds a dev
	// server the model did not name).
	Listeners(ctx context.Context) ([]Listener, error)
	// Lookup resolves refs found in a message (paths, file://, local
	// URLs, host:port) in the scope's own namespace, batched: is each one
	// available to expose? Stat and the listener table only, unless
	// opts.HTTPProbe, or no listener table here (a connect, then).
	// lookup.go.
	Lookup(ctx context.Context, refs []string, opts LookupOptions) ([]Found, error)

	MCPHost

	// Events replays the box's record from sequence from, then streams
	// new events to fn until ctx is done: access (who opened which port,
	// fetched which file), job ends, leases, edits. It is the BOX's
	// record, kept and served by the agent inside it (box-agent, or a
	// fleet member's): code that runs in the box can write, rewrite or
	// withhold it. Use it to show what happened, not as an audit log;
	// the host-side record of what each link was allowed to do is
	// ServeHostConfig.Events (ServeConfig.Events for one scope), kept by
	// the process serving the link.
	Events(ctx context.Context, from int64, fn func(Event)) error
}

// Errors. They survive the wire: a Client returns the same sentinel (via
// errors.Is) a local implementation would.
var (
	// ErrNotFound: no such box, workspace, job, file, lease or MCP server.
	ErrNotFound = errors.New("isolation: not found")
	// ErrNotImplemented: the provider or agent does not offer it (yet).
	ErrNotImplemented = errors.New("isolation: not implemented")
	// ErrClosed: the link, box or workspace is gone.
	ErrClosed = errors.New("isolation: closed")
	// ErrDenied: the policy or the caller's identity refuses it (a path
	// outside the scope, an owner-only call from another link).
	ErrDenied = errors.New("isolation: denied")
	// ErrBusy: an exclusive lease is held and the wait ran out; a box with
	// a pushed tree released with neither Apply nor Discard; a resource
	// released while an exec that got its config still runs.
	ErrBusy = errors.New("isolation: busy")
	// ErrDraining: the host (a fleet member) is draining: it takes no new
	// box, and the ones it has run on until released.
	ErrDraining = errors.New("isolation: the host is draining")
	// ErrCgroupUnused: a started command never ran in the box's cgroup
	// (its SysProcAttr was replaced, so no limit applied).
	ErrCgroupUnused = errors.New("isolation: the box's cgroup never held a process (was cmd.SysProcAttr replaced? its CgroupFD must be kept)")
)

// UnavailableError is the error when a provider cannot run here: an
// environment gap (bwrap missing, no /dev/net/tun, no delegated cgroup for
// the limits asked), not the command's failure. Nothing ran.
//
// Err is the cause when the gap has a typed one (Command's disk floor is an
// *AtCapacityError; a scratch the host could not write is the os error):
// Unwrap keeps errors.Is(err, ErrAtCapacity) and errors.As(err,
// &*AtCapacityError) working for a caller that wants the RetryAfter, while
// errors.Is(err, ErrUnavailable) stays the one test a caller following
// Command's doc makes. Without the wrap a full disk read as the command
// failing (aw4).
type UnavailableError struct {
	Kind   Kind
	Reason string
	Err    error
}

func (e *UnavailableError) Error() string {
	reason := e.Reason
	if e.Err != nil {
		cause := strings.TrimPrefix(e.Err.Error(), "isolation: ")
		if reason == "" {
			reason = cause
		} else {
			reason += ": " + cause
		}
	}
	return fmt.Sprintf("isolation: %s cannot run here: %s", e.Kind, reason)
}

// Unwrap is the typed cause, nil when there is none.
func (e *UnavailableError) Unwrap() error { return e.Err }

// Is makes errors.Is(err, ErrUnavailable) match: one test for "no box
// could be had here" whatever the detail type.
func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// ErrUnavailable matches an *UnavailableError (a provider that cannot run
// here) and an *UnmetError (no provider here meets the policy): both an
// environment gap, the command never ran. errors.As gets the details.
var ErrUnavailable = errors.New("isolation: no box is available here")

// BootstrapError is a box that failed to start its command: an environment
// gap (the provider could not set the box up), never the command's own
// failure. Exit is the provider's exit code, which the command never
// produced. errors.Is(err, ErrBootstrap) matches it.
type BootstrapError struct {
	Kind   Kind
	Exit   int
	Reason string
}

func (e *BootstrapError) Error() string {
	return fmt.Sprintf("isolation: the %s box did not start the command (exit %d): %s", e.Kind, e.Exit, e.Reason)
}

func (e *BootstrapError) Is(target error) bool { return target == ErrBootstrap }

// ErrBootstrap matches a *BootstrapError.
var ErrBootstrap = errors.New("isolation: the box did not start the command")
