# isolation v0.50.0: design for what is not built yet

Carl, 2026-12-13: "All in v0.50.0". This doc is the API diff to send to dun and aw4 before building. Base:
`isolation` at afd899e, plus `Scope.Lookup` (in flight). Library rule (dun, Carl): every default is the SAFE
one; a consumer loosens it. Every change ships with tests named for the failure they guard, the guardrail,
race x3, darwin vet, and the Mac run.

Names in `code` exist today unless marked NEW.

---

## 1. tree.push compression and the stream window (aw4 gap 4)

Measured: 42 MB took 53-71 s to the Mac against 2-3 s for ssh's gzipped tar. Two causes: the tar is
uncompressed, and `streamWindow` (peer.go) is a fixed 64 KiB of credit.

```go
// peer.go: features gains "tree.gzip"; Hello gains the receiver's window.
var features = []string{..., "tree.gzip"}
type Hello struct {
	...
	Window int `json:"window,omitempty"` // NEW: this side's initial receive credit per stream
}

// NEW: link options, on every constructor that makes a Peer.
type LinkOptions struct {
	// Window is this end's maximum receive credit per stream; the stream uses the smaller end's. 0 = 64 KiB,
	// or 1 MiB with tree.gzip; max 16 MiB.
	Window       int
	TreeMaxBytes int64 // decompressed bytes one tree transfer may unpack; 0 = 8 GiB
	TreeMaxFiles int   // entries one tree transfer may unpack; 0 = 1,000,000
}
func ServeHost(rw io.ReadWriteCloser, link Identity, h Host, cfg ServeHostConfig) *Peer // cfg.Link LinkOptions NEW
type RemoteHostOptions struct{ ...; Link LinkOptions }                                   // NEW field
```

Wire: `tree.push {dir, stream, encoding}` and `tree.changes {dir, stream, encoding}`, where `encoding` is
`"gzip"` or `""` (NEW). The client sends gzip only when the far Hello lists `tree.gzip`. Otherwise it sends a
plain tar, so an old agent still works. It uses `compress/gzip` at BestSpeed, from the stdlib.
`ProtocolVersion` goes to "1.1" (a minor bump; the feature is negotiated).

- The window is set on BOTH sides (aw4): each Hello carries that end's maximum, and a stream uses the SMALLER
  of the two. With compression on, the default maximum is 1 MiB (64 KiB without it).
- Decompression limits, both directions: `LinkOptions.TreeMaxBytes` (decompressed, default 8 GiB) and
  `TreeMaxFiles` (default 1,000,000). Over either the unpack stops, what it wrote is removed, and the call
  errors. A limit is never raised by the far end.
- Default: gzip when both sides offer it (no knob: it is never less safe).
- The tree coming back at Release (`host.apply {token, stream, where, deleted, encoding}`, the host calling
  the client's `ReleaseOptions.Apply`) is encoded the same way: gzip only when both ends list `tree.gzip`,
  decoded and bounded by the RECEIVER's (the client's) `LinkOptions`; over a limit the Apply fails with
  ErrTreeLimit and the box is kept.
- Test: TestAPushedTreeIsGzippedWhenBothEndsOfferIt (count the bytes on the wire);
  TestTheWindowIsTheSmallerOfTheTwoEnds; TestADecompressionBombStopsAtTheLimitAndLeavesNothing; push to an
  agent without the feature still works.

## 2. The cleanup report (aw4 5e, the fleet's taint)

```go
// NEW
type CleanupReport struct {
	Box            string     `json:"box"`
	Clean          bool       `json:"clean"` // all below held
	Killed         int        `json:"killed"`         // processes signalled
	Reaped         bool       `json:"reaped"`         // the box's pid namespace / process group is empty
	ScratchRemoved bool       `json:"scratch_removed"`
	CgroupRemoved  bool       `json:"cgroup_removed"` // only for a cgroup the box OWNS; not part of Clean for a borrowed Spec.Cgroup
	// NotChecked names checks this report did not run ("reaped", "scratch", "cgroup", "listeners"). Clean is
	// true only when it is empty and every check held.
	NotChecked     []string   `json:"not_checked,omitempty"`
	Left           LeftCounts `json:"left"` // NEW: the three lists' lengths; kept by Redacted
	ProcessesLeft  []LeftProcess `json:"processes_left,omitempty"` // what is still running, to act on
	PathsLeft      []string      `json:"paths_left,omitempty"`     // scratch or mounts not removed
	ListenersLeft  []Listener `json:"listeners_left,omitempty"`
	ResourcesLeft  []string   `json:"resources_left,omitempty"` // sidecars, volumes (§4)
	Errors         []string   `json:"errors,omitempty"`
}
type LeftProcess struct{ PID int; Argv []string; Cgroup string } // NEW
type LeftCounts struct{ Processes, Paths, Listeners int } // NEW (dun)
var ErrDirty = errors.New("isolation: the box did not clean up") // NEW
type Taint struct{ Box string; At time.Time; Report CleanupReport } // NEW: a taint keeps its report

// CHANGED (pre-release, no shim)
Host.Release(ctx, id string, opts ReleaseOptions) (CleanupReport, error) // error wraps ErrDirty when a check FAILED
Started.Release func() (CleanupReport, error)
OneShot.Release func() (Usage, CleanupReport, error) // was func() (Usage, error)
```

- Reaped is judged by what the box owns: its pid namespace (bwrap: the namespace's init is gone and
  `kill(-pgid, 0)` returns ESRCH) or its container (`docker inspect`). Never by a cgroup the box doesn't own:
  with a borrowed `Spec.Cgroup`, that cgroup still holds the caller's processes, so Clean never depends on it.
- Wave 1's stub returns the explicit "not checked" report, which I picked over doing the real check: Wave 1
  stays types-only, and the fleet needs "unknown" anyway (a Lima or remote report may not run every check).
  It returns `{NotChecked: [all], Clean: false}` and a nil error. A NotChecked report never taints and never
  returns ErrDirty; under a fleet it also never allows a wipe-reuse (§8). ErrDirty means a check RAN and
  failed.
- A dirty report taints the host: `Health.Tainted []string` (NEW: the box IDs whose cleanup failed). A fleet
  member stops taking work (§10). A tainted LocalHost refuses Acquire, naming the tainting boxes; that is the
  default, and `LocalHostConfig.AllowWhenTainted` (NEW) opts out. (The field is named as an opt-out, not
  RefuseWhenTainted, so Go's zero value is the safe default.) `LocalHost.ClearTaint(id)` (NEW) is a person's
  act. Taints persist across restarts through the optional `LocalHostConfig.Taints TaintStore` (NEW:
  `Load(ctx) ([]Taint, error)`, `Save(ctx, []Taint) error`, in §10b's Store pattern); nil keeps them in
  memory.
- The report is actionable and OWNER ONLY: a non-owner's Release, Event or Health gets the report with
  ProcessesLeft, PathsLeft and ListenersLeft emptied (Clean, Left and the errors stay).
- Wire: `host.taints` returns `[]Taint` (what is left, not just ids) and `host.clear-taint {box}`. The owner's,
  or a grant's (dun + aw4, 2026-12-13): `OpTaintRead` (Target `"*"`, `TaintReadAll`) and `OpTaintClear`
  (Target and Box the box), asked of the Authorizer for a non-owner only (Sideways), so with none or no
  grant it stays owner-only. A Taint keeps its box's `Owner` and `Labels` (taken at Acquire, persisted by
  the TaintStore), and every ask carries them as `Access.Owner`/`TargetLabels` (aw4, 2026-12-13: two
  daemons on one host each read and clear only their own). The read is filtered PER BOX like MCPList:
  a box the caller may clear comes back whole (it never clears blind), one it may read Redacted, one with
  neither is left out; with nothing listed the read is asked once unscoped (no Box): [] or ErrDenied. Client: `RemoteHost.Taints(ctx) ([]Taint, error)` and `RemoteHost.ClearTaint(ctx,
  box) error`, with `LocalHost.Taints`/`ClearTaint` the same. `Health.Tainted` lists the ids; the full Taint is
  through `host.taints`. Clearing writes through the TaintStore (which now stores `[]Taint`), and each clear
  is a `host.taint-cleared {box, who}` event in the root box's record.
- The "box.release" event carries the report (`Event.Cleanup *CleanupReport`, NEW).
- The wire: `host.release` returns the report.
- Default: Release always reports. A dirty Release is an error, never silent.
- `Left LeftCounts` (NEW, json `left`: `{Processes, Paths, Listeners int}`) counts the three lists on every
  report and survives Redacted, so a non-owner session can say "1 process left" without parsing error text
  (dun's ask).
- Cost (dun, measured): a clean release takes 130-200 ms over a socket (250-370 ms under -race). A dirty one
  takes the fixed 5 s wait (`emptyWait`: the check's grace for a leftover to exit) plus about 0.2-0.3 s.
- Test: TestAReleaseThatLeavesAProcessIsDirtyAndTaintsTheHost (a child that escapes the process group on a
  host with no cgroup); TestACleanReleaseSaysSo; TestABorrowedCgroupNeverDecidesClean;
  TestATaintedHostRefusesAcquireByDefault; TestANotCheckedReportIsNeitherCleanNorDirty.

## 3. Workspaces at Acquire (aw4 gap 6)

`Spec.Workspace`, `Box.Workspace`, `WorkspaceSpec`, `Workspace`, `Lease` and `ResourceProvider` (renamed `LeaseProvider`, §4b) exist. host.go
returns ErrNotImplemented. To build:

```go
type LocalHostConfig struct{ ...; Leases []LeaseProvider } // NEW: lease providers, by Name()

type Workspace interface {
	... // as today, plus:
	PushTree(ctx context.Context, dir string, tar io.Reader) error              // NEW (dir "" = Dir)
	Changes(ctx context.Context, dir string, tar io.Writer) ([]string, error) // NEW
}

// CHANGED: Apply names what it is bringing back (a box can hold several pushed trees).
type ReleaseOptions struct {
	Discard bool
	Apply   func(where TreeRef, tar io.Reader, deleted []string) error `json:"-"`
}
type TreeRef struct{ Workspace, Dir string } // NEW; Workspace "" = the box's own
```

- Leases are granted at the host agent, which runs the providers (aw4's authority is host-side). The box agent
  gets the rendered grants through a new wire call `ws.start {spec, grants}`: Env, Secrets, Ports, Files. The
  box agent makes `Dir` and its own tmp, and every exec in the workspace gets the box's env, then the grants',
  then the exec's.
- Honest constraint: `Grant.Mounts` cannot be added to a running bwrap or docker box. A grant with Mounts is
  refused for an existing box. At Acquire, with `Spec.Workspace`, they join the box's binds.
- Dir defaults to the forked-worktree lease's path, else the box's Tree, else NEW `<box scratch>/ws/<name>`
  (never /tmp). A relative Dir is resolved against the checkout (the Tree, or the worktree lease's path); an
  absolute Dir must be inside the box's visible tree, else ErrDenied.
- All or none at Acquire: if a lease fails, the granted ones are released in reverse and the box too, and
  Acquire errors.
- `WorkspaceSpec.Parent` stays ErrNotImplemented (open with Carl since the model).
- Default: no providers registered, so a Lease names an unknown provider and is refused.
- Test: TestAnAcquireWithAWorkspaceIsAllOrNone; TestAPushIntoAWorkspaceComesBackThroughApplyNamingIt;
  TestAGrantWithMountsOnARunningBoxIsRefused.

## 4. Rootless Docker driver, and Resources (aw4's spec)

`KindDocker = "docker-rootless"` exists as a stub. It is driven through the `docker` CLI, so no SDK and no new
dependency.

```go
type Spec struct {
	...
	// Image is the box's root filesystem, "name@sha256:<digest>" ONLY: a tag is refused, nothing is pulled at
	// Acquire (aw4 provisions). Docker only; set on bwrap is an error.
	Image string `json:"image,omitempty"` // NEW
	// Resources are box-scoped services from providers, removed at Release (§4b).
	Resources []Resource `json:"resources,omitempty"` // NEW
}
type Provided struct{ ...; Image string `json:"image,omitempty"` } // NEW: the digest that ran

type LocalHostConfig struct{ ...; Docker DockerConfig } // NEW
type DockerConfig struct {
	// Host is the rootless socket; "" = unix://$XDG_RUNTIME_DIR/docker.sock.
	Host string
	// AgentPath is the linux box-agent of the IMAGE's arch, bind-mounted read-only at /.isolation/box-agent
	// ("" = LocalHostConfig.AgentPath).
	AgentPath string
	// NetHelper is an owner-pinned image digest holding nft, run once per box with NET_ADMIN in the BOX's
	// netns (--network container:<box>) to load the egress table before the agent starts. Empty: net.policy
	// is not claimed and NetEgress is refused (fail closed); NetNone and NetFull run.
	NetHelper string
}
```

Probe:
- Available only with a ROOTLESS daemon: `docker info` reports `SecurityOptions` name=rootless, and the socket
  is the user's own. A rootful socket or docker-group access is refused with `Missing: ["service:dockerd-rootless"]`.
- `limits.cgroup` needs cgroup v2 delegation of cpu, memory and pids to the user's slice, else `Missing:
  ["service:cgroup-delegation"]`.
- `Missing` also names `bin:docker` and `image:nft-helper` (token grammar, §10d).

Start:
- Start order (aw4), `--pull never` on EVERY image:
  1. a holder container (the NetHelper image, `sleep`), which owns the box's netns;
  2. the NetHelper loads the egress table in that netns, then READS IT BACK (`nft list table inet box`) and
     compares; a mismatch or failure stops the start, nothing runs;
  3. the box joins it: `docker create -i --rm --init --network container:<holder> --cap-drop ALL
     --security-opt no-new-privileges --log-driver none --user 0:0 --label agentkit.isolation.host=<hostID> --label
     agentkit.isolation.box=<boxID> --tmpfs /tmp --tmpfs /run/isolation ... --entrypoint /.isolation/box-agent
     <Image> box`, then `docker start -a -i` (as built: create's errors are a refusal before anything ran). The
     link is the attach's stdio. The box is the container's userns root, which is the host user.
- Network: NetNone gives the holder `--network none`. NetEgress gives it the default bridge (rootlesskit or
  slirp) plus the table. The table is `egressTable(allow)` from bwrap.go, the same rules, with Rules allows
  ahead of the reject: the gateway (10.0.2.2), the host's own addresses and RFC 1918/ULA/link-local are refused
  unless a Rule allows them. Nothing is published (no `-p`). As built: the container's resolvers (from the
  resolv.conf docker writes, 10.0.2.3 here) are let through on port 53 only, in place of pasta's DNS address.
- Mounts: The Tree is bind-mounted read-write, Mounts are bind-mounted, named mounts (§6) are binds of their keyed
  host directories (as built, F1: the same keying as bwrap, and no volume a release must find), and no other host
  path is. Overlays are refused (no capability to mount one).
- Limits: `--memory` and `--memory-swap` (MemoryMax), `--cpu-shares` (CPUWeight, through runc's shares-to-weight
  map), `--pids-limit`, each read back from the container's cgroup at start (a mismatch fails the start).
  MemoryHigh is refused (as built: `--memory-reservation` is memory.low on cgroup v2, not memory.high).
  `Spec.Cgroup` is refused; `CgroupParent` maps to `--cgroup-parent` under the user slice.
- Usage comes from the container's cgroup (cpu.stat, memory.peak, memory.current, memory.stat) when it can be
  read, else `docker stats --no-stream` for memory and the rest NotMeasured.
- The reaper removes containers (and holders and sidecars) only of a host instance that is DEAD by real
  liveness. Each host instance holds an flock on `<state dir>/instance-<id>.lock` while it lives, and the lock
  file records pid plus start time. Dead means the lock can be taken, or the pid's start time differs. "Not my
  instance" is never enough, so two daemons side by side during a handover never kill each other's boxes.
  Kill is `docker kill` of the box, its holder and its sidecars.
- Arch: the image's arch must equal the host's (`docker image inspect`). No emulation (linux.same).
- Provided: Kind docker-rootless, Version = the server version, Image = the digest.

- Test (docker): TestADockerBoxRefusesATagAndARootfulSocket (fakes the docker binary by re-execing the test
  binary, as scale_test does); TestADockerBoxCannotReachAPrivateAddressOrTheGateway (a REAL refused connect inside a real
  box, here and on the Surface, not a reading of the table); TestTheReaperSparesALiveHandoverPeer;
  TestTheReaperRemovesADeadHostsContainers.

### 4b. Resource providers (Carl; REOPENED: the per-kind §4b dun and aw4 approved is replaced)

A box-scoped service (a database, a cache, a queue) is a PROVIDER with lifecycle verbs, not a kind the library
knows. The library ships the mechanism only; Postgres is an examples catalog (§4c).

Naming: the existing lease interface `ResourceProvider` (workspace.go: `Name`, `Acquire(LeaseRequest)`) is
renamed `LeaseProvider` (pre-release, no shim), and §3's `LocalHostConfig.Resources` becomes `Leases
[]LeaseProvider`. `ResourceProvider` is this one.

```go
type ResourceProvider interface { // NEW (resource.go)
	Name() string
	// Acquire is idempotent per (box, name): a second call returns the same facts. The handle is persisted
	// at the host (<state dir>/resources/<instance>-<box>.json: box ids restart with each host instance) BEFORE the facts are returned, so the reaper can Destroy
	// after a crash.
	Acquire(ctx context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error)
	Check(ctx context.Context, h ResourceHandle) (ready bool, reason string, err error)
	Clean(ctx context.Context, h ResourceHandle) error // back to the known state, between uses
	Release(ctx context.Context, h ResourceHandle) error
	// Destroy is forced and idempotent: safe on a half-made or already-gone resource.
	Destroy(ctx context.Context, h ResourceHandle) error
	// Usage is cheap and idempotent; it must not fail on a half-made resource (report NotMeasured).
	Usage(ctx context.Context, h ResourceHandle) (ResourceUsage, error)
}
type ResourceRequest struct {
	Box, Name string
	// Key is derived by the LIBRARY: a stable hash of (owner, box, name), 20 lowercase hex, so a prefixed
	// name fits Postgres's 63 bytes. A host-side provider names every object it creates from Key, never
	// from Params (dun).
	Key       string
	Owner     string            // the box's owner (for keying on a shared service)
	Labels    map[string]string // the box's labels (project, class)
	Config    map[string]any    // the registration's (owner) config; nil for a box-run manifest
	Params    map[string]string // the caller's, already checked against AllowParams
}
type ResourceHandle json.RawMessage // the provider's own state; opaque to the library
type ResourceFacts struct {
	Env   map[string]string `json:"env"`   // merged into every exec's env, after the box's
	Addrs []string          `json:"addrs"` // host:port the box uses
	// Secrets (a password, a URL carrying one) are delivered like ExecSpec.Secrets and masked (§9): never
	// recorded, listed, or visible through Redacted. Env is NOT secret.
	Secrets map[string]string `json:"-"`
	AppliesTo string `json:"applies_to"` // "new execs": jobs already running keep their env
	// Provided states the isolation this resource gives, with its provenance (§7).
	Provided ResourceProvided `json:"provided"`
}
type ResourceProvided struct {
	Isolation  string     `json:"isolation"` // "process" (own server) | "logical" (own database on a shared one)
	Provenance Provenance `json:"provenance"`
	Basis      string     `json:"basis,omitempty"`
}

// Every metric says how it was obtained; Prov "" is NotMeasured, never a silent 0.
type Metric struct {
	Value int64      `json:"value"`
	Prov  MetricProv `json:"prov,omitempty"`
}
type MetricProv string // "measured" | "estimated" | "" (not measured)
type ResourceUsage struct {
	CPUMS, ReadBytes, WriteBytes Metric // cumulative, MONOTONIC
	MemoryCurrent, MemoryPeak    Metric
	DiskBytes                    Metric
}
type Usage struct{ ...; Resources map[string]ResourceUsage `json:"resources,omitempty"` } // NEW

type Resource struct { // Spec.Resources []Resource (NEW)
	// Name is a registration's name ("aw4-db") when Manifest is nil; else the box's own name for its box-run
	// manifest. Also the env/usage key.
	Name     string            `json:"name"`
	Manifest *Manifest         `json:"manifest,omitempty"` // a BOX-run manifest, defined by the Spec
	Params   map[string]string `json:"params,omitempty"`   // optional; for a registration, only its AllowParams
}
// Name-first (dun; Carl's `resources acquire aw4-db`): a registration is a named, project-tuned provider
// plus ALL its config. Every caller names it; the common case passes no params.
type HostPolicy struct{ ...; Resources map[string]ResourceRegistration } // NEW (§6)
type ResourceRegistration struct {
	Provider    ResourceProvider
	Config      map[string]any // server, templates, allow-lists, url params, ... (aw4-db's, §4c)
	AllowParams []string       // the only params a caller may set; any other is refused, naming it
}
type LocalHostConfig struct{ ...; ResourceSample time.Duration }   // NEW: usage sample period; 0 = 60 s
```

Lifecycle at the host:
- Acquire: providers run in Spec order after the box starts and before Main. Each Acquire, then Check until
  ready, bounded by `Manifest.ReadyTimeout` (default 30 s). Never ready fails the Acquire closed, with the
  last reason, after Destroy of every resource made so far and Release of the box (all or none, as §3).
- `Box.CleanResource(ctx, name)` (NEW; wire `box.resource-clean {name}`, owner or the box's holder) runs Clean
  then Check.
- On a running box (NEW; wire `box.resource-acquire {name, params, ttl, no_wait}`, `box.resource-release {name, force}`,
  `box.resources`):

```go
func (b Box) AcquireResource(ctx context.Context, name string, opts ResourceAcquireOptions) (ResourceFacts, error)
// TTL and NoWait are arguments, never ctx values (aw4): a ctx value crosses a link only if every hop
// re-serializes it, and a wrapper that builds a fresh ctx drops it silently (no TTL, a blocking wait, no error).
type ResourceAcquireOptions struct {
	Params map[string]string `json:"params,omitempty"`
	TTL    time.Duration     `json:"ttl,omitempty"`     // as Resource.TTL
	NoWait bool              `json:"no_wait,omitempty"` // as Resource.NoWait
}
func (b Box) ReleaseResource(ctx context.Context, name string, opts ResourceReleaseOptions) error
type ResourceReleaseOptions struct{ Force bool }
func (b Box) Resources(ctx context.Context) ([]HeldResource, error)
type HeldResource struct {
	Name  string
	Ready bool
	Facts ResourceFacts // Secrets always empty here
	Usage ResourceUsage
}
```
  - Gated as `resource.host` before the provider runs, like the start path. Allowed for the owner or the box's
    holder; Sideways otherwise, so denied without an Authorizer. On the root box: owner only.
  - Idempotent per (box, name): a second acquire returns the same facts. The handle is persisted before it
    returns, as at start. The resource is still released with the box and appears in its report.
  - The facts' Env and Secrets apply to execs started AFTER the acquire; running jobs' env does not change.
    `ResourceFacts.AppliesTo` (NEW, "new execs") says so in the returned facts.
  - The FACTS FILE (aw4 and dun), so processes already running can pick up a mid-session acquire:
    `$ISOLATION_RESOURCES` (NEW) is a per-box directory on the box's tmpfs, fixed at box start, mode 0700,
    in every exec's env, of a box that can take a resource: its kind gives it that tmpfs (bwrap's /run, docker's
    /run/isolation; host and landlock do not, and refuse resources, ErrNotImplemented) and the host has a
    registration or the Spec names a resource. Any other box's env is unchanged (docker's env.clean). On acquire the box agent writes `<name>.env` (the facts WITHOUT Secrets, `KEY=value`
    lines) and `<name>.secrets.env` (the Secrets, 0600), each atomically (temp plus rename), readable only by
    the box user; on release it removes both. The library writes them, not the provider (a host-side script
    cannot write into the box). Neither file's content is ever recorded.
  - A failed ReleaseResource dirties the box (taint, §2), exactly as at release, and Destroy runs at once.
  - In use (aw4): the box agent records which execs got the resource's Env and Secrets, meaning those started
    after the acquire, jobs included. If any is still running, ReleaseResource is refused with the existing
    `ErrBusy`, naming the exec and job IDs (no new ErrInUse; Release already uses ErrBusy for a pushed tree).
    With `Force`, those execs are killed and reaped first (process group or pid ns, as Release does), then the
    provider's Release runs; on failure Destroy runs and the box is dirtied and tainted as usual. An exec
    started BEFORE the acquire never blocks. Box Release is always Force for every resource.
- Release: each provider's Release runs before the box's own cleanup, in reverse order. The outcome is in
  `CleanupReport.Resources []ResourceRelease{Name, OK, Error}` (NEW). A failed Release makes the report dirty
  (ErrDirty, taint, §2) and Destroy runs at once; what Destroy could not remove is in `ResourcesLeft`.
- Destroy is also called by the reaper (a dead host instance's persisted handles, §4's liveness rule) and by
  `ClearTaint` for the taint's leftovers. A clear whose Destroy fails stays tainted.
- Usage: sampled every `ResourceSample` and ALWAYS once at Release (before it). Each sample is a
  `resource.usage {box, name, labels, usage}` event in the box's record, so a host can attribute by project or
  class. `Box.Usage` and the final `Usage` carry `Resources`.
- `isolation.Command` (OneShot) refuses a Spec with Resources: there is no box agent to run or remove one.

Pre-start, capacity and TTL (Carl, via aw4):

```go
type Resource struct{ ...
	Phase  string        `json:"phase,omitempty"`   // "" = runtime (after start, before Main) | "prestart"
	NoWait bool          `json:"no_wait,omitempty"` // at capacity: fail at once instead of queueing
	TTL    time.Duration `json:"ttl,omitempty"`     // 0 = the registration's DefaultTTL; capped at MaxTTL
}
type ResourceFacts struct{ ...; Mounts []Mount `json:"mounts,omitempty"` } // prestart only: host path, named volume, device
type ResourceRegistration struct{ ...
	// DefaultTTL 0 = no expiry: the resource lives exactly as long as its box. MaxTTL 0 = no cap.
	DefaultTTL, MaxTTL time.Duration
	RequireTTL         bool          // scarce pools: an acquire with no TTL (and no DefaultTTL) is refused
	Grace              time.Duration // after expiry with dependent execs, before the forced destroy; 0 = 5 m
	OnExpire           string        // "taint" (default) | "kill"
}
var ErrAtCapacity = errors.New("isolation: resource at capacity") // NEW
type AtCapacityError struct{ Name string; RetryAfter time.Duration; Position int } // Is(ErrAtCapacity)
// Optional, by type assertion (and the manifest's optional `capacity` verb).
type CapacityReporter interface{ Capacity(ctx context.Context) (free, inUse int, err error) }
func (b Box) ExtendResource(ctx context.Context, name string, d time.Duration) (expires time.Time, err error) // wire box.resource-extend
func (b Box) HeartbeatResources(ctx context.Context) error // extends every held TTL resource by its TTL, up to the cap; wire box.resource-heartbeat
func (h *LocalHost) ResourceInventory(ctx context.Context) ([]ResourceInventory, error)                     // wire host.resources; RemoteHost too
type ResourceInventory struct {
	Name         string
	Free, InUse  int // -1 when the provider has no capacity verb
	Queued       int
	OldestWait   time.Duration
}
type HeldResource struct{ ... // also covers a PENDING acquire, so a desk can show "2nd in line, ~3 min"
	State    string        // "held" | "pending"
	Expires  time.Time     // zero = lives as long as the box
	Position int           // pending: place in the registration's queue (1 = next)
	EstWait  time.Duration // pending: the library's estimate (RetryAfter, else the mean hold time of the last releases)
}
```

1. Pre-start. A `Phase: "prestart"` resource is acquired BEFORE the box starts; its facts' Mounts merge into the
   box's Spec and pass the same narrowing (§7) as Spec mounts (a device is refused unless the Spec's policy
   allows devices).
   - The box does not start until every prestart resource's Check is ready, bounded by Acquire's ctx. Any
     failure: Destroy everything acquired so far, and Acquire fails closed.
   - Release and Destroy of a prestart resource run only AFTER the box is gone and its mounts released, never
     while mounted (Box Release: runtime resources first, the box, then prestart ones).
   - Runtime `AcquireResource` stays for resources with no mount; a runtime acquire whose facts carry Mounts
     is refused (and the made resource destroyed).
2. Capacity and queueing. A provider may answer Acquire with `*AtCapacityError{RetryAfter, Position}` (a
   manifest: exit 75 with `{"at_capacity": {...}}`).
   - The library queues the request FIFO per registration and retries when another holder's Release or
     Destroy frees a slot, or at RetryAfter, whichever is first, until the caller's ctx ends.
   - Events: `resource.queued {position, est_wait}` (the same data as a pending `HeldResource`), `resource.started`, `resource.dequeued {reason}` (ctx, granted,
     refused).
   - `Resource.NoWait` returns the AtCapacityError at once (`errors.Is(err, ErrAtCapacity)`, RetryAfter set).
   - Inventory: `ResourceInventory` per registration; under a fleet, per member (`MemberInfo.Resources`, §10b).
3. TTL and extension (dun's refinement). The default is the registration's DefaultTTL; when it sets none, the
   resource lives exactly as long as its box, with no expiry. A Spec or acquire may request a TTL, capped at
   MaxTTL (the cap applied is in the facts). A registration may set `RequireTTL` (scarce pools).
   `ExtendResource` and `HeartbeatResources` both count as extensions, capped the same way. Expiry shows in
   `Resources()`, Usage and inventory.
   - At expiry the library releases it under the ErrBusy rules. With dependent execs still running,
     `OnExpire` decides: "kill" kills them and releases (as Force); "taint" (default) taints the box and
     force-destroys the resource after `Grace`.
   - Always an event: `resource.expiring {name, at}` at 10% of the TTL or 5 minutes before expiry, whichever
     is SHORTER; `resource.expired` at T. Never silent.
     `resource.expired` comes twice: when the expiry begins (no reason), then naming the action that ran
     (`released`, `killed`, `tainted`, then `destroyed` after Grace; a prestart one `killed` or `tainted`).
   - Extend never loses a race to the expiry (aw4): the expiry checks that it is still due and marks itself
     begun in one step, so an `ExtendResource` (or heartbeat) either lands first, and the resource lives to
     the expiry it returned, or is refused with `ErrGone`. Never a success the expiry then undoes.
   - A box that ends on its own (its agent dies) is released by the host at once, its resources with it
     (forced); the TTL and the restart reaper are not what reclaims them while the host lives.
   - The reaper: an EXPIRED lease is reclaimable with no liveness guess (the expiry is persisted in the
     handle). Tradeoff: a live holder that misses extensions during a daemon handover loses the resource;
     `resource.expiring` is its warning.
- Test: TestAPrestartMountIsInTheBoxAndNarrowed; TestAFailedPrestartDestroysTheRestAndFailsClosed;
  TestAPrestartResourceIsReleasedOnlyAfterTheBoxIsGone; TestARuntimeAcquireWithMountsIsRefused;
  TestAtCapacityQueuesFIFOAndStartsOnRelease; TestAtCapacityRetriesAtRetryAfter; TestNoWaitReturnsAtCapacity;
  TestTheQueueGivesUpWithTheCtx; TestInventoryCountsFreeInUseQueued; TestTheTTLIsCappedAtMax;
  TestExtendIsCapped; TestNoDefaultTTLLivesAsLongAsTheBox; TestRequireTTLRefusesAnAcquireWithout;
  TestAHeartbeatExtendsUpToTheCap; TestAPendingAcquireShowsPositionAndEstimatedWait; TestExpiryWithNoExecsReleases; TestExpiryWithAnExecTaintsThenDestroysAfterGrace;
  TestOnExpireKillKillsThenReleases; TestExpiringIsAnnouncedAtTheShorterOf10PctOr5Min; TestTheReaperReclaimsAnExpiredLease.

Trust, by where the provider runs:
- A provider that runs INSIDE the box (a Manifest with `Where: "box"`, run by the box agent in the box's netns,
  pid ns and cgroup) is box code: any Spec may define it, and it is contained like Main.
- A provider that runs ON THE HOST (against a shared service, or one that starts containers) is registered by
  the host owner in `HostPolicy.Resources`. A Spec may only NAME it (`Resource.Name`), never define it: a
  Spec carrying a Manifest with `Where: "host"` is refused. Each use is gated by the Authorizer as op
  `resource.host` (NEW `OpHostResource`; Target the provider name, TargetLabels the box's, `Access.Params`
  NEW the Spec's params; Sideways for a non-owner, so it fails closed without an Authorizer), checked before
  Acquire runs.
- Host-side providers never take an object's identity from the Spec (dun, blocking):
  - Everything they create is named from `ResourceRequest.Key`. Names of things on a shared service (user,
    database) are DERIVED, not params at all.
  - Server address and port belong to the owner's registration, never to the Spec.
  - A param that names a SHARED object (a template) must be on an owner allow-list in the registration; any
    other value is refused.
  - Release, Destroy and Clean act only on what the persisted handle names. The host writes the handle from
    the provider's Acquire output; a handle is never taken from a Spec or a client.
  - Params are hostile input. Host-side scripts quote identifiers (`format('%I')`) and pass values as bind
    variables, never by string concatenation.
  - Box-side manifests may take params freely: they are box code.

The built-in MANIFEST provider: each verb is a command, JSON on stdin, JSON on stdout.

```go
type Manifest struct { // NEW; NewManifestProvider(name string, m Manifest) ResourceProvider for the host side
	Where        string              `json:"where"`         // "box" | "host"; REQUIRED
	Verbs        map[string][]string `json:"verbs"`         // the six verbs: argv, all REQUIRED; `capacity` optional
	Required     []string            `json:"required"`      // params that must be set; a missing one is an error naming it
	Ports        []string            `json:"ports"`         // params that are box-loopback ports: refused on a HostPorts clash
	ReadyTimeout time.Duration       `json:"ready_timeout"` // 0 = 30 s
	VerbTimeout  time.Duration       `json:"verb_timeout"`  // per verb run; 0 = 60 s
}
// stdin:  {"verb", "box", "name", "key", "owner", "labels", "params", "handle"}
// stdout: acquire {"handle", "env", "secrets", "addrs", "provided"}; check {"ready", "reason"}; usage ResourceUsage; capacity {"free", "in_use"};
//         others {} . A non-zero exit or unparsable stdout is the verb's error (stderr's tail in it).
```
No shell: argv runs directly (`runTool`'s rules, files/scale.go). A box manifest's argv resolves inside the box.

Shipped: `isolation/resourcetest.Run(t, p ResourceProvider, params)` (NEW, stdlib `testing`), the conformance
suite every provider and manifest runs:
- every verb twice (idempotent);
- Destroy on a half-made state (Acquire killed midway), and on an already-destroyed one;
- Check after Clean is ready;
- usage counters never go backwards across samples;
- a metric marked measured moves under load (the suite's `Load` hook);
- Usage on a half-made resource returns, NotMeasured where it must, and does not fail;
- `Hostile`: every verb runs with hostile params (quotes, `;`, NUL, `..`, values of 1 MiB), and the pass
  asserts that nothing outside the handle changed (the suite's `Snapshot` hook: the provider's view of its
  shared service before and after). For the fork (§4c, 2) it also asserts that box A's role cannot
  connect to box B's database once Check has run.

- No Postgres is shipped as a provider under `isolation/` (Carl, via dun); a mention is fine. The library ships the mechanism: ResourceProvider,
  the manifest provider, `resourcetest` with the Hostile pass, Key, `ResourceFacts.Secrets`, name-first
  registration, runtime acquire and release (ErrBusy and Force), usage with provenance, the persisted handle
  and the reaper. The planned `postgres-server` and `postgres-fork` lease entries in `isolation/resources/doc.go`
  are removed with it: their cases are catalog entries 2 and 6 below.
- Relation to leases: a Resource is per box; a lease (§3) is per workspace and may share one across
  workspaces. Entry 5 is the lease-shaped case.
- Default: no registrations; a Spec or call naming one is refused with the name.
- Test: TestAHostManifestInASpecIsRefused; TestAHostProviderIsGatedByTheAuthorizer;
  TestAFailedReleaseTaintsAndDestroys; TestTheReaperDestroysAPersistedHandle; TestUsageIsSampledAtRelease;
  TestAMissingRequiredParamIsNamed; TestAPortClashWithHostPortsIsRefused; TestCommandRefusesResources;
  TestAParamOffTheAllowListIsRefused; TestAMidSessionAcquireReachesLaterExecs;
  TestARunningJobDoesNotSeeANewResource; TestADoubleAcquireReturnsTheSameFacts;
  TestAReleasedResourceIsGoneFromLaterExecs; TestASidewaysAcquireIsDenied;
  TestARunningJobRefusesReleaseWithErrBusyNamingIt; TestForceKillsTheJobThenReleases;
  TestReleaseSucceedsAfterTheJobEnds; TestAnExecStartedBeforeTheAcquireDoesNotBlock;
  TestARunningJobSeesTheFactsFileAfterAnAcquire; TestTheFactsFileIsGoneAfterRelease;
  TestTheSecretsFileIs0600; TestNeitherFactsFileReachesTheRecord; plus resourcetest.Run over a fake manifest
  provider in-tree, so the suite itself is tested without a database.

### 4c. The Postgres catalog: `examples/resources/postgres/` (aw4's write-up, measured)

Source: aw4's write-up and scripts (2026-12-13), measured on aw4's test server at 127.0.0.1:5433 (PostgreSQL
18.7, tmpfs, fsync off, host load 9-44). The scripts move in as they are: `lib.sh` plus one directory per
entry (`lease/`, `fork/`, `readonly/`, `schema/`, `workspace-schema/`, `server/`), each with `manifest.json`,
a registration where host-side, and the six verbs. `resourcetest.Run` runs over `examples/`, Hostile
included, in CI wherever a Postgres is available, and skips otherwise. Nothing moves into `isolation/`.

Common to the host-side entries (`lib.sh`):
- argv[1] of every verb is the owner's registration file. It names the server, the admin credential
  (`admin_password_file`), `url_query` (`sslmode=disable`; default none) and every shared object. Nothing
  is read from the request except Key and the handle; a request with params is refused.
- Names are `<name_prefix><key>`, refused when the Key is not `[a-z0-9]+`, the name is over 63 bytes, or it
  is on `protect`. Identifiers go in as psql variables (`:"box"`, `:'pw'`); a DO body reads them through
  `set_config` and uses `format('%I')`.
- The box role's password is HMAC(registration secret, Key): fresh per box, the same on a repeated acquire,
  never stored. PGHOST PGPORT PGUSER PGDATABASE in Env; PGPASSWORD and the URLs (the registration's
  `facts.url_env` list, e.g. `TEST_DATABASE_URL`) in Secrets.
- PostgreSQL 16+ is required: the admin (CREATEDB and CREATEROLE, not superuser) holds ADMIN only over the
  roles it made, and names them through `GRANT box TO admin WITH INHERIT FALSE, SET TRUE`.
- Script wall times are dominated by about 8 psql and jq starts; a Go provider would come close to the
  server-side figures.

SAFETY (in the README and the fork entry):
- `REASSIGN OWNED` must NEVER be used. It reaches shared objects: run inside one copy, it handed the template
  database and an unrelated database to the box role (measured). With the admin as the template owner it
  would hand over every project's test database on the server.
- Ownership moves object by object, in this order: `GRANT CREATE, USAGE ON SCHEMA` to the new owner first;
  the box grants the admin CREATE on the database for the duration (ALTER SCHEMA OWNER checks it for the
  CURRENT user); tables, sequences, views, routines, types and large objects; schemas LAST; then the
  admin's CREATE is revoked.
- `REVOKE ... FROM PUBLIC` runs AS the owner: as the admin it is a silent no-op with a warning.
- `DROP DATABASE` runs under `SET ROLE box`: it needs the owner.

1. Lease: check out a single existing database (`lease/`). When: a pool of pre-made databases, e.g. a big
   seeded fixture too costly to copy. Each pooled database is owned by its own NOLOGIN role; Acquire picks
   one under `pg_advisory_xact_lock` and gives the role LOGIN and an HMAC password; Release sets NOLOGIN,
   `PASSWORD NULL` and terminates its sessions. A pooled owner that is a superuser, has CREATEDB, CREATEROLE
   or BYPASSRLS, or is the admin, is refused. Cost: ~1 ms (ALTER ROLE). Isolation: exclusive, but the data
   is whatever the last holder left; Clean can only end sessions. Cleanup never drops anything. Capacity is
   the pool size (§4b's AtCapacityError when empty).
2. Fork: `aw4-db` (`fork/`, registration `fork/aw4-db.registration.json`). The DEFAULT for per-box work.
   - Acquire: role `box_<key>` (LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION
     NOBYPASSRLS, `connection_limit` 40), then `CREATE DATABASE box_<key> TEMPLATE <tpl> OWNER box_<key>
     STRATEGY <copy_strategy>`, PUBLIC revoked as the owner, and every object handed over in the SAFETY
     order. Final ACL `{box=CTc/box, admin=c/box}`. FORCE RLS still applies to the box as owner (measured).
   - Template: `<template.prefix>` + 12 hex of sha256 over the `*.up.sql` files of `migrations_dir` (C-locale
     order), on `allow_templates`. `build-template` (also run by acquire, and by the owner or a post-land
     hook) builds under `<tpl>_b<pid>` with the project's own migrator (aw4: `bin/db migrate`, 9.8 s with the
     compile), applies `post_sql` (`DROP SCHEMA public`), discards the build if the migrations changed, then
     RENAMEs and only then sets `IS_TEMPLATE true ALLOW_CONNECTIONS false`. No lock while building: the first
     RENAME wins, losers drop theirs. Keeps the newest `keep` (2); a DROP waits for a copy in progress. A
     branch with new migrations gets main's template and migrates the rest.
   - Copy strategy is registration config (`copy_strategy`): FILE_COPY ~14 ms (forces a checkpoint: cheap
     only with fsync off; the first copy took 116 ms), WAL_LOG 27-35 ms for a durable server. Handover 25
     ms. Script wall 255-966 ms; release 74-205 ms; Clean (drop and re-copy, which KILLS open connections)
     127-542 ms.
   - Check: the role and database exist, the database is the role's and accepts connections, PUBLIC has no
     grant, and nothing in it is still the admin's. Release is Destroy. Destroy drops the database as the
     box role `WITH (FORCE)`, then the role; a handle naming anything but `box_<key>` is refused.
   - Usage: DiskBytes measured (`pg_database_size`); ReadBytes estimated (`pg_stat_database.blks_read` x
     block size, carried across a Clean so it stays monotonic); CPU, writes and memory NotMeasured
     (pg_stat_statements needs a superuser on 5433).
   - Provided: logical, Declared, Basis "own database and role on <server>, copied from <tpl>; NOCREATEDB,
     PUBLIC revoked; the server, its catalogs and its connection pool are shared".
   - Breaks a copy: a connection to the template (CREATE DATABASE waits up to 5 s; `ALLOW_CONNECTIONS false`
     prevents it); copying a template not flagged `datistemplate` (non-owners may not); event triggers and
     superuser-only extensions cannot come from a non-superuser's template.
   - Gap: a box role can still CONNECT to any database that grants PUBLIC CONNECT (measured: `aw4_test`,
     its 54 test schemas, all 41 database names). The owner runs `REVOKE CONNECT ON DATABASE <each> FROM
     PUBLIC` once; owners keep their access. Stronger, not in v0.50 (dun): pg_hba through an owner-permitted
     include file, one line per box role; with NOCREATEDB, `sameuser` fits, since the one database is named
     like the role.
   - Reaper: the library's (§4b) calls Destroy on each persisted handle of a dead host instance; the script
     needs nothing more.
   - NOCREATEDB is deliberate: aw4's e2e `Ephemeral` test (CREATE DATABASE) fails in a copy, so it moves to
     schemas or to entry 6.
   - Mid-session (`resources acquire aw4-db`): no params, so nothing in the running box changes; new execs
     get Env and Secrets, running ones read §4b's facts file.
3. Read-only (`readonly/`). A role with CONNECT, USAGE and `SELECT ON ALL TABLES` plus
   `default_transaction_read_only` (advisory; the grants are the wall: INSERT is denied even after `SET
   default_transaction_read_only=off`, measured). Cost: grants; release is revoke plus DROP ROLE. Gaps:
   tables made after acquire are not granted; any function PUBLIC may EXECUTE still runs (as its owner when
   SECURITY DEFINER); when the admin does not own the database `GRANT CONNECT` does nothing and PUBLIC's
   default CONNECT is what admits the role. Usage: nothing attributed (not the box's database).
4. Schema per box (`schema/`). `CREATE SCHEMA <box> AUTHORIZATION <box>`, then the migrations run AS the box
   role, so it owns every object; the schema is named like the role, so `"$user"` finds it. Another box gets
   "permission denied for schema", and neither can create in `public`. Cost: replay 190-230 ms server-side,
   wall 581 ms; release 120 ms. Gap: other boxes can read the table names in the catalog (39). Wrong for
   aw4's suite, whose testpg must CREATE its own schemas (CREATE on the database).
5. Workspace parent schema-set (`workspace-schema/`). One migrated parent schema per migrations hash
   (build-then-RENAME); each box gets `pg_dump -n parent --no-owner --no-acl --enable-row-security`
   (required under FORCE RLS, or the dump fails), renamed with sed and restored AS the box role. Cost: dump
   87 ms plus restore 111-120 ms, wall 377-612 ms; release 120 ms. WHEN NOT TO USE IT: it loses to the fork,
   ~80 ms against ~40 ms (14-35 copy plus 25 handover), is fragile (the textual rename can rewrite data rows
   containing `<parent>.`; `CREATE TABLE (LIKE ... INCLUDING ALL)` is faster but loses foreign keys, views,
   policies and seed rows), and adds no wall. Use it only inside a box that cannot CREATE DATABASE, e.g.
   testpg forking test schemas from a fork's `aw4` schema instead of replaying (~80 ms against 190 ms).
6. Server per box (`server/`, Where box). initdb from the host's binaries inside the box on its tmpfs, at
   `127.0.0.1:<port>`; `user`, `database`, `port` REQUIRED params (its own server). Cost: 0.6-0.8 s before
   migrations (initdb 487 + start 113 ms; with replay 134 ms more), 40-49 MB of tmpfs and ~90 MB RSS per box
   (estimated), release 107-147 ms, and a Clean that re-runs initdb. The tmpfs counts against the BOX's
   memory limit: size MemoryMax for it. Missing binaries: Check's reason `bin:postgres-<ver>`, Acquire fails
   closed. Fully measured through a sub-cgroup. Provided: process, Probed. Use it only when a project needs
   its own server settings or a superuser-only extension (on 5433 `pg_stat_statements` needs a superuser;
   pgcrypto, citext and hstore install as the database owner, measured).

The sidecar: the same strategy as entry 6 with a container around it: an image, `--pull never`, and a 256 MB
`shared_buffers` floor per run. aw4 already runs it on the Surface (`aw4-pg-<id>`, the run's container in its
netns). It ships as this paragraph only, not as an example (Carl: not efficient).

Removed with the old generic shared-server manifest: `allow_createdb` and its revoke-on-every-Check sweep (a
fork never opens that window), the `template0` default (an empty database is useless to a migrated
project), `allow_pre16` (the fork needs PG16+ SET semantics) and `url_env` as a param (now registration
`facts.url_env`). aw4-db's registration fields replace them.

aw4 findings, for aw4 to file (not this library's): 35 leaked databases and 52 `ovl_ro_*` roles on 5433 that
nothing sweeps; `ensuredb.InstanceSQL` lacks the CREATEROLE start.sh grants; every sandboxed box can reach
every database on 5433 with aw4's own credentials (the largest gap, which entry 2 closes for boxes once the
owner revokes PUBLIC CONNECT).

### 4d. Domain egress rules (Carl: in v0.50.0; as built)

`Rule.To` has always taken a domain ("github.com", "*.golang.org"); every provider refused one. Now bwrap and
docker (with a NetHelper) keep them; lima inherits bwrap's. A provider that cannot keep a rule still fails Create.

```go
type Rule struct{ ...; QTypes []string `json:"qtypes,omitempty"` } // NEW: "TXT" only, on an allow domain rule
const GNetDomains Guarantee = "net.domains"                         // NEW
type DNSDenial struct{ Name, QType, Reason string; Suppressed int } // NEW: Event "net.dns-deny", Event.DNS
type Started struct{ ...; OnNetEvent func(sink func(Event)) }      // NEW: the driver's events to its host
type Resolution struct{ ...; Warnings []string }                    // NEW: RuleWarnings(spec.Rules)
func RuleWarnings(rules []Rule) []string                            // NEW
// box-agent dns <config> [-- cmd...]: the resolver (cmd/box-agent; isolation.DNSGuardMain)
```

Semantics (agreed with dun and aw4, plus the third consumer's two):
- NetNone + egress allow domain rules (+ Ports, Proto) is a hostname allowlist. Under NetEgress domain rules add
  names and change one other thing: DNS goes through the box's resolver and every other resolver is refused.
  NetFull refuses domain rules (no firewall). IP rules beside domain rules work under NetNone too.
- Deny domain rule: NXDOMAIN for the name, first match wins (allow rules before it keep it allowed). A name block,
  not an address block. Ports, Proto or QTypes on a deny domain rule are refused.
- Matching: exact, or "*." for SUBDOMAINS on a label boundary: `*.example.com` is not `example.com` (the apex
  needs its own rule) and not `badexample.com`. Case-insensitive, trailing dot ignored.
- Every allow rule matching a name (before a matching deny) learns its addresses into ITS sets, `d4_<n>` and
  `d6_<n>` (ipv4_addr / ipv6_addr, flags timeout, size 16384), and its chain line carries the rule's ports and
  proto: a name allowed on :443 opens its address on :443 only.
- CNAMEs: when the queried name is allowed, the end of its CNAME chain (16 links at most, in the answer) is
  learned whatever its names are (the CDN case). A query naming a CNAME target directly needs a rule of its own.
- A and AAAA alike. A box with no global v6 address gets an empty AAAA answer; NetNone's final reject drops v6.
- Rebinding guard: an answer address in loopback, link-local, RFC 1918, CGNAT, ULA, 0/8, 240/4, multicast or the
  box's own networks never enters a set; it is stripped from the answer unless an IP rule covers it (then kept,
  not learned). The private-range reject sits BEFORE the sets in the chain.
- Query types: ANY, AXFR, IXFR are REFUSED always; TXT is REFUSED unless the matching allow rule lists it in
  QTypes; every other type for an allowed name passes through as it came, learning nothing.
- Lifetime: element timeout = the record's TTL floored at 60 s and capped at 1 h; the box's answer TTL is capped
  at 1 h too, so the box never caches an address longer than the set holds it. An element is rewritten
  (`destroy` + `add` in one transaction: nft 1.0.8 / Linux 6.3, checked at the resolver's start) only when it
  would expire before the new answer's TTL.
- Established flows survive expiry: `ct state established,related accept` is the chain's second line, so only a
  NEW connect needs a live element; a new connect to a private range never reaches the sets.
- The answer is sent only AFTER the set update succeeded; a failed update is SERVFAIL. Fail closed everywhere: a
  resolver that cannot start (or cannot update its sets) fails Create.
- Denials are Event `net.dns-deny` (`Event.DNS`: name, qtype, reason not-allowed / denied / qtype), one per key
  per 30 s with a Suppressed count, Access.Box set by the host. The key is the name for not-allowed/denied (the
  name is refused, every type: a lookup's A and AAAA are ONE event, QType the first, the other counted) and
  name+type for qtype. Each goes to OnEvent AND into the box's record (`Box.Events`, via `box.record`). An
  exec's Wait and the box's Release flush first (`Started.NetFlush`): the host writes `flush <nonce>` on the
  resolver's control channel (bwrap: a FIFO in the scratch; docker: the sidecar's stdin) and waits for the
  `{"flush":nonce}` marker, which the resolver queues behind every denial (a denial is queued before its
  answer is sent), so what an exited command was refused is an event when Wait returns. Bounded: 500 ms;
  a flush that ran out marks the resolver slow and later ones do not wait until a marker returns.

The chain (domain mode; a box WITHOUT domain rules is byte-identical to before: same egress.nft, same
resolv.conf `nameserver 169.254.53.53`, same argv, pinned by TestABoxWithoutDomainRulesIsByteIdentical):

```
oif "lo" accept
ct state established,related accept
meta mark 0x00001d53 ip daddr <upstream> meta l4proto { tcp, udp } th dport <53> accept
meta l4proto { tcp, udp } th dport { 53, 853 } reject
<IP rules>
ip daddr { 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16 } reject
ip6 daddr { fc00::/7, fe80::/10 } reject
ip daddr @d4_<n> <ports> counter accept      (per allow domain rule)
ip6 daddr @d6_<n> <ports> counter accept
reject                                       (NetNone only)
```

The resolver (dnsguard.go) is the box agent binary's `dns` mode, on `127.0.53.53:53` UDP and TCP in the box's
netns; the box's resolv.conf names it alone. Its upstream sockets carry SO_MARK 0x1d53, the only way past the
port-53 reject; setting a mark takes CAP_NET_ADMIN over the netns, which no box process has.
- bwrap: the pasta shell loads the table, then execs `<agent> dns <scratch>/dns.json -- bwrap ...`: the resolver
  runs as root of pasta's user namespace (it writes the sets), starts bwrap as its child once it serves and exits
  with its status (125 before bwrap if it cannot serve: a bootstrap failure). The box's user namespace is a child
  of pasta's (no capability over the netns), its pid namespace its own (it cannot name the resolver), the resolver
  undumpable, its config in the scratch under the hidden $HOME. Upstream: pasta's DNS forward (169.254.53.53:53).
  Events: a FIFO in the scratch the host holds open read-write. Domain rules need the box agent, so the one-shot
  Command path refuses them; NetNone with domain rules runs pasta (no `--unshare-net`).
- docker: the holder (now also for NetNone with domain rules), the table loaded and read back (sets included,
  counters normalized), then a sidecar `docker run -i --rm` of the NetHelper image in the holder's netns with
  `--cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE`, the agent bound in as entrypoint, its config
  on argv; its stdout is "ready" then the events. Then the box, with a shared read-only
  `<state dir>/resolv-dns.conf` bound over /etc/resolv.conf. Upstream: the container's resolvers (10.0.2.3:53).
  The sidecar is one of the box's containers: killed and removed at release, and checked by it.
- Bounds: 64 UDP queries and 16 TCP connections in flight (more dropped), 4 KiB queries, 10 s TCP read deadline,
  64 queries per TCP connection; the learned map capped at 4x the set size; the event limiter at 4096 names. The
  wire parser (dnswire.go) refuses forward or self compression pointers, names over 255 bytes, more than 512
  records; FuzzDNSParse holds it to no panic and no hang.

net.domains is claimed only where MEASURED, on a real box with the real resolver and chain (dnsprobe.go), against
an in-process upstream (no internet): a disallowed name is NXDOMAIN, the probe address is refused before its name
resolved, the allowed name resolves to it, and then the connect passes. bwrap measures it per LocalHost
(`bwrapHost`, with the host's agent; pasta maps TEST-NET-1 192.0.2.1 to the host's loopback in that box only),
lazily, the first time a Spec has domain rules or a Policy names net.domains, so a host that never asks starts no
measuring box. docker measures it in its probe after the egress measurement; 192.0.2.1 is not reachable from a
container, so it reads the allow set back and the set rule's packet counter instead. A Spec with domain rules on
a provider that did not measure net.domains is unavailable for it, naming why. net.policy is unchanged.

Limits (documented in dnsrules.go, not fixed):
- A name filter, not TLS inspection: an address shared by many names (a CDN's) admits all of them once one allowed
  name resolved to it.
- A wildcard forwards any label under its zone upstream: the query name is a channel to that zone's authoritative
  servers (exfiltration by lookup).
- A wildcard over a zone where anyone can make a name (*.github.io, *.s3.amazonaws.com, *.workers.dev, *.pages.dev,
  *.herokuapp.com, ...: a built-in list) lets anyone point a name at their own address: RuleWarnings flags it (and
  a wildcard over a whole TLD), Resolution.Warnings carries it; it is not refused.
- An address in an MX's or SRV's glue, or an HTTPS record's hints, is not learned: the client falls back to A/AAAA.

Ambiguities, read the safe way: deny domain rules are name blocks only (an address block would also block every
other name on a shared address); TXT is opt-in per rule (QTypes), ANY/AXFR/IXFR never; an unmatched name under
NetEgress is forwarded but learns nothing; private answers are stripped, not returned unconnectable; domain rules
under NetEgress also refuse 53/853 elsewhere (otherwise a deny rule is walked around); the one-shot Command path
refuses domain rules (no agent to be the resolver).

Tests: dns_test.go (matching, policy, chain golden, byte-identical golden, CNAME, rebinding, TTL, refresh, the
answer waiting for the set, SERVFAIL, events, wire, FuzzDNSParse), dns_bwrap_test.go (real boxes: allowlist and
ports, wildcard apex, private answers refused, no other resolver, established flow outlives expiry, the box cannot
rewrite its resolver, Command refused, LocalHost measurement and events), dns_docker_test.go (real rootless boxes:
the same through the set counter, no other resolver, the docker probe's measurement and events).

## 5. Lima: a driver plus a deployment

Deployment, which agentkit documents and does not drive:
- The VM is the owner's. Its provisioning (bwrap, passt, nft, AppArmor userns, the guest box-agent of
  linux/<guest arch>) is a template in `docs/isolation-lima.md` (NEW doc).
- aw4's long-lived shape is `box-agent serve <sock>` as a guest systemd user unit. A remote daemon reaches it
  through `ssh mac limactl shell <vm> -- box-agent dial <sock>` and a RemoteHost
  (`HostAgentServe`/`HostAgentDial` exist).

Driver `KindLima`, on a macOS LocalHost: one box per inner bwrap box, by ADOPTING an existing instance
read-only.

```go
type LocalHostConfig struct{ ...; Lima LimaConfig } // NEW
type LimaConfig struct {
	Instance  string // the adopted instance; "" = KindLima unavailable
	AgentPath string // the guest's box-agent path (linux, guest arch)
	// Manage lets the driver start a stopped instance. Default false: read-only adoption (aw4), never create,
	// edit, stop or delete.
	Manage bool
}
```

- Probe: `limactl --tty=false list --json <inst>` (the one instance): status, vmType, arch, mounts. A stopped
  instance is `Available: false`, with Reason "instance <x> is Stopped" and `Detail["vm.state"]`. Then the
  guest's `box-agent probe` (NEW mode: the bwrap probe as JSON, `{"probe", "arch", "os"}`). Guarantees are the inner bwrap's (dun), with Version "lima <v> / bwrap <v>" and Arch
  the guest's.
- Start: `limactl --tty=false shell --workdir / <inst> -- <AgentPath> run`, the spec JSON on stdin (NEW mode). The guest helper runs the
  bwrap driver's Start in the guest and joins the inner agent's link to its stdio. It exits with the box, so
  the Driver contract ("ends when the link closes") holds.
- Mounts: the Tree and every Mount (and Overlay lower) must be under a WRITABLE virtiofs mount of the instance,
  at the same path.
  Otherwise the Resolution or UnavailableError reason says "the tree <p> is not under a writable mount of
  <inst>" (dun).
- Release: the guest helper's cleanup report is returned through the link.
- Default: no instance, so unavailable.
- Test: on the Mac only (an agentkit-test-N instance under the agreed limits); argv tests via the re-exec
  fake.

## 6. Host-owner policy (aw4 gap 5; Carl's fixed-profile host)

```go
type LocalHostConfig struct{ ...; Policy HostPolicy } // NEW
type HostPolicy struct {
	// Floor is required of EVERY Acquire, Kind specs included: its Require is added to the box's, its Prefer
	// to Prefer. Unmet fails closed (UnmetError).
	Floor Policy
	// Mounts are named mounts a Spec uses by name (Spec.Named), never by path.
	Mounts map[string]NamedMount
	// Filter sees each Acquire's Spec BEFORE the Floor is applied, so it cannot loosen the Floor: it may
	// rewrite the Spec (labels, named mounts) or refuse it. It runs at the host agent.
	Filter func(ctx context.Context, who Identity, spec *Spec) error
}
type NamedMount struct {
	// Src is a host directory (bwrap, lima) or volume name prefix (docker).
	Src   string
	Dst   string // default Src
	RW    bool
	Scope MountScope // REQUIRED: no default; an empty Scope is a config error
	// Overlay mounts a READ-ONLY lower with a per-box upper (Spec.Overlays' mechanism): the box writes, the
	// shared lower never changes. Required for Scope shared unless RW is false.
	Overlay bool
	// Verified is the host's statement of why its content can be trusted ("go.sum + sumdb", "pnpm integrity").
	// It is recorded as a DECLARED basis, never Probed (§7).
	Verified string
}
type MountScope string // "shared" | "owner" | "label:<key>"
type Spec struct{ ...; Named []string `json:"named,omitempty"` } // NEW: names from HostPolicy.Mounts
```

- Keying: owner gives `<Src>/<sha(owner)>`. `label:<key>` gives `<Src>/<sha(owner, label value)>`: a label
  scope is ALSO split by owner, so a writable cache is never shared across owners (dun). Shared gives `<Src>`.
- A shared mount is never writable: shared is RO, or RO plus `Overlay` (a per-box upper). A shared RW config
  is an error.
- cache.no-poison per box (narrow.go): a shared Overlay mount keeps it as PROBED (the lower is read-only by
  mechanism). A `Verified` statement adds only a Declared basis, `Provided.Basis[cache.no-poison]`, and never
  meets a Require without `Accept: [Declared]` (§7). Content verification is not a wall in any case: the box's
  env can turn it off (`GOSUMDB=off`, `GONOSUMDB`, `GOFLAGS=-mod=mod`, pnpm's `--no-verify-store-integrity`).
- aw4's split, as config, not code: GOCACHE is `label:project` RW; GOMODCACHE and the pnpm store are shared
  with Overlay; toolchains are shared RO.
- What the RW GOCACHE trades (security review, 2026-12-13): a keyed RW mount is SHARED by every box of its
  owner (and label), so box A can plant a go-build action entry that box B links into its binary. EVERY
  read-write named mount therefore drops cache.no-poison, wherever its Src is and whether or not it has a
  Cache budget (before, only a Src under the host process's own cache paths did); a `Verified` statement keeps
  it as DECLARED, as before. A Require of cache.no-poison (Accept probed) now refuses a box with aw4's RW
  GOCACHE: give each box its own GOCACHE (the box's /tmp, the default), or an Overlay of a shared one, or
  accept the sharing with `Verified` + `Accept: [declared]`. go-build has no content verification of its own,
  so its Verified statement is the owner's trust in its other boxes, nothing more.
- `SharedRW` (dogfooding gap 4, 2026-12-13): the host owner's explicit opt-in for a shared mount to bind Src
  ITSELF read-write (the user's warm `~/.cache/go-build`, shared with the host and every box). Only HostPolicy can
  say it (a Spec reaches it by name); it needs Scope shared and RW and refuses Overlay and Verified (no statement
  makes a directory every box writes trustworthy). The box drops cache.no-poison outright, never declared, with
  `Probe.Narrowed` (so an UnmetError) naming the mount. Profiles: the caches item `shared-rw`, already in the
  v0.50 table (a raw RW Mount of a host cache asked for it), so the frozen hashes are unchanged: open/loose allow,
  balanced+ refuse unless a layer allows it. A shared RW mount without SharedRW is still a config error.
- A named mount is a separate mount from the box's Tree: a hardlink between them is EXDEV. Tools that hardlink
  out of a cache (uv, pnpm) fall back to copying or need their copy mode (`UV_LINK_MODE=copy`, pnpm's
  `package-import-method=copy`).
- Raw `Spec.Mounts` stay allowed. `Access` for OpAcquire gains `Spec *Spec` (NEW, Redacted), so the Authorizer
  decides raw paths: it is the one decision hook.
- Test: TestTheFloorBindsAKindSpec; TestASharedRWMountIsAConfigError; TestASharedOverlayCacheKeepsNoPoison;
  TestVerifiedIsDeclaredNotProbed; TestALabelScopedCacheIsSplitByOwner; TestTheFilterCannotLoosenTheFloor.

### 6a. Admission across processes (dogfooding gap 5, 2026-12-13; slots.go)

boxrun's machine-wide flock slot budget, moved into isolation. `Slots{Dir, N, Poll, OnWait}` with
`TryAcquire(SlotHolder) (*Slot, error)` (full: `*AtCapacityError{Name: "slots:<dir>", RetryAfter: Poll}`),
`Acquire(ctx, SlotHolder)` (polls; ctx ends it; OnWait once), `Status()`, `Check()`; `*Slot.Release/Update/Holder`;
`DefaultSlotsDir(name)`. A slot is an flock on `<Dir>/slot-<i>`: the kernel drops it with its holder's last fd, so a
SIGKILLed holder frees its slot with no cleanup; flock is per open file description, so two Slots in one process
exclude each other too. Dir: this uid's, 0700, no symlink; slot files O_NOFOLLOW|O_CLOEXEC and checked to be this
uid's regular files. `LocalHostConfig.Admission` / `CommandOptions.Admission` = `*Admission{Slots, Hold, Wait}`:
taken after Acquire's cheap checks and BEFORE the handover gate (a wait holds nothing of the host's); Hold `box`
(default) keeps it to the box's release (Release, main exit, orphan, Close: next to the disk unhold), `start` only
until Acquire/Command returns; Wait false is an immediate AtCapacityError (Command: an UnavailableError wrapping
it). The holder record (pid, cwd, argv, start, box, kind) is for Status/OnWait. A box handed over to a successor
keeps its slot: the slot's fd is dup'd across the exec (`BoxHandover.Slot`: dir, index, holder, fd), and an flock is
the open file description's, so the lock is held with no gap; the successor checks it is the same file (SameFile
against its own Admission's slot path) and takes it again (a no-op on its own description). A box with no slot
carried (no Admission before, another Dir/N) takes one at adoption, never waiting; the budget full, it is adopted
anyway on an OVER slot (`<Dir>/over-<i>`, `SlotHolder.Over`, `box.admission-over`): an upgrade never fails a running
box for admission. Over slots are counted: `try` holds k+1 free slots at once (k = over slots held) before it keeps
one, so a new acquire waits until slots used + over < N; holding them (not probing) keeps two racing acquirers from
filling past N. Every carried descriptor (the host's locks, each box's links, each slot) is made close-on-exec at
the top of AdoptLocalHost (`cloexecCarried`), before any probe, resume or adoption forks a child: a slot fd marked
only at its box's adoptSlot was inherited by every child forked before it, holding the flock past the box
(R5F-L3, TestAdoptMarksEveryCarriedFdCloseOnExecBeforeAnyOtherStep). Status lists over slots after the N. Tests: slots_test.go,
TestAnAdoptedBoxHoldsItsAdmissionSlotInTheSuccessor (mutation: the fd not dup'd → adopted on an over slot),
TestABoxAdoptedOverAFullBudgetIsCountedSoNewAcquiresWait (mutation: over not counted → an acquire succeeds).

## 7. Guarantee provenance (dun + aw4)

```go
type Provenance string // NEW
const (
	Probed   Provenance = "probed"   // checked here, now: a measurement, or the mechanism's presence (Basis says which)
	Declared Provenance = "declared" // stated by config (a raw host in a VM/container)
	Attested Provenance = "attested" // stated by an Attestor at enrollment (§10)
)
type Provided struct {
	...
	// Provenance per guarantee: EVERY guarantee in Guarantees has one. A guarantee with no provenance is NOT
	// MET, never assumed Probed (aw4): a missing entry is a bug, and it fails closed.
	Provenance map[Guarantee]Provenance `json:"provenance"` // NEW
	// Basis is who or what stands behind a non-probed claim, or a narrowed one ("declared by
	// k8s/agents-small", "pnpm integrity").
	Basis map[Guarantee]string `json:"basis,omitempty"` // NEW
}
type Probe struct{ ...; Provenance map[Guarantee]Provenance; Basis map[Guarantee]string } // NEW, same meaning
type Policy struct {
	...
	// Accept is which provenances meet Require. nil = Probed only: a declared or attested guarantee never
	// meets a Require silently.
	Accept []Provenance `json:"accept,omitempty"` // NEW
}

// KindHost stops being a stub: it runs the box agent as a plain child, no walls, and claims exactly
// LocalHostConfig.Declared.
type LocalHostConfig struct{ ...; Declared *Declared } // NEW
type Declared struct {
	Guarantees []Guarantee
	By         string // the deployment that stands behind them: Basis
}
```

- KindHost is picked only when `Policy.Providers` names it (existing rule). Its BOX is always destroyed at
  release; under a fleet its After is forced to destroy (§8). A declared guarantee meets Require only when `Accept` includes it; it counts for Prefer, and Missed says
  so.
- The Authorizer sees provenance through `Access.TargetProvided *Provided` (NEW).
- Test: TestADeclaredGuaranteeNeverMeetsRequireUnlessAccepted; TestAKindHostBoxReportsDeclaredWithItsBasis.

## 8. Reuse and the after-policy (dun's defaults; aw4 5b)

```go
type ReuseScope string // NEW
const (
	ReuseFresh ReuseScope = ""      // DEFAULT: a machine with no tenant before (complete history, none)
	ReuseOwner ReuseScope = "owner" // only this owner's boxes ran here before
	// ReuseLabel: "label:<key>", only boxes of this owner with the same label value (aw4: label:project).
	// Always split by owner.
)
type AfterPolicy string // NEW
const (
	AfterDestroy AfterPolicy = ""     // DEFAULT: a provider machine is terminated after this box
	AfterWipe    AfterPolicy = "wipe" // a clean CleanupReport returns the slot
)
type Spec struct {
	...
	Reuse ReuseScope  `json:"reuse,omitempty"` // NEW
	After AfterPolicy `json:"after,omitempty"`  // NEW
	// Reattach lets a NEW handle reattach the box's running jobs after its link dropped (dun's pty session),
	// for as long as the Orphan timer lets the box wait. Default false (aw4 5b): on the last handle's drop,
	// jobs are killed; the box waits only for Release (Apply or Discard) and Job() returns ErrGone.
	Reattach bool `json:"reattach,omitempty"` // NEW
}
type BoxInfo struct{ ...; Reattach bool; Machine MachineHistory } // NEW: Reattach as asked; the machine's history
type MachineHistory struct {
	ID       string    `json:"id"`       // the PROVIDER INSTANCE id (persisted in fleet.Store), not per boot
	Since    time.Time `json:"since"`
	Complete bool      `json:"complete"` // false: a static machine (life before the agent is unknown)
	Uses     int       `json:"uses"`
	Owners   int       `json:"owners"`   // distinct owners, not who
}
```

Rules:
- Reuse and After are FLEET PLACEMENT concepts: the fleet Manager applies them when it picks a member.
- A LocalHost applies neither: every box is destroyed at Release (killed, reaped, scratch removed) and the
  machine is never retired by a box. A Spec's Reuse and After matter only when a fleet places it. KindHost's
  "always destroy" means the BOX.
- `Root()` is not an Acquire: no Reuse or After rule applies to the root box.
- `any` is dropped, deliberately. With "never wipe-reuse across owners" (dun) it equals owner.
- Fresh needs a member with `Complete` history and zero uses, so only a provider-created machine has it.
- Destroy terminates a provider machine after the box. A Static member (`fleet.Static`) REFUSES an After
  destroy placement with a reason ("member <id> is static: it cannot be destroyed"), unless its pool's
  `recreate` func (§10b) can recreate it. It is never retired.
- Wipe needs a clean CleanupReport. A dirty one taints the member (§2) until a person clears it
  (`fleet.Manager.Clear`).
- GPUs (Spec.GPUs) leave state a CleanupReport cannot see: GPU memory is not scrubbed between processes
  by default. So after a box that held a GPU, a member is NOT wipe-reused for another owner unless its pool
  declares a GPU scrub; the default is destroy (a provider machine) or retire (a Static one). Same-owner
  wipe-reuse is unchanged. Placement counts GPUs from the member's Capacity, and honours GPUExclusive
  (dun). Built in fleet round 3 (§10b, "As built (round 3)"): a Static member is kept from other owners
  (MachineRecord.GPUTenants), not retired; a provider machine likewise.
- Test: TestAStaticMemberRefusesADestroyPlacement; TestWipeNeverReusesAcrossOwners;
  TestADroppedLinkKillsJobsUnlessReattach; TestAReattachBoxStillEndsOnItsOrphanTimer;
  TestRootIsNotSubjectToReuse.
- As built (Reattach; host.go's "Drop and close", drop.go):
  - A handle goes one of two ways, and only the LAST one's going decides anything. CLOSED is the caller's
    own act (`Box.Close`, `box.close` on the wire): the jobs run on, exactly as before Reattach existed, so
    a caller that means to come back closes first and keeps them. DROPPED is the link ending under a handle
    still open (`ServeHost`'s teardown calls `DropBox`, not `Close`): a client crash, `RemoteHost.Close`,
    a fleet Manager's Detach. Why the split: aw4's default (kill on drop) only makes sense for the case
    nobody chose; killing on an orderly Close would have broken every caller that closes and reopens.
  - Drop, no Reattach (the default): every running job, workspace jobs too, is SIGKILLed through the box's
    own Scope calls (no new agent wire), each recorded `job.drop-kill`; `Job` on one is `ErrGone` (not
    NotFound: the new handle can tell "killed when the link dropped" from "never existed"). The kill runs
    off the lock, bounded by 30 s; an `Open` during it waits for it, so a new handle never sees a job that
    is about to die. A MAIN job killed so does NOT release the box (watch checks the gone set): the box
    waits for Release or its orphan timer like a box with no main, because the drop says "the caller went
    away", not "the work finished", and a release would Discard a pushed tree nobody decided on.
  - Drop + Reattach: jobs run on, output into the ring; a new handle's `Job(id, 0, w)` replays it with no
    gap (the test checks one pid and an unbroken counter across the drop).
  - The orphan timer starts in all three cases: Reattach widens what survives a drop, never how long.
  - A drop is carried through any serving, not only a LocalHost's (drop.go's `Dropper`). It is an optional
    interface, `Drop() error` (no ctx or reason, as Close: a link's teardown calls it), that a Box may
    satisfy; ServeHost's teardown calls `DropBox` (Drop if a Dropper, else Close). A LocalHost's handle
    is one (detach as a drop). A RemoteHost's box is one: it sends `box.drop`, which the serving host
    answers as its link ending under that one handle would (DropBox on it; not gated, as box.close is
    not: the caller could end its link for the same), while the link and its other handles live on. A
    fleet Manager's boxes (fleetBox, and a member's root box) forward Drop to the RemoteHost box they
    wrap. So a client drop at a ServeHost serving a Manager is a drop at the member's LocalHost, exactly
    as for a client served the member directly: jobs killed unless Reattach, the box kept for its orphan
    timer. A Box wrapper that does not forward Drop turns a drop through it into a close (the old
    limit, now only a wrapper's). dun and aw4 need no change: neither wraps a Box it serves (aw4's
    PolicyHost hands out the LocalHost's boxes as they are). A member older than `box.drop` answers it
    ErrNotImplemented and its handle stays open until the Manager's link to it ends.
  - The other case, the member losing the Manager (its session link ends, a Detach, a Manager crash), was
    a drop already and is unchanged: the member's own ServeHost tears down that session's handles as
    drops, so a box without Reattach has its jobs killed there (TestADetachKillsTheJobsOfABoxWithoutReattachButTheBoxIsAdopted).
  - Test (fleet/clientdrop_test.go, each case against a served Manager and the member's LocalHost served
    directly, side by side): TestAClientDropThroughAManagerKillsTheJobAsADirectOneDoes;
    TestACleanCloseThroughAManagerKeepsTheJobAsADirectOneDoes. Mutation-checked: fleetBox.Drop as a
    Close; remoteBox.Drop sending box.close; the served box.drop as a Close; DropBox always closing;
    remoteBox.Close sending box.drop.
  - Behavior change for dun: its dund-restart tests now set Reattach (a dund crash without it kills jobs).
  - Mutation-checked (each makes a test fail): Reattach ignored; no orphan timer for a dropped Reattach box
    (also with the box.orphan event kept); a drop taken as a close; a drop-killed main releasing the box.
    TestAClosedHandleKeepsItsJobsWithoutReattach; TestADropThatLeavesAHandleOpenKillsNothing.

## 9. Secrets

Today: `ExecSpec.Secrets` (values, per exec, never stored) and mcpmgr's `SecretResolver`.

```go
// NEW, in isolation. The same method set as mcpmgr.SecretResolver, so one value satisfies both: no adapter
// (mcpmgr stays zero-internal-dep).
type SecretResolver interface {
	Resolve(ctx context.Context, ref string) (map[string]string, error)
}
type SecretRef struct { // NEW
	Ref  string `json:"ref"`            // "op://Dev/github/token", "env:NAME", "file:/p", "aws-sm://…"
	Key  string `json:"key,omitempty"`  // which entry of the resolved map; "" = the only one
	Env  string `json:"env,omitempty"`  // deliver as this variable, or
	File string `json:"file,omitempty"` // as a 0400 file at this box path (tmpfs only)
	// Broker is RESERVED: "git-credential", "ssh-agent", "http-header:<host>". v0.50.0 refuses any non-empty
	// value (ErrNotImplemented).
	Broker string `json:"broker,omitempty"`
	// At is where the ref is resolved: "manager" (default) or "member". With member, the member's own
	// SecretResolver resolves it and the value never crosses the fleet link.
	At string `json:"at,omitempty"`
}
type ExecSpec struct{ ...; SecretRefs []SecretRef } // NEW: this exec only
type Spec struct{ ...; SecretRefs []SecretRef }     // NEW: box lifetime; never in Redacted
type LocalHostConfig struct{ ...; Secrets SecretResolver } // NEW
const OpSecretUse = "secret.use" // NEW Access op, Target = the Ref
```

- Where values are resolved: at the first host agent toward the client whose config has `Secrets`. That is the
  LocalHost that owns the box, or the fleet Manager (§10), which sends values to the member over its
  securelink link (`At: "manager"`, the default). With `At: "member"`, the member's own resolver resolves it,
  and a member without one refuses the ref. The client of a RemoteHost sends only refs, so the process that drives the model never sees
  a value.
- Each ref is authorized (`OpSecretUse`: TargetLabels, Who, Link), recorded as `secret.use` by ref only, and
  delivered as Env (like `ExecSpec.Secrets`) or a File on tmpfs under `/run/isolation/secrets/`, removed at
  exec end or Release.
- Masking, on by default, guards against ACCIDENTAL spillage (a .env one exec wrote and another cat'd, a
  file secret's trailing newline, a PEM on a pty, an argv in a job list, a denial that quotes a name), not
  intentional exfiltration: a process that holds a secret can always encode it. The controls for intent are
  which secrets a box gets at all and trust's consent. The algorithm is `agentkit/secretmask` (one copy,
  shared with trust). Each box has ONE masker, its record's: every value delivered in the box joins it
  (the box's, a grant's, a resource's, each exec's Secrets and SecretFiles) for the box's life, and every
  exec's Stdout and Stderr (the box's and its workspaces', the job ring and Job replay, a stray's ring),
  JobInfo's Argv and Name (Jobs, and every event carrying one) and every string of every recorded event
  (box.record returns that masked copy, which is what the host hands OnEvent) are masked with ALL of it.
  Forms: the value, the value less trailing whitespace, a multi-line value's CRLF form (pty ONLCR) and each
  line of 8 bytes or more, and for those of 8 bytes or more their base64 and URL-escaped forms; overlapping
  matches mask their union. A value split across writes is caught by a carry-over shorter than the longest
  form; after an exec's output finished, a straggler's later writes are dropped. Not caught: any other
  encoding, base64 of a larger blob that contains the value (its alignment differs), fs reads and
  tree.changes (docs/isolation-security.md, "Masking"). `ExecSpec.NoMask` (NEW) leaves out of the exec's
  own streams only the values it alone brought.
- Backends: an in-tree `isolation/secretstore` (NEW, stdlib) with `Env()`, `File(dir)` and
  `OnePassword(account)`, the last via the `op read` CLI (no shell, timeout). AWS Secrets Manager goes in
  isolation-provider-aws. Vault and 1Password Connect over HTTP come later.
- v0.50.0 ships all of the above and RESERVES Broker (use without the value entering the box). Default: no
  resolver, so any SecretRef is refused.
- Test: TestASecretRefNeverReachesTheClient (a RemoteHost; the client's wire bytes never hold the value, through
  exec output, tree.changes and fs reads of the secret file's path);
  TestASecretIsMaskedAcrossAWriteBoundary; TestAResourceURLPrintedByTheBoxIsMaskedEverywhere (the caller's
  stdout, a job's replay and the record); TestSecretUseIsAuthorizedAndRecordedByRefOnly;
  TestASecretFileIsGoneAfterTheExec.

## 10. Fleet

### 10a. Agent end (root module, cmd/box-agent)

```
box-agent connect --manager host:port --manager-key <b64> --key <path>
                  --pool <name> --slots N [--declare declared.json]
                  [--evidence-cmd "<cmd>"]
```

- It dials out over TCP with `securelink.ResumeClient` (pinned manager key). Its first call is `member.hello`
  (NEW):

```go
type MemberHello struct { // NEW, isolation
	Pool     string    `json:"pool"`
	Slots    int       `json:"slots"`
	Capacity Capacity  `json:"capacity"`
	Declared *Declared `json:"declared,omitempty"`
	Evidence []byte    `json:"evidence,omitempty"` // --evidence-cmd's stdout (AWS: the IMDSv2 identity doc + signature)
}
```

- `Declared` is refused unless the pool's recorded config (`Pool.Declared`, §10b) lists that exact
  declaration. A member never self-labels its guarantees.
- The manager passes the ORIGINAL Who and Link of each call through to the member (a `host.*`/`box.call`
  envelope field set only by the manager's link). The member uses them for OpSecretUse and owner-scoped cache
  keys (§6), never the manager's own identity.
- Then it serves `ServeHost` over the session, with the manager's link as Owner. `--evidence-cmd` keeps AWS
  code out of the root module: isolation-provider-aws ships `cmd/aws-evidence`.
- Drain: `host.drain` (NEW wire) makes Acquire return `ErrDraining` (NEW). Boxes run on, and `host.drained` is
  sent when the last one is released.
- Preempt: the member's evidence command can also watch for interruption (`--preempt-cmd`, NEW: its output is
  a deadline). It sends `host.preempt {deadline}`, and every holder gets `box.preempted` (NEW Event kind, with
  `Event.Deadline time.Time` NEW).
- Resume: the control link resumes through securelink. A box's jobs follow `Spec.Reattach` (§8).

### 10b. isolation/fleet (root module, stdlib)

```go
package fleet

type Config struct {
	Listen     net.Listener       // members dial in here
	Key        securelink.Keypair // the manager's static key (members pin it)
	Pools      []Pool             // the person's recorded act of trust (aw4 5a)
	Authorizer isolation.Authorizer; Decisions *isolation.Decisions
	Secrets    isolation.SecretResolver
	Place      func(ctx context.Context, spec isolation.Spec, ms []MemberInfo) (string, error) // nil = first fit, then lowest cost
	// ScaleUp is asked before the manager raises a pool's desired count for a waiting Acquire: the caller's
	// veto (aw4's budgets). nil = allowed up to the recorded Max. Max itself is never raised.
	ScaleUp func(ctx context.Context, pool string, n int) bool
	Store   Store // REQUIRED: machine history and taints survive restarts and daemon handovers
	Events  func(Event)
	HelloTimeout time.Duration         // AS BUILT (H): a session's wait for member.hello; 0 = 30 s
	Link         isolation.LinkOptions // AS BUILT (H)
}
// Store is the host's persistence, in agent.Store's pattern: the library calls it, the host implements it.
type Store interface {
	LoadMachines(ctx context.Context) ([]MachineRecord, error)
	SaveMachine(ctx context.Context, m MachineRecord) error // after every placement, release, taint, clear
}
type MachineRecord struct { // keyed on the PROVIDER INSTANCE id (i-0abc, a static pairing's name), not per boot
	Instance, Pool string
	History        isolation.MachineHistory
	Tainted        []string // box ids ("<member>/<box>") whose cleanup failed, or did not check under wipe on a static machine
	Tenants        []Tenant // AS BUILT (H): each distinct owner (+ labels) since History.Since; what Reuse is decided against
}
type Tenant struct{ Owner string; Labels map[string]string } // AS BUILT (H)
type Pool struct {
	Name      string
	Provider  Provider      // Static(recreate) for machines that only dial in
	Attestor  Attestor      // required: no TOFU
	Slots     int           // per member
	Min, Max  int           // a person's; the scaler never raises Max (aw4 5d)
	Idle      time.Duration // scale down after
	MaxUses   int           // recycle after N boxes (0 = no limit)
	MaxAge    time.Duration
	Ephemeral bool          // forces After destroy: one job per machine
	Declared  []isolation.Declared // the only declarations a member of this pool may present (§10a)
}
type Provider interface {
	SetDesired(ctx context.Context, n int) error // ASG desired capacity; Static: error unless n == current
	Terminate(ctx context.Context, instance string) error
	Instances(ctx context.Context) ([]Instance, error)
	Info() ProviderInfo
}
type Instance struct{ ID, State string; Launched time.Time }
type ProviderInfo struct {
	CostPerHour float64; Currency string
	ColdStart   time.Duration; Arch string
}
type Attestor interface { // proves a member on static key `key` belongs to this pool
	Verify(ctx context.Context, key []byte, hello isolation.MemberHello) (Attested, error)
}
type Attested struct {
	Machine    string
	Guarantees map[isolation.Guarantee]string // guarantee → basis ("AWS Nitro, i-0abc")
}
func Static(recreate func(ctx context.Context, member string) error) Provider // never launched or destroyed (dun); recreate, when
                                                                            // non-nil (a compose container restart), satisfies After destroy
func Paired(lookup func(key []byte) (machine string, ok bool)) Attestor // dun: a LIVE lookup of person-approved pairings; a new pairing enrolls without a manager restart
func New(ctx context.Context, cfg Config) (*Manager, error)

type Manager struct{ /* … */ } // implements isolation.Host
func (m *Manager) Members(ctx context.Context) ([]MemberInfo, error)
func (m *Manager) Pools(ctx context.Context) ([]PoolInfo, error)
func (m *Manager) Drain(ctx context.Context, member string) error
func (m *Manager) Clear(ctx context.Context, member string) error // a person's: untaint
type MemberInfo struct {
	ID, Pool, Arch, State string // ready, busy, draining, tainted
	Slots, Free           int
	Provided              isolation.Provided // guarantees WITH provenance
	History               isolation.MachineHistory
	ColdStart             time.Duration; CostPerHour float64
	Resources             []isolation.ResourceInventory // the member's registrations: free, in use, queued (§4b)
	Preempted             time.Time                     // AS BUILT (H): the member's host.preempt deadline
}
type PoolInfo struct {
	Name                        string
	Min, Max, Desired, Up, Free int // Free: free slots across ready members
	Arch                        string
	ColdStart                   time.Duration
	Provided                    isolation.Provided // what a member of this pool delivers, WITH provenance
	CostPerHour                 float64
}
type Event struct { // member.enroll|refuse|drain|taint|preempt|terminate, pool.scale, box.place
	Kind, Pool, Member, Box, Reason string; Desired int; Time time.Time
}
```

- Targeted Acquire (aw4: scheduling stays above Host): `Spec.Target string` (NEW): `"pool:<name>"` or
  `"member:<id>"`. Place is bypassed, and a target that cannot take the box is an error, never a silent
  re-place. A LocalHost accepts only "" or its own name. A targeted pool at zero (or full) WAITS, bounded by
  the Acquire's ctx, asking `ScaleUp` for one more machine; a veto, or Max reached, fails at once with the
  reason.
- Contradictions refuse, naming BOTH rules:
  - KindHost (declared) needs After destroy, and a Static member can only meet it through `recreate`. Without
    one: "declared guarantees need destroy; member <id> is static and cannot be destroyed".
  - The default fresh+destroy on an all-static fleet: "fresh needs a new machine; every member of <pool> is
    static".
- Enrollment: A member is accepted only if its hello names a Pool in Config AND that pool's Attestor verifies
  it; otherwise `member.refuse`. An unrecorded pool is refused, and there is no trust-on-first-use. Each
  accepted machine produces `member.enroll` under its pool.
- Scaling: desired = clamp(Min, busy + waiting, Max); down to Min (0) after Idle; Drain before Terminate; a
  member with a box still holding an unreturned pushed tree is never terminated until it is Released; the
  scaler never changes Max.
- Placement honours `Spec.Reuse`/`After` against `MemberInfo.History`, and Pool limits win when stricter
  (MaxUses, MaxAge, Ephemeral).
- Inventory: the Manager's `Host.Capacity` is the sum. `Members`/`Pools` are the detail aw4 needs to schedule
  above it.
- Test (all with fakes: a fake Provider, members in process over net.Pipe+securelink):
  TestAMemberOfAnUnrecordedPoolIsRefused; TestTheScalerNeverRaisesMax; TestScaleToZeroDrainsFirst;
  TestATargetedAcquireBypassesPlace; TestATaintedMemberTakesNoBox;
  TestAPreemptReachesTheHolderWithItsDeadline.
- As built (H), where the text above was silent or the code differs:
  - Box ids under a Manager are `"<member>/<box>"`; Taints, ClearTaint and Open/Release use them. Provider.Terminate
    also lowers the desired count (an ASG's terminate with decrement).
  - Root is refused (ErrNotImplemented): a member's root box is unconfined exec on a shared machine. A member's MCP
    servers are `MCP("<member>/<server>")`, gated as mcp.open by the Manager's Authorizer; MCPList names them so.
  - Wire: member→manager `member.hello` (→ `{member, pool}`), `member.box-ended {box, why, report}` (queued by the
    member until a link takes it, so the after-policy runs on a box that ended while the link was down),
    `host.drained`, `host.preempt {deadline}`; manager→member `host.drain` and every host.* call with a `via`
    envelope `{who, link, secrets, secret_files}`, honoured only on an owner link served with
    `ServeHostConfig.Forwarded` (`RemoteHostOptions.Forward` sends it).
  - The member's LocalHost authorizes with `fleet.ManagerDecides`: the Manager decides every call, including
    OpSecretUse for member refs, before forwarding. Manager-resolved Spec refs reach the member's box.init as
    values (`isolation.WithResolvedSecrets`).
  - A Static member's Reuse owner/label is decided on the tenants since its agent enrolled (its earlier past is
    unknown, which is why it is never fresh). Wipe with a report whose checks did not run retires a provider
    machine and taints a static one.
- As built (H2: aw4's review of H, dun's four, and the handover design both agreed):
  - A member serves several managers: `MemberConfig.Managers []ManagerLink{Addr, Key, Name, HostAdmin}`
    (`Dial func(ctx, addr)`, nil = TCP). One session per (link key, Manager INSTANCE): `Config.Instance`
    (default random per process) is told to the member by `member.welcome` before the hello's reply. Box
    ownership is per (key, instance): List, Open and Release on a session see only its own boxes (and so
    Jobs and Lookup, through a handle). No box transfer. A Manager restarted with the same Instance adopts
    its boxes at hello (dun). `HostAdmin` (per link) grants a member-wide drain, every taint, Reprobe and
    Root; without it a drain is the session's own, taints are its own boxes', and the Manager never destroys
    or recreates the machine (`MemberHello.HostAdmin`; a destroy placement is refused naming it).
  - Slots: `MemberHello.Held` and `member.load {held}` tell each session the boxes of the member's OTHER
    LIVE sessions; `MemberInfo.Free = Slots - own - Held`. A box whose manager has no live session does not
    count (the coordinator's rule), so a member can run over Slots while a same-Instance restart adopts.
    (Superseded: round 3's (a) counts them, and secreview-2's M6 enforces Slots at the member.)
  - `Manager.Handover(ctx)`: closes `Config.Listen` FIRST, refuses new Acquires (ErrDraining), then sends
    `member.redial` to every member, which dials that link's Addr again WITHOUT dropping its session. A
    duplicate of a live session at one Manager is answered `{"duplicate": true}` and dropped by the member.
    `Close` sends `member.bye`: the member releases that instance's boxes (Discard) and their slots free;
    no after-policy runs for a Close. A crash (no Close) leaves them to the host's orphan bound.
  - Liveness: fan-out reads are parallel, each bounded by `Config.MemberTimeout` (5 s); `Members` sets
    `Unavailable`. `member.ping` every `PingInterval` (15 s), `PingTimeout` (10 s): a silent link is
    detached (`member.detach`). A second session for a member whose old one answers a ping is refused; a
    silent one is replaced (`member.replace`).
  - Leaks: a canceled Acquire returns at once; the member's acquire is awaited on its own bounded ctx and
    the box released (`box.reap`). The sweep (`ReconcileInterval`, 1 min) releases an unknown, non-adopted
    box of this instance on its second sighting (none while an Acquire is in flight), ends a placed box the
    member does not run on two sweeps, and ends a box whose member stayed away past `LostAfter` (15 min).
  - Admission: `MaxPending` (32) / `MaxPendingPerSource` (8) bound connections before hello; with only
    Paired pools a key no pairing knows is refused in the handshake.
  - A provider pool refuses a machine its `Instances` does not list.
  - `MachineRecord.Tainted []isolation.Taint` (Box, Owner, Labels, At; no report). Taints, ClearTaint and
    Clear(member) gate a non-owner (`Identity.Owner` is never asked; an in-process zero Identity is no
    owner) with the Manager's Authorizer exactly as taintaccess.go does (per taint OpTaintClear whole /
    OpTaintRead Redacted, an unscoped read when none, OpTaintClear on every taint for Clear).
  - `MemberInfo` gains Held, Health, Capacity, HostAdmin, Unavailable; `Manager.Undrain`, `Manager.Instance`,
    `Manager.RootOf`. Root works only for a `Pool.SingleOwner` pool (Static + Paired, else a config error),
    gated OpRootExec, capped by the member's Ceiling and HostAdmin.
  - `MemberConfig.Ceiling func(ctx, isolation.Access) error`: deny-only, synchronous, asked after
    ManagerDecides on every Host call of a session and every handle call (it wraps the served Authorizer).
    It decides on Op, Kind, Spec and Via, never Who. `isolation.Access.Via` is the authenticated manager
    link (its Name or KeyID), set by ServeHost on every call of a forwarding link and recorded.
  - `ServeHostConfig.Forwarded` is honoured only on an owner link of Kind SecureKey, unless
    `ForwardedAnyLink`; `ServeHostConfig.Calls` carries the member.* manager calls. Every RemoteHost call
    path (and remoteBox's host calls) returns `*HostUnavailableError` when its link is down.
  - New wire: manager→member `member.welcome {member, pool, instance}` → `{link}`, `member.ping`,
    `member.redial`, `member.bye`, `member.undrain`; member→manager `member.load {held}`.
- As built (Detach; manager.go, member.go):
  - Ending a Manager is one of two acts. `Close` is "stop and release" (member.bye, unchanged).
    `Manager.Detach(ctx)` is "stop, keep the boxes", for a daemon's upgrade restart: no member.bye, the
    links close, and every Host call after is ErrClosed as after Close. It has NO wire of its own: the
    absence of bye is the whole message, so to a member a Detach and a crash are the same event, and there
    is one recovery path (adopt at hello) instead of two. ctx bounds only the wait for the link goroutines.
  - At the member the links ending DROP the handles the Manager held (§8): orphan timers start, jobs of a
    box without Reattach are killed, jobs of a Reattach box run on. A successor with the same key AND the
    same `Config.Instance` adopts the boxes at hello within the orphan bound. The default Instance is random
    per process, so a host that wants adoption must persist it (Config.Instance's doc says so).
  - Never last-one-wins across processes. Two Manager processes given one Instance (a botched restart:
    the old one not yet gone) would otherwise silently steal each other's boxes. `member.welcome` now pings
    an existing session to the same (key, instance) with `member.ping` (a manager-side handler, new: it
    answers unless that session was replaced or the Manager closed) bounded by
    `MemberConfig.PingTimeout` (0 = 10 s). One that answers keeps its boxes and the new session is refused
    (ErrDenied); only a dead one (no transport, no answer, or an error answer) is replaced. The cost is up
    to PingTimeout on a restart whose predecessor's link is half-open; the alternative was a split brain.
  - Mutation-checked: Detach sending bye; a second live claimant replacing the first.
    TestADetachedManagersSuccessorAdoptsTheBoxWithItsJobStillRunning;
    TestADetachedBoxWithNoSuccessorEndsOnItsOrphanBound;
    TestADetachKillsTheJobsOfABoxWithoutReattachButTheBoxIsAdopted;
    TestASecondLiveManagerWithTheSameInstanceIsRefusedAtTheMember.
- As built (round 3: aw4's review of 844612b, N1-N4 and (a)-(e), items 4-5, (i), (ii)):
  - **Store is compare-and-swap (N1).** Consumers implement:
    ```go
    type Store interface {
        LoadMachines(ctx context.Context) ([]MachineRecord, error)
        LoadMachine(ctx context.Context, instance string) (m MachineRecord, ok bool, err error)
        SaveMachine(ctx context.Context, m MachineRecord) error
    }
    var ErrConflict error // SaveMachine's, wrapped or not: errors.Is
    ```
    `MachineRecord.Version uint64`: SaveMachine stores m only if the stored record's Version equals
    m.Version (0 = no record yet), and stores it with Version m.Version+1; else an error that Is
    ErrConflict. Every write is an op on a fresh copy (record.go `updateLocked`: reload with LoadMachine,
    reapply, retry, 16 tries): a taint is a merge (`addTaint`, by box), Clear removes only the taints it
    saw, a use adds Uses+1 and a tenant. A use is ONE CAS: on a conflict the placement is decided again on
    the stored record (`errRetry`), never placed on a stale one. Two Managers on one Store keep each
    other's uses, tenants and taints.
  - **Taint scope is the link KEY, persisted (N2).** `isolation.Taint.Via` is the fleet manager link
    (`viaFrom(ctx).ID`, the KeyID) the box came through, set at Acquire and kept on every taint the box's
    end, a resource reap or a failed acquire records, and persisted with it. A non-admin session sees and
    clears a taint whose Via is its key, or one on a live box its key owns: so a successor instance, or
    the same Manager after a member restart, still clears its own. The member's old in-memory map is gone.
    A taint from the reap of EARLIER resource state (resourcestate.go) has no Via: admin only.
  - **A box whose end never came ends UNKNOWN (N3).** A box lost past `LostAfter`, or missing at a sweep
    with no report found, is ended by `endedUnknown`: its slot is back, no taint, `box.unknown` (for a
    person), and a destroy box still retires its machine. It is kept (`m.unresolved`, 1024, oldest out)
    and its REAL final report is applied when it comes: the member's queued `member.box-ended`, or the
    answer to `member.box-report {box}` → `{found, why, report}`, asked of a member when it enrolls again
    and of a connected member before a missing box is ended. The member answers from the ends it kept
    (1024, per key; admin sees all) and from its host's taints. A late dirty report taints as at the end
    (`box.report`, `member.taint`). The placed boxes of a member that comes back on a new session are
    re-homed to it, listed or not, so a box it no longer lists is judged by the sweep at all.
  - **Ceiling.** Reprobe asks it (N4, Op `host.reprobe`; `isolation.ContextReprober` carries the ctx over
    the wire, a Host without it still answers Reprobe). It gets Who and Link ZEROED and the forwarded
    caller only as `Access.Claimed *Claim{Who, Link}` (c). Non-admin Root and Reprobe are refused at the
    member (b).
  - **Liveness (e).** Any received frame counts (`securelink.Session.LastRecv`, data and acks), so a ping
    is sent only on a link idle for `PingInterval`; a ping that fails while a frame arrived is no miss;
    the link is detached after 3 misses in a row. Both ping handlers take no lock (`member.pingHold` and
    `member.dead`/`Manager.closedA` are atomics). A 1 MiB push over a 0.7 MB/s link with 1 MiB in flight
    and a 50 ms interval / 200 ms timeout is not detached. Close's per-link flush is bounded by
    MemberTimeout (a TCP reset could hold it for the session's Linger).
  - **Admission (d).** `Config.HandshakeTimeout` (0 = 5 s, was 30 s); the slot is given back as the
    connection closes, whoever closes it. A quarter of MaxPending is held for source addresses a member
    enrolled from; a key that enrolled before gives its slot back once its handshake proves it.
  - **Slots (a).** `held` counts every other scope's box, live session or not, until it is reaped or
    adopted: a crashed instance's boxes still hold their slots (replaces the 844612b "live sessions only").
  - **Errors (item 4).** `remoteBox.Exec` wraps the Process: a link that drops under Wait, Signal,
    Resize, Background or Detach is `*HostUnavailableError`, as the host calls already were.
  - **GPUs (ii, §8, gpu.go).** A GPU box goes only to a member whose Capacity lists every card it names
    ("all": at least one; hard refusal otherwise); GPUExclusive is counted between this Manager's boxes
    and placements in flight (soft); an adopted box holds the cards its BoxInfo reports.
    `MachineRecord.GPUTenants` (every owner of a GPU box, kept across a Static recreate) refuses another
    owner's box on that machine unless `Pool.GPUScrub`. Holders other Managers' boxes put on a card are
    the member's to refuse (ErrBusy); a provider machine is not destroyed after a GPU box, it only takes
    no other owner's box (the reading that keeps both safe and cheap).
  - Mutation-checked (each fails its test, reverted, diff clean): see the round-3 commit message.
- As built (secreview-2's fleet findings, 2026-12-13; review2_test.go, each test fails with its fix reverted):
  - **No machine ends under another Manager's box (H4).** A destroy placement is refused (soft) on a member
    whose other sessions hold a slot (`mb.held > 0`). A retirement (a destroy box's end, the scaler's idle or
    spent) does not start while `held > 0` (`startRetireLocked`); the member.load that reads 0 starts it
    (`loadAt`). Started, it ends the machine only on the MEMBER's word: an admin's host.drain stops every
    session's Acquire, and the Manager waits (bounded, 5 min) for host.drained with nothing held (`emptied`),
    because `held` trails another Manager's Acquire. A member that does not say so stays retiring and
    drained (`member.retire-wait`), and its next empty member.load starts the retirement again. The scaler
    retires only a member it is host admin of with `held == 0`.
  - **A taint whose save failed is kept (H5).** `Manager.unsaved` (record.go `taintLocked`) holds it beside the
    record cache, which every reload replaces; placement, Taints and Clear read both (`taintsLocked`), so a
    reconnecting member's enroll or any reload cannot drop it. `unsavedSaver` retries the save (1 s doubling
    to 1 min) and says `member.taint-saved`. Clear reads the stored record straight from the Store (not into
    the cache), authorizes over stored + unsaved + live, and only then reloads and removes; a denied Clear
    changes nothing. Allowance: until the save lands only this Manager sees the taint.
  - **A Static recreate resets the record only after it succeeded (M5).** `recreate` taints the machine
    (`<member>/recreate-failed`, `Via` "recreate-failed", no Owner) BEFORE the recreate func runs, and removes
    that taint with the History/Tenants reset in one CAS after it succeeded: the machine dials back in
    before the reset, and the taint keeps a box from being placed there (by any Manager on the Store) whose
    tenant the reset would erase. A failed recreate leaves the taint and the tenants (`member.taint`); so does
    a Manager that dies mid-recreate.
  - **Slots are the member's (M6).** `sessionHost.Acquire` refuses past `MemberConfig.Slots` (0 reads 1, as a
    Manager reads the hello), counting `owners` plus `reserved` (Acquires past the check and still starting)
    under the member's lock: `*isolation.AtCapacityError{Name: "fleet:slots"}`. The Manager takes it as full,
    not failed: `held` is raised to fill the member until its next member.load, and the Spec is placed again
    (`box.place-retry`), elsewhere; a targeted one gets the PlacementError "is full".
  - **One claimant per Instance at a time (M7).** `welcome` records the (key, instance) claim (`Member.claims`)
    before pinging the old session and holds it until decided; a second claimant meanwhile is refused at once
    (ErrDenied), its member redials, and then meets the winner, which answers the ping.

- As built (host.profile and host.move through the fleet, 2026-12-15; profilemove.go, profilemove_test.go; the
  icebox's "Fleet: forward host.profile and host.move"):
  - **Forwarded to the box's member.** `Manager.UpdateProfile` and `Manager.MoveWorkspace` (so a served Manager
    answers host.profile and host.move) forward to the member that holds the box, as the caller; the member's
    `sessionHost` serves them for its session's boxes only (`mine`), its Ceiling asked `host.profile`, or
    `box.move` and the new box's `acquire` (as Acquire), before the member's host judges the call
    (LocalHost.UpdateProfile / MoveWorkspace). Typed errors (`*ProfileRefusedError`, `*ProfileUnmetError`)
    cross both links as from any host peer.
  - **The fleet's asks.** A caller sideways to the box is asked OpSideways at the Manager before anything is
    forwarded (profile: only then; move: `box.move` always, the owner op, as Open/Release ask theirs), and a
    move's new box is asked as an Acquire's (OpAcquire with its Spec, OpSecretUse per ref; manager refs
    resolved at the Manager and sent with host.move's via, as host.acquire's: hostwire.go now honours a
    host.move's via secrets).
  - **The loosenings are RELAYED (member.authorize).** Only the member's host knows a profile update's
    direction and what a move loosens, and its Authorizer (ManagerDecides) allows whatever the Manager
    forwarded, so before this they would have been nobody's to decide. During a forwarded host.profile or
    host.move the session puts a relay in the call's ctx; ManagerDecides, asked `box.profile` (with its
    direction labels), OpRaiseLimits, OpSecretsLoosen, OpSyscallsLoosen or OpMoveLoosen, asks the member's
    Ceiling and then the Manager (`member.authorize {from, access}` → a Decision), which decides it with
    `Config.Authorizer` as the forwarded call's caller. The Manager answers only while a forwarded call on
    that box is in flight to that member (`member.relays`), as the caller IT recorded (two callers in
    flight on one box: Deny), with its own box labels (only `profile.*`, `limits.*`, `move.*` come from
    the member), its own box id, owner and Instance, and every owner op Sideways (`box.profile`: Sideways
    only for a caller sideways to the box). So with no fleet Authorizer a non-owner's loosening is refused,
    as on a LocalHost with none. An approver's `Decision.Layers` crosses back and is judged at the member
    as any narrowed answer is; a Pending is waited on at the Manager. A member host with its own Authorizer
    (not ManagerDecides) decides these itself.
  - **A move stays on its member.** The new box is placed on the old one's member, checked and reserved as
    an Acquire's (`checkLocked`, `useLocked`, GPUs) with the old box's slot counted free (the Manager's `used`
    and the member's `Slots`: a 1-slot member moves); a `Spec.Target` naming another member or a pool is
    refused, `ErrNotImplemented`. The old box ends with the move's release report (its after-policy, as at
    a Release, through `releasing`/`endRep`); the new one is placed under the old one's owner. A move between
    members is not built.
  - Mutation-checked (each fails its test, reverted): the relay in ManagerDecides; the sideways ask before
    host.profile; `box.move` at the Manager; the member's and the Manager's slot given to the new box; the
    Target refusal; owner ops relayed Sideways; the old box ended from the report; host.move's via secrets.

- As built (host.syscalls through the fleet, 2026-12-15; syscalls.go, syscalls_test.go; findings N25):
  - **Forwarded to the box's member.** `Manager.UpdateSyscalls` (so a served Manager answers host.syscalls;
    before, it had none and answered ErrNotImplemented) forwards to the member that holds the box, as the
    caller, after the fleet's OpSideways for a caller sideways to the box (as UpdateProfile). The member's
    `sessionHost` asks its Ceiling `host.syscalls` or OpSyscallsLoosen (with the update, `Access.Syscalls`),
    then its host judges the update (LocalHost.UpdateSyscalls).
  - **The loosening is relayed**, as a profile update's: OpSyscallsLoosen was already a relayed op, but
    sessionHost.UpdateSyscalls did not put the relay in the call's ctx, so the member's ManagerDecides allowed
    it. The relay skips the Ceiling for an op the session asked it already in that call (`relaying`'s
    `ceiled`), so a Ceiling that asks a person asks once. `Decision.Syscalls` and `Decision.Until` cross back
    and are judged at the member.
  - **A fleet approver's typed denial crosses the relay.** `member.authorize` answers a `relayResp`: the
    Decision and, on a Deny, the `*isolation.ApprovalDeniedError` found under the fleet Authorizer's
    `Decision.Err` (`Denied`, its fields; its own cause does not cross), which the member puts back as
    Decision.Err, so the caller of a forwarded UpdateSyscalls (or UpdateProfile, or MoveWorkspace) errors.As
    it in process and over a link to a served Manager. The fleet's `authorizeDecision` now wraps a Deny's
    Decision.Err (%w) as isolation's does, for every fleet ask; before, only its Reason was kept.
  - Mutation-checked (each fails its test, reverted): no forward; no relay in sessionHost; no sideways ask; no
    relayBegin; `Denied` not sent; not put back as Decision.Err; the fleet's Decision.Err dropped; the
    Ceiling asked again in the relay.

- As built (v0.51 security review of the fleet move and relay, 2026-12-15; findings R5F-*;
  fleet/review051_test.go):
  - **A Sideways mover gives B no manager secret A lacked.** The member's `sidewaysExtras` compares the two
    Specs it sees, and a manager ref is resolved at the Manager and stripped before host.move is forwarded,
    so a mover the fleet let use a ref of its own put that value into B, the OWNER's box. `placed.mgrRefs`
    records a box's manager refs at Acquire (and a move's new box's); `acquireAsk(…, moved)` refuses, for a
    caller `sidewaysFor` the old box, any manager ref (Ref+Key) the old box did not carry, before asking the
    approver anything, and asks OpAcquire and each OpSecretUse Sideways with `Owner` the old box's owner (as
    the member's LocalHost asks B's, `ownerIfMoved`). An adopted box's manager refs are unknown: a Sideways
    mover carries none.
  - **A move is placed as the owner's box.** `checkLocked`/`useLocked`/`gpuTenantLocked` take the new box's
    tenant (an owner id), not the caller: an Acquire's caller, a move's old-box owner, whoever moves it. Judged
    by the mover, a Sideways move with ReuseOwner (or `label:`) was refused on the member that ran the owner's
    box, and a move that got through recorded the mover as a tenant of a box it never owned. The move stays
    on its member, so the owner's Reuse is met where the owner's box already ran; a member the owner's Reuse
    refuses is refused to the mover (R5F-M2).
  - **The relay is bound to the forwarded call's kind.** `relayBegin(…, kind)` records `profile`, `syscalls`
    or `move`; `relayAt` answers only an op some in-flight call on the box can produce (`relayKindOps`:
    profile → box.profile + OpRaiseLimits/OpSecretsLoosen/OpSyscallsLoosen; syscalls → OpSyscallsLoosen;
    move → OpMoveLoosen + those three, never box.profile), else ErrDenied with no ask: a compromised member
    could otherwise show the approver a move-loosen, as an honest caller, during that caller's host.syscalls.
  - **A refinement links to its denial across the relay.** relayBegin keeps `isolation.ResubmitOf` of the
    Manager's own ctx for the call; relayAt sets it (`Resubmitting`) on the ctx the fleet's Authorizer is
    asked under, so trustisolation names the denied request (resubmit_of) instead of opening a fresh one.
    It is never read from the member's ask; two in-flight calls that could ask the op and name different
    requests name none.
  - Mutation-checked (each fails its test, reverted): the extra-ref refusal; the asks not Sideways; the
    secret ask's owner the mover; A's refs not recorded; B's refs not recorded; the resubmit not set; not
    captured; the kind check.

### 10c. isolation-provider-aws (nested module, opt-in; Carl OK'd the SDK)

- `github.com/iodesystems/agentkit/isolation-provider-aws`, its own `go.mod` (aws-sdk-go-v2: autoscaling, ec2,
  and a pricing or static price table).
- Tags: `isolation-provider-aws/vX.Y.Z`. The root module never imports it. CLAUDE.md invariant 0 gets the
  nested-module sentence when it lands.
- `awsprov.ASG(cfg aws.Config, name string) fleet.Provider`: SetDesired is `SetDesiredCapacity` (never
  `UpdateAutoScalingGroup` Max); Terminate is `TerminateInstanceInAutoScalingGroup` with decrement. Spending
  is controlled by the person's Max and `Config.ScaleUp`, not by a flag.
- `awsprov.InstanceIdentity(InstanceIdentityOptions{Account, Region, ASG, Role}) fleet.Attestor`. It verifies
  the IMDSv2 identity document's signature against AWS's published regional certificate (crypto/x509, no API
  call), then checks that account, region and instance are in the ASG (one DescribeAutoScalingInstances call).
- `cmd/aws-evidence`: prints the document, its signature and the spot instance-action deadline.
- Tests use fakes only: SDK interfaces stubbed, and a test document signed by a test CA. No AWS call runs in
  any test. A live smoke test needs Carl's OK, an account, and a spend cap.

## 10d. Host agent and probe fixes (dun, after afd899e)

(1) A host agent as a value, not a blocking call. hostagent.go today has
`HostAgentServe(path, cfg) error`: it removes any socket at path (even a live one), it can't be stopped, and
its LocalHost is hidden.

```go
// REPLACES HostAgentServe (pre-release, no shim)
type HostAgent struct{ /* … */ }
func NewHostAgent(cfg HostAgentConfig) (*HostAgent, error)      // makes the LocalHost (AgentPath "" = this executable)
func (a *HostAgent) Host() *LocalHost                           // dun-agent's own calls, in process
func (a *HostAgent) Serve(ctx context.Context, path string) error // until ctx ends or the listener fails
func (a *HostAgent) Close() error                               // stops Serve, closes the links, releases every box (Discard)
```

- At path, Serve DIALS an existing socket first: if it answers, Serve returns `ErrBusy` ("another host agent
  serves <path>") and removes nothing; only a socket that refuses (stale) is removed; anything that is not a
  socket is an error.
- The parent directory is created 0700 if missing. An existing parent that is group- or world-writable is
  refused. The socket is 0600.
- cmd/box-agent `serve` calls Close on SIGTERM or SIGINT, so boxes are released, not orphaned to their timers.
- Test: TestServeRefusesALiveSocketAndReplacesAStaleOne; TestCloseReleasesEveryBox;
  TestTheSocketDirIsMade0700.

(2) Telling links apart without string matching. **Pick: `Identity.Kind`.**

```go
type IdentityKind string // NEW
const (
	InProcess  IdentityKind = ""           // no transport: a direct call on a LocalHost
	UnixPeer   IdentityKind = "unix"       // UnixPeerIdentity
	SecureKey  IdentityKind = "securelink" // SecureIdentity
	SessionOf  IdentityKind = "session"    // an owner link acting as a session (WithSession)
)
type Identity struct{ ID string; Owner bool; Kind IdentityKind `json:"kind,omitempty"` } // NEW field
```

- Why Kind rather than only zeroing Link: dun's real problem is string-matching `"unix:"`, and a zero Link
  fixes that only for in-process calls; Kind is typed for every transport, and a host's own transport sets its
  own value; It makes in-process explicit too: there an in-process call has no transport, so `Access.Link` is
  the ZERO Identity (Kind InProcess), no longer a copy of Who. `linkFrom` stops falling back to IdentityFrom.
- IDs keep their prefixes (`unix:1000`, `session:x`) as stable display and ledger keys. Kind is what code
  branches on.
- Test: TestAnInProcessCallHasAZeroLink; TestEachTransportSetsItsKind.

(3) `Probe.Missing` as stable tokens, mapped to words by the host.

```text
bin:<name>              bin:bwrap  bin:pasta  bin:nft  bin:limactl  bin:docker  bin:postgres-17
dev:<path>              dev:/dev/net/tun
sysctl:<key>            sysctl:kernel.apparmor_restrict_unprivileged_userns
kernel:<feature>[>=N]   kernel:userns  kernel:cgroup2  kernel:landlock  kernel:landlock-abi>=4
service:<name>          service:dockerd-rootless  service:cgroup-delegation
image:<role>            image:nft-helper
```

```go
type InstallStep struct{ Kind; When; Missing string `json:"missing,omitempty"`; Install; Notes; Check } // Missing NEW: the token this row fixes; "" = whenever Kind is hinted (today's rows)
```

- `hintsFor` attaches a row when its Kind and When match AND either its Missing is "" or it is one of the
  probe's tokens. A host maps tokens to its own words by replacing the table (`ResolveWith`).
- The tokens are a compatibility surface: they are documented in hints.go, and adding one is additive while
  renaming one is breaking.
- Every driver's Missing (bwrap.go, landlock.go, and §4 and §5) uses only these forms.
- Test: TestEveryMissingTokenIsWellFormed (checks the grammar for every driver's probe, including faked
  environments); TestAnInstallRowKeyedOnATokenAttachesOnlyWhenItIsMissing.

(4) Reprobe over the wire, for `dun isolate doctor` on a remote host.

```go
// wire: host.reprobe → []Probe, OWNER only (any other link: ErrDenied; it re-runs probes, which start
// throwaway processes).
func (rh *RemoteHost) Reprobe(ctx context.Context) ([]Probe, error) // NEW
```

- `LocalHost.Reprobe()` exists. The wire method calls it on a LocalHost, and any other Host returns
  ErrNotImplemented. It is recorded as an event (`host.reprobe`, by Who).
- Test: TestReprobeOverTheWireIsTheOwnersOnly.

## 11. Sequencing

- Wave 0 (in flight): Scope.Lookup.
- Wave 1, ONE agent: types only. Every NEW field and type above, with docs. Setting an unbuilt one returns
  ErrNotImplemented. This includes the `Release` signature change and `ReleaseOptions.Apply(TreeRef, …)`. Both
  consumers adapt once, early.
- Wave 2, in parallel worktrees: file overlap is small once wave 1 owns isolation.go.
  - A: §1 compression and window: peer.go, client.go, serve.go (tree.*).
  - B: §2 cleanup report: driver.go, host.go (release), bwrap.go, cgroup.go, hostwire.go (host.release).
  - E: §3 workspaces, AHEAD of C (aw4): workspace impl (new file), serve.go `ws.*`, host.go (Acquire's
    workspace step). It needs only wave 1's types.
  - C: split. C1: §7 provenance plus §6 host policy (command.go, narrow.go, guarantee.go, host.go `pick`). C2:
    §8 reuse, with fleet placement only, which moves into H. C and B both touch host.go: B owns `release`, C
    owns `pick`. Merge B first.
  - D: §9 secrets: localexec.go (masking), serve.go (exec.start refs: merge after A), the new secretstore/.
  - J: §10d host agent and probe fixes: hostagent.go, cmd/box-agent, access.go and host.go (Identity.Kind,
    linkFrom), hints.go, the probes in bwrap.go and landlock.go, hostwire.go (host.reprobe). It overlaps B in
    hostwire.go (different methods) and C in host.go (linkFrom only): merge it after B. It is small, and dun's
    sign-off waits on it, so it goes FIRST in wave 2. dun re-runs its cases after J; dun's API sign-off covers
    Lookup (with ::1) plus J.
  - K: §13 host-side MCP over HTTP: mcpmgr/http.go and auth.go (header hook, relay, 403 challenge),
    isolation/mcp.go, local.go (`LocalScope.MCP`), serve.go (`mcp.open`: merge after A and D), hostwire.go
    (`RemoteHostOptions.Name`, HostUnavailable: merge after J). It needs only wave 1's types, so it runs in
    wave 2.
- Wave 3:
  - F1: §4 docker; needs B (report), C1 (named mounts, provenance), E (workspaces). New docker.go.
  - F2: §4b the provider mechanism (REOPENED: the per-kind §4b dun and aw4 approved is replaced, so both
    review it again); needs B (report, taint) and C1 (HostPolicy, provenance, the new op). New resource.go,
    the manifest provider, resourcetest/ (Hostile pass included), the `ResourceProvider` → `LeaseProvider`
    rename, removing the planned Postgres providers from isolation/resources/doc.go, and the facts file
    (`$ISOLATION_RESOURCES`). Independent of F1.
  - F3: §4c the Postgres examples catalog, built from aw4's scripts (lib.sh plus lease, fork/aw4-db,
    readonly, schema, workspace-schema, server) into examples/resources/postgres/. Every example must pass
    resourcetest, Hostile included, and skip without a Postgres. After F2; aw4's write-up is in.
  - G: §5 lima; needs B. Mac-only tests.
  - H: §10a/b fleet, including §8's reuse; needs B and C1. Inventory, targeted Acquire, Store and ScaleUp do
    NOT depend on D; only the manager-side secret resolution waits for D. New isolation/fleet, cmd/box-agent
    connect.
- Wave 4: I, §10c isolation-provider-aws (needs H's interfaces). Then the RC. dun and aw4 each run their
  cases, including a fleet member against a manager (Static plus Paired at least), then final approval, then
  Carl.

## 12. Decided and open

Decided (dun's review, 2026-12-13):
- (1, 2) Reuse and After are fleet placement only (§8). A LocalHost destroys every box at release and never
  retires its machine; a Static member refuses an After destroy placement.
- (3) Docker egress uses the owner-pinned nft helper image (`DockerConfig.NetHelper`); `net.policy` is claimed
  only when it is configured AND the probe has actually tried a destination the table refuses (a private
  address) and seen it refused, as aw4's sandbox tests do; configured alone claims nothing (aw4).
- (4) (now catalog entry 6, §4c) Resources on bwrap use the host's own postgres binaries, missing as `bin:postgres-<ver>`. Missing binaries
  are a probe/hint token and the Acquire fails closed: NEVER a silent fallback to a shared instance (aw4). aw4's
  shared test postgres via HostPorts stays as it is; a per-box Resource is wanted, not urgent.
- (7) Secrets resolve at the manager by default, plus per-ref `At: "member"` (§9).
- Domain egress rules are in v0.50.0 (Carl), as built in §4d: a filtering resolver per box and an nft set per
  rule, bwrap and docker, claimed as net.domains only where measured.

- (5) Rootless docker is installed here (/run/user/1000/docker.sock) and on the Surface (/run/user/1001/docker.sock,
  cgroup v2, systemd driver; seccomp, rootless, cgroupns). The driver is tested for real on both.

Open:
6. A live AWS smoke test: which account and region, which spend cap, and Carl's go.
8. `WorkspaceSpec.Parent` (sub-agents sharing a parent's workspace) is still open from the model and stays
   ErrNotImplemented.

## 13. MCP reached and authenticated on the host that owns it (dun; Carl's case)

The case: a corporate laptop holds the passkeys and the VPN, and the compute is elsewhere. The MCP server is
reachable, and can be authenticated, only from the laptop's host agent.

Today (mcp.go, serve.go): an `MCPServer` with `URL` gives `MCPConn.Dial`, a raw TCP proxy from where the scope
runs (`mcp.dial`). The CLIENT speaks HTTP through it, so the client needs the token. mcpmgr already has the
Streamable HTTP client (http.go) with per-request `Authorization` and `OnUnauthorized` and one retry after a
401 (auth.go), and mcpauth parses WWW-Authenticate and RFC 9728 resource metadata.

The import: isolation may import mcpmgr. CLAUDE.md invariant 1 forbids `llm` and `mcpmgr` importing internal
packages, and invariant 2 constrains `agent`; nothing restricts isolation's imports beyond the no-third-party
rule. mcpmgr stays stdlib-only, and `go list -deps ./llm ./mcpmgr` still shows no agentkit package.

```go
// isolation/mcp.go
type MCPServer struct {
	...
	// Transport: "stdio" (Command), "dial" (today's URL behaviour: a TCP proxy, the client speaks HTTP), or
	// "http": the HOST AGENT is the MCP HTTP client (its network, its VPN, its credentials) and relays
	// JSON-RPC messages. "" infers stdio from Command and dial from URL, as today.
	Transport string `json:"transport,omitempty"` // NEW
}
// For "http", MCP(name) returns MCPConn{Stdio: …}: the SAME shape as a stdio server, newline-framed JSON-RPC,
// server→client notifications and requests included. The engine side never sees HTTP, headers or tokens.

// One model with mcpmgr's host-routed servers (aw4's MCPConfig.Host), unified before the RC
// (Carl, 2026-12-14): the auth, the challenge, the notice, the gate and the unavailable error are mcpmgr's.
type LocalHostConfig struct{ ...; MCPAuth mcpmgr.MCPAuth } // NEW
// mcpmgr.MCPAuth is a struct of two optional funcs (zero: no headers, a challenge is the server's error):
//   Headers func(ctx, server string) (http.Header, error)          // before every HTTP request (cache, return fast)
//   Reauth  func(ctx, server string, ch mcpmgr.Challenge) error   // after a challenge; may be interactive; bounded by ctx
// mcpmgr.Challenge{Status int /* 401 or 403 */, WWWAuthenticate, ResourceMetadata string} (mcpmgr.NewChallenge)

// mcpmgr.ErrHostUnavailable / *mcpmgr.HostUnavailableError{Server, Host string; Err error}: Server "" for a box,
// an exec or the link; isolation's own sentinel and type are deleted.
type RemoteHostOptions struct{ ...; Name string }                 // NEW: the Host in HostUnavailableError

// Event gains the notice (written into the ROOT box's record, Scope.Events):
type Event struct{ ...; MCPAuth *mcpmgr.AuthNotice `json:"mcp_auth,omitempty"` } // NEW
// mcpmgr.AuthNotice{Server, Host, URL (no query/userinfo), Status, Outcome}: Kind mcpmgr.MethodMCPAuthNeeded |
// MethodMCPAuthDone, published by mcpmgr.RunReauth, the same notice an engine's Manager publishes.

// isolation.MCPRoute(h MCPOpener) mcpmgr.Host: a host's servers as host-routed servers of an engine's Manager
// (MCP(cfg.Name) over mcpmgr.NewStreamConn).
```

```go
// mcpmgr additions (stdlib only)
type HTTPRelayConfig struct {
	URL     string
	Headers func(ctx context.Context) (http.Header, error) // per request; generalizes Authorization
	// OnChallenge runs on a 401, or a 403 carrying a WWW-Authenticate challenge (MCP's insufficient_scope);
	// nil = no refresh.
	OnChallenge func(ctx context.Context, ch Challenge) error
	Gate        *AuthGate // shared: one Reauth per server across relays
}
// HTTPRelay is a Streamable HTTP session as a message stream: Write one JSON-RPC message per line, Read
// responses, notifications and server requests (from POST SSE streams and the GET stream), one per line.
func NewHTTPRelay(ctx context.Context, cfg HTTPRelayConfig) (io.ReadWriteCloser, error) // NEW
```

Order, explicit (aw4): **the gate runs before any connection or auth hook.** `mcp.open` is authorized first;
only an allowed open makes the relay, and only the relay calls Headers, dials the URL, or runs Reauth. A
refused open therefore dials nothing and never runs Reauth.

Rules:
- Gating keeps the existing `mcp.open` op, not a new one: Target is the server name, TargetLabels the box's,
  Sideways for a non-owner (it fails closed without an Authorizer). A project server stays `OpProjectMCP`.
  `mcp.set` stays owner-only.
- Retry: on a 401, or on a 403 with a challenge, Reauth runs ONCE (concurrent challenges share one Reauth,
  mcpmgr's gate), and the request is retried ONCE with fresh Headers. A retry happens only for these auth
  rejections, which the server sends before processing the request. A request that got any other response
  (any 2xx, any other 4xx or 5xx, an SSE stream that broke) or a transport error is NEVER resent: a
  `tools/call` runs at most once.
- The 403-with-challenge retry lives ONLY in the new relay path (`HTTPRelayConfig.OnChallenge`). mcpmgr's
  existing HTTP client (`MCPConfig.OnUnauthorized`) keeps refreshing on 401 only, unchanged: the shared path
  dun uses is untouched.
- Tokens never cross the link. Headers and Reauth run at the host agent; the engine sees MCP messages only.
- While Reauth waits, the host writes `mcp.auth-needed {server, url, host}` into the root box's record, so a
  remote client following `Events` sees it, then `mcp.auth-done` (with the outcome) when Reauth returns. Both
  go ONLY into the root box's record of the host that owns the server, never into the requesting box's.
- Unreachable host: `MCP(name)` and every in-flight relayed call return `*mcpmgr.HostUnavailableError{Host}`
  (`RemoteHostOptions.Name`). There is no fallback, and never a direct connection from the engine side.
- Default: no MCPAuth means no Headers and no Reauth; a challenge then returns mcpmgr's `*UnauthorizedError`.
- Test, against a fake HTTP MCP server reachable only from the host side (it counts dials and Reauth calls):
  - TestAnHTTPServerIsReachedOnlyThroughTheHostAgent;
  - TestTheHeadersHookIsAppliedToEveryRequest;
  - TestA401RunsReauthOnceThenRetriesOnce;
  - TestANonAuthErrorIsNeverRetried;
  - TestAToolsCallIsNeverResent (the fake drops the connection after reading it);
  - TestAuthNeededIsSeenByARemoteClient;
  - TestAnUnreachableHostIsHostUnavailable;
  - TestMcpOpenIsDeniedToANonGrantedSession;
  - TestARefusedOpenNeverDialsOrReauths (the fake's dial count and Reauth count both stay 0).


### 13a. Host.MCP: the root box's servers without Root (dun, aw4, 2026-12-13)

Through Root() alone, granting a session the host's MCP servers meant granting it OpRootExec. So the Host
(LocalHost, RemoteHost) also has (isolation/hostmcp.go):

```go
MCP(ctx context.Context, name string) (MCPConn, error) // wire: host.mcp {name, stream, dial} → {transport, url}
MCPList(ctx context.Context) ([]MCPEntry, error)       // wire: host.mcp-list → [{name, transport, askable}]
type MCPTransport string
type MCPEntry struct{ Name string; Transport MCPTransport; Askable bool }
```

- MCP returns the conn only, no Root handle. It is gated exactly as mcp.open on the root box: Op "mcp.open"
  (OpProjectMCP for a project server), Target the name, the root box's labels, guarantees and Provided, Who,
  Link. A non-owner is Sideways, so it fails closed without an Authorizer. Root() is unchanged.
- MCPList shows only the servers the same gate would let the caller open, names and resolved transports only:
  no URL, no headers. A Pending is not waited on: it is listed `Askable` (an open would ask a person); a
  Deny is not listed.
- Over a link, every host.mcp open is an "access" event in `ServeHostConfig.Events`, as a box's mcp.open is
  (the Access the gate decided with; Denied when refused).
- (a) A drop ends an open conn: reads and writes return `*HostUnavailableError` (also ErrGone under
  NoRedial), never a hang. A redial does not revive it.
- (b) LocalHost.Close (so HostAgent.Close) closes every conn MCP handed out, without waiting for them.


## 14. GPU exposure (Carl: v0.50.0, query AND compute level; aw4 + dun + the coordinator's review), AS BUILT

isolation/gpu.go (+ gpu_test.go); hooks: Spec/BoxInfo/Usage/Capacity/Health fields (isolation.go),
`Started.Pids` (driver.go), two guarantees + `Probe.GPUs` (guarantee.go), `lib:` Missing token + hint rows
(hints.go), `gpuRule` in forBox and Command's refusal (command.go), the plan/hold/measure in
LocalHost.Acquire, Capacity, Health, Usage, release (host.go), argv in bwrap.go and docker.go. No NVML
binding: /proc and /dev, and the nvidia-smi CLI for queries.

API:

```go
Spec.GPUs         []string // json "gpus": empty = none; ["all"]; else "GPU-…" UUIDs (nvidia-smi -L)
Spec.GPUExclusive bool     // json "gpu_exclusive": only with GPUs
Spec.GPUProfiling bool     // json "gpu_profiling": binds /dev/nvidia-uvm-tools; only with GPUs
const GPUAll = "all"
GDevGPU       = "dev.gpu"        // nvidia-smi -L in the box exits 0 and lists every requested card
GDevGPUScoped = "dev.gpu-scoped" // no other card's /dev/nvidia<N> is present or openable in the box,
                                 // and nvidia-smi -L lists exactly the requested cards
type GPU struct{ UUID, Name, ComputeCap string; Minor int; PCI string; MemoryTotal int64; Index int }
type GPUState struct{ GPU; Holders []GPUHolder; Missing bool }   // Capacity.GPUs, Health.GPUs
type GPUHolder struct{ Box string; Exclusive bool }
type GPUHold struct{ UUID string; Exclusive bool }               // BoxInfo.GPUs
type GPUUsage struct{ UUID string; Memory Metric; Pids []int }   // Usage.GPUs (Box.Usage)
type GPUBusyError struct{ UUID string; Holders []GPUHolder; Pids []int } // errors.Is(ErrBusy)
Probe.GPUs []GPU; Health.GPUsMissing []string; Started.Pids func() []int
```

- **Default unchanged.** GPUs empty: the bwrap and docker argv are byte-identical to before (golden test,
  checked against 3b6e859): no nvidia node, no driver bind, no /proc bind, no CUDA env.
- **Validation.** `checkGPUSpec` (in unbuiltSpec, so Resolve, Acquire and a Filter's rewrite): "all" beside a
  UUID, a UUID twice, a non-`GPU-` value, a `MIG-` UUID, GPUExclusive or GPUProfiling without GPUs: refused.
  The plan (Resolve and Acquire) refuses a UUID not on this host, naming the host's; never another card.
  Command refuses Spec.GPUs (no box agent to check in, no host to hold the card).
- **Inventory.** `/proc/driver/nvidia/gpus/<pci>/information` ("GPU UUID", "Device Minor", "Bus Location",
  "Model"), cross-checked with `nvidia-smi --query-gpu=uuid,pci.bus_id,name,compute_cap,memory.total,index`:
  a UUID nvidia-smi puts at another PCI address (or one /proc lacks) fails the inventory, closed.
- **Nodes bound** (bwrap `--dev-bind`; docker `--device src:dst:rw`): /dev/nvidiactl and /dev/nvidia-uvm
  (required: a missing one fails Create, naming it), /dev/nvidia-modeset if present, /dev/nvidia-uvm-tools only
  with GPUProfiling (profiling counters and the card's processes' unified-memory events, other boxes' and
  the host's included), and only the chosen cards' /dev/nvidia<minor>. /dev/nvidia-caps is never bound (MIG
  is out of scope; this host has nvidia-cap1/2 with MIG off) and the scoped check counts card nodes only.
- **/proc.** bwrap: `--tmpfs /proc/driver/nvidia/gpus` then `--ro-bind` of each chosen card's entry back.
  Docker cannot (runc refuses any mount inside /proc; no CAP_SYS_ADMIN in a rootless container): the other
  cards' entries stay readable there, and dev.gpu-scoped rests on the measured listing (on driver 620.73.04
  nvidia-smi lists only cards whose node it can open, measured in both).
- **Docker userspace.** `nvidia-container-cli list --libraries` when installed (not on this host), else
  `ldconfig -p` (this arch only), else the distros' lib dirs. Required: libcuda.so.1, libnvidia-ml.so.1,
  nvidia-smi; optional: libnvidia-ptxjitcompiler.so.1, libnvidia-nvvm.so.4, libnvidia-gpucomp.so.<ver>,
  libnvidia-tileiras.so.1 (what libcuda dlopens). Bound read-only at /usr/local/nvidia/lib64/<soname> and
  /usr/local/nvidia/bin/nvidia-smi, LD_LIBRARY_PATH set unless the Spec sets it. Missing required pieces: the
  docker probe does not claim dev.gpu (Missing `lib:…`/`bin:nvidia-smi`), the pick refuses, Start refuses.
  The libraries' deps are glibc's, from the image: a musl image's check fails (no dev.gpu).
- **Env.** CUDA_DEVICE_ORDER=PCI_BUS_ID and CUDA_VISIBLE_DEVICES=<UUIDs> unless Spec.Env sets them (the
  caller wins). Indices renumber inside (the only card is device 0); host indices break; use UUIDs. A
  convenience, not the wall: the wall is the nodes and the hidden /proc entries.
- **Guarantees, per box, measured.** The bwrap and docker probes claim both when the driver is whole (the
  host's word); `gpuRule` drops both for a box with no GPUs, drops dev.gpu-scoped for "all" (vacuous: no
  other card; the safe reading is no claim) and for a Mount/Overlay/Tree that is or holds /dev (a docker bind
  is not nodev), and makes lima, landlock, seatbelt and host unavailable for GPUs. After the box is up,
  Acquire runs `nvidia-smi -L` IN the box and Stats every other card's node: Provided keeps only what that
  saw, Probed, its Basis what nvidia-smi listed. A Require (or the Floor's) of a GPU guarantee the check did
  not see fails Acquire, the box torn down and the hold freed. A Floor can require dev.gpu-scoped.
- **Scoping.** Under cgroup v2 there is no devices file (an eBPF device program needs privileges a rootless
  user lacks): bwrap's private /dev is what scopes. mknod of a char device needs CAP_MKNOD in the initial
  user namespace: measured EPERM in a bwrap box and in a rootless docker container (which holds CAP_MKNOD in
  its own namespace). bwrap's --bind/--ro-bind are nodev; both drivers set no_new_privs (nvidia-modprobe,
  setuid, gains nothing).
- **Contention.** Shared by default (two boxes on one UUID share it). GPUExclusive refuses (GPUBusyError,
  ErrBusy) a card any box holds, and a shared request refuses a card held exclusively, naming the box; it
  also runs `nvidia-smi --query-compute-apps=pid,used_memory,gpu_uuid` and refuses a card any host process
  holds, naming the pid(s); a query that cannot run refuses the exclusive request (never assumed free).
  Exclusive among boxes and host processes visible to NVML at Acquire; a process that opens the card later
  is not prevented. dev.gpu-scoped is not exclusivity.
- **Capacity / Health / List / Usage.** Capacity.GPUs: every card (the probes' cached facts, memory total)
  with its holders. Health.GPUs from /proc only (no process run), a card the host had and lost `Missing`
  and in GPUsMissing. BoxInfo.GPUs: the box's holds. Box.Usage: per card, the memory of compute apps whose
  host pid is the box's (`Started.Pids`: boxMarks.members), Metric measured; when nvidia-smi or the pids
  cannot be read, NotMeasured "gpu.memory" and no entry (never a 0). No utilization (NVML has none per
  process without a sampling window).
- **Boundaries, documented.** nvidiactl and nvidia-uvm are shared across every GPU box: a weaker boundary
  than the CPU sandbox. GPU memory is not accounted or limited (no MIG, no cgroup GPU accounting): a box with
  a card can use all of its memory. It is not promised to be scrubbed between processes.

Ambiguities, safe reading taken: "all" never claims dev.gpu-scoped; a missing /dev/nvidia-uvm fails Create
(CUDA needs it, the box cannot make it); a box whose check fails still runs without the claims unless they
are required; Command refuses GPUs; MIG UUIDs are refused; docker's other-card /proc entries are visible
(facts, not access) since runc forbids hiding them; uvm-tools only with GPUProfiling; libcudadebugger is not
bound.

Tests (real on this host, skip elsewhere): TestABoxWithNoGPUsSeesNoNvidiaNode,
TestABoxWithOneCardSeesExactlyThatCard (the 5090: nvidia-smi -L exits 0 listing one, the 3080's node absent
and unopenable, /proc lists one, env, Provided, Capacity holders, Health, Usage, freed at release),
TestAllSeesEveryCardAndClaimsNoScope, TestAnUnknownGPUFailsCreate, TestAGPUBoxCannotMknodACardItWasNotGiven,
TestExclusiveRefusesACardAHostProcessHoldsHere (ErrBusy naming the serving pid; query only),
TestAGPUBoxWhoseCheckCannotRunClaimsNoGPU, TestADockerBoxWithOneCardSeesThatCard (a local ubuntu digest,
never pulled), TestANoGPUBoxArgvIsByteIdentical; plus fake-driver/fake-nvidia-smi unit tests.

## 15. Disk budgets, cache trimming and scratch bounds (as built; Carl, v0.50.0: isolation owns disk build-up)

Motivation: on a consumer's desktop the Go build caches mounted into boxes reached ~800 GB (the shared go-build
cache 555 GB); remote hosts held 16-19 GB of untrimmed caches; box scratch dirs leaked. Files: disk.go (types,
budgets, floors, sweep), cachetrim.go (kind rules, hour buckets), cachefs*.go + fstatat_linux_*.go (fd-relative
walk/delete), scratch.go (scratch lock, reaper, tmpfs sizes), diskhost.go (LocalHost hooks), dockerprune.go.

```go
type CacheKind string // "go-build" | "go-mod" | "pnpm-store" | "generic-lru"
type CacheBudget struct{ Kind CacheKind; MaxBytes int64; MinAge, MaxAge time.Duration }
NamedMount.Cache *CacheBudget
LocalHostConfig.{ScratchDir string; ScratchMax, TmpfsMax int64; Disk DiskPolicy}
type DiskPolicy struct{ Paths []string; MinFree int64; MinFreePct float64; Stores map[string]CacheBudget
	Sweep time.Duration } // Sweep: deviation (0 = 10 min, <0 = off)
Spec.{ScratchMax, TmpfsMax int64}      // <0 = none / unsized
CleanupReport.ScratchBytes int64
Health.{Disk []DiskUsage; Warnings []string}
type DiskUsage struct{ Path string; Free, Total int64; Caches []CacheUsage }
type CacheUsage struct{ Name string; Kind CacheKind; Bytes int64; Entries int; Budget *CacheBudget; OverBudget bool
	Reason string; Measured time.Time } // Reason, Measured: deviation (busy/not measured)
AtCapacityError.Reason string // deviation: the floor's text, shown as is
Event.Disk *DiskNotice        // disk.trim, disk.reap, disk.scratch-over, disk.prune
DockerConfig.{Prune *CacheBudget; PruneBuildCache bool}
```

- Only NamedMount.Cache and Disk.Stores are ever trimmed. A Spec's Tree, plain Mounts and Overlay lowers are never:
  one that overlaps a budgeted root is refused (HostPolicyError Rule "Disk") at Acquire and Resolve.
- Roots are checked at NewLocalHost: absolute and clean, not /, not $HOME or above it, not overlapping the scratch
  or state dir, not a link, a directory owned by the host's uid, one budget per directory. Unknown kind: refused.
- Walks and deletes are fd-relative on Linux (openat O_DIRECTORY|O_NOFOLLOW, fstatat AT_SYMLINK_NOFOLLOW, unlinkat),
  st_dev checked on every opened dir: no symlink redirects a delete, no file system is crossed. A link at a go-build
  shard position is skipped; a link named as an entry is removed itself. macOS: measured by Lstat, never trimmed
  (Health warning), since package syscall has no fd-relative delete there.
- Kind rules: go-build deletes only `*-a`/`*-d` inside 00..ff (a -d directory whole); README, trim.txt, fuzz/ and
  the rest untouched (tested by `go build` against the trimmed cache). generic-lru: top-level entries by their
  newest mtime. go-mod/pnpm-store: never per entry; an instance (Src, or each keyed 64-hex child) is cleared whole
  when the mount is over MaxBytes (oldest instance first) or its newest entry is past MaxAge, never while a live
  box holds it (`busy: mounted by N boxes` in Health), never with an entry younger than MinAge. The clear renames
  the instance aside under the hold lock (one call), then deletes it with chmod u+w (read-only modcache).
  Pressure alone never clears a whole kind.
- Order by mtime HOUR buckets (Go refreshes an entry's mtime at most hourly): a measure keeps bytes/entries per
  hour, a trim deletes the oldest hours, re-statting each entry just before deleting it. Memory is per hour.
- Holds: Acquire holds the resolved dirs of its budgeted named mounts from before start to after release (and
  re-makes them after taking the hold). A per-entry kind held as an overlay lower is not trimmed.
- Floor: watched = Disk.Paths + scratch dir + state dir + each budget root; floor = max(MinFree, MinFreePct of
  total), default 5%. Acquire checks statfs ONLY; below a floor it starts (or joins) that file system's background
  pressure trim and refuses at once: `*AtCapacityError{Name: "disk:<path>", RetryAfter: 30s}`, text "the disk
  holding <path> has 3% free (floor 5%); free space or set Disk.MinFreePct" (MinFree: bytes, Disk.MinFree).
  Command (bwrap) applies the default floor to its scratch root the same way (errors.Is ErrAtCapacity).
- Sweep (10 min, first at start): measure each cache (single flight per cache), enforce cap/age, pressure-trim
  any low file system, reap leaked scratch, docker prune. Health never walks: it shows the last measure.
- Fleet (minimal change in place.go/manager.go): a member's disk AtCapacityError marks it at capacity until
  RetryAfter (checkLocked refuses it) and placement moves on; Manager.Health appends each member's Disk and
  Warnings prefixed with the member id. MemberInfo is unchanged.
- Where box paths live (bwrap): /tmp and overlay uppers ON DISK in `<ScratchDir>/box-*` (overlays moved from
  --tmp-overlay to --overlay with a disk upper: a behavior change); $HOME, /run, the hidden dirs, Spec.Hide and a GPU
  box's card list (/proc/driver/nvidia/gpus, §14) are tmpfs in RAM, each `--size TmpfsMax` (default min(ScratchMax, 1 GiB), else 1 GiB; probed: no --size = a Health
  warning). bwrap's `--dev /dev` takes no --size (bwrap 0.11: "--size must be followed by --tmpfs"), so a sized box
  gets /dev/shm as its own `--size TmpfsMax --tmpfs` and `--remount-ro /dev` after the last bind (the GPU
  --dev-binds are made before it; device writes and /dev/pts are unaffected); unsized, the argv is as before.
  Docker: /tmp tmpfs sized ScratchMax (else TmpfsMax), /run/isolation and Hide TmpfsMax. Point caches
  (GOCACHE, UV_CACHE_DIR, XDG_CACHE_HOME) at /tmp or a named mount, never $HOME.
- ScratchMax is measured, not a quota (no unprivileged per-dir quota on ext4/btrfs): a LocalHost samples each
  bwrap box's scratch every 5 s and releases one over it (disk.scratch-over); docker's is a hard tmpfs size.
  Command and lima refuse a ScratchMax. ScratchBytes is measured at bwrap release (0 for docker/lima).
- Leaked scratch: each scratch holds `lock`, flocked for the box's life (made as .lock-new, flocked, renamed in).
  The reaper removes only dirs whose lock it can take (dead holder), never a held one, never one with no lock
  (older versions: counted, untouched). Event disk.reap {path, dirs, bytes}.
- Store inventory: box scratch (dies with box; leaks reaped), box tmpfs (dies with namespace), named mounts
  (Cache, else warned), StateDir (never trimmed: a deleted handle is a leaked resource; Stores["state"] refused),
  docker (Prune), lease/resource providers' data (the provider's; Stores by path if the owner keeps a store),
  the Release change spool (removed after Apply).
- Docker prune: only objects with the driver's labels, filtered server-side and re-checked client-side; stopped
  containers of a dead instance (lock rule) or exited past MinAge; dangling labeled volumes likewise; unused
  labeled images past MaxAge or over MaxBytes (rmi without -f); build cache only with PruneBuildCache.
- Tests: disk_test.go, dockerprune_test.go (fake CLI + real daemon), fleet TestAMemberBelowADiskFloorIsSkippedNotFailed.

## 16. Storage media per use (as built; Carl, 2026-12-13: a per-use Medium in v0.50, Postgres as an EXAMPLE resource)

Motivation: a test database, a build's scratch or a cache is often faster and cheaper in RAM, and a consumer must be
able to say so per use without the library ever putting a byte in RAM it was not asked to, or on disk when RAM was
asked. dun's and corrallm's review requirements are binding and each is listed with where it is met. Files:
medium.go (the type, the rules, the runtime dir, the memory dir), resourcedata.go (resource data dirs), small hunks
in bwrap.go, docker.go, disk.go, diskhost.go, host.go, hostwire.go, workspaces.go, resourcehost.go,
resourcestate.go, cgroup.go; examples/resources/postgres/.

```go
type Medium string // MediumDisk ("disk"; "" = it, the default) | MediumMemory ("memory")
Spec.ScratchMedium Medium             // the box's /tmp (+ overlay uppers where sizable)
WorkspaceSpec.Medium Medium           // its tmp and default Dir
NamedMount.Medium Medium              // memory = a dir under $XDG_RUNTIME_DIR
Manifest.{DataDir bool; DataMedium Medium; DataDiskOnly bool}
type ResourceData struct{ Medium Medium; DiskOnly bool }
type ResourceDataProvider interface{ DataDir() (ResourceData, bool) } // optional, by type assertion
ResourceRequest.{DataDir string; Medium Medium}                      // verb input data_dir, medium
Resource.Medium, ResourceAcquireOptions.Medium Medium                 // overrides; on the wire (hostParams.Medium)
type BoxMemory struct{ Dir string; Size int64; Refused string }       // BoxAgentConfig.{ScratchMedium; Memory *BoxMemory}
Usage.Media map[Medium]Metric   // disk: the scratch walked now (Box.Usage); memory: cgroup memory.stat shmem
Health.Media map[Medium]int64   // the budgeted caches' bytes by medium (memory named mounts: the HOST's)
DiskUsage.Medium, CacheUsage.Medium Medium
```

Rules (requirements 1-7):
1. Memory is opt-in everywhere; "" is disk for a scratch, a named mount, a data dir default. A workspace's "" is
   the box's scratch medium (disk unless the BOX chose memory), so the opt-in is still the caller's; an explicit
   MediumDisk in a memory-scratch box is refused. BEHAVIOR CHANGE: a docker box's /tmp was a container tmpfs (RAM)
   by default; it is now `<ScratchDir>/box-*/tmp` on disk, bound in (made 1777, locked, reaped, sampled against
   ScratchMax, removed and counted in ScratchBytes at release), so "disk is the default" is true for docker too.
   The driver's own probe boxes keep a sized container tmpfs.
2. No silent fallback: a memory use that cannot be had is an `*UnavailableError` whose Reason names "medium memory"
   and why: host/landlock (no tmpfs of their own), bwrap with no `--size`, a bwrap memory scratch with Overlays
   (`--tmp-overlay` is bwrap's only memory upper and takes no size), lima's /run (the guest bwrap's size is not the
   host's to see), no runtime dir, a host provider's memory data dir, lima with a memory named mount.
3. Every memory tmpfs has a hard size of its own, cgroup or not: memory scratch = ScratchMax else the tmpfs size
   (TmpfsMax, default min(ScratchMax, 1 GiB) else 1 GiB); the memory dir (/run/isolation/mem on the box's /run
   tmpfs, or the memory /tmp) = that size. An unsized one (TmpfsMax < 0 with no ScratchMax, bwrap < 0.9) is
   refused. The box agent re-checks before a memory workspace (statfs: a tmpfs, total <= size + a page): a driver
   that forgot the size is caught, not trusted. Audit of the box tmpfs that are NOT media: $HOME, /run, the hidden
   dirs, Spec.Hide, the GPU card list (bwrap), /run/isolation and Hide (docker) are sized TmpfsMax; they are unsized
   only by a Spec's explicit TmpfsMax < 0 or a bwrap without --size (a Health warning since §15), and no memory
   medium is ever placed on one then. bwrap overlays always have disk uppers (§15); `--tmp-overlay` is never emitted.
4. ENOSPC, never the OOM killer: with Limits.MemoryMax, a memory medium is refused unless
   `size <= MemoryMax - max(256 MiB, MemoryMax/10)` (memoryFits; nothing fits under 256 MiB). Checked per tmpfs at
   Acquire (scratch) and at the memory dir (BoxMemory.Refused). limits.cgroup's Basis (bwrap and docker probes)
   states the claim AND its gap: per tmpfs, not summed over the box's other tmpfs.
5. Memory named mount: Src under $XDG_RUNTIME_DIR (resolved, must be a tmpfs), made 0700 by the host; a Cache budget
   is REQUIRED, with MaxBytes > 0 and <= half the runtime dir's tmpfs (refused naming the path and its size), and a
   per-entry kind (go-build, generic-lru: a whole kind is never cleared for pressure, §15, so the floor could not be
   kept). The trimmer keeps `max(64 MiB, 25%)` free on that file system (diskManager.floorFor), beyond MaxBytes and
   the disk floor; below it Acquire refuses (`AtCapacityError`, text naming the session's sockets) and the pressure
   trim runs. bwrap's probe Detail: `memory.runtime_dir`, `memory.runtime_dir_size`, `memory.linger`. Health warns
   with `loginctl enable-linger` when linger is off: the mount lives until the last logout (until reboot with linger).
6. Charging: a tmpfs page is charged to the cgroup that first touched it and stays there (a zombie memcg) after the
   box ends. A memory scratch dies with the box's mount namespace; a memory named mount's bytes are the HOST's in
   Health.Media, never a box's. Usage.Media[memory] is the box cgroup's shmem (its tmpfs and shm pages).
7. Where memory comes from: bwrap `--size N --tmpfs /tmp` (host RAM); docker `--tmpfs /tmp:...,size=N` (the
   container's, host RAM); lima: the guest's bwrap does the same in GUEST RAM, counted against the VM; lima's
   ScratchMax is taken for a memory scratch (a tmpfs size), still refused for a disk one.

Resource data dirs (resourcedata.go): a provider that asks for one gets it per acquire on its default medium unless
the caller's Medium overrides; DiskOnly refuses memory with ErrDenied naming disk-only; a Medium for a provider with
no data dir is refused. Host provider: disk only, `<StateDir>/resource-data/<key>` (0700), persisted in the handle's
entry (resEntry.DataDir), removed after Release/Destroy, the reaper's and ClearTaint's included; memory refused (the
host's only unprivileged RAM is the shared runtime dir, and a provider's data has no budget the trimmer may cut).
Box manifest: disk `/tmp/.isolation-res/<name>` (refused in a memory-scratch box), memory
`<BoxMemory.Dir>/res/<name>`; the verb makes it (box code), the library removes it at release.

Postgres (examples/resources/postgres/, package main, stdlib + isolation): one binary `postgres-resource
<variant>` speaking the manifest verbs, three box manifests: `manifest.json` durable (THE DEFAULT, stock settings,
DataDiskOnly), `memory.manifest.json` (DataMedium memory: dies with the lease, fsync off), `unsafe-fast.manifest.json`
(disk, fsync/synchronous_commit/full_page_writes off; its `durability` field says in capitals that a crash corrupts
the database; never the default). The host's own binaries ($PG_BIN, PATH, /usr/lib/postgresql/<v>/bin), 127.0.0.1
only, no unix socket, trust auth, dynamic_shared_memory_type mmap, the server in its own session so it outlives the
verb. Tests skip with no initdb/postgres (nothing downloaded or pulled); the in-box test re-uses the test binary as
the box agent and the verb, so nothing is built.

Tests (medium_test.go): TestAMemoryScratchAKindCannotGiveIsRefusedNotPutOnDisk,
TestABwrapMemoryScratchIsATmpfsInPlaceOfTheDiskBind, TestAMemoryScratchIsSizedWithNoCgroupAndFullIsENOSPC,
TestAnUnsizedMemoryTmpfsIsRefusedWithOrWithoutACgroup, TestADockerDiskScratchIsAHostBindNotATmpfs,
TestADockerBoxsTmpIsDiskByDefaultAndASizedTmpfsInMemory, TestAMemoryMediumMustLeaveMemoryMaxItsHeadroom,
TestAMemoryMountOverHalfTheRuntimeDirIsRefusedNamingIt, TestAMemoryMountWithoutItsBoundsIsRefused,
TestLingerOffIsAHealthHint, TestTheTrimmerKeepsAFreeFloorOnTheRuntimeDir, TestLimaRefusesAMemoryNamedMount,
TestADiskOnlyProviderRefusesMemory, TestAHostProviderGetsADiskDataDirAndNoMemoryOne,
TestTheBoxAgentRefusesAMemoryDirThatIsNotSized, TestAMemoryWorkspaceIsOnTheBoxsSizedTmpfs,
TestTheResourceMediumCrossesTheWire; examples/resources/postgres: TestTheManifestsLoadAndStateTheirDurability,
TestHostileParamsAreRefused, TestTheVerbsRunAServerAndDestroyLeavesNothing, TestTheMemoryVariantRunsInABoxOnItsTmpfs.
Mutations (each failed a test, reverted, diff clean): memory falling back to disk (bwrap size 0; the kind check),
an unsized memory scratch (no refusal; no --size in argv), the headroom removed and not applied, the half check, the
memory floor, disk-only accepting memory, a host memory data dir, lima taking a memory mount, the agent's statfs
check, docker's disk scratch back to a tmpfs.

Open (not built): a host provider's memory data dir with a budget of its own; a sized memory overlay upper on bwrap;
summing a box's tmpfs against MemoryMax.

### 16a. A running box's limits, by direction (as built; security review, 2026-12-13)

Gap: `box.setlimits` (Box.SetLimits) set whatever was asked. Gated as OpSetLimits with Target = Limits.String, the
Authorizer saw the new values and never the direction, so a link granted a resize (to tighten a box) could LIFT it
past what its Acquire was granted; and a lowering of MemoryMax under a memory tmpfs's size + headroom (rule 4 above)
silently turned the promised ENOSPC into the OOM killer. Files: limits.go (all of it), small hunks in access.go,
hostwire.go, host.go, handover.go, policy.go, isolation.go, serve.go.

```go
OpSetLimits   = "box.setlimits"     // a change that only lowers (tightens)
OpRaiseLimits = "box.raise-limits"  // any field above the box's CURRENT limits; a mixed request is a raise
// Access.TargetLabels, per changed field (memory_high, memory_max, cpu_weight, pids):
//   limits.<field> = "raise" | "lower", limits.<field>.from, limits.<field>.to   ("max" = unlimited)
// the box's own labels under "limits." are dropped from that Access (they are the acquirer's words)
HostPolicy.MaxLimits Limits  // the host's ceiling, per field (0: none)
BoxInfo.Limits Limits        // the box's limits now (Spec.Limits stays the Acquire's)
BoxHandover.Limits *Limits   // carried to a successor
```

Rules:
1. Direction is measured from the box's CURRENT limits (BoxInfo.Limits, at first the Acquire's), so a raise past
   the acquired limits is always a raise, and so is restoring what a lowering took. A field asked as 0 is left as it
   is (Limits' zero is unset), so no call removes a limit; a negative value is refused. Setting a limit on a field
   that had none is a lowering; cpu_weight's unset value is the kernel's 100.
2. OpRaiseLimits is the owner's by default: anyone else is Sideways (refused with no Authorizer), the same rule as
   every loosening (the seccomp work's loosen op). A fleet member's Ceiling is asked it (the handle's Authorizer is
   sessionHost's, Ceiling included).
3. HostPolicy.MaxLimits is refused outright, the owner included: an Acquire asking more, or leaving a ceilinged field
   unset (unlimited memory or pids; cpu_weight 100 against a ceiling under it), and a SetLimits whose result is
   above it (HostPolicyError, Rule "MaxLimits", ErrDenied). The Filter runs first, so it can fill a caller's limits.
4. Claims stay true: a MemoryMax under which the box's memory tmpfs (BoxMemory: the memory scratch's /tmp, else the
   /run/isolation/mem dir, the one every memory workspace and data dir is on) breaks
   size <= MemoryMax - max(256 MiB, MemoryMax/10) is refused, naming the tmpfs and the sizes. That is the only
   limit-dependent claim: limits.cgroup's Basis is exactly rule 4; pids and cpu claim nothing a value breaks.
5. Decided against what it changes: the wire gate notes the limits it decided from (withLimitsDecided); the host
   that owns the box refuses the call (ErrBusy) if they changed before it lands, so two calls decided as
   lowerings from the same value cannot land as a raise. SetLimits calls on one box run one at a time.
6. Every attempt is a "box.setlimits" host event (OnEvent), Access.Op the direction's op, TargetLabels the per-field
   from/to, Denied when refused; the served link's record keeps its access event as before (OpRaiseLimits is
   recorded too).

BEHAVIOR CHANGES: a non-owner's raise that an Authorizer allowed as OpSetLimits is now asked as OpRaiseLimits (a
grant must name it); a lowering that breaks a memory medium's headroom, and a negative value, are refused; a
SetLimits decided against limits that changed is ErrBusy.

Tests (limits_test.go, fleet/limits_test.go): TestARaiseIsAskedAsItsOwnOpWithTheDirectionAndDeniedToANonOwner,
TestALoweringIsOpSetLimits, TestAMixedLimitsRequestIsDecidedAsARaise,
TestARaiseAboveTheHostCeilingIsRefusedEvenForTheOwner,
TestAMemoryMaxLoweringThatBreaksAMemoryMediumsHeadroomIsRefused, TestEachSetLimitsIsAHostEventWithFromAndToPerField,
TestASetLimitsDecidedAgainstStaleLimitsIsRefused, TestOnBwrapAHeadroomBreakingLoweringLeavesTheCgroupAlone (real
bwrap + cgroup: memory.max read back), TestAHandoverCarriesTheBoxsCurrentLimits,
TestAMembersCeilingIsAskedARaiseOfLimitsAsItsOwnOp. Mutations (each failed a test, reverted, diff clean): the raise asked
as OpSetLimits, the box's limits.* labels kept, a mixed request decided by its first field, no ceiling at SetLimits,
no ceiling at Acquire, no headroom check, no host event, no stale check, cpu_weight's unset not 100, the current limits
not recorded, the handover record without them.

Open (not built): a Pool-level limits ceiling on the fleet Manager (each member's HostPolicy.MaxLimits is the
ceiling there); ScratchMax is not a Limits field and is not changed after Acquire.

## 17. Manager-driven member upgrade (as built; Carl, v0.50.0)

The Manager supplies a member's new binary and triggers the swap and restart; the MEMBER decides, on its own
config, whether to take it. Files: fleet/upgrade.go (Manager), fleet/memberupgrade.go (member), fleet/trust.go
(documents, signatures, semver), isolation/upgrade.go (upgrade-check, the watchdog, file helpers),
isolation/handover.go (boxes across an exec), small hunks in peer.go, host.go, hostdriver.go, member.go,
boxagent.go, access.go, cmd/box-agent.

- API. `Manager.Upgrade(ctx, member, Release, UpgradeOptions) (UpgradeReport, error)`;
  `Manager.UpgradeAll(ctx, pick func(MemberInfo) (Release, bool), o, maxParallel) ([]UpgradeReport, error)`.
  `Release{Version, OS, Arch, Binary io.ReaderAt, Size, SHA256 [32]byte, Sig, Manifest, ManifestSig}`.
  `UpgradeOptions{Mode (UpgradeDrain | UpgradeKeepBoxes), Deadline (drain: 0 = 10 min, < 0 = at once), ComeBack
  (0 = 60 s), AllowDowngrade}`. `MemberInfo` gains Version, OS (Arch existed). `MemberConfig.Upgrade
  *UpgradePolicy` (nil refuses all), `.Version` ("" = isolation.AgentVersion()), `.Resume *Resume`.
  `UpgradePolicy{BinaryPath, ReleaseKeys []ed25519.PublicKey (empty = unsigned mode), Restart func(staged string)
  error, KeepBoxes bool}`. `fleet.Resumed() (*Resume, error)`, `(*Resume).LocalHost(cfg)`. `ErrUpgradeRestart`.
  `Config.Cert, CertSig`. `isolation.OpUpgrade = "host.upgrade"`, `isolation.BuildVersion` (-ldflags -X),
  `AgentVersion`, `RunUpgradeCheck`, `UpgradeCheck`, `AfterReply(ctx, f)`, `HandoverHost`, `Handover`,
  `AdoptLocalHost`.
- Wire. `member.upgrade` (manager → member): `{id, version, os, arch, size, sha256 (hex), sig, manifest,
  manifest_sig (base64), mode ("drain"|"keep-boxes"), deadline_ms, come_back_ms, allow_downgrade, who, stream}`, the
  binary on the named credit stream; reply `{from, downgrade, boxes}` or an error (nothing changed). The member
  restarts only after the reply is written (`isolation.AfterReply`: the handler goroutine runs it after
  `p.reply`). `member.welcome` gains `cert`, `cert_sig`. `MemberHello` gains `version, os, arch, upgrade
  {id, from, to, mode, outcome ("upgraded"|"rolled-back"), reason, boxes}`, sent on the upgrading link's hello.
  Events: `member.upgrade` (start) and `member.upgraded` (end), both with `Event.Upgrade` = the report (who, via,
  from, to, mode, outcome, reason, allow_downgrade, downgrade, boxes, started, ended).
- Signed documents: compact JSON, keys in this order, no spaces, strings limited to characters JSON.stringify
  and Go encode alike (no escapes): the bytes a browser websign signs. Parsing is strict (unknown or duplicate
  keys refused) and the parsed value must re-encode to the same bytes. The `kind` separates domains.
  - release: `{"kind":"agentkit-release/1","version":"v1.2.3","os":"linux","arch":"amd64","sha256":"<64 hex>"}`;
    `Release.Sig` = ed25519 over it (`ReleaseStatement`).
  - manifest: `{"kind":"agentkit-release-manifest/1","version":"v1.2.3","binaries":[{"os":..,"arch":..,
    "sha256":..},...],"key_next":"<b64>"}` (binaries sorted by os, arch; key_next optional, signed but never
    trusted by itself: a rotation adds the key to ReleaseKeys); `ManifestSig` over it (`ManifestJSON`).
  - manager cert: `{"kind":"agentkit-manager-cert/1","link_key":"<b64 32 bytes>","name":"prod","not_after":
    "2027-01-01T00:00:00Z"}` (name optional; RFC 3339 UTC, seconds); `CertSig` over it (`CertJSON`).
- Member's checks, in order (any no changes nothing): policy set; link is HostAdmin; Ceiling(OpUpgrade, Target
  = version, TargetLabels from/to/os/arch/mode/allow_downgrade); one upgrade at a time; well-formed; os/arch ==
  runtime's; keep-boxes prerequisites; signed: the release proven (Sig, or a signed manifest naming this
  version and this platform's hash) AND the manager's cert by a release key, for this link's pinned key, not
  expired (absent/expired → refused, the link still works); semver downgrade guard (older refused unless
  AllowDowngrade; signed mode: non-semver refused; unsigned: either side non-semver = no check); BinaryPath
  absolute, a regular file, its dir not group/world-writable; size and hash while receiving into a temp file
  BESIDE it (0755, BinaryPath's owner, fsync); `<staged> upgrade-check` (60 s) must say this version, platform and
  the staged file's own hash. Then the old binary is kept (hard link `.<name>.old-*`, else a copy), the record
  `.<name>.upgrade` (0600) written, the watchdog started, the ack.
- Drain: Acquire refused on every session (`upDrain`), up to Deadline for the boxes to end, the rest released
  (their normal report: the box end carries it, no taint), up to 10 s for the ends to reach their managers; what
  is left is handed on in the resume state and sent by the successor.
- Restart (Run, every session down without member.bye): `BeginHandover` (no Acquire; a drop is a close),
  `Handover` (keep-boxes; drain: no boxes left), rename the staged file over BinaryPath + fsync the dir, record
  phase "restarting", then `Handover.Exec`: under ForkLock, each descriptor dup'd without CLOEXEC, the resume
  state (owners, pending ends, kept ends, watchdog pid, the host handover, the record) written to an UNLINKED
  temp file whose fd is in `AGENTKIT_FLEET_RESUME`, `syscall.Exec(BinaryPath, os.Args, env)`: same pid.
  `UpgradePolicy.Restart`: after the swap, called instead of the exec; Run returns ErrUpgradeRestart; the new
  process finds the record on disk. Never assumed to be box-agent: any embedder that calls
  `isolation.MaybeServeBoxAgent` first answers upgrade-check and upgrade-watch.
- Keep-boxes (isolation/handover.go): each box's link quiesced (no pending call, open stream or far call being
  served; 10 s), FROZEN (read deadline: the read loop stops and keeps the partial frame it read, `carry`; writes
  refused), numbering recorded (next call id, next stream id, the far end's floor and forgotten streams, hello,
  window); the driver's part (KindHost: the agent pid and its now-explicit stderr pipe; the leader lock is held
  from here to the exec, so the reap waits and the pid is not reused). The successor (`AdoptLocalHost`): fds
  CLOEXEC again, a new Peer on the same fds with the carry first (the byte stream from the box agent is
  continuous), the reaper on the pid (`os.FindProcess(pid).Wait`, the exec'd process is still its parent), the
  box's watch from its last event seq, orphan bounds re-armed, disk holds re-taken. Jobs and output rings are the
  box agent's and never notice; a manager re-reads a job by offset (`Job(id, from, w)`), as after a Reattach.
  Owners and pending ends carried, so each manager's session comes back as after a Detach (adopted at hello).
  The box's media (§16: its BoxMemory and disk scratch path) are carried in BoxHandover (`mem`, `disk_scratch`).
  Its broker exposure too (§21c: `broker`, `expose_next`), re-registered in the successor and at a thaw.
  `box.record` calls are part of the link's quiesce. handoverVersion 2.
- Keep-boxes for real boxes (Carl, v0.50.0; handover_bwrap.go, handover_docker.go, handover_lima.go,
  handover_host.go, nethandover.go). Per box, in order: refusal check, orphan timer + watch stopped, the driver's
  `handoverPrep` (the resolver's reader frozen FIRST: its sink calls `box.record` on the link), link quiesce +
  freeze, resources frozen (TTL timers and the sampler stopped, each lease written as `resCarry` with its
  absolute `expires`), the driver's record + fds, then GPUs, resources and workspaces in BoxHandover
  (`gpus`, `resources`, `workspaces`), the move push record (`pristine`, §22) and the admission slot's fd
  (`slot`, §6a). Every exec'd leader (bwrap, the docker attach CLI, limactl) is an
  `ownedLeader` whose lock the handover holds to the exec: the zombie is not reaped, the pid not reused.
  - bwrap: record {pid, scratch, cgroup (+adopted), events, control, net, recorded procs, killed, stderr tail,
    files}; fds by role: stderr, lock (the scratch dir's flock: without it the successor's disk sweep removes
    the live scratch), events + control (the resolver), ns:<kind> (the held namespaces, keyed again by inode).
    pasta and the nft egress chain live in the box's netns and need nothing; the cgroup is re-opened by path.
  - docker: containers are daemon-owned; carried are the attach CLI's pid + its explicit stdio pipes (the box
    link) and the resolver sidecar's (guard) pid + pipes, and the docker INSTANCE (id, lock path + fd, seq) in
    the host carry: without its lock a peer's reaper takes the instance for dead and removes its containers.
    The successor checks each container name is under `agentkit-<instance>-`.
  - lima: the guest keeps running; limactl's pid and its stdin/stdout/stderr pipes, and the demux's position
    mid-frame (`limaPos{raw, out, magic}`), stopped by deadlines on its own pipe ends.
  - The resolver (netEvents): reader frozen by a read deadline; its partial line (`carry`, `skip`), the flush
    nonce counter (`next`), `slow` and `ended` carried; a flush during the freeze returns at once (the
    successor's first flush covers it). The successor's reader starts only when the host sets its sink, so a
    denial raised in the window is read, delivered and flushed by the successor, once.
  - Host: the instance id and the resource state lock (fd, inode checked against its path), carried: the
    reapers see the instance alive. Resource leases come back with their timers on the carried deadlines (an
    `expiring` that fell in the window is emitted late); their secrets (json:"-") are not carried, having been
    delivered at acquire. A workspace grant with a Release is re-bound through the provider's `LeaseAdopter`
    (`AdoptGrant(ctx, g) (release, error)`); one that cannot be is `lease.handover-lost`.
  - Refused, before anything changes, by name: a box released or running a release; a driver without a
    handover; a workspace being bound; open handles; a lease with a Release from a provider that is not a
    LeaseAdopter; a resource with an acquire queued or in flight, whose expiry has begun, or with an acquire,
    release or clean running.
  - A failed exec thaws every box: links, resolver readers and control writers, resource timers re-armed.
- Coming back: the successor owes the outcome to the upgrading link's next hello (record's link key); once that
  hello is answered the record, the backup and anything staged are removed, THEN the member says
  `member.upgrade-told {id}` (or, if that call did not get through, the next hello's `told`), and only then does
  the Manager's waiter get the report: an Upgrade that returned finds nothing beside the binary and the member
  not busy telling it. A crash between the answer and the removal leaves the record; the next start
  (resumeFromDisk) owes the outcome again and removes them after that hello. Nothing is left for good. No answered
  hello within ComeBack (the successor's own timer, from the swap): restore the backup (rename), record phase
  "rolling-back", BeginHandover + Handover + exec the OLD binary in place (with the boxes), which reports
  `rolled-back` with the reason. A failed exec: restore, Thaw (the boxes back in this process), report
  `rolled-back` in place. A new binary that hangs or crashes before that: the watchdog (`<old binary>
  upgrade-watch <record>`, setsid, polls 100 ms) restores the backup at the record's deadline (2 x ComeBack + 10 s
  from the exec), kills a hung image when the record says the exec was in place, marks `restored`; the
  supervisor starts the old binary, which reads the record and reports `rolled-back` ("the watchdog restored
  ..."). The Manager waits Deadline + 3 x ComeBack + 15 s, then reports `lost` (and says what the member does).
- Readings (safe side): keep-boxes carries every driver's boxes (above); what it cannot carry is refused by
  name before anything changes. Every job continues through a keep-boxes upgrade, Reattach or not. A resource
  instance IS carried (the reapers must see it alive). Restart + keep-boxes is refused. An equal version is
  allowed. A box agent already inside a box keeps running its old image (a rename keeps the inode).
- Tests: fleet/upgrade_test.go (in-process refusals send bytes that are not a binary, so a mutated check can at
  worst reach the self-test, never exec the test; multi-process tests run the test binary as a member process
  under the test as supervisor, its binaries trailered copies of the test binary naming version and behavior:
  drain upgrade (signed), keep-boxes with a counter job (one pid, no gap or duplicate, ring replay by offset),
  rollback when the new binary never says hello (boxes intact), failed exec (boxes intact), hung binary
  (watchdog + supervisor)); isolation/handover_test.go (thaw keeps the job and its output; a frozen link hands
  on its partial frame; upgrade-check; the watchdog); isolation/handover_drivers_test.go (in-process successor:
  bwrap job + resolver + scratch, a resource's TTL, a workspace lease given back once, a GPU hold, the resolver
  stream frozen mid-line); isolation/handover_exec_test.go (a real exec in place of the test binary per driver:
  a counter job mid-write, ring replay, a denial in the window delivered and flushed, a lease keeping its TTL,
  a failed exec thawing the box whole); fleet's TestAnUpgradeReturnsOnlyOnceTheMemberCleanedItUp;
  cmd/box-agent/upgrade_test.go.

## 18. System-call filters (as built; Carl, v0.50.0: five graded presets, layers, observe → tighten)

A box may run its processes under a seccomp filter. The policy is DATA: a machine proposes it from what a box
did, diffs it and tightens it, and a person reads why each call is decided. Off by default: with `Spec.Syscalls`
nil nothing changes, and the golden argv tests are byte-identical. Files: isolation/seccomp.go (policy, layers,
check), seccomppresets.go (the five), seccompbpf.go (compiler, its Go twin, a BPF interpreter for tests),
seccompexplain.go, seccompobserve.go (proposals), seccomp_linux.go (trampoline, listener), seccompagent.go (the box
agent's side, canary), seccomphost.go (host side), syscalltab.go (generated by gensyscalltab.go from the stdlib's
zsysnum tables plus a hand supplement through Linux 6.x), layer.go (the generic overlay types), fleet/syscalls.go.
Small hunks in exec.go, access.go, guarantee.go, hints.go, isolation.go, boxagent.go, localexec.go, local.go,
agent.go, workspaces.go, serve.go, host.go, dnsbox.go, command.go, handover.go, hostwire.go, lima.go, limaguest.go.

- **API.** `Spec.Syscalls *SyscallPolicy`; `SyscallPolicy{Preset string; Layers []SyscallLayer; Mode
  SyscallMode}` (`SysEnforce` default, `SysObserve`); `type SyscallLayer = Layer[SyscallSet]` with the generic
  `Layer[T]{Reason string (required); Override T; Add T}`; `SyscallSet{Allow, Deny, ENOSYS []string; Errno int;
  Rules []SyscallRule}`; `SyscallRule{Name, Arg, MaskSet, Flag, Action, Errno, Reason}`. `ParseSyscallPolicy`
  (strict: unknown keys refused), `Canonical`, `Hash` (16 hex of sha256 of Canonical), `Label` ("secure
  sha256:…"), `Check() (SyscallCheck, error)`, `Explain(arch) (SyscallExplanation, error)` + `Markdown`,
  `DiffSyscalls(a, b)` + `SyscallChangesMarkdown`, `ProposeSyscalls(current, observed, arch, runs)`,
  `EffectiveSyscalls(spec)`. `ExecSpec.Syscalls []SyscallLayer` (tighten-only), `ExitStatus.Syscalls
  []SyscallEvent`, `Event.Syscall *SyscallEvent`. `LocalHost.UpdateSyscalls(ctx, box, SyscallUpdate{Layers,
  Mode})`, `RemoteHost.UpdateSyscalls`, `OpSyscallsLoosen = "box.syscalls-loosen"`, `GProcSyscalls =
  "proc.syscalls"`. Generic Explain row: `LayerDecision{Dimension, Subject, Verdict, Layer, Kind, Reason, Was,
  WasBy}`, which `SyscallDecision` embeds, so a later profile-level Explain (the five names become isolation
  profiles across every dimension) lists syscall rows beside others without a new shape.
- **The five, graded** (open ⊂ loose ⊂ balanced ⊂ secure ⊂ paranoid in what they deny; `TestSyscallPresetsAreGraded`;
  a preset that re-decides a call of its base panics at first use). Every entry's reason is data.
  - open: every native call allowed. What it guarantees is the arch check alone, and its Explain says so.
  - loose: kexec_*, (f)init/delete_module (+ the obsolete module calls), reboot, swapon/off, acct, iopl/ioperm,
    settimeofday, clock_settime, quotactl(_fd), lookup_dcookie, mount/umount2/pivot_root and the new mount API
    (move_mount, open_tree(_attr), fsopen, fsconfig, fsmount, fspick, mount_setattr). vm86 is i386-only: the
    arch check refuses it.
  - balanced (docker-like): + bpf, keyctl/add_key/request_key, perf_event_open (GPUProfiling adds a layer allowing
    it), userfaultfd, name_to_handle_at/open_by_handle_at, syslog, fanotify_init, io_uring_* ENOSYS, and the
    obsolete uselib/ustat/sysfs/_sysctl/nfsservctl ENOSYS. NUMA, ptrace, process_vm_readv/writev, seccomp, prctl
    and user namespaces stay allowed.
  - secure: + no new user namespaces (rules: clone arg0 and unshare arg0 with CLONE_NEWUSER denied, each naming the
    flag; setns denied outright, since nstype 0 means any kind), clone3 ENOSYS, adjtimex/clock_adjtime,
    modify_ldt ENOSYS, sethostname/setdomainname, vhangup.
  - paranoid: Default ENOSYS plus an allowlist (file I/O, ioctl, event loops, memory, NUMA, processes and threads
    incl. clone/unshare/seccomp/prctl, ids (get only), signals, clocks (read), sockets, SysV shm/sem, getrandom,
    getcpu). Not allowed: ptrace, process_vm_*, kcmp, SysV msg, mq, aio. Measured: a Go program, the Go, gcc and
    Python toolchains, git and Node run under it (tests skip what is not on PATH).
- **Consumer rules** (binding). NUMA allowed in every preset. A call with a fallback is ENOSYS, never EPERM (clone3,
  io_uring, paranoid's default). Every policy whose clone has an argument rule must have clone3 ENOSYS: clone3's
  flags are behind a pointer, so an allowed clone3 bypasses the rule; Check refuses it (a mutation check).
  ptrace stays allowed through secure.
- **Layers.** Applied in order; the last wins. An Override changes a call that a layer or preset below decided
  (Explain: "overrides <layer>: was X → now Y"). An Addition decides a call left to the default, or adds an arg
  rule ("added by <layer>"). The kinds stay distinct in data, Explain and diffs. Check classifies every entry and
  refuses a mismarked one, a no-op, a duplicate, an unknown name, a missing reason, a bootstrap call
  (execve, sendmsg, rt_sigreturn, futex, exit, exit_group) denied, and arguments outside `sysIntArgs` (path
  and struct arguments are not filterable: path rules stay out of seccomp). Names resolve per arch. A name with no
  call on an arch goes to `NotOnArch`: reported, never fatal, never silently dropped. Loosening = an override
  toward allow, or an addition allowing what the default denies.
- **Explain** gives, for every call of the arch's table, the final action, errno, deciding layer and kind, and
  reason. It also gives the ABI rows (foreign arch, x32: ENOSYS) and the default, and renders as compact
  markdown. `DiffSyscalls` gives per-call From/To, by whom, and Loosens/Tightens.
- **Compile.** Classic BPF, built in pure Go: load arch → not native: ERRNO|ENOSYS (int 0x80's i386 table, every
  other AUDIT_ARCH); on x86_64, nr ≥ 0x40000000 (x32): the same; then a binary search over the calls whose verdict
  differs from the default, rule blocks reading the low and high words of an argument, and the default. Jumps
  beyond 255 are relaxed through JA trampolines. `sysProfile.decide` is the Go twin. `TestSyscallBPFAgreesWithTheProfile`
  runs the program in a BPF interpreter against it on random input, for every preset and arch.
- **Install.** One filter and one listener per exec. The engine rewrites the command to `<agent> seccomp-exec
  <bin> -- argv…`. The program comes over fd 3 (SOCK_SEQPACKET), and the trampoline locks its thread and sets
  PR_SET_NO_NEW_PRIVS. It installs with seccomp(SET_MODE_FILTER, NEW_LISTENER) when user-notify exists, sends
  the listener fd back by SCM_RIGHTS, and execs. Between the install and execve only raw syscalls run.
  - The trampoline is exec'd from an execute-only copy of the agent (a sealed memfd, mode 0111, made at the
    first filtered exec: `sysExecOnly`), so it is born non-dumpable: no box process attaches to it between its
    execve and the install (ptrace, `/proc/<pid>/mem`, pidfd_getfd of the listener; secreview-4 M8). It reads
    PR_GET_DUMPABLE first, sets it 0 (narrowing only), and reports what it was born as in its answer's second
    byte; the agent keeps the worst seen (`boxSyscallsResult.Trampoline`). The copy is exec'd once before it is
    used; refused (Ubuntu's AppArmor bwrap profile denies a memfd's exec: it has no path) the trampolines start
    from the agent's descriptor as before. Without the copy (that, memfd refused, an agent that can read it
    through CAP_DAC_OVERRIDE, `fs.suid_dumpable` 1) it is born dumpable and the claim rests on Yama.
  - Allowed calls return RET_ALLOW. Denied calls return RET_USER_NOTIF, and the listener answers with the errno
    (enforce), or with CONTINUE (observe, and ONLY observe, as the code says: CONTINUE is a TOCTOU hole for an
    allow decision, so an allowed call never reaches the listener).
  - Without user-notify: enforce compiles the denials to RET_ERRNO with no per-call report (stated in
    Probe.Detail["seccomp"]), and observe is refused with UnavailableError.
  - Filters stack and are never removed, so a box's processes can never loosen theirs.
- **Listener death.** The listener is the box agent. If it dies, trapped calls fail ENOSYS (the kernel's answer
  for a notifier with no listener), and the box dies with its agent. A lost listener mid-exec is recorded
  (sys.listener-lost). The basis says the listener is the box agent.
- **Events.** "sys.denied" (enforce) and "sys.would-deny" (observe) carry the syscall name, nr, flag/arg/mask
  for a rule, action, errno, mode, deciding layer, argv0, pid, the exec (job) id, count, and first/last time.
  - They are deduplicated per (exec, call or rule, argv0), recorded in the box's record at the exec's end (and in
    `ExitStatus.Syscalls`, before Wait returns), and flushed for live jobs by `box.syscalls-flush` at Release
    (the NetFlush pattern).
  - The host's Wait returns only once its watch has handed the exec's newest event to OnEvent (a seq barrier,
    bounded at 2 s). Events go to Box.Events and to the host's OnEvent with the box's id.
- **Guarantee.** `proc.syscalls` is Probed on bwrap, docker and lima where the kernel takes filters
  (Detail["seccomp"]: filters, user-notify, continue, arch, kernel), and a box claims it only after its canary.
  - The canary: `<agent> seccomp-canary <nr> <arg0>` through the real engine and unfiltered. It tries the calls
    the policy denies outright, plus the CLONE_NEWUSER rule. A call passes reported by the listener with the
    policy's errno, or denied ahead of the policy by an outer filter (docker's default profile: its ERRNO
    outranks USER_NOTIF, so the errno is docker's: io_uring_setup EPERM in docker, not ENOSYS; the basis says
    so).
  - The claim also needs our filter shown installed: a reported call, or Seccomp_filters one above the
    unfiltered count.
  - The trampoline's window (`sysTrampolineBasis`): a claim needs the trampoline born non-dumpable, or Yama's
    ptrace_scope 1..3 (`sysSupport.Yama`; a box process is never the trampoline's ancestor). Yama 0, absent or
    unread with a dumpable trampoline: no claim, whatever the policy says of ptrace (a /proc/<pid>/mem write is
    open + write). The basis names which holds.
  - Observe and open never claim it. Basis = the policy's Label (name + hash), the arch, the support facts (Yama
    included), the names not on the arch, the canary results, the listener note and the trampoline's window. Require/Floor fails closed (UnmetError
    at resolve, or the canary's own failure at Acquire).
- **Kinds.** bwrap, docker, lima (the guest probe carries its kernel's Detail["seccomp"]). host, landlock,
  seatbelt and Command one-shots refuse a policy: no box agent stands between their processes and the host.
- **Change after Acquire.** The policy is fixed at Acquire. Per exec, `ExecSpec.Syscalls` may only tighten:
  the box checks each layer mechanically and refuses a loosening one with ErrDenied. A live box's policy changes
  through `UpdateSyscalls` (wire "host.syscalls", fleet sessionHost and `fleet.Manager.UpdateSyscalls`).
  - A tightening update needs only the box's gate.
  - A loosening one (or enforce → observe) is OpSyscallsLoosen: the host owner passes, anyone else is Sideways
    to the Authorizer, and on a fleet member the Ceiling is asked first (as OpSyscallsLoosen or host.syscalls).
    Through a fleet Manager the update is forwarded to the box's member and judged there; its loosening is
    relayed back to the fleet's Authorizer as the caller, Sideways (§10b, syscalls.go).
  - The update is re-measured. A box that claims proc.syscalls keeps the claim, or the update is refused and
    undone in the box.
  - It applies to execs started after it, and running processes keep theirs.
  - An approver's answer (`Decision.Syscalls`) is taken only when `syscallsWithin` holds: no call allowed that
    the ask did not allow, by name or by argument rule (`syscallChanges`), and no observe the ask did not ask.
  - `Decision.Until` (secreview-4 H5/H6): `sysExpiryOf` records what the approval loosened from the filter it
    replaced (calls by name or by rule, enforce → observe) on the box (`hostSys.expiries`), with a timer. At its
    time (`expireSysLocked`, under the box's syscall lock, as the owner) those calls get their verdicts and rules
    from before, and the mode enforce, by `syscallDelta` tighten-only; a later tightening stays. Every exec applies
    a due one first (`expireSysApprovals`; its failure refuses the exec). A keep-boxes handover carries them
    (`BoxHandover.SysExpiries`, `SysExpiriesCarried`); the successor re-arms them once the box is registered, an
    overdue one at once. A live policy looser than the Spec's from a predecessor that carried none is adopted
    unknown (no update made on it).
  - `syscallDelta` returns a `SyscallUpdate`: the layers and the mode (want's, where it differs; tighten-only:
    observe → enforce only), so a profile's reconcile and an expiry move a box back to enforce.
- **Tightening loop.** Run under observe, collect several runs' events, and call `ProposeSyscalls`. It returns one
  layer (never a rewritten preset), the resulting policy, Explain entries, and a diff with per-syscall counts;
  every allow it adds is named. It is deterministic: the same runs in any order give the same bytes.
- **Not in it.** It cannot filter on paths or struct arguments. It has no per-call report without user-notify.
  Kernel LPE through allowed calls stays out of scope: seccomp narrows the kernel surface, it does not close it
  (§19).

## 19. Known gaps and allowances (security review, 2026-12-13)

Confinement is a set of declared guarantees with a stated basis, not a claim of perfect isolation. What a caller
weighs, beyond each guarantee's own definition (guarantee.go) and Basis (`Provided.Basis`). This is the first
review's list; docs/isolation-security.md is the current one for callers, with every later review's entries (and
the sections they touch: §18, §20 to §22). plan/v0.50-findings.md is the ledger of all four reviews' findings.

- **Seccomp is opt-in, and it narrows the kernel surface; it does not close it** (§18). With no `Spec.Syscalls`
  every syscall the kernel offers an unprivileged user is open in a box. With one, the calls it allows are still
  the kernel's, bugs included: no preset below paranoid stops an exploit through read, mmap or a socket, and
  paranoid's allowlist is wide by design. It cannot read paths or struct arguments (clone3's flags are why it is
  ENOSYS). Without user-notify, enforce gives no per-call report. In docker, docker's own profile answers first
  where both deny (its errno). A dead listener fails trapped calls ENOSYS. Kernel local privilege escalation stays
  OUT OF SCOPE: a kernel bug is a host compromise.
- **Nested user namespaces are allowed** in a bwrap box under no policy, open, loose or balanced: the code can make
  its own user (and so network, mount) namespaces, which is the full unprivileged kernel surface. secure and
  paranoid refuse new ones (clone/unshare CLONE_NEWUSER, setns, clone3 ENOSYS).
- **/sys and the host's cgroup tree are visible read-only** (`--ro-bind / /`): hardware, kernel and cgroup facts of
  the host and its other workloads are readable.
- **Unix sockets.** Abstract sockets are per network namespace: NetNone and NetEgress boxes have their own, NetFull
  shares the host's, so fs.hide-host-data is not claimed for NetFull. Pathname sockets are file system: the hidden
  directories hide /run, /tmp, $HOME and the rest, and every host pathname socket outside them that
  /proc/net/unix lists at the box's START is covered with /dev/null (hostsockets.go). Not covered: a socket bound
  after the start, one bound in another network namespace, one bound by a relative path, one inside a Mount,
  Overlay or the Tree. Landlock (ABI 6) scopes abstract sockets only; no kernel here has a pathname connect rule.
- **NetEgress's reach:** the internet. The private and special ranges and the host's own addresses and on-link
  prefixes are refused, the host's as read at the box's START (an address the host gains later is reachable from a
  running box). A routed (not on-link) public subnet of a VPN is reachable as the host reaches it. NAT64 is refused,
  so a v6-only host's v4 internet through NAT64 is not available in a box. bwrap's net.policy is a MECHANISM check
  (pasta, nft present; the per-box table load fails closed), not a measured refusal: its Basis says so; docker's is
  measured. A deny DOMAIN rule blocks a name at the box's resolver only (DoH, a direct IP walk around it); an
  allowlist (NetNone + allow rules) is what confines.
- **NetFull's reach:** everything the host reaches, the host's loopback services and abstract sockets included.
- **Secrets:** a one-shot's ExecSpec.Secrets never reach an argv (bwrap reads them from fd 4 of a 0600 file in the
  0700 scratch, removed before bwrap runs); in the command they are environment, readable by its own uid.
- **Box-authored output:** Apply/Release output (the tree's changes, the tar) is written by the box: a host applies
  it as data from an untrusted author. **Box.Events is box-driven too**: what it reports (denials, exits) is what the box chose to do, and a
  box can flood or shape it: a feed for a desk, not an audit log.
- **Budgets:** a box's writes count against ScratchMax and cache budgets whatever mode, name or mtime it gives
  them (a 000 directory is entered, bytes outside a kind's entry pattern count, a far-future mtime is the oldest,
  a trash-named entry is cleared); MinAge still protects an entry the box keeps touching.
- **Fleet members' "probed" claims are self-reported:** a member's probe is measured on the member, by the member's
  own agent; the manager has the member's word (and its enrollment's Attestor, where there is one), not its own
  measurement.

## 20. Isolation profiles (as built; Carl, 2026-12-13: "they are basically isolation profiles - that can have their policies adjusted")

open, loose, balanced, secure and paranoid are graded settings of EVERY dimension of a box, not only its syscall
filter. Off unless named: a Spec with no `Profile` behaves exactly as before (no rewrite, no check, the golden argv
tests byte-identical). Files: isolation/profile.go (the tables, revisions, hashes), profilelayer.go (layers, sources,
the rules, the composed filter), profileexplain.go (uses, the spec layer, records, Explain), profilehost.go (the
LocalHost's side: pick rules, unmet errors, exec, limits, apply, live updates). Small hunks in access.go, command.go,
exec.go, guarantee.go, host.go, hostwire.go, isolation.go, limits.go, policy.go, secret.go. Consumer doc:
docs/isolation-profiles.md; revisions: docs/isolation-profiles-changelog.md.

- **API.** `Spec.Profile *ProfileSpec{Name ("balanced", "secure@v0.50"); Layers []ProfileLayer; Reason}`;
  `ProfileLayer{Source; Name; Layer[ProfileSet]; Grant *ProfileGrant}` (layer.go's generic `Layer[T]`, the template
  §18 set); `ProfileSet{Kinds, Network, Filesystem, Caches, Limits, Accept, GPUs, Secrets ProfileItems{Allow, Deny};
  Syscalls SyscallSet}`; `ProfileGrant{ID, Scope ("box:<id>" | "label:k=v"), Expires, Diff}`. `LayerSource`: host,
  grant, user, project, spec (automatic), exec. `HostPolicy.Profiles map[name][]ProfileLayer` (the host ceiling),
  `.TrustedProjects []string` (ProfileLayer.Hash), `.TrustProject func(ctx, hash) bool` (live, asked per resolution,
  OR'd with the list, host-computed hash only), `.VerifyGrant`. `ExecSpec.Profile []ProfileLayer` (tightening).
  `ParseProfileRef`, `LookupProfile → ProfileStamp{Name, Revision, Hash}`, `ProfileRevisions()`, `ProfileRevision =
  "v0.50"`, `ParseProfileSpec` (strict). `ExplainProfile(spec, ProfileOptions, ...ProfileAsk) → ProfileExplanation`
  (`.JSON()`, `.Text()`), `LocalHost.ExplainBox`. `Resolution.Profile`, `BoxInfo.Profile` (`*ProfileResolved`: stamp,
  Effective hash, Settings per dimension with basis, Records), `Event.Profile` (box.acquire, box.profile).
  `*ProfileRefusedError` (ErrDenied, records), `*ProfileUnmetError{Dimension, Item, Missing}` (ErrUnavailable).
  `LocalHost.UpdateProfile` / `RemoteHost.UpdateProfile` (wire "host.profile"), `OpSecretsLoosen`.
- **The table** is profile.go's, as data, each entry with its reason (Explain prints it). Per dimension the items
  are what a Spec field asks for (network: full, egress, host-ports, domain-rules; caches: shared-rw, owner-rw,
  shared-ro; limits: an unset memory_max, pids, cpu_weight, memory_high, an unbounded scratch_max, over-tight;
  gpus: gpu, gpu-profiling; secrets: env, file; kinds: the kind names; accept: declared, attested), or a property
  whose denial is a guarantee required (filesystem host-data → fs.hide-host-data, git-writable → fs.git-ro;
  limits unmeasured → limits.cgroup; the filter in enforce → proc.syscalls). Graded: every dimension of a stronger
  profile denies every item a weaker one does (`TestEachDimensionOfAStrongerProfileDeniesEveryItemAWeakerOneDenies`).
- **Versioning.** `name@vX.Y`; a bare name is `ProfileRevision`. A revision's hash is 16 hex of sha256 of its tables
  and the syscall preset of the same name. Released revisions are frozen (`TestProfileRevisionHashesAreStable` pins
  v0.50's); a change is a new revision in the changelog (`TestTheChangelogListsEveryRevisionAndHash`). v0.51 (after
  v0.50; §21c "Broker-only boxes") adds the network item `unbrokered`: the vocabulary is a revision's, and from
  v0.51 it is in the hash too.
- **Layers and the rules** (order-free): classification Override/Add is against the PROFILE, never another layer.
  (1) a deny from any source stands, and a deny of what the profile denies is a pin; (2) an allow loosens only the
  profile's denial: a layer's deny is a ceiling, the host's for every source; (3) a reason is required only for a
  loosening; (4) a profile lock (secure's gpu-profiling) is loosened by the host layer only; (5) never-negotiables
  are refused in any allow. Ranks host > grant > user > project > spec > exec name the deciding layer. A project
  layer's loosening is IGNORED (and recorded, with its content hash) unless the host trusts that hash; its tightening
  applies. A grant is honoured only with a verifier, in scope, before Expires, and when its Diff is the layer's
  DiffHash. The spec layer: an explicit Spec field asking for a profile-denied item is allowed with
  `Spec.Profile.Reason`, refused without; it never passes a layer's deny or a lock. An exec layer only tightens.
- **Syscalls** compose: the profile's preset (or the Spec's own, when stronger; weaker or observe are the spec
  layer's loosening), then each layer's SyscallSet by rank, each entry re-classified against what the layers before
  it left, under the same rules (`composeSyscalls`). The result is Spec.Syscalls, Check'ed; the Spec's own filter is
  kept in `Spec.Profile.AskedSyscalls` (`Composed`), so a re-resolution starts from the ask.
- **At the host** (Resolve, Acquire, after the Filter, before the pick): refusals are a `*ProfileRefusedError`
  (a missing required cap names the field: "Spec.Limits.MemoryMax"); the Spec is rewritten (default Network, the
  composed filter, Require, Accept, paranoid's VM-first Providers) on the record and on what starts; the pick sees
  only allowed kinds (`filterKinds`); an unmet profile is `*ProfileUnmetError` naming kinds (no allowed kind
  available: their install tokens), syscalls (no allowed kind takes a filter) or the dimension of a required
  guarantee the pick lacks. Never a downgrade.
- **Live.** Each exec: an expired grant's syscall loosening undone by a tightening UpdateSyscalls; the exec's own
  layers; its secrets against the box's secrets dimension; no secret value (≥ 6 bytes) of the exec in its argv.
  SetLimits keeps paranoid's tight bounds. Release under a profile drops .git entries, links out of the tree or into
  a .git, and .git deletions before the engine's Apply sees them (events "box.apply-refused"); the drops ride with the
  changes to Apply (`RefusedOf`, so ApplyChangesWith reports them to OnRefused or as `*RefusedChangesError`), and in
  `CleanupReport.Refused`, over a link too (host.apply's `refused`). Every typed error crosses the link with its
  fields and its cause (wireerr.go). `UpdateProfile`
  appends layers: a change to a fixed dimension (kinds, network, filesystem, caches, accept, gpus) is refused
  (ErrNotImplemented, naming it); syscalls go through UpdateSyscalls (its OpSyscallsLoosen and measurement); a
  loosening of limits is OpRaiseLimits, of secrets OpSecretsLoosen; the host owner passes, anyone else is Sideways.
- **Direction** (profiledirection.go; dun, 2026-12-13: a session tightens its own box). `box.profile` is asked
  AFTER the new resolution is known (it was asked before, blind), as §16a's limits are, with TargetLabels
  `profile.<dim>` = `tighten` | `loosen` | `same` for every dimension and `profile.<dim>.<item>` = `tighten` |
  `loosen` per changed item (syscalls: the call's name, by its base verdict or any of its argument rules; an errno
  change among denials is a tighten). The box's own `profile.*` labels are dropped from that Access. A caller
  sideways to the box, or any caller with no Authorizer, is decided first by `owns` as before (box.sideways), before
  anything resolves on its behalf; an error found before the direction (no layers, no profile, a malformed layer)
  asks box.profile with the box's labels and no direction first, so a refused caller learns nothing. Then, whoever
  allowed it: fixed dimensions, refusals, and the per-op re-asks (OpRaiseLimits, OpSecretsLoosen, OpSyscallsLoosen,
  the last also when the box's filter already allows the call, so no filter change asks it). An update cannot change
  the profile's name or revision (ProfileUpdate is Layers only; a changed stamp is refused). The "box.profile" event
  carries the labels, and so does each per-op ask (with §21's Access.Profile); an approver's Decision.Layers are
  judged again, their labels then the event's. With §21 the order is: resolve (judgeProfileUpdate), box.profile with
  labels, the fixed-dimension and refusal checks, then each loosened op. `approvedWithin` and the move's loosening
  judge (move.go) use the same `itemDirection` and `syscallChanges`, so an approver's answer or a move that allows an
  argument rule the ask denied is wider (it was judged by call name only), and the grant-expiry timer
  (`expireSyscallGrantsLocked`) runs the tighten-only delta that now carries rules. A host Policy rule "a session may
  tighten its own box":

  ```go
  func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
      if a.Op == "box.profile" && !a.Sideways {
          for k, v := range a.TargetLabels {
              if strings.HasPrefix(k, "profile.") && v == "loosen" {
                  return isolation.Decision{Verdict: isolation.Deny, Reason: "a session tightens its own box only"}, nil
              }
          }
          return isolation.Decision{Verdict: isolation.Allow}, nil
      }
      ...
  }
  ```

  The audit behind it (every item of every dimension, profileItems): allow is the looser verdict for each. The
  items a Spec field asks for are refused when denied; filesystem host-data and git-writable and limits unmeasured
  require a guarantee when denied; an unset memory_max, pids, cpu_weight, memory_high, scratch_max is a cap required
  when denied; over-tight holds paranoid's bounds at SetLimits when denied. None has the inverse sense; a layer
  carries no numeric bound (the tight bounds are the revision's, a layer only allows or denies over-tight); a grant
  layer is judged as any layer, its loosening re-asked. `itemDirection` is the one place the sense lives
  (`TestEveryProfileItemsAllowIsItsLooserVerdict` makes a new item declare it). The gaps it found, all in syscalls,
  fixed: (1) an override of a preset deny RULE to allow (secure's CLONE_NEWUSER) was judged against the call's base
  (allow), so it was no loosening: an untrusted project's applied, at Acquire too; now judged against the rule it
  overrides, and a layer's deny rule stands. (2) syscallDelta matched rules by (arg, mask) only: a changed verdict
  never reached the box's filter, while the record took it, with no OpSyscallsLoosen; now an Override rule.
  (3) a grant's argument rules were not undone at expiry; the tighten-only delta now carries rules (back to deny, or
  a rule the profile no longer has set to the call's base when that tightens). (4) a person could not take back a
  grant's allow of a call the preset denies: an Override deny "changed nothing" against the preset, an Add was the
  wrong part. A deny (or enosys) of a call the preset decides exactly so is now a PIN, as every item's (rule 1): it
  holds against any other layer's allow, in any order; an invalid grant's pin is not one; an exec may pin.
  **Override or Add** for a syscalls entry is decided against the profile's PRESET alone, never against other layers
  or the box's updates: Override for a call the preset names, Add for one it leaves to its default (open names
  none: every open entry is an Add). An Override deny never loosens anything. The wrong part is refused naming the
  preset's decision and the right part (`override.syscalls` / `add.syscalls`). Tests (profiledirection_test.go,
  profiledirection_linux_test.go): TestEveryProfileItemsAllowIsItsLooserVerdict, TestAProfileUpdateCarriesLayersOnly,
  TestAnUntrustedProjectCannotOverrideAPresetDenyRuleToAllow, TestASyscallPinTakesBackAnotherLayersAllowOfAPresetDeny,
  TestAWrongPartSyscallEntryNamesThePresetAndTheRightPart, TestTheLiveDeltaCarriesARuleWhoseVerdictChanged,
  TestAnExpiredGrantsArgumentRulesAreUndone, TestTheDirectionLabelsSayWhichWayEachDimensionMoves,
  TestASessionMayTightenItsOwnBoxAndIsRefusedALoosening, TestAProfileUpdateAllowingADenyRuleIsAskedAsASyscallsLoosening,
  TestAProfileLooseningIsAskedWhenTheFilterAlreadyAllowsIt, TestALimitsOrSecretsLooseningIsStillItsOwnOpBehindBoxProfile.
  Mutations (each failed a test, reverted): allow not the looser verdict, the gate before the resolution, the box's
  profile.* labels kept, a rule's loosening judged on the base, changed rules out of the delta, the tighten-only
  delta without rules, no pins, pins not standing, an exec pin not skipped, rules out of the direction, no syscalls
  ask when the filter already allows, no limits/secrets re-ask, fixed dimensions unchecked; after §21's merge, the
  per-op asks without the labels, and the move's own item sense. TestAnApproversAnswerAllowingADenyRuleIsWiderThanTheAsk
  and TestAMoveToAFilterAllowingADenyRuleIsASyscallsLoosening guard the approver and move paths.
  BEHAVIOR CHANGES: box.profile is asked after the resolution, with direction labels (an Authorizer that keyed on
  Target "profile" still sees it); a syscalls deny of what the preset already denies is accepted (a pin) where it was
  refused; an untrusted project's override of a preset deny rule is ignored; a profile update re-sets an existing
  rule's verdict on the box's filter. Not changed: a profile update reconciles the box's filter to the profile by
  name, so a call the host owner denied directly (UpdateSyscalls) and the profile allows is re-allowed on the way:
  the labels describe the PROFILE's change (tighten), and that filter loosening is asked as OpSyscallsLoosen, so a
  session's update there fails closed without a grant.
- **Explain**: one `ProfileRecord` per decision or refusal (dimension, item, verdict, deciding layer + source +
  kind + reason, Was/WasBy, Ignored, Field, Requires, Patch + PatchLoosens, Fix, Loosen, Op, Sentence). Patches: a
  profile denial → add a project layer allowing it (loosens); a project's deny → remove it; nothing for a host's,
  a user's, a lock or a never-negotiable. Sorted by dimension, item, rank; at most 256 records and 200 bytes a
  field (Truncated counts the cut); a named mount is named, never its path.
- **Safe readings** (cells ambiguous for a driver), listed in docs/isolation-profiles.md: paranoid without lima is
  unavailable (kinds), not bwrap; paranoid's "removed after first read" is not built, so paranoid denies file
  secrets too; open's host kind cannot carry the never-negotiable ABI block, so a profiled box there is unavailable
  (syscalls); loose = balanced on network differs by host-ports; paranoid's "allowlist only" denies domain rules;
  secure's "no profiling" is a host-owner lock; paranoid's "tight, measured" is memory_max ≤ 8 GiB, pids ≤ 1024 and
  limits.cgroup required; "this host only" holds by resolving at the host agent that starts the box (a fleet member
  resolves against its own probes); secure denies writable named mounts in both filesystem and caches;
  `Spec.Cgroup` cannot meet a required cap.
- **Fleet.** A fleet box's UpdateProfile is forwarded to its member and judged there, its loosenings asked of the
  fleet's Authorizer (relayed; §10b, profilemove.go). It answered ErrNotImplemented before.
- **Not in it.** A grant that reached the box through UpdateProfile or the Spec re-tightens at its Expires (a timer, §21; argument rules included), and so does one on
  a box a keep-boxes handover's successor adopted: the successor arms each grant layer's timer again (an overdue
  one at once), and the box's next exec is the backstop. The reconcile and the exec-time expiry now carry the mode
  too: a box observing where its profile enforces is moved back to enforce (`syscallDelta`, §18).
- **secreview-4 (2026-12-13).** A Spec's grant layers are judged at Acquire with the id the box gets there (minted
  before the profile step), and the Acquire is refused if one is not honoured (`unhonouredGrants`): never ignored at
  Acquire and honoured at the first exec. A "box:" scope is `box:<instance>/<id>` (`ProfileOptions.Instance`, the
  LocalHost's random instance, carried by a handover); no instance, no box grant. secure/paranoid's
  `rw-outside-tree` is judged on the mount's host Src (`under(real(Src), tree)`; it was `under(tree, dst)`, which
  passed a writable `$HOME`). A Spec's own Syscalls layers loosening the filter need `Spec.Profile.Reason`
  (`specLoosenRefused`), like a weaker Preset or observe. A fleet manager's resolved secrets are judged by the
  member's profile at Acquire (`resolvedSecretUses` through the spec layer's `decideUses`). UpdateProfile asks
  every op the update (or an approver's answer to an earlier op) loosens, not only the first answered one; a hidden
  loosening (an allow under another layer's deny) is `loosen` in limits, secrets and syscalls (`layerLoosens`); an
  expired grant's raised limits are lowered to the tight bounds at expiry (`expireLimitGrants`). `ProjectLayer`
  loads a repository file as source project whatever it claims; Explain notes that a user layer is the host's
  word. Apply: the profile drop refuses absolute or climbing entry names, a non-leading `..` in a link target, and a
  climbing link below another link of the same changes (`applyNeverIn`); `ApplyChangesWith` walks every link it
  wrote on the tree (`linkLeaves`: Lstat per component, in-tree links followed, 40 hops) and removes the ones that
  leave or enter a `.git`. N13: an apply that wrote a link or made a directory walks every older link in the tree
  too (applylinks.go: one listing, `.git` skipped unless Git, bounded by `ApplyOptions.MaxTreeLinks`, 50000); an
  older link that now leaves through the apply's changes has the apply's links on its walk removed, or itself when
  a made directory turned it; one the changes do not touch is the host's and stays. Over the bound the apply's
  links are refused. A move needs none of it: it unpacks into B, and reaches the host through B's Apply.

## 21. Trust integration (as built; Carl, 2026-12-13: "Everything in v0.50")

Trust's design (iodesystems/trust's agentkit draft; plan/trust-api-draft.md) builds on §20 (its grant layer is
§20's `SourceGrant`). The layering holds: isolation imports neither trust nor the glue, trust imports no isolation,
and the glue is `agentkit/isolation/trustisolation`, which imports both. isolation's hooks are generic (they name
an approver, a proof, a remedy, never trust). Files: isolation/trustisolation/{trustisolation,grant,diff,lift}.go,
trust/profilegrant.go, isolation/remedy.go; small hunks in access.go, profilehost.go, seccomphost.go, policy.go,
profilelayer.go, host.go, trust/{types,sign,agent,authority}.go. Consumer doc: docs/trust.md, "isolation".

- **Scoped keys (Carl, 2026-12-13: "this key can do this and that, but not this"; docs/trust.md "Keys and their
  scopes").** trust's signing keys have scopes, enforced by the VERIFIER's pin: `Options.Pins trust.Pins`
  (`{pub, scope}` entries, required, non-empty) replaces `Options.TrustKey`. A profile grant names its key
  (`key`, v2), and both the new grant's check and `VerifyGrant` (every resolution) parse it with
  `trust.ParseProfileGrant(pins, ...)`: an unpinned key, or a grant outside its pin's scope (a dimension the
  pin does not let that key loosen, a window over its `max_ttl`), is not honoured. A host that must not take a
  server's word for a secrets or syscalls loosening pins the server key with
  `"deny":[{"kind":"profile","dimensions":["*.*.secrets.*","*.*.syscalls.*","mode"]}]` and those reach only a
  key the server does not hold. The dimension names are diff.go's (`L<i>.<override|add>.<dim>.<list>`,
  `S<i>.…`, `L<i>.reason`, `mode`; a `#<n>` chunk suffix is ignored by the matcher).
- **One constructor.** `trustisolation.New(t trust.Trust, Options{Pins, Ctx, GrantExpiry, OnPending,
  Authorizer, Lift, Now}) (*Integration, error)`, then `(*Integration).Apply(*isolation.LocalHostConfig)` before
  NewLocalHost: Secrets = a `trust.Resolver` (BoxOf isolation.BoxIDFrom; the config's resolver as its Fallback),
  Authorizer = `Integration.Authorize` (the owner-loosen ops to trust, the rest to Options.Authorizer or the
  config's own, else the default rule), Decisions set if nil, Policy.VerifyGrant = `Integration.VerifyGrant`, and
  with Options.Lift Policy.Remedy = `Lifter.Remedy`. It refuses a config with a VerifyGrant or Remedy already set.
- **isolation's hooks** (generic): `Access.Profile *ProfileUpdate` and `Access.Syscalls *SyscallUpdate` (what a
  loosening asks); `Decision.Layers` (an Allow's replacement for the whole profile update), `Decision.Syscalls`
  (for an UpdateSyscalls), `Decision.Until` (an UpdateSyscalls approval's end), `Decision.Err` (a Deny's typed
  cause, wrapped beside ErrDenied; in process only); `ProfileGrant.Proof` (opaque, the verifier's);
  `HostPolicy.Remedy` + `RemedyAsk{Op, Who, Distro, Needs []KindMissing, Err}`; `InstallStep.Key()`,
  `InstallStep.Matches`, `InstallStepsFor(table, distro, KindMissing)`. UpdateProfile now judges the update once
  (`judgeProfileUpdate`), asks each loosened op (limits, secrets, syscalls, in that order) with the update, and
  takes an approver's `Layers` only when `approvedWithin` holds: no item and no system call allowed that the ask did
  not allow (by call AND argument rule: `syscallChanges`, §20 Direction), every grant layer among them honoured. Its syscall step is not asked again (`withProfileAuthorized`).
  UpdateSyscalls takes `Decision.Syscalls` only when `syscallsWithin` holds.
- **Grants (Carl's (d)).** `Integration.Authorize`, for OpRaiseLimits / OpSecretsLoosen / OpSyscallsLoosen with
  Access.Profile or Access.Syscalls, Sideways: maps the ask to `trust.Change`s (diff.go: an allow list is Subset,
  every other part Exact, i.e. denies, ENOSYS, errno, argument rules, the reason, a mode; dimension
  `L<i>.<override|add>.<dim>.<allow|deny>#<chunk>` or `S<i>.…`; a value longer than one change (MaxRef) is chunked;
  at most 64 changes; the ttl is trust's Duration), starts `Trust.Grant` on a goroutine and answers Pending; the
  goroutine Decides the id. Box = Access.Box, For = Access.Who.ID (authenticated, never claimed). The profile delta
  has no domains, mounts or access levels (those dimensions are fixed at Acquire), so Access, Prefix and the
  path kinds are not produced.
  - Narrowing is checked twice: trust's Decide (ErrWidening), and `checkApproved` here on what was SIGNED (exactly
    the asked dimensions, each once, kinds and asks, each Within), so a delegated trust that widened is refused.
    Each once: a repeated `mode#0` passed the count in place of a dropped exact deny (secreview-4). Indices
    (`#<n>`, `L<i>`/`S<i>`, a grant layer's name) are parsed strictly (`strictIndex`: no sign, no leading zero),
    and a grant whose signed not_before is past this host's now plus a minute is refused at the decision and at
    VerifyGrant (`grantNotYet`).
  - trust now signs a grant at its claim: `ProfileGrantBody{v, kind "profile", id, host, box, for, changes,
    not_before, not_after}` (host: the requester's id, secreview-4; box: `<instance>/<id>`), canonical JSON, over `DomainProfile = "trust profile v1\n"` (the third domain: DomainSigner's
    default and the local agent's signer include it), signed form base64url(canon).base64url(sig) in
    `Grant.Signed`; `Grant.Expires` is the signed not_after (whole seconds). `ParseProfileGrant(pub, signed)`.
  - An approval becomes one layer per asked layer still non-empty after narrowing: Source grant, Name
    `trust grant <id> #<i>`, the asked reason, the approved parts, `ProfileGrant{ID, Scope "box:<instance>/<box>", Expires,
    Diff: DiffHash, Proof: Grant.Signed}`. `VerifyGrant` (each resolution) parses Proof with the pinned key and
    checks id, scope, expiry against the signed ones and the layer's DiffHash against the layer rebuilt from the
    signed changes at index i: an edited, widened, rescoped, re-expired or other-key grant is ignored (recorded).
  - A denial is a Deny with `Err: *GrantDeniedError{ApprovalDeniedError{Op, Box, Request, Resubmit, Reason, Err:
    *trust.Denied}, Asked}`; the caller refines and retries with `isolation.Resubmitting(ctx, Request)` (trust's
    resubmit_of), honoured only for a Resubmit denial recorded for the same box and caller.
  - **Expiry, at the time.** A grant layer that lands by UpdateProfile, or that a Spec carries at Acquire, arms a
    timer (host clock) at Expires + 10 ms (`grantExpired`): under the box's syscall lock it resolves the profile
    NOW and denies again every call the filter allows that it denies (the exec path's `expireSyscallGrants`, made
    `…Locked`), as the owner; event `box.grant-expired`. Reading inside the lock is the race-safety: an update that
    adds a grant either finished first or waits. A released box's timer finds it gone. Secrets and limits need no
    timer: each exec and each SetLimits judges the profile as it is then. An UpdateSyscalls approval with `Until`
    takes back everything it loosened (calls by name and by argument rule, enforce → observe) at its time, at a due
    exec, and across a handover (§18; `box.syscalls-expired`).
  - The Pending wait is under the box's syscall lock (as before): a second update of the same box waits for the
    first's answer.
- **Host lifts (Carl's (b)), opt-in** (`Options.Lift *LiftOptions{Host, Steps, Distro, Rate, Per}`; nil = off).
  isolation's `Resolve`/`Acquire` are now a once-retry around `resolveOnce`/`acquireOnce`: on a *ProfileUnmetError
  naming kinds, or an *UnmetError (also inside a profile's guarantee dimension), the Remedy gets per kind the
  probe's Missing tokens (ValidMissing only); nil back → `Reprobe()` and the call once more, else the Remedy's error
  joined to the refusal. The Lifter: `Keys(needs)` = the keys of `InstallStepsFor` rows that are ROOT rows (every
  Install line `sudo `; Notes-only and user rows like rootless docker's are never lifted); `Script(keys)` = "set -e"
  then those rows' Install lines verbatim, an unknown key refused (ErrNotLiftable); a normal run request
  (`trust.LiftAsk{Host: LiftOptions.Host, RunAs root, Script, Args: the keys, no secrets, For: Who}`), claimed and
  run once by `sudo trust exec ID` on the host. Identical step sets share one request (singleflight); at most
  `DefaultLiftRate` 3 per `DefaultLiftPer` hour per host, counted when filed (`ErrLiftRateLimited`); a non-zero exit
  or an exec refusal is `*LiftFailedError`.
- **Secrets (Carl's (a)).** The Resolver Apply installs asks `trust://NAME[/KEY]` per box (BoxOf); two boxes' asks
  are two requests.
- **Tests** (isolation/trustisolation, an in-process `trust.NewAuthority`, fake hooks, real bwrap boxes where
  available): a loosen → Pending → approved narrowed → the box's record is exactly the narrowed grant layer → its
  expiry tightens the box (event, Explain); a narrowed UpdateSyscalls approval ending at Until; a widening refused by
  trust and by checkApproved; an approver's wider answer refused by the host; a Resubmit as a typed error and its
  resubmit_of; a flipped signature, another key's, a missing proof, a widened layer: dropped; box scope (a copy, a
  rescope, a moved expiry, a grant signed for another box); the diff round trip with chunks; lifts: table keys and
  text only, 10 concurrent asks one request, the rate, a real run request to its report, a Resolve lifted,
  re-probed and retried once (a fake landlock driver); trust:// per box. trust/profilegrant_test.go: the signed
  grant, its domain against a permit's, another key, a changed byte. Mutation-checked: checkApproved's Within, the
  signature check, the singleflight, the root-row check, the box binding (verifier and ask), the Resolver's BoxOf,
  approvedWithin, the expiry timer, the rate limit.
- **secreview-4 (2026-12-13).** Box ids restart per LocalHost instance, so a grant for host A's box-1 was honoured
  on host B's box-1 under one trust key (or after a restart), and a new box's trust:// ask could merge with an old
  same-named box's waiting one. Now: `Access.Instance` (the LocalHost wraps its Authorizer to set it on every
  Access), `LocalHost.Instance()`; the glue asks with `Ctx.Box = <instance>/<box>` and refuses an Access with no
  instance; `ProfileGrantBody.Host` (iodesystems/trust: a new signed field; `ParseProfileGrant` refuses a body
  without it); `BoxIDFrom` is `<instance>/<box>` on a LocalHost; `isolation.WithBoxID` is exported and the fleet
  Manager sets it (`<manager instance>/<member>/<box>` for an exec's refs, `<manager instance>/acquire-<random>` for
  an Acquire's); `trust.Resolver` refuses an ask its BoxOf names no box for. An update whose every layer is a grant
  honoured on its box is allowed without another ask (`allGranted`). Lifts: the Remedy is gated as `host.lift`
  (`OpHostLift`, Sideways for a non-owner, so owner-only by default); a per-caller rate besides the host's
  (`LiftOptions.CallerRate`, default 1/hour, the owner exempt); the shared request runs on
  `context.WithoutCancel` of the filer's ctx, each asker waiting on its own; a non-owner's `*LiftFailedError` has
  no stdout/stderr. Errors: a box agent's link decodes sentinels only (`peerConfig.hostErrs` is set by ServeHost
  and RemoteHost; `*ConflictError` excepted).
- **Across a link** (after v0.50's RC): `*isolation.ApprovalDeniedError` is a wire type (approvaldenied.go,
  wireerr.go), found under GrantDeniedError by the Unwrap walk (no import, no registration), decoded from host
  peers only; `Resubmitting` rides as `hostParams.ResubmitOf` and is set again on the served ctx. Any other
  Decision.Err is its text there.
- **Not in it.** The Pending answer does not cross a link. The broker (Carl's (c)), the
  nested isolation-provider-trust module, and moving a workspace into a new box are their own items. The default
  InstallSteps rows are `sudo apt-get install -y …` (they said `sudo apt install` without `-y`, which asks and
  aborts under `trust exec`, stdin /dev/null). A box's release stops its expiry timers, approval ends and grant
  layers both (boxtimers.go: each timer in the box's set until it fires or the release stops it; one armed after
  the release is stopped at once): TestNoExpiryTimerOfAReleasedBoxIsLeftToFire.

Trust's design (iodesystems/trust's agentkit draft; plan/trust-api-draft.md) is §21: §20 is isolation profiles,
which it builds on (its grant layer is §20's `SourceGrant`).

### 21c. The egress broker (as built; Carl, 2026-12-13: "the box talks to an in-box broker endpoint and the host makes the upstream TLS call with the permit attached; no MITM CA")

**Files.** isolation/broker.go holds the mechanism, isolation/brokerhost.go the LocalHost's side. The doc is
docs/isolation-broker.md. Hunks elsewhere:
- `Spec.Broker` (isolation.go);
- `LocalHostConfig.Broker`, plus Acquire and release (host.go);
- `Event.Broker` (access.go);
- the bwrap hosts line (bwrap.go, hostsfile.go);
- Command's refusal (command.go).

**API.**
- `NewBroker(BrokerConfig{Routes, Port, MaxConcurrent, Rate, Burst, Transport, OnEvent, Clock}) → *Broker`, with
  `.Routes()`, `.Check(names)`, `.Port()`, `.URL()` and `.Attach(BrokerBox{ID, Owner, Labels, Routes, Record}) → *BrokerBinding`
  (`.Dial(ctx) net.Conn`, `.Close()`).
- `BrokerRoute{Name; Upstream "https://host[:port][/base]"; Methods; Paths; Headers; Permit; Authorize func(ctx,
  BrokerRequest) (http.Header, error); KeepSetCookie; MaxRequestBody; MaxResponseBody; Timeout; FirstByteTimeout;
  StallTimeout}`.
- `BrokerRequest{Box, Owner, Labels, Route, Aud, Method, Path, Query}`: Aud and Path are a `trust.PermitAsk`'s.
- `BrokerCall` (Event kind `net.broker`).
- Constants: `BrokerHostname` "broker.isolation", `DefaultBrokerPort` 4480, `BrokerEnv` "ISOLATION_BROKER",
  `BrokerPermitHeader` "Trust-Permit".
- A trust-backed Authorize (`Trust.Permit` for a permit route, `Trust.Secret` for a static credential) belongs to
  the trust glue package. isolation imports neither. broker_trust_test.go shows the permit flow against an
  in-process `trust.Authority`.

**Mechanism.**
- The box agent listens at 127.0.0.1:<port> in the box's own network namespace (`Scope.Expose`), and each
  connection is ferried over the box's agent link to that box's binding.
- So identity comes from the transport (never a header), the broker is reachable in every mode whose namespace is
  the box's own (lo is always accepted), and no other box or LAN host can reach it: there is no host listener at all.
- A box whose network namespace is SHARED cannot have one (security review 4, H1: a NetFull bwrap box's listener
  was on the host's loopback, so a host process and another NetFull box called box A's route with its credential,
  recorded as A's, and a second NetFull broker box failed EADDRINUSE). `brokerRule` (in forBox, so Resolve, the
  pick and a Policy pick all see it) makes such a kind unavailable for a Spec.Broker, naming why
  (`brokerNamespace`): host and landlock always; bwrap and lima with network full (the host's, the guest's).
  docker is always a namespace of its own (none or bridge, never host). brokerStart checks it again on what starts.
  The refusal is now `ErrUnavailable` (an UnavailableError from the pick), not `ErrNotImplemented`.
- bwrap is measured end to end in none, egress and domain rules (TestOnlyItsOwnBoxReachesABrokerAndTheHostHasNoListener:
  a box without the broker, a NetFull box and a host dial all fail to reach it; a second broker box in the same
  mode starts); docker and lima take the same path but are not measured. Command is refused.
- Acquire checks the route names, kind and broker before the box starts, sets `$ISOLATION_BROKER` on what starts,
  and attaches after the box is registered (a failure releases the box). Release closes the binding first.

**Checks.**
- Requests: origin form only (absolute form, `*`, CONNECT and Upgrade refused; Host never read); the path by
  NormalizePath's rules (a copy, held to trust's by a test), the route name exact, the rest under a route path.
- Headers: the box's credential, routing, hop-by-hop, override and Accept-Encoding headers are dropped, along with
  every header the route adds. Review 4: any name with "_" is dropped (CGI, WSGI, Rack and nginx map it to the
  same variable as the "-" spelling), and X-Original-Uri, X-Original-Method and X-Envoy-* join the list.
- Paths, beyond trust's rules (review 4, broker only: trust.NormalizePath is unchanged): the path must be UTF-8,
  its escapes well formed, and it must decode to UTF-8 with no control character (%00, %0a, an overlong form). Authorize may set only the route's Headers (plus Trust-Permit on a Permit route,
  where it is required).
- Responses: Set-Cookie is dropped unless the route keeps it; header values, header NAMES (review 4, matched
  lower-cased) and the body are masked with the values Authorize returned; an encoding the mask cannot read is refused; no redirect is followed.
- Bounds: body caps (413; 502 or a cut response), a whole-call timeout, first-byte and per-read stall watchdogs,
  and per-box concurrency and token-bucket rate (429).
- Records: an Event per call, refusals included, into the box's record and OnEvent.

**Across a handover** (as built). A keep-boxes handover keeps the broker:
- The box agent's listener never noticed the handover.
- `BoxHandover.Broker {expose, addr}` carries the exposure's id, and `ExposeNext` the link's last exposure number
  (a later Expose never reuses an id the agent holds).
- The successor attaches a binding of its own from the carried record, under the same id (`adoptBroker`). A thaw
  re-registers the predecessor's binding on the new link (`rebindBroker`).
- With no broker in the successor, or without the box's routes, it records `box.broker-lost`.
- Test: TestABwrapBoxsBrokerWorksAfterAHandover (successor and thaw, the call recorded under the same box, then a
  fresh Expose that must not collide).

**Broker-only boxes (after v0.50: profile revision v0.51).**
- `GNetBroker` "net.broker" (guarantee.go): the box's only network is its routes. `brokerClaim` (brokerhost.go)
  is the last step of `forBox`, after the driver's own narrowing. It claims net.broker when `brokerOnlyWhy(spec)`
  is "" (a route; network none; no allow rule, host port, Uses or Expose), `brokerNamespace` is "" and net.policy is
  claimed for the box. Its provenance is net.policy's, and its Basis names net.policy's. kindCan: bwrap, docker,
  lima.
- The network item `unbrokered` (profile.go) is new in v0.51's vocabulary. Every profile allows it, so it is
  opt-in: a layer's `add.network.deny`. Its sense is allow-looser like every item's (the inverse, "broker" allowed
  = tighter, is what the direction audit forbids). It is a use: profileUses asks it for Network egress or full, the
  profile's default included, HostPorts, the first allow Rule of any kind, Uses and Expose. It is also a property
  (`requiresOf`: net.broker, dimension network). Denied, applyProfile defaults the network to none and refuses a
  Spec with no Broker (Field `Spec.Broker`, its own sentence). The spec layer never passes it, because no preset
  denies it.
- Vocabulary per revision: `profileDef.vocab` (unexported, so not in the table JSON); `items(dim)`, `known`,
  `itemSince` (an older revision's error names the first that has the item), `profileState.verdictOf` (an item
  the revision lacks reads allow: the move judge takes the union of A's and B's items). From v0.51 the hash covers
  the vocabulary (`hashVocab`). v0.50's does not, and its pinned hashes are unchanged. `ProfileRevision` = v0.51.
- Tests: profilebroker_test.go (default none and the require; every other way out refused, with the control; no
  route refused through Resolve; v0.50 lacks the word; the direction in and out, the move across revisions; the
  claim's conditions) and profilebroker_bwrap_linux_test.go (a real box reaches its route, has only `lo`, the upstream
  direct fails, an egress box as the control; an UpdateProfile into broker-only is network tighten and refused as
  fixed; on a v0.50 box it is refused naming v0.51, the gate not asked). TestProfileRevisionHashesAreStable pins
  both revisions.

**Not in it.**
- Lima is unmeasured, there are no per-route rate limits, and routes do not come from HostPolicy.

## 22. Moving a workspace into a new box (as built; Carl, v0.50.0, trust-integration's "its own item")

A session's work in box A (Spec A) moves into a NEW box B (Spec B) without losing it. The model's rule stands
(only Acquire and Release): a move IS acquire B, carry the tree, release A, as one host-agent step. Files:
isolation/move.go (host side, policy, wire), isolation/movetree.go (box agent: tree.export, tree.import), small
hunks in host.go (Acquire takes handed grants), hostwire.go (host.move, the Apply callback factored out), serve.go.

- **API.** `LocalHost.MoveWorkspace(ctx, WorkspaceRef{Box, Workspace}, Spec, MoveOptions{Release ReleaseOptions})
  (Box, MoveReport, error)`; `RemoteHost.MoveWorkspace` (wire `host.move`: hostParams.Spec + `move {from, discard,
  apply, apply_timeout}`, answer `{open, report, error}`; A's Apply runs at the client through host.apply);
  `WorkspaceMover`; `OpMove = "box.move"`, `OpMoveLoosen = "box.move-loosen"`. `MoveReport{From, To, Workspace,
  Resolution, Trees []MovedTree{From, To, Pushed, Copied, Entries, Bytes, Digest}, References, Jobs []MovedJob,
  JobsOver, Refused []RefusedChange, RefusedOver, Loosened []MoveLoosening{Dimension, Item, From, To, Op}, Released
  *CleanupReport}`. Jobs (at most 256) and Refused (at most 1000) are BOX-AUTHORED, capped, the rest counted in
  JobsOver and RefusedOver (review 4); the box.move-refused events stop at the same cap.
  Workspace "" moves the box's own scope (its pushed trees).
- **What moves.** As files: the workspace's Dir when it is in A's private scratch, and every pushed tree in A's
  scratch, each with its manifest (B's Changes reports what changed since the ORIGINAL push: changed paths left out
  of B's manifest, deleted ones put in as a stamp no file has). By reference: A's Tree (B gets the same one; another
  Tree is refused), a tree inside one of A's Mounts (B's Spec must mount the same Src at the same Dst, else refused),
  named mounts and caches (B's OWNER is A's, so owner-keyed caches and named mounts are the same), and the workspace's lease
  grants, HANDED to B's Acquire (their mounts B's binds), never released and re-acquired. Not implicitly: Env,
  SecretRefs, resources, profile grants (box-scoped): B's Acquire asks again. Empty directories ARE carried, as
  tar directory entries after the files, in the digest. A box-written one in a .git is refused like any .git
  entry. The workspace's tmp ($TMPDIR, the agent's ws-tmp/<name>, outside the workspace's Dir) is NOT carried: B's
  workspace gets a new empty one, as at any start.
- **What does not.** Processes. MoveReport.Jobs is every job running in A (box and workspace), argv included; they
  end with A's release.
- **Order and atomicity.** Refusals first (another workspace in A, a pushed tree with neither Apply nor Discard, a
  changed workspace spec or leases, another Tree, a mount B lacks); B judged before it starts, then acquired and judged again on what it is (below); A's other processes
  stopped (quiesce) while each tree streams A → host filter → B; B sums what landed read back from its disk and the
  host what it sent (sha256 per entry, sorted), unequal fails. Only then: B marks the trees pushed, A's workspace
  gives up its grants (refused if it ended meanwhile), A is released with MoveOptions.Release. Any failure before that: B's workspace gives the grants back to A
  unreleased, B is released (Discard), A is as it was. A failed release of A (its Apply refused, so release keeps
  it) returns B and the error, B's manifests not rebased. Decided in review 4: if A's workspace handed lease grants
  to B, A is then released with Discard (MoveReport.Released is that release): a kept A would run beside B with
  B's lease binds mounted and the leases B's alone. A's changes come back at B's release. Without handed grants A is
  kept for the engine to retry. Test: TestAFailedReleaseOfTheOldBoxNeverLeavesItBesideTheNewWithItsLeases.
- **Each change reaches an Apply once** (decided 2026-12-13; before, A's changes came back at A's release AND
  again in B's, since B carried A's manifest). The caller picks with MoveOptions.Release:
  - Apply: A's release applies A's changes since the push, as any release does. Once it succeeded, B's manifests
    are REBASED to what B holds (tree.import with no stream), so B's release reports only what changed since the
    move.
  - Discard: nothing is applied at the move. B keeps the original push's manifests, and B's release brings A's work
    and B's back once, against the original push.
  - Apply was kept as an option because the box's own .git writes are not carried. They are refused here and go to
    the engine's Apply at A's release, under its ApplyOptions.
  - A failed release of A does not rebase. B then reports since the original push, so changes can be seen twice
    but are never lost.
  - Test: TestAMoveAppliesEachChangeOnce (both modes; mutation: no rebase → a.txt, b.txt and gone.txt twice).
- **Judged before B starts** (as built). B's Acquire calls the move's precheck (`movePrecheck`, in ctx) once the
  pick, the record and the GPU holds are known, before B's secrets are asked for, its resources made, or the
  driver started. A prestart resource's mounts re-pick B (they can narrow it: a mount of /tmp drops
  fs.hide-host-data); the precheck runs again on the re-pick, before B's secrets are asked for (review 4; B's
  secrets now come after its prestart resources, which a refusal destroys). Test:
  TestAMoveIsJudgedAgainAfterAPrestartRepick (mutation: no second precheck → B starts).
  - Inputs: B's record, the pick's guarantees (less proc.syscalls and the dev.gpu ones, which the start measures;
    on both sides), the GPUs held, Spec.Limits, the effective filter, and the profile as it would resolve for B's id.
  - A refused loosening starts nothing: no cgroup, no process, no box.acquire.
  - After the start the same judgment runs on what B IS (measured guarantees, the filter's canary), and asks only
    the loosenings the precheck did not.
  - Tests: TestALooserBwrapMoveRefusedByPolicyNeverStartsABox (inotify on the cgroup parent: nothing made; no
    second box's events), and the proc driver's start count in TestALooserMove...
  - Mutation: precheck off → both fail.
- **Who B's Acquire is** (review 4, H2). Before, B was acquired with `WithIdentity(a.owner)`, so a Sideways mover
  granted box.move alone had OpAcquire, the Filter, the Ceiling, secret.use, host.resource, named mounts and broker
  routes all checked as the owner, and held a box with the owner's secret in it. Now B's Acquire is the CALLER's
  (IdentityFrom); only B's owner is A's (`withMoveOwner` / `boxOwnerFor`: localBox.owner, the owner-keyed caches and
  named mount dirs, resTarget and secretTarget owners). So a mover that is not the owner is asked each Sideways
  (OpAcquire carries `Owner` and `Sideways`). And a Sideways move gives B nothing A's record lacks: a SecretRef
  (Ref+Key), a Resource, a lease, a named mount or a broker route beyond A's is refused before anything starts
  (`sidewaysExtras`, ErrDenied, naming each). Tests: TestASidewaysMoversNewBoxIsAcquiredAsTheMoverNotTheOwner,
  TestASidewaysMoveCannotGiveTheNewBoxWhatTheOldDidNotHave (the PoC's scenario).
- **Policy.** A move is the box's owner op (Host.owns, "box.move"). B is judged against A before it starts (above) and on what each IS after
  start: a guarantee A had that B lacks, a looser network preset, a new host port, rules that are not A's with
  denies put in front, a new tree/mount/overlay/named mount, a hidden dir no longer hidden, a new GPU or profiling,
  a limit above A's current one (unset = unlimited), a syscall filter dropped, in observe, or allowing a call A's
  denied, and §20's per-item diff (an item A's profile denies that B's allows or B has no profile). Review 4 (M1):
  a new broker route, published endpoint (Expose), consumed endpoint (Uses) or MCP server, a looser ScratchMax,
  TmpfsMax or Orphan (none where A had a bound, a larger bound, or the default against a set one), Reattach turned
  on, and a changed CgroupParent or Cgroup. Every other Spec field is on an ALLOWLIST of fields that never loosen
  a box (`moveSpecFields`: Kind and Policy, the guarantees being compared; Env, Image; Workspace, checked to be A's;
  Labels, SecretRefs and Resources, asked by B's Acquire; GPUExclusive; the fleet's Reuse, After, Target;
  ScratchMedium) or judged above; any field off both lists that differs is a loosening (`spec.<json name>`,
  OpMoveLoosen). TestEveryMoveSpecFieldIsClassified fails for a new Spec field until it is classified. Each is asked
  with its live op (liveOps: OpRaiseLimits with limits.<field> labels, OpSyscallsLoosen, OpSecretsLoosen) or
  OpMoveLoosen, once per op, Sideways, TargetLabels A's plus move.from, move.to and move.<dim>.<item> = "loosen" (A's
  own move.* labels dropped). The host's owner is never asked. A tighter move asks nothing.
- **Never-allowed.** EVERY copied entry is judged by applyNever (a .git entry, an absolute, escaping or into-.git
  link), and .git deletions are dropped: not carried, in MoveReport.Refused with their tree and "box.move-refused"
  events. An entry the rules refuse is carried only when it is what the HOST pushed there, unchanged: the host
  keeps its own record of each pushed .git entry and link (movepristine.go: type, sha256 of the content or the
  link target, the owner exec bit; at boxHandle and hostWorkspace PushTree, from a tee of the tar; at most 2^20
  per box, nothing from a failed push), and compares the bytes A's box sends (a file over 1 MiB spooled to a temp
  file in A's scratch root first). B's record is what matched. Before (review 4, M2) only the entries A's agent
  listed as changed were judged, so a stale or lying agent passed a box-written hook or escaping link as pristine
  (a second push into the same dir made the agent's manifest the whole dir). A's agent's Changed and Deleted lists
  now only shape B's manifest; a Deleted path that is absolute or leaves the tree is dropped. The record is hashes
  only (key sha256(path), value sha256(type, exec bit, content sum)); a keep-boxes handover carries it
  (`BoxHandover.Pristine`, the 64-byte pairs sorted by key, at most 2^17 per box; past it, or a carry that is not
  whole pairs, the successor's move refuses what it lacks, never launders it):
  TestAMoveAfterAHandoverCarriesThePushedGitEntries (mutation: not adopted → HEAD and the link refused). The engine's
  pushed entries the box left alone are carried (an engine-pushed repository keeps its .git in B; B's release
  never reports them). Tests: TestAMoveJudgesEveryEntryAgainstTheHostsRecordNotTheAgentsChangedList (mutations:
  only Changed judged → all six pass to B; record not compared → three pass), TestAMoveJudgesALargePushedGitFileWhole. A's
  release still hands the box's own .git writes to the engine's Apply, under its ApplyOptions.
- **Tests** (move_test.go): TestABwrapMoveCarriesTheWorkspaceIntoABoxWithItsOwnLimitsAndNetwork (files, a 300 KB
  blob's hash, a link, a pushed /tmp tree, B's memory.max and pids.max read from its cgroup, loopback-only network,
  A's cgroup gone, B's release returns A's changes since the push, an unpushed .git refused),
  TestAFailedMoveLeavesTheOldBoxAsItWas, TestALooserMoveWithoutTheOpIsRefusedAndATighterOneIsAllowed,
  TestABwrapMoveToAWeakerProfileIsAskedPerDimension, TestAMoveOverTheLinkCarriesAPushedWorkspaceTreeAndItsManifest,
  TestAMoveReportsTheJobsItStops, TestAMoveDoesNotCarryABoxWrittenGit, TestAMoveRefusesWhatItCannotCarry.
  Mutations (each failed a test, reverted): handed grants acquired again, the manifest not carried, no loosening
  check, unpushed and pushed entries never judged box-written, B kept on failure, A's workspace keeping its grants,
  the profile diff skipped. The digest comparison is now guarded:
  TestAMoveWhoseCopyIsCorruptedOnTheWayFails (`moveImportHook`, a test hook between the host's filter and B's
  import, flips one byte of a file, and the tar stays well formed). The move fails on the digests, B is released
  and A runs on, its files and job intact, with nothing applied. Mutation: comparison removed → the move succeeds.
  TestAMoveCarriesEmptyDirectoriesAndNotTheWorkspacesTmp (mutation: no directory entries → fails).
  - copyTree reports the FIRST stage's failure (export, filter, import, each recorded before it stops the others).
    Before, a refused import could surface as the export's "context canceled" (seen under load in
    TestAFailedMoveLeavesTheOldBoxAsItWas). That test now copies a 32 MiB file after the refused entry, to widen
    the window.
- **Open.** A move between two hosts (fleet members) is not built (both boxes on one LocalHost): the fleet
  forwards host.move to the box's member and places the new box there, and refuses a Spec.Target elsewhere
  (`ErrNotImplemented`; §10b, profilemove.go). A named mount's path is not known to the plan, so a pushed tree
  inside one is copied rather than referenced.
