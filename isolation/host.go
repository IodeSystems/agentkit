package isolation

// LocalHost is the Host on this machine: the host agent's library half. It
// holds every box's link (the box agent's stdio, Driver.Start) for as long
// as the box lives, so it belongs in a process that outlives its clients:
// dun runs it in dun-agent, a per-user service, never in dund, which
// restarts (dun, 2026-12-12). A client is a handle (Acquire, Open); when a
// box's last handle goes, its orphan timer starts, and Open stops it.
//
// Drop and close (design §8, Spec.Reattach). A handle goes one of two
// ways: CLOSED (Box.Close, box.close on the wire: the caller is done with
// it) or DROPPED (it was still open when the link ServeHost served it on
// ended: a client that crashed or went away, RemoteHost.Close, a fleet
// Manager's Detach; or a box.drop, a serving host relaying its own
// client's drop: drop.go's Dropper). Only the last handle's going decides anything:
//
//   - closed: the jobs run on (as before Reattach existed);
//   - dropped, Spec.Reattach: the jobs run on, their output into each
//     job's ring, for a new handle's Jobs and Job (replay from the ring);
//   - dropped, no Reattach (the default, aw4's): every job in the box,
//     its workspaces' too, is killed (dropKill); Job on one of them is
//     ErrGone, a main job killed so does not release the box, and Open
//     waits for the kill to finish, so a new handle sees it settled.
//
// The orphan timer starts in all three: Reattach never outlasts it.
// When the host agent's process ends, every box ends with it: the links
// close, each box agent reads EOF and exits, and its pid namespace takes
// the rest. That is the fail-safe default; nothing outlives its host agent.
//
// Every default is the caller's (LocalHostConfig); the library keeps only
// mechanism.

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// LocalHostConfig is the host agent's configuration.
type LocalHostConfig struct {
	// AgentPath is the box agent binary run inside each box (cmd/box-agent,
	// or a binary whose main calls BoxAgentMain). Required for Acquire.
	AgentPath string
	// CgroupParent is the delegated cgroup boxes are made under when a
	// Spec names none. Empty: no cgroup unless the Spec gives one (an
	// Acquire with Limits then fails closed).
	CgroupParent string
	// Orphan is how long a box with no handle lives when its Spec.Orphan
	// is 0. 0 here: until Release.
	Orphan time.Duration
	// Authorizer is the host's ONE decision hook, for its own calls and
	// for every link ServeHost serves it on (access.go: asked about every
	// gated call; nil denies exactly the Sideways ones). A box handle used
	// in process (Acquire, Open on this LocalHost) is the host agent's
	// own: its Scope calls are not gated, only Open and Release are. What
	// a client does through a handle is gated where ServeHost serves it.
	Authorizer Authorizer
	Decisions  *Decisions
	// Root configures the root box: the host itself, unconfined. Its
	// Provided is always KindHost.
	Root LocalConfig
	// Box is sent to every box agent at start (box.init): RingSize here
	// reaches box jobs, not only the root box's. Provided is set per box.
	Box BoxAgentConfig
	// OnEvent, when set, sees host events: box.acquire, box.release,
	// box.orphan, job.main-exit, workspace.start, workspace.end,
	// lease.acquire, lease.release.
	OnEvent func(Event)
	// Leases are the workspace lease providers, by Name() (design §3),
	// run HERE, at the host agent: a box never reaches a provider. None
	// (the default) refuses every lease, naming its unknown provider.
	Leases []LeaseProvider
	// Secrets resolves the SecretRefs that reach this host (design §9,
	// secret.go): a Spec's at Acquire, an exec's at each exec, every one
	// authorized as OpSecretUse first. nil (the default): any ref is
	// refused. It is asked here, at the host agent, so a RemoteHost's
	// client sends refs and never holds a value.
	Secrets SecretResolver

	// Of the design v0.50 fields below, those not built yet (unbuiltConfig
	// lists them) make NewLocalHost fail with ErrNotImplemented, naming
	// the field, so a setting is never accepted and silently ignored.
	// AllowWhenTainted lets a host whose cleanup failed keep taking boxes.
	// The default (false) refuses Acquire, naming the tainting boxes: named
	// as an opt-out so Go's zero value is the safe one (design §2).
	AllowWhenTainted bool
	// Taints persists taints across restarts; nil keeps them in memory (a
	// restart forgets them). NewLocalHost loads them, and fails when it
	// cannot: a host that cannot say whether it is tainted does not start
	// taking boxes as if it were not.
	Taints TaintStore

	// Docker configures KindDocker (design §4).
	Docker DockerConfig
	// ResourceSample is the box resources' usage sample period; 0 = 60 s
	// (design §4b). Each sample is a resource.usage event; one is always
	// taken at a resource's release.
	ResourceSample time.Duration
	// StateDir is where this host agent keeps what must outlive it (design
	// §4b): each host-side resource's handle (<StateDir>/resources/), and
	// this instance's lock (<StateDir>/instance-<id>.lock), so the next run
	// tells a dead instance from a live one and destroys what the dead one
	// left. Required with Policy.Resources; "" otherwise keeps nothing.
	StateDir string
	// Lima configures KindLima (design §5, lima.go): an adopted instance
	// on a macOS host. The zero value adopts none (KindLima unavailable).
	// Checked at NewLocalHost. A Spec's CgroupParent and Cgroup name the
	// GUEST's cgroup tree in a lima box.
	Lima LimaConfig
	// Policy is the host owner's rules for every Acquire (design §6,
	// policy.go): the Floor, named mounts, the Filter, and the registered
	// resource providers (§4b, resource.go). Checked at NewLocalHost.
	Policy HostPolicy
	// Declared is what KindHost claims beyond what it measures, and who
	// stands behind it (design §7): each guarantee Declared, its Basis
	// "declared by <By>". nil: KindHost claims only env.clean (probed).
	Declared *Declaration
	// MCPAuth supplies headers and re-authentication for the root box's
	// "http" MCP servers, which this host agent reaches for its clients
	// (design §13). It is called here only: no header, token or Reauth
	// crosses a link. nil: no headers, and a challenge is the server's
	// *mcpmgr.UnauthorizedError.
	MCPAuth mcpmgr.MCPAuth

	// ScratchDir is the root of every bwrap and docker box's on-disk
	// scratch (its /tmp, overlay uppers; scratch.go). "" = os.UserCacheDir()/
	// agentkit-isolation. The reaper (leaked scratch of dead boxes, by
	// their locks) and the disk floor watch it. Its own symlinks (a
	// parent's: macOS's /tmp) are resolved once, at NewLocalHost; a link
	// below it is never followed.
	ScratchDir string
	// ScratchMax is a box's scratch bound when its Spec sets none
	// (Spec.ScratchMax): measured on disk (a box over it is released), a
	// hard tmpfs size for a memory scratch; not applied to a lima box. 0:
	// none.
	ScratchMax int64
	// TmpfsMax is each box tmpfs's size when its Spec sets none
	// (Spec.TmpfsMax). 0: min(ScratchMax, 1 GiB), else 1 GiB.
	TmpfsMax int64
	// Disk is the cache budgets' and disk floors' policy (design §15,
	// disk.go). The zero value keeps a 5% floor on the scratch and state
	// dirs' file systems and budgets nothing beyond NamedMount.Cache.
	Disk DiskPolicy
	// Broker is the host's egress broker (broker.go, NewBroker): the
	// routes a Spec.Broker names. nil: a Spec naming any is refused.
	Broker *Broker
	// Admission is opt-in admission control across processes (slots.go):
	// every Acquire takes one of a machine-wide budget's slots, after its
	// cheap checks and before the host does anything for it, and keeps it
	// for the box's life (Hold box, the default) or only while it starts
	// (Hold start). A full budget waits (Wait, bounded by the Acquire's
	// ctx) or is an *AtCapacityError at once. The wait holds nothing of
	// the host's: a handover is not kept waiting behind it. nil: none.
	Admission *Admission
}

// DockerConfig configures the rootless docker driver (design §4,
// docker.go). The driver speaks the `docker` CLI: no SDK, no dependency.
// The zero value is a valid config: the user's rootless socket, the host's
// AgentPath, no egress.
type DockerConfig struct {
	// Host is the rootless socket, "unix://<absolute path>"; "" =
	// unix://$XDG_RUNTIME_DIR/docker.sock. A socket that is not the user's
	// own, or a daemon that is not rootless, is refused.
	Host string
	// AgentPath is the linux box-agent of the IMAGE's arch, bind-mounted
	// read-only at /.isolation/box-agent ("" = LocalHostConfig.AgentPath).
	// It must run in the image (a static binary: CGO_ENABLED=0), and be a
	// BoxAgentMain (cmd/box-agent), which keeps only the Spec's environment.
	AgentPath string
	// NetHelper is an owner-pinned image ("name@sha256:<digest>") holding
	// nft and sleep: the holder of each egress box's netns, and the loader
	// of its egress table (with NET_ADMIN, in that netns only) before the
	// agent starts. Empty: net.policy is not claimed and NetEgress is
	// refused (fail closed); NetNone and NetFull run.
	NetHelper string
	// Prune, when set, removes the driver's OWN objects on each disk sweep
	// (dockerprune.go): stopped containers, dangling volumes and unused
	// images carrying its labels (agentkit.isolation.*), aged at least
	// MinAge, older than MaxAge, or, for images, while their total is over
	// MaxBytes. An unlabeled object is never touched: the daemon is shared
	// with everything else the user runs. Kind is "" or generic-lru.
	Prune *CacheBudget
	// PruneBuildCache adds docker's build cache to Prune (docker builder
	// prune, by MaxAge and MaxBytes). It is shared with every other user
	// of the daemon, so it is pruned only when this is set.
	PruneBuildCache bool
}

// LimaConfig configures the lima driver (design §5): one box per inner
// bwrap box, in an ADOPTED instance.
type LimaConfig struct {
	// Instance is the adopted instance; "" = KindLima unavailable.
	Instance string
	// AgentPath is the guest's box-agent path (linux, guest arch).
	AgentPath string
	// Manage lets the driver start a stopped instance. Default false:
	// read-only adoption (aw4), never create, edit, stop or delete.
	Manage bool
}

// unbuiltConfig is the first v0.50 field cfg sets that is not built yet
// (every one is built now), or a value that is not one.
func unbuiltConfig(cfg LocalHostConfig) error {
	if cfg.ResourceSample < 0 {
		return errors.New("isolation: LocalHostConfig.ResourceSample is 0 (60 s) or positive")
	}
	return nil
}

// unbuiltSpec is a Spec value this host cannot take: an image by tag, a
// Target (a LocalHost has no name yet), or a Reuse/After value that is
// not one. Reuse and After themselves are fleet placement only (a
// LocalHost destroys every box), so their valid values pass. Every v0.50
// field is built (Reattach was the last: drop.go).
func unbuiltSpec(spec Spec) error {
	if spec.Image != "" {
		// A tag is refused here, before any pick: docker.go.
		if err := checkImageRef(spec.Image); err != nil {
			return fmt.Errorf("isolation: Spec.Image: %w", err)
		}
	}
	if spec.Target != "" {
		// A LocalHost has no name of its own to match yet.
		return fmt.Errorf("isolation: Spec.Target %q: a local host takes only an untargeted box: %w (design §10b)", spec.Target, ErrNotImplemented)
	}
	if err := checkGPUSpec(spec); err != nil {
		return err
	}
	return checkReuse(spec)
}

// WithIdentity is ctx carrying who is calling the Host, for ownership: a
// host agent serving several clients sets it per client.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// IdentityFrom is the identity WithIdentity set (the zero Identity when
// none: an in-process caller with no identity is no owner).
func IdentityFrom(ctx context.Context) Identity {
	id, _ := ctx.Value(identityKey{}).(Identity)
	return id
}

type identityKey struct{}

// withLink is ctx carrying the transport's identity (Access.Link), set by
// ServeHost beside the identity the call acts as.
func withLink(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, linkKey{}, id)
}

// linkFrom is withLink's identity, else the zero Identity: an in-process
// call has no transport (Kind InProcess).
func linkFrom(ctx context.Context) Identity {
	id, _ := ctx.Value(linkKey{}).(Identity)
	return id
}

type linkKey struct{}

// LinkFrom is the transport identity of the call ctx carries (Access.Link:
// ServeHost sets it beside WithIdentity's), else the zero Identity, an
// in-process call (Kind InProcess). A Host that wraps another (a fleet
// Manager) reads it to decide and forward a call as the link it came on.
func LinkFrom(ctx context.Context) Identity { return linkFrom(ctx) }

// withVia is ctx carrying the authenticated link a fleet manager's call
// came through (Access.Via), set by ServeHost on a Forwarded link.
func withVia(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, viaKey{}, id)
}

// viaFrom is withVia's identity, else the zero Identity: the call did not
// come through a fleet manager's link.
func viaFrom(ctx context.Context) Identity {
	id, _ := ctx.Value(viaKey{}).(Identity)
	return id
}

type viaKey struct{}

// ViaFrom is the fleet manager link the call ctx carries came through
// (Access.Via), else the zero Identity. A Host that wraps a fleet member's
// (fleet.Member's Ceiling) reads it to tell one manager from another.
func ViaFrom(ctx context.Context) Identity { return viaFrom(ctx) }

// Authorizer is LocalHostConfig.Authorizer: the AuthorizerSource ServeHost
// asks, and the one a wrapper around this host forwards.
func (h *LocalHost) Authorizer() Authorizer { return h.cfg.Authorizer }

// Instance is this host's random instance id: minted by NewLocalHost,
// carried by a handover (the successor is the same instance), never
// reused. Box ids ("box-3") restart in every instance, so a grant's
// scope, a trust ask and BoxIDFrom name a box as Instance()+"/"+id.
func (h *LocalHost) Instance() string { return h.instance }

// Decisions is LocalHostConfig.Decisions (DecisionsSource).
func (h *LocalHost) Decisions() *Decisions { return h.cfg.Decisions }

// Reprobe runs every driver's probe again and returns them: what a
// long-lived host agent calls after the machine changed (bwrap installed,
// a sysctl set). The cache is the process's, so every LocalHost in it sees
// the new probes.
func (h *LocalHost) Reprobe() []Probe {
	clearProbes()
	h.docker.clearProbe()
	h.lima.clearProbe()
	h.bwrap.clearProbe()
	return h.probes()
}

// probes is every probe as THIS host reports it: KindHost's with the
// host's Declaration (policy.go: declare).
func (h *LocalHost) probes() []Probe {
	ps := Probes()
	for i := range ps {
		switch ps[i].Kind {
		case KindDocker:
			ps[i] = h.docker.cachedProbe() // this host's config, not the process's
			ps[i].Kind = KindDocker
		case KindLima:
			ps[i] = h.lima.cachedProbe() // this host's instance
			ps[i].Kind = KindLima
		case KindBwrap:
			ps[i] = h.bwrap.cachedProbe() // with this host's net.domains
		}
		ps[i] = declare(ps[i], h.cfg.Declared)
	}
	return ps
}

// provided is a copy of the box's Provided for an Access: an Authorizer
// that keeps or changes it never reaches the box's record.
func (b *localBox) provided() *Provided { return (&b.pv).copy() }

// LocalHost implements Host.
type LocalHost struct {
	cfg    LocalHostConfig
	root   *LocalScope
	leases map[string]LeaseProvider
	// docker is this host's docker driver (docker.go): its config, its
	// probe cache, its instance lock and the reaper of dead instances'
	// containers.
	docker *dockerDriver
	// lima is this host's lima driver (lima.go): its adopted instance and
	// its probe cache.
	lima *limaDriver
	// bwrap is the registered bwrap with this host's net.domains claim
	// (dnsprobe.go: measured with the host's agent).
	bwrap *bwrapHost

	// floor is HostPolicy.MinimumProfiles resolved (empty: none):
	// profilefloor.go.
	floor profileFloors

	mu     sync.Mutex
	boxes  map[string]*localBox
	next   int
	closed bool
	// mcpConns are the MCP conns MCP handed out and not yet closed: Close
	// ends them (hostmcp.go).
	mcpConns map[io.Closer]bool
	// released is the boxes whose release ran, kept for a late Release
	// (release.go), releasedOrder oldest first.
	released      map[string]*localBox
	releasedOrder []string
	// releaseHook, when set (tests only), is called as a release starts
	// (first) and as a caller begins to wait on one in flight (!first).
	releaseHook func(box, why string, first bool)
	// mainExitHook, when set (tests only), is told each main job exit's
	// decision (release the box or keep it) BEFORE its job.main-exit event,
	// so a test that waits for the event knows the decision was made.
	mainExitHook func(box string, release bool)

	// tmu guards taints and orders their saves: a save is the whole set,
	// so two out of order would lose one.
	tmu    sync.Mutex
	taints []Taint

	// Box resources (resourcehost.go): this run's instance id (random), the
	// persisted handles (nil without a StateDir), the clock TTLs run on,
	// and each registration's queue at capacity.
	instance string
	state    *resState
	clk      resClock
	rqMu     sync.Mutex
	rq       map[string]*resQueue

	// Disk (disk.go, diskhost.go): budgets and floors, the scratch root,
	// and how often a box's scratch is sampled against its ScratchMax.
	disk         *diskManager
	scratchRoot  string
	scratchEvery time.Duration

	// gpu is where the host's GPU facts are read (gpu.go; a test's fake),
	// gpus who holds which card.
	gpu  gpuSource
	gpus gpuLedger

	// ho is a handover's state (handover.go): set, no box is acquired and
	// a dropped handle is a closed one.
	ho hostHandover
}

// NewLocalHost makes a host. With a TaintStore it loads the taints a
// previous run left: a restart does not clear them.
func NewLocalHost(cfg LocalHostConfig) (*LocalHost, error) {
	return newLocalHost(cfg, nil)
}

// newLocalHost is NewLocalHost, and AdoptLocalHost's start (handover.go):
// with ho, the box ids go on from the predecessor's and its taints are
// kept, before anything else runs.
func newLocalHost(cfg LocalHostConfig, ho *Handover) (*LocalHost, error) {
	if err := unbuiltConfig(cfg); err != nil {
		return nil, err
	}
	if err := checkDockerConfig(cfg.Docker); err != nil {
		return nil, err
	}
	if err := checkLimaConfig(cfg.Lima); err != nil {
		return nil, err
	}
	if err := checkHostPolicy(cfg.Policy); err != nil {
		return nil, err
	}
	if err := cfg.Admission.check(); err != nil {
		return nil, fmt.Errorf("isolation: LocalHostConfig.Admission: %w", err)
	}
	if err := checkRegistrations(cfg.Policy.Resources, cfg.StateDir); err != nil {
		return nil, err
	}
	for name, r := range cfg.Policy.Resources {
		if mp, ok := r.Provider.(interface{ manifestErr() error }); ok && mp.manifestErr() != nil {
			return nil, fmt.Errorf("isolation: LocalHostConfig.Policy.Resources[%s]: %w", name, mp.manifestErr())
		}
	}
	if err := checkDeclaration(cfg.Declared); err != nil {
		return nil, err
	}
	if cfg.Declared != nil {
		d := *cfg.Declared
		d.Guarantees = slices.Clone(d.Guarantees) // the host's, not the caller's to change later
		cfg.Declared = &d
	}
	leases, err := leaseProviders(cfg.Leases)
	if err != nil {
		return nil, err
	}
	var taints []Taint
	if cfg.Taints != nil {
		if taints, err = cfg.Taints.Load(context.Background()); err != nil {
			return nil, fmt.Errorf("isolation: load the host's taints: %w", err)
		}
	}
	cfg.Root.Provided = rootProvided()
	root := NewLocalScope(cfg.Root)
	// The root box relays its "http" MCP servers with the host's MCPAuth
	// (mcp.go): it is the person's, and its servers are the person's.
	root.relay = newMCPRelayHost(cfg.MCPAuth, root.rec)
	h := &LocalHost{cfg: cfg, root: root, leases: leases, boxes: map[string]*localBox{}, taints: taints,
		docker: newDockerDriver(cfg.Docker, cfg.AgentPath), lima: newLimaDriver(cfg.Lima),
		bwrap:    &bwrapHost{agent: cfg.AgentPath},
		instance: crand.Text()[:16], clk: realClock{}, rq: map[string]*resQueue{}, gpu: hostGPUs}
	h.floor, _ = floorsOf(cfg.Policy.MinimumProfiles) // checked by checkHostPolicy
	if ho != nil {
		h.next = ho.Next
		if cfg.Taints == nil {
			h.taints = slices.Clone(ho.Taints) // a TaintStore's are the record
		}
		h.adoptInstance(ho) // the same instance, its locks still held (handover.go)
	}
	// Every Access the Authorizer sees names this instance (Access.Instance):
	// a box id is unique only within it.
	if az := h.cfg.Authorizer; az != nil {
		h.cfg.Authorizer = func(ctx context.Context, a Access) (Decision, error) {
			if a.Instance == "" {
				a.Instance = h.instance
			}
			return az(ctx, a)
		}
	}
	// The cards the host has now, so a Health can say which went missing
	// (the driver's /proc list: no process run).
	h.gpus.known, _ = h.gpu.procGPUs()
	if err := h.setupDisk(); err != nil {
		return nil, err
	}
	if cfg.StateDir != "" {
		if h.state, err = h.openState(cfg.StateDir, ho); err != nil {
			return nil, err
		}
		// What a dead run left, before this one takes a box.
		h.reapResources(context.Background())
	}
	h.disk.run() // the first sweep reaps a dead run's scratch, in the background
	return h, nil
}

// drivers is the host's own drivers (hostRules.drivers): its docker, which
// probes and starts with this host's DockerConfig and instance, its lima
// with this host's adopted instance, and its bwrap with this host's
// net.domains claim.
func (h *LocalHost) drivers() map[Kind]Driver {
	return map[Kind]Driver{KindDocker: h.docker, KindLima: h.lima, KindBwrap: h.bwrap}
}

func rootProvided() Provided { return Provided{Kind: KindHost, Arch: runtime.GOARCH} }

// initBox sends the box agent its config: before the box is handed out, so
// its first exec already carries Provided.
func (h *LocalHost) initBox(ctx context.Context, sc *RemoteScope, pv Provided, secrets []string, files map[string]string, takesRes bool, med Medium, mem BoxMemory) error {
	c := h.cfg.Box
	c.Provided = pv
	c.Secrets = append(slices.Clone(c.Secrets), secrets...)
	if len(files) > 0 {
		c.SecretFiles = maps.Clone(c.SecretFiles)
		if c.SecretFiles == nil {
			c.SecretFiles = map[string]string{}
		}
		maps.Copy(c.SecretFiles, files)
	}
	c.Scratch = boxScratchOf(pv.Kind) // where its workspaces live
	c.Resources = takesRes            // its facts directory (resourceagent.go)
	// Its media (medium.go): where a memory workspace may go.
	c.ScratchMedium, c.Memory = mediumOf(med), &mem
	return sc.Peer().Call(ctx, "box.init", c, nil)
}

func (h *LocalHost) event(ev Event) {
	if h.cfg.OnEvent != nil {
		if ev.Time.IsZero() {
			ev.Time = time.Now()
		}
		h.cfg.OnEvent(ev)
	}
}

// localBox is one live box.
type localBox struct {
	h     *LocalHost
	id    string
	spec  Spec
	pv    Provided
	owner string
	// via is the fleet manager link the box was acquired through
	// (Access.Via's ID; "" off a fleet link): kept on its taints.
	via string
	// treeResolved is BoxInfo.TreeResolved.
	treeResolved string
	// hostname is BoxInfo.Hostname: the box's own (Started.Hostname).
	hostname string
	created  time.Time
	st       *Started
	scope    *RemoteScope
	stop     context.CancelFunc // ends the event watch

	mu      sync.Mutex
	handles int
	orphan  *time.Timer
	// dropKill is the newest drop kill's (killDropped): closed when it is
	// done; Open waits for it. gone is every job it killed, by
	// goneKey(workspace, job): Job on one is ErrGone, and a main job's
	// exit there does not release the box.
	dropKill chan struct{}
	gone     map[string]bool
	// pushed is every tree pushed into the box or one of its workspaces,
	// for Release's Apply.
	pushed map[TreeRef]bool
	// pristine is the host's own record of what it pushed that the
	// never-allowed rules refuse (movepristine.go): a move carries such an
	// entry only when it is this, unchanged. A handover carries it.
	pristine map[pristineKey]pristineEntry
	released bool
	// run is the box's release once one has started (release.go): every
	// caller after it waits for it and gets its report.
	run *releaseRun
	// ws is the box's workspaces by name, wsOrder as started (released
	// newest first); wsPending holds a name while it starts.
	ws        map[string]*hostWorkspace
	wsOrder   []*hostWorkspace
	wsPending map[string]bool
	// res is the box's resources (resourcehost.go).
	res *boxResHost
	// diskHold is the box's use of budgeted caches, until its release
	// (disk.go): a whole kind is never cleared under it.
	diskHold *diskHold
	// slot is the box's admission slot (LocalHostConfig.Admission, Hold
	// box), until its release; nil: none.
	slot *Slot
	// takesRes: the box has a facts directory (boxTakesResources), so it
	// can take a resource.
	takesRes bool
	// mem is the box's memory dir and diskScratch its disk scratch in the
	// box ("" none), for a resource's data dir (medium.go).
	mem         BoxMemory
	diskScratch string
	// sys is the box's system-call filter at the host (seccomphost.go);
	// nil: none. sysMu holds one UpdateSyscalls at a time, read to store.
	sys   atomic.Pointer[hostSys]
	sysMu sync.Mutex
	// gpus is the cards the box holds (gpu.go).
	gpus []GPUHold
	// limits is the box's limits after a SetLimits (nil: spec.Limits),
	// under mu; lmu holds one SetLimits at a time (limits.go).
	limits *Limits
	lmu    sync.Mutex
	// seen is the next event Seq the watch wants: carried by a handover.
	seen atomic.Int64
	// broker is the box's egress broker binding (brokerhost.go), under mu.
	broker *boxBroker
	// timers is the box's armed expiry timers (boxtimers.go), under tmu;
	// timersStopped once its release stopped them.
	tmu           sync.Mutex
	timers        map[*boxTimer]struct{}
	timersStopped bool
}

func (h *LocalHost) resolveOnce(ctx context.Context, spec Spec) (Resolution, error) {
	if err := unbuiltSpec(spec); err != nil {
		return Resolution{}, err
	}
	if err := h.checkSpecSecrets(spec); err != nil {
		return Resolution{}, err
	}
	if err := checkResources(spec, h.cfg.Policy.Resources); err != nil {
		return Resolution{}, err
	}
	if spec.CgroupParent == "" && spec.Cgroup == "" {
		spec.CgroupParent = h.cfg.CgroupParent
	}
	filtered, box, hr, err := h.applyPolicy(ctx, IdentityFrom(ctx), spec, false)
	if err != nil {
		return Resolution{}, err
	}
	filtered, box, prof, err := h.applySpecProfile(ctx, filtered, box, hr, "")
	if err != nil {
		return Resolution{}, err
	}
	if err := h.disk.refuseOverlap(filtered); err != nil {
		return Resolution{}, err
	}
	if _, err := h.gpu.plan(ctx, box); err != nil {
		return Resolution{}, err
	}
	res, _, err := pick(box, hr)
	if err == nil && prof != nil {
		res.Profile = prof.resolved
	}
	return res, err
}

// applyPolicy is the host owner's policy on spec (policy.go), in its
// order: the Filter (which may rewrite or refuse it), the rewrite checked
// again like the caller's, then the named mounts as binds. It returns the
// Spec as filtered (the box's record: Named, not their paths), the Spec the
// box starts with (named mounts bound), and the rules the pick adds: the
// Floor, which the Filter never saw, and the declaration. create makes the
// keyed directories (Acquire; Resolve makes nothing).
func (h *LocalHost) applyPolicy(ctx context.Context, who Identity, spec Spec, create bool) (Spec, Spec, *hostRules, error) {
	pol := h.cfg.Policy
	if pol.Filter != nil {
		spec = cloneForFilter(spec)
		if err := pol.Filter(ctx, who, &spec); err != nil {
			return Spec{}, Spec{}, nil, &HostPolicyError{Rule: "Filter", Reason: "refused", Err: err}
		}
		if err := unbuiltSpec(spec); err != nil {
			return Spec{}, Spec{}, nil, err
		}
		if err := checkResources(spec, pol.Resources); err != nil {
			return Spec{}, Spec{}, nil, err
		}
		if spec.Workspace != nil {
			if err := checkWorkspaceSpec(*spec.Workspace); err != nil {
				return Spec{}, Spec{}, nil, err
			}
		}
	}
	if err := limitsUnder(pol.MaxLimits, spec.Limits); err != nil {
		return Spec{}, Spec{}, nil, err
	}
	// Named mounts are keyed by the box's owner (a move's new box: the old
	// box's, so it binds the same directories); the Filter above is the
	// caller's.
	box, verified, err := resolveNamed(pol, boxOwnerFor(ctx, who), spec, create)
	if err != nil {
		return Spec{}, Spec{}, nil, err
	}
	if (box.Kind == "" || box.Kind == KindBwrap) && wantsDomains(box, pol.Floor) {
		h.bwrap.ensureMeasured(ctx) // once: a host that never asks starts no measuring box
	}
	return spec, box, &hostRules{floor: pol.Floor, declared: h.cfg.Declared, verified: verified, drivers: h.drivers()}, nil
}

// cloneForFilter copies what a Filter may change in place, so its rewrite
// never reaches the caller's Spec (slices, maps, the Policy pointer).
func cloneForFilter(s Spec) Spec {
	s.Mounts = slices.Clone(s.Mounts)
	s.Overlays = slices.Clone(s.Overlays)
	s.Hide = slices.Clone(s.Hide)
	s.Rules = slices.Clone(s.Rules)
	s.HostPorts = slices.Clone(s.HostPorts)
	s.Broker = slices.Clone(s.Broker)
	s.Env = slices.Clone(s.Env)
	s.Named = slices.Clone(s.Named)
	s.MCP = slices.Clone(s.MCP)
	s.Expose = slices.Clone(s.Expose)
	s.Uses = slices.Clone(s.Uses)
	s.Resources = slices.Clone(s.Resources)
	for i := range s.Resources {
		s.Resources[i].Params = maps.Clone(s.Resources[i].Params)
	}
	s.SecretRefs = slices.Clone(s.SecretRefs)
	if s.Profile != nil {
		p := *s.Profile
		p.Layers = slices.Clone(p.Layers)
		s.Profile = &p
	}
	if s.Labels != nil {
		l := make(map[string]string, len(s.Labels))
		for k, v := range s.Labels {
			l[k] = v
		}
		s.Labels = l
	}
	if s.Policy != nil {
		p := *s.Policy
		p.Require, p.Prefer = slices.Clone(p.Require), slices.Clone(p.Prefer)
		p.Providers, p.Accept = slices.Clone(p.Providers), slices.Clone(p.Accept)
		s.Policy = &p
	}
	if s.Workspace != nil {
		w := *s.Workspace
		s.Workspace = &w
	}
	return s
}

// acquireOnce is one Acquire (remedy.go: Acquire retries it once after
// a remedy).
func (h *LocalHost) acquireOnce(ctx context.Context, spec Spec) (_ Box, _ Resolution, err error) {
	if err := unbuiltSpec(spec); err != nil {
		return nil, Resolution{}, err
	}
	if err := h.checkSpecSecrets(spec); err != nil {
		return nil, Resolution{}, err
	}
	if err := checkResources(spec, h.cfg.Policy.Resources); err != nil {
		return nil, Resolution{}, err
	}
	if err := checkSpecSyscalls(spec); err != nil {
		return nil, Resolution{}, err
	}
	if spec.Workspace != nil {
		if err := checkWorkspaceSpec(*spec.Workspace); err != nil {
			return nil, Resolution{}, err
		}
	}
	if h.cfg.AgentPath == "" {
		return nil, Resolution{}, errors.New("isolation: LocalHostConfig.AgentPath is not set")
	}
	// Admission (slots.go) before the host does anything for the box, and
	// before the handover gate: a wait holds nothing of the host's.
	slot, err := h.cfg.Admission.admit(ctx, processHolder())
	if err != nil {
		return nil, Resolution{}, err
	}
	keptSlot := false
	defer func() {
		if !keptSlot {
			_ = slot.Release()
		}
	}()
	done, herr := h.ho.enter()
	if herr != nil {
		return nil, Resolution{}, herr
	}
	defer done()
	who := IdentityFrom(ctx)
	// The box's owner: the caller's, but for a move's new box, the old
	// box's owner (move.go: moveOwnerFor). Every check below is still the
	// CALLER's (Who), and against that owner: a mover who is not the
	// owner is asked Sideways, as for anything else of the owner's.
	owner := boxOwnerFor(ctx, who)
	sideways := owner != "" && !who.Owner && who.ID != owner
	asked := spec.Redacted()
	if err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpAcquire, Policy: spec.Policy, TargetLabels: spec.Labels, Spec: &asked,
		Owner: ownerIfMoved(owner, who), Sideways: sideways}); err != nil {
		return nil, Resolution{}, err
	}
	if err := h.refuseTainted(); err != nil {
		return nil, Resolution{}, err
	}
	// statfs only: below a floor, the trim starts in the background and
	// this Acquire is refused at once (disk.go).
	if err := h.disk.admit(); err != nil {
		return nil, Resolution{}, err
	}
	if spec.CgroupParent == "" && spec.Cgroup == "" {
		spec.CgroupParent = h.cfg.CgroupParent // before pick: it decides limits.cgroup
	}
	// The owner's policy: spec becomes the Filter's rewrite (the box's
	// record), bound the same with its named mounts as binds (what starts).
	spec, bound, hr, err := h.applyPolicy(ctx, who, spec, true)
	if err != nil {
		return nil, Resolution{}, err
	}
	// The box's id, minted before its profile is judged: a grant layer is
	// judged with the id the box will have (and refused when that does not
	// honour it), never honoured later under an id it did not see here.
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, Resolution{}, ErrClosed
	}
	h.next++
	id := "box-" + strconv.Itoa(h.next)
	h.mu.Unlock()
	// The profile (profilehost.go): after the owner's Filter, before the
	// pick, on the record and on what starts alike.
	spec, bound, prof, err := h.applySpecProfile(ctx, spec, bound, hr, id)
	if err != nil {
		return nil, Resolution{}, err
	}
	if err := h.disk.refuseOverlap(spec); err != nil {
		return nil, Resolution{}, err
	}
	// The budgeted caches it mounts are held from here to its release.
	hdirs, hov := h.cacheDirs(owner, spec)
	dhold, err := h.disk.hold(hdirs, hov)
	if err != nil {
		return nil, Resolution{}, err
	}
	keptHold := false
	defer func() {
		if !keptHold {
			h.disk.unhold(dhold)
		}
	}()
	// The host's broker refusals before the pick's "cannot run here"
	// (brokerhost.go): the reason is the policy's, on every OS.
	if err := h.brokerAdmit(spec); err != nil {
		return nil, Resolution{}, err
	}
	res, fresh, err := pick(bound, hr)
	if err != nil {
		return nil, Resolution{}, err
	}
	spec.Kind = res.Kind
	bound.Kind = res.Kind
	// The box's GPUs (gpu.go): resolved on this host and held before
	// anything starts, freed if it does not; the driver binds exactly
	// the cards held.
	gplan, err := h.gpu.plan(ctx, bound)
	if err != nil {
		return nil, Resolution{}, err
	}
	var gholds []GPUHold
	if gplan != nil {
		if gholds, err = h.gpus.hold(ctx, h.gpu, id, gplan, bound.GPUExclusive); err != nil {
			return nil, Resolution{}, err
		}
		defer func() {
			if err != nil {
				h.gpus.free(id)
			}
		}()
		bound.gpu = gplan
		bound.Env = gpuEnv(bound.Env, gplan, res.Kind)
	}
	// A move judges the new box here (move.go): before its resources are
	// made, its secrets asked for or anything starts, so a refused
	// loosening starts nothing. A prestart re-pick below is judged again.
	pc := movePrecheckFor(ctx)
	if pc != nil {
		if err := pc(id, spec, res, fresh, gholds); err != nil {
			return nil, Resolution{}, err
		}
	}

	// Box resources (resourcehost.go): every registration the Spec names
	// gated before anything runs; the prestart ones made before the box
	// starts, their mounts the box's binds, picked again so they narrow
	// what it claims. Every failure from here destroys them, after the box
	// is gone; once the box holds them, its release does.
	if err := checkKindTakesResources(spec); err != nil {
		return nil, Resolution{}, err
	}
	rt := resTarget{id: id, owner: owner, via: viaFrom(ctx).ID, labels: spec.Labels, hostPorts: spec.HostPorts}
	if err := h.gateSpecResources(ctx, rt, spec); err != nil {
		return nil, Resolution{}, err
	}
	pre, preMounts, perr := h.acquirePrestart(ctx, rt, spec)
	adopted := false
	defer func() {
		if !adopted && len(pre) > 0 {
			if derr := h.destroyPrestart(rt, pre); derr != nil {
				err = errors.Join(err, derr)
			}
		}
	}()
	if perr != nil {
		return nil, Resolution{}, perr
	}
	if len(preMounts) > 0 {
		bound.Mounts = append(slices.Clone(bound.Mounts), preMounts...)
		if res, fresh, err = pick(bound, hr); err != nil {
			return nil, Resolution{}, err
		}
		spec.Kind, bound.Kind = res.Kind, res.Kind
		if err := checkKindTakesResources(spec); err != nil {
			return nil, Resolution{}, err
		}
		// The pick with the resources' mounts is what starts: a move's
		// new box is judged on it, before its secrets are asked for (the
		// resources made are destroyed if it is refused). Security
		// review 4: the precheck saw only the first pick.
		if pc != nil {
			if err := pc(id, spec, res, fresh, gholds); err != nil {
				return nil, Resolution{}, err
			}
		}
	}
	// The box's own secrets, decided and resolved before anything starts:
	// box.init carries the values, and a refused ref starts nothing.
	secEnv, secFiles, err := h.boxSecrets(ctx, id, spec)
	if err != nil {
		return nil, Resolution{}, err
	}

	// The initial workspace's leases come FIRST, all or none: their
	// mounts must be the box's binds (a running box takes no new one).
	// Every failure from here gives them back, after the box is gone.
	start := bound
	var held *heldGrants
	if spec.Workspace != nil {
		// A move hands the workspace's grants over (move.go): they are
		// not acquired here, and a failure leaves them the old box's.
		g, moved := movedGrantsFor(ctx, spec.Workspace.Name)
		if !moved {
			var lerr error
			if g, lerr = h.acquireLeases(ctx, id, *spec.Workspace); lerr != nil {
				return nil, Resolution{}, lerr
			}
		}
		held = &g
		defer func() { // err is Acquire's own result: every return below sets it
			if err != nil && !moved {
				if rerr := h.releaseGrants(id, spec.Workspace.Name, g); rerr != nil {
					err = errors.Join(err, rerr)
				}
			}
		}()
		if _, _, err := workspaceDir(spec.Tree, *spec.Workspace, g); err != nil {
			return nil, Resolution{}, err
		}
		// The box starts with them; its Spec (the recovery key, BoxInfo)
		// stays the caller's: a fork's path is this box's, not a recipe.
		start.Mounts = append(slices.Clone(bound.Mounts), grantMounts(g)...)
	}

	if err := h.brokerStart(spec, res.Kind, &start); err != nil {
		return nil, Resolution{}, err
	}
	if err := h.scratchFor(res.Kind, &start); err != nil {
		return nil, Resolution{}, err
	}
	st, err := hr.driver(res.Kind).Start(ctx, start, h.cfg.AgentPath)
	if err != nil {
		return nil, Resolution{}, err
	}
	scope, err := Connect(ctx, st.Link)
	if err != nil {
		_ = st.Kill()
		_ = st.Wait()
		berr := err
		if st.Bootstrap != nil {
			if b := st.Bootstrap(); b != nil {
				berr = b
			}
		}
		h.releaseFailed(Taint{Box: id, Owner: owner, Labels: spec.Labels, Via: viaFrom(ctx).ID}, st)
		return nil, Resolution{}, fmt.Errorf("isolation: the box agent did not answer: %w; stderr: %s", berr, stderrOf(st))
	}
	// What THIS box gets (forSpec), not the driver's probe-wide claim.
	pv := provided(fresh)
	pv.Image = st.Provided.Image // the digest that ran (docker)
	if st.Provided.Arch != "" {
		pv.Arch = st.Provided.Arch // the box's machine (a lima guest's), not the host agent's
	}
	takesRes := h.boxTakesResources(spec)
	if gplan != nil {
		// dev.gpu and dev.gpu-scoped are what the box's own check saw,
		// never the probe's word; a required one it did not see fails
		// the box closed.
		dev, scoped, basis := measureGPUs(ctx, scope, gplan, res.Kind)
		pv = withGPUMeasure(pv, dev, scoped, basis)
		for _, g := range requiredGPU(bound, hr.floor) {
			if !slices.Contains(pv.Guarantees, g) {
				_ = scope.Close()
				_ = st.Kill()
				_ = st.Wait()
				h.releaseFailed(Taint{Box: id, Owner: owner, Labels: spec.Labels, Via: viaFrom(ctx).ID}, st)
				return nil, Resolution{}, fmt.Errorf("isolation: %s is required and the box's own GPU check did not measure it: %s", g, basis)
			}
		}
	}
	// The box's filter (seccomphost.go), sent and measured before box.init
	// stamps pv on every exit: proc.syscalls is what its canary saw.
	pv, hsys, serr := startSyscalls(ctx, scope, bound, hr.floor, pv)
	if serr != nil {
		_ = scope.Close()
		_ = st.Kill()
		_ = st.Wait()
		h.releaseFailed(Taint{Box: id, Owner: owner, Labels: spec.Labels, Via: viaFrom(ctx).ID}, st)
		return nil, Resolution{}, serr
	}
	mem := boxMemoryOf(res.Kind, start)
	if err := h.initBox(ctx, scope, pv, secEnv, secFiles, takesRes, start.ScratchMedium, mem); err != nil {
		_ = scope.Close()
		_ = st.Kill()
		_ = st.Wait()
		h.releaseFailed(Taint{Box: id, Owner: owner, Labels: spec.Labels, Via: viaFrom(ctx).ID}, st)
		return nil, Resolution{}, fmt.Errorf("isolation: box.init: %w", err)
	}
	b := &localBox{h: h, id: id, spec: spec, pv: pv, owner: owner, via: viaFrom(ctx).ID, created: time.Now(), hostname: st.Hostname,
		st: st, scope: scope, pushed: map[TreeRef]bool{}, handles: 1,
		ws: map[string]*hostWorkspace{}, wsPending: map[string]bool{}, res: newBoxResHost(), takesRes: takesRes, gpus: gholds, diskHold: dhold,
		mem: mem, diskScratch: diskScratchOf(res.Kind, start)}
	b.sys.Store(hsys)
	keptHold = true // the box's release lets it go
	if slot != nil && h.cfg.Admission.forBox() {
		hd := slot.Holder()
		hd.Box, hd.Kind = id, res.Kind
		_ = slot.Update(hd) // the record is for diagnosis: a failed write keeps the slot
		b.slot = slot
		keptSlot = true // the box's release frees it
	}
	if st.OnNetEvent != nil {
		st.OnNetEvent(b.netEvent)
	}
	// From here the box's release gives the prestart resources back.
	h.adoptPrestart(b, pre)
	adopted = true
	if spec.Tree != "" {
		// Resolved by the box agent, in the box's namespace, once.
		if fs, err := scope.Lookup(ctx, []string{spec.Tree}, LookupOptions{}); err == nil && len(fs) == 1 && fs[0].Kind == FoundDir {
			b.treeResolved = fs[0].Path
		}
	}
	watch, stop := context.WithCancel(context.Background())
	b.stop = stop
	go b.watch(watch)
	h.watchScratch(watch, b, start.ScratchMax)
	go func() {
		// A box that ends on its own (the agent crashed, the main process
		// of a kind that has one) is released, not left in the list.
		_ = st.Wait()
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "ended")
	}()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "host closed")
		return nil, Resolution{}, ErrClosed
	}
	h.boxes[id] = b
	h.mu.Unlock()
	acq := Event{Kind: "box.acquire", Access: &Access{Who: who, Op: OpAcquire, Box: id}}
	if prof != nil {
		res.Profile = prof.resolved
		st := prof.st.stamp
		acq.Profile = &st
		// A grant the Spec carries ends at its Expires, not only at the
		// box's next exec (profilehost.go: grantExpired).
		for _, l := range spec.Profile.Layers {
			if l.Source == SourceGrant && l.Grant != nil {
				b.armGrantExpiry(l.Grant.Expires)
			}
		}
	}
	h.event(acq)
	if err := h.attachBroker(ctx, b); err != nil {
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "broker failed")
		return nil, Resolution{}, err
	}
	// The runtime resources, in Spec order, before the box is handed out
	// (so before its Main): all or none, the box with them.
	if err := h.acquireSpecRuntime(ctx, b); err != nil {
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "resource failed")
		return nil, Resolution{}, err
	}
	if held != nil {
		if _, err := b.startWorkspace(ctx, *spec.Workspace, held); err != nil {
			// All or none: the box goes too (its grants, by the defer).
			_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "workspace failed")
			return nil, Resolution{}, err
		}
	}
	return &boxHandle{b: b, RemoteScope: scope}, res, nil
}

func stderrOf(st *Started) string {
	if st.Stderr == nil {
		return ""
	}
	return strings.TrimSpace(st.Stderr())
}

// watch follows the box's record for its main job's exit.
func (b *localBox) watch(ctx context.Context) {
	// Under mu: a thaw swaps the scope while the first watch may still be
	// starting (the race detector caught one on a box thawed at once).
	b.mu.Lock()
	sc := b.scope
	b.mu.Unlock()
	_ = sc.Events(ctx, b.seen.Load(), func(ev Event) {
		b.seen.Store(ev.Seq + 1) // a handover's successor watches on from here
		b.sysWatched(ev)
		if ev.Kind != "job.main-exit" {
			return
		}
		// Decided before the event, so whoever waits for job.main-exit sees
		// the decision made (mainExitHook).
		release := true
		if ev.Job != nil && b.goneErr("", ev.Job.ID) != nil {
			// A drop killed it (Spec.Reattach off): the box waits for
			// Release or its orphan timer, as a box with no main would.
			release = false
		}
		b.mu.Lock()
		if len(b.pushed) > 0 {
			release = false // a pushed tree waits for the engine's Release(Apply)
		}
		b.mu.Unlock()
		if hook := b.h.mainExitHook; hook != nil {
			hook(b.id, release)
		}
		b.h.event(Event{Kind: "job.main-exit", Access: &Access{Box: b.id}, Job: ev.Job})
		if release {
			go func() { _, _ = b.h.release(context.Background(), b, ReleaseOptions{Discard: true}, "main exited") }()
		}
	})
}

func (h *LocalHost) box(id string) *localBox {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.boxes[id]
}

// owns is ServeConfig's predicate, for the Host's own calls.
// The Authorizer, when set, is asked about every one (access.go); Sideways
// says whether it crosses an owner boundary.
func (h *LocalHost) owns(ctx context.Context, b *localBox, op string) error {
	who := IdentityFrom(ctx)
	sideways := !(who.Owner || b.owner == "" || who.ID == b.owner)
	if !sideways && h.cfg.Authorizer == nil {
		return nil
	}
	o := OpSideways
	if !sideways {
		o = "box." + op
	}
	return authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions,
		Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: o, Box: b.id, Target: op, Owner: b.owner, Sideways: sideways,
			TargetLabels: b.spec.Labels, TargetGuarantees: b.pv.Guarantees, TargetProvided: b.provided()})
}

func (h *LocalHost) List(ctx context.Context, opts ListOptions) ([]BoxInfo, error) {
	h.mu.Lock()
	bs := make([]*localBox, 0, len(h.boxes))
	for _, b := range h.boxes {
		if opts.matches(b.spec.Labels) {
			bs = append(bs, b)
		}
	}
	h.mu.Unlock()
	out := make([]BoxInfo, 0, len(bs))
	for _, b := range bs {
		out = append(out, b.info())
	}
	return out, nil
}

func (b *localBox) info() BoxInfo {
	b.mu.Lock()
	attached := b.handles > 0
	nws := len(b.ws)
	b.mu.Unlock()
	u, _ := b.st.Usage()
	u.WallMS = time.Since(b.created).Milliseconds()
	return BoxInfo{ID: b.id, Spec: b.spec.Redacted(), Provided: b.pv, Owner: b.owner, Created: b.created, Attached: attached, Usage: u, Workspaces: nws,
		Reattach: b.spec.Reattach, TreeResolved: b.treeResolved, Hostname: b.hostname, GPUs: slices.Clone(b.gpus), Limits: b.curLimits(), Profile: b.profileInfo()}
}

// Open is a new handle on a live box; it stops the orphan timer.
func (h *LocalHost) Open(ctx context.Context, id string) (Box, error) {
	b := h.box(id)
	if b == nil {
		return nil, fmt.Errorf("isolation: box %s: %w", id, ErrNotFound)
	}
	if err := h.owns(ctx, b, "open"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return nil, fmt.Errorf("isolation: box %s: %w", id, ErrNotFound)
	}
	if b.orphan != nil {
		b.orphan.Stop()
		b.orphan = nil
	}
	b.handles++
	kill := b.dropKill
	x := &boxHandle{b: b, RemoteScope: b.scope}
	if kill != nil {
		// A drop's kill still running: the new handle sees the jobs it
		// ends ended, not running a moment longer. The handle is counted
		// first, so no orphan timer fires meanwhile.
		b.mu.Unlock()
		select {
		case <-kill:
		case <-ctx.Done():
			b.mu.Lock() // the handle is never handed out: uncount it
			b.handles--
			b.detachedLocked(false)
			return nil, ctx.Err()
		}
		b.mu.Lock()
	}
	return x, nil
}

// detach is a handle going: closed (dropped false) or dropped with its
// link (host.go's "Drop and close"). The last one starts the orphan
// timer, and a drop of the last one of a box without Spec.Reattach kills
// its jobs.
func (b *localBox) detach(dropped bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handles--
	b.detachedLocked(dropped)
}

// detachedLocked is detach's work once the count went down (b.mu held).
func (b *localBox) detachedLocked(dropped bool) {
	if b.handles > 0 || b.released {
		return
	}
	if b.h.ho.active.Load() {
		// A handover (handover.go): the links end because this process is
		// replaced, not because a caller went away. Nothing is killed, and
		// the orphan timer starts in the successor.
		return
	}
	if dropped && !b.spec.Reattach {
		done := make(chan struct{})
		b.dropKill = done
		go func() {
			defer close(done)
			b.killDropped()
		}()
	}
	d := b.spec.Orphan
	if d == 0 {
		d = b.h.cfg.Orphan
	}
	if d <= 0 {
		return // until Release
	}
	b.h.event(Event{Kind: "box.orphan", Access: &Access{Box: b.id}})
	b.orphan = time.AfterFunc(d, func() {
		// Nobody came back: an orphaned box's changes are dropped. An
		// engine that must keep them sets Orphan < 0 and Releases itself.
		_, _ = b.h.release(context.Background(), b, ReleaseOptions{Discard: true}, "orphaned")
	})
}

func (h *LocalHost) Release(ctx context.Context, id string, opts ReleaseOptions) (CleanupReport, error) {
	b := h.box(id)
	if b == nil {
		b = h.releasedBox(id)
	}
	if b == nil {
		return CleanupReport{}, fmt.Errorf("isolation: box %s: %w", id, ErrNotFound)
	}
	if err := h.owns(ctx, b, "release"); err != nil {
		return CleanupReport{}, err
	}
	return h.release(ctx, b, opts, "released")
}

// release ends b: its pushed trees' changes to opts.Apply (or refused, or
// dropped with Discard), then everything in it killed, reaped and removed.
// It runs once (release.go): a caller that finds it started waits for it,
// up to its ctx, and gets the same report with a releasedError.
func (h *LocalHost) release(ctx context.Context, b *localBox, opts ReleaseOptions, why string) (CleanupReport, error) {
	for {
		b.mu.Lock()
		if r := b.run; r != nil {
			b.mu.Unlock()
			rep, err, again := h.waitRelease(ctx, b, r, why)
			if again {
				continue
			}
			return rep, err
		}
		var dirs []string
		refs := make([]TreeRef, 0, len(b.pushed))
		for r := range b.pushed {
			refs = append(refs, r)
			dirs = append(dirs, r.Dir)
		}
		if len(dirs) > 0 && !opts.Discard && opts.Apply == nil {
			b.mu.Unlock()
			return CleanupReport{}, fmt.Errorf("isolation: box %s has a pushed tree (%s): release with Apply to keep its changes or Discard to drop them: %w", b.id, strings.Join(dirs, ", "), ErrBusy)
		}
		r := &releaseRun{done: make(chan struct{})}
		b.run = r
		b.released = true
		if b.orphan != nil {
			b.orphan.Stop()
		}
		b.mu.Unlock()
		if h.releaseHook != nil {
			h.releaseHook(b.id, why, true)
		}
		b.closeBroker()
		return h.runRelease(b, r, refs, opts, why)
	}
}

// runRelease is r, the one run of b's release that release started.
func (h *LocalHost) runRelease(b *localBox, r *releaseRun, refs []TreeRef, opts ReleaseOptions, why string) (CleanupReport, error) {
	var errs []error
	var lost []string
	var applyRefused []RefusedChange
	if !opts.Discard && opts.Apply != nil {
		// One ctx, one cancel, made once: negative ApplyTimeout = no
		// deadline. (A WithCancel overwritten by the WithTimeout left its
		// cancel uncalled.)
		t := opts.ApplyTimeout
		if t == 0 {
			t = defaultApplyTimeout
		}
		var ctx context.Context
		var cancel context.CancelFunc
		if t > 0 {
			ctx, cancel = context.WithTimeout(context.Background(), t)
		} else {
			ctx, cancel = context.WithCancel(context.Background())
		}
		// Every other box process stopped while its trees are read
		// (quiesce.go); best effort: an agent that cannot (ErrNotImplemented)
		// or does not answer leaves the read to its own guards.
		stopped := b.scope.quiesce(ctx, true) == nil
		spool := b.st.scratchDir
		if spool == "" {
			spool = h.scratchRoot
		}
		apply := opts.Apply
		if b.spec.Profile != nil {
			// The never-negotiable apply rules, whatever the engine's own
			// Apply does (profilehost.go).
			apply = profileApply(opts.Apply, spool, &applyRefused)
		}
		defer func() {
			for _, r := range applyRefused {
				h.event(Event{Kind: "box.apply-refused", Access: &Access{Box: b.id, Target: r.Path}, Denied: r.Why})
			}
		}()
		for _, ref := range refs {
			read, err := applyChanges(ctx, b.scope, ref, spool, apply)
			switch {
			case err == nil:
			case !read:
				lost = append(lost, ref.Dir+": "+err.Error())
			default:
				errs = append(errs, fmt.Errorf("isolation: box %s: bring back %s: %w", b.id, ref.Dir, err))
			}
		}
		if stopped {
			// A fresh deadline: the read's may be spent, and the box's
			// resources are released by verbs that run in it.
			cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = b.scope.quiesce(cctx, false)
			ccancel()
		}
		cancel()
		if len(errs) > 0 {
			// The changes did not come back: keep the box so nothing is
			// lost; the engine retries the Release or Discards. The box
			// was not released, so whoever waited on this run tries its
			// own.
			b.mu.Lock()
			b.released = false
			b.run = nil
			b.mu.Unlock()
			close(r.done)
			return CleanupReport{}, errors.Join(errs...)
		}
	}
	// The runtime resources first, while the box agent can still take
	// them back (each forced: its execs killed first) and run a box
	// manifest's verbs; newest first.
	b.closeResources()
	resRel, resLeft := h.releaseBoxResources(b, PhaseRuntime)
	if b.st.NetFlush != nil {
		b.st.NetFlush() // its resolver's last denials, while it and the agent live
	}
	b.sysFlush() // its filter's last denials, the same way
	b.stop()
	// Kill before the link closes: closing it ends the box on its own,
	// and the check must learn the box's namespaces from its processes
	// first (reap.go).
	_ = b.st.Kill()
	_ = b.scope.Close()
	_ = b.st.Wait()
	// Its workspaces' leases, once nothing in the box can use them, and
	// before the check: a lease's own cleanup is not a box leftover.
	wsErr := b.endWorkspaces()
	rep, err := h.checkedWith(Taint{Box: b.id, Owner: b.owner, Labels: b.spec.Labels, Via: b.via}, b.st, func(rep *CleanupReport) {
		// The prestart resources only now: the box is gone and its mounts
		// with it (st.Release), so none is released while mounted.
		preRel, preLeft := h.releaseBoxResources(b, PhasePrestart)
		rep.Resources = append(append(rep.Resources, resRel...), preRel...)
		rep.ResourcesLeft = append(append(rep.ResourcesLeft, resLeft...), preLeft...)
		for _, rr := range rep.Resources {
			if !rr.OK {
				rep.Clean = false
			}
		}
	})
	if err != nil {
		errs = append(errs, err)
	}
	if wsErr != nil {
		errs = append(errs, wsErr)
		rep.Errors = append(rep.Errors, wsErr.Error())
	}
	rep.Refused = applyRefused
	if len(lost) > 0 {
		rep.ChangesLost = lost
		errs = append(errs, fmt.Errorf("isolation: box %s: released, its changes not brought back: %s", b.id, strings.Join(lost, "; ")))
	}
	r.rep, r.err, r.ran = rep, errors.Join(errs...), true
	h.disk.unhold(b.diskHold) // its mounts are gone with it
	_ = b.slot.Release()      // its admission slot, once nothing of it runs
	h.gpus.free(b.id)         // its cards, once nothing of it runs
	h.forget(b, r)
	b.stopTimers() // its expiry timers: nothing of the box is left to expire
	close(r.done)
	h.event(Event{Kind: "box.release", Access: &Access{Box: b.id, Target: why}, Cleanup: &rep})
	return rep, r.err
}

// checked is st's Release with the host's part: the report named for box,
// a driver's own error kept in it, ErrDirty whenever the report is dirty
// (a driver that forgot to say so does not make a dirty release quiet),
// and a dirty report tainting the host. ErrCgroupUnused is not a release
// failure here: the host never replaces a SysProcAttr.
//
// of names the box (Box, Owner, Labels: the Taint a dirty report becomes).
func (h *LocalHost) checked(of Taint, st *Started) (CleanupReport, error) {
	return h.checkedWith(of, st, nil)
}

// checkedWith is checked with after run between the driver's release and
// the dirty check, so what it adds to the report (the box's prestart
// resources) taints like the rest.
func (h *LocalHost) checkedWith(of Taint, st *Started, after func(*CleanupReport)) (CleanupReport, error) {
	box := of.Box
	rep, err := st.Release()
	rep.Box = box
	if after != nil {
		after(&rep)
	}
	rep = rep.counted() // whatever the driver filled in: Left is the lists'
	if errors.Is(err, ErrCgroupUnused) && !errors.Is(err, ErrDirty) {
		err = nil
	}
	if err != nil && !errOnlyDirty(err) && len(rep.Errors) == 0 {
		// A driver that wrote its errors into the report is taken at its
		// word; one that did not still gets this one kept.
		rep.Errors = append(rep.Errors, err.Error())
	}
	if rep.Dirty() {
		if !errors.Is(err, ErrDirty) {
			err = errors.Join(dirtyError(rep), err)
		}
		if serr := h.taint(of, rep); serr != nil {
			rep.Errors = append(rep.Errors, serr.Error())
			err = errors.Join(err, serr)
		}
	}
	if err != nil {
		err = fmt.Errorf("isolation: box %s: %w", box, err)
	}
	return rep, err
}

// releaseFailed releases a box whose start failed before it was handed out:
// nobody gets its report, but a dirty one still taints the host.
func (h *LocalHost) releaseFailed(of Taint, st *Started) {
	rep, _ := h.checked(of, st)
	h.event(Event{Kind: "box.release", Access: &Access{Box: of.Box, Target: "start failed"}, Cleanup: &rep})
}

// applyChanges spools dir's changes (a tar, then the deletions: they are
// known only once the tar is written) to a temp file in spool and hands both
// to apply in one call. read is false when the box's side failed (the
// Changes call: ctx's deadline, the link, the box), true once the changes
// are spooled and the error, if any, is the host's (the spool) or Apply's.
//
// The spool is the box's own scratch dir on the host (bwrap, docker: the
// part the box does not see, removed with it, and measured with it against
// ScratchMax and the disk floors), else the host's ScratchDir: never the
// host's /tmp, where up to the link's tree limit (GiBs) sat outside every
// floor.
func applyChanges(ctx context.Context, sc *RemoteScope, where TreeRef, spool string, apply func(TreeRef, io.Reader, []string) error) (read bool, err error) {
	if err := os.MkdirAll(spool, 0o700); err != nil {
		return true, err
	}
	f, err := os.CreateTemp(spool, ".changes-*.tar")
	if err != nil {
		return true, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	deleted, err := sc.Changes(ctx, where.Dir, f)
	if err != nil {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return true, err
	}
	return true, apply(where, f, deleted)
}

// Root is the host itself as a box: unconfined, so the owner's only
// (Identity.Owner) unless the Authorizer allows OpRootExec.
func (h *LocalHost) Root(ctx context.Context) (Box, error) {
	who := IdentityFrom(ctx)
	if !who.Owner {
		if err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Via: viaFrom(ctx), Op: OpRootExec, Box: "root", Sideways: true}); err != nil {
			return nil, err
		}
	}
	return &rootBox{LocalScope: h.root, h: h}, nil
}

func (h *LocalHost) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }

func (h *LocalHost) Capacity(ctx context.Context) (Capacity, error) {
	mi := meminfo()
	c := Capacity{Arch: runtime.GOARCH, OS: runtime.GOOS, Distro: hostDistro(), Cores: runtime.NumCPU(),
		MemTotal: mi["MemTotal"], Kinds: h.probes()}
	// The cards as the probes read them (cached: a Capacity runs no
	// nvidia-smi), else the driver's /proc list.
	var gs []GPU
	for _, p := range c.Kinds {
		if len(p.GPUs) > 0 {
			gs = p.GPUs
			break
		}
	}
	if gs == nil {
		gs, _ = h.gpu.procGPUs()
	}
	if len(gs) > 0 {
		c.GPUs = h.gpus.states(gs, false)
	}
	return c, nil
}

func (h *LocalHost) Health(ctx context.Context) (Health, error) {
	hl := Health{MemAvail: meminfo()["MemAvailable"], MemPressure: psi("memory"), CPUPressure: psi("cpu")}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			hl.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	h.mu.Lock()
	hl.Boxes = len(h.boxes)
	h.mu.Unlock()
	hl.Tainted = h.taintedIDs()
	h.diskHealth(&hl)
	if gs, err := h.gpu.procGPUs(); err == nil {
		hl.GPUs = h.gpus.states(gs, true)
		for _, g := range hl.GPUs {
			if g.Missing {
				hl.GPUsMissing = append(hl.GPUsMissing, g.UUID)
			}
		}
	}
	return hl, nil
}

// meminfo is /proc/meminfo in bytes.
func meminfo() map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fl := strings.Fields(v)
		if len(fl) == 0 {
			continue
		}
		n, _ := strconv.ParseInt(fl[0], 10, 64)
		out[k] = n << 10
	}
	return out
}

// psi is /proc/pressure/<what>'s "some avg10", or -1.
func psi(what string) float64 {
	b, err := os.ReadFile("/proc/pressure/" + what)
	if err != nil {
		return -1
	}
	for _, f := range strings.Fields(strings.SplitN(string(b), "\n", 2)[0]) {
		if v, ok := strings.CutPrefix(f, "avg10="); ok {
			x, _ := strconv.ParseFloat(v, 64)
			return x
		}
	}
	return -1
}

// Close releases every box (Discard): nothing outlives the host agent.
// Every MCP conn MCP handed out is closed too, without waiting for it.
func (h *LocalHost) Close() error {
	h.mu.Lock()
	h.closed = true
	bs := make([]*localBox, 0, len(h.boxes))
	for _, b := range h.boxes {
		bs = append(bs, b)
	}
	conns := h.mcpConns
	h.mcpConns = nil
	h.mu.Unlock()
	closeMCPConns(conns)
	var errs []error
	for _, b := range bs {
		// Another caller's release (the main job's exit, say) is not
		// Close's to report: that caller got it.
		if _, err := h.release(context.Background(), b, ReleaseOptions{Discard: true}, "host closed"); err != nil && !errors.Is(err, ErrGone) {
			errs = append(errs, err)
		}
	}
	_ = h.root.Close()
	h.disk.close()
	// After every box: the instance lock says this host is alive to a
	// peer's reaper (docker.go), and it is alive until its boxes are gone.
	h.docker.close()
	// Its instance lock last: every handle this run persisted is gone, or
	// marked Left for the next run's ClearTaint.
	h.state.close()
	return errors.Join(errs...)
}

var _ Host = (*LocalHost)(nil)

// boxHandle is one client's view of a box: the box's Scope, plus the
// box-level calls; Close detaches (it does not end the box).
type boxHandle struct {
	*RemoteScope
	b    *localBox
	once sync.Once
}

func (x *boxHandle) ID() string { return x.b.id }

func (x *boxHandle) Info(ctx context.Context) (BoxInfo, error) { return x.b.info(), nil }

func (x *boxHandle) Publish(ctx context.Context, p Publish) (Endpoint, error) {
	return Endpoint{}, fmt.Errorf("isolation: publish: %w", ErrNotImplemented)
}

func (x *boxHandle) Unpublish(ctx context.Context, name string) error {
	return fmt.Errorf("isolation: unpublish: %w", ErrNotImplemented)
}

func (x *boxHandle) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }

// PushTree marks dir pushed: Release then wants Apply or Discard.
func (x *boxHandle) PushTree(ctx context.Context, dir string, tar io.Reader) error {
	rec, tee := newPushRecorder(dir, tar)
	err := x.RemoteScope.PushTree(ctx, dir, tee)
	x.b.recordPushed(rec.done(err != nil))
	if err != nil {
		return err
	}
	x.b.mu.Lock()
	x.b.pushed[TreeRef{Dir: dir}] = true
	x.b.mu.Unlock()
	return nil
}

// SetLimits is limits.go's: the host's ceiling and the box's claims
// checked, the change recorded.
func (x *boxHandle) SetLimits(ctx context.Context, l Limits) error { return x.b.setLimits(ctx, l) }

// Usage is the box's, with each resource's now (Usage.Resources).
func (x *boxHandle) Usage(ctx context.Context) (Usage, error) {
	u := x.b.info().Usage
	u.Resources = x.b.h.resourceUsage(ctx, x.b)
	if d := x.b.st.scratchDir; d != "" {
		// Walked now: Box.Usage is asked for, a listing never walks.
		if u.Media == nil {
			u.Media = map[Medium]Metric{}
		}
		u.Media[MediumDisk] = Metric{Value: dirBytes(d), Prov: MetricMeasured}
	}
	gpuUsage(ctx, x.b.h.gpu, x.b.gpus, x.b.st.Pids, &u)
	return u, nil
}

// Close detaches this handle; the box lives on (its orphan timer starts
// when it was the last). It is a close, never a drop: the jobs run on.
func (x *boxHandle) Close() error {
	x.once.Do(func() { x.b.detach(false) })
	return nil
}

// Drop is ServeHost's when the link this handle was served on ended with
// it open (or a box.drop from a Manager relaying its own client's drop): a
// drop (host.go's "Drop and close"). It is a Dropper; like Close, only the
// handle's first going counts.
func (x *boxHandle) Drop() error {
	x.once.Do(func() { x.b.detach(true) })
	return nil
}

// Job is ErrGone for a job a drop killed (Spec.Reattach off): the design's
// word for it, so a new handle tells "killed when the link dropped" from
// "no such job".
func (x *boxHandle) Job(ctx context.Context, id string, from int64, out io.Writer) (Process, error) {
	if err := x.b.goneErr("", id); err != nil {
		return nil, err
	}
	return x.RemoteScope.Job(ctx, id, from, out)
}

var (
	_ Box     = (*boxHandle)(nil)
	_ Dropper = (*boxHandle)(nil)
)

// rootBox is the host itself as a Box. h resolves its execs' SecretRefs.
type rootBox struct {
	*LocalScope
	h *LocalHost
}

func (r *rootBox) ID() string { return "root" }
func (r *rootBox) Info(ctx context.Context) (BoxInfo, error) {
	return BoxInfo{ID: "root", Provided: rootProvided(), Attached: true}, nil
}
func (r *rootBox) Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error) {
	return nil, fmt.Errorf("isolation: workspaces: %w", ErrNotImplemented)
}
func (r *rootBox) Workspaces(ctx context.Context) ([]WorkspaceInfo, error) { return nil, nil }
func (r *rootBox) Publish(ctx context.Context, p Publish) (Endpoint, error) {
	return Endpoint{}, fmt.Errorf("isolation: publish: %w", ErrNotImplemented)
}
func (r *rootBox) Unpublish(ctx context.Context, name string) error {
	return fmt.Errorf("isolation: unpublish: %w", ErrNotImplemented)
}
func (r *rootBox) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }
func (r *rootBox) SetLimits(ctx context.Context, l Limits) error {
	return &UnavailableError{Kind: KindHost, Reason: "the root box is the host: no limits"}
}
func (r *rootBox) Usage(ctx context.Context) (Usage, error) { return Usage{}, nil }

// Close of a root handle is nothing: the root box lives with the host.
func (r *rootBox) Close() error { return nil }

var _ Box = (*rootBox)(nil)

// Taints is the boxes whose cleanup failed here, with their reports
// (cleanup.go): what each left, to act on. In process it is the host
// agent's own; over a link host.taints is the owner's, or a grant's
// (OpTaintRead, OpTaintClear: taintaccess.go).
func (h *LocalHost) Taints(ctx context.Context) ([]Taint, error) {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	return slices.Clone(h.taints), nil
}

// ClearTaint is a person's act: box's taint is cleared, and the host takes
// boxes again once none is left. A box that is not tainted is ErrNotFound.
// With a TaintStore the clear is written through first: a save that fails
// clears nothing, so a restart cannot bring back a taint the person was
// told is gone, nor forget one they were told stays. The clear is a
// "host.taint-cleared" event (who, which box) in the root box's record and
// to OnEvent.
func (h *LocalHost) ClearTaint(ctx context.Context, box string) error {
	h.tmu.Lock()
	i := slices.IndexFunc(h.taints, func(t Taint) bool { return t.Box == box })
	if i < 0 {
		h.tmu.Unlock()
		return fmt.Errorf("isolation: taint %s: %w", box, ErrNotFound)
	}
	// What the box's resources left (a Destroy that failed) is destroyed
	// first: a clear whose Destroy fails stays tainted (design §4b).
	if err := h.destroyLeft(ctx, box); err != nil {
		h.tmu.Unlock()
		return err
	}
	next := slices.Delete(slices.Clone(h.taints), i, i+1)
	if h.cfg.Taints != nil {
		if err := h.cfg.Taints.Save(ctx, next); err != nil {
			h.tmu.Unlock()
			return fmt.Errorf("isolation: clear taint %s: save: %w", box, err)
		}
	}
	h.taints = next
	h.tmu.Unlock()
	ev := Event{Kind: "host.taint-cleared", Access: &Access{Who: IdentityFrom(ctx), Link: linkFrom(ctx), Via: viaFrom(ctx), Op: "host.clear-taint", Box: box}}
	ev = h.root.Record(ev)
	h.event(ev)
	return nil
}

// taint records rep's box (of: its id, owner and labels) as tainting the
// host, and saves the set. The taint holds in memory even when the save
// fails (the host refuses work now); the error says a restart would
// forget it. The labels are copied: the taint outlives the box's Spec.
func (h *LocalHost) taint(of Taint, rep CleanupReport) error {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	h.taints = append(h.taints, Taint{Box: rep.Box, Owner: of.Owner, Via: of.Via, Labels: maps.Clone(of.Labels), At: time.Now(), Report: rep})
	if h.cfg.Taints == nil {
		return nil
	}
	if err := h.cfg.Taints.Save(context.Background(), slices.Clone(h.taints)); err != nil {
		return fmt.Errorf("isolation: save the host's taints: %w", err)
	}
	return nil
}

func (h *LocalHost) taintedIDs() []string {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	var ids []string
	for _, t := range h.taints {
		ids = append(ids, t.Box)
	}
	return ids
}

// refuseTainted is Acquire's refusal on a tainted host, naming the boxes,
// unless AllowWhenTainted. What they left would be the next box's
// neighbour: a process still running, a path still on disk.
func (h *LocalHost) refuseTainted() error {
	if h.cfg.AllowWhenTainted {
		return nil
	}
	ids := h.taintedIDs()
	if len(ids) == 0 {
		return nil
	}
	return fmt.Errorf("isolation: this host is tainted: the cleanup of %s failed (host.taints says what was left; a person clears it with ClearTaint, or the host sets AllowWhenTainted): %w",
		strings.Join(ids, ", "), ErrDirty)
}
