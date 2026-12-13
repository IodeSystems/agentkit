package isolation

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"time"
)

// Kind names how a box is isolated. Every kind presents the same Linux
// interface inside the box.
type Kind string

const (
	// KindBwrap is bubblewrap (user, pid, mount namespaces) inside a pasta
	// network namespace: Linux, unprivileged, ~0.1 s to start. aw4's local
	// default.
	KindBwrap Kind = "bwrap"
	// KindDocker is rootless docker: no docker group, no root socket (a root
	// socket is refused), never a docker socket mounted in. Not built yet.
	KindDocker Kind = "docker-rootless"
	// KindLima is a lima/vz Linux VM on macOS, the host's own arch. Not built
	// yet.
	KindLima Kind = "lima"
	// KindHost is no isolation at all: the owner's explicit off-switch (aw4's
	// AW4_SANDBOX=off). A driver never picks it on its own.
	KindHost Kind = "host"
)

// Network is a box's network policy.
type Network string

const (
	// NetEgress (the default): the internet, but not the host's loopback or
	// its own addresses, except Spec.HostPorts.
	NetEgress Network = "egress"
	// NetNone: a loopback only.
	NetNone Network = "none"
	// NetFull: the host's network as is. An owner's choice, never a default.
	NetFull Network = "full"
)

// Mount is one path the box sees from the host. Src and Dst are absolute;
// Dst defaults to Src. A missing Src is an error at Create, not a silent skip.
type Mount struct {
	Src string `json:"src"`
	Dst string `json:"dst,omitempty"`
	RW  bool   `json:"rw,omitempty"`
}

// Overlay is a read-only lower directory seen at Dst through an overlay whose
// upper layer is the box's own tmpfs: writes land in the box and are gone
// when it is destroyed, the lower is never written (aw4's Go module cache).
type Overlay struct {
	Lower string `json:"lower"`
	Dst   string `json:"dst"`
}

// Limits are the box's cgroup v2 limits. Zero is unset. Sizes are bytes.
// Limits that are set and cannot be applied fail Create (fail closed).
type Limits struct {
	MemoryHigh int64 `json:"memory_high,omitempty"`
	MemoryMax  int64 `json:"memory_max,omitempty"`
	// CPUWeight is cpu.weight, 1..10000 (100 is the kernel default).
	CPUWeight int64 `json:"cpu_weight,omitempty"`
	// Pids is pids.max.
	Pids int64 `json:"pids,omitempty"`
}

// IsZero is true when no limit is set.
func (l Limits) IsZero() bool { return l == Limits{} }

// Spec is what an engine asks for when it creates a box: policy, decided by
// the engine, applied by the driver.
type Spec struct {
	Kind Kind `json:"kind"`
	// Tree is the directory the box works in, read-write at the same path.
	// When it holds .git (a directory, or a worktree's gitdir file), the git
	// common dir (config, hooks, refs) is read-only and only the object store
	// and a worktree's own gitdir stay writable: a command cannot plant a
	// hook, set core.hooksPath or move a branch. Which directory is the tree
	// (the repository root, say) is the caller's choice.
	Tree string `json:"tree,omitempty"`
	// Mounts are extra binds, read-only unless RW.
	Mounts []Mount `json:"mounts,omitempty"`
	// Overlays are read-only lowers with a per-box upper.
	Overlays []Overlay `json:"overlays,omitempty"`
	// Hide is extra directories replaced by an empty tmpfs, on top of the
	// kind's own (for bwrap: /home, /run, /tmp, /mnt, /media, /srv, /var/tmp
	// and $HOME).
	Hide []string `json:"hide,omitempty"`
	// Network defaults to NetEgress.
	Network Network `json:"network,omitempty"`
	// HostPorts are host loopback TCP ports the box reaches at 127.0.0.1
	// (aw4's test Postgres on 5433). Only with NetEgress.
	HostPorts []int  `json:"host_ports,omitempty"`
	Limits    Limits `json:"limits,omitempty"`
	// CgroupParent is a delegated cgroup v2 directory the box's own cgroup is
	// made IN (a child, so the parent's memory.peak still counts the box: aw4
	// passes its session's cgroup). The box's processes start in the child
	// (clone3 CLONE_INTO_CGROUP: nothing runs outside it, even briefly).
	// Empty: the host's configured parent, else none, and then Limits that
	// are set fail Create. A host agent refuses a parent outside its own.
	CgroupParent string `json:"cgroup_parent,omitempty"`
	// Env is the box's base environment, KEY=VALUE: every Exec starts from it
	// and adds its own. Nothing of the agent's own environment is inherited.
	// Never put a secret here: it lives as long as the box (ExecSpec.Secrets).
	Env []string `json:"env,omitempty"`
	// Orphan is how long the box outlives the link that created it, should
	// that link drop and no one reattach (Host.Open). 0 means the host's
	// default; negative means until Host.Destroy (a dund session box that
	// sits idle for days: the engine owns that lifetime). The host agent owns
	// the timed cleanup, not the engine.
	Orphan time.Duration `json:"orphan,omitempty"`
	// Labels are the engine's own, round-tripped verbatim (session, run id).
	// They are the RECOVERY KEY: an engine that lost a box's id (a crash
	// between Create and its own write) finds it again with Host.List and
	// its labels.
	Labels map[string]string `json:"labels,omitempty"`
}

// Redacted is s without its Env (which a box keeps for its life, and a
// listing must not show).
func (s Spec) Redacted() Spec {
	s.Env = nil
	return s
}

// BoxInfo is what a host says about one of its boxes. Spec is the box's
// Spec.Redacted(): what an engine shows, and recreates the box from after a
// host reboot (which loses every box).
type BoxInfo struct {
	ID      string    `json:"id"`
	Spec    Spec      `json:"spec"`
	Created time.Time `json:"created"`
	// Attached is false while the box is orphaned and its timer runs.
	Attached bool  `json:"attached"`
	Usage    Usage `json:"usage"`
}

// Usage is what a box (or one run in it) used.
type Usage struct {
	WallMS int64 `json:"wall_ms,omitempty"`
	// CPUMS is user + system.
	CPUMS int64 `json:"cpu_ms,omitempty"`
	// MemoryPeak is the cgroup's memory.peak (it includes page cache), or
	// for a single exec without a cgroup of its own, the max RSS of the
	// process tree. 0 is unknown.
	MemoryPeak    int64 `json:"memory_peak,omitempty"`
	MemoryCurrent int64 `json:"memory_current,omitempty"`
	// MemoryAnon and MemoryFile are memory.stat's anon and file at the
	// sample: memory.peak counts page cache, which inflates a p90 read as
	// the run's own need.
	MemoryAnon int64 `json:"memory_anon,omitempty"`
	MemoryFile int64 `json:"memory_file,omitempty"`
}

// Capacity is what a host offers: placement reads it; this package does not
// place.
type Capacity struct {
	Arch     string `json:"arch"`
	OS       string `json:"os"`
	Cores    int    `json:"cores"`
	MemTotal int64  `json:"mem_total"`
	// Kinds are the kinds a driver reports it can start here, each with the
	// reason when it cannot. "Proven by a passed run" is the engine's record.
	Kinds []KindStatus `json:"kinds"`
	// Held is the boxes live now and what they hold.
	Held []BoxInfo `json:"held,omitempty"`
}

// KindStatus says whether a kind can start on a host.
type KindStatus struct {
	Kind      Kind   `json:"kind"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// Health is a host's load sample.
type Health struct {
	Load1    float64 `json:"load1"`
	MemAvail int64   `json:"mem_avail"`
	// PSI some avg10 for memory and cpu, -1 when the kernel has none.
	MemPressure float64 `json:"mem_pressure"`
	CPUPressure float64 `json:"cpu_pressure"`
	Boxes       int     `json:"boxes"`
}

// Host is one machine's isolations. A host agent serves it; a Client speaks
// it over the wire; a Local (in-process) host implements it directly.
type Host interface {
	Capacity(ctx context.Context) (Capacity, error)
	Health(ctx context.Context) (Health, error)
	// Create starts a box. It fails closed: a kind that cannot run, a mount
	// that is missing, a limit that cannot be applied is an error and
	// nothing runs.
	Create(ctx context.Context, spec Spec) (Box, error)
	List(ctx context.Context) ([]BoxInfo, error)
	// Open reattaches to a live box (after an engine restart, or from another
	// link), stopping its orphan timer.
	Open(ctx context.Context, id string) (Box, error)
	// Destroy kills everything in the box and removes it. Destroying a box
	// that is gone is not an error.
	Destroy(ctx context.Context, id string) error
	// MCP starts a network-local MCP server the host's owner configured
	// under name (a VPN-only service, a LAN database), run under the host
	// agent's own policy with no box, and returns its stdio. Box.MCP is the
	// separate list of servers that need a box's tree. Either may be empty.
	MCP(ctx context.Context, name string) (io.ReadWriteCloser, error)
	Close() error
}

// Box is one isolation. Paths are the box's own (for bwrap, the same as the
// host's for Tree and mounts).
type Box interface {
	ID() string
	Info(ctx context.Context) (BoxInfo, error)

	// Exec starts argv in the box. The returned Process streams to the
	// spec's writers; Wait gives the exit.
	Exec(ctx context.Context, spec ExecSpec) (Process, error)
	// Job reattaches to a background job by id, replaying its kept output
	// from byte offset from (clamped to JobInfo.RingStart: the caller sees
	// what was dropped as RingStart-from). Jobs lists them.
	Job(ctx context.Context, id string, from int64) (Process, error)
	Jobs(ctx context.Context) ([]JobInfo, error)
	// Events calls fn for each job that ends, until ctx is done, so an
	// engine wakes a session without polling Jobs.
	Events(ctx context.Context, fn func(Event)) error

	FS

	// PushTree unpacks a tar stream at dir (created when missing) and
	// records a manifest; Changes reports what differs from it since.
	PushTree(ctx context.Context, dir string, tar io.Reader) error
	// Changes writes a tar of the regular files and links under dir that
	// were added or changed since the last PushTree to dir (all of them when
	// there was none), and returns the paths deleted since.
	Changes(ctx context.Context, dir string, tar io.Writer) (deleted []string, err error)

	// Dial connects to a TCP address inside the box (box to host: a dev
	// server shows in the desk's preview).
	Dial(ctx context.Context, addr string) (net.Conn, error)
	// Expose listens at addr inside the box and calls dial for every
	// connection (host to box). Close the returned io.Closer to stop.
	Expose(ctx context.Context, addr string, dial func(context.Context) (net.Conn, error)) (io.Closer, error)

	// MCP starts the MCP server the host's owner configured under name and
	// returns its stdio. Only configured servers run: the caller names one,
	// it does not supply a command.
	MCP(ctx context.Context, name string) (io.ReadWriteCloser, error)

	SetLimits(ctx context.Context, l Limits) error
	Usage(ctx context.Context) (Usage, error)

	// Close drops this handle; the box keeps running (subject to its orphan
	// timer). Host.Destroy ends it.
	Close() error
}

// FS is a box's file operations. Paths are absolute inside the box.
type FS interface {
	// ReadFile reads up to limit bytes from off (limit <= 0: to the end,
	// capped by the protocol's MaxRead).
	ReadFile(ctx context.Context, path string, off, limit int64) ([]byte, error)
	// WriteFile creates or truncates path with data, its parent created.
	WriteFile(ctx context.Context, path string, data []byte, perm fs.FileMode) error
	Stat(ctx context.Context, path string) (FileInfo, error)
	ReadDir(ctx context.Context, path string) ([]FileInfo, error)
	// Remove removes path; recursive for a directory with entries. A path
	// that is gone is not an error.
	Remove(ctx context.Context, path string, recursive bool) error
}

// Event is something that happened in a box.
type Event struct {
	Kind string   `json:"kind"` // "job.end"
	Job  *JobInfo `json:"job,omitempty"`
}

// PortLister is optional: a Box that implements it lists the TCP ports
// listening in its network namespace, so the desk's preview finds a dev
// server the model did not name.
type PortLister interface {
	Listeners(ctx context.Context) ([]int, error)
}

// Watcher is optional (dun's editor wants it, aw4 does not): a Box that
// implements it reports changes under a path until ctx is done.
type Watcher interface {
	Watch(ctx context.Context, path string, fn func(FileEvent)) error
}

// FileInfo is a file's stat. Name is the base name; Link the target of a
// symlink.
type FileInfo struct {
	Name    string      `json:"name"`
	Size    int64       `json:"size"`
	Mode    fs.FileMode `json:"mode"`
	ModTime time.Time   `json:"mtime"`
	Link    string      `json:"link,omitempty"`
}

// FileEvent is one change a Watcher saw.
type FileEvent struct {
	Path string `json:"path"`
	Op   string `json:"op"` // create, write, remove, rename
}

// Errors. They survive the wire: a Client returns the same sentinel (via
// errors.Is) a local implementation would.
var (
	// ErrNotFound: no such box, job, file or MCP server.
	ErrNotFound = errors.New("isolation: not found")
	// ErrNotImplemented: the kind or the agent does not offer the operation.
	ErrNotImplemented = errors.New("isolation: not implemented")
	// ErrClosed: the link or the box is gone.
	ErrClosed = errors.New("isolation: closed")
	// ErrDenied: the policy refuses it (a path outside the box, an MCP
	// server nobody configured).
	ErrDenied = errors.New("isolation: denied")
)

// UnavailableError is Create's error when a kind cannot run here: an
// environment gap (bwrap missing, no /dev/net/tun, no delegated cgroup for
// the limits asked), not the command's failure. Nothing ran.
type UnavailableError struct {
	Kind   Kind
	Reason string
}

func (e *UnavailableError) Error() string {
	return fmt.Sprintf("isolation: kind %s cannot run here: %s", e.Kind, e.Reason)
}

// ErrCgroupUnused is release's error when a started command never ran in
// the box's cgroup: its SysProcAttr was replaced and the limits did not
// apply.
var ErrCgroupUnused = errors.New("isolation: the box's cgroup never held a process (was cmd.SysProcAttr replaced? its CgroupFD must be kept)")
