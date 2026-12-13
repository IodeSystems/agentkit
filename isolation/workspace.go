package isolation

// Resource isolation: workspaces and leases (isolation model §4). When
// several agents share one box (host or confined), the collisions are the
// same every time: two agents in one checkout, two dev servers on :3000, two
// test runs migrating one database, two installs writing one cache. A
// Workspace is one agent's slice of a box: a name, an owner, its own tmp,
// and LEASES on resources, whose providers turn a request into config
// (env, paths, files) injected into the workspace's exec.
//
// Providers are pluggable and are ordinary code: aw4's leases live in its
// event log, so its provider calls out to its own authority; the library's
// FIFO lock queue (isolation/resources) is a default, never mandatory.
//
// Starting a workspace acquires every lease or none: on a failure the ones
// granted are released, in reverse. Ending it (Close, its owner ending, or
// its orphan timer) releases in reverse.

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"strings"
	"time"
)

// LeaseMode is how a lease holds its resource.
type LeaseMode string

const (
	// Exclusive: one holder; others wait in a FIFO up to Lease.Wait, then
	// ErrBusy. The holder is visible (LeaseInfo.Holder).
	Exclusive LeaseMode = "exclusive"
	// Shared: many holders (a read-only view, a counting semaphore).
	Shared LeaseMode = "shared"
	// Fork: the holder gets its own copy (git worktree add; CREATE
	// DATABASE … TEMPLATE …), dropped on release.
	Fork LeaseMode = "fork"
)

// Lease is a request for one resource.
type Lease struct {
	// Name is how the workspace refers to it ("web", "db"): the key for
	// Workspace.Port and the default env prefix.
	Name string `json:"name"`
	// Provider names the LeaseProvider ("worktree", "ports", "lock", or a
	// host's own).
	Provider string    `json:"provider"`
	Mode     LeaseMode `json:"mode"`
	// Params are the provider's own (a ref, a port count, fork_of and
	// source: live or snapshot, which is the provider's to define).
	Params json.RawMessage `json:"params,omitempty"`
	// Wait bounds an exclusive wait; 0 is the provider's default.
	Wait time.Duration `json:"wait,omitempty"`
}

// Grant is what a provider gave a lease.
type Grant struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Provider string    `json:"provider"`
	Mode     LeaseMode `json:"mode"`
	// Env is KEY=VALUE config for the workspace's exec (PORT, DATABASE_URL).
	Env []string `json:"env,omitempty"`
	// Secrets are config that is never listed (a DSN's password).
	Secrets []string `json:"-"`
	// Ports are named ports the lease holds ("web": 3000).
	Ports map[string]int `json:"ports,omitempty"`
	// Mounts are paths the lease adds to the workspace (a forked worktree).
	Mounts []Mount `json:"mounts,omitempty"`
	// Files are rendered into the workspace (.env.local, a compose
	// override, a pg_service.conf entry), removed on release.
	Files []RenderedFile `json:"files,omitempty"`
	// Release gives the resource back. Idempotent.
	Release func(ctx context.Context) error `json:"-"`
}

// RenderedFile is a file a grant writes into the workspace.
type RenderedFile struct {
	Path    string      `json:"path"`
	Content []byte      `json:"content"`
	Perm    fs.FileMode `json:"perm"`
}

// LeaseInfo is a held lease as a listing shows it: config with secrets
// redacted (only env keys whose values the provider marked secret are
// dropped; Grant.Secrets never appear).
type LeaseInfo struct {
	Name      string         `json:"name"`
	Provider  string         `json:"provider"`
	Mode      LeaseMode      `json:"mode"`
	Holder    string         `json:"holder"` // the workspace's owner
	Workspace string         `json:"workspace"`
	Acquired  time.Time      `json:"acquired"`
	Env       []string       `json:"env,omitempty"`
	Ports     map[string]int `json:"ports,omitempty"`
	Paths     []string       `json:"paths,omitempty"`
}

// LeaseRequest is what a provider is asked to grant.
type LeaseRequest struct {
	Lease
	Box       string
	Workspace string
	Owner     string
}

// LeaseProvider turns lease requests into grants. (It was ResourceProvider;
// that name is now the box resource's, resource.go.)
type LeaseProvider interface {
	Name() string
	Acquire(ctx context.Context, req LeaseRequest) (*Grant, error)
}

// HolderLister is optional: a provider that can say who holds what (the
// desk's "db app: migrating, held by session B").
type HolderLister interface {
	Holders(ctx context.Context) ([]LeaseInfo, error)
}

// WorkspaceSpec is one workspace.
type WorkspaceSpec struct {
	Name string `json:"name"`
	// Owner is the session or run it belongs to; it ends with it.
	Owner  string  `json:"owner"`
	Leases []Lease `json:"leases,omitempty"`
	// Dir is the workspace's working directory; empty is a forked worktree
	// lease's path when there is one, else the box's Tree.
	Dir string `json:"dir,omitempty"`
	// Env is on top of the box's, under the leases' config.
	Env []string `json:"env,omitempty"`
	// Uses is endpoints this workspace consumes (as Spec.Uses).
	Uses []Use `json:"uses,omitempty"`
	// MCP is the workspace's own servers (the project's, once trusted).
	MCP []MCPServer `json:"mcp,omitempty"`
	// Orphan as Spec.Orphan, for the workspace's owner link.
	Orphan time.Duration `json:"orphan,omitempty"`
	// Parent is a seam, not a decision (open with Carl: can a plan's
	// sub-agents share their parent's workspace?). Any non-empty value is
	// ErrNotImplemented today.
	Parent string            `json:"parent,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	// Medium is where the workspace's tmp and default Dir live
	// (medium.go): "" is the box's scratch (on disk unless the box itself
	// chose Spec.ScratchMedium memory); MediumDisk refuses a box with no
	// disk scratch; MediumMemory is the box's memory dir (BoxMemory: its
	// memory /tmp, else its sized /run tmpfs), checked by the box agent to
	// be a tmpfs no bigger than the host said. An explicit Dir is the
	// tree's, on the tree's medium: Medium memory with a Dir is refused.
	Medium Medium `json:"medium,omitempty"`
}

// WorkspaceInfo is a workspace as a listing shows it.
type WorkspaceInfo struct {
	Name    string            `json:"name"`
	Owner   string            `json:"owner"`
	Dir     string            `json:"dir"`
	Created time.Time         `json:"created"`
	Leases  []LeaseInfo       `json:"leases,omitempty"`
	Jobs    int               `json:"jobs"`
	Labels  map[string]string `json:"labels,omitempty"`
	Usage   Usage             `json:"usage"`
}

// Workspace is one agent's slice of a box: a Scope whose exec env carries
// its leases' config.
type Workspace interface {
	Name() string
	Info(ctx context.Context) (WorkspaceInfo, error)
	Scope
	Leases(ctx context.Context) ([]LeaseInfo, error)
	// Port is the box-side address of a leased port by name ("web"), for
	// Dial: forwarding by name, not by number.
	Port(ctx context.Context, name string) (string, error)
	// PushTree and Changes are Box's, inside the workspace (dir "" = its
	// Dir): a pushed tree comes back through ReleaseOptions.Apply, its
	// TreeRef naming the workspace.
	PushTree(ctx context.Context, dir string, tar io.Reader) error
	Changes(ctx context.Context, dir string, tar io.Writer) ([]string, error)
	// Close ends the workspace: its jobs killed, its leases released in
	// reverse, its tmp removed.
	Close(ctx context.Context) error
}

// RedactEnv keeps each KEY= and drops values whose key looks secret
// (PASSWORD, SECRET, TOKEN, KEY, a URL with userinfo): for LeaseInfo.Env.
func RedactEnv(env []string) []string {
	out := make([]string, len(env))
	for i, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		u := strings.ToUpper(k)
		switch {
		case strings.Contains(u, "PASSWORD"), strings.Contains(u, "SECRET"),
			strings.Contains(u, "TOKEN"), strings.HasSuffix(u, "KEY"):
			v = "<redacted>"
		default:
			if at := strings.Index(v, "@"); at > 0 {
				if s := strings.Index(v, "://"); s >= 0 && s < at {
					v = v[:s+3] + "<redacted>" + v[at:]
				}
			}
		}
		out[i] = k + "=" + v
	}
	return out
}
