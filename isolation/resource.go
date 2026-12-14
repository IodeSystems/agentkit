package isolation

// Box resources (design §4b, Carl): a box-scoped service (a database, a
// cache, a queue) is a PROVIDER with lifecycle verbs, not a kind the
// library knows. The library ships the mechanism only: this interface, the
// manifest provider (manifest.go: each verb a command), the conformance
// suite (isolation/resourcetest, with its Hostile pass), keys the library
// derives (ResourceKey), secrets delivered like ExecSpec.Secrets and masked,
// name-first registration (HostPolicy.Resources), runtime acquire and
// release (resourcehost.go), the facts file (resourceagent.go), usage with
// provenance, the persisted handle and the reaper (resourcestate.go).
// Postgres is an examples catalog (design §4c), not a provider here.
//
// Not to be confused with a LEASE (workspace.go's LeaseProvider): a lease
// is per workspace and may share one resource across workspaces; a
// Resource is per box and goes with it.
//
// Trust is by WHERE the provider runs. One that runs inside the box (a
// Manifest with Where "box") is box code, contained like Main: any Spec may
// define it, and its params are free. One that runs on the host (against a
// shared service) is the host owner's, registered in HostPolicy.Resources:
// a Spec may only NAME it, every use is gated as OpHostResource (the owner
// or the box's holder; Sideways otherwise, so denied without an
// Authorizer), and it never takes an object's identity from the Spec:
// everything it makes is named from ResourceRequest.Key, the caller's
// params are only the registration's AllowParams, and they are hostile
// input all the same.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ResourceProvider is one kind of box resource's lifecycle.
type ResourceProvider interface {
	Name() string
	// Acquire is idempotent per (box, name): a second call returns the
	// same facts. The host persists the handle (<StateDir>/resources/)
	// BEFORE the facts are returned, so the reaper can Destroy after a
	// crash. A provider with no free slot answers *AtCapacityError: the
	// library queues the request (FIFO per registration).
	Acquire(ctx context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error)
	// Check is whether the resource is ready, and why not.
	Check(ctx context.Context, h ResourceHandle) (ready bool, reason string, err error)
	// Clean returns it to its known state, between uses.
	Clean(ctx context.Context, h ResourceHandle) error
	Release(ctx context.Context, h ResourceHandle) error
	// Destroy is forced and idempotent: safe on a half-made or
	// already-gone resource.
	Destroy(ctx context.Context, h ResourceHandle) error
	// Usage is cheap and idempotent; it must not fail on a half-made
	// resource (report NotMeasured: a Metric with no Prov).
	Usage(ctx context.Context, h ResourceHandle) (ResourceUsage, error)
}

// CapacityReporter is an optional ResourceProvider method (and the
// manifest's optional `capacity` verb): how many slots are free and in
// use, for ResourceInventory. A provider without it is reported -1, -1.
type CapacityReporter interface {
	Capacity(ctx context.Context) (free, inUse int, err error)
}

// ErrAtCapacity is a provider with no free slot: an *AtCapacityError.
var ErrAtCapacity = errors.New("isolation: resource at capacity")

// AtCapacityError is a provider's (or the library's queue's) answer when
// no slot is free. RetryAfter is the provider's hint (0: none); Position is
// the place the request has (or would have) in the registration's queue,
// 1 = next.
type AtCapacityError struct {
	Name       string        `json:"name"`
	RetryAfter time.Duration `json:"retry_after,omitempty"`
	Position   int           `json:"position,omitempty"`
	// Reason, when set, is the whole of what to tell a person, shown as
	// is (a disk floor: "the disk holding <path> has 3% free (floor 5%);
	// free space or set Disk.MinFreePct"). Name is then "disk:<path>".
	Reason string `json:"reason,omitempty"`
}

func (e *AtCapacityError) Error() string {
	msg := "isolation: resource " + e.Name + " is at capacity"
	if e.Reason != "" {
		msg = "isolation: " + e.Reason
	}
	if e.Position > 0 {
		msg += fmt.Sprintf(" (position %d in its queue)", e.Position)
	}
	if e.RetryAfter > 0 {
		msg += fmt.Sprintf(", retry after %s", e.RetryAfter)
	}
	return msg
}

func (e *AtCapacityError) Is(t error) bool { return t == ErrAtCapacity }

// ResourceRequest is what a provider is asked to acquire.
type ResourceRequest struct {
	Box, Name string
	// Key is derived by the LIBRARY (ResourceKey): a stable hash of
	// (owner, box, name). A host-side provider names every object it
	// creates from Key, never from Params (dun): a Spec can then never
	// point a provider at someone else's object.
	Key    string
	Owner  string            // the box's owner (for keying on a shared service)
	Labels map[string]string // the box's labels (project, class)
	// Config is the registration's (the owner's); nil for a box-run
	// manifest.
	Config map[string]any
	// Params are the caller's, already checked against AllowParams.
	Params map[string]string
	// DataDir is the resource's own directory, made by the library on
	// Medium before Acquire and removed after Release or Destroy, for a
	// provider that asks for one (ResourceDataProvider, Manifest.DataDir);
	// "" otherwise. A box manifest's is a path in the box.
	DataDir string
	Medium  Medium
}

// ResourceData is a provider's data directory declaration (medium.go).
type ResourceData struct {
	// Medium is the provider's default; "" is disk. The caller's
	// Resource.Medium (ResourceAcquireOptions.Medium) overrides it.
	Medium Medium
	// DiskOnly refuses a caller's memory (a durable store).
	DiskOnly bool
}

// ResourceDataProvider is an optional ResourceProvider method: the
// provider wants a data directory, made by the library on a medium
// (ResourceRequest.DataDir). ok false: none.
type ResourceDataProvider interface {
	DataDir() (d ResourceData, ok bool)
}

// ResourcePreHandler is an optional ResourceProvider method: the handle
// Destroy is given for req when Acquire never returned one (killed
// midway, or failed after making part of it). A provider whose objects are
// all named from req.Key can always name it. The host persists it BEFORE
// Acquire runs, so the reaper finds a half-made resource too; without it,
// the handle is persisted once Acquire returns. The manifest provider has
// it (its handle is the request plus the script's own, empty here).
type ResourcePreHandler interface {
	PreHandle(req ResourceRequest) ResourceHandle
}

// ResourceKeyLen is a Key's length: 20 lowercase hex, so a prefixed name
// ("box_" + key) fits Postgres's 63-byte identifiers with room to spare.
const ResourceKeyLen = 20

// ResourceKey is the library's Key for (owner, box, name): sha256 over the
// three, each length-prefixed (no separator can be forged by a name that
// holds it), as 20 lowercase hex.
//
// box is the box's HOST-UNIQUE identity, not its bare id: a LocalHost's
// box ids restart at box-1, so it passes "<instance>/<box id>" (the host
// instance is random per run). Two runs side by side during a handover,
// each with a box-1 named the same by the same owner, then never share an
// object on a shared service.
func ResourceKey(owner, box, name string) string {
	h := sha256.New()
	for _, s := range []string{owner, box, name} {
		fmt.Fprintf(h, "%d:%s", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))[:ResourceKeyLen]
}

// ResourceHandle is the provider's own state, opaque to the library. The
// host writes it from the provider's Acquire output; it is never taken
// from a Spec or a client, so Release, Destroy and Clean act only on what
// the provider made. It must be JSON (it is persisted).
type ResourceHandle json.RawMessage

// MarshalJSON writes the handle as the JSON it is (null when empty).
func (h ResourceHandle) MarshalJSON() ([]byte, error) {
	if len(h) == 0 {
		return []byte("null"), nil
	}
	return json.RawMessage(h).MarshalJSON()
}

// UnmarshalJSON keeps the JSON as it is.
func (h *ResourceHandle) UnmarshalJSON(b []byte) error {
	*h = append((*h)[:0], b...)
	return nil
}

// ResourceFacts is what an acquired resource gives the box.
type ResourceFacts struct {
	Env   map[string]string `json:"env"`   // merged into every exec's env, after the box's
	Addrs []string          `json:"addrs"` // host:port the box uses
	// Secrets (a password, a URL carrying one) are delivered like
	// ExecSpec.Secrets and masked (mask.go): never recorded, listed, or
	// visible through Redacted, and never handed back to a caller
	// (AcquireResource and Resources return facts without them). Env is
	// NOT secret.
	Secrets map[string]string `json:"-"`
	// AppliesTo says which execs see the facts: "new execs" (jobs already
	// running keep their env; they read the facts file).
	AppliesTo string `json:"applies_to"`
	// Provided states the isolation this resource gives, with its
	// provenance.
	Provided ResourceProvided `json:"provided"`
	// Mounts are a PRESTART resource's binds (a host path, a named volume),
	// merged into the box's Spec through the same narrowing as Spec.Mounts.
	// A runtime resource's facts with Mounts are refused (a running box
	// takes no new bind) and the resource destroyed.
	Mounts []Mount `json:"mounts,omitempty"`
	// TTL is the lifetime applied (the asked or default TTL, capped at the
	// registration's MaxTTL): 0 = lives as long as the box. Expires is when,
	// zero with no TTL. Set by the library, not the provider.
	TTL     time.Duration `json:"ttl,omitempty"`
	Expires time.Time     `json:"expires,omitzero"`
}

// AppliesToNewExecs is ResourceFacts.AppliesTo's one value.
const AppliesToNewExecs = "new execs"

// ResourceProvided is the isolation a resource gives.
type ResourceProvided struct {
	// Isolation: "process" (its own server) or "logical" (its own database
	// on a shared one).
	Isolation  string     `json:"isolation"`
	Provenance Provenance `json:"provenance"`
	Basis      string     `json:"basis,omitempty"`
}

// MetricProv is how a metric was obtained. "" is NotMeasured, never a
// silent 0.
type MetricProv string

const (
	MetricMeasured    MetricProv = "measured"
	MetricEstimated   MetricProv = "estimated"
	MetricNotMeasured MetricProv = ""
)

// Metric is one usage number and how it was obtained.
type Metric struct {
	Value int64      `json:"value"`
	Prov  MetricProv `json:"prov,omitempty"`
}

// ResourceUsage is a resource's usage sample. The cumulative counters
// (CPUMS, ReadBytes, WriteBytes) are MONOTONIC: a provider never reports
// less than before.
type ResourceUsage struct {
	CPUMS         Metric `json:"cpu_ms"`
	ReadBytes     Metric `json:"read_bytes"`
	WriteBytes    Metric `json:"write_bytes"`
	MemoryCurrent Metric `json:"memory_current"`
	MemoryPeak    Metric `json:"memory_peak"`
	DiskBytes     Metric `json:"disk_bytes"`
}

// Resource is one of Spec.Resources.
type Resource struct {
	// Name is a registration's name ("aw4-db") when Manifest is nil, else
	// the box's own name for its box-run manifest. It is also the env,
	// usage and facts-file key: letters, digits, and - _ . after the first.
	Name string `json:"name"`
	// Manifest is a BOX-run manifest, defined by the Spec. One with Where
	// "host" is refused: a Spec may name a host provider, never define it.
	Manifest *Manifest `json:"manifest,omitempty"`
	// Params are optional; for a registration, only its AllowParams.
	Params map[string]string `json:"params,omitempty"`
	// Phase is "" (runtime: after the box starts, before Main) or
	// "prestart" (before the box starts: its facts' Mounts are the box's
	// binds). A box-run manifest is runtime only: there is no box yet to
	// run it in.
	Phase string `json:"phase,omitempty"`
	// NoWait: at capacity, fail at once (an *AtCapacityError) instead of
	// queueing.
	NoWait bool `json:"no_wait,omitempty"`
	// TTL 0 = the registration's DefaultTTL; capped at its MaxTTL.
	TTL time.Duration `json:"ttl,omitempty"`
	// Medium overrides the provider's data directory medium
	// (ResourceData): refused when the provider is disk-only or wants no
	// data dir, and memory is refused for a host provider (medium.go).
	Medium Medium `json:"medium,omitempty"`
}

// Resource.Phase values.
const (
	PhaseRuntime  = ""
	PhasePrestart = "prestart"
)

// ResourceRegistration is a named, project-tuned host provider plus ALL its
// config (dun; Carl's `resources acquire aw4-db`): every caller names it,
// and the common case passes no params.
type ResourceRegistration struct {
	Provider ResourceProvider
	// Config is the owner's: template, server, allow-lists, url params.
	// The server's address belongs here, never to a Spec.
	Config map[string]any
	// AllowParams is the only params a caller may set; any other is
	// refused, naming it.
	AllowParams []string
	// DefaultTTL 0 = no expiry: the resource lives exactly as long as its
	// box. MaxTTL 0 = no cap.
	DefaultTTL, MaxTTL time.Duration
	// RequireTTL refuses an acquire with no TTL when DefaultTTL is 0
	// (scarce pools: nothing holds a slot for a box's whole life by
	// omission).
	RequireTTL bool
	// Grace is how long an expired resource whose execs still run lives
	// before it is force-destroyed (OnExpire "taint"); 0 = 5 m.
	Grace time.Duration
	// OnExpire is "taint" (the default: taint the box, destroy after
	// Grace) or "kill" (kill the dependent execs and release at once).
	OnExpire string
}

// OnExpire values.
const (
	OnExpireTaint = "taint"
	OnExpireKill  = "kill"
)

// DefaultResourceGrace is ResourceRegistration.Grace's 0.
const DefaultResourceGrace = 5 * time.Minute

// ResourceReleaseOptions is Box.ReleaseResource's.
type ResourceReleaseOptions struct {
	// Force kills and reaps the execs that got the resource's config, then
	// releases it. Box Release is always Force.
	Force bool `json:"force,omitempty"`
}

// ResourceAcquireOptions is Box.AcquireResource's: what a Spec's Resource
// carries besides its name. TTL and NoWait are arguments, not ctx values:
// a ctx value crosses a link only if every hop re-serializes it, so a
// wrapper that built a fresh ctx (a fleet hop, a host's own decorator)
// would drop them silently: no TTL, a blocking wait, and no error to say
// so. An argument every implementation must take cannot be dropped that
// way.
type ResourceAcquireOptions struct {
	Params map[string]string `json:"params,omitempty"`
	// TTL is the lifetime asked for (capped at the registration's
	// MaxTTL); 0 = the registration's DefaultTTL, else the box's life.
	TTL time.Duration `json:"ttl,omitempty"`
	// NoWait: at capacity, an *AtCapacityError at once instead of a place
	// in the queue.
	NoWait bool `json:"no_wait,omitempty"`
	// Medium is as Resource.Medium.
	Medium Medium `json:"medium,omitempty"`
}

// HeldResource is a resource a box holds, or is waiting for, as
// Box.Resources lists it.
type HeldResource struct {
	Name  string        `json:"name"`
	Ready bool          `json:"ready"`
	Facts ResourceFacts `json:"facts"` // Secrets always empty here
	Usage ResourceUsage `json:"usage"`
	// State is "held" or "pending" (an acquire queued at capacity), so a
	// desk can show "2nd in line, ~3 min".
	State string `json:"state"`
	// Expires is zero for a resource that lives as long as the box.
	Expires time.Time `json:"expires,omitzero"`
	// Position (pending): the place in the registration's queue, 1 = next.
	Position int `json:"position,omitempty"`
	// EstWait (pending): the library's estimate, the provider's RetryAfter
	// else the mean hold time of the registration's last releases.
	EstWait time.Duration `json:"est_wait,omitempty"`
}

// HeldResource.State values.
const (
	ResourceHeld    = "held"
	ResourcePending = "pending"
)

// ResourceInventory is one registration's slots, at a host.
type ResourceInventory struct {
	Name string `json:"name"`
	// Free and InUse are the provider's (CapacityReporter), -1 when it has
	// no capacity verb.
	Free  int `json:"free"`
	InUse int `json:"in_use"`
	// Queued is the library's queue; OldestWait its head's wait so far.
	Queued     int           `json:"queued"`
	OldestWait time.Duration `json:"oldest_wait,omitempty"`
}

// ResourceNotice is a resource event's subject (Event.Resource):
// resource.acquire, resource.release, resource.usage, resource.queued,
// resource.started, resource.dequeued, resource.expiring, resource.expired.
type ResourceNotice struct {
	Name     string            `json:"name"`
	Labels   map[string]string `json:"labels,omitempty"`
	Usage    *ResourceUsage    `json:"usage,omitempty"`
	Position int               `json:"position,omitempty"`
	EstWait  time.Duration     `json:"est_wait,omitempty"`
	// Reason is a dequeue's ("ctx", "granted", "refused") or an expiry's
	// outcome ("released", "killed", "tainted", "destroyed"). An expiry
	// is two resource.expired events: the first (no Reason) when it
	// begins, the second naming the OnExpire action that ran. A prestart
	// resource's: "killed" (its box released at once) or "tainted" (its
	// box tainted and released after Grace).
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at,omitzero"` // resource.expiring: when it expires
	Error  string    `json:"error,omitempty"`
}

// Manifest is the built-in provider's definition (manifest.go): each verb
// is a command, JSON on stdin, JSON on stdout. No shell: argv runs
// directly; a box manifest's argv resolves inside the box.
//
//	argv:   the verb's argv, with the Registration file inserted as argv[1]
//	        (host side, when set)
//	stdin:  {"verb", "box", "name", "key", "owner", "labels", "params", "handle"}
//	stdout: acquire {"handle", "env", "secrets", "addrs", "provided", "mounts"};
//	        check {"ready", "reason"}; usage ResourceUsage;
//	        capacity {"free", "in_use"}; others {}.
//
// A non-zero exit or unparsable stdout is the verb's error (stderr's tail
// in it). Exit 75 (EX_TEMPFAIL) from acquire with {"at_capacity":
// {"retry_after": <seconds>, "position": <n>}} on stdout is at capacity.
type Manifest struct {
	// Where is "box" or "host"; REQUIRED.
	Where string `json:"where"`
	// Verbs maps acquire, check, clean, release, destroy and usage to an
	// argv; all six are REQUIRED. capacity is optional (CapacityReporter).
	Verbs map[string][]string `json:"verbs"`
	// Required is params that must be set; a missing one is an error
	// naming it.
	Required []string `json:"required,omitempty"`
	// Ports is params that are box-loopback ports: refused on a clash with
	// Spec.HostPorts.
	Ports        []string      `json:"ports,omitempty"`
	ReadyTimeout time.Duration `json:"ready_timeout,omitempty"` // 0 = 30 s
	VerbTimeout  time.Duration `json:"verb_timeout,omitempty"`  // per verb run; 0 = 60 s
	// Registration is a HOST manifest's owner registration file (the
	// server, the admin credential, every shared object: design §4c),
	// passed as argv[1] of every verb, so nothing of the kind comes from a
	// request. Absolute. Refused on a box manifest.
	Registration string `json:"registration,omitempty"`
	// Dir is where a host manifest's verbs run, and what a relative
	// argv[0] resolves against (LoadManifest sets it to the manifest's own
	// directory). "" = the host agent's working directory.
	Dir string `json:"dir,omitempty"`
	// Env is extra KEY=VALUE for a host manifest's verbs. They run with
	// only PATH, HOME, TMPDIR, LANG and USER of the host agent's
	// environment plus these: the agent's own (perhaps a credential) never
	// reaches a script by default.
	Env []string `json:"env,omitempty"`
	// DataDir asks the library for a data directory per acquire (verb
	// input data_dir and medium, the same on every verb): on a host, made
	// (0700) before acquire runs; in the box, placed on the medium's
	// tmpfs or disk and made by the verb itself (mkdir -p: box code, in
	// the box). Removed after release and destroy (resourcedata.go).
	DataDir bool `json:"data_dir,omitempty"`
	// DataMedium is the data dir's default medium ("" = disk); a caller's
	// Resource.Medium overrides it unless DataDiskOnly.
	DataMedium Medium `json:"data_medium,omitempty"`
	// DataDiskOnly refuses memory (a durable store): a caller asking for
	// it gets an error naming disk-only.
	DataDiskOnly bool `json:"data_disk_only,omitempty"`
}

// The manifest's verbs.
const (
	VerbAcquire  = "acquire"
	VerbCheck    = "check"
	VerbClean    = "clean"
	VerbRelease  = "release"
	VerbDestroy  = "destroy"
	VerbUsage    = "usage"
	VerbCapacity = "capacity"
)

// ManifestVerbs is the six required verbs.
var ManifestVerbs = []string{VerbAcquire, VerbCheck, VerbClean, VerbRelease, VerbDestroy, VerbUsage}

// Manifest.Where values.
const (
	WhereBox  = "box"
	WhereHost = "host"
)

// DefaultReadyTimeout and DefaultVerbTimeout are a Manifest's zeroes; the
// ready timeout is also any other provider's.
const (
	DefaultReadyTimeout = 30 * time.Second
	DefaultVerbTimeout  = 60 * time.Second
)

// checkManifest is everything about m decidable before it runs.
func checkManifest(m Manifest) error {
	switch m.Where {
	case WhereBox, WhereHost:
	case "":
		return errors.New("isolation: a manifest's Where is required (box or host)")
	default:
		return fmt.Errorf("isolation: a manifest's Where %q is not box or host", m.Where)
	}
	for _, v := range ManifestVerbs {
		if len(m.Verbs[v]) == 0 || m.Verbs[v][0] == "" {
			return fmt.Errorf("isolation: the manifest has no %s verb (all six are required: %s)", v, strings.Join(ManifestVerbs, ", "))
		}
	}
	for v, argv := range m.Verbs {
		if !slices.Contains(ManifestVerbs, v) && v != VerbCapacity {
			return fmt.Errorf("isolation: the manifest's verb %q is not one (%s, capacity)", v, strings.Join(ManifestVerbs, ", "))
		}
		if len(argv) == 0 || argv[0] == "" {
			return fmt.Errorf("isolation: the manifest's %s verb has no command", v)
		}
	}
	if m.ReadyTimeout < 0 || m.VerbTimeout < 0 {
		return errors.New("isolation: a manifest's timeouts are 0 (the default) or positive")
	}
	if m.Where == WhereBox && (m.Registration != "" || m.Dir != "" || len(m.Env) > 0) {
		return errors.New("isolation: a box manifest has no Registration, Dir or Env: those are a host manifest's (box code runs with the box's own)")
	}
	if m.Registration != "" && !strings.HasPrefix(m.Registration, "/") {
		return fmt.Errorf("isolation: the manifest's Registration %q is not an absolute path", m.Registration)
	}
	if err := checkEnv("manifest env", m.Env); err != nil {
		return err
	}
	if err := checkMedium("the manifest's DataMedium", m.DataMedium); err != nil {
		return err
	}
	if !m.DataDir && (m.DataMedium != "" || m.DataDiskOnly) {
		return errors.New("isolation: a manifest's DataMedium and DataDiskOnly need DataDir")
	}
	if m.DataDiskOnly && mediumOf(m.DataMedium) == MediumMemory {
		return errors.New("isolation: a manifest cannot be DataDiskOnly with DataMedium memory")
	}
	return nil
}

// checkResourceParams is a Resource's params against the manifest's
// Required and Ports (box) or the registration's AllowParams (host).
func checkResourceParams(r Resource, reg *ResourceRegistration, m *Manifest, hostPorts []int) error {
	if reg != nil {
		for k := range r.Params {
			if !slices.Contains(reg.AllowParams, k) {
				return fmt.Errorf("isolation: resource %s: param %q is not on the registration's AllowParams (%s): %w",
					r.Name, k, strings.Join(reg.AllowParams, ", "), ErrDenied)
			}
		}
	}
	if m == nil {
		return nil
	}
	for _, k := range m.Required {
		if r.Params[k] == "" {
			return fmt.Errorf("isolation: resource %s: required param %q is not set", r.Name, k)
		}
	}
	for _, k := range m.Ports {
		v, ok := r.Params[k]
		if !ok {
			continue
		}
		var port int
		if _, err := fmt.Sscanf(v, "%d", &port); err != nil || fmt.Sprint(port) != v || port < 1 || port > 65535 {
			return fmt.Errorf("isolation: resource %s: port param %s=%q is not a port", r.Name, k, v)
		}
		if slices.Contains(hostPorts, port) {
			return fmt.Errorf("isolation: resource %s: port param %s=%d clashes with Spec.HostPorts (the box reaches the host's %d at 127.0.0.1)", r.Name, k, port, port)
		}
	}
	return nil
}

// resourceTTL is the TTL a resource gets: asked (else the registration's
// DefaultTTL), capped at MaxTTL; RequireTTL refuses none at all.
func resourceTTL(name string, asked time.Duration, reg *ResourceRegistration) (time.Duration, error) {
	if asked < 0 {
		return 0, fmt.Errorf("isolation: resource %s: a TTL is 0 (the default) or positive", name)
	}
	if reg == nil {
		return asked, nil
	}
	ttl := asked
	if ttl == 0 {
		ttl = reg.DefaultTTL
	}
	if ttl == 0 && reg.RequireTTL {
		return 0, fmt.Errorf("isolation: resource %s: the registration requires a TTL (a scarce pool: nothing holds a slot for a box's life by omission): %w", name, ErrDenied)
	}
	if reg.MaxTTL > 0 && ttl > reg.MaxTTL {
		ttl = reg.MaxTTL
	}
	return ttl, nil
}

// checkRegistrations refuses a HostPolicy.Resources that would not mean
// what it says, at NewLocalHost.
func checkRegistrations(regs map[string]ResourceRegistration, stateDir string) error {
	if len(regs) == 0 {
		return nil
	}
	if stateDir == "" {
		return errors.New("isolation: LocalHostConfig.Policy.Resources needs LocalHostConfig.StateDir: a host-side resource's handle is persisted before its facts are returned, so the reaper can destroy it after a crash")
	}
	for name, r := range regs {
		bad := func(format string, a ...any) error {
			return fmt.Errorf("isolation: LocalHostConfig.Policy.Resources[%s]: %s", name, fmt.Sprintf(format, a...))
		}
		if err := checkName("resource", name); err != nil {
			return bad("%v", err)
		}
		if r.Provider == nil {
			return bad("no Provider")
		}
		for _, p := range r.AllowParams {
			if p == "" {
				return bad("an empty AllowParams entry")
			}
		}
		if r.DefaultTTL < 0 || r.MaxTTL < 0 || r.Grace < 0 {
			return bad("DefaultTTL, MaxTTL and Grace are 0 or positive")
		}
		if r.MaxTTL > 0 && r.DefaultTTL > r.MaxTTL {
			return bad("DefaultTTL %s is over MaxTTL %s", r.DefaultTTL, r.MaxTTL)
		}
		switch r.OnExpire {
		case "", OnExpireTaint, OnExpireKill:
		default:
			return bad("OnExpire %q is not taint or kill", r.OnExpire)
		}
	}
	return nil
}

// checkResources is everything about a Spec's Resources decidable before a
// box starts: names, where each provider runs, params, TTL.
func checkResources(spec Spec, regs map[string]ResourceRegistration) error {
	seen := map[string]bool{}
	for _, r := range spec.Resources {
		if err := checkName("resource", r.Name); err != nil {
			return err
		}
		if seen[r.Name] {
			return fmt.Errorf("isolation: resource %s is named twice", r.Name)
		}
		seen[r.Name] = true
		switch r.Phase {
		case PhaseRuntime, PhasePrestart:
		default:
			return fmt.Errorf("isolation: resource %s: Phase %q is not \"\" or prestart", r.Name, r.Phase)
		}
		if r.Manifest != nil {
			if r.Manifest.Where == WhereHost {
				return fmt.Errorf("isolation: resource %s: a Spec may name a host provider (HostPolicy.Resources), never define one: a manifest with Where host is refused: %w", r.Name, ErrDenied)
			}
			if err := checkManifest(*r.Manifest); err != nil {
				return fmt.Errorf("isolation: resource %s: %w", r.Name, err)
			}
			if r.Phase == PhasePrestart {
				return fmt.Errorf("isolation: resource %s: a box manifest runs in the box, so it cannot be prestart", r.Name)
			}
			if r.TTL < 0 {
				return fmt.Errorf("isolation: resource %s: a TTL is 0 or positive", r.Name)
			}
			if err := checkResourceParams(r, nil, r.Manifest, spec.HostPorts); err != nil {
				return err
			}
			continue
		}
		reg, ok := regs[r.Name]
		if !ok {
			return fmt.Errorf("isolation: resource %s: no such registration on this host (HostPolicy.Resources): %w", r.Name, ErrNotFound)
		}
		if err := checkResourceParams(r, &reg, nil, spec.HostPorts); err != nil {
			return err
		}
		if _, err := resourceTTL(r.Name, r.TTL, &reg); err != nil {
			return err
		}
	}
	return nil
}

// checkFacts refuses facts a box cannot take as they are: env and secret
// names that are not names, values that break a KEY=value line (the facts
// file) or an environment (NUL), the facts file's own variable.
func checkFacts(name string, f ResourceFacts) error {
	for _, kv := range []map[string]string{f.Env, f.Secrets} {
		for k, v := range kv {
			if !envName(k) {
				return fmt.Errorf("isolation: resource %s: %q is not an environment variable name", name, k)
			}
			if k == ResourcesEnv {
				return fmt.Errorf("isolation: resource %s: %s is the library's", name, ResourcesEnv)
			}
			if strings.ContainsAny(v, "\x00\n\r") {
				return fmt.Errorf("isolation: resource %s: %s's value holds a NUL or a line break", name, k)
			}
		}
	}
	for k := range f.Env {
		if _, dup := f.Secrets[k]; dup {
			return fmt.Errorf("isolation: resource %s: %s is both Env and Secrets", name, k)
		}
	}
	return nil
}

func envName(k string) bool {
	if k == "" {
		return false
	}
	for i, c := range k {
		ok := c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// publicFacts is f as a caller sees it: no Secrets, AppliesTo set.
func publicFacts(f ResourceFacts) ResourceFacts {
	f.Secrets = nil
	f.AppliesTo = AppliesToNewExecs
	return f
}
