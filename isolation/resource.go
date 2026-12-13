package isolation

// Box resources (design §4b, Carl): a box-scoped service (a database, a
// cache, a queue) is a PROVIDER with lifecycle verbs, not a kind the
// library knows. The library ships the mechanism only: this interface, the
// manifest provider (each verb a command), the conformance suite
// (isolation/resourcetest, with its Hostile pass), keys the library
// derives, secrets delivered like ExecSpec.Secrets, name-first registration
// (HostPolicy.Resources), runtime acquire and release, and usage with
// provenance. Postgres is an examples catalog, not a provider here.
//
// Not to be confused with a LEASE (workspace.go's LeaseProvider): a lease
// is per workspace and may share one resource across workspaces; a
// Resource is per box and goes with it.
//
// Trust is by WHERE the provider runs. One that runs inside the box (a
// Manifest with Where "box") is box code, contained like Main: any Spec may
// define it. One that runs on the host (against a shared service) is the
// host owner's, registered in HostPolicy.Resources: a Spec may only NAME
// it, every use is gated as OpHostResource, and it never takes an object's
// identity from the Spec (everything it makes is named from
// ResourceRequest.Key; Params are hostile input).
//
// Wave 1 is types only: a Spec with Resources, a HostPolicy with any, and
// every Box resource call are ErrNotImplemented.

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ResourceProvider is one kind of box resource's lifecycle.
type ResourceProvider interface {
	Name() string
	// Acquire is idempotent per (box, name): a second call returns the
	// same facts. The host persists the handle (<state dir>/resources/
	// <box>.json) BEFORE the facts are returned, so the reaper can Destroy
	// after a crash.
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

// ResourceRequest is what a provider is asked to acquire.
type ResourceRequest struct {
	Box, Name string
	// Key is derived by the LIBRARY: a stable hash of (owner, box, name).
	// A host-side provider names every object it creates from Key, never
	// from Params (dun): a Spec can then never point a provider at someone
	// else's object.
	Key    string
	Owner  string            // the box's owner (for keying on a shared service)
	Labels map[string]string // the box's labels (project, class)
	// Config is the registration's (the owner's); nil for a box-run
	// manifest.
	Config map[string]any
	// Params are the caller's, already checked against AllowParams.
	Params map[string]string
}

// ResourceHandle is the provider's own state, opaque to the library. The
// host writes it from the provider's Acquire output; it is never taken
// from a Spec or a client, so Release, Destroy and Clean act only on what
// the provider made.
type ResourceHandle json.RawMessage

// ResourceFacts is what an acquired resource gives the box.
type ResourceFacts struct {
	Env   map[string]string `json:"env"`   // merged into every exec's env, after the box's
	Addrs []string          `json:"addrs"` // host:port the box uses
	// Secrets (a password, a URL carrying one) are delivered like
	// ExecSpec.Secrets and masked (secret.go): never recorded, listed, or
	// visible through Redacted. Env is NOT secret.
	Secrets map[string]string `json:"-"`
	// AppliesTo says which execs see the facts: "new execs" (jobs already
	// running keep their env).
	AppliesTo string `json:"applies_to"`
	// Provided states the isolation this resource gives, with its
	// provenance.
	Provided ResourceProvided `json:"provided"`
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

// ResourceUsage is a resource's usage sample. The cumulative counters are
// MONOTONIC: a provider never reports less than before.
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
	// the box's own name for its box-run manifest. It is also the env and
	// usage key.
	Name string `json:"name"`
	// Manifest is a BOX-run manifest, defined by the Spec. One with Where
	// "host" is refused: a Spec may name a host provider, never define it.
	Manifest *Manifest `json:"manifest,omitempty"`
	// Params are optional; for a registration, only its AllowParams.
	Params map[string]string `json:"params,omitempty"`
}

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
}

// ResourceReleaseOptions is Box.ReleaseResource's.
type ResourceReleaseOptions struct {
	// Force kills and reaps the execs that got the resource's config, then
	// releases it. Box Release is always Force.
	Force bool `json:"force,omitempty"`
}

// HeldResource is a resource a box holds, as Box.Resources lists it.
type HeldResource struct {
	Name  string        `json:"name"`
	Ready bool          `json:"ready"`
	Facts ResourceFacts `json:"facts"` // Secrets always empty here
	Usage ResourceUsage `json:"usage"`
}

// Manifest is the built-in provider's definition: each verb is a command,
// JSON on stdin, JSON on stdout. No shell: argv runs directly; a box
// manifest's argv resolves inside the box.
//
//	stdin:  {"verb", "box", "name", "key", "owner", "labels", "params", "handle"}
//	stdout: acquire {"handle", "env", "secrets", "addrs", "provided"};
//	        check {"ready", "reason"}; usage ResourceUsage; others {}.
//
// A non-zero exit or unparsable stdout is the verb's error (stderr's tail
// in it).
type Manifest struct {
	// Where is "box" or "host"; REQUIRED.
	Where string `json:"where"`
	// Verbs maps acquire, check, clean, release, destroy and usage to an
	// argv; all six are REQUIRED.
	Verbs map[string][]string `json:"verbs"`
	// Required is params that must be set; a missing one is an error
	// naming it.
	Required []string `json:"required,omitempty"`
	// Ports is params that are box-loopback ports: refused on a clash with
	// Spec.HostPorts.
	Ports        []string      `json:"ports,omitempty"`
	ReadyTimeout time.Duration `json:"ready_timeout,omitempty"` // 0 = 30 s
	VerbTimeout  time.Duration `json:"verb_timeout,omitempty"`  // per verb run; 0 = 60 s
}

// NewManifestProvider is m as a host-side ResourceProvider named name. Not
// built yet (design §4b): every verb is ErrNotImplemented.
func NewManifestProvider(name string, m Manifest) ResourceProvider {
	return unbuiltProvider{name: name}
}

type unbuiltProvider struct{ name string }

func (p unbuiltProvider) err(verb string) error {
	return fmt.Errorf("isolation: resource %s: the manifest provider's %s: %w (design §4b)", p.name, verb, ErrNotImplemented)
}
func (p unbuiltProvider) Name() string { return p.name }
func (p unbuiltProvider) Acquire(context.Context, ResourceRequest) (ResourceHandle, ResourceFacts, error) {
	return nil, ResourceFacts{}, p.err("acquire")
}
func (p unbuiltProvider) Check(context.Context, ResourceHandle) (bool, string, error) {
	return false, "", p.err("check")
}
func (p unbuiltProvider) Clean(context.Context, ResourceHandle) error   { return p.err("clean") }
func (p unbuiltProvider) Release(context.Context, ResourceHandle) error { return p.err("release") }
func (p unbuiltProvider) Destroy(context.Context, ResourceHandle) error { return p.err("destroy") }
func (p unbuiltProvider) Usage(context.Context, ResourceHandle) (ResourceUsage, error) {
	return ResourceUsage{}, p.err("usage")
}

// errResources is every Box resource call until §4b is built.
func errResources(op string) error {
	return fmt.Errorf("isolation: box resources (%s): %w (design §4b)", op, ErrNotImplemented)
}
