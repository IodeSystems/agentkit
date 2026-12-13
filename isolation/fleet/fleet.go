package fleet

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// Config is a fleet Manager's.
type Config struct {
	// Listen is where members dial in.
	Listen net.Listener
	// Key is the manager's static key (members pin it).
	Key securelink.Keypair
	// Pools are the person's recorded act of trust (aw4 5a): a member of a
	// pool not listed here is refused.
	Pools      []Pool
	Authorizer isolation.Authorizer
	Decisions  *isolation.Decisions
	// Secrets resolves SecretRefs with At "manager" (the default); the
	// values go to the member over its link, never to the client.
	Secrets isolation.SecretResolver
	// Place picks a member for spec; nil = first fit, then lowest cost.
	// A targeted Spec (Spec.Target) bypasses it.
	Place func(ctx context.Context, spec isolation.Spec, ms []MemberInfo) (string, error)
	// ScaleUp is asked before the manager raises a pool's desired count
	// for a waiting Acquire: the caller's veto (aw4's budgets). nil =
	// allowed up to the recorded Max. Max itself is never raised.
	ScaleUp func(ctx context.Context, pool string, n int) bool
	// Store is REQUIRED: machine history and taints survive restarts and
	// daemon handovers.
	Store  Store
	Events func(Event)
}

// Store is the host's persistence, in agent.Store's pattern: the library
// calls it, the host implements it.
type Store interface {
	LoadMachines(ctx context.Context) ([]MachineRecord, error)
	// SaveMachine is called after every placement, release, taint and
	// clear.
	SaveMachine(ctx context.Context, m MachineRecord) error
}

// MachineRecord is one machine, keyed on its PROVIDER INSTANCE id (i-0abc,
// a static pairing's name), not per boot.
type MachineRecord struct {
	Instance, Pool string
	History        isolation.MachineHistory
	Tainted        []string // box ids whose cleanup failed
}

// Pool is a recorded group of like machines.
type Pool struct {
	Name string
	// Provider makes and ends machines; Static(recreate) for machines that
	// only dial in.
	Provider Provider
	// Attestor is REQUIRED: it proves a dialing member belongs here.
	Attestor Attestor
	Slots    int // per member
	// Min and Max are a person's; the scaler never raises Max (aw4 5d).
	Min, Max int
	Idle     time.Duration // scale down after
	MaxUses  int           // recycle after N boxes (0 = no limit)
	MaxAge   time.Duration
	// Ephemeral forces After destroy: one job per machine.
	Ephemeral bool
	// Declared is the only declarations a member of this pool may present
	// (isolation.MemberHello.Declared).
	Declared []isolation.Declaration
}

// Provider makes and ends a pool's machines.
type Provider interface {
	// SetDesired sets the pool's desired machine count (an ASG's desired
	// capacity). Static: an error unless n is the current count.
	SetDesired(ctx context.Context, n int) error
	Terminate(ctx context.Context, instance string) error
	Instances(ctx context.Context) ([]Instance, error)
	Info() ProviderInfo
}

// Instance is one machine as its provider lists it.
type Instance struct {
	ID, State string
	Launched  time.Time
}

// ProviderInfo is a provider's price and shape, for placement.
type ProviderInfo struct {
	CostPerHour float64
	Currency    string
	ColdStart   time.Duration
	Arch        string
}

// Attestor proves that a member on static key key belongs to this pool.
type Attestor interface {
	Verify(ctx context.Context, key []byte, hello isolation.MemberHello) (Attested, error)
}

// Attested is what an Attestor vouches for.
type Attested struct {
	Machine string
	// Guarantees maps each attested guarantee to its basis ("AWS Nitro,
	// i-0abc").
	Guarantees map[isolation.Guarantee]string
}

// Static is a provider for machines that only dial in: never launched or
// destroyed (dun). recreate, when non-nil (a compose container restart),
// satisfies an After destroy placement; without it a Static member refuses
// one. Not built yet: every call is ErrNotImplemented.
func Static(recreate func(ctx context.Context, member string) error) Provider {
	return unbuiltProvider{}
}

// Paired is an Attestor over a LIVE lookup of person-approved pairings
// (dun): a new pairing enrolls without a manager restart. Not built yet:
// Verify refuses every member.
func Paired(lookup func(key []byte) (machine string, ok bool)) Attestor {
	return unbuiltAttestor{}
}

// New starts a Manager. Not built yet (design §10b): ErrNotImplemented.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	return nil, errUnbuilt("New")
}

// Manager is a fleet as an isolation.Host.
type Manager struct {
	unbuiltHost
}

// Members is every enrolled member.
func (m *Manager) Members(ctx context.Context) ([]MemberInfo, error) {
	return nil, errUnbuilt("Members")
}

// Pools is every recorded pool's state.
func (m *Manager) Pools(ctx context.Context) ([]PoolInfo, error) { return nil, errUnbuilt("Pools") }

// Drain stops member taking boxes; the ones it has run on until released.
func (m *Manager) Drain(ctx context.Context, member string) error { return errUnbuilt("Drain") }

// Clear is a person's act: member's taint is cleared.
func (m *Manager) Clear(ctx context.Context, member string) error { return errUnbuilt("Clear") }

// MemberInfo is one member as placement and a scheduler see it.
type MemberInfo struct {
	// State is ready, busy, draining or tainted.
	ID, Pool, Arch, State string
	Slots, Free           int
	// Provided is the member's guarantees WITH provenance.
	Provided    isolation.Provided
	History     isolation.MachineHistory
	ColdStart   time.Duration
	CostPerHour float64
}

// PoolInfo is one pool's state.
type PoolInfo struct {
	Name string
	// Free is free slots across ready members.
	Min, Max, Desired, Up, Free int
	Arch                        string
	ColdStart                   time.Duration
	// Provided is what a member of this pool delivers, WITH provenance.
	Provided    isolation.Provided
	CostPerHour float64
}

// Event is a fleet event: member.enroll, member.refuse, member.drain,
// member.taint, member.preempt, member.terminate, pool.scale, box.place.
type Event struct {
	Kind, Pool, Member, Box, Reason string
	Desired                         int
	Time                            time.Time
}

func errUnbuilt(what string) error {
	return fmt.Errorf("fleet: %s: %w (design §10b)", what, isolation.ErrNotImplemented)
}

type unbuiltProvider struct{}

func (unbuiltProvider) SetDesired(context.Context, int) error { return errUnbuilt("Static.SetDesired") }
func (unbuiltProvider) Terminate(context.Context, string) error {
	return errUnbuilt("Static.Terminate")
}
func (unbuiltProvider) Instances(context.Context) ([]Instance, error) {
	return nil, errUnbuilt("Static.Instances")
}
func (unbuiltProvider) Info() ProviderInfo { return ProviderInfo{} }

type unbuiltAttestor struct{}

func (unbuiltAttestor) Verify(context.Context, []byte, isolation.MemberHello) (Attested, error) {
	return Attested{}, errUnbuilt("Paired.Verify")
}

// unbuiltHost is the Manager's Host until it is built: every call fails.
type unbuiltHost struct{}

func (unbuiltHost) Capacity(context.Context) (isolation.Capacity, error) {
	return isolation.Capacity{}, errUnbuilt("Capacity")
}
func (unbuiltHost) Health(context.Context) (isolation.Health, error) {
	return isolation.Health{}, errUnbuilt("Health")
}
func (unbuiltHost) Resolve(context.Context, isolation.Spec) (isolation.Resolution, error) {
	return isolation.Resolution{}, errUnbuilt("Resolve")
}
func (unbuiltHost) Acquire(context.Context, isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	return nil, isolation.Resolution{}, errUnbuilt("Acquire")
}
func (unbuiltHost) List(context.Context, isolation.ListOptions) ([]isolation.BoxInfo, error) {
	return nil, errUnbuilt("List")
}
func (unbuiltHost) Open(context.Context, string) (isolation.Box, error) {
	return nil, errUnbuilt("Open")
}
func (unbuiltHost) Release(context.Context, string, isolation.ReleaseOptions) (isolation.CleanupReport, error) {
	return isolation.CleanupReport{}, errUnbuilt("Release")
}
func (unbuiltHost) Root(context.Context) (isolation.Box, error) { return nil, errUnbuilt("Root") }
func (unbuiltHost) MCP(context.Context, string) (isolation.MCPConn, error) {
	return isolation.MCPConn{}, errUnbuilt("MCP")
}
func (unbuiltHost) MCPList(context.Context) ([]isolation.MCPEntry, error) {
	return nil, errUnbuilt("MCPList")
}
func (unbuiltHost) Endpoints(context.Context) ([]isolation.EndpointInfo, error) {
	return nil, errUnbuilt("Endpoints")
}
func (unbuiltHost) Close() error { return nil }

var _ isolation.Host = (*Manager)(nil)
