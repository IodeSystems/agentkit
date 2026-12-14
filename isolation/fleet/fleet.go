package fleet

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// Config is a fleet Manager's.
type Config struct {
	// Listen is where members dial in: the caller's listener (an
	// inherited fd, an SO_REUSEPORT socket a successor binds beside its
	// predecessor's: the library sets no socket option). The Manager
	// accepts on it until Handover or Close, which close it.
	Listen net.Listener
	// Instance names this Manager process to its members ("" = a random
	// one per process). A member scopes boxes by (key, instance): two
	// Managers sharing one key and address (a daemon handover) are two
	// sessions on each member, each seeing only its own boxes. A Manager
	// restarted with the SAME Instance gets its boxes back; a new one does
	// not. The default is random PER PROCESS, so a restarted Manager is a
	// different instance and cannot adopt what it left (Detach, a crash):
	// if adoption is the point, persist the Instance (a state file) and
	// pass the same value again (dun does).
	//
	// Two LIVE processes given one Instance are never last-one-wins: at
	// each member, the second is refused (member.refuse) for as long as
	// the first's session there still answers its ping, and taken
	// (member.replace) only where the first's session is dead. The first
	// keeps its boxes until then.
	Instance string
	// MemberTimeout bounds each member's part of a fan-out read (Members,
	// Taints, Health, List, Capacity, Endpoints, MCPList), asked of every
	// member at once: one that does not answer is left out (Members:
	// Unavailable), not waited on. 0 = 5 s.
	MemberTimeout time.Duration
	// PingInterval is how often each member link is checked, and
	// PingTimeout how long one member.ping waits. Any frame from the member
	// counts as liveness (acks of what the Manager sends too), so a ping is
	// sent only on a link idle for PingInterval, and a link is detached
	// (member.detach; the member dials again) only after 3 pings in a row
	// go unanswered with nothing heard meanwhile. 0 = 15 s and 10 s; a
	// negative PingInterval checks none.
	PingInterval, PingTimeout time.Duration
	// ReconcileInterval is how often the Manager compares each member's
	// boxes with its own (liveness.go): one it does not know is released;
	// 0 = 1 min, negative = never. LostAfter is how long a placed box's
	// member may stay away before the box is ended as lost; 0 = 15 min,
	// negative = never.
	ReconcileInterval, LostAfter time.Duration
	// MaxPending bounds the connections waiting for their member.hello (0 =
	// 32, negative = no bound), and MaxPendingPerSource those from one
	// source address (0 = 8, negative = no bound): over either, a new
	// connection is closed at once. A quarter of MaxPending is held for
	// source addresses a member has enrolled from, and a key that enrolled
	// before gives its slot back once its handshake proves it.
	MaxPending, MaxPendingPerSource int
	// HandshakeTimeout bounds a new connection's securelink handshake
	// (0 = 5 s): one that never speaks holds an admission slot no longer.
	HandshakeTimeout time.Duration
	// Key is the manager's static key (members pin it).
	Key securelink.Keypair
	// Pools are the person's recorded act of trust (aw4 5a): a member of a
	// pool not listed here is refused.
	Pools []Pool
	// Authorizer decides every call the Manager gates: an Acquire
	// (isolation.OpAcquire), an Open or Release of another owner's box
	// (isolation.OpSideways), a SecretRef (isolation.OpSecretUse, manager
	// AND member refs: the member trusts its manager's decision), a
	// member's MCP server (mcp.open). The Manager is an
	// isolation.AuthorizerSource returning it, so ServeHost gates box
	// scopes and taints with it too. nil fails closed: exactly the
	// Sideways calls are denied.
	Authorizer isolation.Authorizer
	Decisions  *isolation.Decisions
	// Secrets resolves SecretRefs with At "manager" (the default); the
	// values go to the member over its link, never to the client. nil
	// refuses every manager ref.
	Secrets isolation.SecretResolver
	// Place picks a member for spec from the ones that may take it (each
	// already meets the Spec's policy, reuse and after rules); nil = the
	// lowest CostPerHour, first enrolled on a tie. A targeted Spec
	// (Spec.Target) bypasses it. An id not in ms is an error.
	Place func(ctx context.Context, spec isolation.Spec, ms []MemberInfo) (string, error)
	// ScaleUp is asked before the manager raises a pool's desired count
	// for a waiting Acquire: the caller's veto (aw4's budgets). nil =
	// allowed up to the recorded Max. Max itself is never raised.
	ScaleUp func(ctx context.Context, pool string, n int) bool
	// Store is REQUIRED: machine history and taints survive restarts and
	// daemon handovers.
	Store  Store
	Events func(Event)
	// HelloTimeout bounds a new session's wait for member.hello; 0 = 30 s.
	HelloTimeout time.Duration
	// Link is the manager's end of each member link (isolation.LinkOptions).
	Link isolation.LinkOptions
	// Cert and CertSig are this Manager's certificate (CertJSON, signed by
	// a release key; trust.go), presented to every member at
	// member.welcome. A member in signed mode (UpgradePolicy.ReleaseKeys)
	// takes an upgrade only from a Manager whose certificate names its
	// link key and has not expired; without one the link still works and
	// every upgrade of a signed member is refused.
	Cert, CertSig []byte
}

// Store is the host's persistence, in agent.Store's pattern: the library
// calls it, the host implements it.
//
// Several Managers may share one Store at once (a daemon handover's
// overlap: the old process still serving its boxes while the successor
// places new ones), so a save is a compare-and-swap on the record's
// Version, never a blind overwrite: each Manager writes a record only on
// top of the version it read. On ErrConflict the Manager reloads the
// record (LoadMachine), applies its one change again to what is stored
// now (a use, a taint, a clear: each a merge, never the whole record from
// memory) and saves again, so neither Manager's use, tenant or taint is
// lost to the other's. A placement that conflicts is decided again from
// the reloaded record (the other Manager may have tainted the machine, or
// placed another owner there).
type Store interface {
	LoadMachines(ctx context.Context) ([]MachineRecord, error)
	// LoadMachine is one record as stored now; ok is false when there is
	// none.
	LoadMachine(ctx context.Context, instance string) (m MachineRecord, ok bool, err error)
	// SaveMachine stores m only if the stored record's Version is
	// m.Version (0: no record is stored for m.Instance), and stores it
	// with Version m.Version+1; otherwise it stores nothing and returns an
	// error that errors.Is ErrConflict. It is called after every
	// placement, release, taint and clear. A save that fails (other than a
	// conflict, which is retried) fails the act it records (a placement is
	// not made, a clear not done), so a restart never forgets a use or
	// brings back a cleared taint.
	SaveMachine(ctx context.Context, m MachineRecord) error
}

// ErrConflict is a SaveMachine whose record changed since it was read
// (another Manager on the same Store saved it): the Manager reloads it and
// applies its change again.
var ErrConflict = errors.New("fleet: the machine record changed since it was read")

// MachineRecord is one machine, keyed on its PROVIDER INSTANCE id (i-0abc,
// a static pairing's name), not per boot.
type MachineRecord struct {
	Instance, Pool string
	// Version is the Store's compare-and-swap counter (Store.SaveMachine):
	// the version this record was read at, 0 for one never stored. The
	// Store sets it; a host stores and returns it as given.
	Version uint64
	History isolation.MachineHistory
	// Tainted is the boxes (ids the Manager's: "<member>/<box>") whose
	// cleanup failed, or did not check, on a box that wanted the machine
	// back (After wipe), each with the box's Owner and Labels so a grant
	// on taints is scoped as isolation scopes it (OpTaintRead,
	// OpTaintClear). No report is kept: it names what was left on the
	// machine, and is the member's to keep. A person clears them
	// (Manager.Clear, ClearTaint).
	Tainted []isolation.Taint
	// Tenants is every distinct owner (and its labels) whose box ran here
	// since History.Since: what Spec.Reuse is decided against. History.
	// Owners is its count of distinct owners.
	Tenants []Tenant
	// GPUTenants is every distinct owner whose box held a GPU (Spec.GPUs)
	// here, kept across a Static machine's recreate (a container restart
	// does not reset the card): GPU memory is not scrubbed between
	// processes, so after one owner's GPU box no other owner's box is
	// placed here unless the pool declares a scrub (Pool.GPUScrub). A
	// provider machine is new (a new record) when replaced, so it starts
	// with none.
	GPUTenants []Tenant `json:",omitempty"`
}

// Tenant is one owner's use of a machine, with the box's labels.
type Tenant struct {
	Owner  string            `json:"owner"`
	Labels map[string]string `json:"labels,omitempty"`
}

// Pool is a recorded group of like machines.
type Pool struct {
	Name string
	// Provider makes and ends machines; Static(recreate) for machines that
	// only dial in.
	Provider Provider
	// Attestor is REQUIRED: it proves a dialing member belongs here.
	Attestor Attestor
	// Slots per member: the member's own count (MemberHello.Slots) is
	// capped by it; 0 takes the member's.
	Slots int
	// Min and Max are a person's; the scaler never raises Max (aw4 5d).
	Min, Max int
	Idle     time.Duration // scale down after (0: never)
	MaxUses  int           // recycle after N boxes (0 = no limit)
	MaxAge   time.Duration
	// Ephemeral forces After destroy: one job per machine.
	Ephemeral bool
	// GPUScrub is the person's declaration that the pool's machines scrub
	// GPU memory between boxes: only then may another owner's box follow a
	// GPU box on one machine (MachineRecord.GPUTenants, design §8).
	GPUScrub bool
	// Declared is the only declarations a member of this pool may present
	// (isolation.MemberHello.Declared).
	Declared []isolation.Declaration
	// SingleOwner marks one person's own machines (dun): Root through the
	// Manager reaches such a member's root box, gated as OpRootExec by the
	// Manager's Authorizer and capped by the member's Ceiling and its
	// HostAdmin grant. Only with a Static provider and a Paired attestor:
	// anything else is a config error at New.
	SingleOwner bool
}

// Provider makes and ends a pool's machines. isolation-provider-aws's ASG
// is one; Static is the in-tree one for machines that only dial in.
type Provider interface {
	// SetDesired sets the pool's desired machine count (an ASG's desired
	// capacity, never its Max). Static: an error unless n is the current
	// count.
	SetDesired(ctx context.Context, n int) error
	// Terminate ends one machine AND lowers the desired count by one (an
	// ASG's TerminateInstanceInAutoScalingGroup with decrement), so a
	// terminated machine is not replaced.
	Terminate(ctx context.Context, instance string) error
	// Instances is the machines the provider has, by the id their
	// Attestor names (Attested.Machine). A member whose machine is listed
	// here was made by the provider: its history is Complete from Launched.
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
// It is asked at every enrollment (each new session), so a revoked pairing
// or a terminated instance does not come back.
type Attestor interface {
	Verify(ctx context.Context, key []byte, hello isolation.MemberHello) (Attested, error)
}

// Attested is what an Attestor vouches for.
type Attested struct {
	// Machine is the member's id: its provider instance id, or a static
	// pairing's name. One machine is one member; a second session for it
	// replaces the first.
	Machine string
	// Guarantees maps each attested guarantee to its basis ("AWS Nitro,
	// i-0abc"): claimed with provenance Attested on every kind the member
	// runs, so they meet a Require only under Policy.Accept Attested.
	Guarantees map[isolation.Guarantee]string
}

// MemberInfo is one member as placement and a scheduler see it.
type MemberInfo struct {
	// State is ready, busy (no free slot), draining or tainted.
	ID, Pool, Arch, State string
	Slots, Free           int
	// Provided is the member's guarantees WITH provenance: its best
	// available kind's, with the Attestor's guarantees as Attested.
	Provided    isolation.Provided
	History     isolation.MachineHistory
	ColdStart   time.Duration
	CostPerHour float64
	// Resources is the member's resource registrations (free, in use,
	// queued; design §4b), as the member reports them, when it does. It is
	// inventory for a scheduler above the Manager: placement does not
	// route by it.
	Resources []isolation.ResourceInventory
	// Preempted is the deadline of a preempt notice from the member
	// (host.preempt); zero when none.
	Preempted time.Time
	// Held is the slots the member's boxes for other managers' sessions
	// hold (member.load): counted as used, so Free = Slots - this
	// Manager's boxes - Held.
	Held int
	// Health is the member's live load and memory, asked at Members
	// (Config.MemberTimeout); Capacity its cores, memory and probes as it
	// enrolled (with the Attestor's guarantees; no boxes).
	Health   isolation.Health
	Capacity isolation.Capacity
	// HostAdmin: the member grants this Manager its host-wide acts
	// (ManagerLink.HostAdmin). Without it the Manager never destroys or
	// recreates the machine.
	HostAdmin bool
	// Unavailable is why the member's live reads failed (it did not answer
	// within Config.MemberTimeout): Health and Resources are then missing.
	Unavailable string
	// Version and OS are the member binary's, from its hello (with Arch:
	// the hello's when its Capacity names none): what an upgrade
	// (UpgradeAll's pick) chooses a Release by.
	Version, OS string
}

// PoolInfo is one pool's state.
type PoolInfo struct {
	Name string
	// Up is enrolled members; Free is free slots across ready members.
	Min, Max, Desired, Up, Free int
	Arch                        string
	ColdStart                   time.Duration
	// Provided is what a member of this pool delivers, WITH provenance:
	// the first enrolled member's (zero with none up).
	Provided    isolation.Provided
	CostPerHour float64
}

// Event is a fleet event: member.upgrade, member.upgraded, member.enroll, member.refuse, member.replace,
// member.detach, member.drain, member.undrain, member.drained,
// member.drop, member.load, member.taint, member.taint-saved (an unsaved
// taint's retried save landed), member.clear, member.preempt,
// member.terminate, member.recreate, member.retire-wait (a retirement held
// back while other Managers' boxes run there), manager.handover, pool.scale,
// box.place, box.release, box.reap (a box the Manager released on its
// own: a canceled Acquire's, or one the sweep found).
type Event struct {
	Kind, Pool, Member, Box, Reason string
	Desired                         int
	Time                            time.Time
	// Upgrade is member.upgrade's (asked) and member.upgraded's (its
	// outcome) record: who, via, from, to, mode, outcome, AllowDowngrade.
	Upgrade *UpgradeReport
}
