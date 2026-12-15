package isolation

// Who may do what, and the record of what was done. The access surface
// (Scope) is authorized AT THE AGENT, by the identity the transport bound
// to the caller's link: a unix socket's peer, an ssh key, a dun device
// pairing. The transport is the implementor's, so the identity is too;
// this package only carries it and asks.

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/mcpmgr"
)

// IdentityKind says which transport established an Identity: code branches
// on it, never on an ID's prefix (the prefixes, "unix:1000", "session:x",
// stay as display and ledger keys).
type IdentityKind string

const (
	// InProcess: no transport, a direct call on a LocalHost. An in-process
	// call's Access.Link is the zero Identity.
	InProcess IdentityKind = ""
	// UnixPeer: UnixPeerIdentity, the socket peer's uid.
	UnixPeer IdentityKind = "unix"
	// SecureKey: SecureIdentity, a securelink static key.
	SecureKey IdentityKind = "securelink"
	// SessionOf: an owner's link acting as a session (WithSession,
	// RemoteHostOptions.As).
	SessionOf IdentityKind = "session"
)

// Identity is who is on a link, as the transport established it.
type Identity struct {
	// ID names the caller: "unix:1000", "ssh:SHA256:…", "dun:device/…".
	ID string `json:"id"`
	// Owner is set for the host's owner: only an owner link may change
	// configuration (SetMCPServers) or reach the root box without the
	// Authorizer's allow.
	Owner bool `json:"owner,omitempty"`
	// Kind is the transport that established it. A host's own transport
	// sets its own value.
	Kind IdentityKind `json:"kind,omitempty"`
}

// Access is one operation the Authorizer is asked about, with the whole
// context an implementor's grant needs.
type Access struct {
	// Who is the identity the call is decided as: a session the owner's
	// link acts as ("session:<id>", RemoteHost's WithSession), else the
	// link's own.
	Who Identity `json:"who"`
	// Link is the transport's identity ("unix:<uid>", a securelink key):
	// the same as Who for a call that names no session, and the zero
	// Identity (Kind InProcess) for a direct in-process call. A grant tells
	// a session on the owner's link from another uid's link by it.
	Link Identity `json:"link"`
	// Via is the authenticated link a fleet manager's call came through
	// (ServeHostConfig.Forwarded: the member's end): its pinned key's
	// identity, set on every call on that link, forwarded or the manager's
	// own. Who and Link are then the caller the MANAGER names, a claim; Via
	// is the one identity on a member's record the member itself proved. The
	// zero Identity on every other link and in process.
	Via Identity `json:"via,omitzero"`
	// Claimed is the caller a fleet manager NAMES for a forwarded call: its
	// Who and Link, a claim the member cannot check. It is set only where
	// a member asks its own Ceiling (fleet.MemberConfig.Ceiling), and there
	// Who and Link are the zero Identity, so a Ceiling cannot decide on a
	// manager's word by accident: it decides on Via, and reads Claimed only
	// as what it is. nil everywhere else.
	Claimed *Claim `json:"claimed,omitempty"`
	// TargetLabels are the labels of the box the call reaches (for an
	// acquire, the Spec's): a grant scoped to a project matches on them.
	// agentkit knows no labels of the CALLER's; the host maps Who's
	// session to its own.
	TargetLabels map[string]string `json:"target_labels,omitempty"`
	Op           string            `json:"op"` // the wire method, or one of the Op* below
	Box          string            `json:"box,omitempty"`
	// Instance is the LocalHost instance that answers the call
	// (LocalHost.Instance): a box id ("box-3") is unique only within one
	// instance (a restarted host, or another host, numbers from box-1
	// again), so anything that binds to a box beyond this call (a grant's
	// scope, a person's approval, a trust ask) binds to Instance+"/"+Box.
	// LocalHost sets it on every Access its Authorizer sees; "" elsewhere.
	Instance  string `json:"instance,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	// Target is the path, address, job, endpoint or server the call names.
	Target string `json:"target,omitempty"`
	// Owner is who owns the target (the box's or endpoint's owner id).
	// Sideways is set when the call crosses an owner boundary: the target
	// is another session's, or it is the root box and Who is not the
	// host's owner. With no Authorizer, exactly the Sideways calls are
	// denied.
	Owner    string `json:"owner,omitempty"`
	Sideways bool   `json:"sideways,omitempty"`
	// CallerGuarantees and TargetGuarantees are what each side is isolated
	// by (a fork from a bwrap box into a landlock one is a downgrade).
	CallerGuarantees []Guarantee `json:"caller_guarantees,omitempty"`
	TargetGuarantees []Guarantee `json:"target_guarantees,omitempty"`
	// Policy is set for an acquire, so a looser one than the project's can
	// be asked about.
	Policy *Policy `json:"policy,omitempty"`
	// Spec is the acquire's Spec, Redacted: raw mount paths are the
	// Authorizer's to decide (design §6).
	Spec *Spec `json:"spec,omitempty"`
	// TargetProvided is the target box's Provided, WITH provenance: a grant
	// can tell a probed wall from a declared one (design §7).
	TargetProvided *Provided `json:"target_provided,omitempty"`
	// Params are an OpHostResource's caller params (design §4b).
	Params map[string]string `json:"params,omitempty"`
	// Profile is the update a loosening UpdateProfile asks (OpRaiseLimits,
	// OpSecretsLoosen, OpSyscallsLoosen from a profile update): the layers
	// as the caller sent them, so an approver sees what it approves and
	// may answer with less (Decision.Layers).
	Profile *ProfileUpdate `json:"profile,omitempty"`
	// Syscalls is the update a loosening UpdateSyscalls asks
	// (OpSyscallsLoosen), for the same reason (Decision.Syscalls).
	Syscalls *SyscallUpdate `json:"syscalls,omitempty"`
}

// Claim is a fleet manager's word about its caller (Access.Claimed).
type Claim struct {
	Who  Identity `json:"who"`
	Link Identity `json:"link"`
}

// Ops the Authorizer is asked about beyond the wire methods: every
// cross-boundary decision, at the host agent that owns the target.
const (
	OpEndpointUse   = "endpoint.use"   // a use of another owner's endpoint
	OpEndpointFork  = "endpoint.fork"  // a fork lease on one
	OpEndpointFerry = "endpoint.ferry" // carrying one to another host
	OpRootExec      = "root.exec"      // exec or fs in the root box (unconfined)
	OpAcquire       = "box.acquire"    // every acquire (the implementor compares Policy)
	OpProjectMCP    = "mcp.start-project"
	OpSideways      = "box.sideways" // exec/fs/dir in a box not the caller's own
	// OpHostResource: a use of a host-registered resource provider (Target
	// its name, TargetLabels the box's, Params the caller's), checked
	// before the provider runs. Sideways for a non-owner, so it fails
	// closed without an Authorizer.
	OpHostResource = "resource.host"
	// OpSecretUse: a SecretRef's resolution (Target the Ref).
	OpSecretUse = "secret.use"
	// OpTaintRead: a non-owner's host.taints, Target TaintReadAll, asked
	// per tainted box (Box, Owner, TargetLabels the box's): granted, it
	// reads that box's taint Redacted. Asked once more with no Box when
	// nothing is listed: [] or the refusal (taintaccess.go).
	OpTaintRead = "host.taints"
	// OpTaintClear: a non-owner's host.clear-taint, Target (and Box) the
	// box, Owner and TargetLabels its taint's. Granted on a box, it also
	// reads that box's taint unredacted, so it never clears blind. The owner is asked about neither: its reads
	// and clears always pass, and with no grant they stay the owner's only.
	OpTaintClear = "host.clear-taint"
	// OpUpgrade: a fleet manager's upgrade of a member's binary (design
	// §17). Asked of the fleet Manager's Authorizer for a non-owner caller
	// (Target the member), and of the member's Ceiling (Target the
	// version; TargetLabels from, to, os, arch, mode, allow_downgrade).
	OpUpgrade = "host.upgrade"
	// OpHostLift: a Resolve or Acquire that failed for want of something
	// this machine could install asking HostPolicy.Remedy (a root lift) to
	// fix it, Target the missing tokens (space-separated). Sideways for
	// every caller but the host's owner: owner-only with no Authorizer, so
	// a caller that may not change the host never pages a person for a
	// root install, nor spends the owner's lift budget.
	OpHostLift = "host.lift"
	// OpSyscallsLoosen: a layer or mode change that loosens a live box's
	// system-call filter (Host.UpdateSyscalls; Box and Target the box).
	// The owner is never asked; anyone else is Sideways, so it fails
	// closed without a grant. Tightening needs only the box.
	OpSyscallsLoosen = "box.syscalls-loosen"
	// OpSetLimits: a box.setlimits on a served handle that only LOWERS
	// limits (Target the limits asked, Limits.String; TargetLabels the
	// box's plus limits.<field> = "lower", .from, .to per changed field:
	// limits.go). Sideways for anyone but the box's owner, so a link
	// granted only open on another's box cannot resize it (shrink its
	// memory to an OOM) unless the Authorizer allows this op too.
	OpSetLimits = "box.setlimits"
	// OpRaiseLimits: a box.setlimits that RAISES any field above the box's
	// current limits (a mixed request included), the same Target and
	// labels (limits.<field> = "raise" for the raised ones). Loosening is
	// the owner's: anyone else is Sideways, so it fails closed without a
	// grant, and a fleet member's Ceiling is asked it. Never above the
	// host's HostPolicy.MaxLimits, whoever asks.
	OpRaiseLimits = "box.raise-limits"
	// OpSecretsLoosen: a Host.UpdateProfile that loosens a live box's
	// secrets dimension (an environment secret where its profile allowed
	// files only), Box and Target the box. The owner is never asked;
	// anyone else is Sideways. The profile's other live dimensions reuse
	// OpSyscallsLoosen and OpRaiseLimits; the rest are fixed at Acquire
	// (profileexplain.go: liveOps).
	OpSecretsLoosen = "box.secrets-loosen"
)

// Verdict is an Authorizer's answer.
type Verdict string

const (
	Allow Verdict = "allow"
	Deny  Verdict = "deny"
	// Pending: the implementor is asking a person; the operation waits
	// for Decisions.Decide(ID, …), bounded by its ctx (a lease's Wait).
	Pending Verdict = "pending"
)

// Decision is an Authorizer's verdict and why.
type Decision struct {
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason,omitempty"`
	// ID names a Pending decision.
	ID string `json:"id,omitempty"`
	// Layers, on an Allow of a call that carries Access.Profile, is the
	// approver's answer to the WHOLE update: these layers are appended in
	// place of the asked ones (a person who approved less than was asked,
	// a grant layer that carries the approval). The host judges them as an
	// update again and refuses them unless they loosen no item, and allow
	// no system call, that the asked update did not (an approver may
	// narrow, never widen), and unless every grant layer among them is
	// honoured (HostPolicy.VerifyGrant). No op is asked again: the
	// approver saw the whole update. nil: the update as asked.
	Layers []ProfileLayer `json:"layers,omitempty"`
	// Syscalls, on an Allow of a call that carries Access.Syscalls, is the
	// update applied in place of the asked one, checked the same way: it
	// allows no call the asked update did not. nil: as asked.
	Syscalls *SyscallUpdate `json:"syscalls,omitempty"`
	// Until, on an Allow of an UpdateSyscalls loosening, is when the
	// approval ends: the host takes back, as the box's owner, under the
	// box's syscall lock, every loosening the update made (a call by name,
	// an argument rule, enforce to observe): those calls get their
	// verdicts and rules from before it, and the mode is enforce again.
	// The end is the box's record, carried by a keep-boxes handover and
	// checked at every exec, not only a timer. Zero: for the box's life.
	// (A profile update's approval carries its expiry in its grant
	// layers: ProfileGrant.Expires.)
	Until time.Time `json:"until,omitzero"`
	// Err, on a Deny, is the implementor's typed cause: the host's
	// refusal wraps it beside ErrDenied, so a caller can errors.As it (a
	// "refine and resubmit" with what to refine). Only an
	// *ApprovalDeniedError in it (it, or a type that unwraps to it)
	// crosses a host link typed; any other cause is its text there.
	Err error `json:"-"`
}

// Authorizer is the ONE decision hook: configuration and behaviour
// (grants, once/always/no, project or global scopes, asking a person) are
// the implementor's (dun, aw4); this package only asks, enforces the
// answer and records it. It is set once, on LocalHostConfig: ServeHost
// asks the served host's.
//
// When one is configured it is asked about EVERY gated call, same-owner
// ones included (a host may meter or record them); Access.Sideways says
// whether the call crosses an owner boundary, so "the owner's own calls
// pass" is `if !a.Sideways { allow }`. With none configured, every
// Sideways call is denied and the rest pass: it fails closed.
type Authorizer func(ctx context.Context, a Access) (Decision, error)

// Decisions holds Pending decisions until the implementor answers them.
type Decisions struct {
	mu      sync.Mutex
	waiting map[string]chan Decision
}

// Await waits for id's answer, or ctx. A Pending that times out is a deny.
func (d *Decisions) Await(ctx context.Context, id string) Decision {
	d.mu.Lock()
	if d.waiting == nil {
		d.waiting = map[string]chan Decision{}
	}
	ch := d.waiting[id]
	if ch == nil {
		ch = make(chan Decision, 1)
		d.waiting[id] = ch
	}
	d.mu.Unlock()
	defer func() { d.mu.Lock(); delete(d.waiting, id); d.mu.Unlock() }()
	select {
	case dec := <-ch:
		return dec
	case <-ctx.Done():
		return Decision{Verdict: Deny, Reason: "no answer before the wait ran out", ID: id}
	}
}

// Decide answers a Pending decision (from the desk, a TUI prompt). An
// answer may come before Await starts waiting.
func (d *Decisions) Decide(id string, dec Decision) {
	d.mu.Lock()
	if d.waiting == nil {
		d.waiting = map[string]chan Decision{}
	}
	ch := d.waiting[id]
	if ch == nil {
		ch = make(chan Decision, 1)
		d.waiting[id] = ch
	}
	d.mu.Unlock()
	select {
	case ch <- dec:
	default:
	}
}

// authorize asks az (nil: the fail-closed default) and resolves a Pending
// through ds. The error wraps ErrDenied with the reason.
func authorize(ctx context.Context, az Authorizer, ds *Decisions, a Access) error {
	_, err := authorizeDecision(ctx, az, ds, a)
	return err
}

// authorizeDecision is authorize, and the Allow it decided on (its Layers,
// Syscalls, Until), for the calls that honour an approver's answer. With
// no Authorizer, an allowed call's Decision is the zero Allow.
func authorizeDecision(ctx context.Context, az Authorizer, ds *Decisions, a Access) (Decision, error) {
	if az == nil {
		if a.Sideways {
			return Decision{}, fmt.Errorf("%w: %s on %s: no authorizer is configured, and it crosses an owner boundary", ErrDenied, a.Op, a.Target)
		}
		return Decision{Verdict: Allow}, nil
	}
	dec, err := az(ctx, a)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %s: %v", ErrDenied, a.Op, err)
	}
	if dec.Verdict == Pending {
		if ds == nil {
			return Decision{}, fmt.Errorf("%w: %s: pending with no Decisions to wait on", ErrDenied, a.Op)
		}
		dec = ds.Await(ctx, dec.ID)
	}
	if dec.Verdict != Allow {
		if dec.Err != nil {
			return Decision{}, fmt.Errorf("%w: %s on %s: %w", ErrDenied, a.Op, a.Target, dec.Err)
		}
		return Decision{}, fmt.Errorf("%w: %s on %s: %s", ErrDenied, a.Op, a.Target, dec.Reason)
	}
	return dec, nil
}

// peek is authorize's verdict without waiting on a Pending, for a call
// that must not prompt a person (a listing, a read's per-item check): the
// same fail-closed default (no Authorizer: exactly the Sideways calls are
// refused), and an Authorizer's error is a Deny.
func peek(ctx context.Context, az Authorizer, a Access) Verdict {
	if az == nil {
		if a.Sideways {
			return Deny
		}
		return Allow
	}
	dec, err := az(ctx, a)
	if err != nil {
		return Deny
	}
	switch dec.Verdict {
	case Allow, Pending:
		return dec.Verdict
	}
	return Deny
}

// Event is one entry in a box's record. Seq is monotonic per box: an
// engine resumes Events from the last it saw.
type Event struct {
	Seq  int64     `json:"seq"`
	Time time.Time `json:"time"`
	// Kind: "access" (allowed or denied), "job.end", "job.main-exit",
	// "lease.acquire", "lease.release", "edit", "workspace.start",
	// "workspace.end", "endpoint.publish", "endpoint.unpublish",
	// "endpoint.gone", "endpoint.ferry" (who, which box, which endpoint,
	// bytes in and out; on both host agents), "box.release" (with
	// Cleanup), and, as v0.50 builds them, "box.preempted" (Deadline),
	// "host.taint-cleared", "resource.usage" (and the other resource.*
	// events, resource.go: ResourceNotice), "secret.use",
	// "mcp.auth-needed" and "mcp.auth-done" (MCPAuth), "net.dns-deny"
	// (DNS: a name the box's resolver refused, rate-limited per name),
	// "box.grant-expired" (a profile grant layer's Expires: the box's
	// filter tightened again; Denied when it could not be),
	// "box.syscalls-expired" (an UpdateSyscalls approval's Decision.Until:
	// Target the calls denied again) and "net.broker" (Broker: one call
	// through the egress broker).
	Kind   string  `json:"kind"`
	Access *Access `json:"access,omitempty"`
	Denied string  `json:"denied,omitempty"`
	// Unconfined marks an exec in a root box (the host itself, the owner's
	// explicit choice: /isolate none, AW4_SANDBOX=off).
	Unconfined bool       `json:"unconfined,omitempty"`
	Job        *JobInfo   `json:"job,omitempty"`
	Lease      *LeaseInfo `json:"lease,omitempty"`
	Workspace  string     `json:"workspace,omitempty"`
	Endpoint   *Endpoint  `json:"endpoint,omitempty"`
	// BytesIn and BytesOut are a ferry's, at its end.
	BytesIn  int64 `json:"bytes_in,omitempty"`
	BytesOut int64 `json:"bytes_out,omitempty"`
	// DNS is a net.dns-deny's name, query type and reason.
	DNS *DNSDenial `json:"dns,omitempty"`
	// Cleanup is a box.release's report (cleanup.go).
	Cleanup *CleanupReport `json:"cleanup,omitempty"`
	// Deadline is a box.preempted's: when the member's machine goes away.
	Deadline time.Time `json:"deadline,omitzero"`
	// MCPAuth is an mcp.auth-needed or mcp.auth-done's subject.
	MCPAuth *mcpmgr.AuthNotice `json:"mcp_auth,omitempty"`
	// Resource is a resource.* event's subject (resource.go): which
	// resource, its usage, its place in a queue, an expiry. Never a secret.
	Resource *ResourceNotice `json:"resource,omitempty"`
	// Disk is a disk.* event's subject (disk.go): disk.trim, disk.reap,
	// disk.scratch-over, disk.prune.
	Disk *DiskNotice `json:"disk,omitempty"`
	// Syscall is a sys.denied, sys.would-deny or sys.listener-lost
	// event's subject (seccomp.go): the call, the process, its exec, how
	// often.
	Syscall *SyscallEvent `json:"syscall,omitempty"`
	// Profile is a box.acquire's or box.profile's isolation profile:
	// name, revision and content hash (profile.go).
	Profile *ProfileStamp `json:"profile,omitempty"`
	// Broker is a net.broker event's subject (broker.go): one call
	// through the egress broker, never a credential.
	Broker *BrokerCall `json:"broker,omitempty"`
}

// Conn is a proxied connection: a net.Conn whose addresses are the box
// side's. For udp, each Write is one datagram and each Read one datagram.
type Conn = net.Conn

// Listener is a socket listening in a box's network namespace.
type Listener struct {
	Proto string `json:"proto"` // tcp, udp
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	// PID, Workspace and Job are the owner when known.
	PID       int    `json:"pid,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	Job       string `json:"job,omitempty"`
}
