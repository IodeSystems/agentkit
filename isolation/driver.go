package isolation

import (
	"context"
	"io"
	"sync"
)

// Driver is one provider's mechanics: what it can deliver here (Probe), and
// how a box of its kind starts. Everything above it (the exec contract, fs,
// trees, ports, workspaces, the wire) is the box agent's, the same for
// every kind.
type Driver interface {
	Kind() Kind
	// Probe says what the provider delivers on this machine now. It may
	// start a throwaway process (bwrap checks it can make a user
	// namespace); it never leaves anything running.
	Probe() Probe
	// Command is the one-shot path (see Command).
	Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error)
	// Start starts a box whose first process is the box agent at agentPath
	// (run as `agentPath box`), and returns the agent's stdio as the link.
	// The box ends when the link closes, when Kill is called, or when the
	// process that called Start dies (the link closes with it). It is not
	// bound to ctx: a box outlives the call that started it.
	Start(ctx context.Context, spec Spec, agentPath string) (*Started, error)
}

// Started is a box a Driver started.
type Started struct {
	Link      io.ReadWriteCloser
	Provided  Provided
	Wait      func() error
	Kill      func() error
	Usage     func() (Usage, error)
	SetLimits func(Limits) error
	// Release removes the box's cgroup and scratch, after Wait, and says
	// what it checked (cleanup.go). Its error wraps ErrDirty only when a
	// check ran and failed.
	Release func() (CleanupReport, error)
	// Stderr is the tail of the box's own stderr (pasta, bwrap, the agent's
	// log), for an error; Bootstrap, after Wait, says whether the box ever
	// ran its agent (a *BootstrapError when it did not).
	Stderr    func() string
	Bootstrap func() error
	// Hostname is the box's own hostname when it has one of its own (a
	// docker box's is its container's), "" when it shares the host's
	// (bwrap's new UTS namespace starts with the host's name). The host
	// serves the box with it (ServeConfig.Hostname): a Lookup gate that
	// read the host's own name would wave through a ref the box agent
	// takes as its loopback, and dial it ungated.
	Hostname string
	// OnNetEvent, when set (a box with domain rules), hands the box
	// resolver's events (net.dns-deny) to sink from now on; the host sets
	// one per box, and fills in Access.Box.
	OnNetEvent func(sink func(Event))
	// NetFlush, set with OnNetEvent, returns once every event the box's
	// resolver raised before the call was handed to sink, or after a short
	// bound (netFlushTimeout) when the resolver does not answer. The host
	// calls it as an exec's Wait returns and at release.
	NetFlush func()
	// Pids, when set, is the box's live processes by host pid: what a
	// GPU's compute apps are matched against (Usage.GPUs). Nil: not
	// measured.
	Pids func() []int
	// scratchDir is the box's on-disk scratch on the host (bwrap's), for
	// the LocalHost's ScratchMax sample (scratch.go); "" for a kind whose
	// scratch is not the host's to measure.
	scratchDir string
	// handover, when set, gives the box to an exec'd successor
	// (handover.go): the driver's record and the files beside the link.
	// nil: a box of this driver cannot be handed over.
	handover func() (*driverHandover, error)
	// handoverPrep, when set, runs before the link is quiesced: a box
	// resolver's reader stops there (nethandover.go). undo gives it back
	// (a thaw, or a handover that failed after it).
	handoverPrep func() (undo func(), err error)
}

var (
	driversMu sync.RWMutex
	drivers   = map[Kind]Driver{}
)

// Register makes d the driver for its kind in this process (a test's fake,
// a host's own). The package registers its own at init.
func Register(d Driver) {
	driversMu.Lock()
	defer driversMu.Unlock()
	drivers[d.Kind()] = d
}

func driverOf(k Kind) Driver {
	driversMu.RLock()
	defer driversMu.RUnlock()
	return drivers[k]
}

// stub is a provider that is named but not built: it fails closed, naming
// the step of the plan that builds it.
type stub struct {
	kind   Kind
	reason string
}

func (s stub) Kind() Kind { return s.kind }
func (s stub) Probe() Probe {
	return Probe{Kind: s.kind, Reason: s.reason} // not Implemented: never hinted
}
func (s stub) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, &UnavailableError{Kind: s.kind, Reason: s.reason}
}
func (s stub) Start(context.Context, Spec, string) (*Started, error) {
	return nil, &UnavailableError{Kind: s.kind, Reason: s.reason}
}

func init() {
	Register(stub{KindSeatbelt, "seatbelt is not built yet"})
}
