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
	Register(stub{KindDocker, "rootless docker is not built yet (model order step 4)"})
	Register(stub{KindLima, "lima is not built yet (model order step 4)"})
	Register(stub{KindSeatbelt, "seatbelt is not built yet"})
	Register(stub{KindHost, "the host provider (no isolation) is not built yet; it will be an explicit owner choice only"})
}
