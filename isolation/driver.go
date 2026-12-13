package isolation

import (
	"context"
	"io"
	"os/exec"
	"sync"
)

// Driver is one kind's mechanics: how a box of that kind starts. Everything
// above it (the exec contract, fs, trees, ports, the wire) is the box
// agent's, the same for every kind.
type Driver interface {
	Kind() Kind
	// Available is nil when the kind can start here, else an
	// *UnavailableError naming the gap. It is a read: nothing is started.
	Available() error
	// Command is the one-shot path (see Command).
	Command(ctx context.Context, spec Spec, ex ExecSpec) (*exec.Cmd, func() (Usage, error), error)
	// Start starts a box whose first process is the box agent at
	// agentPath (run as `agentPath box`), and returns the agent's stdio as
	// the link. The box ends when the link closes, when Kill is called, or
	// when the process that called Start dies.
	Start(ctx context.Context, spec Spec, agentPath string) (*Started, error)
}

// Started is a box a Driver started.
type Started struct {
	// Link is the box agent's stdin/stdout.
	Link io.ReadWriteCloser
	// Wait blocks until the box's first process has exited.
	Wait func() error
	// Kill ends everything in the box at once.
	Kill func() error
	// Usage samples the box's cgroup (zero without one).
	Usage func() (Usage, error)
	// SetLimits rewrites the box cgroup's limits.
	SetLimits func(Limits) error
	// Release removes the box's cgroup and scratch, after Wait.
	Release func() error
}

var (
	driversMu sync.RWMutex
	drivers   = map[Kind]Driver{}
)

// Register makes d the driver for its kind in this process (a test's fake,
// or a host's configured bwrap). The package registers its own at init.
func Register(d Driver) {
	driversMu.Lock()
	defer driversMu.Unlock()
	drivers[d.Kind()] = d
}

func driverFor(k Kind) (Driver, error) {
	if k == "" {
		k = KindBwrap
	}
	driversMu.RLock()
	d := drivers[k]
	driversMu.RUnlock()
	if d == nil {
		return nil, &UnavailableError{Kind: k, Reason: "no driver for this kind"}
	}
	if err := d.Available(); err != nil {
		return nil, err
	}
	return d, nil
}

// stub is a kind that is named but not built: it fails closed, with the
// step of the plan that builds it.
type stub struct {
	kind   Kind
	reason string
}

func (s stub) Kind() Kind       { return s.kind }
func (s stub) Available() error { return &UnavailableError{Kind: s.kind, Reason: s.reason} }
func (s stub) Command(context.Context, Spec, ExecSpec) (*exec.Cmd, func() (Usage, error), error) {
	return nil, nil, s.Available()
}
func (s stub) Start(context.Context, Spec, string) (*Started, error) { return nil, s.Available() }

func init() {
	Register(stub{KindDocker, "rootless docker is not built yet (design step 3)"})
	Register(stub{KindLima, "lima is not built yet (design step 3)"})
	Register(stub{KindHost, "the host kind (no isolation) is not built yet; it will be an explicit owner off-switch only"})
}
