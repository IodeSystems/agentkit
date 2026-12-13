package isolation

// LocalHost is the Host on this machine: the host agent's library half. It
// holds every box's link (the box agent's stdio, Driver.Start) for as long
// as the box lives, so it belongs in a process that outlives its clients:
// dun runs it in dun-agent, a per-user service, never in dund, which
// restarts (dun, 2026-12-12). A client is a handle (Acquire, Open); when a
// box's last handle closes, its orphan timer starts, and Open stops it.
// When the host agent's process ends, every box ends with it: the links
// close, each box agent reads EOF and exits, and its pid namespace takes
// the rest. That is the fail-safe default; nothing outlives its host agent.
//
// Every default is the caller's (LocalHostConfig); the library keeps only
// mechanism.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LocalHostConfig is the host agent's configuration.
type LocalHostConfig struct {
	// AgentPath is the box agent binary run inside each box (cmd/box-agent,
	// or a binary whose main calls BoxAgentMain). Required for Acquire.
	AgentPath string
	// CgroupParent is the delegated cgroup boxes are made under when a
	// Spec names none. Empty: no cgroup unless the Spec gives one (an
	// Acquire with Limits then fails closed).
	CgroupParent string
	// Orphan is how long a box with no handle lives when its Spec.Orphan
	// is 0. 0 here: until Release.
	Orphan time.Duration
	// Authorizer is the host's ONE decision hook, for its own calls and
	// for every link ServeHost serves it on (access.go: asked about every
	// gated call; nil denies exactly the Sideways ones). A box handle used
	// in process (Acquire, Open on this LocalHost) is the host agent's
	// own: its Scope calls are not gated, only Open and Release are. What
	// a client does through a handle is gated where ServeHost serves it.
	Authorizer Authorizer
	Decisions  *Decisions
	// Root configures the root box: the host itself, unconfined. Its
	// Provided is always KindHost.
	Root LocalConfig
	// Box is sent to every box agent at start (box.init): RingSize here
	// reaches box jobs, not only the root box's. Provided is set per box.
	Box BoxAgentConfig
	// OnEvent, when set, sees host events: box.acquire, box.release,
	// box.orphan, job.main-exit.
	OnEvent func(Event)
}

// WithIdentity is ctx carrying who is calling the Host, for ownership: a
// host agent serving several clients sets it per client.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// IdentityFrom is the identity WithIdentity set (the zero Identity when
// none: an in-process caller with no identity is no owner).
func IdentityFrom(ctx context.Context) Identity {
	id, _ := ctx.Value(identityKey{}).(Identity)
	return id
}

type identityKey struct{}

// withLink is ctx carrying the transport's identity (Access.Link), set by
// ServeHost beside the identity the call acts as.
func withLink(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, linkKey{}, id)
}

// linkFrom is withLink's identity, else IdentityFrom's (an in-process call
// is its own link).
func linkFrom(ctx context.Context) Identity {
	if id, ok := ctx.Value(linkKey{}).(Identity); ok {
		return id
	}
	return IdentityFrom(ctx)
}

type linkKey struct{}

func (h *LocalHost) authorizer() (Authorizer, *Decisions) { return h.cfg.Authorizer, h.cfg.Decisions }

// Reprobe runs every driver's probe again and returns them: what a
// long-lived host agent calls after the machine changed (bwrap installed,
// a sysctl set). The cache is the process's, so every LocalHost in it sees
// the new probes.
func (h *LocalHost) Reprobe() []Probe {
	clearProbes()
	return Probes()
}

// LocalHost implements Host.
type LocalHost struct {
	cfg  LocalHostConfig
	root *LocalScope

	mu     sync.Mutex
	boxes  map[string]*localBox
	next   int
	closed bool
}

// NewLocalHost makes a host.
func NewLocalHost(cfg LocalHostConfig) (*LocalHost, error) {
	cfg.Root.Provided = rootProvided()
	return &LocalHost{cfg: cfg, root: NewLocalScope(cfg.Root), boxes: map[string]*localBox{}}, nil
}

func rootProvided() Provided { return Provided{Kind: KindHost, Arch: runtime.GOARCH} }

// initBox sends the box agent its config: before the box is handed out, so
// its first exec already carries Provided.
func (h *LocalHost) initBox(ctx context.Context, sc *RemoteScope, pv Provided) error {
	c := h.cfg.Box
	c.Provided = pv
	return sc.Peer().Call(ctx, "box.init", c, nil)
}

func (h *LocalHost) event(ev Event) {
	if h.cfg.OnEvent != nil {
		if ev.Time.IsZero() {
			ev.Time = time.Now()
		}
		h.cfg.OnEvent(ev)
	}
}

// localBox is one live box.
type localBox struct {
	h       *LocalHost
	id      string
	spec    Spec
	pv      Provided
	owner   string
	created time.Time
	st      *Started
	scope   *RemoteScope
	stop    context.CancelFunc // ends the event watch

	mu       sync.Mutex
	handles  int
	orphan   *time.Timer
	pushed   map[string]bool
	released bool
	gone     chan struct{}
}

func (h *LocalHost) Resolve(ctx context.Context, spec Spec) (Resolution, error) {
	if spec.CgroupParent == "" && spec.Cgroup == "" {
		spec.CgroupParent = h.cfg.CgroupParent
	}
	res, _, err := pick(spec)
	return res, err
}

// Acquire starts a box and returns its first handle.
func (h *LocalHost) Acquire(ctx context.Context, spec Spec) (Box, Resolution, error) {
	if spec.Workspace != nil {
		return nil, Resolution{}, fmt.Errorf("isolation: workspaces at acquire: %w (model step 2, next)", ErrNotImplemented)
	}
	if h.cfg.AgentPath == "" {
		return nil, Resolution{}, errors.New("isolation: LocalHostConfig.AgentPath is not set")
	}
	who := IdentityFrom(ctx)
	if err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Op: OpAcquire, Policy: spec.Policy, TargetLabels: spec.Labels}); err != nil {
		return nil, Resolution{}, err
	}
	if spec.CgroupParent == "" && spec.Cgroup == "" {
		spec.CgroupParent = h.cfg.CgroupParent // before pick: it decides limits.cgroup
	}
	res, fresh, err := pick(spec)
	if err != nil {
		return nil, Resolution{}, err
	}
	spec.Kind = res.Kind
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, Resolution{}, ErrClosed
	}
	h.next++
	id := "box-" + strconv.Itoa(h.next)
	h.mu.Unlock()

	st, err := driverOf(res.Kind).Start(ctx, spec, h.cfg.AgentPath)
	if err != nil {
		return nil, Resolution{}, err
	}
	scope, err := Connect(ctx, st.Link)
	if err != nil {
		_ = st.Kill()
		_ = st.Wait()
		berr := err
		if st.Bootstrap != nil {
			if b := st.Bootstrap(); b != nil {
				berr = b
			}
		}
		_ = st.Release()
		return nil, Resolution{}, fmt.Errorf("isolation: the box agent did not answer: %w; stderr: %s", berr, stderrOf(st))
	}
	// What THIS box gets (forSpec), not the driver's probe-wide claim.
	pv := provided(fresh)
	if err := h.initBox(ctx, scope, pv); err != nil {
		_ = scope.Close()
		_ = st.Kill()
		_ = st.Wait()
		_ = st.Release()
		return nil, Resolution{}, fmt.Errorf("isolation: box.init: %w", err)
	}
	b := &localBox{h: h, id: id, spec: spec, pv: pv, owner: who.ID, created: time.Now(),
		st: st, scope: scope, pushed: map[string]bool{}, gone: make(chan struct{}), handles: 1}
	watch, stop := context.WithCancel(context.Background())
	b.stop = stop
	go b.watch(watch)
	go func() {
		// A box that ends on its own (the agent crashed, the main process
		// of a kind that has one) is released, not left in the list.
		_ = st.Wait()
		_ = h.release(b, ReleaseOptions{Discard: true}, "ended")
	}()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = h.release(b, ReleaseOptions{Discard: true}, "host closed")
		return nil, Resolution{}, ErrClosed
	}
	h.boxes[id] = b
	h.mu.Unlock()
	h.event(Event{Kind: "box.acquire", Access: &Access{Who: who, Op: OpAcquire, Box: id}})
	return &boxHandle{b: b, RemoteScope: scope}, res, nil
}

func stderrOf(st *Started) string {
	if st.Stderr == nil {
		return ""
	}
	return strings.TrimSpace(st.Stderr())
}

// watch follows the box's record for its main job's exit.
func (b *localBox) watch(ctx context.Context) {
	_ = b.scope.Events(ctx, 0, func(ev Event) {
		if ev.Kind != "job.main-exit" {
			return
		}
		b.h.event(Event{Kind: "job.main-exit", Access: &Access{Box: b.id}, Job: ev.Job})
		b.mu.Lock()
		pending := len(b.pushed) > 0
		b.mu.Unlock()
		if pending {
			return // a pushed tree waits for the engine's Release(Apply)
		}
		go func() { _ = b.h.release(b, ReleaseOptions{Discard: true}, "main exited") }()
	})
}

func (h *LocalHost) box(id string) *localBox {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.boxes[id]
}

// owns is ServeConfig's predicate, for the Host's own calls.
// The Authorizer, when set, is asked about every one (access.go); Sideways
// says whether it crosses an owner boundary.
func (h *LocalHost) owns(ctx context.Context, b *localBox, op string) error {
	who := IdentityFrom(ctx)
	sideways := !(who.Owner || b.owner == "" || who.ID == b.owner)
	if !sideways && h.cfg.Authorizer == nil {
		return nil
	}
	o := OpSideways
	if !sideways {
		o = "box." + op
	}
	return authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions,
		Access{Who: who, Link: linkFrom(ctx), Op: o, Box: b.id, Target: op, Owner: b.owner, Sideways: sideways,
			TargetLabels: b.spec.Labels, TargetGuarantees: b.pv.Guarantees})
}

func (h *LocalHost) List(ctx context.Context, opts ListOptions) ([]BoxInfo, error) {
	h.mu.Lock()
	bs := make([]*localBox, 0, len(h.boxes))
	for _, b := range h.boxes {
		if opts.matches(b.spec.Labels) {
			bs = append(bs, b)
		}
	}
	h.mu.Unlock()
	out := make([]BoxInfo, 0, len(bs))
	for _, b := range bs {
		out = append(out, b.info())
	}
	return out, nil
}

func (b *localBox) info() BoxInfo {
	b.mu.Lock()
	attached := b.handles > 0
	b.mu.Unlock()
	u, _ := b.st.Usage()
	u.WallMS = time.Since(b.created).Milliseconds()
	return BoxInfo{ID: b.id, Spec: b.spec.Redacted(), Provided: b.pv, Owner: b.owner, Created: b.created, Attached: attached, Usage: u}
}

// Open is a new handle on a live box; it stops the orphan timer.
func (h *LocalHost) Open(ctx context.Context, id string) (Box, error) {
	b := h.box(id)
	if b == nil {
		return nil, fmt.Errorf("isolation: box %s: %w", id, ErrNotFound)
	}
	if err := h.owns(ctx, b, "open"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return nil, fmt.Errorf("isolation: box %s: %w", id, ErrNotFound)
	}
	if b.orphan != nil {
		b.orphan.Stop()
		b.orphan = nil
	}
	b.handles++
	return &boxHandle{b: b, RemoteScope: b.scope}, nil
}

// detach is a handle's Close: the last one starts the orphan timer.
func (b *localBox) detach() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handles--
	if b.handles > 0 || b.released {
		return
	}
	d := b.spec.Orphan
	if d == 0 {
		d = b.h.cfg.Orphan
	}
	if d <= 0 {
		return // until Release
	}
	b.h.event(Event{Kind: "box.orphan", Access: &Access{Box: b.id}})
	b.orphan = time.AfterFunc(d, func() {
		// Nobody came back: an orphaned box's changes are dropped. An
		// engine that must keep them sets Orphan < 0 and Releases itself.
		_ = b.h.release(b, ReleaseOptions{Discard: true}, "orphaned")
	})
}

func (h *LocalHost) Release(ctx context.Context, id string, opts ReleaseOptions) error {
	b := h.box(id)
	if b == nil {
		return nil // gone is not an error
	}
	if err := h.owns(ctx, b, "release"); err != nil {
		return err
	}
	return h.release(b, opts, "released")
}

// release ends b: its pushed trees' changes to opts.Apply (or refused, or
// dropped with Discard), then everything in it killed, reaped and removed.
func (h *LocalHost) release(b *localBox, opts ReleaseOptions, why string) error {
	b.mu.Lock()
	if b.released {
		b.mu.Unlock()
		<-b.gone
		return nil
	}
	var dirs []string
	for d := range b.pushed {
		dirs = append(dirs, d)
	}
	if len(dirs) > 0 && !opts.Discard && opts.Apply == nil {
		b.mu.Unlock()
		return fmt.Errorf("isolation: box %s has a pushed tree (%s): release with Apply to keep its changes or Discard to drop them: %w", b.id, strings.Join(dirs, ", "), ErrBusy)
	}
	b.released = true
	if b.orphan != nil {
		b.orphan.Stop()
	}
	b.mu.Unlock()

	var errs []error
	if !opts.Discard && opts.Apply != nil {
		for _, d := range dirs {
			if err := applyChanges(b.scope, d, opts.Apply); err != nil {
				errs = append(errs, fmt.Errorf("isolation: box %s: bring back %s: %w", b.id, d, err))
			}
		}
		if len(errs) > 0 {
			// The changes did not come back: keep the box so nothing is
			// lost; the engine retries the Release or Discards.
			b.mu.Lock()
			b.released = false
			b.mu.Unlock()
			return errors.Join(errs...)
		}
	}
	b.stop()
	_ = b.scope.Close()
	_ = b.st.Kill()
	_ = b.st.Wait()
	if err := b.st.Release(); err != nil && !errors.Is(err, ErrCgroupUnused) {
		errs = append(errs, err)
	}
	h.mu.Lock()
	delete(h.boxes, b.id)
	h.mu.Unlock()
	close(b.gone)
	h.event(Event{Kind: "box.release", Access: &Access{Box: b.id, Target: why}})
	return errors.Join(errs...)
}

// applyChanges spools dir's changes (a tar, then the deletions: they are
// known only once the tar is written) to a temp file and hands both to
// apply in one call.
func applyChanges(sc *RemoteScope, dir string, apply func(io.Reader, []string) error) error {
	f, err := os.CreateTemp("", "isolation-changes-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	deleted, err := sc.Changes(context.Background(), dir, f)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return apply(f, deleted)
}

// Root is the host itself as a box: unconfined, so the owner's only
// (Identity.Owner) unless the Authorizer allows OpRootExec.
func (h *LocalHost) Root(ctx context.Context) (Box, error) {
	who := IdentityFrom(ctx)
	if !who.Owner {
		if err := authorize(ctx, h.cfg.Authorizer, h.cfg.Decisions, Access{Who: who, Link: linkFrom(ctx), Op: OpRootExec, Box: "root", Sideways: true}); err != nil {
			return nil, err
		}
	}
	return &rootBox{LocalScope: h.root}, nil
}

func (h *LocalHost) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }

func (h *LocalHost) Capacity(ctx context.Context) (Capacity, error) {
	mi := meminfo()
	return Capacity{Arch: runtime.GOARCH, OS: runtime.GOOS, Distro: hostDistro(), Cores: runtime.NumCPU(),
		MemTotal: mi["MemTotal"], Kinds: Probes()}, nil
}

func (h *LocalHost) Health(ctx context.Context) (Health, error) {
	hl := Health{MemAvail: meminfo()["MemAvailable"], MemPressure: psi("memory"), CPUPressure: psi("cpu")}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			hl.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	h.mu.Lock()
	hl.Boxes = len(h.boxes)
	h.mu.Unlock()
	return hl, nil
}

// meminfo is /proc/meminfo in bytes.
func meminfo() map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fl := strings.Fields(v)
		if len(fl) == 0 {
			continue
		}
		n, _ := strconv.ParseInt(fl[0], 10, 64)
		out[k] = n << 10
	}
	return out
}

// psi is /proc/pressure/<what>'s "some avg10", or -1.
func psi(what string) float64 {
	b, err := os.ReadFile("/proc/pressure/" + what)
	if err != nil {
		return -1
	}
	for _, f := range strings.Fields(strings.SplitN(string(b), "\n", 2)[0]) {
		if v, ok := strings.CutPrefix(f, "avg10="); ok {
			x, _ := strconv.ParseFloat(v, 64)
			return x
		}
	}
	return -1
}

// Close releases every box (Discard): nothing outlives the host agent.
func (h *LocalHost) Close() error {
	h.mu.Lock()
	h.closed = true
	bs := make([]*localBox, 0, len(h.boxes))
	for _, b := range h.boxes {
		bs = append(bs, b)
	}
	h.mu.Unlock()
	var errs []error
	for _, b := range bs {
		if err := h.release(b, ReleaseOptions{Discard: true}, "host closed"); err != nil {
			errs = append(errs, err)
		}
	}
	_ = h.root.Close()
	return errors.Join(errs...)
}

var _ Host = (*LocalHost)(nil)

// boxHandle is one client's view of a box: the box's Scope, plus the
// box-level calls; Close detaches (it does not end the box).
type boxHandle struct {
	*RemoteScope
	b    *localBox
	once sync.Once
}

func (x *boxHandle) ID() string { return x.b.id }

func (x *boxHandle) Info(ctx context.Context) (BoxInfo, error) { return x.b.info(), nil }

func (x *boxHandle) Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error) {
	return nil, fmt.Errorf("isolation: workspaces: %w (model step 2, next)", ErrNotImplemented)
}

func (x *boxHandle) Workspaces(ctx context.Context) ([]WorkspaceInfo, error) { return nil, nil }

func (x *boxHandle) Publish(ctx context.Context, p Publish) (Endpoint, error) {
	return Endpoint{}, fmt.Errorf("isolation: publish: %w", ErrNotImplemented)
}

func (x *boxHandle) Unpublish(ctx context.Context, name string) error {
	return fmt.Errorf("isolation: unpublish: %w", ErrNotImplemented)
}

func (x *boxHandle) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }

// PushTree marks dir pushed: Release then wants Apply or Discard.
func (x *boxHandle) PushTree(ctx context.Context, dir string, tar io.Reader) error {
	if err := x.RemoteScope.PushTree(ctx, dir, tar); err != nil {
		return err
	}
	x.b.mu.Lock()
	x.b.pushed[dir] = true
	x.b.mu.Unlock()
	return nil
}

func (x *boxHandle) SetLimits(ctx context.Context, l Limits) error { return x.b.st.SetLimits(l) }

func (x *boxHandle) Usage(ctx context.Context) (Usage, error) { return x.b.info().Usage, nil }

// Close detaches this handle; the box lives on (its orphan timer starts
// when it was the last).
func (x *boxHandle) Close() error {
	x.once.Do(x.b.detach)
	return nil
}

var _ Box = (*boxHandle)(nil)

// rootBox is the host itself as a Box.
type rootBox struct{ *LocalScope }

func (r *rootBox) ID() string { return "root" }
func (r *rootBox) Info(ctx context.Context) (BoxInfo, error) {
	return BoxInfo{ID: "root", Provided: rootProvided(), Attached: true}, nil
}
func (r *rootBox) Workspace(ctx context.Context, spec WorkspaceSpec) (Workspace, error) {
	return nil, fmt.Errorf("isolation: workspaces: %w", ErrNotImplemented)
}
func (r *rootBox) Workspaces(ctx context.Context) ([]WorkspaceInfo, error) { return nil, nil }
func (r *rootBox) Publish(ctx context.Context, p Publish) (Endpoint, error) {
	return Endpoint{}, fmt.Errorf("isolation: publish: %w", ErrNotImplemented)
}
func (r *rootBox) Unpublish(ctx context.Context, name string) error {
	return fmt.Errorf("isolation: unpublish: %w", ErrNotImplemented)
}
func (r *rootBox) Endpoints(ctx context.Context) ([]EndpointInfo, error) { return nil, nil }
func (r *rootBox) SetLimits(ctx context.Context, l Limits) error {
	return &UnavailableError{Kind: KindHost, Reason: "the root box is the host: no limits"}
}
func (r *rootBox) Usage(ctx context.Context) (Usage, error) { return Usage{}, nil }

// Close of a root handle is nothing: the root box lives with the host.
func (r *rootBox) Close() error { return nil }

var _ Box = (*rootBox)(nil)
