package isolation

// Handing a LocalHost's live boxes to an exec'd successor (design §17: a
// fleet member's keep-boxes upgrade). The successor is the SAME process
// (syscall.Exec keeps the pid), so every box's processes are still its
// children and every pipe to them is still open, as long as the
// descriptors survive the exec. What does not survive is everything in
// memory: the goroutines that read the links and reap the agents, the
// driver's closures, the host's map of boxes. A handover is that memory
// written down, plus the descriptors kept open across the exec:
//
//   - BeginHandover: no new Acquire (ErrDraining), and a handle dropped
//     with its link is taken as CLOSED (no job is killed, no orphan timer
//     starts): the links end because this process is replaced, not
//     because a caller went away. The fleet member then closes its
//     manager sessions.
//   - Handover: each box's link is quiesced (no call pending, no stream
//     open, no far call being served) and FROZEN: its read loop stops at
//     a read deadline and keeps the bytes it read of the next frame
//     (carry), every write after is refused, and the link's numbering
//     (next call id, next stream id, the far end's forgotten streams) is
//     recorded. The successor's reader starts with the carry, so the byte
//     stream from the box agent is continuous: nothing the agent wrote is
//     lost or read twice. The box agent never notices; its jobs and their
//     output rings run on inside it, and a job's output is read again
//     from the ring by offset (Job(id, from, w)), exactly as after a
//     Reattach.
//   - The driver's part (Started.handover): the agent's pid, and its
//     stderr pipe (a SIGPIPE otherwise). The leader's lock is held from
//     here to the exec, so the reap waits and the pid cannot be reused.
//   - Exec: under syscall.ForkLock (no child can inherit them), every
//     descriptor is dup'd without close-on-exec, the numbers written into
//     the handover, the caller's state written, then syscall.Exec. A
//     failed exec closes the dups and returns; Thaw then gives the boxes
//     back to THIS process (new readers on the same links, the carry
//     first), so a failed upgrade loses no box.
//   - AdoptLocalHost, in the successor: NewLocalHost, then each box from
//     its record: the driver's Started rebuilt (resumers), the link's
//     reader with the carry, the watch from the event after the last one
//     seen, the orphan timer started (the bound restarts at the exec).
//
// Each driver writes down what lives in this process (handover_*.go):
// bwrap its leader (pasta or the outer bwrap), cgroup, held namespaces and
// recorded processes, scratch lock and its resolver's FIFOs; docker its
// attach and resolver CLIs, their pipes, and its instance (the lock that
// keeps a peer's reaper off its containers); lima its limactl and the
// guest stream's demux, mid-frame. The host writes down its own: its
// instance (the resource state's lock, and with it ResourceKey), each
// box's workspaces and their grants, its GPU holds, and its resources
// with their TTLs, whose timers the successor sets at the same deadlines.
//
// What is NOT handed over, so a host with it refuses a handover before
// anything changes (CanHandOver, each named): a box of a driver with no
// handover (a host-registered driver), a box being released, a workspace
// still starting, a lease whose provider cannot adopt its grant in the
// successor (LeaseAdopter), a resource acquire still queued or in flight,
// a resource whose expiry has begun, and a handle held in this process
// (only a link's handles can be dropped). A late Release of a box already
// released here is not answered by the successor.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Handover is a LocalHost's boxes as one process hands them to its exec'd
// successor. It is JSON (the caller writes it where the successor reads
// it, fleet does through an unlinked file); Exec fills in each box's
// descriptor numbers.
type Handover struct {
	Version int           `json:"version"`
	Next    int           `json:"next"`
	Taints  []Taint       `json:"taints,omitempty"`
	Boxes   []BoxHandover `json:"boxes,omitempty"`
	// Host is the host's own part: its instance and its locks.
	Host hostCarry `json:"host"`

	host      *LocalHost
	frozen    []*frozenBox
	hostFiles []*os.File
}

// hostCarry is a LocalHost's own state in a handover. Instance is the
// host's (resourcestate.go): the successor IS the same instance, so its
// persisted resource handles stay its own, never a dead instance's for
// its reaper, and ResourceKey is unchanged. StateLock and DockerLock name
// the indexes in Fds of the instance locks (-1 none): an flock belongs to
// the open file, so the dup'd descriptor keeps it held across the exec,
// where the lock this process opened (close-on-exec) would let it go and
// a peer's reaper (or the successor's own) would judge the instance dead.
type hostCarry struct {
	Instance   string `json:"instance"`
	StateLock  int    `json:"state_lock"`
	Docker     string `json:"docker,omitempty"` // the docker instance id
	DockerLock int    `json:"docker_lock"`
	DockerPath string `json:"docker_path,omitempty"`
	DockerSeq  int64  `json:"docker_seq,omitempty"`
	Fds        []int  `json:"fds,omitempty"`
}

// handoverVersion is Handover.Version: a successor refuses another.
const handoverVersion = 2

// BoxHandover is one box in a Handover.
type BoxHandover struct {
	ID           string    `json:"id"`
	Spec         Spec      `json:"spec"`
	Provided     Provided  `json:"provided"`
	Owner        string    `json:"owner,omitempty"`
	Via          string    `json:"via,omitempty"`
	Created      time.Time `json:"created"`
	Hostname     string    `json:"hostname,omitempty"`
	TreeResolved string    `json:"tree_resolved,omitempty"`
	Pushed       []TreeRef `json:"pushed,omitempty"`
	// Pristine is the host's record of the .git entries and links it
	// pushed (movepristine.go: hashes only, 64 bytes an entry, at most
	// pristineCarryMax): without it a move in the successor refused a
	// pushed tree's .git rather than carry it.
	Pristine []byte   `json:"pristine,omitempty"`
	Gone     []string `json:"gone,omitempty"`
	Seen     int64    `json:"seen"`
	// Mem and DiskScratch are the box's media (medium.go): its memory dir
	// and its disk scratch in the box, for a resource's data dir.
	Mem         BoxMemory       `json:"mem"`
	DiskScratch string          `json:"disk_scratch,omitempty"`
	Driver      json.RawMessage `json:"driver"`
	Link        linkState       `json:"link"`
	// Workspaces, GPUs and Resources are the host's records of the box's
	// workspaces (their grants re-bound in the successor: LeaseAdopter),
	// its cards, and its resources (their timers set again at the same
	// deadlines).
	Workspaces []wsCarry  `json:"workspaces,omitempty"`
	GPUs       []GPUHold  `json:"gpus,omitempty"`
	Resources  []resCarry `json:"resources,omitempty"`
	// Fds are where the successor finds the box's descriptors: the link's
	// read end, its write end, then the driver's files. Set by Exec.
	Fds []int `json:"fds,omitempty"`
	// Limits is the box's limits after a SetLimits (nil: Spec.Limits): a
	// successor that took Spec's would decide the next change's direction
	// from limits the box no longer has.
	Limits *Limits `json:"limits,omitempty"`
	// Syscalls is the box's LIVE system-call policy (the host's record,
	// after every UpdateSyscalls; nil: the box has no filter). Rebuilt
	// from Spec instead, an owner's tightening made before the handover
	// was dropped by the holder's next update in the successor, which
	// starts from the record (secreview-3 M1).
	Syscalls *SyscallPolicy `json:"syscalls,omitempty"`
	// SysExpiries is every UpdateSyscalls approval on the box whose
	// Decision.Until has not come (sysExpiry: its time, the filter before
	// it, what it loosened): a timer is this process's, and without the
	// record a time-boxed approval was one for the box's life in the
	// successor (secreview-4 H6). The successor sets each again
	// (rearmSysExpiries; an overdue one ends at once) and checks them at
	// every exec. SysExpiriesCarried says the predecessor knew the field:
	// one that did not, whose live policy is looser than the Spec's, may
	// have dropped an expiry, so the policy is adopted unknown (adoptSys).
	SysExpiries        []sysExpiry `json:"sys_expiries,omitempty"`
	SysExpiriesCarried bool        `json:"sys_expiries_carried,omitempty"`
	// Broker is the box's in-box broker listener (brokerhost.go): the
	// box agent keeps listening across the handover, and its connections
	// arrive as net.accept naming this exposure's id, which the successor
	// registers again with a binding of its own (made from this record's
	// ID: the identity is still the link's, never the box's word).
	Broker *brokerCarry `json:"broker,omitempty"`
	// ExposeNext is the link's last exposure number: the successor's next
	// Expose takes a number after it, never one the box agent still holds.
	ExposeNext int `json:"expose_next,omitempty"`
	// Slot is the box's admission slot (slots.go), its descriptor dup'd
	// across the exec as the box's own are: an flock is the open file's,
	// so the successor holds the same lock with no gap. nil: none.
	Slot *slotCarry `json:"slot,omitempty"`
}

// slotCarry is a box's admission slot in a BoxHandover: where it is, the
// holder's record, and (set by Exec) the descriptor.
type slotCarry struct {
	Dir    string     `json:"dir"`
	Index  int        `json:"index"`
	Over   bool       `json:"over,omitempty"`
	Holder SlotHolder `json:"holder"`
	Fd     int        `json:"fd"`
}

// brokerCarry is a box's broker exposure in a BoxHandover.
type brokerCarry struct {
	Expose string `json:"expose"`
	Addr   string `json:"addr,omitempty"`
}

// lockCtx takes mu, or gives up when ctx is done. A poll (the handover's
// own wait above polls the same way): sync.Mutex has no wait with a
// deadline, and an update's measure is bounded (90s, 30s for its undo).
func lockCtx(ctx context.Context, mu *sync.Mutex) error {
	if mu.TryLock() {
		return nil
	}
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if mu.TryLock() {
				return nil
			}
		}
	}
}

// carrySysExpiries is b's approval ends for its BoxHandover.
func carrySysExpiries(b *localBox) []sysExpiry {
	hs := b.sys.Load()
	if hs == nil {
		return nil
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	out := make([]sysExpiry, 0, len(hs.expiries))
	for _, e := range hs.expiries {
		e.Before.Layers = slices.Clone(e.Before.Layers)
		e.Names = slices.Clone(e.Names)
		out = append(out, e)
	}
	return out
}

// carrySys is b's live policy for its BoxHandover, nil for none.
func carrySys(b *localBox) *SyscallPolicy {
	hs := b.sys.Load()
	if hs == nil {
		return nil
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.unknown {
		// Adopted unknown, handed on unknown: the Spec's, marked so again
		// (adoptSys) by being left out.
		return nil
	}
	p := hs.policy
	p.Layers = slices.Clone(p.Layers)
	return &p
}

// adoptSys is a successor's record of an adopted box's filter: the policy
// the predecessor carried, with its approval ends (BoxHandover.SysExpiries;
// their timers are set once the box is the host's: rearmSysExpiries). A
// box whose Spec has a policy and whose handover carried none (a
// predecessor that did not know the field, or that adopted it so) gets
// the Spec's for the barrier, marked unknown: an update on it is refused
// rather than made on a policy the box may have tightened since. So is a
// carried policy looser than the Spec's from a predecessor that carried
// no expiries (SysExpiriesCarried unset): an approval's loosening whose
// Until was dropped cannot be told from the owner's own.
func adoptSys(b *localBox, bh BoxHandover) {
	if bh.Syscalls != nil {
		hs := newHostSys(*bh.Syscalls)
		hs.expiries = slices.Clone(bh.SysExpiries)
		if !bh.SysExpiriesCarried && sysLooserThanSpec(b.spec, *bh.Syscalls) {
			hs.unknown = true
		}
		b.sys.Store(hs)
		return
	}
	if sp, err := effectiveSyscalls(b.spec.Syscalls, b.spec); err == nil && sp != nil {
		hs := newHostSys(*sp)
		hs.unknown = true
		b.sys.Store(hs)
	}
}

// sysLooserThanSpec reports whether live allows what the filter spec's
// box starts with denies (a call, an argument rule) or observes where it
// enforces. A Spec with no filter: never (a box with none started from
// open).
func sysLooserThanSpec(spec Spec, live SyscallPolicy) bool {
	sp, err := effectiveSyscalls(spec.Syscalls, spec)
	if err != nil || sp == nil {
		return err != nil
	}
	sr, _, err := sp.resolve()
	if err != nil {
		return true
	}
	lr, _, err := live.resolve()
	if err != nil {
		return true
	}
	if sp.mode() == SysEnforce && live.mode() == SysObserve {
		return true
	}
	for _, dir := range syscallChanges(sr, lr) {
		if dir == dirLoosen {
			return true
		}
	}
	return false
}

// HandoverHost is a Host that can hand its boxes to an exec'd successor:
// a LocalHost. The fleet member asks for it in a keep-boxes upgrade.
type HandoverHost interface {
	// CanHandOver is nil when every live box could be handed over now: the
	// check before anything changes.
	CanHandOver() error
	// BeginHandover refuses new Acquires and waits for those in flight
	// (bounded by ctx); handles dropped from now on are closes.
	BeginHandover(ctx context.Context) error
	// EndHandover undoes BeginHandover when no Handover was taken.
	EndHandover()
	// Handover freezes every box (after BeginHandover).
	Handover(ctx context.Context) (*Handover, error)
	// Thaw gives a Handover's boxes back to this process (the exec failed
	// or was not made) and ends the handover.
	Thaw(ho *Handover) error
}

var _ HandoverHost = (*LocalHost)(nil)

// frozenBox is one box's frozen state in this process.
type frozenBox struct {
	b      *localBox
	link   *pipeLink
	old    *Peer
	dh     *driverHandover
	ls     linkState
	unprep func() // the driver's handoverPrep undone
	timers bool   // the resources' timers were stopped: a thaw sets them
	// slot is the box's admission slot's file (nil: none), dup'd by Exec.
	slot *os.File
	// sysHeld: the box's syscall lock (localBox.sysMu) is held, from before
	// its link froze to the thaw (or the exec): no UpdateSyscalls or
	// UpdateProfile is between its measure and its store while the box's
	// filter and profile are written down, and none starts after.
	sysHeld bool
}

// driverHandover is a driver's part of a box's handover: its record, the
// files beside the link, and how to undo what it held (thaw).
type driverHandover struct {
	rec   json.RawMessage
	files []*os.File
	thaw  func()
}

var errHandoverEnded = errors.New("isolation: the box ended during the handover")

// resumers rebuild a driver's Started in a successor, by kind: the
// driver's record, the link, the driver's files (in its record's order).
type resumer func(h *LocalHost, bh BoxHandover, link *pipeLink, files []*os.File) (*Started, error)

var resumers = map[Kind]resumer{
	KindHost: func(_ *LocalHost, bh BoxHandover, link *pipeLink, files []*os.File) (*Started, error) {
		return resumeHostBox(bh.Driver, link, files)
	},
	KindBwrap:  resumeBwrapBox,
	KindDocker: resumeDockerBox,
	KindLima:   resumeLimaBox,
}

// hostHandover is a LocalHost's handover state.
type hostHandover struct {
	active   atomic.Bool
	mu       sync.Mutex
	inflight int
	idle     chan struct{} // closed when inflight falls to 0
}

// enter counts an Acquire in; it is refused while a handover is on.
func (x *hostHandover) enter() (func(), error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.active.Load() {
		return nil, fmt.Errorf("isolation: the host is handing its boxes over (an upgrade): %w", ErrDraining)
	}
	x.inflight++
	return func() {
		x.mu.Lock()
		x.inflight--
		if x.inflight == 0 && x.idle != nil {
			close(x.idle)
			x.idle = nil
		}
		x.mu.Unlock()
	}, nil
}

func (h *LocalHost) BeginHandover(ctx context.Context) error {
	x := &h.ho
	x.mu.Lock()
	x.active.Store(true)
	var idle chan struct{}
	if x.inflight > 0 {
		if x.idle == nil {
			x.idle = make(chan struct{})
		}
		idle = x.idle
	}
	x.mu.Unlock()
	if idle == nil {
		return nil
	}
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		x.active.Store(false)
		return fmt.Errorf("isolation: a handover waited for the Acquires in flight: %w", ctx.Err())
	}
}

func (h *LocalHost) EndHandover() { h.ho.active.Store(false) }

// handoverRefusal is why b cannot be handed over, or nil. handles counts
// open handles as a refusal (Handover, after the links closed); the
// precheck leaves them out, as closing the links drops them.
func (h *LocalHost) handoverRefusal(b *localBox, handles bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.released || b.run != nil:
		return fmt.Errorf("box %s is being released", b.id)
	case b.st.handover == nil:
		return fmt.Errorf("box %s is a %s box, and its driver has no handover", b.id, b.spec.Kind)
	case len(b.wsPending) > 0:
		return fmt.Errorf("box %s has a workspace starting", b.id)
	case handles && b.handles > 0:
		return fmt.Errorf("box %s has %d open handles in this process", b.id, b.handles)
	}
	for _, w := range b.wsOrder {
		for _, g := range w.held.gs {
			if g.Release == nil {
				continue // nothing to give back: nothing to re-bind
			}
			if _, ok := h.leases[g.Provider].(LeaseAdopter); !ok {
				return fmt.Errorf("box %s: workspace %s: lease %s: provider %q cannot adopt its grant in a successor (no LeaseAdopter)",
					b.id, w.spec.Name, g.Name, g.Provider)
			}
		}
	}
	return b.res.handoverRefusal(b.id)
}

// handoverRefusal is the box's resources' part: an acquire still queued
// or in flight (its waiter and its provider call are this process's), or
// an expiry begun (its release is running here).
func (r *boxResHost) handoverRefusal(box string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range r.pending {
		return fmt.Errorf("box %s: resource %s: an acquire is queued or in flight", box, name)
	}
	for _, hr := range r.order {
		if hr.expiring {
			return fmt.Errorf("box %s: resource %s: its expiry has begun", box, hr.name)
		}
	}
	for name, l := range r.locks {
		if !l.TryLock() {
			return fmt.Errorf("box %s: resource %s: an acquire, release or clean is running", box, name)
		}
		l.Unlock()
	}
	return nil
}

func (h *LocalHost) liveBoxes() []*localBox {
	h.mu.Lock()
	bs := make([]*localBox, 0, len(h.boxes))
	for _, b := range h.boxes {
		bs = append(bs, b)
	}
	h.mu.Unlock()
	sort.Slice(bs, func(i, j int) bool { return bs[i].id < bs[j].id })
	return bs
}

func (h *LocalHost) CanHandOver() error {
	var errs []error
	for _, b := range h.liveBoxes() {
		if err := h.handoverRefusal(b, false); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("isolation: the boxes cannot be handed over: %w", errors.Join(errs...))
	}
	return nil
}

// handoverQuiet bounds the wait for one box's link to go quiet.
const handoverQuiet = 10 * time.Second

func (h *LocalHost) Handover(ctx context.Context) (*Handover, error) {
	if !h.ho.active.Load() {
		return nil, errors.New("isolation: Handover before BeginHandover")
	}
	h.tmu.Lock()
	ho := &Handover{Version: handoverVersion, Taints: slices.Clone(h.taints), host: h}
	h.tmu.Unlock()
	h.mu.Lock()
	ho.Next = h.next
	h.mu.Unlock()
	fail := func(err error) (*Handover, error) {
		ho.thaw()
		return nil, err
	}
	// The links' handles drop as their links' teardowns finish: wait for
	// them (bounded), so an open handle at the end is one this process
	// holds.
	idle := time.NewTimer(handoverQuiet)
	defer idle.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		open := false
		for _, b := range h.liveBoxes() {
			b.mu.Lock()
			open = open || b.handles > 0
			b.mu.Unlock()
		}
		if !open {
			break
		}
		select {
		case <-idle.C:
			break wait
		case <-ctx.Done():
			break wait
		case <-tick.C:
		}
	}
	for _, b := range h.liveBoxes() {
		if err := h.handoverRefusal(b, true); err != nil {
			return fail(fmt.Errorf("isolation: handover: %w", err))
		}
		b.mu.Lock()
		if b.orphan != nil {
			b.orphan.Stop()
			b.orphan = nil
		}
		stop := b.stop
		b.mu.Unlock()
		if stop != nil {
			stop() // the watch and the scratch sample: they read the link
		}
		link, ok := b.st.Link.(*pipeLink)
		if !ok {
			ho.frozen = append(ho.frozen, &frozenBox{b: b})
			return fail(fmt.Errorf("isolation: handover: box %s's link is not a pipe pair", b.id))
		}
		fb := &frozenBox{b: b, link: link}
		ho.frozen = append(ho.frozen, fb)
		// Before the link freezes: an update in flight needs the link to
		// finish (its measure, its undo), and then it stores, so the
		// BoxHandover below has the policy the agent runs and the profile
		// that goes with it.
		if err := lockCtx(ctx, &b.sysMu); err != nil {
			return fail(fmt.Errorf("isolation: handover: box %s: a syscall or profile update is in flight: %w", b.id, err))
		}
		fb.sysHeld = true
		// The driver's own readers first (a box resolver's: its sink calls
		// box.record on the link, so it stops before the link is quiet).
		if b.st.handoverPrep != nil {
			undo, err := b.st.handoverPrep()
			fb.unprep = undo
			if err != nil {
				return fail(fmt.Errorf("isolation: handover: box %s: %w", b.id, err))
			}
		}
		p := b.scope.Peer()
		qctx, cancel := context.WithTimeout(ctx, handoverQuiet)
		err := p.waitQuiet(qctx)
		cancel()
		if err == nil {
			fb.ls, err = p.freeze(link)
		}
		if p.isFrozen() {
			fb.old = p // its reader stopped: a thaw starts a new one
		}
		if err != nil {
			return fail(fmt.Errorf("isolation: handover: box %s: %w", b.id, err))
		}
		// The link is frozen: no far call (a heartbeat, an extension) can
		// reach the resources now. Their timers stop here and are set again
		// from the same deadlines by the successor (or a thaw).
		rc, err := b.res.freeze(b.id)
		fb.timers = true
		if err != nil {
			return fail(fmt.Errorf("isolation: handover: %w", err))
		}
		if fb.dh, err = b.st.handover(); err != nil {
			return fail(fmt.Errorf("isolation: handover: box %s: %w", b.id, err))
		}
		b.mu.Lock()
		bh := BoxHandover{ID: b.id, Spec: b.spec, Provided: b.pv, Owner: b.owner, Via: b.via, Created: b.created,
			Hostname: b.hostname, TreeResolved: b.treeResolved, Seen: b.seen.Load(), Mem: b.mem, DiskScratch: b.diskScratch, Limits: b.limits, Driver: fb.dh.rec, Link: fb.ls,
			GPUs: slices.Clone(b.gpus), Resources: rc, Syscalls: carrySys(b), SysExpiries: carrySysExpiries(b), SysExpiriesCarried: true, Broker: b.brokerCarry(), ExposeNext: b.scope.mux.next()}
		for r := range b.pushed {
			bh.Pushed = append(bh.Pushed, r)
		}
		bh.Pristine = b.carryPristineLocked()
		if f := b.slot.file(); f != nil && h.cfg.Admission != nil {
			fb.slot = f
			bh.Slot = &slotCarry{Dir: h.cfg.Admission.Slots.Dir, Index: b.slot.Index, Over: b.slot.Over, Holder: b.slot.Holder(), Fd: -1}
		}
		for k := range b.gone {
			bh.Gone = append(bh.Gone, k)
		}
		for _, w := range b.wsOrder {
			wc := wsCarry{Spec: w.spec, Info: w.info, At: slices.Clone(w.held.at)}
			for _, g := range w.held.gs {
				wc.Grants = append(wc.Grants, *g)
				wc.HasRelease = append(wc.HasRelease, g.Release != nil)
			}
			bh.Workspaces = append(bh.Workspaces, wc)
		}
		b.mu.Unlock()
		ho.Boxes = append(ho.Boxes, bh)
	}
	// The host's own: its instance and the locks that say it lives.
	ho.Host = hostCarry{Instance: h.instance, StateLock: -1, DockerLock: -1}
	if h.state != nil && h.state.lock != nil {
		ho.Host.StateLock = len(ho.hostFiles)
		ho.hostFiles = append(ho.hostFiles, h.state.lock)
	}
	if in := h.docker.carried(); in != nil {
		ho.Host.Docker, ho.Host.DockerPath, ho.Host.DockerSeq = in.id, in.lock, h.docker.seq.Load()
		ho.Host.DockerLock = len(ho.hostFiles)
		ho.hostFiles = append(ho.hostFiles, in.f)
	}
	return ho, nil
}

func (h *LocalHost) Thaw(ho *Handover) error {
	if ho == nil || ho.host != h {
		h.EndHandover()
		return nil
	}
	ho.thaw()
	return nil
}

// thaw gives every frozen box back to this process: the driver's lock let
// go, a new reader on the same link (the carry first), the watch started
// again, the orphan timer for a box with no handle. Then the handover
// ends.
func (ho *Handover) thaw() {
	h := ho.host
	h.ho.active.Store(false)
	for _, fb := range ho.frozen {
		b := fb.b
		if fb.sysHeld {
			fb.sysHeld = false
			defer b.sysMu.Unlock() // after the link is the box's again
		}
		if fb.dh != nil && fb.dh.thaw != nil {
			fb.dh.thaw()
		}
		if fb.old != nil {
			rs := &RemoteScope{mux: newClientMux(), owns: true}
			rs.mux.nextX = b.scope.mux.next()
			p := resumePeer(fb.link, fb.ls, rs.mux.handle)
			rs.conn.Store(&scopeConn{p: p})
			b.mu.Lock()
			b.scope = rs
			b.mu.Unlock()
			fb.old.retire()
			b.rescope(rs)
			b.rebindBroker(rs) // the in-box listener's connections reach the new mux
		}
		if fb.unprep != nil {
			// The resolver's reader after the link: its sink records each
			// event on the box's link (box.record), and on the frozen one
			// that call is refused and the record loses the denial.
			fb.unprep()
		}
		if fb.timers {
			h.rearm(b)
		}
		h.rewatch(b)
		b.mu.Lock()
		b.detachedLocked(false)
		b.mu.Unlock()
	}
	ho.frozen = nil
	ho.hostFiles = nil
}

// rewatch starts b's watch (from the event after the last one seen) and
// its scratch sample again.
func (h *LocalHost) rewatch(b *localBox) {
	watch, stop := context.WithCancel(context.Background())
	b.mu.Lock()
	b.stop = stop
	b.mu.Unlock()
	go b.watch(watch)
	h.watchScratch(watch, b, b.spec.ScratchMax)
}

// Exec hands the boxes to argv0 by exec in place: under syscall.ForkLock
// every descriptor is dup'd without close-on-exec and its number written
// into ho, prep writes the caller's state (dup gives it descriptors of its
// own the same way) and returns the environment entries to add, then
// syscall.Exec. It returns only when the exec failed: the dups are closed
// and ho can be thawed.
func (ho *Handover) Exec(argv0 string, argv, env []string, prep func(dup func(*os.File) (int, error)) ([]string, error)) error {
	syscall.ForkLock.Lock()
	defer syscall.ForkLock.Unlock()
	var dups []int
	defer func() {
		for _, fd := range dups {
			_ = syscall.Close(fd)
		}
	}()
	dup := func(f *os.File) (int, error) {
		rc, err := f.SyscallConn()
		if err != nil {
			return -1, err
		}
		nfd, derr := -1, error(nil)
		if err := rc.Control(func(fd uintptr) { nfd, derr = syscall.Dup(int(fd)) }); err != nil {
			return -1, err
		}
		if derr != nil {
			return -1, derr
		}
		dups = append(dups, nfd)
		return nfd, nil
	}
	if err := ho.dupFiles(dup); err != nil {
		return err
	}
	extra, err := prep(dup)
	if err != nil {
		return err
	}
	return syscall.Exec(argv0, argv, append(slices.Clone(env), extra...))
}

// dupFiles dups every descriptor of ho (each box's link and driver files,
// then the host's locks) and writes the numbers into it.
func (ho *Handover) dupFiles(dup func(*os.File) (int, error)) error {
	for i, fb := range ho.frozen {
		files := append([]*os.File{fb.link.r, fb.link.w}, fb.dh.files...)
		fds := make([]int, 0, len(files))
		for _, f := range files {
			fd, err := dup(f)
			if err != nil {
				return fmt.Errorf("isolation: handover: dup box %s's descriptors: %w", fb.b.id, err)
			}
			fds = append(fds, fd)
		}
		ho.Boxes[i].Fds = fds
		if fb.slot != nil && ho.Boxes[i].Slot != nil {
			fd, err := dup(fb.slot)
			if err != nil {
				return fmt.Errorf("isolation: handover: dup box %s's admission slot: %w", fb.b.id, err)
			}
			ho.Boxes[i].Slot.Fd = fd
		}
	}
	ho.Host.Fds = nil
	for _, f := range ho.hostFiles {
		fd, err := dup(f)
		if err != nil {
			return fmt.Errorf("isolation: handover: dup the host's locks: %w", err)
		}
		ho.Host.Fds = append(ho.Host.Fds, fd)
	}
	return nil
}

// AdoptLocalHost is NewLocalHost in a handover's successor: the host, then
// every box of ho on the descriptors this process inherited. A box whose
// descriptors or record are not usable is not adopted: its descriptors are
// closed (its agent reads EOF and ends it) and box.handover-lost is
// recorded.
func AdoptLocalHost(cfg LocalHostConfig, ho *Handover) (*LocalHost, error) {
	if ho == nil {
		return NewLocalHost(cfg)
	}
	// Before anything else, every carried descriptor is close-on-exec:
	// the steps below (newLocalHost's probes, a box's resume, the next
	// box's adoption) fork children, and a descriptor still inheritable
	// then (a box's slot fd was marked only at that box's adoptSlot) went
	// to each of them, holding the slot's flock past the box (security
	// review, R5F-L3). adoptBox, adoptSlot and hostFd mark them again:
	// harmless.
	cloexecCarried(ho)
	if ho.Version != handoverVersion {
		return nil, fmt.Errorf("isolation: a handover of version %d, this build reads %d", ho.Version, handoverVersion)
	}
	h, err := newLocalHost(cfg, ho)
	if err != nil {
		closeFds(ho)
		return nil, err
	}
	for i, fd := range ho.Host.Fds {
		if fd >= 0 { // a lock this host did not take (no StateDir now)
			_ = syscall.Close(fd)
			ho.Host.Fds[i] = -1
		}
	}
	for _, bh := range ho.Boxes {
		if err := h.adoptBox(bh); err != nil {
			h.event(Event{Kind: "box.handover-lost", Access: &Access{Box: bh.ID, Target: err.Error()}})
		}
	}
	return h, nil
}

// cloexecCarried marks every descriptor ho carries close-on-exec: the
// host's, each box's, each box's slot.
func cloexecCarried(ho *Handover) {
	for _, fd := range ho.Host.Fds {
		if fd >= 0 {
			syscall.CloseOnExec(fd)
		}
	}
	for _, bh := range ho.Boxes {
		for _, fd := range bh.Fds {
			if fd >= 0 {
				syscall.CloseOnExec(fd)
			}
		}
		if bh.Slot != nil && bh.Slot.Fd >= 0 {
			syscall.CloseOnExec(bh.Slot.Fd)
		}
	}
}

func closeFds(ho *Handover) {
	for _, fd := range ho.Host.Fds {
		if fd >= 0 { // taken (adoptInstance): its *os.File closes it
			_ = syscall.Close(fd)
		}
	}
	for _, bh := range ho.Boxes {
		for _, fd := range bh.Fds {
			_ = syscall.Close(fd)
		}
		closeSlotFd(bh)
	}
}

// closeSlotFd closes a box's carried slot descriptor (its lock let go
// with it, unless another process inherited the description).
func closeSlotFd(bh BoxHandover) {
	if bh.Slot != nil && bh.Slot.Fd >= 0 {
		_ = syscall.Close(bh.Slot.Fd)
	}
}

// adoptBox is one box of a handover in this process.
//
// A box that is not adopted has every descriptor closed here (its agent
// reads EOF and ends it), each once: as an *os.File once it is one.
func (h *LocalHost) adoptBox(bh BoxHandover) (err error) {
	files := make([]*os.File, len(bh.Fds))
	defer func() {
		if err == nil {
			return
		}
		for i, fd := range bh.Fds {
			if files[i] != nil {
				_ = files[i].Close()
			} else {
				_ = syscall.Close(fd)
			}
		}
		closeSlotFd(bh) // a box not adopted holds no slot here
	}()
	resume := resumers[bh.Spec.Kind]
	if resume == nil {
		return fmt.Errorf("isolation: box %s: a %s box is not adopted by this build", bh.ID, bh.Spec.Kind)
	}
	if len(bh.Fds) < 2 {
		return fmt.Errorf("isolation: box %s: no link descriptors", bh.ID)
	}
	// Before anything starts on them: what the box holds must be this
	// host's to hold (its resources' registrations).
	if err := h.resourcesAdoptable(bh); err != nil {
		return err
	}
	for _, fd := range bh.Fds {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return fmt.Errorf("isolation: box %s: descriptor %d: %w", bh.ID, fd, err)
		}
	}
	for i, fd := range bh.Fds {
		syscall.CloseOnExec(fd) // this process's children never get it
		files[i] = os.NewFile(uintptr(fd), fmt.Sprintf("handover-%s-%d", bh.ID, i))
	}
	link := &pipeLink{r: files[0], w: files[1]}
	st, err := resume(h, bh, link, files[2:])
	if err != nil {
		return err
	}
	// From here nothing fails: the driver's goroutines own the files.
	rs := &RemoteScope{mux: newClientMux(), owns: true}
	rs.mux.nextX = bh.ExposeNext
	rs.conn.Store(&scopeConn{p: resumePeer(link, bh.Link, rs.mux.handle)})
	b := &localBox{h: h, id: bh.ID, spec: bh.Spec, pv: bh.Provided, owner: bh.Owner, via: bh.Via, created: bh.Created,
		hostname: bh.Hostname, treeResolved: bh.TreeResolved, mem: bh.Mem, diskScratch: bh.DiskScratch, limits: bh.Limits, st: st, scope: rs, pushed: map[TreeRef]bool{},
		ws: map[string]*hostWorkspace{}, wsPending: map[string]bool{}, res: newBoxResHost(), takesRes: h.boxTakesResources(bh.Spec)}
	for _, r := range bh.Pushed {
		b.pushed[r] = true
	}
	b.pristine = adoptPristine(bh.Pristine)
	if len(bh.Gone) > 0 {
		b.gone = map[string]bool{}
		for _, k := range bh.Gone {
			b.gone[k] = true
		}
	}
	b.seen.Store(bh.Seen)
	adoptSys(b, bh)
	// The budgeted caches it mounts are held again (the predecessor's
	// hold went with it).
	if dirs, ov := h.cacheDirs(b.owner, b.spec); len(dirs) > 0 {
		if dh, err := h.disk.hold(dirs, ov); err == nil {
			b.diskHold = dh
		}
	}
	if st.OnNetEvent != nil {
		// The box resolver's events, from the carried stream on: the
		// resume's reader holds them until this sink is set.
		st.OnNetEvent(b.netEvent)
	}
	if len(bh.GPUs) > 0 {
		b.gpus = slices.Clone(bh.GPUs)
		h.gpus.adopt(b.id, b.gpus)
	}
	h.adoptWorkspaces(b, bh.Workspaces)
	h.adoptResources(b, bh.Resources)
	h.adoptBroker(b, bh.Broker)
	h.adoptSlot(b, bh.Slot)
	h.rewatch(b)
	go func() {
		_ = st.Wait()
		_, _ = h.release(context.Background(), b, ReleaseOptions{Discard: true}, "ended")
	}()
	h.mu.Lock()
	h.boxes[b.id] = b
	h.mu.Unlock()
	b.mu.Lock()
	b.detachedLocked(false) // no handle: its orphan bound starts again here
	var grants []time.Time
	if b.spec.Profile != nil {
		for _, l := range b.spec.Profile.Layers {
			if l.Source == SourceGrant && l.Grant != nil {
				grants = append(grants, l.Grant.Expires)
			}
		}
	}
	b.mu.Unlock()
	// The timers that were the predecessor's: each approval's Until and
	// each grant layer's Expires (an overdue one fires at once), set once
	// the box is the host's so a timer that fires at once finds it.
	b.rearmSysExpiries()
	for _, at := range grants {
		b.armGrantExpiry(at)
	}
	h.event(Event{Kind: "box.adopt", Access: &Access{Box: b.id}})
	return nil
}

// adoptSlot gives an adopted box its admission slot in this process: the
// carried one when it is a slot of this host's Admission (the same file,
// its lock still the description's), else one taken now, else, the
// budget full, an over slot (slots.go: adopted anyway, and counted, so
// new acquires wait). A host whose Admission holds no slot for a box (none,
// or AdmitForStart) lets a carried one go. An adoption is never refused for
// the budget: an upgrade does not end a running box. A box.admission-over
// event says the box is over the budget; box.admission-lost that no slot
// could be taken at all (the slot directory refused).
func (h *LocalHost) adoptSlot(b *localBox, c *slotCarry) {
	var f *os.File
	if c != nil && c.Fd >= 0 {
		syscall.CloseOnExec(c.Fd) // this process's children never get it
		f = os.NewFile(uintptr(c.Fd), "handover-slot-"+b.id)
	}
	a := h.cfg.Admission
	if !a.forBox() {
		if f != nil {
			_ = f.Close()
		}
		return
	}
	hd := processHolder()
	if c != nil {
		hd.Start = c.Holder.Start
	}
	hd.Box, hd.Kind = b.id, b.spec.Kind
	if f != nil {
		if s := a.Slots.adopt(f, c.Dir, c.Index, c.Over, hd); s != nil {
			b.slot = s
			if s.Over {
				h.event(Event{Kind: "box.admission-over", Access: &Access{Box: b.id, Target: a.Slots.Dir}})
			}
			return
		}
		_ = f.Close() // another budget's slot
	}
	s, err := a.Slots.TryAcquire(hd)
	if errors.Is(err, ErrAtCapacity) {
		if s, err = a.Slots.acquireOver(hd); err == nil {
			h.event(Event{Kind: "box.admission-over", Access: &Access{Box: b.id, Target: a.Slots.Dir}})
		}
	}
	if err != nil {
		h.event(Event{Kind: "box.admission-lost", Access: &Access{Box: b.id, Target: a.Slots.Dir}, Denied: err.Error()})
		return
	}
	b.slot = s
}

// SetReadDeadline reaches the read end: a handover stops the link's reader
// with it.
func (l *pipeLink) SetReadDeadline(t time.Time) error { return l.r.SetReadDeadline(t) }

// linkState is a frozen link's numbering and the bytes read of the next
// frame.
type linkState struct {
	NextID     int64    `json:"next_id"`
	NextStream uint64   `json:"next_stream"`
	FarFloor   uint64   `json:"far_floor"`
	FarGone    []uint64 `json:"far_gone,omitempty"`
	Hello      Hello    `json:"hello"`
	Window     int64    `json:"window"`
	Carry      []byte   `json:"carry,omitempty"`
}

var errLinkBusy = errors.New("the link is not quiet (a call pending, a stream open, or a far call served)")

// quiet: no call of ours pending, no stream open, no far call served.
func (p *Peer) quiet() bool {
	p.pmu.Lock()
	n := len(p.pending)
	p.pmu.Unlock()
	p.smu.Lock()
	n += len(p.streams)
	p.smu.Unlock()
	return n == 0 && p.serving.Load() == 0
}

// waitQuiet polls quiet until it holds, the link ends, or ctx does.
func (p *Peer) waitQuiet(ctx context.Context) error {
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for !p.quiet() {
		select {
		case <-p.done:
			return ErrClosed
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", errLinkBusy, ctx.Err())
		case <-t.C:
		}
	}
	return nil
}

func (p *Peer) isFrozen() bool { return p.wfrozen.Load() }

// freeze stops p's reader at a read deadline (rd is the link's read end),
// keeps what it read of the next frame, refuses every write after, and
// returns the link's state. p must be quiet; one that is not quiet after
// (a frame read meanwhile started something) is still frozen, and the
// error says so: the caller thaws it.
func (p *Peer) freeze(rd interface{ SetReadDeadline(time.Time) error }) (linkState, error) {
	if !p.quiet() {
		return linkState{}, errLinkBusy
	}
	p.frozen = make(chan struct{})
	p.freezing.Store(true)
	if err := rd.SetReadDeadline(time.Now()); err != nil {
		p.freezing.Store(false)
		return linkState{}, err
	}
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case <-p.frozen:
	case <-p.done:
		return linkState{}, ErrClosed
	case <-t.C:
		return linkState{}, errors.New("the link's reader did not stop at its deadline")
	}
	p.wfrozen.Store(true)
	p.wmu.Lock() // a write under way finishes first: never half a frame
	p.wmu.Unlock()
	_ = rd.SetReadDeadline(time.Time{})
	ls := linkState{NextID: p.nextID.Load(), NextStream: p.nextStream.Load(), Hello: p.Hello, Window: p.win.Load(),
		Carry: slices.Clone(p.carry)}
	p.smu.Lock()
	ls.FarFloor = p.farFloor
	for id := range p.farGone {
		ls.FarGone = append(ls.FarGone, id)
	}
	p.smu.Unlock()
	if !p.quiet() {
		return ls, errLinkBusy
	}
	return ls, nil
}

// retire ends a frozen Peer without closing its link: the successor (or
// a thaw's new Peer) reads and writes it now.
func (p *Peer) retire() {
	p.once.Do(func() {
		p.err = ErrClosed
		p.cancel()
		p.pmu.Lock()
		for id, ch := range p.pending {
			close(ch)
			delete(p.pending, id)
		}
		p.pmu.Unlock()
		p.smu.Lock()
		for _, s := range p.streams {
			s.closeLocal(ErrClosed)
		}
		p.smu.Unlock()
		close(p.done)
	})
}

// resumePeer is the client end of a frozen link, in a successor or a
// thaw: the link's numbering goes on, its reader reads the carry first.
func resumePeer(rw io.ReadWriteCloser, ls linkState, h Handler) *Peer {
	ctx, cancel := context.WithCancel(context.Background())
	var r io.Reader = rw
	if len(ls.Carry) > 0 {
		r = io.MultiReader(bytes.NewReader(ls.Carry), rw)
	}
	p := &Peer{
		rw: rw, r: bufio.NewReaderSize(r, 64<<10), handler: h, cfg: newPeerConfig(LinkOptions{}), Hello: ls.Hello,
		pending: map[int64]chan *frame{}, streams: map[uint64]*Stream{}, farGone: map[uint64]bool{},
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	p.win.Store(ls.Window)
	p.nextID.Store(ls.NextID)
	p.nextStream.Store(ls.NextStream)
	p.farFloor = ls.FarFloor
	for _, id := range ls.FarGone {
		p.farGone[id] = true
	}
	go p.readLoop("client")
	return p
}
