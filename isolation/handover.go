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
// What is NOT handed over, so a host with it refuses a handover before
// anything changes (CanHandOver): a box of a driver with no handover
// (bwrap, docker and lima in this build: their pasta, cgroup, namespace,
// container CLI and guest helper state is not written down yet), a box
// with a workspace, a resource or a GPU, a box being released, and a
// handle held in this process (only a link's handles can be dropped). A
// late Release of a box already released here is not answered by the
// successor.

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

	host   *LocalHost
	frozen []*frozenBox
}

// handoverVersion is Handover.Version: a successor refuses another.
const handoverVersion = 1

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
	Gone         []string  `json:"gone,omitempty"`
	Seen         int64     `json:"seen"`
	// Mem and DiskScratch are the box's media (medium.go): its memory dir
	// and its disk scratch in the box, for a resource's data dir.
	Mem         BoxMemory       `json:"mem"`
	DiskScratch string          `json:"disk_scratch,omitempty"`
	Driver      json.RawMessage `json:"driver"`
	Link        linkState       `json:"link"`
	// Fds are where the successor finds the box's descriptors: the link's
	// read end, its write end, then the driver's files. Set by Exec.
	Fds []int `json:"fds,omitempty"`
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
	b    *localBox
	link *pipeLink
	old  *Peer
	dh   *driverHandover
	ls   linkState
}

// driverHandover is a driver's part of a box's handover: its record, the
// files beside the link, and how to undo what it held (thaw).
type driverHandover struct {
	rec   json.RawMessage
	files []*os.File
	thaw  func()
}

var errHandoverEnded = errors.New("isolation: the box ended during the handover")

// resumers rebuild a driver's Started in a successor, by kind.
var resumers = map[Kind]func(rec json.RawMessage, link *pipeLink, files []*os.File) (*Started, error){
	KindHost: resumeHostBox,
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
func handoverRefusal(b *localBox, handles bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.released || b.run != nil:
		return fmt.Errorf("box %s is being released", b.id)
	case b.st.handover == nil:
		return fmt.Errorf("box %s is a %s box: this build hands over only host boxes", b.id, b.spec.Kind)
	case b.st.OnNetEvent != nil || b.st.NetFlush != nil:
		// A box resolver (domain rules; dnsbox.go): its event stream and
		// flush control channel are the driver's pipes, and the flush
		// state (nonces in flight, slow) lives in this process. No driver
		// hands them over yet: refused, so a successor never runs a box
		// whose denials and flushes went nowhere.
		return fmt.Errorf("box %s has a DNS resolver: its event and flush channels are not handed over by this build", b.id)
	case len(b.ws) > 0 || len(b.wsPending) > 0:
		return fmt.Errorf("box %s has a workspace", b.id)
	case len(b.gpus) > 0:
		return fmt.Errorf("box %s holds a GPU", b.id)
	case handles && b.handles > 0:
		return fmt.Errorf("box %s has %d open handles in this process", b.id, b.handles)
	}
	b.res.mu.Lock()
	n := len(b.res.held) + len(b.res.pending)
	b.res.mu.Unlock()
	if n > 0 {
		return fmt.Errorf("box %s holds a resource", b.id)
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
		if err := handoverRefusal(b, false); err != nil {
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
		if err := handoverRefusal(b, true); err != nil {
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
		p := b.scope.Peer()
		fb := &frozenBox{b: b, link: link}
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
			ho.frozen = append(ho.frozen, fb)
			return fail(fmt.Errorf("isolation: handover: box %s: %w", b.id, err))
		}
		ho.frozen = append(ho.frozen, fb)
		if fb.dh, err = b.st.handover(); err != nil {
			return fail(fmt.Errorf("isolation: handover: box %s: %w", b.id, err))
		}
		b.mu.Lock()
		bh := BoxHandover{ID: b.id, Spec: b.spec, Provided: b.pv, Owner: b.owner, Via: b.via, Created: b.created,
			Hostname: b.hostname, TreeResolved: b.treeResolved, Seen: b.seen.Load(), Mem: b.mem, DiskScratch: b.diskScratch, Driver: fb.dh.rec, Link: fb.ls}
		for r := range b.pushed {
			bh.Pushed = append(bh.Pushed, r)
		}
		for k := range b.gone {
			bh.Gone = append(bh.Gone, k)
		}
		b.mu.Unlock()
		ho.Boxes = append(ho.Boxes, bh)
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
		if fb.dh != nil && fb.dh.thaw != nil {
			fb.dh.thaw()
		}
		if fb.old != nil {
			rs := &RemoteScope{mux: newClientMux(), owns: true}
			p := resumePeer(fb.link, fb.ls, rs.mux.handle)
			rs.conn.Store(&scopeConn{p: p})
			b.mu.Lock()
			b.scope = rs
			b.mu.Unlock()
			fb.old.retire()
		}
		h.rewatch(b)
		b.mu.Lock()
		b.detachedLocked(false)
		b.mu.Unlock()
	}
	ho.frozen = nil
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
	}
	extra, err := prep(dup)
	if err != nil {
		return err
	}
	return syscall.Exec(argv0, argv, append(slices.Clone(env), extra...))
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
	if ho.Version != handoverVersion {
		return nil, fmt.Errorf("isolation: a handover of version %d, this build reads %d", ho.Version, handoverVersion)
	}
	h, err := newLocalHost(cfg, ho)
	if err != nil {
		closeFds(ho)
		return nil, err
	}
	for _, bh := range ho.Boxes {
		if err := h.adoptBox(bh); err != nil {
			for _, fd := range bh.Fds {
				_ = syscall.Close(fd)
			}
			h.event(Event{Kind: "box.handover-lost", Access: &Access{Box: bh.ID, Target: err.Error()}})
		}
	}
	return h, nil
}

func closeFds(ho *Handover) {
	for _, bh := range ho.Boxes {
		for _, fd := range bh.Fds {
			_ = syscall.Close(fd)
		}
	}
}

// adoptBox is one box of a handover in this process.
func (h *LocalHost) adoptBox(bh BoxHandover) error {
	resume := resumers[bh.Spec.Kind]
	if resume == nil {
		return fmt.Errorf("isolation: box %s: a %s box is not adopted by this build", bh.ID, bh.Spec.Kind)
	}
	if len(bh.Fds) < 2 {
		return fmt.Errorf("isolation: box %s: no link descriptors", bh.ID)
	}
	files := make([]*os.File, len(bh.Fds))
	for i, fd := range bh.Fds {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return fmt.Errorf("isolation: box %s: descriptor %d: %w", bh.ID, fd, err)
		}
		syscall.CloseOnExec(fd) // this process's children never get it
		files[i] = os.NewFile(uintptr(fd), fmt.Sprintf("handover-%s-%d", bh.ID, i))
	}
	link := &pipeLink{r: files[0], w: files[1]}
	st, err := resume(bh.Driver, link, files[2:])
	if err != nil {
		return err
	}
	rs := &RemoteScope{mux: newClientMux(), owns: true}
	rs.conn.Store(&scopeConn{p: resumePeer(link, bh.Link, rs.mux.handle)})
	b := &localBox{h: h, id: bh.ID, spec: bh.Spec, pv: bh.Provided, owner: bh.Owner, via: bh.Via, created: bh.Created,
		hostname: bh.Hostname, treeResolved: bh.TreeResolved, mem: bh.Mem, diskScratch: bh.DiskScratch, st: st, scope: rs, pushed: map[TreeRef]bool{},
		ws: map[string]*hostWorkspace{}, wsPending: map[string]bool{}, res: newBoxResHost(), takesRes: h.boxTakesResources(bh.Spec)}
	for _, r := range bh.Pushed {
		b.pushed[r] = true
	}
	if len(bh.Gone) > 0 {
		b.gone = map[string]bool{}
		for _, k := range bh.Gone {
			b.gone[k] = true
		}
	}
	b.seen.Store(bh.Seen)
	if sp, err := effectiveSyscalls(b.spec.Syscalls, b.spec); err == nil && sp != nil {
		// The box agent keeps its filter; the host's barrier comes back
		// with the Spec's policy (an UpdateSyscalls made before the
		// handover is the agent's, not this record's).
		b.sys.Store(newHostSys(*sp))
	}
	// The budgeted caches it mounts are held again (the predecessor's
	// hold went with it).
	if dirs, ov := h.cacheDirs(b.owner, b.spec); len(dirs) > 0 {
		if dh, err := h.disk.hold(dirs, ov); err == nil {
			b.diskHold = dh
		}
	}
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
	b.mu.Unlock()
	h.event(Event{Kind: "box.adopt", Access: &Access{Box: b.id}})
	return nil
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
