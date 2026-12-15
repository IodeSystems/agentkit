package isolation

// Admission across processes (dogfooding gap 5): a budget of N slots that
// every process of the user on the machine agrees on, whichever session,
// repo or host started it. A LocalHost is one process's, and Health's
// pressure numbers are advice; Slots is the one thing two LocalHosts in
// two processes (or in one: see below) both obey. It came from boxrun,
// which used it to stop a dozen agent sessions running `go test ./...` at
// once at load 110 on 24 cores; boxrun now uses this one.
//
// A slot is an flock(2) on a file, <Dir>/slot-<i>. flock is the whole
// protocol because of what it does when a holder dies: the kernel drops
// the lock with the last fd of its open file description, so a holder that
// was SIGKILLed, OOM-killed or lost with its terminal frees its slot by
// itself. Nothing has to notice a dead holder, there is no lease to expire
// and no pid file to go stale; a counter in a file, or a semaphore, would
// have to be repaired after every crash. The fd is O_CLOEXEC, so a box (or
// any child the holder execs) never inherits the lock and outlives it.
//
// flock is per open file description, not per process: two Slots values in
// ONE process each open their own description of a slot file and exclude
// each other exactly as two processes do (the tests rely on it; so may a
// host that runs two LocalHosts).
//
// The holder writes who it is (SlotHolder: pid, cwd, argv, start, and for
// a LocalHost its box) into its slot file after it locks it, for Status.
// The record is only read while the slot is locked: a free slot's file
// still holds the last holder's line, and the lock, not the text, says
// whether anyone holds it.
//
// The directory is the trust boundary: it must be this user's own, 0700,
// and not a symlink (checkSlotDir), and slot files are opened O_NOFOLLOW
// and checked to be this user's regular files. Without that a slot-0
// another user planted as a symlink is followed and TRUNCATED by the next
// holder's record: any file of the victim's, emptied (boxrun had that).
//
// A box a LocalHost adopts in a keep-boxes handover (handover.go) keeps
// the slot it held: the slot's descriptor is dup'd across the exec like
// the box's own, and an flock belongs to the open file description, so
// the lock is held from the predecessor's acquire to the successor's
// release with no gap a waiter could take. Where no slot came with the
// box (a predecessor without Admission, or with another Dir or N) the
// successor takes one, and when the budget is full the box is adopted
// anyway: an upgrade never fails a running box for admission. It then
// holds an OVER slot, <Dir>/over-<i> (flock'd the same way, released the
// same way, listed by Status with Over), and every acquire counts the
// over slots held: it takes a slot only when it finds one more free than
// there are over slots held, so the over-budget box is counted and new
// acquires wait until the whole use, over slots included, is under N.
// The free ones are counted by HOLDING them (k+1 flocks at once, the
// extras let go at once): two acquirers that each only looked could both
// see the same free slot and fill the budget past N.
//
// Waiting polls (Slots.Poll) rather than blocking in flock on one file: a
// blocking flock waits for ONE slot, and the slot that frees first is any
// of N. The poll costs N non-blocking flock calls per tick, and a tick is
// far below the run time of anything worth a slot.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SlotHolder is what a slot's holder writes into its slot file, and what
// Status reads back.
type SlotHolder struct {
	Slot  int       `json:"slot"`
	PID   int       `json:"pid"`
	Cwd   string    `json:"cwd,omitempty"`
	Argv  []string  `json:"argv,omitempty"`
	Start time.Time `json:"start"`
	// Box and Kind are a LocalHost's: the box the slot is held for, once
	// it is made (Admission with AdmitForBox).
	Box  string `json:"box,omitempty"`
	Kind Kind   `json:"kind,omitempty"`
	// Over: the slot is an over slot (over-<Slot>), held by a box adopted
	// in a handover while the budget was full (see the top of slots.go).
	Over bool `json:"over,omitempty"`
	// Gone is Status's: the recorded PID is not running, yet the slot is
	// held, so the lock is held by a process that inherited the
	// description (a fork that did not exec). Never written.
	Gone bool `json:"-"`
}

// Slots is a machine-wide budget: N slot files under Dir. A process that
// passes a different N uses slots 0..N-1 of the same files: the budget is
// whatever each caller says, so give every caller the same N.
type Slots struct {
	// Dir holds the slot files. It is made (0700) when missing, and
	// refused unless it is this uid's own directory, mode 0700, not a
	// symlink. DefaultSlotsDir names one per user.
	Dir string
	// N is the number of slots, at least 1.
	N int
	// Poll is the wait between tries while every slot is taken, and the
	// RetryAfter of a TryAcquire that found none; 0 is 250ms.
	Poll time.Duration
	// OnWait, when set, is called ONCE per Acquire that has to wait, with
	// the holders it found: a log wants one line that explains the pause,
	// not one per tick.
	OnWait func(held []SlotHolder)
	// onTry, when set, runs after each round of tries that found no free
	// slot (tests count rounds with it instead of sleeping).
	onTry func()
}

const defaultSlotPoll = 250 * time.Millisecond

// DefaultSlotsDir is a per-user slot directory named name:
// $XDG_RUNTIME_DIR/<name> (per user, on a tmpfs, gone at logout, so slot
// files never outlive the sessions that could hold them), else a per-uid
// directory under the temp dir, which every process of that uid still
// agrees on and which another user can create first: the Dir checks
// refuse it then, rather than trust it.
func DefaultSlotsDir(name string) string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, name)
	}
	return filepath.Join(os.TempDir(), name+"-"+strconv.Itoa(os.Getuid()))
}

// Slot is one held slot. Release unlocks it; so does the process's death.
type Slot struct {
	Index int
	// Over: an over slot (over-<Index>), outside the N; see slots.go.
	Over bool
	mu   sync.Mutex
	f    *os.File
	h    SlotHolder
}

// Release frees the slot (nil-safe, idempotent). The record is left in the
// file: without the lock it means nothing.
func (s *Slot) Release() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close() // closing the last fd of the description drops the flock
	s.f = nil
	return err
}

// Update rewrites the holder's record (its Slot index is kept): a host
// names the box once it is made.
func (s *Slot) Update(h SlotHolder) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return errors.New("isolation: slot released")
	}
	h.Slot, h.Over = s.Index, s.Over
	s.h = h
	return writeSlotHolder(s.f, h)
}

// file is the slot's open file (nil once released): a handover dups it.
func (s *Slot) file() *os.File {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f
}

// Holder is the record the slot holds now.
func (s *Slot) Holder() SlotHolder {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.h
}

func (s Slots) path(i int) string { return filepath.Join(s.Dir, "slot-"+strconv.Itoa(i)) }

func (s Slots) overPath(i int) string { return filepath.Join(s.Dir, "over-"+strconv.Itoa(i)) }

// maxOver bounds the over slots tried: one per box adopted over a full
// budget at once.
const maxOver = 4096

func (s Slots) poll() time.Duration {
	if s.Poll > 0 {
		return s.Poll
	}
	return defaultSlotPoll
}

// Check makes Dir when it is missing and refuses a budget that would not
// mean what it says: N below 1, a relative Dir, or a Dir that is not this
// user's own 0700 directory.
func (s Slots) Check() error {
	if s.N < 1 {
		return fmt.Errorf("isolation: slots: N is %d: need at least 1", s.N)
	}
	if !filepath.IsAbs(s.Dir) {
		return fmt.Errorf("isolation: slots: Dir %q is not an absolute path", s.Dir)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("isolation: slots: %w", err)
	}
	return checkSlotDir(s.Dir)
}

// checkSlotDir refuses dir unless it is a directory (Lstat: not a
// symlink), owned by this uid, mode 0700.
func checkSlotDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("isolation: slots: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("isolation: slot dir %s: not a directory (a symlink?)", dir)
	case !ok || int(st.Uid) != os.Getuid():
		return fmt.Errorf("isolation: slot dir %s: not owned by uid %d", dir, os.Getuid())
	case fi.Mode().Perm() != 0o700:
		return fmt.Errorf("isolation: slot dir %s: mode %v, not 0700 (another user could plant slot files)", dir, fi.Mode().Perm())
	}
	return nil
}

// openSlot opens slot file p without following a link, and refuses one
// that is not this uid's regular file.
func openSlot(p string, flag int) (*os.File, error) {
	f, err := os.OpenFile(p, flag|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !fi.Mode().IsRegular():
			err = fmt.Errorf("isolation: slot file %s: not a regular file", p)
		case !ok || int(st.Uid) != os.Getuid():
			err = fmt.Errorf("isolation: slot file %s: not owned by uid %d", p, os.Getuid())
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// TryAcquire takes the first free slot without waiting. Every slot held is
// an *AtCapacityError (ErrAtCapacity) whose RetryAfter is Poll.
func (s Slots) TryAcquire(h SlotHolder) (*Slot, error) {
	slot, ok, err := s.try(h)
	if err != nil || ok {
		return slot, err
	}
	return nil, s.full()
}

func (s Slots) full() *AtCapacityError {
	hs, _ := s.Status()
	var pids []string
	for _, h := range hs {
		pids = append(pids, strconv.Itoa(h.PID))
	}
	who := ""
	if len(pids) > 0 {
		who = " (pids " + strings.Join(pids, ", ") + ")"
	}
	over := 0
	for _, h := range hs {
		if h.Over {
			over++
		}
	}
	why := fmt.Sprintf("all %d slots in %s are held%s", s.N, s.Dir, who)
	if over > 0 {
		why = fmt.Sprintf("the %d slots in %s are used, %d of them by boxes adopted over the budget%s", s.N, s.Dir, over, who)
	}
	return &AtCapacityError{Name: "slots:" + s.Dir, RetryAfter: s.poll(), Reason: why}
}

// overHeld is the number of over slots held now (a shared lock on one
// would block).
func (s Slots) overHeld() (int, error) {
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0, fmt.Errorf("isolation: slots: %w", err)
	}
	n := 0
	for _, e := range ents {
		if _, ok := overIndex(e.Name()); !ok {
			continue
		}
		f, err := openSlot(filepath.Join(s.Dir, e.Name()), os.O_RDONLY)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
			n++
		}
		f.Close()
	}
	return n, nil
}

// overIndex is i of a file named over-<i>.
func overIndex(name string) (int, bool) {
	v, ok := strings.CutPrefix(name, "over-")
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(v)
	return i, err == nil && i >= 0 && strconv.Itoa(i) == v
}

func (s Slots) try(h SlotHolder) (*Slot, bool, error) {
	if err := s.Check(); err != nil {
		return nil, false, err
	}
	if h.PID == 0 {
		h.PID = os.Getpid()
	}
	if h.Start.IsZero() {
		h.Start = time.Now()
	}
	// Every over slot held is a slot of the N in use: one more free than
	// them is needed, counted by holding them (the top of slots.go).
	over, err := s.overHeld()
	if err != nil {
		return nil, false, err
	}
	var got []*os.File
	idx := -1
	defer func() {
		for _, f := range got {
			f.Close()
		}
	}()
	for i := 0; i < s.N && len(got) <= over; i++ {
		f, err := openSlot(s.path(i), os.O_RDWR|os.O_CREATE)
		if err != nil {
			return nil, false, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return nil, false, fmt.Errorf("isolation: lock %s: %w", s.path(i), err)
		}
		if idx < 0 {
			idx = i
		}
		got = append(got, f)
	}
	if len(got) <= over {
		return nil, false, nil // the deferred close lets every one go
	}
	f := got[0]
	got = got[1:] // the extras: let go
	h.Slot, h.Over = idx, false
	if err := writeSlotHolder(f, h); err != nil {
		f.Close()
		return nil, false, err
	}
	return &Slot{Index: idx, f: f, h: h}, true, nil
}

// acquireOver takes the first free over slot: a box adopted while the
// budget is full (never waits, never refuses for the budget).
func (s Slots) acquireOver(h SlotHolder) (*Slot, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	if h.PID == 0 {
		h.PID = os.Getpid()
	}
	if h.Start.IsZero() {
		h.Start = time.Now()
	}
	for i := 0; i < maxOver; i++ {
		f, err := openSlot(s.overPath(i), os.O_RDWR|os.O_CREATE)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return nil, fmt.Errorf("isolation: lock %s: %w", s.overPath(i), err)
		}
		h.Slot, h.Over = i, true
		if err := writeSlotHolder(f, h); err != nil {
			f.Close()
			return nil, err
		}
		return &Slot{Index: i, Over: true, f: f, h: h}, nil
	}
	return nil, fmt.Errorf("isolation: slots: all %d over slots in %s are held", maxOver, s.Dir)
}

// adopt is a slot a handover carried (its file f, as dup'd across the
// exec, and where the predecessor held it), if it is one of s's: the same
// file as s's slot of that index (or over slot), with its lock still this
// description's. nil otherwise (another Dir or N): the caller lets f go.
func (s Slots) adopt(f *os.File, dir string, index int, over bool, h SlotHolder) *Slot {
	if filepath.Clean(dir) != filepath.Clean(s.Dir) || index < 0 || (!over && index >= s.N) || s.Check() != nil {
		return nil
	}
	p := s.path(index)
	if over {
		p = s.overPath(index)
	}
	want, err := os.Lstat(p)
	if err != nil {
		return nil
	}
	got, err := f.Stat()
	if err != nil || !got.Mode().IsRegular() || !os.SameFile(want, got) {
		return nil
	}
	// The lock is this description's: taking it again is a no-op, and
	// it would block only if another description held it.
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil
	}
	h.Slot, h.Over = index, over
	_ = writeSlotHolder(f, h) // for diagnosis: a failed write keeps the slot
	return &Slot{Index: index, Over: over, f: f, h: h}
}

// Acquire takes a slot, waiting for one while all are held, until ctx is
// done (its error, wrapped: errors.Is(err, context.Canceled)). OnWait is
// called once, when the wait starts.
func (s Slots) Acquire(ctx context.Context, h SlotHolder) (*Slot, error) {
	said := false
	var tick *time.Ticker
	defer func() {
		if tick != nil {
			tick.Stop()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("isolation: waiting for a slot in %s: %w", s.Dir, context.Cause(ctx))
		}
		slot, ok, err := s.try(h)
		if err != nil || ok {
			return slot, err
		}
		if !said && s.OnWait != nil {
			hs, _ := s.Status()
			s.OnWait(hs)
		}
		said = true
		if s.onTry != nil {
			s.onTry()
		}
		if tick == nil {
			tick = time.NewTicker(s.poll())
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
		}
	}
}

// Status is the slots held now, each with its holder's record, then the
// over slots held (Over set). A slot is
// held when a shared lock on it would block; its record is then read. A
// slot whose record cannot be parsed (its holder is between lock and
// write) is listed with its index only. A missing Dir is no holder.
func (s Slots) Status() ([]SlotHolder, error) {
	var out []SlotHolder
	if _, err := os.Lstat(s.Dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := checkSlotDir(s.Dir); err != nil {
		return nil, err
	}
	for i := 0; i < s.N; i++ {
		f, err := openSlot(s.path(i), os.O_RDONLY)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			f.Close() // free: whatever the file says is a past holder
			continue
		}
		h := SlotHolder{Slot: i}
		if line, rerr := bufio.NewReader(f).ReadString('\n'); rerr == nil || line != "" {
			_ = json.Unmarshal([]byte(line), &h)
			h.Slot = i
		}
		f.Close()
		if h.PID > 0 && errors.Is(syscall.Kill(h.PID, 0), syscall.ESRCH) {
			h.Gone = true
		}
		out = append(out, h)
	}
	ents, err := os.ReadDir(s.Dir)
	if err != nil {
		return out, err
	}
	for _, e := range ents {
		i, ok := overIndex(e.Name())
		if !ok {
			continue
		}
		f, err := openSlot(s.overPath(i), os.O_RDONLY)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		if syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) == nil {
			f.Close()
			continue
		}
		h := SlotHolder{}
		if line, rerr := bufio.NewReader(f).ReadString('\n'); rerr == nil || line != "" {
			_ = json.Unmarshal([]byte(line), &h)
		}
		f.Close()
		h.Slot, h.Over = i, true
		if h.PID > 0 && errors.Is(syscall.Kill(h.PID, 0), syscall.ESRCH) {
			h.Gone = true
		}
		out = append(out, h)
	}
	return out, nil
}

func writeSlotHolder(f *os.File, h SlotHolder) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.WriteAt(append(b, '\n'), 0)
	return err
}

// AdmissionHold is how long an admitted Acquire (or Command) keeps its
// slot.
type AdmissionHold string

const (
	// AdmitForBox (the default, ""): from before the box starts until
	// its release (Release, its main's exit, its orphan timer, Close),
	// so N is the number of boxes alive at once. Right for heavy boxes (a
	// test run), whose cost is their whole life.
	AdmitForBox AdmissionHold = "box"
	// AdmitForStart: only while the box starts, released when Acquire (or
	// Command) returns, so N bounds the starts at once (a thundering herd
	// of image pulls, overlay setups), not the boxes.
	AdmitForStart AdmissionHold = "start"
)

// Admission is opt-in admission control across processes, at
// LocalHost.Acquire (LocalHostConfig.Admission) and Command
// (CommandOptions.Admission). nil: none.
//
// A box handed over to a successor process (a keep-boxes upgrade,
// handover.go) keeps its slot: the slot's descriptor rides the exec. A
// box that came with none, under a successor whose Admission holds slots
// for boxes, takes one, or an over slot when the budget is full: adopted
// anyway, and counted, so new acquires wait (the top of slots.go).
type Admission struct {
	Slots Slots
	Hold  AdmissionHold
	// Wait: an Acquire waits for a slot (respecting its ctx). false (the
	// default): a full budget is an *AtCapacityError at once, with
	// RetryAfter, like any other capacity refusal.
	Wait bool
}

func (a *Admission) check() error {
	if a == nil {
		return nil
	}
	switch a.Hold {
	case "", AdmitForBox, AdmitForStart:
	default:
		return fmt.Errorf("isolation: Admission.Hold %q is not box or start", a.Hold)
	}
	return a.Slots.Check()
}

func (a *Admission) forBox() bool { return a != nil && a.Hold != AdmitForStart }

// admit takes a slot for h under a; nil, nil with no Admission.
func (a *Admission) admit(ctx context.Context, h SlotHolder) (*Slot, error) {
	if a == nil {
		return nil, nil
	}
	if a.Wait {
		return a.Slots.Acquire(ctx, h)
	}
	return a.Slots.TryAcquire(h)
}

// processHolder is this process's record: pid, cwd, argv, now.
func processHolder() SlotHolder {
	cwd, _ := os.Getwd()
	return SlotHolder{PID: os.Getpid(), Cwd: cwd, Argv: os.Args, Start: time.Now()}
}
