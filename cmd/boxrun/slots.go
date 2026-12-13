//go:build linux

package main

// The machine-wide slot budget. Every boxrun on the machine, whichever
// session, repo or agent started it, takes one of N slots before its
// command runs, so N heavy commands run at once and the rest wait their
// turn instead of all running at once at load 110.
//
// A slot is an flock(2) on a file, $XDG_RUNTIME_DIR/boxrun/slot-<i>. flock
// is the whole protocol because of what it does when a holder dies: the
// kernel drops the lock with the last fd, so a boxrun that was SIGKILLed,
// OOM-killed or lost with its terminal frees its slot by itself. Nothing
// has to notice a dead holder, there is no lease to expire and no pid file
// to go stale. A counter in a file, or a semaphore, would have to be
// repaired after every crash.
//
// The holder writes who it is (pid, cwd, argv, start) into its slot file
// after it locks it, for -status. The record is only read while the slot
// is locked: a free slot's file still holds the last holder's line, and
// the lock, not the text, says whether anyone holds it.
//
// Waiting polls (Slots.Poll) rather than blocking in flock on one file:
// a blocking flock waits for ONE slot, and the slot that frees first is
// any of N. The poll costs N non-blocking flock calls per tick, and a
// tick is far below the run time of anything worth a slot.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Holder is what a slot's holder writes into its slot file.
type Holder struct {
	Slot  int       `json:"slot"`
	PID   int       `json:"pid"`
	Cwd   string    `json:"cwd"`
	Argv  []string  `json:"argv"`
	Start time.Time `json:"start"`
}

// Slots is the budget: N slot files under Dir.
type Slots struct {
	Dir string
	N   int
	// Poll is the wait between tries while every slot is taken; 0 is
	// defaultPoll.
	Poll time.Duration
	// onTry, when set, runs after each round of tries that found no free
	// slot (tests count rounds with it instead of sleeping).
	onTry func()
}

const defaultPoll = 250 * time.Millisecond

// Slot is one held slot. Release unlocks it; so does the process's death.
type Slot struct {
	Index int
	f     *os.File
}

// Release frees the slot. The record is left in the file: without the
// lock it means nothing (see the file comment).
func (s *Slot) Release() error {
	if s == nil || s.f == nil {
		return nil
	}
	err := s.f.Close() // closing the last fd drops the flock
	s.f = nil
	return err
}

// defaultSlotDir is $XDG_RUNTIME_DIR/boxrun: per user, on a tmpfs, gone at
// logout, so slot files never outlive the sessions that could hold them.
// Without XDG_RUNTIME_DIR (a bare cron job) it is a per-uid directory
// under the temp dir, which every process of that uid still agrees on,
// and which any other user can create first: so whichever it is, check
// refuses a directory that is not this user's own, 0700, and no symlink
// (privateDir), and slot files are opened O_NOFOLLOW. Before, a slot-0
// another user planted as a symlink was followed and TRUNCATED by the
// next boxrun (writeHolder): any file of the victim's, emptied.
func defaultSlotDir(getenv func(string) string) string {
	if d := getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "boxrun")
	}
	return filepath.Join(os.TempDir(), "boxrun-"+strconv.Itoa(os.Getuid()))
}

func (s Slots) path(i int) string { return filepath.Join(s.Dir, "slot-"+strconv.Itoa(i)) }

func (s Slots) check() error {
	if s.N < 1 {
		return fmt.Errorf("boxrun: %d slots: need at least 1", s.N)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return privateDir(s.Dir)
}

// privateDir refuses dir unless it is a directory (Lstat: not a
// symlink), owned by this uid, mode 0700.
func privateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("boxrun: slot dir %s: not a directory (a symlink?)", dir)
	case !ok || int(st.Uid) != os.Getuid():
		return fmt.Errorf("boxrun: slot dir %s: not owned by uid %d", dir, os.Getuid())
	case fi.Mode().Perm() != 0o700:
		return fmt.Errorf("boxrun: slot dir %s: mode %v, not 0700 (another user could plant slot files)", dir, fi.Mode().Perm())
	}
	return nil
}

// TryAcquire takes the first free slot without waiting; ok is false when
// every slot is held.
func (s Slots) TryAcquire(h Holder) (slot *Slot, ok bool, err error) {
	if err := s.check(); err != nil {
		return nil, false, err
	}
	for i := 0; i < s.N; i++ {
		f, err := os.OpenFile(s.path(i), os.O_RDWR|os.O_CREATE|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, false, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return nil, false, fmt.Errorf("boxrun: lock %s: %w", s.path(i), err)
		}
		h.Slot = i
		if err := writeHolder(f, h); err != nil {
			f.Close()
			return nil, false, err
		}
		return &Slot{Index: i, f: f}, true, nil
	}
	return nil, false, nil
}

// Acquire takes a slot, waiting for one when all are held. It says so on
// waitMsg ONCE, with the count it found, and not again however long it
// waits: an agent reading a log wants one line that explains the pause,
// not one per tick. done ends the wait (a signal to boxrun).
func (s Slots) Acquire(h Holder, waitMsg io.Writer, done <-chan struct{}) (*Slot, error) {
	poll := s.Poll
	if poll <= 0 {
		poll = defaultPoll
	}
	said := false
	var tick *time.Ticker
	for {
		slot, ok, err := s.TryAcquire(h)
		if err != nil || ok {
			if tick != nil {
				tick.Stop()
			}
			return slot, err
		}
		if !said && waitMsg != nil {
			hs, _ := s.Status()
			fmt.Fprintf(waitMsg, "boxrun: waiting for a slot (%d running)\n", len(hs))
			said = true
		}
		if s.onTry != nil {
			s.onTry()
		}
		if tick == nil {
			tick = time.NewTicker(poll)
		}
		select {
		case <-tick.C:
		case <-done:
			tick.Stop()
			return nil, errors.New("boxrun: canceled while waiting for a slot")
		}
	}
}

// Status is the slots held now, each with its holder's record. A slot is
// held when a shared lock on it would block; its record is then read. A
// slot whose record cannot be parsed (its holder is between lock and
// write) is listed with its index only.
func (s Slots) Status() ([]Holder, error) {
	var out []Holder
	if _, err := os.Lstat(s.Dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := privateDir(s.Dir); err != nil {
		return nil, err
	}
	for i := 0; i < s.N; i++ {
		f, err := os.OpenFile(s.path(i), os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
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
		h := Holder{Slot: i}
		if line, rerr := bufio.NewReader(f).ReadString('\n'); rerr == nil || line != "" {
			_ = json.Unmarshal([]byte(line), &h)
			h.Slot = i
		}
		f.Close()
		out = append(out, h)
	}
	return out, nil
}

func writeHolder(f *os.File, h Holder) error {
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

// writeStatus prints holders as -status does: one line per held slot.
func writeStatus(w io.Writer, s Slots, hs []Holder) {
	fmt.Fprintf(w, "%d of %d slots held (%s)\n", len(hs), s.N, s.Dir)
	for _, h := range hs {
		start := "?"
		if !h.Start.IsZero() {
			start = h.Start.Local().Format(time.DateTime) + " (" + time.Since(h.Start).Round(time.Second).String() + ")"
		}
		fmt.Fprintf(w, "slot %d  pid %d  started %s  cwd %s  cmd %s\n", h.Slot, h.PID, start, h.Cwd, strings.Join(h.Argv, " "))
	}
}
