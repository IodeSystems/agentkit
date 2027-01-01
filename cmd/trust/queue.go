package main

// queue.go: `trust exec --drain DIR` and `trust exec --watch DIR`, a
// root-side claimer that needs no sudo caller. A requester that may not
// sudo (dun's gateway runs as its own user with NoNewPrivileges) hands an
// approved run to root by creating a file in a directory; root's exec
// takes each entry and runs it through execGrant, the path `sudo trust
// exec ID` takes. --drain is one pass, for a systemd path unit
// (DirectoryNotEmpty) or launchd's QueueDirectories; --watch is a loop
// (inotify on Linux, a poll elsewhere: queue_linux.go, queue_other.go).
//
// An entry is a file named by the grant's id (trust.GrantIDRE), empty or
// holding that id (one trailing newline allowed), at most queueEntryMax
// bytes: dun's gateway writes an empty file, `echo ID > DIR/ID` works too.
// The name is the only thing exec takes from it; the contents are checked
// only so that a file that is something else is refused, not run.
//
// The security argument. The queue is untrusted input: whoever can create
// a file in DIR is a requester, exactly as whoever may run `sudo trust exec
// *` is one, and the directory's mode is that sudoers line (dun: root:USER
// 1730, the gateway's user adds names and can list or remove none). What
// such a writer can do is no more than a hostile sudo caller can:
//
//   - exec takes a grant id and nothing else, from the entry's NAME,
//     checked against GrantIDRE before anything else is done with it: it
//     cannot be an option, a path or text that reaches a terminal unquoted.
//     A sudo caller could pass any id too.
//   - Everything that decides whether and what runs is execGrant's, as for
//     sudo: the claim from trust over the pinned link, the grant's
//     signature by a pinned key within its scope, the script's sha256, the
//     host, the window, allow, run_as, the secret names, and the used
//     record (an id or a nonce seen before is refused). The queue loosens
//     none of them: an entry for a grant trust did not approve, or one
//     already run, fails there, as `sudo trust exec ID` would.
//   - The entry is opened O_NOFOLLOW|O_NONBLOCK after an Lstat says it is
//     a regular file, and the open file must be the same one (dev, inode)
//     and still regular: a link cannot point root's read at another file,
//     and a FIFO or device swapped in cannot block or feed the drain. Its
//     size is capped before and while it is read.
//   - It is removed BEFORE execGrant runs, and not run if it cannot be
//     removed: an entry runs at most once from the queue (two drains at
//     once: the one whose remove succeeds runs it), and a run that hangs
//     or crashes is not retried by the next pass. A refused entry
//     (a name that is not an id, a link, a directory, an oversize or
//     foreign file) is removed too, so a path unit is not retriggered by
//     it forever; a non-empty directory cannot be removed and is left,
//     logged, never descended into.
//   - As root, DIR must be exec-link.json's "queue", as the config is the
//     fixed path only: sudo lets its caller pass any argument, and
//     `--drain /etc` would remove /etc's files that are not entries. DIR
//     itself must be the expected owner's (root's), not a link, not
//     writable by every user, with every directory above it root's
//     (ancestorsSafe): one another user could swap is their queue.
//
// What the queue adds over sudo is reach: a writer of DIR need not be in
// sudoers. That is the point (the gateway has no sudo), and the cost is
// bounded by the above: it can make root claim ids, which costs a link
// round trip each, and nothing runs that trust did not sign for this host.
//
// --serve (trust pushing approved runs to the host over the link) needs a
// new RPC and is deferred (plan/plan.md).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// queueEntryMax is the most bytes an entry may hold: an id is at most 64
// hex characters, and a newline.
const queueEntryMax = 128

// queueEvents says when the queue may have changed. Wait returns nil when
// a pass is worth making (an entry arrived, a rescan is due, events were
// lost), ctx.Err() when ctx is done, and any other error when the watch
// itself is gone (the directory was removed or moved): exec exits, and its
// service manager restarts it on the directory as it now is.
type queueEvents interface {
	Wait(ctx context.Context) error
	Close() error
}

// checkQueueDir refuses a queue directory that is a link, not a
// directory, not the expected owner's, or writable by every user, or one
// with a directory above it another user could swap.
func checkQueueDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s: a link; name the directory itself", dir)
	case !fi.IsDir():
		return fmt.Errorf("%s: not a directory", dir)
	case !ok || int(st.Uid) != expectedOwner():
		return fmt.Errorf("%s: not owned by uid %d", dir, expectedOwner())
	case fi.Mode().Perm()&0o002 != 0:
		return fmt.Errorf("%s: mode %v: writable by every user (the group is the requesters')", dir, fi.Mode().Perm())
	}
	return ancestorsSafe(filepath.Dir(dir))
}

// queueDir is the directory --drain or --watch may read: as root, only
// exec-link.json's queue.
func queueDir(cfg trust.ExecConfig, dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("the queue %q: an absolute path", dir)
	}
	dir = filepath.Clean(dir)
	if geteuid() == 0 {
		if cfg.Queue == "" {
			return "", fmt.Errorf(`as root, the queue is %s's "queue", and it names none`, defaultExecConfig)
		}
		if dir != filepath.Clean(cfg.Queue) {
			return "", fmt.Errorf(`as root, the queue is %s's "queue" (%s) only`, defaultExecConfig, cfg.Queue)
		}
	}
	return dir, checkQueueDir(dir)
}

// readEntry checks entry name in dir and returns the grant id it names.
func readEntry(dir, name string) (string, error) {
	if !trust.GrantIDRE.MatchString(name) {
		return "", errors.New("not a grant id")
	}
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return "", errors.New("a link, not a file")
	case fi.IsDir():
		return "", errors.New("a directory, not a file")
	case !fi.Mode().IsRegular():
		return "", fmt.Errorf("not a regular file (%v)", fi.Mode().Type())
	case fi.Size() > queueEntryMax:
		return "", fmt.Errorf("%d bytes: an entry holds at most %d", fi.Size(), queueEntryMax)
	}
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		return "", errors.New("replaced while it was read")
	}
	b, err := io.ReadAll(io.LimitReader(f, queueEntryMax+1))
	if err != nil {
		return "", err
	}
	if len(b) > queueEntryMax {
		return "", fmt.Errorf("over %d bytes", queueEntryMax)
	}
	if body := strings.TrimSuffix(string(b), "\n"); body != "" && body != name {
		return "", errors.New("holds something other than its own id")
	}
	return name, nil
}

// drainQueue takes every entry in dir (queueDir checked it) and hands each
// good one to execGrant, each outcome to report. A pass reads the
// directory, removes each entry and runs the ones that are grant ids; it
// passes again until one removes nothing, so entries added during a run
// are taken before it returns. Before the first pass it resends the
// reports an earlier run spooled (resendBeforeDrain), so each --watch pass
// does too. A refused entry's outcome has no ID and the
// reason in Error, its name quoted. The error is the directory's, not a
// run's: a refused or failed run is an outcome.
func drainQueue(cfg trust.ExecConfig, dir string, d execDeps, report func(execOutcome)) error {
	resendBeforeDrain(cfg, d) // what trust could not take before, first (unreported.go)
	for {
		if err := checkQueueDir(dir); err != nil {
			return err
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		removed := 0
		for _, e := range ents {
			name := e.Name()
			id, bad := readEntry(dir, name)
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue // another drain took it
				}
				if bad == nil {
					bad = fmt.Errorf("not run: it could not be removed first: %v", err)
				} else {
					bad = fmt.Errorf("%v; left in the queue: %v", bad, err)
				}
				report(refusedEntry(name, bad))
				continue
			}
			removed++
			if bad != nil {
				report(refusedEntry(name, bad))
				continue
			}
			report(execGrant(cfg, id, d))
		}
		if removed == 0 {
			return nil
		}
	}
}

func refusedEntry(name string, err error) execOutcome {
	return execOutcome{State: "error", LiftResult: trust.LiftResult{ExitCode: -1, Error: fmt.Sprintf("queue entry %q: refused: %v", name, err)}}
}

// watchQueue drains dir, then again each time ev says it may have
// changed, until ctx is done (nil) or the watch or the directory fails.
// ev is open before the first pass, so an entry made during it is not
// missed.
func watchQueue(ctx context.Context, cfg trust.ExecConfig, dir string, d execDeps, ev queueEvents, report func(execOutcome)) error {
	defer ev.Close()
	for {
		if err := drainQueue(cfg, dir, d, report); err != nil {
			return err
		}
		if err := ev.Wait(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// pollEvents is the watch where the kernel has no inotify (or it could not
// be had): a pass every interval. after is time.After (tests: a channel).
type pollEvents struct {
	every time.Duration
	after func(time.Duration) <-chan time.Time
}

// queuePoll is the poll's interval: an entry waits at most this long.
const queuePoll = 2 * time.Second

func newPollEvents() pollEvents { return pollEvents{every: queuePoll, after: time.After} }

func (p pollEvents) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.after(p.every):
		return nil
	}
}

func (pollEvents) Close() error { return nil }
