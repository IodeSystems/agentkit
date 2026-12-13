package isolation

// Holding a box still while its changes are read (Release with Apply).
//
// A pushed tree's changes are read by the box agent while the rest of the
// box could keep running: a process that swaps a changed file for a FIFO,
// grows one mid-copy, or stops the agent (kill -STOP: the same uid, in the
// same pid namespace) could hang the read, and with it a Release that never
// ends and a box that is never killed (the review's H3). Three things hold:
//
//   - the read itself cannot be made to block or fail on a file
//     (localfs.go: O_NONBLOCK|O_NOFOLLOW opens, dev/ino checked, sizes cut
//     to what fstat said);
//   - the host's read has a deadline (ReleaseOptions.ApplyTimeout), and a
//     read that misses it, or fails, releases the box anyway, its report
//     naming the tree (CleanupReport.ChangesLost);
//   - before the read the box agent STOPS every other process in the box
//     (box.quiesce), and continues them after it, so the box's runtime
//     resources are still released by their verbs as before. kill(-1, ...)
//     from inside the box's pid namespace reaches every process in it and
//     in any namespace nested in it, and never its init or the caller.
//     SIGSTOP cannot be caught or ignored. It is sent three times: a
//     process forking during one sweep is reached by the next.
//
// The agent sends it only when it is provably the box's first process (pid
// 1 of its own namespace, or pid 2 under bwrap's init, or docker --init's):
// a box agent run on the host itself (KindHost) or in a guest without a pid
// namespace of its own (lima) would stop every process of the person's, and
// there it answers ErrNotImplemented. The host then reads without it: the
// first two still hold.

import (
	"fmt"
	"os"
	"syscall"
)

// quiesceBox stops (stop) or continues every other process in this box's
// pid namespace.
func quiesceBox(stop bool) error {
	if !boxFirstProcess(os.Getpid(), os.Getppid()) {
		return fmt.Errorf("%w: box.quiesce outside a pid namespace of the box's own", ErrNotImplemented)
	}
	sig := syscall.SIGCONT
	n := 1
	if stop {
		sig, n = syscall.SIGSTOP, 3
	}
	for range n {
		if err := syscall.Kill(-1, sig); err != nil && err != syscall.ESRCH {
			return err
		}
	}
	return nil
}

// boxFirstProcess is whether pid/ppid say this process started its pid
// namespace: its init, or init's first child (bwrap, docker --init).
func boxFirstProcess(pid, ppid int) bool {
	return pid == 1 || (pid == 2 && ppid == 1)
}
