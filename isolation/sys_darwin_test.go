package isolation

import (
	"syscall"
	"testing"
	"time"
)

// diesWithin waits on a kqueue (EVFILT_PROC, NOTE_EXIT) for pid to exit.
func diesWithin(t *testing.T, pid int, d time.Duration) bool {
	t.Helper()
	kq, err := syscall.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(kq)
	ev := []syscall.Kevent_t{{Ident: uint64(pid), Filter: syscall.EVFILT_PROC, Flags: syscall.EV_ADD | syscall.EV_ONESHOT, Fflags: syscall.NOTE_EXIT}}
	out := make([]syscall.Kevent_t, 1)
	// EINTR is retried with what is left of d (the runtime's preemption
	// signal interrupts a blocking kevent; see the Linux diesWithin). The
	// registration is re-sent: an interrupted call may not have applied it,
	// and EV_ADD on a registered event only updates it.
	deadline := time.Now().Add(d)
	for {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		ts := syscall.NsecToTimespec(left.Nanoseconds())
		n, err := syscall.Kevent(kq, ev, out, &ts)
		if err == syscall.ESRCH {
			return true // already gone
		}
		if err == syscall.EINTR && left > 0 {
			continue
		}
		return err == nil && n == 1
	}
}
