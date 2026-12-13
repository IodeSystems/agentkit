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
	ts := syscall.NsecToTimespec(d.Nanoseconds())
	n, err := syscall.Kevent(kq, ev, out, &ts)
	if err == syscall.ESRCH {
		return true // already gone
	}
	return err == nil && n == 1
}
