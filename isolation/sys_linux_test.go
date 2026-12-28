package isolation

import (
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// diesWithin waits on a pidfd for pid to exit.
func diesWithin(t *testing.T, pid int, d time.Duration) bool {
	t.Helper()
	const sysPidfdOpen = 434
	fd, _, e := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if e != 0 {
		return e == syscall.ESRCH // already gone
	}
	defer syscall.Close(int(fd))
	pfd := struct {
		fd             int32
		events, revent int16
	}{int32(fd), 1 /* POLLIN */, 0}
	// ppoll, not poll: arm64 Linux has no poll syscall (a Lima guest).
	// EINTR is retried with what is left of d: the Go runtime's preemption
	// signal (SIGURG) interrupts a blocking ppoll, and far more often under
	// -race. Read as "still alive", it failed a test in 0.15s that allows 5s.
	deadline := time.Now().Add(d)
	for {
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		ts := syscall.NsecToTimespec(left.Nanoseconds())
		n, _, e := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
		if e == syscall.EINTR && left > 0 {
			continue
		}
		return e == 0 && n == 1
	}
}
