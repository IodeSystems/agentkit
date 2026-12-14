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
	ts := syscall.NsecToTimespec(d.Nanoseconds())
	n, _, _ := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
	return n == 1
}
