package isolation

// The macOS half (sys_linux.go explains the split). A Mac runs dun's
// client, dun-agent's root box and the far end of a Lima VM's link; it
// never runs a bwrap box, so what is box-only is a no-op here.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// undumpable: a box agent only runs inside a Linux box.
func undumpable() error { return nil }

// intoCgroup: macOS has no cgroups (bwrap never probes available here).
func intoCgroup(*syscall.SysProcAttr, int) {}

// waitExited blocks until pid, a child of this process, has exited, and
// leaves it a zombie (group.go says why): kqueue's NOTE_EXIT, since
// Darwin's waitid is not reliable (the Go runtime stopped using it).
// ESRCH is a pid already exited: this process owns the reap, so it is a
// zombie still. False: it could not be waited for.
func waitExited(pid int) bool {
	kq, err := syscall.Kqueue()
	if err != nil {
		return false
	}
	defer syscall.Close(kq)
	var ch, ev [1]syscall.Kevent_t
	syscall.SetKevent(&ch[0], pid, syscall.EVFILT_PROC, syscall.EV_ADD|syscall.EV_ONESHOT)
	ch[0].Fflags = syscall.NOTE_EXIT
	for {
		n, err := syscall.Kevent(kq, ch[:], ev[:], nil)
		switch {
		case err == syscall.EINTR:
			continue
		case err == syscall.ESRCH:
			return true
		case err != nil || n != 1:
			return false
		case ev[0].Flags&syscall.EV_ERROR != 0:
			return syscall.Errno(ev[0].Data) == syscall.ESRCH
		}
		return ev[0].Fflags&syscall.NOTE_EXIT != 0
	}
}

// peerUID is a unix socket peer's uid: getsockopt(SOL_LOCAL,
// LOCAL_PEERCRED) fills a struct xucred {u_int cr_version; uid_t cr_uid;
// short cr_ngroups; gid_t cr_groups[16]}.
func peerUID(fd int) (int, error) {
	const solLocal, localPeercred = 0, 1
	var x struct {
		Version uint32
		UID     uint32
		NGroups int16
		_       int16
		Groups  [16]uint32
	}
	n := uint32(unsafe.Sizeof(x))
	if _, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), solLocal, localPeercred,
		uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&n)), 0); e != 0 {
		return 0, os.NewSyscallError("getsockopt(LOCAL_PEERCRED)", e)
	}
	return int(x.UID), nil
}

// openPty opens a pseudo-terminal pair: posix_openpt, grantpt, unlockpt
// and ptsname, as their ioctls.
func openPty() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := ioctl(m.Fd(), syscall.TIOCPTYGRANT, 0); err != nil {
		m.Close()
		return nil, nil, err
	}
	if err := ioctl(m.Fd(), syscall.TIOCPTYUNLK, 0); err != nil {
		m.Close()
		return nil, nil, err
	}
	var name [128]byte
	if err := ioctl(m.Fd(), syscall.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile(strings.TrimRight(string(name[:]), "\x00"), os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

// watchNative: kqueue is the macOS way, not built yet.
func watchNative(ctx context.Context, path string, fn func(FileEvent)) error {
	return fmt.Errorf("isolation: watch on macOS: %w", ErrNotImplemented)
}
