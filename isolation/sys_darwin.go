package isolation

// The macOS half (sys_linux.go explains the split). A Mac runs dun's
// client, dun-agent's root box and the far end of a Lima VM's link; it
// never runs a bwrap box, so what is box-only is a no-op here.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// limaHostNets is the Mac's addresses and on-link prefixes, for a lima
// box's egress rejects (lima.go): every interface, up or down, as
// net.Interfaces sees it here, the same reading a Linux host makes of its
// own (hostnets.go). The guest cannot read them: its interfaces are the
// VM's, and its traffic leaves through the Mac's sockets.
func limaHostNets() hostNets { return readHostNets() }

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

// fionread is FIONREAD (sys/filio.h, _IOR('f', 127, int)): the bytes a
// pipe holds unread, for a KeepBackground exec's hand-over (localexec.go,
// pipeHandover). The stdlib's syscall does not define it on darwin.
const fionread = 0x4004667f

// The process table, for the stray code (stray.go): sysctl(3), as
// golang.org/x/sys does it, with the stdlib only. kern.proc.pid.<pid> is
// one struct kinfo_proc, kern.proc.all every one; kern.procargs2.<pid> is
// argc, the exec path and the argv strings.
const (
	ctlKern       = 1
	kernArgmax    = 8
	kernProc      = 14
	kernProcAll   = 0
	kernProcPID   = 1
	kernProcargs2 = 49

	// struct kinfo_proc (sys/sysctl.h), the same on amd64 and arm64: 648
	// bytes, the offsets x/sys's ztypes_darwin_{amd64,arm64}.go give
	// (KinfoProc{Proc ExternProc; Eproc Eproc}). A length the kernel
	// returns that is not a multiple of it is a layout this code does not
	// know: an error, never a misread.
	kinfoProcSize  = 648
	kpStartSec     = 0   // kp_proc.p_starttime.tv_sec (int64)
	kpStartUsec    = 8   // kp_proc.p_starttime.tv_usec (int32)
	kpStat         = 36  // kp_proc.p_stat (int8)
	kpPID          = 40  // kp_proc.p_pid (int32)
	kpEproc        = 296 // kp_eproc
	kpPPID         = kpEproc + 264
	kpPGID         = kpEproc + 268
	sZomb          = 5 // p_stat SZOMB (sys/proc.h)
	errKinfoLayout = "isolation: sysctl kern.proc returned %d bytes, not a multiple of struct kinfo_proc's %d: a layout this build does not know"
)

// sysctlMIB is __sysctl(mib, buf): the bytes written, or, with buf nil, the
// size needed.
func sysctlMIB(mib []int32, buf []byte) (int, error) {
	n := uintptr(len(buf))
	var p unsafe.Pointer
	if len(buf) > 0 {
		p = unsafe.Pointer(&buf[0])
	}
	if _, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(p), uintptr(unsafe.Pointer(&n)), 0, 0); e != 0 {
		return int(n), e
	}
	return int(n), nil
}

func kinfoEntry(b []byte) procEntry {
	le := binary.LittleEndian // both darwin arches
	sec := int64(le.Uint64(b[kpStartSec:]))
	usec := int32(le.Uint32(b[kpStartUsec:]))
	return procEntry{
		pid:    int(int32(le.Uint32(b[kpPID:]))),
		ppid:   int(int32(le.Uint32(b[kpPPID:]))),
		pgid:   int(int32(le.Uint32(b[kpPGID:]))),
		start:  uint64(sec)*1_000_000 + uint64(usec),
		zombie: int8(b[kpStat]) == sZomb,
	}
}

// procInfo is one process from kern.proc.pid: start is its p_starttime in
// microseconds, and with the pid it names one process.
func procInfo(pid int) (procEntry, bool) {
	var b [kinfoProcSize]byte
	n, err := sysctlMIB([]int32{ctlKern, kernProc, kernProcPID, int32(pid)}, b[:])
	if err != nil || n != kinfoProcSize {
		return procEntry{}, false // gone (n == 0), or a layout not ours
	}
	e := kinfoEntry(b[:])
	return e, e.pid == pid
}

// listProcs is every process, from kern.proc.all.
func listProcs() ([]procEntry, error) {
	mib := []int32{ctlKern, kernProc, kernProcAll, 0}
	for range 8 {
		need, err := sysctlMIB(mib, nil)
		if err != nil {
			return nil, os.NewSyscallError("sysctl kern.proc.all", err)
		}
		buf := make([]byte, need+need/8+kinfoProcSize) // room for a few new processes
		n, err := sysctlMIB(mib, buf)
		if errors.Is(err, syscall.ENOMEM) {
			continue // more processes than the probe said: probe again
		}
		if err != nil {
			return nil, os.NewSyscallError("sysctl kern.proc.all", err)
		}
		if n%kinfoProcSize != 0 {
			return nil, fmt.Errorf(errKinfoLayout, n, kinfoProcSize)
		}
		out := make([]procEntry, 0, n/kinfoProcSize)
		for off := 0; off < n; off += kinfoProcSize {
			out = append(out, kinfoEntry(buf[off:off+kinfoProcSize]))
		}
		return out, nil
	}
	return nil, errors.New("isolation: sysctl kern.proc.all: the process table kept growing")
}

// procArgv is pid's argv from kern.procargs2 (nil when it cannot be read:
// another user's process, or gone).
func procArgv(pid int) []string {
	var argmax [4]byte
	if n, err := sysctlMIB([]int32{ctlKern, kernArgmax}, argmax[:]); err != nil || n != 4 {
		return nil
	}
	buf := make([]byte, binary.LittleEndian.Uint32(argmax[:]))
	n, err := sysctlMIB([]int32{ctlKern, kernProcargs2, int32(pid)}, buf)
	if err != nil || n < 4 {
		return nil
	}
	b := buf[:n]
	argc := int(int32(binary.LittleEndian.Uint32(b)))
	b = b[4:]
	i := 0
	for i < len(b) && b[i] != 0 { // the exec path
		i++
	}
	for i < len(b) && b[i] == 0 { // its padding
		i++
	}
	var argv []string
	for len(argv) < argc && i < len(b) {
		j := i
		for j < len(b) && b[j] != 0 {
			j++
		}
		argv = append(argv, string(b[i:j]))
		i = j + 1
	}
	return argv
}

// strayCheck says whether ExecSpec.KeepBackground can work here: this
// process's own kinfo_proc must read back at the size and with the pid
// this build expects.
func strayCheck() error {
	var b [kinfoProcSize]byte
	n, err := sysctlMIB([]int32{ctlKern, kernProc, kernProcPID, int32(os.Getpid())}, b[:])
	if err != nil {
		return fmt.Errorf("isolation: KeepBackground: sysctl kern.proc.pid: %v: %w", err, ErrNotImplemented)
	}
	if n != kinfoProcSize || kinfoEntry(b[:]).pid != os.Getpid() {
		return fmt.Errorf("isolation: KeepBackground: "+errKinfoLayout+": %w", n, kinfoProcSize, ErrNotImplemented)
	}
	return nil
}
