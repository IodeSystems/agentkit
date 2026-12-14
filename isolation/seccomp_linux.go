//go:build linux

package isolation

// The kernel side of a box's filter: what this kernel supports, the
// trampoline that installs a filter on an exec's process, and the
// listener the box agent answers its denials on.
//
// The trampoline is the agent's own binary re-executed
// (`<agent> seccomp-exec <bin> -- <argv...>`, boxagent.go) FROM THE
// DESCRIPTOR the agent opened at its start (fd 4 in the child,
// /proc/self/fd/4), never by path: the box can rename and replace any
// path it can write, and a trampoline it planted would install nothing
// (secreview-3 C1). The box cannot reach the agent's descriptors
// (undumpable: boxagent.go). Go cannot run
// code between fork and exec, and a filter can only be installed by the
// process it binds. It reads the program from fd 3 (a SOCK_SEQPACKET pair
// with the agent), locks its thread, sets PR_SET_NO_NEW_PRIVS, installs
// the filter with SECCOMP_FILTER_FLAG_NEW_LISTENER, sends the listener fd
// back over fd 3 (SCM_RIGHTS), and execve's the command on the same
// thread: the kernel ends the trampoline's other threads (never
// filtered: a filter binds the thread that installed it, and the thread
// that execs is the one the command becomes). Between the install and
// the execve it makes only raw system calls on memory prepared before,
// so nothing it does can trap on the filter it is handing over
// (sysBootstrap says which calls a policy may never deny for that).
//
// The listener fd travels in the socket's queue: a call the command
// traps before the agent took the fd waits in the kernel and is answered
// once the agent reads it. If the agent dies, every trapped call fails
// with ENOSYS (the kernel's answer with no listener): fine in enforce, a
// failure in observe. The agent is the box's first process, so its death
// is the box's end in every kind; a listener that fails while the agent
// lives closes its fd at once (never a trapped call left waiting) and is
// reported (sys.listener-lost).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	prSetNoNewPrivs          = 38
	prGetSeccomp             = 21
	secSetModeFilter         = 1
	secGetActionAvail        = 2
	secFlagNewListener       = 1 << 3
	secUserNotifFlagContinue = 1

	// SECCOMP_IOCTL_NOTIF_RECV / _SEND / _ID_VALID: _IOWR('!', 0, struct
	// seccomp_notif (80 bytes)), _IOWR('!', 1, struct seccomp_notif_resp
	// (24)), _IOW('!', 2, __u64). One encoding on x86_64 and aarch64.
	ioctlNotifRecv    = 0xc0502100
	ioctlNotifSend    = 0xc0182101
	ioctlNotifIDValid = 0x40082102
)

// sysNrHere is name's number on this machine.
func sysNrHere(name string) uintptr {
	return uintptr(sysTable(sysArchOf(runtime.GOARCH))[name])
}

// sysSupportHere is what this kernel can do for a filter: seccomp
// filters at all, user notification (SECCOMP_GET_ACTION_AVAIL of
// SECCOMP_RET_USER_NOTIF: Linux 5.0) and the continue reply observe needs
// (Linux 5.5: no call asks for it, so the release says).
func sysSupportHere() sysSupport {
	s := sysSupport{Arch: sysArchOf(runtime.GOARCH)}
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		s.Kernel = utsString(u.Release[:])
	}
	if s.Arch == "" {
		s.Why = "no system-call table for " + runtime.GOARCH
		return s
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetSeccomp, 0, 0); e != 0 {
		s.Why = "this kernel has no seccomp (PR_GET_SECCOMP: " + e.Error() + ")"
		return s
	}
	s.Seccomp = true
	act := uint32(secRetUserNotif)
	if _, _, e := syscall.RawSyscall(sysNrHere("seccomp"), secGetActionAvail, 0, uintptr(unsafe.Pointer(&act))); e == 0 {
		s.Notify = true
		s.Continue = kernelAtLeast(s.Kernel, 5, 5)
	}
	return s
}

func utsString(b []int8) string {
	var sb strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

func kernelAtLeast(rel string, maj, min int) bool {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return false
	}
	a, err1 := strconv.Atoi(parts[0])
	bs := parts[1]
	for i, c := range bs {
		if c < '0' || c > '9' {
			bs = bs[:i]
			break
		}
	}
	b, err2 := strconv.Atoi(bs)
	if err1 != nil || err2 != nil {
		return false
	}
	return a > maj || (a == maj && b >= min)
}

// sockFprog is struct sock_fprog on a 64-bit arch.
type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *bpfInsn
}

// seccompExecMain is `<agent> seccomp-exec <bin> -- <argv...>`: the
// trampoline. It never returns.
func seccompExecMain(args []string) {
	runtime.LockOSThread()
	const link = sysLinkFd
	fail := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		_, _ = syscall.SendmsgN(link, []byte("E"+msg), nil, nil, 0)
		fmt.Fprintln(os.Stderr, "isolation: syscall filter:", msg)
		os.Exit(ExitBootstrap)
	}
	if len(args) < 3 || args[1] != "--" {
		fail("trampoline argv: %q", args)
	}
	bin, argv := args[0], args[2:]
	buf := make([]byte, 8*bpfMaxInsns+16)
	n, _, _, _, err := syscall.Recvmsg(link, buf, nil, 0)
	if err != nil || n < 1+8 {
		fail("no filter from the agent (%d bytes, %v)", n, err)
	}
	notify := buf[0]&1 != 0
	prog, err := bpfFromBytes(buf[1:n])
	if err != nil {
		fail("%v", err)
	}
	syscall.CloseOnExec(link)
	// The agent's executable (sysSelfFd), this binary: the command never
	// gets it. It is still open for the execve itself, which is how a
	// canary is run from it (sysSelfPath) and not from a path in the box.
	syscall.CloseOnExec(sysSelfFd)
	binp, err := syscall.BytePtrFromString(bin)
	if err != nil {
		fail("%v", err)
	}
	argvp, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		fail("%v", err)
	}
	envp, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		fail("%v", err)
	}
	// Everything the install-to-execve stretch touches is made here:
	// after the install, no allocation, no Go library call.
	fprog := sockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	oob := syscall.UnixRights(0)
	fdAt := syscall.CmsgLen(0)
	tag := []byte{'N'}
	if notify {
		tag[0] = 'L'
	}
	iov := syscall.Iovec{Base: &tag[0]}
	iov.SetLen(1)
	var msg syscall.Msghdr
	msg.Iov = &iov
	msg.Iovlen = 1
	if notify {
		msg.Control = &oob[0]
		msg.SetControllen(len(oob))
	}
	errNoent := []byte("isolation: exec " + bin + ": no such file\n")
	errExec := []byte("isolation: exec " + bin + ": refused (permission, format, or the filter)\n")
	flags := uintptr(0)
	if notify {
		flags = secFlagNewListener
	}
	seccompNr, sendmsgNr := sysNrHere("seccomp"), sysNrHere("sendmsg")
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		fail("PR_SET_NO_NEW_PRIVS: %v", e)
	}
	fd, _, e := syscall.RawSyscall(seccompNr, secSetModeFilter, flags, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		fail("seccomp(SECCOMP_SET_MODE_FILTER): %v", e)
	}
	// From here, raw calls only.
	if notify {
		binary.LittleEndian.PutUint32(oob[fdAt:], uint32(fd))
	}
	if _, _, e := syscall.RawSyscall(sendmsgNr, link, uintptr(unsafe.Pointer(&msg)), 0); e != 0 {
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, ExitBootstrap, 0, 0)
	}
	_, _, e = syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(binp)), uintptr(unsafe.Pointer(&argvp[0])), uintptr(unsafe.Pointer(&envp[0])))
	code, m := uintptr(126), errExec
	if e == syscall.ENOENT {
		code, m = 127, errNoent
	}
	syscall.RawSyscall(syscall.SYS_WRITE, 2, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)))
	syscall.RawSyscall(syscall.SYS_EXIT_GROUP, code, 0, 0)
	runtime.KeepAlive(prog)
	runtime.KeepAlive(fprog)
	runtime.KeepAlive(argvp)
	runtime.KeepAlive(envp)
	runtime.KeepAlive(oob)
	runtime.KeepAlive(tag)
	os.Exit(int(code))
}

// seccompCanaryMain is `<agent> seccomp-canary <nr> <arg0>`: it makes the
// one call and prints the errno it got (0: it ran), the guarantee's
// measurement (seccomphost.go). Every candidate is harmless with these
// arguments (zero pointers, a flags word).
func seccompCanaryMain(args []string) {
	if len(args) == 1 && args[0] == sysCanaryFilters {
		// The stacking check: this process's filter count.
		b, _ := os.ReadFile("/proc/self/status")
		n := -1
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Seccomp_filters:"); ok {
				n = atoiOr(strings.TrimSpace(v), -1)
			}
		}
		fmt.Println(n)
		os.Exit(0)
	}
	if len(args) != 2 {
		os.Exit(2)
	}
	nr, err1 := strconv.ParseUint(args[0], 10, 32)
	a0, err2 := strconv.ParseUint(args[1], 10, 64)
	if err1 != nil || err2 != nil {
		os.Exit(2)
	}
	runtime.LockOSThread()
	_, _, e := syscall.RawSyscall6(uintptr(nr), uintptr(a0), 0, 0, 0, 0, 0)
	fmt.Println(int(e))
	os.Exit(0)
}

// sysOpenSelf opens the running executable: /proc/self/exe is the inode
// this process was started from, not a path that may have moved since.
// Close-on-exec: it reaches a child only through ExtraFiles.
func sysOpenSelf() (*os.File, error) {
	return os.Open("/proc/self/exe")
}

// sysSocketpair is the trampoline's link: the agent's end, and the end fd
// 3 becomes in the child.
func sysSocketpair() (agent int, child *os.File, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, nil, err
	}
	return fds[0], os.NewFile(uintptr(fds[1]), "seccomp-link"), nil
}

// sysSendProgram writes the program for the trampoline to read.
func sysSendProgram(fd int, prog []bpfInsn, notify bool) error {
	b := []byte{0}
	if notify {
		b[0] = 1
	}
	return syscall.Sendmsg(fd, append(b, bpfBytes(prog)...), nil, nil, 0)
}

// sysRecvListener waits (up to timeout) for the trampoline's answer: the
// listener fd ('L'), none ('N': the RET_ERRNO fallback), or why it failed.
func sysRecvListener(fd int, timeout time.Duration) (int, error) {
	pfd := []pollFd{{fd: int32(fd), events: pollIn}}
	if ok, err := ppoll(pfd, timeout); err != nil {
		return -1, err
	} else if !ok {
		return -1, errors.New("the trampoline did not hand its listener over in " + timeout.String())
	}
	buf := make([]byte, 4096)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := syscall.Recvmsg(fd, buf, oob, syscall.MSG_CMSG_CLOEXEC)
	if err != nil {
		return -1, err
	}
	switch {
	case n == 0:
		return -1, errors.New("the trampoline ended before installing the filter")
	case buf[0] == 'E':
		return -1, errors.New(string(buf[1:n]))
	case buf[0] == 'N':
		return -1, nil
	case buf[0] == 'L':
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil || len(msgs) != 1 {
			return -1, fmt.Errorf("the trampoline's listener: %v", err)
		}
		fds, err := syscall.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			return -1, fmt.Errorf("the trampoline's listener: %v", err)
		}
		return fds[0], nil
	}
	return -1, fmt.Errorf("the trampoline said %q", buf[:n])
}

type pollFd struct {
	fd      int32
	events  int16
	revents int16
}

const (
	pollIn  = 0x1
	pollHup = 0x10
	pollErr = 0x8
)

// ppoll waits on fds (timeout < 0: forever); false on a timeout.
func ppoll(fds []pollFd, timeout time.Duration) (bool, error) {
	var tsp *syscall.Timespec
	if timeout >= 0 {
		ts := syscall.NsecToTimespec(timeout.Nanoseconds())
		tsp = &ts
	}
	for {
		n, _, e := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&fds[0])), uintptr(len(fds)), uintptr(unsafe.Pointer(tsp)), 0, 0, 0)
		if e == syscall.EINTR {
			continue
		}
		if e != 0 {
			return false, e
		}
		return n > 0, nil
	}
}

// seccompNotif is struct seccomp_notif; seccompResp struct
// seccomp_notif_resp.
type seccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Nr    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

type seccompResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

// sysListen answers fd's notifications until every process the filter
// binds is gone (POLLHUP) or stop is readable. answer decides one and
// says how to reply. It closes fd when it returns, so no trapped call is
// ever left waiting on a listener nobody reads; lost is set when it
// returned on an error, not on the end.
func sysListen(fd, stop int, answer func(n seccompNotif) (errno int, cont bool)) (lost error) {
	defer syscall.Close(fd)
	pfd := []pollFd{{fd: int32(fd), events: pollIn}, {fd: int32(stop), events: pollIn}}
	for {
		pfd[0].revents, pfd[1].revents = 0, 0
		if _, err := ppoll(pfd, -1); err != nil {
			return err
		}
		if pfd[1].revents != 0 {
			return nil
		}
		if pfd[0].revents&pollIn == 0 {
			if pfd[0].revents&(pollHup|pollErr) != 0 {
				return nil // the filter has no process left
			}
			continue
		}
		var n seccompNotif
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlNotifRecv, uintptr(unsafe.Pointer(&n))); e != 0 {
			if e == syscall.EINTR || e == syscall.ENOENT {
				continue // interrupted, or the caller died before we read it
			}
			return fmt.Errorf("SECCOMP_IOCTL_NOTIF_RECV: %w", e)
		}
		errno, cont := answer(n)
		r := seccompResp{ID: n.ID}
		if cont {
			// Observe only (sysAgentExec.answer): the call runs as it is,
			// on arguments the process may have changed since the agent
			// looked. Never the way an allow is made.
			r.Flags = secUserNotifFlagContinue
		} else {
			r.Error = int32(-errno)
		}
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlNotifSend, uintptr(unsafe.Pointer(&r))); e != 0 && e != syscall.ENOENT {
			return fmt.Errorf("SECCOMP_IOCTL_NOTIF_SEND: %w", e)
		}
	}
}

// sysNotifValid reports whether notification id is still pending: the
// pid read for it names the process that made the call, not a reuse.
func sysNotifValid(fd int, id uint64) bool {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlNotifIDValid, uintptr(unsafe.Pointer(&id)))
	return e == 0
}

// sysArgv0 is pid's argv[0] as its cmdline says.
func sysArgv0(pid uint32) string {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cmdline")
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// sysPipe is a listener's stop pipe.
func sysPipe() (r, w int, err error) {
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		return -1, -1, err
	}
	return p[0], p[1], nil
}

func sysClose(fd int) { _ = syscall.Close(fd) }

func sysWriteByte(fd int) { _, _ = syscall.Write(fd, []byte{1}) }
