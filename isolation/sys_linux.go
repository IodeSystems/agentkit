package isolation

// The Linux half of what differs by OS. Boxes are Linux (bwrap, cgroups,
// a box agent's prctl); the rest has a macOS counterpart in sys_darwin.go,
// because dun's client and dun-agent run on a Mac (a RemoteHost, the root
// box, a Lima VM's link).

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const prSetDumpable = 4

// fionread is FIONREAD (TIOCINQ on Linux): the bytes a pipe holds unread,
// for a KeepBackground exec's hand-over (localexec.go, pipeHandover).
const fionread = 0x541b

// limaHostNets: a Linux host never starts a lima box (lima.go's Start
// refuses), so there is no Mac to read; a test sets limaDriver.macNets.
func limaHostNets() hostNets { return nil }

// undumpable makes the agent non-dumpable (agent.go explains why).
func undumpable() error {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return os.NewSyscallError("prctl(PR_SET_DUMPABLE, 0)", e)
	}
	return nil
}

// intoCgroup clones the process straight into the cgroup open at fd.
func intoCgroup(a *syscall.SysProcAttr, fd int) { a.UseCgroupFD, a.CgroupFD = true, fd }

// waitExited blocks until pid, a child of this process, has exited, and
// leaves it a zombie: waitid(P_PID, WEXITED|WNOWAIT). The zombie still
// holds its pid and its group's id, so a group signal sent before the reap
// cannot reach a stranger (group.go). False: it could not be waited for.
func waitExited(pid int) bool {
	const pPID, wExited, wNowait = 1, 4, 0x1000000
	var info [128]byte // siginfo_t, unread
	for {
		_, _, e := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(pid),
			uintptr(unsafe.Pointer(&info[0])), wExited|wNowait, 0, 0)
		if e != syscall.EINTR {
			return e == 0
		}
	}
}

// peerUID is a unix socket peer's uid (SO_PEERCRED).
func peerUID(fd int) (int, error) {
	cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(cred.Uid), nil
}

// openPty opens a pseudo-terminal pair with the standard library only.
func openPty() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if err := ioctl(m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, nil, err
	}
	var n uint32
	if err := ioctl(m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

// watchNative is Watch's inotify loop.
func watchNative(ctx context.Context, path string, fn func(FileEvent)) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("isolation: watch: %w", ErrNotImplemented)
	}
	file := os.NewFile(uintptr(fd), "inotify")
	defer file.Close()
	const mask = syscall.IN_CREATE | syscall.IN_MODIFY | syscall.IN_CLOSE_WRITE | syscall.IN_DELETE |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_DELETE_SELF
	dirs := map[int32]string{}
	add := func(d string) {
		if wd, err := syscall.InotifyAddWatch(fd, d, mask); err == nil {
			dirs[int32(wd)] = d
		}
	}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			if d.Name() == ".git" && p != path {
				return filepath.SkipDir
			}
			add(p)
		}
		return nil
	})
	if len(dirs) == 0 {
		add(path)
	}
	go func() { <-ctx.Done(); _ = file.SetReadDeadline(time.Now()) }()
	buf := make([]byte, 64<<10)
	for {
		n, err := file.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			name := ""
			if ev.Len > 0 {
				raw := buf[off+syscall.SizeofInotifyEvent : off+syscall.SizeofInotifyEvent+int(ev.Len)]
				name = strings.TrimRight(string(raw), "\x00")
			}
			off += syscall.SizeofInotifyEvent + int(ev.Len)
			p := filepath.Join(dirs[ev.Wd], name)
			op := "write"
			switch {
			case ev.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
				op = "create"
				if ev.Mask&syscall.IN_ISDIR != 0 {
					add(p)
				}
			case ev.Mask&(syscall.IN_DELETE|syscall.IN_DELETE_SELF) != 0:
				op = "remove"
			case ev.Mask&syscall.IN_MOVED_FROM != 0:
				op = "rename"
			case ev.Mask&syscall.IN_MODIFY != 0:
				continue // the CLOSE_WRITE that follows says it once
			}
			fn(FileEvent{Path: p, Op: op})
		}
	}
}

// procInfo is one process as the stray code (stray.go) reads it, from
// /proc/<pid>/stat: start is clock ticks after boot, and with the pid it
// names one process.
func procInfo(pid int) (procEntry, bool) {
	st, ok := readStat(pid)
	if !ok {
		return procEntry{}, false
	}
	return procEntry{pid: pid, ppid: st.ppid, pgid: st.pgrp, start: st.start,
		zombie: st.state == 'Z' || st.state == 'X'}, true
}

// listProcs is every process this one can see in /proc.
func listProcs() ([]procEntry, error) {
	ds, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := make([]procEntry, 0, len(ds))
	for _, d := range ds {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		if e, ok := procInfo(pid); ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// procArgv is pid's argv as /proc shows it (nil when it cannot be read).
func procArgv(pid int) []string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
}

// strayCheck says whether ExecSpec.KeepBackground can work here: it needs
// start times, which a /proc without stat (a hardened mount) does not give.
func strayCheck() error {
	if _, ok := procInfo(os.Getpid()); !ok {
		return fmt.Errorf("isolation: KeepBackground needs /proc/<pid>/stat start times, which this box does not have: %w", ErrNotImplemented)
	}
	return nil
}
