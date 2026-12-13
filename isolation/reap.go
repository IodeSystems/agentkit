package isolation

// What a bwrap box's release checks (design §2): whether anything the box
// ran, or anything inside its namespaces, is still alive once the box is
// killed. The check is judged by what the box OWNS, never by a cgroup it
// borrowed (Spec.Cgroup still holds the caller's own processes).
//
// A box owns its process group (the leader this package starts, with
// Setpgid), its namespaces (pasta's pid and user namespace around the outer
// bwrap, bwrap's own pid and user namespace around the command, and the
// network namespace of an egress or none box) and, with a CgroupParent, the
// cgroup made for it. Each is a different way out of a single kill: a
// setsid child leaves the group but not the pid namespace; a process that
// entered the box's user namespace from outside (nsenter -U) is in no pid
// namespace of the box, so the pid namespace's end does not take it. The
// release scans /proc for every process in any of them and reports the
// ones still running. It does not kill what it finds beyond the group and
// the owned cgroup: a process the box did not start (a person's debugger in
// its namespace) is reported to act on, not signalled on a guess.
//
// The namespaces are learned while the box lives (its first answer on the
// link, Kill, Release), and held open until the check is done (boxMarks
// says why). A namespace is the box's only when it differs from this
// process's own: the host's namespaces are never "the box's". A one-shot
// released after its command was waited for has no live process to learn
// from: its pid namespace has ended with its init, and the check is the
// process group and the owned cgroup.
//
// The scan is /proc, so this is Linux's; on another OS there is no bwrap
// box to check.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// nsGetParent is NS_GET_PARENT (linux/nsfs.h, _IO(0xb7, 0x2)): the parent
// of a pid or user namespace, as a new fd, EPERM above the caller's own.
const nsGetParent = 0xb702

// nsKinds are the namespaces a box's membership is judged by.
var nsKinds = []string{"pid", "user", "net"}

// procStat is the part of /proc/<pid>/stat the check reads.
type procStat struct {
	pid, ppid, pgrp int
	state           byte
}

// readStat reads /proc/<pid>/stat. The command name is in parentheses and
// may hold spaces or ')', so the fields are read after the LAST ')'.
func readStat(pid int) (procStat, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return procStat{}, false
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 3 || len(f[0]) != 1 {
		return procStat{}, false
	}
	ppid, err1 := strconv.Atoi(f[1])
	pgrp, err2 := strconv.Atoi(f[2])
	if err1 != nil || err2 != nil {
		return procStat{}, false
	}
	return procStat{pid: pid, ppid: ppid, pgrp: pgrp, state: f[0][0]}, true
}

// nsInode is the inode of pid's namespace of kind ("user:[4026531837]"),
// 0 when it cannot be read (the process is gone or a zombie).
func nsInode(pid int, kind string) uint64 {
	l, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/" + kind)
	if err != nil {
		return 0
	}
	_, v, ok := strings.Cut(l, "[")
	if !ok {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
	return n
}

var (
	hostNSOnce sync.Once
	hostNS     map[string]uint64
)

// ownNS is this process's own namespaces: never a box's.
func ownNS(kind string) uint64 {
	hostNSOnce.Do(func() {
		hostNS = map[string]uint64{}
		for _, k := range nsKinds {
			hostNS[k] = nsInode(os.Getpid(), k)
		}
	})
	return hostNS[kind]
}

// nsAncestors is the inodes of the namespaces above pid's namespace of
// kind (pid or user), nearest first, up to this process's own. A nested
// namespace a box made (unshare -U inside it) is the box's through its
// parent.
func nsAncestors(pid int, kind string) []uint64 {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/ns/" + kind)
	if err != nil {
		return nil
	}
	fd := int(f.Fd())
	var out []uint64
	for range 32 { // the kernel nests at most 32 levels
		r, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), nsGetParent, 0)
		if e != 0 {
			break
		}
		if fd != int(f.Fd()) {
			_ = syscall.Close(fd)
		}
		fd = int(r)
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Ino == ownNS(kind) {
			break
		}
		out = append(out, st.Ino)
	}
	if fd != int(f.Fd()) {
		_ = syscall.Close(fd)
	}
	f.Close()
	return out
}

// boxMarks is what a box owns, as the check finds its processes by.
//
// A namespace is known by its inode, and the kernel hands a freed inode to
// the next namespace made (lowest free first): read "pid:[4026533444]" off
// a box that has since ended, and the number may already be another box's
// (measured: a one-shot's released pid namespace matched four processes of
// a box started after it). So a namespace is marked only by OPENING it
// from a live process, and the open fd is held until the release check is
// done: a held namespace keeps its inode, so no other can take it. bwrap's
// status file names the box's pid namespace too, but only as a number, and
// is not read for that reason.
type boxMarks struct {
	mu     sync.Mutex
	leader int                            // the process group's id; 0 before the box ran
	cg     *boxCgroup                     // an OWNED cgroup's procs are the box's; nil or adopted: not
	ns     map[string]map[uint64]*os.File // kind → inode → the held namespace
	done   bool                           // closed: nothing more is pinned
}

func newBoxMarks() *boxMarks {
	m := &boxMarks{ns: map[string]map[uint64]*os.File{}}
	for _, k := range nsKinds {
		m.ns[k] = map[uint64]*os.File{}
	}
	return m
}

func (m *boxMarks) leaderPID() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leader
}

func (m *boxMarks) setLeader(pid int) {
	m.mu.Lock()
	m.leader = pid
	m.mu.Unlock()
}

// mark holds pid's namespace of kind as the box's, unless it is this
// process's own. The inode is the OPENED namespace's (fstat), never a
// number read before the open. Only a process found as the box's is
// marked.
func (m *boxMarks) mark(kind string, pid int) {
	if m.done {
		return
	}
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/ns/" + kind)
	if err != nil {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Ino == ownNS(kind) || m.ns[kind][st.Ino] != nil {
		f.Close()
		return
	}
	m.ns[kind][st.Ino] = f
}

// learn holds the namespaces of every process the box has now, so a later
// check finds what is left after those processes are gone. It is a scan of
// /proc: a few ms.
func (m *boxMarks) learn() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.done || (m.leader == 0 && m.cg == nil) {
		return // nothing ran: nothing to learn from
	}
	// Until nothing new: the group's members name pasta's namespaces,
	// whose members (the inner bwrap, the command) name bwrap's.
	for range 3 {
		before := m.countLocked()
		sc := m.scanLocked()
		for _, p := range sc {
			for _, k := range nsKinds {
				m.mark(k, p)
			}
		}
		if m.countLocked() == before {
			return
		}
	}
}

func (m *boxMarks) countLocked() int {
	n := 0
	for _, k := range nsKinds {
		n += len(m.ns[k])
	}
	return n
}

// close lets the held namespaces go: the check is over.
func (m *boxMarks) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.done = true
	for _, k := range nsKinds {
		for ino, f := range m.ns[k] {
			f.Close()
			delete(m.ns[k], ino)
		}
	}
}

// members is every live process of the box now.
func (m *boxMarks) members() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scanLocked()
}

func (m *boxMarks) scanLocked() []int {
	if m.countLocked() == 0 && (m.cg == nil || m.cg.adopted || !m.cg.populated()) &&
		(m.leader == 0 || errors.Is(syscall.Kill(-m.leader, 0), syscall.ESRCH)) {
		// No namespace held, no owned cgroup populated, no group left: a
		// one-shot released after its command was waited for. Nothing to
		// scan /proc for (a scan is ~20 ms on a desktop).
		return nil
	}
	inCgroup := map[int]bool{}
	if m.cg != nil && !m.cg.adopted {
		if b, err := os.ReadFile(filepath.Join(m.cg.dir, "cgroup.procs")); err == nil {
			for _, f := range strings.Fields(string(b)) {
				if n, err := strconv.Atoi(f); err == nil {
					inCgroup[n] = true
				}
			}
		}
	}
	ds, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	self := os.Getpid()
	member := map[int]bool{}
	children := map[int][]int{}
	var out []int
	for _, d := range ds {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == self {
			continue
		}
		st, ok := readStat(pid)
		if !ok || st.state == 'Z' || st.state == 'X' {
			continue // gone, or a zombie: it holds a pid and nothing else
		}
		children[st.ppid] = append(children[st.ppid], pid)
		if inCgroup[pid] || (m.leader > 0 && st.pgrp == m.leader) || m.inNS(pid) {
			member[pid] = true
			out = append(out, pid)
		}
	}
	// And every descendant: with NetNone or NetFull the outer bwrap (the
	// group) shares the host's namespaces, and it is through its child, the
	// inner bwrap in a session of its own, that the box's own namespaces
	// are found. Nothing outside the box is a child of the box's.
	for i := 0; i < len(out); i++ {
		for _, c := range children[out[i]] {
			if !member[c] {
				member[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// inNS reports whether pid is in one of the box's pid or user namespaces,
// or below one. Its net namespace alone does not make it the box's: a
// NetFull box shares the host's, and a process passed a box socket is not
// the box's.
func (m *boxMarks) inNS(pid int) bool {
	for _, k := range []string{"pid", "user"} {
		if len(m.ns[k]) == 0 {
			continue
		}
		ino := nsInode(pid, k)
		if ino == 0 || ino == ownNS(k) {
			continue
		}
		if m.ns[k][ino] != nil {
			return true
		}
		for _, a := range nsAncestors(pid, k) {
			if m.ns[k][a] != nil {
				return true
			}
		}
	}
	return false
}

// settle waits, within emptyWait, for the box's processes to go (a pid
// namespace's end and a cgroup.kill are asynchronous), and returns what is
// still there.
func (m *boxMarks) settle() []int {
	deadline := time.Now().Add(emptyWait)
	pause := time.Millisecond
	for {
		left := m.members()
		if len(left) == 0 || time.Now().After(deadline) {
			return left
		}
		time.Sleep(pause)
		pause = min(2*pause, 50*time.Millisecond)
	}
}

// leftProcess describes pid for the owner to act on.
func leftProcess(pid int) LeftProcess {
	lp := LeftProcess{PID: pid}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
		for _, a := range bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0}) {
			lp.Argv = append(lp.Argv, string(a))
		}
	}
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if p, ok := strings.CutPrefix(line, "0::"); ok {
				lp.Cgroup = p
			}
		}
	}
	return lp
}

// listenersLeft is what the processes left still listen on: in a network
// namespace of the box's own, every listener there (the namespace is the
// box's); in the host's, only the sockets those processes hold.
func (m *boxMarks) listenersLeft(pids []int) []Listener {
	var out []Listener
	seenNS := map[uint64]bool{}
	for _, pid := range pids {
		netns := nsInode(pid, "net")
		m.mu.Lock()
		boxNet := netns != 0 && m.ns["net"][netns] != nil
		m.mu.Unlock()
		if boxNet {
			if seenNS[netns] {
				continue
			}
			seenNS[netns] = true
			out = append(out, procListeners(pid, nil)...)
			continue
		}
		owned := socketInodes(pid)
		if len(owned) > 0 {
			out = append(out, procListeners(pid, owned)...)
		}
	}
	return out
}

// socketInodes is the socket inodes pid holds open.
func socketInodes(pid int) map[string]bool {
	dir := "/proc/" + strconv.Itoa(pid) + "/fd"
	fds, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, fd := range fds {
		l, err := os.Readlink(filepath.Join(dir, fd.Name()))
		if err == nil && strings.HasPrefix(l, "socket:[") {
			out[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	return out
}

// procListeners reads the listening sockets of pid's network namespace
// (/proc/<pid>/net), only those in owned when it is set.
func procListeners(pid int, owned map[string]bool) []Listener {
	var out []Listener
	for _, f := range []struct {
		file, proto string
		v6          bool
	}{{"tcp", "tcp", false}, {"tcp6", "tcp", true}, {"udp", "udp", false}, {"udp6", "udp", true}} {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/net/" + f.file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for _, line := range lines[min(1, len(lines)):] {
			fl := strings.Fields(line)
			if len(fl) < 10 {
				continue
			}
			if f.proto == "tcp" && fl[3] != "0A" { // LISTEN
				continue
			}
			if f.proto == "udp" && !strings.HasSuffix(fl[2], ":0000") {
				continue
			}
			if owned != nil && !owned[fl[9]] {
				continue
			}
			ip, port, ok := parseProcAddr(fl[1], f.v6)
			if !ok {
				continue
			}
			out = append(out, Listener{Proto: f.proto, Addr: net.JoinHostPort(ip.String(), strconv.Itoa(port)), Port: port, PID: pid})
		}
	}
	return out
}

// dirtyError is a release whose check ran and failed. Its message counts
// what is left and names none of it: the error reaches a non-owner, the
// report's lists (which name it) only the owner.
func dirtyError(r CleanupReport) error {
	var parts []string
	if n := len(r.ProcessesLeft); n > 0 {
		parts = append(parts, plural(n, "process", "processes")+" left")
	} else if !r.Reaped {
		parts = append(parts, "not reaped")
	}
	if n := len(r.PathsLeft); n > 0 {
		parts = append(parts, plural(n, "path", "paths")+" left")
	}
	if n := len(r.ListenersLeft); n > 0 {
		parts = append(parts, plural(n, "listener", "listeners")+" left")
	}
	if n := len(r.ResourcesLeft); n > 0 {
		parts = append(parts, plural(n, "resource", "resources")+" left")
	}
	what := strings.Join(parts, ", ")
	if what == "" {
		what = "a check failed"
	}
	return fmt.Errorf("%w (%s)", ErrDirty, what)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// errOnlyDirty reports whether err is nothing but the dirty verdict, so a
// caller does not copy it into the report's Errors (the report already
// says it).
func errOnlyDirty(err error) bool {
	if !errors.Is(err, ErrDirty) {
		return false
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			if !errOnlyDirty(e) {
				return false
			}
		}
	}
	return true
}
