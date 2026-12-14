package isolation

// What a bwrap box's release checks (design §2): whether anything the box
// ran, or anything inside its namespaces, is still alive once the box is
// killed. The check is judged by what the box OWNS, never by a cgroup it
// borrowed (Spec.Cgroup still holds the caller's own processes).
//
// A box owns its process group (the leader this package starts, with
// Setpgid, for as long as that group's id is provably still the box's:
// group.go), its namespaces (pasta's pid and user namespace around the outer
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
// from: its pid namespace has ended with its init, its leader's pid may be
// another process's by now, and the check is the owned cgroup (and the
// group, only while a member recorded earlier still holds its id).
//
// What a scan finds is recorded (pid and start time): a recorded process
// still running is the box's whatever its group or namespaces say now, and
// once the leader is reaped it is these, not the group id, that a kill
// reaches (end in bwrap.go).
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

// procStat is the part of /proc/<pid>/stat the check reads. start is the
// process's start time (clock ticks after boot): with the pid it names one
// process, where a pid alone may be reused.
type procStat struct {
	pid, ppid, pgrp int
	state           byte
	start           uint64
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
	if len(f) < 20 || len(f[0]) != 1 {
		return procStat{}, false
	}
	ppid, err1 := strconv.Atoi(f[1])
	pgrp, err2 := strconv.Atoi(f[2])
	start, err3 := strconv.ParseUint(f[19], 10, 64) // field 22, starttime
	if err1 != nil || err2 != nil || err3 != nil {
		return procStat{}, false
	}
	return procStat{pid: pid, ppid: ppid, pgrp: pgrp, state: f[0][0], start: start}, true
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
	mu       sync.Mutex
	lead     *leader                        // the process group's leader; nil before the box ran
	cg       *boxCgroup                     // an OWNED cgroup's procs are the box's; nil or adopted: not
	ns       map[string]map[uint64]*os.File // kind → inode → the held namespace
	recorded map[int]recordedProc           // pid → what an earlier scan found there
	done     bool                           // closed: nothing more is pinned
}

// recordedProc is a process a scan found as the box's. own: the box
// started it (its group while that was provably the box's, the owned
// cgroup, or a descendant of one of those), so a release may kill it; a
// process found by namespace alone may be one the box did not start (a
// person's nsenter) and is only reported.
type recordedProc struct {
	start uint64
	own   bool
}

func newBoxMarks() *boxMarks {
	m := &boxMarks{ns: map[string]map[uint64]*os.File{}, recorded: map[int]recordedProc{}}
	for _, k := range nsKinds {
		m.ns[k] = map[uint64]*os.File{}
	}
	return m
}

// setLeader names the box's group leader; the first one named stays.
func (m *boxMarks) setLeader(l *leader) {
	m.mu.Lock()
	if m.lead == nil {
		m.lead = l
	}
	m.mu.Unlock()
}

// recordedAlive reports whether st is the process a scan recorded at its
// pid (the same start time), and the record.
func (m *boxMarks) recordedAlive(st procStat) (recordedProc, bool) {
	r, ok := m.recorded[st.pid]
	return r, ok && st.start != 0 && r.start == st.start
}

// liveRecordedLocked counts the recorded processes still unreaped (a
// zombie holds its pid and group id, so it counts), only those in the
// leader's group when inGroup; own is those of them the box started and
// still running, the ones a release may signal by pid.
func (m *boxMarks) liveRecordedLocked(inGroup bool) (n int, own []int) {
	for pid := range m.recorded {
		st, ok := readStat(pid)
		if !ok {
			continue
		}
		r, alive := m.recordedAlive(st)
		if !alive || (inGroup && (m.lead == nil || st.pgrp != m.lead.pid)) {
			continue
		}
		n++
		if r.own && st.state != 'Z' && st.state != 'X' {
			own = append(own, pid)
		}
	}
	return n, own
}

// groupOursLocked reports whether the leader's group id is still the
// box's (group.go): the leader unreaped, or a recorded member holding it.
func (m *boxMarks) groupOursLocked() bool {
	if m.lead == nil {
		return false
	}
	if !m.lead.reaped() {
		return true
	}
	n, _ := m.liveRecordedLocked(true)
	return groupSignalSafe(true, n)
}

// signal ends the box's group: by its id while the leader is unreaped;
// after the reap, the recorded processes the box started, one by one, and
// never the id. A recorded member could hold the id (groupSignalSafe), but
// the pids are exact where the id is only as good as the moment it was
// checked. Nothing is signalled when neither proves itself the box's.
func (m *boxMarks) signal(sig syscall.Signal) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lead == nil {
		return nil
	}
	if sent, err := m.lead.signalGroup(sig); sent {
		return err
	}
	_, own := m.liveRecordedLocked(false)
	var err error
	for _, pid := range own {
		if e := sysKill(pid, sig); e != nil && !errors.Is(e, syscall.ESRCH) {
			err = e
		}
	}
	return err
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
	if m.done || (m.lead == nil && m.cg == nil) {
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

// scanLocked finds the box's live processes and records them. A process
// is the box's by the owned cgroup, its namespaces, an earlier record, or
// its group: the last only while the group id is provably still the box's
// (groupOursLocked), since after the leader's reap any process may lead a
// group with that id.
func (m *boxMarks) scanLocked() []int {
	group := m.groupOursLocked()
	if live, _ := m.liveRecordedLocked(false); live == 0 && m.countLocked() == 0 &&
		(m.cg == nil || m.cg.adopted || !m.cg.populated()) &&
		(!group || errors.Is(sysKill(-m.lead.pid, 0), syscall.ESRCH)) {
		// No namespace held, no owned cgroup populated, no recorded process
		// left, no group that is still the box's: a one-shot released after
		// its command was waited for. Nothing to scan /proc for (a scan is
		// ~20 ms on a desktop).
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
	stats := map[int]procStat{}
	own := map[int]bool{}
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
		stats[pid] = st
		rec, recorded := m.recordedAlive(st)
		started := inCgroup[pid] || (group && st.pgrp == m.lead.pid) || (recorded && rec.own)
		if started || recorded || m.inNS(pid) {
			member[pid] = true
			own[pid] = started
			out = append(out, pid)
		}
	}
	// And every descendant: with NetNone or NetFull the outer bwrap (the
	// group) shares the host's namespaces, and it is through its child, the
	// inner bwrap in a session of its own, that the box's own namespaces
	// are found. Nothing outside the box is a child of the box's.
	// A descendant is the box's own when its ancestor is.
	for i := 0; i < len(out); i++ {
		for _, c := range children[out[i]] {
			if !member[c] {
				member[c] = true
				own[c] = own[out[i]]
				out = append(out, c)
			}
		}
	}
	if !m.done {
		for _, pid := range out {
			r := m.recorded[pid]
			if r.start != stats[pid].start {
				r = recordedProc{start: stats[pid].start}
			}
			r.own = r.own || own[pid]
			m.recorded[pid] = r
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
