package isolation

// The box agent's side of a box's filter (design §18): the box's policy
// (box.syscalls, set by the host agent at Acquire and by the owner's
// UpdateSyscalls), each exec's filter installed through the trampoline
// (seccomp_linux.go), its listener, and the denial events.
//
// Every exec gets its OWN filter and listener: the listener's fd is the
// exec's, so a denial names its exec without guessing from a pid, and its
// descendants inherit both (a background job's children report to it).
// An exec's own layers (ExecSpec.Syscalls) are checked here, where the
// box's policy is known, and may only tighten (tightenOnly); its program
// is the box's policy with them, one filter, never two stacked (with two
// listeners the kernel tells only one).
//
// Events are deduplicated per exec, per call (and rule), per argv[0], with
// a count and the first and last time, and recorded (the box's record:
// Box.Events, and the host's OnEvent through its watch) when the exec
// ends, before its Wait returns: a trapped call is answered only after it
// is noted, and a process's calls all come before its exit, so what the
// exec's leader was refused is in. Calls of a descendant the group kill
// ended mid-notification, or of a job's strays after it ended, are
// recorded when its listener ends, or at the box's release (flushAll).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The trampoline's and the canary's agent modes (boxagent.go).
const (
	sysExecArg   = "seccomp-exec"
	sysCanaryArg = "seccomp-canary"
)

// The trampoline's descriptors: sysLinkFd is its link with the agent, and
// sysSelfFd the agent's own executable (sysAgent.exe), which the trampoline
// is started from (sysSelfPath, resolved in the child, where the fd is) and
// which a canary runs again from the trampoline's side. Both are closed on
// the command's execve.
const (
	sysLinkFd   = 3
	sysSelfFd   = 4
	sysSelfPath = "/proc/self/fd/4"
)

// sysHandoverTimeout bounds the trampoline's install and hand-over: a
// fork, an exec of the agent's binary, one prctl, one seccomp.
const sysHandoverTimeout = 30 * time.Second

// sysSupport is what a kernel can do for a filter.
type sysSupport struct {
	Seccomp  bool   `json:"seccomp"`
	Notify   bool   `json:"notify"`
	Continue bool   `json:"continue"`
	Arch     string `json:"arch"`
	Kernel   string `json:"kernel,omitempty"`
	// Yama is the kernel's ptrace_scope ("0".."3", "absent", "" unread):
	// what keeps a box process from attaching to a trampoline that was
	// born dumpable (sysJudge).
	Yama string `json:"yama,omitempty"`
	Why  string `json:"why,omitempty"`
}

// The trampoline's second answer byte: born dumpable or not.
const (
	sysTrampDump    = 'D'
	sysTrampNonDump = 'U'
)

// boxSyscallsResult.Trampoline's values.
const (
	sysTrampNonDumpable = "non-dumpable"
	sysTrampDumpable    = "dumpable"
)

// sysYamaAbsent is sysSupport.Yama with no Yama in the kernel.
const sysYamaAbsent = "absent"

// detail is s as a probe's Detail["seccomp"].
func (s sysSupport) detail() string {
	if !s.Seccomp {
		return "unavailable: " + s.Why
	}
	n := "user-notify unavailable (enforce falls back to SECCOMP_RET_ERRNO with no per-call report; observe is refused)"
	if s.Notify && s.Continue {
		n = "user-notify available"
	} else if s.Notify {
		n = "user-notify without continue (Linux < 5.5: observe is refused)"
	}
	return fmt.Sprintf("filters available; %s; arch %s; kernel %s; yama ptrace_scope %s", n, s.Arch, s.Kernel, cmpOr(s.Yama, "unread"))
}

// observable: observe can run here.
func (s sysSupport) observable() bool { return s.Seccomp && s.Notify && s.Continue }

// sysCompiled is one policy compiled for this agent's arch.
type sysCompiled struct {
	policy SyscallPolicy
	prof   *sysProfile
	prog   []bpfInsn
	notify bool
}

// sysAgent is a box agent's filter state, shared by the box's engine and
// its workspaces' engines.
type sysAgent struct {
	// self is the agent's binary as a NAME: the argv[0] a trampoline and a
	// canary carry, and how a canary's reports are told apart. It is never
	// exec'd: a path in the box is the box's to rename (a filtered exec
	// that moved /run/isolation aside and planted a script there made every
	// later exec run that script as its "trampoline", which answered 'N'
	// and exec'd the command unfiltered; secreview-3 C1). exe is the
	// executable itself, opened at the agent's start, before any box
	// process ran: every trampoline and canary is exec'd from it
	// (sysSelfPath, or /proc/self/fd/3 for the unfiltered baseline), so
	// what runs is the inode the box was started with whatever the box did
	// to its paths since.
	self string
	exe  *os.File
	sup  sysSupport
	// tramp is what every trampoline is exec'd from: an execute-only copy
	// of exe (sysExecOnly), so a trampoline is born non-dumpable; exe when
	// the copy could not be made. Made at the first filtered exec.
	trampOnce sync.Once
	tramp     *os.File
	// trampSeen: a trampoline answered; trampDump: one was born dumpable
	// (sticky, so a claim is never made on a later, luckier one).
	trampSeen, trampDump atomic.Bool

	mu    sync.Mutex
	box   *sysCompiled            // the box's policy; nil: none
	cache map[string]*sysCompiled // by hash: execs' own layers
	live  map[*sysAgentExec]bool
	// lost is every listener that failed while the agent lived.
	lost []string
}

// newSysAgent is the agent's filter state. Call it first in the agent's
// life: it opens the agent's own executable, and an executable opened
// once a box process could run is one the box may have replaced. An agent
// that cannot open it filters nothing (compile refuses: Seccomp false),
// never falling back to a path.
func newSysAgent() *sysAgent {
	self, err := os.Executable()
	if err != nil {
		self = "/proc/self/exe"
	}
	a := &sysAgent{self: self, sup: sysSupportHere(), cache: map[string]*sysCompiled{}, live: map[*sysAgentExec]bool{}}
	if a.sup.Seccomp {
		f, err := sysOpenSelf()
		if err != nil {
			a.sup.Seccomp, a.sup.Notify, a.sup.Continue = false, false, false
			a.sup.Why = "the box agent cannot open its own executable to start its trampoline from: " + err.Error()
		} else {
			a.exe = f
		}
	}
	return a
}

func (a *sysAgent) compile(p SyscallPolicy) (*sysCompiled, error) {
	if !a.sup.Seccomp {
		return nil, &UnavailableError{Kind: "seccomp", Reason: a.sup.Why}
	}
	if p.mode() == SysObserve && !a.sup.observable() {
		return nil, &UnavailableError{Kind: "seccomp", Reason: "observe needs user notification with continue (Linux 5.5+): " + a.sup.detail()}
	}
	a.mu.Lock()
	if c, ok := a.cache[p.Hash()]; ok {
		a.mu.Unlock()
		return c, nil
	}
	a.mu.Unlock()
	pr, err := syscallProfile(p, a.sup.Arch)
	if err != nil {
		return nil, err
	}
	prog, err := pr.compile(a.sup.Notify)
	if err != nil {
		return nil, err
	}
	c := &sysCompiled{policy: p, prof: pr, prog: prog, notify: a.sup.Notify}
	a.mu.Lock()
	a.cache[p.Hash()] = c
	a.mu.Unlock()
	return c, nil
}

// boxSyscallsParams is box.syscalls: the box's policy (nil: none for
// execs from now on), and whether to measure it (the canary).
type boxSyscallsParams struct {
	Policy *SyscallPolicy `json:"policy,omitempty"`
	Canary bool           `json:"canary,omitempty"`
}

// boxSyscallsResult is what the agent measured.
type boxSyscallsResult struct {
	Support   sysSupport       `json:"support"`
	NotOnArch []string         `json:"not_on_arch,omitempty"`
	Canaries  []sysCanaryCheck `json:"canaries,omitempty"`
	// Trampoline is how the agent's trampolines were born, measured by
	// each (sysAgent.trampoline): "non-dumpable", "dumpable", "" none
	// answered yet (judged dumpable).
	Trampoline string `json:"trampoline,omitempty"`
	// Lost is the listeners that failed while the agent lived.
	Lost []string `json:"lost,omitempty"`
}

// set makes p the box's policy for every exec from now on. A running
// process keeps the filter it started with: a filter is never removed.
func (a *sysAgent) set(p *SyscallPolicy) (*sysCompiled, error) {
	if p == nil {
		a.mu.Lock()
		a.box = nil
		a.mu.Unlock()
		return nil, nil
	}
	c, err := a.compile(*p)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.box = c
	a.mu.Unlock()
	return c, nil
}

// forExec is the compiled filter spec runs under: the box's, with the
// exec's own layers (tighten only); nil for none.
func (a *sysAgent) forExec(layers []SyscallLayer) (*sysCompiled, error) {
	if a == nil {
		if len(layers) > 0 {
			return nil, fmt.Errorf("isolation: ExecSpec.Syscalls: this scope has no box agent to filter its processes (a box of bwrap, docker or lima has)")
		}
		return nil, nil
	}
	a.mu.Lock()
	box := a.box
	a.mu.Unlock()
	if len(layers) == 0 {
		return box, nil
	}
	var base *SyscallPolicy
	if box != nil {
		base = &box.policy
	}
	p, err := tightenOnly(base, layers)
	if err != nil {
		return nil, err
	}
	return a.compile(p)
}

// sysAgentExec is one exec's filter: its listener, and its events.
type sysAgentExec struct {
	a      *sysAgent
	c      *sysCompiled
	id     string
	record func(Event) Event
	quiet  bool // the canary: events kept for the exec, not recorded

	link  int      // the agent's end, until the hand-over
	child *os.File // fd 3 in the trampoline

	mu      sync.Mutex
	entries map[string]*SyscallEvent
	order   []string
	dirty   map[string]bool
	stopW   int
	ended   chan struct{}
}

// prepare rewrites cmd to start through the trampoline with spec's
// filter; nil when the exec runs unfiltered.
func (a *sysAgent) prepare(id string, cmd *exec.Cmd, spec ExecSpec, record func(Event) Event) (*sysAgentExec, error) {
	c, err := a.forExec(spec.Syscalls)
	if err == nil && c == nil && spec.sysSelf {
		// The agent's own binary runs only from its descriptor, which only
		// the trampoline holds.
		err = errors.New("isolation: the agent's own binary runs only through its filter")
	}
	if err != nil || c == nil {
		return nil, err
	}
	link, child, err := sysSocketpair()
	if err != nil {
		return nil, fmt.Errorf("isolation: syscall filter: %w", err)
	}
	if err := sysSendProgram(link, c.prog, c.notify); err != nil {
		sysClose(link)
		child.Close()
		return nil, fmt.Errorf("isolation: syscall filter: %w", err)
	}
	x := &sysAgentExec{a: a, c: c, id: id, record: record, quiet: spec.sysQuiet, link: link, child: child,
		entries: map[string]*SyscallEvent{}, dirty: map[string]bool{}, stopW: -1, ended: make(chan struct{})}
	bin := cmd.Path
	if spec.sysSelf {
		bin = sysSelfPath // the trampoline's fd 4: this binary, the canary
	}
	cmd.Args = append([]string{a.self, sysExecArg, bin, "--"}, cmd.Args...)
	cmd.Path = sysSelfPath
	cmd.ExtraFiles = []*os.File{child, a.trampExe()}
	return x, nil
}

// trampExe is the file trampolines are exec'd from (sysAgent.tramp).
func (a *sysAgent) trampExe() *os.File {
	a.trampOnce.Do(func() {
		a.tramp = a.exe
		f, err := sysExecOnly(a.exe)
		if err != nil {
			return
		}
		// One exec of the copy (the canary's filter count, unfiltered):
		// an LSM may refuse to exec a memfd (Ubuntu's AppArmor profile for
		// bwrap does: it has no path), and a trampoline that cannot start
		// is no trampoline. Refused, the trampolines start from exe, born
		// dumpable, and the claim rests on Yama (sysJudge).
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "/proc/self/fd/3", sysCanaryArg, sysCanaryFilters)
		c.Args[0] = a.self
		c.ExtraFiles = []*os.File{f}
		if c.Run() != nil {
			f.Close()
			return
		}
		a.tramp = f
	})
	return a.tramp
}

// trampoline is what the trampolines so far were born as
// (boxSyscallsResult.Trampoline): "" before any answered.
func (a *sysAgent) trampoline() string {
	switch {
	case !a.trampSeen.Load():
		return ""
	case a.trampDump.Load():
		return sysTrampDumpable
	}
	return sysTrampNonDumpable
}

// abort undoes prepare when the exec never started.
func (x *sysAgentExec) abort() {
	if x == nil {
		return
	}
	x.child.Close()
	if x.link >= 0 {
		sysClose(x.link)
	}
	close(x.ended)
}

// started takes the trampoline's listener and starts answering it. An
// error is the exec's bootstrap failure: the process was refused its
// filter and must not run unfiltered (the caller kills it).
func (x *sysAgentExec) started() error {
	x.child.Close()
	fd, dumpable, err := sysRecvListener(x.link, sysHandoverTimeout)
	sysClose(x.link)
	x.link = -1
	if err == nil && x.a != nil {
		if dumpable {
			x.a.trampDump.Store(true)
		}
		x.a.trampSeen.Store(true)
	}
	if err != nil {
		close(x.ended)
		return fmt.Errorf("isolation: syscall filter: %w", err)
	}
	if fd < 0 {
		close(x.ended)
		if x.c.notify {
			// The program traps to a listener and the trampoline handed
			// none over: whatever answered is not the agent's trampoline
			// (the real one sends 'N' only for a RET_ERRNO program), and
			// what it runs may run under no filter at all.
			return errors.New("isolation: syscall filter: the trampoline answered with no listener for a filter that needs one")
		}
		return nil // RET_ERRNO fallback: nothing to listen to
	}
	r, w, err := sysPipe()
	if err != nil {
		sysClose(fd) // trapped calls get ENOSYS: never one left waiting
		close(x.ended)
		return fmt.Errorf("isolation: syscall filter: %w", err)
	}
	x.stopW = w
	x.a.mu.Lock()
	x.a.live[x] = true
	x.a.mu.Unlock()
	go func() {
		lost := sysListen(fd, r, func(n seccompNotif) (int, bool) { return x.answer(fd, n) })
		sysClose(r)
		if lost != nil {
			x.a.mu.Lock()
			x.a.lost = append(x.a.lost, x.id+": "+lost.Error())
			x.a.mu.Unlock()
			if !x.quiet {
				x.record(Event{Kind: "sys.listener-lost", Denied: lost.Error(), Syscall: &SyscallEvent{Exec: x.id, Mode: x.c.policy.mode()}})
			}
		}
		x.flush()
		x.a.mu.Lock()
		delete(x.a.live, x)
		x.a.mu.Unlock()
		close(x.ended)
	}()
	return nil
}

// answer decides one notification: note it, then the errno (enforce) or
// continue (observe). The BPF never sends an allow here; were one to
// arrive (a compiler bug), enforce fails it closed with ENOSYS and only
// observe lets it run.
func (x *sysAgentExec) answer(fd int, n seccompNotif) (int, bool) {
	d := x.c.prof.decide(n.Arch, uint32(n.Nr), n.Args)
	argv0 := sysArgv0(n.PID)
	if !sysNotifValid(fd, n.ID) {
		return linuxENOSYS, false // the caller is gone; the pid may be another's
	}
	x.note(d, int(n.PID), argv0)
	if x.c.prof.mode == SysObserve {
		return 0, true
	}
	if !d.v.denies() {
		return linuxENOSYS, false
	}
	return d.v.Errno, false
}

func (x *sysAgentExec) note(d sysDecision, pid int, argv0 string) {
	name := d.name
	if name == "" {
		name = "nr:" + strconv.FormatUint(uint64(d.nr), 10)
	}
	ev := SyscallEvent{Syscall: name, Nr: d.nr, Action: d.v.Action, Mode: x.c.prof.mode, Argv0: argv0, PID: pid, Exec: x.id}
	if x.c.prof.mode == SysEnforce {
		ev.Errno = d.v.Errno
	}
	if d.v.denies() {
		ev.WouldErrno = d.v.Errno
	}
	if c, ok := x.c.prof.calls[d.nr]; ok {
		ev.Layer = c.o.Layer
	} else {
		ev.Layer = x.c.prof.defO.Layer
	}
	if d.rule != nil {
		ev.Flag, ev.Arg, ev.Mask, ev.Layer = d.rule.Flag, d.rule.Arg, d.rule.MaskSet, d.rule.o.Layer
	}
	k := fmt.Sprintf("%s\x00%d\x00%d\x00%s", name, ev.Arg, ev.Mask, argv0)
	now := time.Now()
	x.mu.Lock()
	defer x.mu.Unlock()
	e := x.entries[k]
	if e == nil {
		ev.First = now
		e = &ev
		x.entries[k] = e
		x.order = append(x.order, k)
	}
	e.Count++
	e.Last, e.PID = now, pid
	x.dirty[k] = true
}

// flush records every entry noted since the last flush (one event each,
// its count so far) and returns all of the exec's entries.
func (x *sysAgentExec) flush() []SyscallEvent {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []SyscallEvent
	for _, k := range x.order {
		e := x.entries[k]
		if x.dirty[k] && !x.quiet {
			kind := "sys.denied"
			if e.Mode == SysObserve {
				kind = "sys.would-deny"
			}
			c := *e
			c.RecordSeq = 0
			rec := x.record(Event{Kind: kind, Time: e.Last, Syscall: &c})
			e.RecordSeq = rec.Seq
		}
		out = append(out, *e)
	}
	clear(x.dirty)
	return out
}

func (x *sysAgentExec) stop() {
	if x.stopW >= 0 {
		sysWriteByte(x.stopW)
	}
}

// flushAll records every live exec's unrecorded events (the box's
// release) and returns the newest record seq it wrote, 0 for none.
func (a *sysAgent) flushAll() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	xs := make([]*sysAgentExec, 0, len(a.live))
	for x := range a.live {
		xs = append(xs, x)
	}
	a.mu.Unlock()
	var seq int64
	for _, x := range xs {
		for _, e := range x.flush() {
			seq = max(seq, e.RecordSeq)
		}
	}
	return seq
}

// close stops every listener (the agent is ending: their fds close, and a
// call still trapped gets ENOSYS) after recording what they hold.
func (a *sysAgent) close() {
	if a == nil {
		return
	}
	a.flushAll()
	a.mu.Lock()
	xs := make([]*sysAgentExec, 0, len(a.live))
	for x := range a.live {
		xs = append(xs, x)
	}
	a.mu.Unlock()
	for _, x := range xs {
		x.stop()
	}
}

// ---- the canary: proc.syscalls measured ------------------------------

// sysCanaryCheck is one canary check: a call, with what the policy says
// it returns, what it returned under the box's filter, what it returns
// unfiltered, and whether the listener reported it; or (Installed) the
// count of filters on a filtered process against an unfiltered one.
type sysCanaryCheck struct {
	Name     string `json:"name"`
	Flag     string `json:"flag,omitempty"`
	Want     int    `json:"want"`
	Got      int    `json:"got"`
	Baseline int    `json:"baseline"`
	Reported bool   `json:"reported"`
	// Outer: the call was denied ahead of the policy, by a filter the box
	// already runs under (docker's default profile: its ERRNO outranks the
	// policy's user notification, so the listener never sees the call).
	// The call is denied, with that filter's errno, not the policy's.
	Outer bool `json:"outer,omitempty"`
	// Installed is the stacking check: Got and Baseline are the
	// Seccomp_filters counts (-1: the kernel does not say, before 5.9).
	Installed bool   `json:"installed,omitempty"`
	OK        bool   `json:"ok"`
	Why       string `json:"why,omitempty"`
}

// sysCanaryFilters is the canary's argument that prints its own
// Seccomp_filters count instead of making a call.
const sysCanaryFilters = "filters"

// sysCanaryCalls are the calls a canary may make, in order of preference:
// each harmless unfiltered with zero arguments (a NULL pointer: EFAULT,
// or a capability check: EPERM). Those the policy denies outright are
// tried in order until the listener reports one.
var sysCanaryCalls = []string{"io_uring_setup", "perf_event_open", "add_key", "request_key", "keyctl", "quotactl",
	"name_to_handle_at", "kexec_load", "init_module", "swapoff", "lookup_dcookie"}

// canaries picks the calls that measure c: those denied outright (in
// order), and, when the policy rules on unshare's CLONE_NEWUSER, that rule.
func (c *sysCompiled) canaries() (outright []sysCanaryCall, rules []sysCanaryCall) {
	pr := c.prof
	for _, n := range sysCanaryCalls {
		nr, ok := sysTable(pr.arch)[n]
		if !ok {
			continue
		}
		if d := pr.decide(pr.audit, nr, [6]uint64{}); d.v.denies() && d.rule == nil {
			outright = append(outright, sysCanaryCall{name: n, nr: nr, want: d.v.Errno})
		}
	}
	if nr, ok := sysTable(pr.arch)["unshare"]; ok {
		for _, ru := range pr.calls[nr].rules {
			if ru.MaskSet == cloneNewUser && ru.Action != SysAllow {
				rules = append(rules, sysCanaryCall{name: "unshare", flag: ru.Flag, nr: nr, a0: ru.MaskSet, want: verdictOf(ru.Action, ru.Errno).Errno})
			}
		}
	}
	return outright, rules
}

type sysCanaryCall struct {
	name string
	flag string
	nr   uint32
	a0   uint64
	want int
}

// isDenial: an errno a filter or a capability check answers with.
func isDenial(e int) bool { return e == linuxEPERM || e == linuxENOSYS || e == linuxEACCES }

// canary runs c's canaries in the box: through the engine (so the real
// trampoline, the real filter, the real listener), and unfiltered for the
// baseline. A call passes when it returned the policy's errno and the
// listener reported it; when it was denied ahead of the policy (Outer:
// unreported, the same denial as unfiltered, which in a box is under the
// filters the box itself runs in); or, with no user notification, when
// the errno is the policy's and differs from the unfiltered one. The
// outright calls are tried in order until one is reported. The Installed
// check counts the filters on a filtered and an unfiltered process:
// exactly one more is this policy stacked. The host claims proc.syscalls
// only when every call passed and the filter is shown installed (a
// reported call, or the count): denied calls alone may all be an outer
// filter's.
func (a *sysAgent) canary(ctx context.Context, e *execEngine, c *sysCompiled) []sysCanaryCheck {
	run := func(arg ...string) (filtered, baseline int, reported []uint32, err error) {
		args := append([]string{a.self, sysCanaryArg}, arg...)
		var buf syncBuffer
		ctx2, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		filtered, baseline = -1, -1
		proc, err := e.Exec(ctx2, ExecSpec{Argv: args, Stdout: &buf, Stderr: &buf, sysQuiet: true, sysSelf: true})
		if err != nil {
			return
		}
		st, _ := proc.Wait()
		if st.Bootstrap {
			return filtered, baseline, nil, errors.New(st.Reason)
		}
		filtered = atoiOr(strings.TrimSpace(buf.String()), -1)
		for _, ev := range st.Syscalls {
			if ev.Argv0 == a.self {
				reported = append(reported, ev.Nr)
			}
		}
		var bout bytes.Buffer
		// The baseline, unfiltered, from the same descriptor (fd 3 here):
		// never the path, which the box may have replaced.
		bc := exec.CommandContext(ctx2, "/proc/self/fd/3", args[1:]...)
		bc.Args[0] = a.self
		bc.ExtraFiles = []*os.File{a.exe}
		bc.Stdout = &bout
		if bc.Run() == nil {
			baseline = atoiOr(strings.TrimSpace(bout.String()), -1)
		}
		return
	}
	call := func(cc sysCanaryCall) sysCanaryCheck {
		chk := sysCanaryCheck{Name: cc.name, Flag: cc.flag, Want: cc.want}
		var rep []uint32
		var err error
		chk.Got, chk.Baseline, rep, err = run(strconv.FormatUint(uint64(cc.nr), 10), strconv.FormatUint(cc.a0, 10))
		chk.Reported = slices.Contains(rep, cc.nr)
		switch {
		case err != nil:
			chk.Why = "the canary did not run: " + err.Error()
		case c.notify && chk.Reported && chk.Got == chk.Want:
			chk.OK = true
		case c.notify && !chk.Reported && chk.Got == chk.Baseline && isDenial(chk.Got):
			chk.OK, chk.Outer = true, true
		case c.notify && chk.Got != chk.Want:
			chk.Why = fmt.Sprintf("returned %s, the policy says %s", errnoName(chk.Got), errnoName(chk.Want))
		case c.notify:
			chk.Why = "returned the policy's errno, and the listener never saw it"
		case chk.Got != chk.Want:
			chk.Why = fmt.Sprintf("returned %s, the policy says %s", errnoName(chk.Got), errnoName(chk.Want))
		case chk.Baseline == chk.Want:
			chk.Why = fmt.Sprintf("unfiltered it returns %s too: without user notification nothing tells the filter's answer from the kernel's", errnoName(chk.Want))
		default:
			chk.OK = true
		}
		return chk
	}
	var out []sysCanaryCheck
	outright, rules := c.canaries()
	for _, cc := range outright {
		chk := call(cc)
		out = append(out, chk)
		if !chk.OK || !chk.Outer {
			break // reported (or failed): that is the measure
		}
	}
	for _, cc := range rules {
		out = append(out, call(cc))
	}
	if len(out) == 0 {
		return nil
	}
	inst := sysCanaryCheck{Name: "Seccomp_filters", Installed: true}
	var err error
	inst.Got, inst.Baseline, _, err = run(sysCanaryFilters)
	switch {
	case err != nil:
		inst.Why = "the canary did not run: " + err.Error()
	case inst.Got < 0 || inst.Baseline < 0:
		inst.Why = "this kernel does not report Seccomp_filters (Linux 5.9+)"
	case inst.Got != inst.Baseline+1:
		inst.Why = fmt.Sprintf("%d filters filtered, %d unfiltered: not exactly this policy's one more", inst.Got, inst.Baseline)
	default:
		inst.OK = true
	}
	return append(out, inst)
}

func atoiOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// handle serves box.syscalls and box.syscalls-flush (serve.go: the host
// agent's own link, ungated like box.init).
func (a *sysAgent) handle(ctx context.Context, e *execEngine, method string, raw json.RawMessage) (any, error) {
	if a == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotImplemented, method)
	}
	if method == "box.syscalls-flush" {
		return map[string]int64{"seq": a.flushAll()}, nil
	}
	var in boxSyscallsParams
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	res := boxSyscallsResult{Support: a.sup}
	c, err := a.set(in.Policy)
	if err != nil {
		return nil, err
	}
	if c != nil {
		res.NotOnArch = slices.Clone(c.prof.notOnArch)
		if in.Canary && c.policy.mode() == SysEnforce {
			res.Canaries = a.canary(ctx, e, c)
		}
	}
	res.Trampoline = a.trampoline()
	a.mu.Lock()
	res.Lost = slices.Clone(a.lost)
	a.mu.Unlock()
	return res, nil
}
