package isolation

// Stray jobs: what a KeepBackground exec leaves running (ExecSpec.KeepBackground).
//
// A foreground exec's group is killed at its exit (exec.go), which is right
// for a command and wrong for `npm run dev &`: an agent starts a server,
// then tests it in its next command (dun's bash tool; a Terminal-Bench task
// failed on exactly this). With KeepBackground the exit kills nothing.
// While the leader is still an unreaped zombie (its group id provably the
// exec's: group.go), the engine reads the process table and ADOPTS what is
// left as box-owned jobs of Kind "stray", then Wait returns at once.
//
// Who is adopted: every live process in the exec's group (where a shell's
// `&` children land), and every descendant of one of those by the parent
// chain, plus the leader's descendants a light poll recorded while it ran
// (pid and start time, every strayWatchEvery): a setsid'd child whose
// parent was the leader is reparented away AT the leader's exit, before the
// zombie can be seen, so the poll is the only link to it. One that is
// started and orphaned between two polls is missed: not adopted, not killed
// (the group kill never reached a setsid'd process either), and a bwrap
// box's pid namespace ends it at release. Adopted processes are grouped by
// process group: the exec's own group is one job, each other group (a
// setsid'd server and what it forks) another, and a job's Argv is its
// group leader's argv as the process table shows it, or, the leader gone
// (the exec's own group: the leader was the shell), its oldest member's.
//
// Output is DRAINED, never closed. The strays hold the exec's stdout and
// stderr pipes; the engine's copiers keep reading them, into one ring per
// exec (the box's ring size, masked as every job's output is, the exec's
// mask carry-over moved over so no secret is split across the switch) that
// every stray job of that exec replays: a pipe does not say which process
// wrote. The switch is at the exit, exactly: what the pipes hold once the
// leader is reaped is read into the exec's own sink first
// (pipehandover.go), so nothing the exec wrote before it ends up in the
// ring. A server never blocks on a full pipe and never dies of SIGPIPE or
// EPIPE because its exec returned.
//
// THE KILL RULE (aw4): a stray is signalled ONE PID AT A TIME, never by
// group. Its group's leader is reaped (the shell), or not ours to wait for
// (a setsid'd leader), so its pgid may be another's by now: kill(-pgid) is
// never sent for a stray group. The pids signalled are the recorded members
// (pid AND start time) plus the new descendants of recorded members found
// by walking the parent chain, each step's start time no earlier than its
// parent's; the walk runs again right before every signal, so a worker a
// stray forked after adoption is reached. A pid whose start time no longer
// matches is gone and is never signalled. The window between reading a
// pid's start time and kill(2) is the same residual group.go names for a
// host-waited leader: a full pid wrap in microseconds.
//
// A stray job ends when its last member is gone (a zombie counts as gone).
// Its exit status is the leader's only when this agent reaped the leader
// itself (it was this process's child: a box agent that is a pid
// namespace's reaper); otherwise ExitStatus.Unknown. Membership is checked
// every strayCheckEvery, and quickly after a signal. Jobs, Job's replay and
// Signal work on stray jobs as on any job; the box's release ends them
// (killAll), and since they are owned, killing them there never makes the
// report dirty.

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/secretmask"
)

// procEntry is one process as the platform's process table shows it
// (procInfo, listProcs: /proc on Linux, sysctl on macOS). start is a start
// time in the platform's units; with the pid it names one process.
type procEntry struct {
	pid, ppid, pgid int
	start           uint64
	zombie          bool
}

const (
	// strayWatchEvery is the poll of a running KeepBackground exec's
	// descendants (the setsid'd ones the exit would lose).
	strayWatchEvery = 250 * time.Millisecond
	// strayCheckEvery is the steady check of stray jobs' members.
	strayCheckEvery = time.Second
)

// strayGroup is one adopted process group: a stray job's members.
type strayGroup struct {
	pgid    int
	members map[int]uint64 // pid → start time; under e.strayMu
	exit    *ExitStatus    // the leader's, when this agent reaped it
	out     *strayOut
	// argv is the job's name, re-read at every refresh (strayArgv), not
	// once at adoption: a `&` child is adopted while it may still be the
	// forked shell, and only its exec gives it the name a desk shows
	// ("npm run dev"). Under e.strayMu.
	argv []string
}

// strayArgv is a stray group's current name: its leader's argv while the
// leader is a member, else its oldest readable member's. nil when no
// member's argv can be read (the last one ended).
func strayArgv(pgid int, members map[int]uint64) []string {
	if _, ok := members[pgid]; ok {
		if argv := procArgv(pgid); argv != nil {
			return argv
		}
	}
	return oldestArgv(members)
}

// strayOut is the output one exec's stray jobs share.
type strayOut struct {
	sink    *outSink
	live    int // stray jobs of the exec not ended; under e.strayMu
	drained <-chan struct{}
	grace   time.Duration
}

// descendantsOf is roots (pid → start, each matched against list) and
// every live descendant of one, by ppid, a child never older than its
// parent (a pid reused under a recorded parent is not its child).
func descendantsOf(list []procEntry, roots map[int]uint64) map[int]procEntry {
	idx := make(map[int]procEntry, len(list))
	children := map[int][]procEntry{}
	for _, c := range list {
		idx[c.pid] = c
		children[c.ppid] = append(children[c.ppid], c)
	}
	out := map[int]procEntry{}
	var queue []procEntry
	for pid, start := range roots {
		if c, ok := idx[pid]; ok && c.start == start {
			out[pid] = c
			queue = append(queue, c)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, c := range children[queue[i].pid] {
			if _, ok := out[c.pid]; ok || c.zombie || c.start < queue[i].start {
				continue
			}
			out[c.pid] = c
			queue = append(queue, c)
		}
	}
	return out
}

// watchDescendants records the running leader's descendants until stop:
// the link to a setsid'd child that the leader's exit cuts.
func (p *localProc) watchDescendants(stop <-chan struct{}) {
	lead, ok := procInfo(p.lead.pid)
	if !ok {
		return
	}
	t := time.NewTicker(strayWatchEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		list, err := listProcs()
		if err != nil {
			continue
		}
		d := descendantsOf(list, map[int]uint64{lead.pid: lead.start})
		p.seenMu.Lock()
		seen := make(map[int]uint64, len(d))
		for pid, c := range d {
			if pid != lead.pid {
				seen[pid] = c.start
			}
		}
		// What was seen and is still running stays: its parent may be gone.
		for _, c := range list {
			if s, ok := p.seen[c.pid]; ok && s == c.start && !c.zombie {
				seen[c.pid] = s
			}
		}
		p.seen = seen
		p.seenMu.Unlock()
	}
}

// strayScan finds what the exec leaves, by process group (pgid → pid →
// start). It runs at the exit while the leader is an unreaped zombie, the
// one moment its pgid provably names its group (group.go).
func (p *localProc) strayScan() map[int]map[int]uint64 {
	list, err := listProcs()
	if err != nil {
		return nil
	}
	lead := p.lead.pid
	roots := map[int]uint64{}
	for _, c := range list {
		if c.pid != lead && !c.zombie && c.pgid == lead {
			roots[c.pid] = c.start
		}
	}
	p.seenMu.Lock()
	for pid, s := range p.seen {
		roots[pid] = s
	}
	p.seenMu.Unlock()
	self := os.Getpid()
	groups := map[int]map[int]uint64{}
	for pid, c := range descendantsOf(list, roots) {
		if pid == lead || pid == self || c.zombie {
			continue
		}
		if groups[c.pgid] == nil {
			groups[c.pgid] = map[int]uint64{}
		}
		groups[c.pgid][pid] = c.start
	}
	return groups
}

// adoptStrays makes a stray job of each group, moves the exec's output to
// their shared ring, and starts the membership check. It returns the jobs.
func (e *execEngine) adoptStrays(p *localProc, groups map[int]map[int]uint64, drained <-chan struct{}, grace time.Duration) []*localProc {
	if len(groups) == 0 {
		return nil
	}
	e.mu.Lock()
	ring := e.ring
	e.mu.Unlock()
	so := &strayOut{sink: &outSink{cap: ring, ring: []byte{}}, drained: drained, grace: grace}
	pgids := make([]int, 0, len(groups))
	for g := range groups {
		pgids = append(pgids, g)
	}
	// The exec's own group first, then by pgid: ids in a stable order.
	slices.SortFunc(pgids, func(a, b int) int {
		if (a == p.lead.pid) != (b == p.lead.pid) {
			if a == p.lead.pid {
				return -1
			}
			return 1
		}
		return a - b
	})
	now := time.Now()
	var jobs []*localProc
	for _, pgid := range pgids {
		members := groups[pgid]
		argv := strayArgv(pgid, members)
		if argv == nil {
			argv = []string{"?"}
		}
		e.mu.Lock()
		e.next++
		id := "p" + fmt.Sprint(e.next)
		e.mu.Unlock()
		sp := &localProc{e: e, id: id, spec: ExecSpec{Argv: argv}, start: now, done: make(chan struct{}),
			background: true, sink: so.sink, from: p.id,
			stray: &strayGroup{pgid: pgid, members: members, out: so, argv: argv}}
		sp.out = sp.sink
		jobs = append(jobs, sp)
	}
	// The switch: from here every byte read off the exec's pipes goes to
	// the strays' ring, masked by the exec's own streams (their
	// carry-over with them; they follow the box's masker). The copiers are halted here, the pipes'
	// pre-exit bytes already in the exec's sink (pipehandover.go).
	p.outMu.Lock()
	p.sink.mu.Lock()
	so.sink.masks, p.sink.masks = p.sink.masks, [3]*secretmask.Stream{}
	p.sink.mu.Unlock()
	p.out = so.sink
	p.outMu.Unlock()

	e.strayMu.Lock()
	so.live = len(jobs)
	e.strays = append(e.strays, jobs...)
	start := !e.strayRunning
	e.strayRunning = true
	if e.strayPoke == nil {
		e.strayPoke = make(chan struct{}, 1)
	}
	e.strayMu.Unlock()
	// They hold their exec's environment, so its resources' facts: a
	// resource's release waits for them too (resourceagent.go).
	e.res.inherit(p, jobs)
	for _, sp := range jobs {
		e.register(sp)
	}
	if start {
		go e.runStrays()
	}
	return jobs
}

// oldestArgv is the argv of the member that started first (lowest pid on
// a tie) and can still be read.
func oldestArgv(members map[int]uint64) []string {
	pids := make([]int, 0, len(members))
	for pid := range members {
		pids = append(pids, pid)
	}
	slices.SortFunc(pids, func(a, b int) int {
		if members[a] != members[b] {
			if members[a] < members[b] {
				return -1
			}
			return 1
		}
		return a - b
	})
	for _, pid := range pids {
		if argv := procArgv(pid); argv != nil {
			return argv
		}
	}
	return nil
}

// refreshStraysLocked brings every stray job's members up to date: a
// member whose pid is gone, whose start time differs, or that is a zombie
// is dropped (a zombie child of this process is reaped, and a group
// leader's status kept); a process whose parent chain reaches a live
// member joins that member's job. It returns the jobs left with no
// member, taken off e.strays. With e.strayMu held.
func (e *execEngine) refreshStraysLocked() []*localProc {
	if len(e.strays) == 0 {
		return nil
	}
	list, err := listProcs()
	if err != nil {
		return nil
	}
	idx := make(map[int]procEntry, len(list))
	for _, c := range list {
		idx[c.pid] = c
	}
	self := os.Getpid()
	owner := map[int]*strayGroup{}
	for _, sp := range e.strays {
		g := sp.stray
		for pid, start := range g.members {
			c, ok := idx[pid]
			switch {
			case !ok || c.start != start:
				delete(g.members, pid)
			case c.zombie:
				if c.ppid == self {
					g.reap(pid)
				}
				delete(g.members, pid)
			default:
				owner[pid] = g
			}
		}
	}
	// New descendants: walk each process's parent chain up to a member.
	for _, c := range list {
		if c.zombie || c.pid == self || owner[c.pid] != nil {
			continue
		}
		chain := []procEntry{c}
		cur := c
		for range 64 {
			par, ok := idx[cur.ppid]
			if !ok || par.pid == cur.pid || par.start > cur.start {
				break
			}
			if g := owner[par.pid]; g != nil {
				for _, x := range chain {
					if !x.zombie {
						g.members[x.pid] = x.start
						owner[x.pid] = g
					}
				}
				break
			}
			chain = append(chain, par)
			cur = par
		}
	}
	var ended []*localProc
	live := e.strays[:0]
	for _, sp := range e.strays {
		if len(sp.stray.members) == 0 {
			ended = append(ended, sp)
		} else {
			if argv := strayArgv(sp.stray.pgid, sp.stray.members); argv != nil {
				sp.stray.argv = argv
			}
			live = append(live, sp)
		}
	}
	clear(e.strays[len(live):])
	e.strays = live
	return ended
}

// reap waits for pid, a zombie child of this process (a box agent that
// reaps its pid namespace's orphans), and keeps the status of the group's
// leader: the one case a stray job's exit code is known.
func (g *strayGroup) reap(pid int) {
	var ws syscall.WaitStatus
	var ru syscall.Rusage
	if got, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, &ru); err != nil || got != pid || pid != g.pgid {
		return
	}
	var st ExitStatus
	if ws.Signaled() {
		st.Signal = ws.Signal().String()
		st.Code = 128 + int(ws.Signal())
	} else {
		st.Code = ws.ExitStatus()
	}
	st.Usage.CPUMS = (time.Duration(ru.Utime.Nano()) + time.Duration(ru.Stime.Nano())).Milliseconds()
	g.exit = &st
}

// signalStray is the kill rule: the walk for new descendants, then each
// member that is still the process recorded at its pid, by pid. Never
// kill(-pgid).
func (e *execEngine) signalStray(p *localProc, sig syscall.Signal) error {
	e.strayMu.Lock()
	ended := e.refreshStraysLocked()
	var err error
	for pid, start := range p.stray.members {
		c, ok := procInfo(pid)
		if !ok || c.start != start || c.zombie {
			continue // gone: its pid may be another's
		}
		if e := sysKill(pid, sig); e != nil && !errors.Is(e, syscall.ESRCH) {
			err = e
		}
	}
	e.strayMu.Unlock()
	e.endStrays(ended)
	e.pokeStrays()
	return err
}

func (e *execEngine) pokeStrays() {
	e.strayMu.Lock()
	ch := e.strayPoke
	e.strayMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

// runStrays checks the stray jobs' members every strayCheckEvery, and
// quickly (1 ms, doubling) after a signal, until none is left.
func (e *execEngine) runStrays() {
	e.strayMu.Lock()
	poke := e.strayPoke
	e.strayMu.Unlock()
	pause := strayCheckEvery
	t := time.NewTimer(pause)
	defer t.Stop()
	for {
		select {
		case <-poke:
			pause = time.Millisecond
		case <-t.C:
		}
		e.strayMu.Lock()
		ended := e.refreshStraysLocked()
		left := len(e.strays)
		if left == 0 {
			e.strayRunning = false
		}
		e.strayMu.Unlock()
		e.endStrays(ended)
		if left == 0 {
			return
		}
		t.Reset(pause)
		pause = min(2*pause, strayCheckEvery)
	}
}

// endStrays finishes jobs with no member left. The last of an exec's ends
// its shared output once the copiers drained (within the exec's grace: a
// process the adoption missed may still hold a pipe).
func (e *execEngine) endStrays(ended []*localProc) {
	for _, sp := range ended {
		st := ExitStatus{Code: -1, Unknown: true,
			Reason: "a stray job's leader was not this agent's to reap: its exit status is unknown"}
		if x := sp.stray.exit; x != nil {
			st = *x
		}
		st.Usage.WallMS = time.Since(sp.start).Milliseconds()
		sp.finish(st)
		so := sp.stray.out
		e.strayMu.Lock()
		so.live--
		last := so.live == 0
		e.strayMu.Unlock()
		if last {
			go func() {
				if so.grace > 0 {
					select {
					case <-so.drained:
					case <-time.After(so.grace):
					}
				} else {
					<-so.drained
				}
				so.sink.finish()
			}()
		}
	}
}

// strayPIDs is a stray job's live members, sorted.
func (e *execEngine) strayPIDs(g *strayGroup) []int {
	pids, _ := e.strayView(g)
	return pids
}

// strayView is a stray job's live members and its current name, read
// together under e.strayMu.
func (e *execEngine) strayView(g *strayGroup) ([]int, []string) {
	e.strayMu.Lock()
	defer e.strayMu.Unlock()
	pids := make([]int, 0, len(g.members))
	for pid := range g.members {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	return pids, slices.Clone(g.argv)
}
