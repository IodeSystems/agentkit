package isolation

// When a process group's id may still be signalled.
//
// Every process this package starts as the head of something (a box's
// pasta or outer bwrap, a host box's agent, an exec, a one-shot) is a group
// leader (Setpgid), and its group is how a kill reaches what it started.
// The group's id is the leader's pid, and Linux reserves that id only while
// SOME member of the group (or the session) is unreaped. Once the leader is
// reaped and its last member gone, the pid is free: the next process to get
// it may lead a group of its own (another box's leader, made by this very
// process with Setpgid, is the likely one). kill(-pgid) then SIGKILLs a
// stranger, and a /proc scan that counts "pgrp == old leader" as the box's
// reports that stranger as left over, which taints the host (aw4 found
// this on a one-shot released after its Wait).
//
// So the group is signalled, and its pgid matched, only while it is
// provably still ours:
//
//   - the leader is unreaped: its pid, and so the group's id, cannot be
//     another's. When this package owns the Wait, leader.reap waits for the
//     exit WITHOUT reaping (waitid WNOWAIT; kqueue NOTE_EXIT on macOS),
//     marks the leader gone under the lock every group signal holds, and
//     only then reaps: no signal can land in the gap. When the host owns
//     the Wait (a OneShot's Cmd), "unreaped" is asked of os.Process
//     (Signal(0) is ErrProcessDone once Wait has run; with a pidfd it names
//     that process and no other), and the gap between that answer and the
//     kill is the residual: a full pid wrap in microseconds.
//   - or a member the release recorded earlier, while the group was
//     provably ours, is still unreaped (identified by pid AND start time,
//     so a reused pid is not mistaken for it): that member holds the id.
//
// After that, a process whose pgrp equals the old leader's pid proves
// nothing; it is the box's only if it is tied to it some other way (its
// namespaces, the owned cgroup, the recorded descendant walk: reap.go).

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

// killHook, when set, replaces kill(2) for every signal this file and
// reap.go send: a test swaps it to see what a release would signal, which
// a real pid reuse cannot be made to show on demand.
var killHook atomic.Pointer[func(pid int, sig syscall.Signal) error]

// sysKill is kill(2), through killHook.
func sysKill(pid int, sig syscall.Signal) error {
	if h := killHook.Load(); h != nil {
		return (*h)(pid, sig)
	}
	return syscall.Kill(pid, sig)
}

// groupSignalSafe is the rule: a group id may be signalled, and matched as
// a box's, while its leader is unreaped, or while a member recorded as
// the box's (and still unreaped) holds it.
func groupSignalSafe(leaderReaped bool, liveRecordedMembers int) bool {
	return !leaderReaped || liveRecordedMembers > 0
}

// leader is a group leader this package started.
type leader struct {
	pid  int
	proc *os.Process // set when the host owns the Wait (a OneShot)

	mu   sync.Mutex
	gone bool // reaped, or about to be (set under mu before the reap)
}

// ownedLeader is a leader whose Wait this package runs through reap.
func ownedLeader(pid int) *leader { return &leader{pid: pid} }

// hostWaitedLeader is a leader whose Wait the host runs (OneShot.Cmd).
func hostWaitedLeader(p *os.Process) *leader { return &leader{pid: p.Pid, proc: p} }

// reaped reports whether the leader's id may already be another's.
func (l *leader) reaped() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reapedLocked()
}

func (l *leader) reapedLocked() bool {
	if l.gone {
		return true
	}
	return l.proc != nil && errors.Is(l.proc.Signal(syscall.Signal(0)), os.ErrProcessDone)
}

// signalGroup sends sig to the leader's group while the leader is
// unreaped; sent says whether it did. A group already gone is not an
// error.
func (l *leader) signalGroup(sig syscall.Signal) (sent bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reapedLocked() {
		return false, nil
	}
	err = sysKill(-l.pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		err = nil
	}
	return true, err
}

// reap runs wait (the cmd.Wait that reaps the leader) so that no group
// signal can follow the reap: it waits for the exit without reaping, sends
// the group what atExit returns (nil or 0: nothing) while the zombie still
// holds its id, marks the leader gone, and only then reaps. atExit runs
// under the leader's lock: it must not signal through l. Where the exit
// cannot be waited for without reaping, the leader is marked gone right
// after wait returns and atExit is not sent: a signal after the reap is
// exactly what this file exists to prevent.
func (l *leader) reap(atExit func() syscall.Signal, wait func() error) error {
	if waitExited(l.pid) {
		l.mu.Lock()
		if atExit != nil {
			if sig := atExit(); sig != 0 {
				_ = sysKill(-l.pid, sig)
			}
		}
		l.gone = true
		l.mu.Unlock()
		return wait()
	}
	err := wait()
	l.mu.Lock()
	l.gone = true
	l.mu.Unlock()
	return err
}
