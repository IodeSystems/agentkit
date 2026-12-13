package isolation

// A bwrap box across a keep-boxes handover (handover.go, design §17). The
// box is this process's child: its leader (pasta with egress, else the
// outer bwrap) keeps its pid across the exec, and so does everything under
// it. What a successor needs is written down here, and every descriptor it
// needs is passed on:
//
//   - the leader's pid (reaped by the successor; its lock held from the
//     handover to the exec, so the zombie cannot be reaped and its id
//     taken meanwhile) and its stderr pipe;
//   - the cgroup (its directory, and whether it is the caller's: its
//     descriptor was only for the clone into it);
//   - the held namespaces (the release check's proof that a process is the
//     box's after its leader is gone) and the recorded processes (pid,
//     start time, ownership);
//   - the scratch and its lock (the disk sweep's liveness: a scratch
//     whose lock is free is a dead run's, and removed);
//   - the box resolver's event and control FIFOs, and the reader's state
//     (nethandover.go).
//
// pasta's nft egress chain and every rule in it live in the box's network
// namespace, in the kernel: nothing of them is in this process to carry.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// bwrapRecord is a bwrap box's driver record in a handover. Files names
// the driver's files in order: "stderr", "lock", "events", "control", and
// "ns:<kind>" for each held namespace.
type bwrapRecord struct {
	Pid           int           `json:"pid"`
	Scratch       string        `json:"scratch"`
	Cgroup        string        `json:"cgroup,omitempty"`
	CgroupAdopted bool          `json:"cgroup_adopted,omitempty"`
	Events        string        `json:"events,omitempty"`
	Control       string        `json:"control,omitempty"`
	Net           *netState     `json:"net,omitempty"`
	Recorded      []recordedRec `json:"recorded,omitempty"`
	Killed        int           `json:"killed,omitempty"`
	Stderr        string        `json:"stderr,omitempty"`
	Files         []string      `json:"files"`
}

// recordedRec is one of boxMarks.recorded.
type recordedRec struct {
	Pid   int    `json:"pid"`
	Start uint64 `json:"start"`
	Own   bool   `json:"own,omitempty"`
}

// bwrapStarted is a bwrap box's Started, for its Start and for a
// handover's successor (resumeBwrapBox): the prepared box, its leader,
// link and stderr, and how to wait for the leader.
func bwrapStarted(b *prepared, lead *leader, link *pipeLink, errR *os.File, stderr *tailBuf, wait func() (*os.ProcessState, error)) *Started {
	go func() { _, _ = io.Copy(stderr, errR); _ = errR.Close() }()
	waited := make(chan struct{})
	var werr error
	var ps *os.ProcessState
	go func() {
		werr = lead.reap(nil, func() error { var err error; ps, err = wait(); return err })
		close(waited)
	}()
	st := &Started{
		Link:       link,
		Provided:   provided(probeOf(KindBwrap)),
		scratchDir: b.scratch,
		Wait:       func() error { <-waited; return werr },
		Kill:       func() error { return b.end() },
		Usage: func() (Usage, error) {
			if b.cg == nil {
				return Usage{}, nil
			}
			return b.cg.sample(), nil
		},
		Pids: b.marks.members,
		SetLimits: func(l Limits) error {
			if b.cg == nil {
				return &UnavailableError{Kind: KindBwrap, Reason: "the box has no cgroup to set limits on"}
			}
			return b.cg.set(l)
		},
		Release: func() (CleanupReport, error) {
			_, r, err := b.release(true)
			return r, err
		},
		Stderr: stderr.String,
	}
	var netFrozen *netState // the resolver's, between its prep and the handover
	if b.evf != nil {
		st.OnNetEvent, st.NetFlush = b.ev.set, b.ev.flush
		st.handoverPrep = func() (func(), error) {
			ns, err := b.ev.freeze(b.evf)
			netFrozen = &ns
			return func() { netFrozen = nil; b.ev.thaw(b.evf, b.ctlf) }, err
		}
	}
	st.Bootstrap = func() error {
		<-waited
		if ps == nil {
			return nil // the wait itself failed: no status to judge by
		}
		return bootstrapOf(ps, b.status())
	}
	st.handover = func() (*driverHandover, error) {
		// The leader's lock is held from here to the exec (or a thaw): its
		// reap waits on it, so the zombie stays for the successor.
		// The marks first (boxMarks.mu before the leader's lock: a signal
		// takes them in that order).
		var nsFiles []*os.File
		var nsRoles []string
		var recorded []recordedRec
		m := b.marks
		m.mu.Lock()
		for _, k := range nsKinds {
			for _, f := range m.ns[k] {
				nsRoles, nsFiles = append(nsRoles, "ns:"+k), append(nsFiles, f)
			}
		}
		for pid, rp := range m.recorded {
			recorded = append(recorded, recordedRec{Pid: pid, Start: rp.start, Own: rp.own})
		}
		m.mu.Unlock()
		lead.mu.Lock()
		if lead.gone {
			lead.mu.Unlock()
			return nil, errHandoverEnded
		}
		r := bwrapRecord{Pid: lead.pid, Scratch: b.scratch, Events: b.events, Control: b.control, Net: netFrozen,
			Killed: b.killed, Stderr: stderr.String(), Files: []string{"stderr"}}
		files := []*os.File{errR}
		if b.cg != nil {
			r.Cgroup, r.CgroupAdopted = b.cg.dir, b.cg.adopted
		}
		if b.lock != nil {
			r.Files, files = append(r.Files, "lock"), append(files, b.lock)
		}
		if b.evf != nil {
			if netFrozen == nil {
				lead.mu.Unlock()
				return nil, fmt.Errorf("the box resolver was not frozen")
			}
			r.Files, files = append(r.Files, "events", "control"), append(files, b.evf, b.ctlf)
		}
		r.Files, files, r.Recorded = append(r.Files, nsRoles...), append(files, nsFiles...), recorded
		rec, err := json.Marshal(r)
		if err != nil {
			lead.mu.Unlock()
			return nil, err
		}
		return &driverHandover{rec: rec, files: files, thaw: lead.mu.Unlock}, nil
	}
	return st
}

// resumeBwrapBox is a bwrap box in a handover's successor.
func resumeBwrapBox(_ *LocalHost, bh BoxHandover, link *pipeLink, files []*os.File) (*Started, error) {
	var r bwrapRecord
	if err := json.Unmarshal(bh.Driver, &r); err != nil || r.Pid <= 0 || len(files) != len(r.Files) || len(r.Files) == 0 || r.Files[0] != "stderr" {
		return nil, fmt.Errorf("isolation: box %s: a bwrap box's handover record does not match its %d files", bh.ID, len(files))
	}
	b := &prepared{scratch: r.Scratch, marks: newBoxMarks(), events: r.Events, control: r.Control, killed: r.Killed}
	if r.Cgroup != "" {
		b.cg = &boxCgroup{dir: r.Cgroup, fd: -1, adopted: r.CgroupAdopted}
		b.marks.cg = b.cg
	}
	errR := files[0]
	for i, role := range r.Files[1:] {
		f := files[i+1]
		switch {
		case role == "lock":
			b.lock = f
		case role == "events":
			b.evf = f
		case role == "control":
			b.ctlf = f
		case strings.HasPrefix(role, "ns:"):
			var st syscall.Stat_t
			if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
				return nil, fmt.Errorf("isolation: box %s: a held namespace: %w", bh.ID, err)
			}
			if b.marks.ns[role[3:]] == nil {
				return nil, fmt.Errorf("isolation: box %s: a held namespace of kind %q", bh.ID, role[3:])
			}
			b.marks.ns[role[3:]][st.Ino] = f
		default:
			return nil, fmt.Errorf("isolation: box %s: a bwrap handover file %q", bh.ID, role)
		}
	}
	if (b.evf == nil) != (b.ctlf == nil) || (b.evf != nil && r.Net == nil) {
		return nil, fmt.Errorf("isolation: box %s: a box resolver's handover is not whole", bh.ID)
	}
	for _, rp := range r.Recorded {
		b.marks.recorded[rp.Pid] = recordedProc{start: rp.Start, own: rp.Own}
	}
	if r.Killed > 0 {
		b.killOnce.Do(func() {}) // its first kill counted already
	}
	proc, err := os.FindProcess(r.Pid)
	if err != nil {
		return nil, err
	}
	lead := ownedLeader(r.Pid)
	b.marks.setLeader(lead)
	if b.evf != nil {
		b.ev.resume(*r.Net, b.evf, b.ctlf)
	}
	stderr := &tailBuf{max: 8 << 10}
	_, _ = stderr.Write([]byte(r.Stderr))
	st := bwrapStarted(b, lead, link, errR, stderr, proc.Wait)
	st.Provided = bh.Provided
	return st, nil
}
