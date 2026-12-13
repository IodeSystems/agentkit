package isolation

// A docker box across a keep-boxes handover (handover.go, design §17).
// Its containers are the daemon's, and outlive any client; what is this
// process's is the CLI children that carry the box: the attach (docker
// start -a -i: the box agent's stdio, the link) and, with domain rules,
// the resolver sidecar's run -i (its stdout the events, its stdin the
// flush control). Both are this process's children, so they keep their
// pids across the exec; their pipes are passed on. Also passed on:
//
//   - the driver's instance (handover_host.go): its id is on every
//     container's labels, and its lock is what keeps a peer's reapDead
//     from removing them; the successor IS that instance;
//   - the box's held namespaces (pid, net) and recorded processes, its
//     cgroup and volumes as learned, its disk scratch and that lock;
//   - the resolver's reader state (nethandover.go).
//
// The attach is reaped through a leader whose lock the handover holds to
// the exec, as a host box's agent is: its pid is never another process's
// while the successor waits on it. The sidecar's CLI is waited only at
// release, in whichever process releases.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// dockerRecord is a docker box's driver record in a handover. Files names
// the driver's files in order: "stderr", "lock", "events", "control",
// "guard-stderr", "ns:<kind>".
type dockerRecord struct {
	Name        string        `json:"name"`
	Holder      string        `json:"holder,omitempty"`
	Guard       string        `json:"guard,omitempty"`
	Agent       string        `json:"agent"`
	Helper      string        `json:"helper,omitempty"`
	Attach      int           `json:"attach"`
	GuardPid    int           `json:"guard_pid,omitempty"`
	Running     bool          `json:"running"`
	Cgroup      string        `json:"cgroup,omitempty"`
	Volumes     []string      `json:"volumes,omitempty"`
	Scratch     string        `json:"scratch,omitempty"`
	Recorded    []recordedRec `json:"recorded,omitempty"`
	Killed      int           `json:"killed,omitempty"`
	Net         *netState     `json:"net,omitempty"`
	Stderr      string        `json:"stderr,omitempty"`
	GuardStderr string        `json:"guard_stderr,omitempty"`
	Files       []string      `json:"files"`
}

// carried is the instance a handover passes on (nil: none taken).
func (d *dockerDriver) carried() *dockerInstance {
	d.imu.Lock()
	defer d.imu.Unlock()
	return d.inst
}

// adoptInstance makes the handed-over instance this driver's, on its
// carried lock, its container numbering going on. Its dead-peer reap has
// not run in this process: it runs at the first box, as for any instance.
func (d *dockerDriver) adoptInstance(id, lock string, f *os.File, seq int64) {
	d.imu.Lock()
	defer d.imu.Unlock()
	d.inst = &dockerInstance{id: id, lock: lock, f: f}
	d.seq.Store(seq)
}

// started is the box's Started (Start, and resumeDockerBox).
func (b *dockerBox) started(pv Provided) *Started {
	st := &Started{
		Link:     b.link,
		Provided: pv,
		Wait:     func() error { <-b.waited; return b.werr },
		Kill:     b.kill,
		Usage:    func() (Usage, error) { return b.usage(), nil },
		SetLimits: func(l Limits) error {
			return b.setLimits(l)
		},
		Release:    b.release,
		Stderr:     b.stderr.String,
		Hostname:   b.name,
		scratchDir: b.scratch,
		OnNetEvent: b.onNetEvent(),
		NetFlush:   b.onNetFlush(),
		Pids:       b.marks.members,
		Bootstrap: func() error {
			<-b.waited
			b.mu.Lock()
			ran := b.running
			b.mu.Unlock()
			if !ran {
				return &BootstrapError{Kind: KindDocker, Exit: ExitBootstrap, Reason: "the box's container never ran: " + strings.TrimSpace(b.stderr.String())}
			}
			return nil
		},
	}
	var netFrozen *netState
	if b.guard != "" {
		st.handoverPrep = func() (func(), error) {
			ns, err := b.ev.freeze(b.guardOut)
			netFrozen = &ns
			return func() { netFrozen = nil; b.ev.thaw(b.guardOut, b.guardIn) }, err
		}
	}
	st.handover = func() (*driverHandover, error) {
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
		b.lead.mu.Lock()
		if b.lead.gone {
			b.lead.mu.Unlock()
			return nil, errHandoverEnded
		}
		b.mu.Lock()
		r := dockerRecord{Name: b.name, Holder: b.holder, Guard: b.guard, Agent: b.agent, Helper: b.helper, Attach: b.lead.pid,
			Running: b.running, Cgroup: b.cgroup, Volumes: b.volumes, Scratch: b.scratch, Killed: b.killed,
			Stderr: b.stderr.String(), Files: []string{"stderr"}}
		b.mu.Unlock()
		files := []*os.File{b.errR}
		if b.scratchLock != nil {
			r.Files, files = append(r.Files, "lock"), append(files, b.scratchLock)
		}
		if b.guard != "" {
			if netFrozen == nil {
				b.lead.mu.Unlock()
				return nil, fmt.Errorf("the box resolver was not frozen")
			}
			r.Net, r.GuardPid, r.GuardStderr = netFrozen, b.guardProc.Pid, b.guardTail.String()
			r.Files, files = append(r.Files, "events", "control", "guard-stderr"), append(files, b.guardOut, b.guardIn, b.guardErr)
		}
		r.Files, files, r.Recorded = append(r.Files, nsRoles...), append(files, nsFiles...), recorded
		rec, err := json.Marshal(r)
		if err != nil {
			b.lead.mu.Unlock()
			return nil, err
		}
		return &driverHandover{rec: rec, files: files, thaw: b.lead.mu.Unlock}, nil
	}
	return st
}

// resumeDockerBox is a docker box in a handover's successor: on this
// host's docker driver, whose instance must be the handed-over one.
func resumeDockerBox(h *LocalHost, bh BoxHandover, link *pipeLink, files []*os.File) (*Started, error) {
	var r dockerRecord
	if err := json.Unmarshal(bh.Driver, &r); err != nil || r.Attach <= 0 || len(files) != len(r.Files) || len(r.Files) == 0 || r.Files[0] != "stderr" {
		return nil, fmt.Errorf("isolation: box %s: a docker box's handover record does not match its %d files", bh.ID, len(files))
	}
	d := h.docker
	inst := d.carried()
	if inst == nil || !strings.HasPrefix(r.Name, "agentkit-"+inst.id+"-") {
		return nil, fmt.Errorf("isolation: box %s: its containers are not this host's docker instance's", bh.ID)
	}
	cli, _, err := d.cli()
	if err != nil {
		return nil, fmt.Errorf("isolation: box %s: %w", bh.ID, err)
	}
	b := &dockerBox{cli: cli, inst: inst, name: r.Name, holder: r.Holder, guard: r.Guard, agent: r.Agent, helper: r.Helper,
		spec: bh.Spec, marks: newBoxMarks(), link: link, waited: make(chan struct{}), stderr: &tailBuf{max: 8 << 10},
		running: r.Running, cgroup: r.Cgroup, volumes: r.Volumes, scratch: r.Scratch, killed: r.Killed}
	_, _ = b.stderr.Write([]byte(r.Stderr))
	b.errR = files[0]
	for i, role := range r.Files[1:] {
		f := files[i+1]
		switch {
		case role == "lock":
			b.scratchLock = f
		case role == "events":
			b.guardOut = f
		case role == "control":
			b.guardIn = f
		case role == "guard-stderr":
			b.guardErr = f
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
			return nil, fmt.Errorf("isolation: box %s: a docker handover file %q", bh.ID, role)
		}
	}
	if r.Guard != "" && (b.guardOut == nil || b.guardIn == nil || b.guardErr == nil || r.Net == nil || r.GuardPid <= 0) {
		return nil, fmt.Errorf("isolation: box %s: a box resolver's handover is not whole", bh.ID)
	}
	if (r.Scratch != "") != (b.scratchLock != nil) {
		return nil, fmt.Errorf("isolation: box %s: a disk scratch's handover is not whole", bh.ID)
	}
	for _, rp := range r.Recorded {
		b.marks.recorded[rp.Pid] = recordedProc{start: rp.Start, own: rp.Own}
	}
	if r.Killed > 0 {
		b.killOnce.Do(func() {})
	}
	attach, err := os.FindProcess(r.Attach)
	if err != nil {
		return nil, err
	}
	var guard *os.Process
	if r.Guard != "" {
		if guard, err = os.FindProcess(r.GuardPid); err != nil {
			return nil, err
		}
	}
	b.attach = attach
	b.lead = ownedLeader(r.Attach)
	go func() { _, _ = io.Copy(b.stderr, b.errR) }()
	go func() {
		b.werr = b.lead.reap(nil, func() error { _, err := attach.Wait(); return err })
		close(b.waited)
	}()
	if r.Guard != "" {
		b.guardProc = guard
		b.guardWait = func() error { _, err := guard.Wait(); return err }
		b.guardTail = &tailBuf{max: 4 << 10}
		_, _ = b.guardTail.Write([]byte(r.GuardStderr))
		go func() { _, _ = io.Copy(b.guardTail, b.guardErr) }()
		b.ev.resume(*r.Net, b.guardOut, b.guardIn)
	}
	return b.started(bh.Provided), nil
}
