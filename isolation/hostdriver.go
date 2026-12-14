package isolation

// KindHost (design §7): no isolation, the owner's explicit choice. The box
// agent runs as a plain child of the host agent, in a process group of its
// own, with the Spec's environment and nothing else. That is the one wall
// it has, so env.clean is the one guarantee it MEASURES (Probed); anything
// more is what the deployment around the host stands behind
// (LocalHostConfig.Declared: a raw host in a VM or a pod), claimed Declared
// with its Basis, and meeting a Require only under Accept: [declared].
//
// It is never picked by ranking: only a Spec's Kind, a Policy's Providers,
// or the host owner's Floor.Providers name it (guarantee.go). A Spec field
// asking for a wall it does not have is refused, never quietly dropped: no
// mounts, overlays, hidden directories, network rules, host ports, or a
// network other than the host's own. Its box is destroyed at release like
// every box; its CleanupReport checks nothing (NotChecked: with no cgroup
// a process that left the group with setsid is out of reach, and nothing
// here could say it is gone; with one, release's cgroup.kill reaches it,
// but the report still claims no check it did not make).
//
// Limits and cgroups it does take, as bwrap does (hostCgroup): a cgroup is
// not a wall between the child and the host, it is accounting and a
// ceiling, and a host-kind run (boxrun -host, -nest) under a budget
// without them is half a budget. With a CgroupParent the child is cloned
// straight into a cgroup of its own under it with the Limits applied;
// with Spec.Cgroup into the caller's; Limits with neither are refused
// (fail closed). limits.cgroup is claimed only for a box that has one:
// the probe offers it where cgroup v2 is mounted, and forSpec drops it for
// a Spec that names no cgroup.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

type hostDriver struct{}

func init() { Register(hostDriver{}) }

func (hostDriver) Kind() Kind { return KindHost }

// Probe: always available (it needs nothing), and env.clean measured by
// construction (exec.Cmd.Env is the Spec's alone).
func (hostDriver) Probe() Probe {
	gs := []Guarantee{GEnvClean}
	var basis map[Guarantee]string
	// Claimed per box, only where a cgroup is placed (forSpec drops it for
	// a Spec with none).
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		gs = append(gs, GLimitsCgroup)
		basis = map[Guarantee]string{GLimitsCgroup: memoryLimitBasis}
	}
	return Probe{Kind: KindHost, Available: true, Implemented: true, Guarantees: gs, Provenance: probedAll(gs), Basis: basis,
		Version: runtime.GOOS, StartCost: 5 * time.Millisecond, Detail: map[string]string{"walls": "none"}}
}

// refuse is the first Spec field asking for a wall a plain child lacks.
// Network "" is the host's own network, as the deployment around it has
// it (so a declared net.policy is the deployment's); NetFull says so too.
func (hostDriver) refuse(spec Spec) error {
	no := func(field string) error {
		return &UnavailableError{Kind: KindHost, Reason: "the host provider has no walls: Spec." + field + " cannot be applied"}
	}
	switch {
	case len(spec.Mounts) > 0:
		return no("Mounts")
	case len(spec.Overlays) > 0:
		return no("Overlays")
	case len(spec.Hide) > 0:
		return no("Hide")
	case spec.Network != "" && spec.Network != NetFull:
		return no("Network " + string(spec.Network) + " (the box is on the host's network)")
	case len(spec.Rules) > 0:
		return no("Rules")
	case len(spec.HostPorts) > 0:
		return no("HostPorts")
	case spec.Cgroup != "" && (spec.CgroupParent != "" || !spec.Limits.IsZero()):
		return &UnavailableError{Kind: KindHost, Reason: "Cgroup places the box in a cgroup the caller owns: it takes no CgroupParent, and no Limits (set them on that cgroup)"}
	case spec.Cgroup == "" && spec.CgroupParent == "" && !spec.Limits.IsZero():
		return &UnavailableError{Kind: KindHost, Reason: "limits were asked and no cgroup parent was given to apply them under (isolation.DelegatedCgroup finds or makes one)"}
	}
	return nil
}

// hostCgroup is the box's cgroup, as bwrap's: the caller's (Spec.Cgroup),
// one of its own under CgroupParent with the Limits, or none (nil).
func hostCgroup(spec Spec) (*boxCgroup, error) {
	switch {
	case spec.Cgroup != "":
		return adoptCgroup(KindHost, spec.Cgroup)
	case spec.CgroupParent != "":
		return newCgroup(KindHost, spec.CgroupParent, spec.Limits)
	}
	return nil, nil
}

// hostSetLimits is a host box's SetLimits: on its own cgroup only.
func hostSetLimits(cg *boxCgroup, l Limits) error {
	switch {
	case cg == nil:
		return &UnavailableError{Kind: KindHost, Reason: "the box has no cgroup to set limits on (it was started with no CgroupParent)"}
	case cg.adopted:
		return &UnavailableError{Kind: KindHost, Reason: "the box is in the caller's cgroup (Spec.Cgroup): set its limits there"}
	}
	return cg.set(l)
}

// hostUsage is the box's cgroup sampled, or nothing measured without one.
func hostUsage(cg *boxCgroup) Usage {
	if cg == nil {
		return Usage{}
	}
	return cg.sample()
}

// cmd is the plain child: its argv, the environment env and nothing else,
// in its own process group, at dir (the Tree, else /).
func hostCmd(ctx context.Context, argv, env []string, dir string) (*exec.Cmd, error) {
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); !ok || k == "" {
			return nil, fmt.Errorf("isolation: env entry %q is not KEY=VALUE", redactKV(kv))
		}
	}
	var cmd *exec.Cmd
	if ctx != nil {
		cmd = exec.CommandContext(ctx, argv[0], argv[1:]...)
	} else {
		cmd = exec.Command(argv[0], argv[1:]...)
	}
	cmd.Env = slices.Clone(env)
	if cmd.Env == nil {
		cmd.Env = []string{} // nil would inherit the host agent's
	}
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}

func hostDir(dir, tree string) string {
	if dir == "" {
		dir = tree
	}
	if dir == "" {
		dir = "/"
	}
	return dir
}

// killGroup SIGKILLs l's process group while its leader is not reaped
// (until then the kernel keeps the group's id from another: group.go).
// A nil l (the command never started) has nothing to kill.
func killGroup(l *leader) error {
	if l == nil {
		return nil
	}
	_, err := l.signalGroup(syscall.SIGKILL)
	return err
}

func (d hostDriver) Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error) {
	if err := d.refuse(spec); err != nil {
		return nil, err
	}
	if len(ex.Argv) == 0 || ex.Argv[0] == "" {
		return nil, errors.New("isolation: no command")
	}
	env := append(append(append([]string(nil), spec.Env...), ex.Env...), ex.Secrets...)
	cmd, err := hostCmd(ctx, ex.Argv, env, hostDir(ex.Dir, spec.Tree))
	if err != nil {
		return nil, err
	}
	// The host owns the Wait: whether the leader is reaped is asked of its
	// os.Process at each kill (reading cmd.ProcessState raced Wait's write
	// of it from Cancel's goroutine).
	lead := func() *leader {
		if cmd.Process == nil {
			return nil
		}
		return hostWaitedLeader(cmd.Process)
	}
	cg, err := hostCgroup(spec)
	if err != nil {
		return nil, err
	}
	if cg != nil {
		intoCgroup(cmd.SysProcAttr, cg.fd)
	}
	cmd.Cancel = func() error { return killGroup(lead()) }
	var once sync.Once
	var use Usage
	var rerr error
	one := &OneShot{Cmd: cmd,
		Kill:      func() error { return killGroup(lead()) },
		Bootstrap: func() error { return nil }, // a plain child has no box to fail first
	}
	one.Release = func() (Usage, CleanupReport, error) {
		once.Do(func() {
			_ = killGroup(lead())
			if cg != nil {
				use, rerr = cg.release(cmd.Process != nil)
			}
		})
		return use, notChecked(""), rerr
	}
	return one, nil
}

// Start runs `agentPath box` as the plain child; its stdio is the link.
// Kill closes the link first (the agent kills what it started when it
// reads EOF: its jobs are in groups of their own), gives it a moment, then
// SIGKILLs the agent's group.
func (d hostDriver) Start(ctx context.Context, spec Spec, agentPath string) (*Started, error) {
	if agentPath == "" || !filepath.IsAbs(agentPath) {
		return nil, fmt.Errorf("isolation: the box agent path %q is not absolute", agentPath)
	}
	if err := d.refuse(spec); err != nil {
		return nil, err
	}
	if spec.Tree != "" {
		if fi, err := os.Stat(spec.Tree); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("isolation: tree %q is not a directory", spec.Tree)
		}
	}
	cmd, err := hostCmd(nil, boxAgentArgv(agentPath), spec.Env, hostDir("", spec.Tree))
	if err != nil {
		return nil, err
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	// Its stderr is a pipe this package holds (not exec's copier): a
	// handover (handover.go) passes it on with the link, or the agent's
	// next stderr write after an exec would be a SIGPIPE.
	errR, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	cg, err := hostCgroup(spec)
	if err == nil && cg != nil {
		intoCgroup(cmd.SysProcAttr, cg.fd)
	}
	if err == nil {
		err = cmd.Start()
		if err != nil {
			if cg != nil {
				_, _ = cg.release(false)
			}
			err = &BootstrapError{Kind: KindHost, Exit: ExitBootstrap, Reason: err.Error()}
		}
	}
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		errR.Close()
		errW.Close()
		return nil, err
	}
	inR.Close()
	outW.Close()
	errW.Close()
	// This package owns the Wait: the leader is marked gone before the
	// reap (leader.reap), so a late Kill or Release cannot signal its id.
	pid := cmd.Process.Pid
	return hostStarted(d, pid, cg, &pipeLink{r: outR, w: inW}, errR, func() error { return cmd.Wait() }), nil
}

// hostStarted is a host box's Started, for its Start and for a handover's
// successor (resumeHostBox): the agent's pid, its cgroup (nil: none), its
// link, the read end of its stderr, and how to wait for it.
func hostStarted(d hostDriver, pid int, cg *boxCgroup, link *pipeLink, errR *os.File, wait func() error) *Started {
	stderr := &tailBuf{max: 8 << 10}
	go func() { _, _ = io.Copy(stderr, errR); _ = errR.Close() }()
	lead := ownedLeader(pid)
	waited := make(chan struct{})
	var werr error
	go func() { werr = lead.reap(nil, wait); close(waited) }()
	return &Started{
		Link:     link,
		Provided: provided(d.Probe()),
		Wait:     func() error { <-waited; return werr },
		Kill: func() error {
			link.Close()
			t := time.NewTimer(2 * time.Second)
			defer t.Stop()
			select {
			case <-waited:
				return nil
			case <-t.C:
				return killGroup(lead)
			}
		},
		Usage:     func() (Usage, error) { return hostUsage(cg), nil },
		SetLimits: func(l Limits) error { return hostSetLimits(cg, l) },
		Release: func() (CleanupReport, error) {
			_ = killGroup(lead)
			if cg != nil {
				// cgroup.kill reaches what left the group with setsid,
				// and the directory goes (an adopted one stays).
				_, err := cg.release(true)
				return notChecked(""), err
			}
			return notChecked(""), nil
		},
		Stderr:    stderr.String,
		Bootstrap: func() error { return nil },
		handover: func() (*driverHandover, error) {
			// The leader's lock is held from here to the exec (or to a
			// thaw): its reap waits on it, so the agent's pid stays a
			// zombie the successor reaps, never an id another process
			// takes meanwhile.
			lead.mu.Lock()
			if lead.gone {
				lead.mu.Unlock()
				return nil, errHandoverEnded
			}
			r := hostBoxRecord{Pid: pid}
			if cg != nil {
				r.Cgroup, r.CgroupAdopted = cg.dir, cg.adopted
			}
			rec, _ := json.Marshal(r)
			return &driverHandover{rec: rec, files: []*os.File{errR}, thaw: lead.mu.Unlock}, nil
		},
	}
}

// hostBoxRecord is a host box's driver record in a handover.
type hostBoxRecord struct {
	Pid int `json:"pid"`
	// Cgroup is the box's cgroup and whether it is the caller's, as
	// bwrap's record has them: the successor samples, limits and removes it.
	Cgroup        string `json:"cgroup,omitempty"`
	CgroupAdopted bool   `json:"cgroup_adopted,omitempty"`
}

// resumeHostBox is a host box in a handover's successor: its agent is
// still this process's child (an exec keeps the pid), so it is waited for
// by pid.
func resumeHostBox(rec json.RawMessage, link *pipeLink, files []*os.File) (*Started, error) {
	var r hostBoxRecord
	if err := json.Unmarshal(rec, &r); err != nil || r.Pid <= 0 || len(files) != 1 {
		return nil, fmt.Errorf("isolation: a host box's handover record %s: not a pid and one file", rec)
	}
	proc, err := os.FindProcess(r.Pid)
	if err != nil {
		return nil, err
	}
	var cg *boxCgroup
	if r.Cgroup != "" {
		cg = &boxCgroup{dir: r.Cgroup, fd: -1, adopted: r.CgroupAdopted}
	}
	return hostStarted(hostDriver{}, r.Pid, cg, link, files[0], func() error { _, err := proc.Wait(); return err }), nil
}
