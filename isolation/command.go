package isolation

import (
	"context"
	"os/exec"
)

// Command is the one-shot path, for a caller whose contract is *exec.Cmd
// (aw4's sandbox.Command: 13 call sites set Stdout/Stderr themselves and
// run it through proc, which adds Setpgid, a group SIGKILL Cancel, WaitDelay,
// its own cgroup, nice and the OOM preference).
//
// It returns the command for one exec in a box of its own: for KindBwrap,
// pasta → bwrap → argv, with no box agent inside, so behaviour and start
// time are today's. The namespace dies with the command (bwrap
// --unshare-pid: pid 1 exits; --die-with-parent; --new-session). The
// caller owns everything os/exec owns: streams, Cancel, WaitDelay, Run.
// ex's streams, Timeout and grace fields are ignored here: they are the
// caller's exec.Cmd settings. ex.Env and ex.Secrets are applied.
//
// release reads the usage of the box's cgroup (when Limits or CgroupParent
// made one), kills anything left in it (cgroup.kill: a process that escaped
// the group with setsid), removes it and the box's scratch. It is never nil
// when err is nil, is safe to call whether or not cmd ever started, and is
// idempotent: defer it right after Command returns. It owns the cgroup
// directory's FD: open from Command until release, so it must not run
// before cmd.Start.
//
// With a cgroup, cmd.SysProcAttr carries UseCgroupFD and CgroupFD. A
// caller that REPLACES SysProcAttr (aw4's proc.Run sets Setpgid on a new
// one) silently runs the box outside its cgroup: no limits, no peak. Merge
// into it instead. release reports that case as ErrCgroupUnused rather than
// reading it as zero usage.
//
// Command does not look argv[0] up on the host (aw4's adapter does, to keep
// its *exec.Error); a missing binary inside the box exits 127 from bwrap's
// exec, which the adapter's lookup has already ruled out.
func Command(ctx context.Context, spec Spec, ex ExecSpec) (cmd *exec.Cmd, release func() (Usage, error), err error) {
	d, err := driverFor(spec.Kind)
	if err != nil {
		return nil, nil, err
	}
	return d.Command(ctx, spec, ex)
}
