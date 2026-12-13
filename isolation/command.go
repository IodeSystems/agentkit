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
// release, called once after the command has exited, reads the usage of
// the box's cgroup (when Limits or CgroupParent made one) and removes it and
// the box's scratch. With a cgroup, cmd.SysProcAttr carries UseCgroupFD: a
// caller that replaces SysProcAttr must keep CgroupFD, or clone into its own
// cgroup and leave Limits zero.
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
