//go:build linux

package main

// boxrun's own cgroup: one directory per run, boxrun-<pid>, made in a
// delegated cgroup v2 directory (the parent of boxrun's own cgroup, else
// the user manager's app.slice), and handed to isolation as the box's
// CgroupParent.
//
// Why a directory of boxrun's own between the delegated parent and the box:
// the CPU settings. isolation.Limits has cpu.weight but no cpu.max, and it
// writes cpu.weight on the BOX's cgroup, a leaf with no siblings under the
// parent it is made in: a weight is a share among siblings, so on an only
// child it changes nothing. Written here instead, both mean what boxrun
// wants: cpu.weight competes with the other sessions' cgroups beside it
// (work-conserving: an idle machine gives a box everything up to its cap),
// and cpu.max caps the box at -cpus however idle the machine is, so a
// GOMAXPROCS that matches it is the truth. Memory and pids go through
// isolation.Limits on the box's own cgroup, where they belong.
//
// A run that dies by SIGKILL leaves its empty directory behind; the next
// run sweeps every boxrun-<pid> whose pid is gone (sweepStale).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const cgroupRoot = "/sys/fs/cgroup"

// runCgroup is the run's directory.
type runCgroup struct{ dir string }

// delegatedParents are where a run's directory may be made, in order:
// beside boxrun's own cgroup (a tmux or terminal scope's slice), then the
// user manager's app.slice (a login session's scope is root's, not ours).
func delegatedParents() []string {
	var out []string
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		if rel, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "0::"); ok && rel != "/" {
			out = append(out, filepath.Dir(filepath.Join(cgroupRoot, rel)))
		}
	}
	uid := strconv.Itoa(os.Getuid())
	out = append(out, filepath.Join(cgroupRoot, "user.slice", "user-"+uid+".slice", "user@"+uid+".service", "app.slice"))
	return out
}

// newRunCgroup makes the run's directory with the CPU settings applied.
// cpus <= 0 sets no cap; weight <= 0 leaves the kernel's default. An error
// says why no delegated cgroup could be had: the caller runs without one
// (and says so), the slot budget still applies.
func newRunCgroup(cpus int, weight int64) (*runCgroup, error) {
	var errs []error
	for _, parent := range delegatedParents() {
		ctl, err := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control"))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !strings.Contains(string(ctl), "cpu") {
			errs = append(errs, fmt.Errorf("%s does not delegate the cpu controller", parent))
			continue
		}
		sweepStale(parent)
		dir := filepath.Join(parent, "boxrun-"+strconv.Itoa(os.Getpid()))
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			errs = append(errs, err)
			continue
		}
		cg := &runCgroup{dir: dir}
		if err := cg.setCPU(cpus, weight); err != nil {
			cg.remove()
			errs = append(errs, err)
			continue
		}
		return cg, nil
	}
	return nil, fmt.Errorf("boxrun: no delegated cgroup v2 directory: %w", errors.Join(errs...))
}

func (c *runCgroup) setCPU(cpus int, weight int64) error {
	if weight > 0 {
		if err := os.WriteFile(filepath.Join(c.dir, "cpu.weight"), []byte(strconv.FormatInt(weight, 10)), 0); err != nil {
			return fmt.Errorf("set cpu.weight: %w", err)
		}
	}
	if cpus > 0 {
		const period = 100000
		v := strconv.Itoa(cpus*period) + " " + strconv.Itoa(period)
		if err := os.WriteFile(filepath.Join(c.dir, "cpu.max"), []byte(v), 0); err != nil {
			return fmt.Errorf("set cpu.max: %w", err)
		}
	}
	return nil
}

// leaf makes a child of the run's directory with memory and pids limits:
// the -host path, which has no box (and so no isolation cgroup) to put
// them on. It returns the leaf's directory fd for SysProcAttr.CgroupFD.
func (c *runCgroup) leaf(mem, pids int64) (int, error) {
	var want []string
	if mem > 0 {
		want = append(want, "+memory")
	}
	if pids > 0 {
		want = append(want, "+pids")
	}
	for _, w := range want {
		if err := os.WriteFile(filepath.Join(c.dir, "cgroup.subtree_control"), []byte(w), 0); err != nil {
			return -1, fmt.Errorf("enable %s: %w", w, err)
		}
	}
	dir := filepath.Join(c.dir, "host")
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return -1, err
	}
	if mem > 0 {
		if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatInt(mem, 10)), 0); err != nil {
			return -1, fmt.Errorf("set memory.max: %w", err)
		}
	}
	if pids > 0 {
		if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte(strconv.FormatInt(pids, 10)), 0); err != nil {
			return -1, fmt.Errorf("set pids.max: %w", err)
		}
	}
	return syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
}

// kill ends whatever is left in the run's directory (cgroup.kill reaches a
// process that left its group with setsid). Best effort: the box's own
// release already killed its cgroup; this is the -host path's sweep.
func (c *runCgroup) kill() {
	_ = os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0)
}

// remove deletes the run's directory and any empty child left in it. A
// child still populated stays (rmdir refuses), and so does the directory.
func (c *runCgroup) remove() {
	removeCgroupTree(c.dir)
}

func removeCgroupTree(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			removeCgroupTree(filepath.Join(dir, e.Name()))
		}
	}
	_ = os.Remove(dir)
}

// sweepStale removes the directories of runs whose process is gone: a
// SIGKILLed boxrun never ran its cleanup. A live pid is left alone even if
// it was reused by another program: an empty directory costs nothing.
func sweepStale(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), "boxrun-")
		if !ok || !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(rest)
		if err != nil || pid == os.Getpid() {
			continue
		}
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			removeCgroupTree(filepath.Join(parent, e.Name()))
		}
	}
}
