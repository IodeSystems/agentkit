//go:build linux

package main

// boxrun's own cgroup: one directory per run, from
// isolation.DelegatedCgroup("boxrun_<pid>") (beside boxrun's own cgroup,
// else the user manager's app.slice), handed to isolation as the box's
// CgroupParent.
//
// Why a directory of boxrun's own between the delegated parent and the box:
// cpu.weight. A weight is a share among SIBLINGS, and the box's own cgroup
// (where isolation.Limits.CPUWeight is written) is an only child of the
// parent it is made in: there it changes nothing. Written on this
// directory instead, it competes with the other sessions' cgroups beside
// it (work-conserving: an idle machine gives a run everything up to its
// cap). Everything else is isolation.Limits on the box's own cgroup, the
// box kind and -host alike (KindHost takes Limits through a cgroup now):
// memory.max, pids.max, and cpu.max (Limits.CPUMax, -cpus), the cap that
// holds however idle the machine is, so a GOMAXPROCS that matches it is the
// truth.
//
// The run's directory enables cpu, memory, pids and (when offered) io for
// its children, turning them on in its parent first where the parent
// offers them unenabled (DelegatedCgroup): a -nest command's own boxes are
// made BESIDE it, under this directory, and one with memory and pids only
// could not take a cpu cap, which balanced requires.
//
// A run that dies by SIGKILL leaves its empty directory behind; the next
// run sweeps every boxrun_<pid> whose pid is gone (sweepStale).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/iodesystems/agentkit/isolation"
)

// runCgroup is the run's directory.
type runCgroup struct{ dir string }

// runName is the run's DelegatedCgroup name.
func runName(pid int) string { return "boxrun_" + strconv.Itoa(pid) }

// newRunCgroup makes the run's directory with its cpu.weight (weight <= 0
// leaves the kernel's default). An error says why no delegated cgroup could
// be had: the caller runs without one (and says so), the slot budget still
// applies.
func newRunCgroup(weight int64) (*runCgroup, error) {
	dir, err := isolation.DelegatedCgroup(runName(os.Getpid()))
	if err != nil {
		return nil, fmt.Errorf("boxrun: %w", err)
	}
	cg := &runCgroup{dir: dir}
	sweepStale(filepath.Dir(dir))
	if weight > 0 {
		if err := os.WriteFile(filepath.Join(dir, "cpu.weight"), []byte(strconv.FormatInt(weight, 10)), 0); err != nil {
			cg.remove()
			return nil, fmt.Errorf("boxrun: set cpu.weight on %s: %w", dir, err)
		}
	}
	return cg, nil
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

// runPid is the pid in a run directory's name ("boxrun_<pid>", or the
// slice "<parent>-boxrun_<pid>.slice" DelegatedCgroup makes under a slice).
func runPid(name string) (int, bool) {
	name = strings.TrimSuffix(name, ".slice")
	if i := strings.LastIndexByte(name, '-'); i >= 0 {
		name = name[i+1:]
	}
	rest, ok := strings.CutPrefix(name, "boxrun_")
	if !ok {
		return 0, false
	}
	pid, err := strconv.Atoi(rest)
	return pid, err == nil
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
		pid, ok := runPid(e.Name())
		if !ok || !e.IsDir() || pid == os.Getpid() {
			continue
		}
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			removeCgroupTree(filepath.Join(parent, e.Name()))
		}
	}
}
