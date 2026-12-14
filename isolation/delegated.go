package isolation

// Finding a cgroup to put boxes under (Spec.CgroupParent,
// LocalHostConfig.CgroupParent) without being root.
//
// Limits need a cgroup v2 directory this user may make children in, with
// the controllers delegated: systemd delegates the user manager's subtree
// (user@<uid>.service, with Delegate= naming the controllers), and nothing
// else a login session sits in is the user's (a session's scope is
// root's). Every caller had worked out where that is on its own: boxrun
// (beside its own cgroup, else app.slice), the tests (beside the test
// process's own), and docker.go's slice check (the manager's path). One
// helper now: DelegatedCgroup.
//
// The directory is named as a systemd slice under a slice parent
// ("app-<name>.slice" in app.slice): docker's systemd cgroup driver takes
// only a slice, at the path systemd gives that slice's name (dockerSlice),
// so the same parent serves a bwrap, host or docker box. A name is letters,
// digits and '_' only: a '-' in a slice name is a level of the hierarchy.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// cgroupRoot is where cgroup v2 is mounted.
const cgroupRoot = "/sys/fs/cgroup"

// userManagerCgroup is the user's systemd manager's cgroup
// (user@<uid>.service), the subtree systemd delegates to the user.
func userManagerCgroup() string {
	uid := strconv.Itoa(os.Getuid())
	return filepath.Join(cgroupRoot, "user.slice", "user-"+uid+".slice", "user@"+uid+".service")
}

// delegatedCandidates are where DelegatedCgroup may make its directory, in
// order: beside this process's own cgroup (a terminal's or tmux's scope sits
// in the user's app.slice; a process already under a delegated directory,
// a boxrun -nest run, keeps its boxes inside it), then the user manager's
// app.slice.
func delegatedCandidates() []string {
	var out []string
	if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		if rel, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "0::"); ok && rel != "/" {
			out = append(out, filepath.Dir(filepath.Join(cgroupRoot, rel)))
		}
	}
	app := filepath.Join(userManagerCgroup(), "app.slice")
	if len(out) == 0 || out[0] != app {
		out = append(out, app)
	}
	return out
}

// delegatedControllers are the ones a box's Limits use: a parent must
// offer all of them to be taken over the fallback.
var delegatedControllers = []string{"cpu", "memory", "pids"}

// passedControllers are enabled for a directory's children beside
// delegatedControllers when the directory has them, required by nothing
// here: io, so a box nested under a box-maker (a boxrun -nest run's
// isolation tests, a fleet member in a session's cgroup) can set io.max
// too. A missing one costs nothing.
var passedControllers = []string{"io"}

// DelegatedCgroup finds or makes a cgroup v2 directory for name that this
// user owns, with cpu, memory and pids enabled for its children (as many of
// them as its parent delegates): a CgroupParent for boxes with Limits, of
// any kind. The same name finds the same directory again. It is the
// caller's to remove (rmdir, once its boxes are released and it is empty).
//
// It looks beside this process's own cgroup first, then in the user
// manager's app.slice, and takes the first that delegates all three
// controllers, else the first it can make a directory in at all (a box
// asking a limit there fails closed, naming the missing controller). Under
// a slice it is the slice "<parent>-<name>.slice", so a docker box takes it
// too. The directory is a parent only: it holds no process, so it may
// enable controllers for its children (no internal processes).
//
// Its own cpu.weight is the one that weighs a session's boxes against the
// rest of the machine (Limits.CPUWeight weighs a box against its siblings
// under it): write it there.
func DelegatedCgroup(name string) (string, error) {
	return delegatedCgroupIn(delegatedCandidates(), name)
}

// delegatedCgroupIn is DelegatedCgroup over the given candidate parents.
//
// A parent that OFFERS a controller (cgroup.controllers) without enabling
// it for its children (cgroup.subtree_control) has it turned on first, best
// effort: systemd's user manager enables cpu in app.slice only once some
// unit there asked for CPU accounting, so a machine where none had got a
// directory with memory and pids only, every nested box under it (boxrun
// -nest's isolation tests) could not set cpu.max, and balanced, which
// requires a cpu cap, was unavailable there (dun). The write is what
// systemd itself does for a unit with CPUQuota=; a parent that holds
// processes refuses it (EBUSY) and is judged on what it already enables.
func delegatedCgroupIn(candidates []string, name string) (string, error) {
	if name == "" || strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	}) {
		return "", fmt.Errorf("isolation: DelegatedCgroup %q: a name is letters, digits and '_' (a '-' is a level in a systemd slice name)", name)
	}
	var errs []error
	fallback, fallbackMade := "", false
	for _, parent := range candidates {
		if _, err := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control")); err != nil {
			errs = append(errs, fmt.Errorf("%s: not a cgroup v2 directory: %w", parent, err))
			continue
		}
		enableControllers(parent)
		sub, err := os.ReadFile(filepath.Join(parent, "cgroup.subtree_control"))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: not a cgroup v2 directory: %w", parent, err))
			continue
		}
		dir := filepath.Join(parent, childName(parent, name))
		made := true
		if err := os.Mkdir(dir, 0o755); errors.Is(err, os.ErrExist) {
			made = false
		} else if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", parent, err))
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, "cgroup.controllers")); err != nil || !fi.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("%s is not a cgroup directory", dir))
			continue
		}
		enableControllers(dir)
		if hasAll(strings.Fields(string(sub)), delegatedControllers) {
			if fallbackMade {
				_ = os.Remove(fallback) // made above and not taken: empty, no one's
			}
			return dir, nil
		}
		switch {
		case fallback == "":
			fallback, fallbackMade = dir, made
		case made:
			_ = os.Remove(dir)
		}
		errs = append(errs, fmt.Errorf("%s delegates %q, not all of %v", parent, strings.TrimSpace(string(sub)), delegatedControllers))
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("isolation: no delegated cgroup v2 directory for %q (systemd's user manager delegates one: hints name the drop-in): %w", name, errors.Join(errs...))
}

// childName is name as a child of parent: a slice under a slice.
func childName(parent, name string) string {
	if p, ok := strings.CutSuffix(filepath.Base(parent), ".slice"); ok && p != "" && p != "-" {
		return p + "-" + name + ".slice"
	}
	return name
}

// enableControllers turns on, for dir's children, each of
// delegatedControllers and passedControllers dir has and does not enable
// yet. Best effort: one that cannot be enabled is named by the box that
// asks a limit on it.
func enableControllers(dir string) {
	ctl, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		return
	}
	on, _ := os.ReadFile(filepath.Join(dir, "cgroup.subtree_control"))
	have, enabled := strings.Fields(string(ctl)), strings.Fields(string(on))
	for _, c := range append(slices.Clone(delegatedControllers), passedControllers...) {
		if contains(have, c) && !contains(enabled, c) {
			_ = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte("+"+c), 0)
		}
	}
}

func hasAll(have, want []string) bool {
	for _, w := range want {
		if !contains(have, w) {
			return false
		}
	}
	return true
}
