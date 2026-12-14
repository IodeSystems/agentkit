package isolation

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// hostGitRun is HostGit with the test's isolation from the person's own
// git config (hostGit's env), failing the test on a git error.
func hostGitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := HostGit(context.Background(), dir, args...)
	c.Env = append(c.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("HostGit %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// fired is whether a marker command ran, and clears it for the next check.
func fired(marker string) bool {
	_, err := os.Stat(marker)
	_ = os.Remove(marker)
	return err == nil
}

// Each override does what its comment says on a real repository: a
// core.fsmonitor command, a nested repository's fsmonitor reached through
// submodule recursion, and a box-written hooks dir (husky's
// core.hooksPath) all RUN under plain git (the test's own control) and
// none runs under HostGit. Without the control a git that stopped
// honoring the setting would make this pass vacuously.
func TestHostGitRunsNoFsmonitorSubmoduleConfigOrTreeHooks(t *testing.T) {
	needGit(t)
	marks := t.TempDir()
	repo := t.TempDir()
	hostGit(t, repo, "init", "-q")
	hostGit(t, repo, "commit", "-q", "--allow-empty", "-m", "x")

	// The repository's own fsmonitor.
	top := filepath.Join(marks, "top")
	hostGit(t, repo, "config", "core.fsmonitor", "touch "+top+"; false")
	hostGit(t, repo, "status", "--porcelain")
	if !fired(top) {
		t.Fatal("control: plain git status did not run core.fsmonitor")
	}
	hostGitRun(t, repo, "status", "--porcelain")
	if fired(top) {
		t.Error("HostGit status ran core.fsmonitor")
	}
	hostGit(t, repo, "config", "--unset", "core.fsmonitor")

	// A nested repository behind a gitlink, its config the box's.
	sub := filepath.Join(repo, "sub")
	hostGit(t, repo, "init", "-q", sub)
	hostGit(t, sub, "commit", "-q", "--allow-empty", "-m", "s")
	hostGit(t, repo, "-c", "advice.addEmbeddedRepo=false", "add", "sub")
	hostGit(t, repo, "commit", "-q", "-m", "gitlink")
	nested := filepath.Join(marks, "nested")
	hostGit(t, sub, "config", "core.fsmonitor", "touch "+nested+"; false")
	if err := os.WriteFile(filepath.Join(sub, "dirty"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostGit(t, repo, "status", "--porcelain")
	if !fired(nested) {
		t.Fatal("control: plain git status did not recurse into the nested repository")
	}
	if out := hostGitRun(t, repo, "status", "--porcelain"); strings.Contains(out, "sub") {
		t.Errorf("HostGit status looked inside the nested repository: %q", out)
	}
	hostGitRun(t, repo, "diff", "--stat")
	if fired(nested) {
		t.Error("HostGit recursed into the nested repository and ran its core.fsmonitor")
	}
	// The recursion itself is off, not only the fsmonitor inside it
	// (core.fsmonitor=false reaches the child too): the submodule
	// override alone keeps git out.
	hostGit(t, repo, "-c", "diff.ignoreSubmodules=all", "-c", "status.submoduleSummary=false", "status", "--porcelain")
	if fired(nested) {
		t.Error("diff.ignoreSubmodules=all did not keep status out of the nested repository")
	}

	// husky: hooks in the work tree.
	hook := filepath.Join(marks, "hook")
	if err := os.MkdirAll(filepath.Join(repo, ".husky"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".husky", "pre-commit"), []byte("#!/bin/sh\ntouch "+hook+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostGit(t, repo, "config", "core.hooksPath", ".husky")
	hostGit(t, repo, "commit", "-q", "--allow-empty", "-m", "control")
	if !fired(hook) {
		t.Fatal("control: plain git commit did not run the tree's pre-commit hook")
	}
	hostGitRun(t, repo, "commit", "-q", "--allow-empty", "-m", "host")
	if fired(hook) {
		t.Error("HostGit commit ran the tree's pre-commit hook")
	}
}

// An inherited GIT_DIR (a host running inside a git hook) would point the
// host's git at another repository than the dir it named; HostGit drops it
// and the other locating variables, and keeps the rest of the environment.
func TestHostGitDoesNotInheritAVariableThatRedirectsGit(t *testing.T) {
	t.Setenv("GIT_DIR", "/elsewhere/.git")
	t.Setenv("GIT_CONFIG_KEY_0", "core.fsmonitor")
	t.Setenv("GIT_CONFIG_VALUE_0", "touch /x")
	// Review 4: another global or system config FILE, by environment.
	t.Setenv("GIT_CONFIG_GLOBAL", "/box/tree/evil.gitconfig")
	t.Setenv("GIT_CONFIG_SYSTEM", "/box/tree/evil.gitconfig")
	t.Setenv("ISOLATION_HOSTGIT_KEEP", "1")
	c := HostGit(context.Background(), "/repo", "status")
	for _, kv := range c.Env {
		for _, bad := range []string{"GIT_DIR=", "GIT_CONFIG_KEY_0=", "GIT_CONFIG_VALUE_0=", "GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM="} {
			if len(kv) >= len(bad) && kv[:len(bad)] == bad {
				t.Errorf("HostGit inherited %s", kv)
			}
		}
	}
	if !slices.Contains(c.Env, "ISOLATION_HOSTGIT_KEEP=1") || c.Dir != "/repo" {
		t.Errorf("HostGit lost the environment or the dir: %v %q", c.Env, c.Dir)
	}
	if want := append(HostGitArgs(), "status"); !slices.Equal(c.Args[1:], want) {
		t.Errorf("argv %v, want git %v", c.Args, want)
	}
}
