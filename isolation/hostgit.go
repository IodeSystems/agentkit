package isolation

// The host's git on a tree a box wrote (gitro.go's "What is NOT
// protected"): fs.git-ro keeps the box out of the config, hooks and
// redirecting files the host's git reads from the tree's OWN repository,
// but the work tree and the index are the box's output and git reads
// both. A box can leave a nested repository (its own .git/config, with a
// core.fsmonitor or a filter of its choosing) behind a gitlink, a husky
// tree's hooks are box-written, and a sequenced operation's state (a
// rebase's todo, exec lines included) is in the box-writable gitdir.
// HostGitArgs is the set of overrides that closes what git would RUN from
// that output; HostGit is the command with them and a host environment
// that cannot redirect git elsewhere.
//
// What it does not change, by design: a driver (filter.x.clean, diff.x.
// textconv, merge.x.driver) DEFINED in the owner's config and SELECTED by
// the tree's .gitattributes (box-written) still runs, as the owner wrote
// it; credential helpers, ssh and the pager are the owner's settings and
// a host's own status/add/commit does not reach them. A sequenced
// operation is never continued (gitro.go): no flag makes `rebase
// --continue` safe on a todo the box could write.

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

// HostGitArgs are git's global options for a host running git on a tree a
// box wrote, to put BEFORE the subcommand (git <HostGitArgs> status ...).
// Each -c reaches the child gits git itself starts (a submodule's status)
// through GIT_CONFIG_PARAMETERS. A fresh slice every call.
func HostGitArgs() []string {
	return []string{
		// Never enter a submodule or a nested repository behind a gitlink:
		// git status/diff run git INSIDE it, with ITS config (its
		// core.fsmonitor, its filters), which a box may have written whole.
		"-c", "diff.ignoreSubmodules=all",
		// status's submodule summary runs git log inside each submodule:
		// the same entry, by another door.
		"-c", "status.submoduleSummary=false",
		// No command recursion into submodules by default for the
		// subcommands that honor it (checkout, reset, switch, grep...).
		"-c", "submodule.recurse=false",
		// core.fsmonitor names a command git runs at every index read. The
		// repository's own config is read-only to a box (fs.git-ro), so
		// this is for good measure, and for a config fs.git-ro could not
		// vouch for (a tree whose claim was dropped).
		"-c", "core.fsmonitor=false",
		// Hooks run at commit, merge, checkout. A husky tree's
		// core.hooksPath (.husky) is IN the work tree, so its hooks are the
		// box's; /dev/null is a hooks dir in which no hook exists. A host
		// that wants its own hooks on box output runs them itself, on its
		// own copy of them.
		"-c", "core.hooksPath=/dev/null",
		// ext:: URLs are "run this command as the transport": a .gitmodules
		// (box-written) can name one for any fetch a host lets recurse.
		// git refuses ext:: by default (since 2.12); pinned, so an owner's
		// protocol.allow=always does not extend to a box's URLs.
		"-c", "protocol.ext.allow=never",
	}
}

// hostGitStrip are the inherited environment variables HostGit drops:
// each one points git at another repository, index, object store or
// config than the dir it is given. A host running inside a git hook (or a
// test harness that set GIT_DIR) would otherwise act on the wrong
// repository; GIT_CONFIG_PARAMETERS and GIT_CONFIG_COUNT carry config
// the caller's own environment set (a parent git's -c), which a run meant
// to be the owner's config plus HostGitArgs should not inherit silently;
// GIT_CONFIG_GLOBAL and GIT_CONFIG_SYSTEM point git at another global or
// system config FILE than the owner's (security review 4: a file a box
// could write, with core.fsmonitor in it, named by an inherited variable).
// The system config itself is kept (HostGit's doc); only an environment
// override of which file it is goes.
var hostGitStrip = []string{
	"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
	"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
	"GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES", "GIT_DISCOVERY_ACROSS_FILESYSTEM",
	"GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
	"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
}

// HostGit is `git <HostGitArgs> args...` in dir (exec.CommandContext: ctx
// kills it), with the host's environment less hostGitStrip and every
// GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n. GIT_CONFIG_NOSYSTEM is NOT set: the
// system config is the machine owner's, gitConfigWeak already judged it
// for fs.git-ro, and a host may rely on it (safe.directory). The caller
// owns the streams and appends to Env as it would for any git (author
// identity, GIT_TERMINAL_PROMPT=0).
func HostGit(ctx context.Context, dir string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "git", append(HostGitArgs(), args...)...)
	c.Dir = dir
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !hostGitDrops(k) {
			c.Env = append(c.Env, kv)
		}
	}
	if c.Env == nil {
		c.Env = []string{} // nil would mean "inherit everything"
	}
	return c
}

func hostGitDrops(k string) bool {
	for _, s := range hostGitStrip {
		if k == s {
			return true
		}
	}
	return strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_")
}
