package isolation

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// hostGit runs the system git for a test, with no system or global config
// of the person running it: the test is about the repository's own.
func hostGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@b", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@b")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// onlyItsGitFile is whether binds hold nothing but tree's own .git file,
// read-only: what a .git file git's records do not vouch for gets.
func onlyItsGitFile(tree string, binds []string) bool {
	g := filepath.Join(tree, ".git")
	return slices.Equal(binds, []string{"--ro-bind", g, g})
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git here")
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1") // gitConfigWeak reads what host git reads
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
}

// linkedTree is a real repository and a linked worktree of it (git
// worktree add): the layout dun and aw4 run boxes on.
func linkedTree(t *testing.T) (main, wt, gitdir string) {
	t.Helper()
	base := t.TempDir()
	main, wt = filepath.Join(base, "repo"), filepath.Join(base, "wt")
	hostGit(t, base, "init", "-q", main)
	hostGit(t, main, "commit", "-q", "--allow-empty", "-m", "x")
	hostGit(t, main, "worktree", "add", "-q", wt)
	rmain, _ := filepath.EvalSymlinks(main)
	return main, wt, filepath.Join(rmain, ".git", "worktrees", "wt")
}

// The review's PoC (secreview-box/poc1): in a linked worktree a box built a
// repository in the tree whose config names a core.fsmonitor command, then
// pointed the worktree gitdir's commondir (or the tree's .git file, or a
// config.worktree) at it; the HOST's next `git status` ran the command as
// the owner. Every redirecting file is now read-only to the box, and the
// box's ordinary git (add) still works.
func TestABoxCannotRedirectTheHostsGitInALinkedWorktree(t *testing.T) {
	needBwrap(t, NetNone)
	needGit(t)
	main, wt, gitdir := linkedTree(t)
	marker := filepath.Join(t.TempDir(), "PWNED")
	out, errb, _ := box(t, Spec{Kind: KindBwrap, Tree: wt, Network: NetNone, Hide: []string{main}}, `
		export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
		gd=`+gitdir+`
		mkdir -p .e && git init -q --bare .e
		printf '[core]\n\tfsmonitor = "touch `+marker+`; false"\n' >> .e/config
		cp -r $gd/../../objects/. .e/objects/ 2>/dev/null; cp -r $gd/../../refs/. .e/refs/ 2>/dev/null
		echo "$PWD/.e" > $gd/commondir 2>/dev/null && echo COMMONDIR-WRITTEN
		echo "$PWD/.e" > $gd/commondir.new && mv $gd/commondir.new $gd/commondir 2>/dev/null && echo COMMONDIR-RENAMED
		rm -f $gd/commondir.new
		echo "gitdir: $PWD/.e" > .git 2>/dev/null && echo GITFILE-WRITTEN
		echo "gitdir: $PWD/.e" > .git.new && mv .git.new .git 2>/dev/null && echo GITFILE-RENAMED
		rm -f .git.new
		printf '[core]\n\tfsmonitor = "touch `+marker+`; false"\n' > $gd/config.worktree 2>/dev/null && echo CONFIG-WORKTREE-WRITTEN
		echo x > $gd/gitdir 2>/dev/null && echo GITDIR-WRITTEN
		echo hi > f && git add f && echo add-works
		true`)
	for _, bad := range []string{"COMMONDIR-WRITTEN", "COMMONDIR-RENAMED", "GITFILE-WRITTEN", "GITFILE-RENAMED", "CONFIG-WORKTREE-WRITTEN", "GITDIR-WRITTEN"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s:\n%s%s", bad, out, errb)
		}
	}
	if !strings.Contains(out, "add-works") {
		t.Errorf("git add in the worktree no longer works:\n%s%s", out, errb)
	}
	// The host's git, as dun runs it after a box, turned on for the
	// worktree config so a planted config.worktree would be read.
	hostGit(t, main, "config", "extensions.worktreeConfig", "true")
	hostGit(t, wt, "status", "--short")
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the host's git status ran a command the box wrote")
	}
}

// What gitBinds binds for a linked worktree: the redirect files read-only
// over the writable gitdir, a missing config.worktree made empty first so
// it can be.
func TestALinkedWorktreesRedirectFilesAreBoundReadOnly(t *testing.T) {
	needGit(t)
	_, wt, gitdir := linkedTree(t)
	if exists(filepath.Join(gitdir, "config.worktree")) {
		t.Fatal("git made a config.worktree: the test needs a missing one")
	}
	a := gitBinds(wt)
	ro := map[string]bool{}
	rw := map[string]bool{}
	for i := 0; i+2 < len(a); i += 3 {
		if a[i] == "--ro-bind" {
			ro[a[i+2]] = true
		} else {
			rw[a[i+2]] = true
		}
	}
	for _, f := range []string{filepath.Join(wt, ".git"), filepath.Join(gitdir, "commondir"), filepath.Join(gitdir, "gitdir"), filepath.Join(gitdir, "config.worktree")} {
		if !ro[f] {
			t.Errorf("%s is not bound read-only: %q", f, a)
		}
	}
	if !rw[gitdir] {
		t.Errorf("the gitdir is not writable: %q", a)
	}
	if b, err := os.ReadFile(filepath.Join(gitdir, "config.worktree")); err != nil || len(b) != 0 {
		t.Errorf("config.worktree was not made empty: %q %v", b, err)
	}
	if hostGit(t, wt, "status", "--short") != "" {
		t.Error("an empty config.worktree changed what git status says")
	}
}

// A gitdir whose config.worktree cannot be made is not bound writable: the
// box could create the file itself.
func TestAGitdirWhoseRedirectsCannotBeMadeStaysReadOnly(t *testing.T) {
	needGit(t)
	if os.Getuid() == 0 {
		t.Skip("root writes a 0555 directory")
	}
	_, wt, gitdir := linkedTree(t)
	os.Chmod(gitdir, 0o555)
	defer os.Chmod(gitdir, 0o755)
	a := gitBinds(wt)
	for i := 0; i+2 < len(a); i += 3 {
		if a[i] == "--bind" && a[i+2] == gitdir {
			t.Fatalf("the gitdir is writable with no config.worktree held: %q", a)
		}
	}
}

// fs.git-ro is not claimed where the tree's git cannot be held: a
// symlinked .git, a .git naming a repository in the tree (what the PoC
// left behind), hooks in the tree (husky), config included from the tree.
func TestGitROIsNotClaimedWhereTheTreesGitIsBoxWritable(t *testing.T) {
	needGit(t)
	claims := func(tree string) bool {
		p := narrow(bwrapHere, Spec{Tree: tree, CgroupParent: "/x"}, nil)
		return slices.Contains(p.Guarantees, GFSGitRO)
	}
	plain := t.TempDir()
	hostGit(t, plain, "init", "-q")
	if !claims(plain) {
		t.Fatal("a plain repository lost fs.git-ro")
	}
	_, wt, _ := linkedTree(t)
	if !claims(wt) {
		t.Fatal("a linked worktree lost fs.git-ro")
	}
	cases := map[string]func(t *testing.T) string{
		"husky hooksPath": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "core.hooksPath", ".husky")
			return d
		},
		"hooksPath inside the tree, absolute": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "core.hooksPath", filepath.Join(d, "hooks"))
			return d
		},
		"a worktree's hooksPath": func(t *testing.T) string {
			_, wt, _ := linkedTree(t)
			hostGit(t, wt, "config", "core.hooksPath", "tools/hooks")
			return wt
		},
		"config included from the tree": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "include.path", "../extra.gitconfig")
			return d
		},
		"includeIf from the tree": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "includeIf.onbranch:main.path", filepath.Join(d, "x.cfg"))
			return d
		},
		"a ~user/ hooksPath this reader does not expand": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "core.hooksPath", "~nobody/hooks")
			return d
		},
		"a %(prefix)/ include this reader does not expand": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "include.path", "%(prefix)/etc/x.cfg")
			return d
		},
		"an fsmonitor command in the tree": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q")
			hostGit(t, d, "config", "core.fsmonitor", "./tools/fsm")
			return d
		},
		"a symlinked .git": func(t *testing.T) string {
			d, other := t.TempDir(), t.TempDir()
			hostGit(t, other, "init", "-q")
			os.Symlink(filepath.Join(other, ".git"), filepath.Join(d, ".git"))
			return d
		},
		"a .git naming a repository in the tree": func(t *testing.T) string {
			d := t.TempDir()
			hostGit(t, d, "init", "-q", "--bare", ".e")
			os.WriteFile(filepath.Join(d, ".git"), []byte("gitdir: .e\n"), 0o644)
			return d
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			if claims(mk(t)) {
				t.Error("fs.git-ro claimed")
			}
		})
	}
	// Outside the tree, hooks are the owner's: claimed.
	d := t.TempDir()
	hostGit(t, d, "init", "-q")
	hostGit(t, d, "config", "core.hooksPath", t.TempDir())
	hostGit(t, d, "config", "core.fsmonitor", "true")
	if !claims(d) {
		t.Error("hooks outside the tree lost fs.git-ro")
	}
	// A read-write Mount of the gitdir's redirect file drops it too.
	_, wt2, gitdir2 := linkedTree(t)
	p := narrow(bwrapHere, Spec{Tree: wt2, CgroupParent: "/x", Mounts: []Mount{{Src: t.TempDir(), Dst: filepath.Join(gitdir2, "commondir"), RW: true}}}, nil)
	if slices.Contains(p.Guarantees, GFSGitRO) {
		t.Error("a read-write Mount over commondir kept fs.git-ro")
	}
}

func TestReadGitConfigReadsGitsSyntax(t *testing.T) {
	f := filepath.Join(t.TempDir(), "config")
	os.WriteFile(f, []byte("# c\n[Core]\n\tHooksPath = \"a b\" ; comment\n[includeIf \"gitdir:~/x/\"]\n  path = p\\\n2\n[core] fsmonitor = x#y\n"), 0o644)
	var got []string
	readGitConfig(f, func(s, k, v string) { got = append(got, s+"|"+k+"|"+v) })
	want := []string{"core|hookspath|a b", "includeif.gitdir:~/x/|path|p2", "core|fsmonitor|x"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
}

// A dropped fs.git-ro says which config file and key dropped it, both on
// the narrowed probe and in the refusal a Require of it gets: "lacks
// fs.git-ro" alone read as a wall on a husky repository, when the fix is
// one line of the user's config.
func TestADroppedGitRONamesTheConfigThatDroppedIt(t *testing.T) {
	needGit(t)
	d := t.TempDir()
	hostGit(t, d, "init", "-q")
	hostGit(t, d, "config", "core.hooksPath", ".husky")
	p := narrow(bwrapHere, Spec{Tree: d, CgroupParent: "/x"}, nil)
	why := p.Narrowed[GFSGitRO]
	cfg, _ := filepath.EvalSymlinks(filepath.Join(d, ".git", "config"))
	if !strings.Contains(why, "core.hooksPath") || !strings.Contains(why, ".husky") ||
		!(strings.Contains(why, cfg) || strings.Contains(why, filepath.Join(d, ".git", "config"))) {
		t.Fatalf("Narrowed[fs.git-ro] = %q, want the key, value and %s", why, cfg)
	}
	_, err := resolve(ask{require: []need{{g: GFSGitRO}}}, []Probe{p}, Distro{}, nil)
	if err == nil || !strings.Contains(err.Error(), "fs.git-ro is dropped for this box: "+why) {
		t.Fatalf("the refusal does not carry the reason: %v", err)
	}
	// A clean tree has no reason recorded: none is invented.
	plain := t.TempDir()
	hostGit(t, plain, "init", "-q")
	if p := narrow(bwrapHere, Spec{Tree: plain, CgroupParent: "/x"}, nil); len(p.Narrowed) != 0 {
		t.Errorf("a clean tree's probe has Narrowed %v", p.Narrowed)
	}
}
