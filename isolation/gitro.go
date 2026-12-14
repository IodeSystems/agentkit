package isolation

// fs.git-ro (guarantee.go): what in the tree's git a box can never write,
// and what this package will not claim when it cannot hold that.
//
// The threat is the HOST's git, not the box's. dun and aw4 run git on the
// tree after a box (status, add, commit), as the owner. Git runs code its
// repository names: core.fsmonitor, hooks, core.hooksPath, filter and diff
// drivers, include.path. So any file that decides WHICH repository, or
// WHICH configuration, the host's git reads is as dangerous as the config
// itself: a box that rewrites a worktree's gitdir/commondir (or the tree's
// own .git file) to name a repository it built in the tree hands the
// host's next `git status` a core.fsmonitor of its choosing (the review's
// PoC, 2026-12-13). Those redirecting files are bound read-only like the
// config they lead to:
//
//   - a .git DIRECTORY (a project worked in place): read-only whole, but
//     for objects/. Its index and HEAD are renamed into place in .git
//     itself, so git inside the box cannot commit there.
//   - a linked worktree (.git is a file git's own records vouch for:
//     linkedWorktree): the common dir read-only (config, hooks, refs,
//     packed-refs, info, modules), its objects/ writable; the worktree's
//     own gitdir writable (index, HEAD, logs/HEAD, per-worktree refs, an
//     in-progress rebase's state, whoever started it) EXCEPT the files git reads to find the
//     rest: commondir, gitdir and config.worktree, each bound read-only
//     over itself, and the tree's .git file. A bind's mount point cannot
//     be unlinked or renamed over (EBUSY), so a box cannot swap one
//     either. config.worktree is read only under extensions.worktreeConfig
//     (common config, read-only), but `git sparse-checkout init` turns that
//     on later, so a missing one is made EMPTY before the bind (an empty
//     config.worktree is what git reads when there is none), the one write
//     this package makes in a host's repository. If it cannot be made, the
//     gitdir is not bound writable at all: the box's git fails on it,
//     which is the safe failure.
//   - a .git file the records do not vouch for (forged, or another tree's):
//     the file is bound read-only and nothing else, as before.
//
// What is NOT protected, by design, and what the host must know: the work
// tree and the index are the box's output, and git reads both. A gitlink
// in the index whose directory holds a .git (a submodule checkout, or a
// nested repository a box made, with its own config) makes `git status`
// run git INSIDE it, with that repository's config: its core.fsmonitor and
// filter drivers run. A linked worktree's index is writable (git add in
// the box needs it), so a box can add the gitlink itself; in a .git
// directory repo the index is read-only, but an existing submodule's
// checkout is in the work tree. A tree with no .git of its own (inside a
// larger checkout) can get one from the box, which a git run INSIDE the
// tree then finds first. A host that runs git on a tree a box wrote runs
// it with HostGitArgs (hostgit.go: diff.ignoreSubmodules=all,
// core.fsmonitor=false, core.hooksPath=/dev/null and the rest; -c reaches
// the child gits through GIT_CONFIG_PARAMETERS), or as HostGit, from the
// tree's root, and never continues a rebase or other sequenced operation
// whose state the box could write: that includes one the HOST started,
// since rebase-merge/, rebase-apply/ and sequencer/ live in the gitdir the
// box writes (`git rebase --continue` runs the todo as it finds it, exec
// lines included; `git am --continue`, `cherry-pick --continue` and
// `revert --continue` read the same kind of state). A host never runs
// `rebase --continue` or `am --continue` on a box-written tree: it drops
// the state (`rebase --quit`, `am --quit`: they run nothing and move no
// ref; `--abort` resets HEAD to the state's orig-head, box-writable) and restarts the
// operation from what IT holds (the base, and the commits or patches it
// chose, kept outside the box's reach). objects/ is writable, so objects/info/alternates
// is too: it makes the host's git READ another object store (parser
// surface, never a command; `git gc` and `git repack -l` leave borrowed
// objects where they are).
//
// The claim is checked, never assumed (gitLayoutOf's weak, read by
// narrow): fs.git-ro is dropped for a box whose tree's .git is a symlink
// (a bind cannot hold a link read-only), whose .git names a repository
// inside the tree, or whose effective git config (system, global, the
// repository's, config.worktree, and what they include) puts core.hooksPath,
// a core.fsmonitor command or an included config file inside the tree or a
// writable part of its git: husky's core.hooksPath=.husky is the common
// case, and there the hooks ARE box-written.

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// gitLayout is what the box gets of tree's git.
type gitLayout struct {
	// ro is bound read-only, rw read-write beneath ro; ensure are files in
	// ro made empty when missing (gitBinds), rwIfMade the rw path that is
	// bound only once every ensure exists.
	ro, rw, ensure []string
	rwIfMade       string
	// guard is every path whose write would break the guarantee: what a
	// read-write Mount must not reach (narrow).
	guard []string
	// weak, when set, is why fs.git-ro does not hold for this tree.
	weak string
}

// worktreeRedirects are the files in a linked worktree's gitdir that tell
// git where the rest of the repository, or more config, is.
var worktreeRedirects = []string{"commondir", "gitdir", "config.worktree"}

// gitLayoutOf reads tree's git. It writes nothing (narrow calls it).
func gitLayoutOf(tree string) gitLayout {
	var l gitLayout
	dotgit := filepath.Join(tree, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil {
		return l // no repository of its own
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		l.weak = "the tree's .git is a symlink: a bind cannot hold a link read-only, so a box can point it at a repository of its own"
		return l
	case fi.IsDir():
		l.ro = []string{dotgit}
		if d := filepath.Join(dotgit, "objects"); isDir(d) {
			l.rw = []string{d}
		}
		l.guard = []string{dotgit}
		cfgs := []string{filepath.Join(dotgit, "config")}
		if c, ok := readCommondir(dotgit); ok {
			// A .git directory that names a common dir elsewhere: its
			// config is the common dir's.
			l.guard = append(l.guard, c)
			if within(real(c), real(tree)) {
				l.weak = "the tree's .git names a common dir inside the tree"
				return l
			}
			cfgs = []string{filepath.Join(c, "config")}
		}
		l.weak, l.guard = gitConfigWeak(tree, cfgs, l.writable(tree), l.guard)
		return l
	case !fi.Mode().IsRegular():
		return l
	}
	// A .git file: read-only whatever it names, so this box cannot point it
	// elsewhere for the host's next git.
	l.ro = []string{dotgit}
	l.guard = []string{dotgit}
	gitdir, common, ok := linkedWorktree(tree)
	if !ok {
		if g := gitfileTarget(tree); g != "" {
			l.guard = append(l.guard, g)
			if within(real(g), real(tree)) {
				l.weak = "the tree's .git names a repository inside the tree: the box writes its config"
			}
		}
		return l
	}
	l.ro = append(l.ro, common)
	if d := filepath.Join(common, "objects"); isDir(d) {
		l.rw = append(l.rw, d)
	}
	l.rwIfMade = gitdir
	for _, f := range worktreeRedirects {
		p := filepath.Join(gitdir, f)
		l.ro = append(l.ro, p)
		if !exists(p) {
			l.ensure = append(l.ensure, p)
		}
	}
	l.guard = append(l.guard, common)
	for _, f := range worktreeRedirects {
		l.guard = append(l.guard, filepath.Join(gitdir, f))
	}
	l.weak, l.guard = gitConfigWeak(tree, []string{filepath.Join(common, "config"), filepath.Join(gitdir, "config.worktree")}, l.writable(tree), l.guard)
	return l
}

// writable is whether the box can write p under l's binds (as if each
// ensure was made): the deepest bind holding p decides, the tree's own
// read-write. A path under no bind is the host's read-only root, or hidden.
// Spec.Mounts are narrow's: a read-write one reaching l.guard drops the
// guarantee there.
func (l gitLayout) writable(tree string) func(p string) bool {
	type bind struct {
		at string
		rw bool
	}
	bs := []bind{{real(tree), true}}
	for _, p := range l.ro {
		bs = append(bs, bind{real(p), false})
	}
	for _, p := range l.rw {
		bs = append(bs, bind{real(p), true})
	}
	if l.rwIfMade != "" {
		bs = append(bs, bind{real(l.rwIfMade), true})
	}
	return func(p string) bool {
		rp, best, rw := real(p), -1, false
		for _, b := range bs {
			if within(rp, b.at) && len(b.at) > best {
				best, rw = len(b.at), b.rw
			}
		}
		return rw
	}
}

// gitBinds is tree's git as bwrap argv triples (parents before children:
// orderedBinds sorts by depth). It makes a linked worktree's missing
// redirect files (config.worktree) empty first, so each can be bound
// read-only; a gitdir whose files cannot all be made is not bound
// writable (the common dir's read-only bind then holds it read-only).
func gitBinds(tree string) []string {
	l := gitLayoutOf(tree)
	made := true
	for _, p := range l.ensure {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
		if err != nil && !errors.Is(err, fs.ErrExist) {
			made = false
			continue
		}
		if f != nil {
			f.Close()
		}
	}
	var out []string
	for _, p := range l.ro {
		if !exists(p) {
			continue // an ensure that failed: its gitdir stays read-only below
		}
		out = append(out, "--ro-bind", p, p)
	}
	for _, p := range l.rw {
		out = append(out, "--bind", p, p)
	}
	if l.rwIfMade != "" && made {
		out = append(out, "--bind", l.rwIfMade, l.rwIfMade)
	}
	return out
}

// readCommondir is gitdir's commondir file, resolved.
func readCommondir(gitdir string) (string, bool) {
	c, err := os.ReadFile(filepath.Join(gitdir, "commondir"))
	if err != nil {
		return "", false
	}
	common := strings.TrimSpace(string(c))
	if !filepath.IsAbs(common) {
		common = filepath.Join(gitdir, common)
	}
	return filepath.Clean(common), true
}

// gitfileTarget is the gitdir tree's .git file names, resolved as far as it
// exists ("" when it names none).
func gitfileTarget(tree string) string {
	b, err := os.ReadFile(filepath.Join(tree, ".git"))
	if err != nil {
		return ""
	}
	g, found := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !found {
		return ""
	}
	g = strings.TrimSpace(g)
	if !filepath.IsAbs(g) {
		g = filepath.Join(tree, g)
	}
	return filepath.Clean(g)
}

// linkedWorktree reads a worktree's ".git" file, which the PREVIOUS box
// could write: it names the directories this box gets read-write, so taken
// at its word it is a way to bind any host path (gitdir: /home/user). It is
// believed only when git's own records outside the tree agree: the gitdir
// is <common>/worktrees/<name>, holds a "gitdir" file pointing back at this
// tree's .git, and common is a repository (HEAD, objects). A box can write
// none of those (they are outside its tree, the common dir is bound
// read-only, and so are the gitdir's own commondir and gitdir files), so it
// cannot forge the agreement. Anything else gets no writable git binds:
// git inside the box then fails on the worktree, which is the safe failure.
func linkedWorktree(tree string) (gitdir, common string, ok bool) {
	dotgit := filepath.Join(tree, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil || !fi.Mode().IsRegular() {
		return "", "", false
	}
	gitdir = gitfileTarget(tree)
	if gitdir == "" {
		return "", "", false
	}
	if gitdir, err = filepath.EvalSymlinks(gitdir); err != nil {
		return "", "", false
	}
	rtree, err := filepath.EvalSymlinks(tree)
	if err != nil {
		return "", "", false
	}
	if within(gitdir, rtree) {
		return "", "", false // inside the tree: writable already, nothing to bind
	}
	back, err := os.ReadFile(filepath.Join(gitdir, "gitdir"))
	if err != nil {
		return "", "", false
	}
	backPath := strings.TrimSpace(string(back))
	if !filepath.IsAbs(backPath) {
		backPath = filepath.Join(gitdir, backPath)
	}
	if rb, err := filepath.EvalSymlinks(backPath); err != nil || rb != filepath.Join(rtree, ".git") {
		return "", "", false
	}
	common = gitdir
	if c, ok := readCommondir(gitdir); ok {
		common = c
	}
	if common, err = filepath.EvalSymlinks(common); err != nil {
		return "", "", false
	}
	if filepath.Dir(gitdir) != filepath.Join(common, "worktrees") {
		return "", "", false
	}
	for _, need := range []string{"HEAD", "objects"} {
		if _, err := os.Stat(filepath.Join(common, need)); err != nil {
			return "", "", false
		}
	}
	return gitdir, common, true
}

// gitConfigWeak reads the config the host's git reads for tree (system,
// global, then repo: the repository's files given) and says why fs.git-ro
// does not hold when a config file, or a value that names code or more
// config, lands in a path the box writes; every such path joins guard: core.hooksPath (relative = the work tree's), a
// core.fsmonitor command, include.path and includeIf.*.path (followed, a
// few levels). "" = none does. It is a reader of the keys that matter, not
// a git config parser: anything it cannot read is not a finding, and a
// command a driver runs from the tree (filter.x.clean = sh tools/x.sh) is
// the host's action on the box's work tree (the file comment).
//
// Two simplifications, both erring toward dropping the claim, never toward
// keeping one git would not honor:
//   - ~user/ and %(prefix)/ are not expanded (git's other user's home and
//     its runtime prefix: this reader cannot place either the way that
//     git would). Such a value is not followed; it is a finding, judged
//     box-writable, worded as such. ~/ is expanded (this process's home,
//     which is the owner's: the host agent runs as the owner).
//   - includeIf.<cond>.path is followed WHATEVER its condition (gitdir:,
//     onbranch:, hasconfig:): a condition false today (onbranch:) can be
//     true at the host's next git, after the box switched the branch.
//
// The reason names the key, its value and the config file it came from, so
// a user reading "fs.git-ro is dropped for this box" (UnmetError,
// Probe.Narrowed) sees the one line of their config to change (husky's
// core.hooksPath=.husky is the common one), not a wall.
func gitConfigWeak(tree string, repoConfigs []string, writable func(string) bool, guard []string) (string, []string) {
	home, _ := os.UserHomeDir()
	var files []string
	if os.Getenv("GIT_CONFIG_NOSYSTEM") == "" {
		if p := os.Getenv("GIT_CONFIG_SYSTEM"); p != "" {
			files = append(files, p)
		} else {
			files = append(files, "/etc/gitconfig")
		}
	}
	if p := os.Getenv("GIT_CONFIG_GLOBAL"); p != "" {
		files = append(files, p)
	} else {
		xdg := os.Getenv("XDG_CONFIG_HOME")
		if xdg == "" && home != "" {
			xdg = filepath.Join(home, ".config")
		}
		if xdg != "" {
			files = append(files, filepath.Join(xdg, "git", "config"))
		}
		if home != "" {
			files = append(files, filepath.Join(home, ".gitconfig"))
		}
	}
	files = append(files, repoConfigs...)
	inWritable := func(p string) bool {
		guard = append(guard, p) // a read-write Mount must not reach it either
		return writable(p)
	}
	// expand places v as git would, false for a value this reader does not
	// expand (the doc's first simplification): the caller then judges it
	// box-writable.
	expand := func(v, rel string) (string, bool) {
		switch {
		case strings.HasPrefix(v, "~/"):
			return filepath.Join(home, v[2:]), home != ""
		case strings.HasPrefix(v, "~"), strings.HasPrefix(v, "%(prefix)/"):
			return "", false
		case filepath.IsAbs(v):
			return filepath.Clean(v), true
		}
		return filepath.Join(rel, v), true
	}
	unplaced := func(key, v, file string) string {
		return key + " (" + v + ", in " + file + ") names a path this reader does not expand (~user/ or %(prefix)/): judged box-written; an absolute path outside the tree, or ~/, keeps fs.git-ro"
	}
	var why string
	var scan func(file string, depth int)
	scan = func(file string, depth int) {
		if why != "" || depth > 8 {
			return
		}
		if inWritable(file) {
			why = "git config " + file + " is in a path the box writes"
			return
		}
		readGitConfig(file, func(section, key, value string) {
			if why != "" {
				return
			}
			switch {
			case section == "core" && key == "hookspath" && value != "":
				p, ok := expand(value, tree)
				switch {
				case !ok:
					why = unplaced("core.hooksPath", value, file)
				case inWritable(p):
					why = "core.hooksPath (" + value + ", in " + file + ") is in a path the box writes, so its hooks are box-written (husky and similar tools set it; a hooks path outside the tree keeps fs.git-ro)"
				}
			case section == "core" && key == "fsmonitor" && !gitBool(value) && (strings.ContainsRune(value, '/') || strings.HasPrefix(value, "~")):
				p, ok := expand(value, tree)
				switch {
				case !ok:
					why = unplaced("core.fsmonitor", value, file)
				case inWritable(p):
					why = "core.fsmonitor (" + value + ", in " + file + ") is in a path the box writes, so the command is box-written"
				}
			case (section == "include" || strings.HasPrefix(section, "includeif.")) && key == "path" && value != "":
				p, ok := expand(value, filepath.Dir(file))
				if !ok {
					why = unplaced(section+".path", value, file)
					return
				}
				if inWritable(p) {
					why = "an included git config (" + section + ".path " + value + ", in " + file + ") is in a path the box writes"
					return
				}
				scan(p, depth+1)
			}
		})
	}
	for _, f := range files {
		scan(f, 0)
	}
	return why, guard
}

// gitBool is whether v is one of git's boolean spellings (core.fsmonitor
// is a command or a bool).
func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "yes", "no", "on", "off", "1", "0":
		return true
	}
	return false
}

// readGitConfig calls fn with each key of a git config file: section
// lowercased (a subsection joined with "."), key lowercased, value
// unquoted. Enough of git's syntax for the keys gitConfigWeak reads:
// comments, quotes, escapes, a trailing backslash.
func readGitConfig(file string, fn func(section, key, value string)) {
	f, err := os.Open(file)
	if err != nil {
		return
	}
	defer f.Close()
	br := bufio.NewReader(f)
	section := ""
	var pending string
	for n := 0; n < 1<<16; n++ {
		line, err := br.ReadString('\n')
		if line == "" && err != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasSuffix(line, "\\") && !strings.HasSuffix(line, "\\\\") {
			pending += line[:len(line)-1]
			continue
		}
		line, pending = pending+line, ""
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "[") {
			end := strings.IndexByte(s, ']')
			if end < 0 {
				continue
			}
			hdr := strings.TrimSpace(s[1:end])
			if name, sub, ok := strings.Cut(hdr, " "); ok {
				section = strings.ToLower(name) + "." + strings.Trim(strings.TrimSpace(sub), `"`)
			} else {
				section = strings.ToLower(hdr)
			}
			s = strings.TrimSpace(s[end+1:])
		}
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		key, raw, _ := strings.Cut(s, "=")
		fn(section, strings.ToLower(strings.TrimSpace(key)), gitValue(raw))
	}
}

// gitValue is a config value unquoted: quotes dropped, \" \\ \n \t kept as
// what they mean, a # or ; outside quotes ending it.
func gitValue(raw string) string {
	var b strings.Builder
	quoted := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '"':
			quoted = !quoted
		case c == '\\' && i+1 < len(raw):
			i++
			switch raw[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(raw[i])
			}
		case (c == '#' || c == ';') && !quoted:
			return strings.TrimSpace(b.String())
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
