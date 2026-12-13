package isolation

// Per-box guarantees: a probe says what a provider delivers HERE at its
// best; a box claims only what ITS Spec leaves of that (aw4, dun). Each
// Spec field that can weaken a guarantee's definition (guarantee.go) drops
// it for that box, so BoxInfo.Provided, ExitStatus.Provided and a
// Require are about the box that runs, never the probe's list. A caller
// that Requires a guarantee its own Spec gives away fails closed, as
// unmet.
//
// The definitions decide, not a provider's argv:
//   - limits.cgroup needs a cgroup the box is placed in (Cgroup,
//     CgroupParent, or Limits, which need one).
//   - net.policy: NetFull is the host's network, no rule enforced.
//   - cache.no-poison: a read-write Mount whose source is, holds or is held
//     by an owner's cache (XDG cache, Go build and module caches, pnpm,
//     npm) writes it from inside.
//   - fs.hide-host-data: a Mount, Overlay lower or Tree that is, or holds,
//     a hidden directory or $HOME shows all of it (a Mount of /tmp shows
//     every process's files and sockets). Anything inside /run, and a
//     socket anywhere, is a daemon's (docker's, ssh-agent's, D-Bus's): the
//     definition names exactly those. A directory deeper in $HOME, /tmp,
//     /mnt, /media or /srv is data the caller named (a sibling repo, a
//     cache, a test's temp tree), and keeps the guarantee.
//   - fs.write-scoped: a read-write Mount whose source is, or holds, /,
//     $HOME or a hidden directory makes the host's data writable. A
//     read-write Mount of a directory the caller named is a write path the
//     caller leased.
//   - fs.git-ro: a read-write Mount reaching the tree's read-only git
//     (hooks, config, refs) from either side: its destination inside it,
//     or its source holding, held by or equal to it.
//
// Not narrowed, as no Spec field reaches them: proc.pid-ns, proc.reap,
// linux.same; env.clean (Spec.Env is the caller's base environment, and
// nothing of the agent's is inherited); net.tcp-ports (landlock, not
// built).

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// forSpec is p narrowed to what a box with spec gets.
func forSpec(p Probe, spec Spec) Probe {
	drop := map[Guarantee]bool{}
	if spec.Cgroup == "" && spec.CgroupParent == "" && spec.Limits.IsZero() {
		drop[GLimitsCgroup] = true
	}
	if spec.Network == NetFull {
		drop[GNetPolicy] = true
	}
	home, _ := os.UserHomeDir()
	caches := cachePaths(home)
	// Resolved like every source (macOS: /tmp is /private/tmp).
	var hidden []string
	for _, d := range append(slices.Clone(hiddenDirs), home) {
		if d != "" {
			hidden = append(hidden, real(d))
		}
	}
	gitRO := gitReadOnly(spec.Tree)
	exposes := func(src string) bool {
		for _, d := range hidden {
			if under(d, src) {
				return true // src is, or holds, a hidden directory
			}
		}
		if under(src, real("/run")) {
			return true
		}
		fi, err := os.Stat(src)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	}
	if spec.Tree != "" && exposes(real(spec.Tree)) {
		drop[GFSHideHostData] = true
	}
	for _, o := range spec.Overlays {
		if exposes(real(o.Lower)) {
			drop[GFSHideHostData] = true
		}
	}
	for _, m := range spec.Mounts {
		src := real(m.Src)
		dst := m.Dst
		if dst == "" {
			dst = m.Src
		}
		dst = real(dst) // a box sees host paths at the same place (bwrap)
		if exposes(src) {
			drop[GFSHideHostData] = true
		}
		if !m.RW {
			continue
		}
		for _, d := range append(slices.Clone(hidden), "/") {
			if under(d, src) {
				drop[GFSWriteScoped] = true
			}
		}
		for _, c := range caches {
			if under(src, c) || under(c, src) {
				drop[GCacheNoPoison] = true
			}
		}
		for _, g := range gitRO {
			if under(dst, g) || under(src, g) || under(g, src) {
				drop[GFSGitRO] = true
			}
		}
	}
	if len(drop) == 0 {
		return p
	}
	p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return drop[g] })
	// A dropped guarantee loses its provenance too: narrowing never leaves
	// a provenance standing for a claim the box does not make, and never
	// adds one.
	p.Provenance = maps.Clone(p.Provenance)
	p.Basis = maps.Clone(p.Basis)
	for g := range drop {
		delete(p.Provenance, g)
		delete(p.Basis, g)
	}
	return p
}

// real is p cleaned with its symlinks resolved, when it exists: a Mount
// of a link to $HOME is a Mount of $HOME.
func real(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// cachePaths are the owner's caches cache.no-poison names, from this
// process's environment (the host agent runs as the owner).
func cachePaths(home string) []string {
	var out []string
	add := func(p string) {
		if p != "" && filepath.IsAbs(p) {
			out = append(out, real(p))
		}
	}
	if d, err := os.UserCacheDir(); err == nil {
		add(d) // XDG cache; holds go-build by default
	}
	add(os.Getenv("GOCACHE"))
	add(os.Getenv("GOMODCACHE"))
	for _, gp := range filepath.SplitList(os.Getenv("GOPATH")) {
		add(filepath.Join(gp, "pkg", "mod"))
	}
	add(os.Getenv("PNPM_HOME"))
	add(os.Getenv("npm_config_cache"))
	if home != "" {
		for _, p := range []string{"go/pkg/mod", ".local/share/pnpm", ".pnpm-store", ".npm"} {
			add(filepath.Join(home, p))
		}
	}
	return out
}

// gitReadOnly is what gitBinds makes read-only in tree's git (the
// directories, not the writable objects/gitdir beneath them).
func gitReadOnly(tree string) []string {
	if tree == "" {
		return nil
	}
	g := gitBinds(tree)
	var out []string
	for i := 0; i+2 < len(g); i += 3 {
		if g[i] == "--ro-bind" {
			out = append(out, real(g[i+2]))
		}
	}
	return out
}

// under reports whether p is dir or inside it; unlike within, dir may be
// "/" (which holds everything).
func under(p, dir string) bool {
	return dir == "/" || within(p, dir)
}
