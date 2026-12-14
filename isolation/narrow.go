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
//     npm) writes it from inside. So does EVERY read-write named mount
//     (HostPolicy.Mounts, wherever its Src is): it is keyed by owner or
//     label, never by box, so it is SHARED by the owner's boxes (a label
//     scope: by every box of that label), and what one box writes there
//     the next one reads (box A plants a go-build action entry, box B
//     links it). A Cache budget says outright that it is a cache. The
//     Verified path below is the only way such a mount keeps the claim,
//     and only as declared. A SharedRW named mount (the host's own
//     directory, read-write in every box: gap 4's warm build cache) never
//     keeps it, and its drop is worded in Narrowed, naming the mount.
//   - fs.hide-host-data: NetFull is the host's network namespace, and so
//     the host's ABSTRACT unix sockets (@/tmp/.X11-unix/X0, D-Bus's, any
//     daemon's that binds one), which no mount hides: reachable from a
//     NetFull box, measured (a host X server answered). A Mount, Overlay
//     lower or Tree that is, or holds,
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
//     (hooks, config, refs, the files that redirect git: gitro.go) from
//     either side: its destination inside it, or its source holding, held
//     by or equal to it; and a tree whose git cannot be held (gitLayout's
//     weak: a symlinked .git, hooks or config in the tree).
//
// Narrowing is the same for every provenance: it only ever removes a
// claim, so a declared or attested guarantee the Spec gives away is dropped
// like a probed one (a declared net.policy on a NetFull box is no claim).
//
// One exception turns a drop into a weaker claim, never a stronger one: a
// host owner's named mount with a Verified statement (HostPolicy.Mounts,
// design §6). When such mounts are ALL that drop cache.no-poison, the box
// keeps it as DECLARED, its Basis the statements: content verification is
// not a wall (the box's env can turn it off: GOSUMDB=off, GOFLAGS=-mod=mod,
// pnpm's --no-verify-store-integrity), so it meets a Require only under
// Accept: [declared]. A shared Overlay keeps it PROBED by mechanism (the
// lower is read-only), with no basis needed.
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
	"strings"
)

// forSpec is p narrowed to what a box with spec gets.
func forSpec(p Probe, spec Spec) Probe { return narrow(p, spec, nil) }

// narrow is forSpec with the host owner's named mounts: verified maps the
// index in spec.Mounts of every READ-WRITE named mount (resolved) to its
// Verified statement, "" when it has none.
func narrow(p Probe, spec Spec, verified map[int]namedRW) Probe {
	drop := map[Guarantee]bool{}
	// poisonBy is the Verified statements whose mounts drop
	// cache.no-poison; unverified is set when any other mount does.
	var poisonBy []string
	unverified := false
	if spec.Cgroup == "" && spec.CgroupParent == "" && spec.Limits.IsZero() {
		drop[GLimitsCgroup] = true
	}
	if spec.Network == NetFull {
		drop[GNetPolicy] = true
		drop[GFSHideHostData] = true // the host's abstract unix sockets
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
	// why is the reason a drop is worded with (Probe.Narrowed), for the
	// drops whose cause is not plain from the Spec: fs.git-ro's.
	why := map[Guarantee]string{}
	gitRO, gitWeak := gitReadOnly(spec.Tree)
	if gitWeak != "" {
		drop[GFSGitRO] = true
		why[GFSGitRO] = gitWeak
	}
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
	for i, m := range spec.Mounts {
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
		nm, named := verified[i] // a RW named mount: shared by the owner's boxes
		for _, c := range caches {
			if under(src, c) || under(c, src) {
				named = true
			}
		}
		if named {
			drop[GCacheNoPoison] = true
			if nm.shared {
				// The host's own directory, written by every box of every
				// owner: no statement keeps the claim (checkNamedMount
				// refuses Verified on one; this holds without that check).
				unverified = true
				if why[GCacheNoPoison] == "" {
					why[GCacheNoPoison] = "the named mount " + nm.name + " is SharedRW: the host's directory, read-write in every box that names it (HostPolicy.Mounts[" + nm.name + "].SharedRW)"
				}
			} else if v := nm.verified; v != "" {
				if !slices.Contains(poisonBy, v) {
					poisonBy = append(poisonBy, v)
				}
			} else {
				unverified = true
			}
		}
		for _, g := range gitRO {
			if under(dst, g) || under(src, g) || under(g, src) {
				drop[GFSGitRO] = true
				if why[GFSGitRO] == "" {
					why[GFSGitRO] = "the read-write Mount of " + m.Src + " reaches the tree's read-only git (" + g + ")"
				}
			}
		}
	}
	if len(drop) == 0 {
		return p
	}
	had := map[Guarantee]Provenance{}
	for g := range drop {
		had[g] = claimedAs(Probe{Available: true, Guarantees: p.Guarantees, Provenance: p.Provenance}, g)
	}
	p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return drop[g] })
	// A dropped guarantee loses its provenance too: narrowing never leaves
	// a provenance standing for a claim the box does not make, and never
	// adds one.
	p.Provenance = maps.Clone(p.Provenance)
	p.Basis = maps.Clone(p.Basis)
	p.Narrowed = maps.Clone(p.Narrowed)
	for g := range drop {
		delete(p.Provenance, g)
		delete(p.Basis, g)
		if why[g] != "" && had[g] != "" {
			// Only a claim the provider made was taken away: a reason for a
			// guarantee it never had would send a user after the wrong fix.
			if p.Narrowed == nil {
				p.Narrowed = map[Guarantee]string{}
			}
			p.Narrowed[g] = why[g]
		}
	}
	// Verified mounts alone: the claim stays, declared, on their word. Only
	// a claim the provider made (it had a provenance) is kept: a statement
	// never adds a guarantee the provider does not deliver.
	if drop[GCacheNoPoison] && !unverified && had[GCacheNoPoison] != "" {
		p.Guarantees = append(p.Guarantees, GCacheNoPoison)
		p.Provenance[GCacheNoPoison] = Declared
		if p.Basis == nil {
			p.Basis = map[Guarantee]string{}
		}
		p.Basis[GCacheNoPoison] = "verified: " + strings.Join(poisonBy, "; ")
	}
	return p
}

// real is p cleaned with its symlinks resolved: a Mount of a link to $HOME
// is a Mount of $HOME. A path that does not exist yet (a named mount's
// keyed directory, before Acquire makes it) has its longest existing
// parent resolved, so it compares with the resolved paths around it
// (macOS: a cache in /var/folders is in /private/var/folders).
func real(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	c := filepath.Clean(p)
	parent := filepath.Dir(c)
	if parent == c {
		return c
	}
	return filepath.Join(real(parent), filepath.Base(c))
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

// gitReadOnly is what must stay read-only in tree's git (gitLayout.guard:
// the read-only binds, not the writable objects/gitdir beneath them, and
// the config files and hooks the host's git reads), and why the tree's
// git cannot be held at all (weak; "" = it can).
func gitReadOnly(tree string) ([]string, string) {
	if tree == "" {
		return nil, ""
	}
	l := gitLayoutOf(tree)
	out := make([]string, len(l.guard))
	for i, g := range l.guard {
		out[i] = real(g)
	}
	return out, l.weak
}

// under reports whether p is dir or inside it; unlike within, dir may be
// "/" (which holds everything).
func under(p, dir string) bool {
	return dir == "/" || within(p, dir)
}
