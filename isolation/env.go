package isolation

// BaseEnv: the minimal environment a box's command can run with. A box's
// environment starts EMPTY (env.clean: nothing of the host agent's), which
// is right for the guarantee and wrong for most programs: no PATH means
// execvp finds nothing but an absolute argv[0], no HOME sends a tool's
// config and cache writes to "/" (read-only) or makes it refuse to start,
// and no LANG leaves Python and friends in ASCII. Every consumer was
// writing the same four lines; BaseEnv is them, opt-in, so a Spec with no
// Env still gets nothing.

import (
	"path/filepath"
	"strings"
)

// BoxHome is the HOME BaseEnv names, and boxCache its XDG_CACHE_HOME:
// directories every bwrap box has, empty and writable, in the box's own
// /tmp (newScratch makes them). Not on the /home tmpfs, deliberately: that
// tmpfs is RAM, and the tools a box runs write big caches under HOME (uv,
// pip, go's build and module caches), so a RAM HOME eats the memory of a
// host where it is tight, outside any Limits but the cgroup's own count.
// /tmp is the box's scratch directory on the host's disk, removed at
// Release: nothing in HOME outlives the box, and no host home is behind it.
// A Mount on /tmp replaces the scratch, and with it these (HOME is then
// whatever that mount holds at the path). A docker box has what its image
// has, and KindHost (no box) the host's /tmp: there it is a name, not a
// promise.
const BoxHome = "/tmp/home"

const boxCache = BoxHome + "/.cache"

// basePath is the system part of BaseEnv's PATH, after the caller's dirs.
const basePath = "/usr/local/bin:/usr/bin:/bin"

// BaseEnv is the documented minimal environment for a box, as Spec.Env or
// ExecSpec.Env entries:
//
//	PATH=<path...>:/usr/local/bin:/usr/bin:/bin
//	HOME=/tmp/home              (BoxHome)
//	XDG_CACHE_HOME=/tmp/home/.cache
//	TMPDIR=/tmp                 (the box's own scratch)
//	LANG=C.UTF-8
//
// path is the caller's tool directories (a toolchain bound in by a Mount),
// searched first, in order. A dir that is not absolute, or that holds a
// ':' (it would split into two PATH entries), is SKIPPED, not an error: a
// relative PATH entry is resolved against the command's working directory,
// which in a box is the Tree the model writes, so it is a way to run a
// planted binary; dropping one only makes PATH shorter, and the signature
// stays one a caller can inline in a Spec literal. Each dir is cleaned. A later Env entry
// with the same key wins (bwrap's --setenv), so a caller overrides one by
// appending.
func BaseEnv(path ...string) []string {
	var dirs []string
	for _, d := range path {
		if !filepath.IsAbs(d) || strings.Contains(d, ":") {
			continue
		}
		dirs = append(dirs, filepath.Clean(d))
	}
	dirs = append(dirs, basePath)
	return []string{
		"PATH=" + strings.Join(dirs, ":"),
		"HOME=" + BoxHome,
		"XDG_CACHE_HOME=" + boxCache,
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
	}
}
