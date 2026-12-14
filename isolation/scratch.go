package isolation

// A box's scratch, and its tmpfs sizes (design §15).
//
// Where a bwrap box's paths live:
//   - /tmp is ON DISK: <ScratchDir>/box-*/tmp (default ScratchDir:
//     os.UserCacheDir()/agentkit-isolation). Point a box's caches at it
//     (GOCACHE, UV_CACHE_DIR, XDG_CACHE_HOME under /tmp), or at a named
//     mount: never at $HOME.
//   - Spec.Overlays' uppers are ON DISK too, in the same scratch
//     (<scratch>/ovl/<n>/upper): bwrap's --tmp-overlay put them in an
//     unsized tmpfs, so a box writing into an overlay took RAM.
//   - $HOME, /run, /home, /mnt, /media, /srv, /var/tmp and Spec.Hide are
//     tmpfs, in RAM, each sized TmpfsMax (bwrap's --size, when this bwrap
//     has it: probed, and Health says when it does not).
//   - a docker box's /tmp is the same on-disk scratch, bound into the
//     container (design §16: it was a container tmpfs in RAM before);
//     its /run/isolation and Hide are tmpfs sized TmpfsMax.
//   - Spec.ScratchMedium memory moves /tmp into RAM, by choice: a tmpfs
//     of the box's own whose size (ScratchMax, else TmpfsMax) is a hard
//     limit (medium.go).
//
// ScratchMax is MEASURED, not a quota: an unprivileged host agent has no
// per-directory quota on ext4 or btrfs, and a tmpfs would put the scratch
// back in RAM. A LocalHost samples each bwrap box's scratch (scratchEvery)
// and RELEASES a box found over it (event disk.scratch-over): a box can
// overshoot by what it writes in one sample; a docker box's disk scratch
// is sampled the same way. A memory scratch's size is a hard limit
// (ENOSPC). Command, with no host to sample, refuses a disk ScratchMax; a
// lima box's disk scratch is in the guest, out of the host's sight, so a
// Spec.ScratchMax there is refused too (a memory one is the guest's
// tmpfs size, and taken).
//
// A leaked scratch (its host agent died before Release) is reaped by the
// same rule as a dead instance's resources: liveness by flock, never by
// age. Each box's scratch holds <dir>/lock, flocked by the process that
// made it for the box's life (the kernel drops a dead process's flock);
// the reaper takes the lock without waiting, and only a lock it takes is
// a dead box's. A directory with no lock (made by an older version, or a
// box being born: the lock is renamed into place only once held) is never
// touched: it is counted, not reaped.

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// defaultTmpfsMax is a box tmpfs's size when nothing sets one: a bound,
// so a box filling $HOME takes 1 GiB of RAM, not all of it.
const defaultTmpfsMax int64 = 1 << 30

// defaultScratchRoot is where box scratch lives when the host names no
// ScratchDir: the user's cache dir, not /tmp (a box per command would fill
// /tmp with the very directory it hides). A var: TestMain points it at a
// temp dir, so no test reaps a real scratch dir.
var defaultScratchRoot = func() string {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "agentkit-isolation")
}

// scratchRootOf is spec's scratch root: the host's (set on the Spec it
// starts), else the default.
func scratchRootOf(spec Spec) string {
	if spec.scratchRoot != "" {
		return spec.scratchRoot
	}
	return defaultScratchRoot()
}

// tmpfsSize is the size each of a box's tmpfs gets: TmpfsMax, negative =
// unsized, 0 = min(ScratchMax, 1 GiB), or 1 GiB.
func tmpfsSize(spec Spec) int64 {
	switch {
	case spec.TmpfsMax < 0:
		return 0
	case spec.TmpfsMax > 0:
		return spec.TmpfsMax
	case spec.ScratchMax > 0:
		return min(spec.ScratchMax, defaultTmpfsMax)
	}
	return defaultTmpfsMax
}

// scratchLock is a box scratch's lock: held (flock) for the box's life.
const scratchLock = "lock"

// makeScratch makes a box scratch dir under root with its lock held: the
// lock is made under another name, flocked, then renamed into place, so
// the reaper never sees an unheld lock in a live dir.
func makeScratch(root string) (dir string, lock *os.File, err error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", nil, err
	}
	dir, err = os.MkdirTemp(root, "box-")
	if err != nil {
		return "", nil, err
	}
	tmp := filepath.Join(dir, ".lock-new")
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err == nil {
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			err = os.Rename(tmp, filepath.Join(dir, scratchLock))
		}
		if err != nil {
			f.Close()
		}
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	return dir, f, nil
}

// removeScratch removes a scratch dir whole. An overlay's work/work is
// left mode 000 by the kernel, and a box can leave any directory so: each
// is made enterable through its own fd, never by path (a chmod by path
// followed a link the box planted onto the owner's file), and the walk
// holds bounded fds whatever the depth (rmtree_linux.go).
func removeScratch(dir string) error { return removeTree(dir, true) }

// removeScratchLeft is removeScratch for a box whose release found its
// processes still alive (survivors): they can still write the tree, so
// nothing in it is made writable; it is removed as it stands, and what
// stays is reported (PathsLeft).
func removeScratchLeft(dir string, survivors bool) error { return removeTree(dir, !survivors) }

// dirBytes is dir's allocated bytes, not following links or crossing
// file systems (a box's scratch holds only what it wrote).
func dirBytes(dir string) int64 {
	root, err := openCacheRoot(dir)
	if err != nil {
		return 0
	}
	defer root.close()
	var n int64
	_ = root.names(func(name string) error {
		s, _, _, _ := treeStat(root, name)
		n += s
		return nil
	})
	return n
}

// scratchReap is what one reap found.
type scratchReap struct {
	dirs    int
	bytes   int64
	unowned int // no lock: never touched
	errs    []string
}

// reapScratch removes every box scratch under root whose lock it can take:
// a dead holder's. A live one's (its flock held, by any process, this one
// included) and one with no lock are left.
func reapScratch(root string) scratchReap {
	var r scratchReap
	ents, err := os.ReadDir(root)
	if err != nil {
		return r
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "box-") || e.Type() != fs.ModeDir {
			continue // a link or a file is never a scratch dir
		}
		dir := filepath.Join(root, e.Name())
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, scratchLock), os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if errors.Is(err, fs.ErrNotExist) {
			r.unowned++
			continue
		}
		if err != nil {
			continue
		}
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			f.Close() // held: a live box's
			continue
		}
		n := dirBytes(dir)
		err = removeScratch(dir)
		f.Close()
		if err != nil {
			r.errs = append(r.errs, err.Error())
			continue
		}
		r.dirs++
		r.bytes += n
	}
	return r
}

var (
	bwrapSizeOnce sync.Once
	bwrapSizeOK   bool
)

// bwrapHasSize is whether this bwrap takes --size (bubblewrap 0.9+): its
// --help lists it. Without it a box's tmpfs is unsized, and Health says so.
func bwrapHasSize() bool {
	bwrapSizeOnce.Do(func() {
		p, err := exec.LookPath("bwrap")
		if err != nil {
			return
		}
		out, _ := exec.Command(p, "--help").CombinedOutput()
		bwrapSizeOK = strings.Contains(string(out), "--size")
	})
	return bwrapSizeOK
}
