//go:build linux

package isolation

// removeTree: a box scratch removed through fds, in bounded fds.
//
// A box writes its scratch, and the host removes it as the owner. Two
// things in a box-written tree make a plain removal the box's tool:
//   - a link: a chmod by path (the old fallback that made a 000 directory
//     enterable) follows a link the box put there, onto any file of the
//     owner's. Here every directory is opened O_NOFOLLOW|O_DIRECTORY from
//     its parent's fd, every unlink names an entry of an fd held, and a
//     directory is made enterable through ITS OWN fd (O_PATH, then chmod of
//     /proc/self/fd/N: the inode that was opened, never a path looked up
//     again);
//   - depth: an fd-relative walk holds one fd per level (os.RemoveAll
//     too), and mkdirat makes chains with no PATH_MAX in the way: a chain
//     three thousand deep took 2812 of the host agent's fds (the review). At
//     rmMaxDepth the subtree below is renamed up to the top directory and
//     removed from there on a later pass, so no walk holds more than
//     rmMaxDepth+2 fds whatever the depth.
//
// A directory on another file system (a mount left inside) is never
// entered: it is an error, and stays.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// oPath is O_PATH (linux/fcntl.h): an fd to the inode with no read
// permission needed; package syscall does not export it.
const oPath = 0x200000

// rmMaxDepth is the deepest a removal walks before it lifts a subtree up.
const rmMaxDepth = 64

// removeTree removes path whole. chmod lets it make a directory the box
// left unreadable or unwritable (an overlay's work/work is 000) enterable
// first; off (processes of the box still run), the tree is removed as it
// stands.
func removeTree(path string, chmod bool) error {
	path = filepath.Clean(path)
	parent, err := syscall.Open(filepath.Dir(path), dirFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return &fs.PathError{Op: "open", Path: filepath.Dir(path), Err: err}
	}
	defer syscall.Close(parent)
	base := filepath.Base(path)
	var st syscall.Stat_t
	if err := fstatatNoFollow(parent, base, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return unlinkat(parent, base, 0)
	}
	r := &rmWalk{chmod: chmod}
	top, err := r.open(parent, base, uint64(st.Dev))
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	r.top, r.dev = top, uint64(st.Dev)
	// The top is re-listed until nothing more goes: a lifted subtree is
	// removed from there.
	r.empty(top, 0)
	syscall.Close(top)
	if len(r.errs) > 0 {
		return fmt.Errorf("isolation: remove %s: %w", path, errors.Join(r.errs...))
	}
	if err := unlinkat(parent, base, atRemoveDir); err != nil && !errors.Is(err, syscall.ENOENT) {
		return &fs.PathError{Op: "rmdir", Path: path, Err: err}
	}
	return nil
}

type rmWalk struct {
	chmod bool
	top   int
	dev   uint64
	seq   int
	errs  []error
}

// open is name in dirfd as a directory fd: never through a link, never on
// another file system, made enterable through its own fd when allowed.
func (r *rmWalk) open(dirfd int, name string, dev uint64) (int, error) {
	fd, err := syscall.Openat(dirfd, name, dirFlags, 0)
	if errors.Is(err, syscall.EACCES) && r.chmod {
		p, perr := syscall.Openat(dirfd, name, oPath|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if perr != nil {
			return -1, perr
		}
		var st syscall.Stat_t
		if syscall.Fstat(p, &st) == nil && uint64(st.Dev) == dev {
			_ = syscall.Chmod("/proc/self/fd/"+strconv.Itoa(p), 0o700)
		}
		syscall.Close(p)
		fd, err = syscall.Openat(dirfd, name, dirFlags, 0)
	}
	if err != nil {
		return -1, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || uint64(st.Dev) != dev {
		syscall.Close(fd)
		if err == nil {
			err = errCrossDevice
		}
		return -1, err
	}
	if r.chmod && st.Mode&0o700 != 0o700 {
		_ = syscall.Fchmod(fd, 0o700) // writable, so its entries can go
	}
	return fd, nil
}

// empty removes everything in fd (at depth below the top).
func (r *rmWalk) empty(fd, depth int) {
	for {
		names, err := fdNames(fd)
		if err != nil {
			r.errs = append(r.errs, err)
			return
		}
		if len(names) == 0 {
			return
		}
		progress := false
		for _, n := range names {
			var st syscall.Stat_t
			if err := fstatatNoFollow(fd, n, &st); err != nil {
				if !errors.Is(err, syscall.ENOENT) {
					r.errs = append(r.errs, &fs.PathError{Op: "lstat", Path: n, Err: err})
				}
				continue
			}
			if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				if err := unlinkat(fd, n, 0); err != nil && !errors.Is(err, syscall.ENOENT) {
					r.errs = append(r.errs, &fs.PathError{Op: "unlink", Path: n, Err: err})
				} else {
					progress = true
				}
				continue
			}
			if depth+1 >= rmMaxDepth {
				// Lifted to the top, removed from there on the next pass.
				r.seq++
				if err := syscall.Renameat(fd, n, r.top, ".rm-deep-"+strconv.Itoa(r.seq)); err != nil {
					r.errs = append(r.errs, &fs.PathError{Op: "rename", Path: n, Err: err})
				} else {
					progress = true
				}
				continue
			}
			c, err := r.open(fd, n, r.dev)
			if err != nil {
				r.errs = append(r.errs, &fs.PathError{Op: "open", Path: n, Err: err})
				continue
			}
			r.empty(c, depth+1)
			syscall.Close(c)
			if err := unlinkat(fd, n, atRemoveDir); err != nil {
				r.errs = append(r.errs, &fs.PathError{Op: "rmdir", Path: n, Err: err})
			} else {
				progress = true
			}
		}
		if !progress || depth > 0 {
			return // the top re-lists while it makes progress; a level below is done once
		}
	}
}

// fdNames is every entry of fd, read through a dup (the fd itself stays
// the caller's), from the start.
func fdNames(fd int) ([]string, error) {
	d, err := syscall.Dup(fd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(d), "")
	defer f.Close()
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	return f.Readdirnames(-1)
}
