//go:build linux

package isolation

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// linuxDir is an open directory fd and the root's st_dev.
type linuxDir struct {
	f   *os.File
	fd  int
	dev uint64
	// depth is how far below the root this is: a walk holds an fd per
	// level, and a box makes chains with no PATH_MAX in the way, so child
	// refuses past cacheMaxDepth (errTooDeep) rather than spend the host
	// agent's fds on one.
	depth int
	// mode, when restore, is the permission bits the directory had before
	// child made it enterable: put back at close.
	mode    uint32
	restore bool
}

// cacheMaxDepth is the deepest child opens: a cache's real layout is a few
// levels (go-build ab/x-d, a module tree a few dozen); past it, what is
// below is neither counted nor trimmed, and the trim reports the error.
const cacheMaxDepth = 256

// errTooDeep is a directory below cacheMaxDepth.
var errTooDeep = errors.New("isolation: a directory chain deeper than the walk's bound")

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// openCacheRoot opens path, which must be a directory itself (a root that
// is a link is refused: NOFOLLOW).
func openCacheRoot(path string) (cacheDir, error) {
	fd, err := syscall.Open(path, dirFlags, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	return &linuxDir{f: os.NewFile(uintptr(fd), path), fd: fd, dev: uint64(st.Dev)}, nil
}

func (d *linuxDir) names(fn func(string) error) error {
	// From the start every time: one fd is listed more than once (a
	// whole kind's trash, then its entries).
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	for {
		ns, err := d.f.Readdirnames(1024)
		for _, n := range ns {
			if err := fn(n); err != nil {
				return err
			}
		}
		if err == io.EOF || (err == nil && len(ns) == 0) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func entryOf(st *syscall.Stat_t) fsEntry {
	var mode fs.FileMode
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		mode = fs.ModeDir
	case syscall.S_IFLNK:
		mode = fs.ModeSymlink
	case syscall.S_IFREG:
	default:
		mode = fs.ModeIrregular
	}
	return fsEntry{mode: mode, size: int64(st.Blocks) * 512, mtime: time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec)),
		dev: uint64(st.Dev), uid: st.Uid}
}

func (d *linuxDir) stat(name string) (fsEntry, error) {
	var st syscall.Stat_t
	if err := fstatatNoFollow(d.fd, name, &st); err != nil {
		return fsEntry{}, &fs.PathError{Op: "fstatat", Path: name, Err: err}
	}
	return entryOf(&st), nil
}

func (d *linuxDir) child(name string) (cacheDir, error) {
	if d.depth >= cacheMaxDepth {
		return nil, errTooDeep
	}
	fd, err := syscall.Openat(d.fd, name, dirFlags, 0)
	var mode uint32
	restore := false
	if err == syscall.EACCES {
		// A directory its (same-uid) writer made unreadable (chmod 000):
		// its bytes must still count against a budget and still be
		// deletable (security review, 2026-12-13: a 000 directory hid
		// 64 MiB from ScratchMax and from the go-build trimmer).
		fd, mode, err = openUnreadable(d.fd, d.dev, name)
		restore = err == nil
	}
	if err != nil {
		return nil, &fs.PathError{Op: "openat", Path: name, Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, &fs.PathError{Op: "fstat", Path: name, Err: err}
	}
	if uint64(st.Dev) != d.dev {
		if restore {
			_ = syscall.Fchmod(fd, mode)
		}
		syscall.Close(fd)
		return nil, errCrossDevice
	}
	return &linuxDir{f: os.NewFile(uintptr(fd), name), fd: fd, dev: d.dev, depth: d.depth + 1, mode: mode, restore: restore}, nil
}

// oPath is O_PATH (the same value on every Linux arch Go supports but
// alpha/parisc/sparc, which it does not): package syscall does not name it.
const oPath = 0x200000

// unreadableTries bounds the race with a writer that chmods the directory
// back between this chmod and the open.
const unreadableTries = 3

// openUnreadable opens dirfd's name, a directory this uid cannot read or
// search, by first giving its owner rwx: an O_PATH|O_NOFOLLOW handle pins
// the inode (never a link: O_DIRECTORY on a link is ENOTDIR), it is checked
// to be a directory on dev, and the chmod and the open both go through
// that handle's /proc/self/fd entry, so no rename swapped in after the
// check redirects either. It returns the directory's permission bits as
// they were, for close to put back: a measure changes nothing it reads.
func openUnreadable(dirfd int, dev uint64, name string) (int, uint32, error) {
	err := error(syscall.EACCES)
	for range unreadableTries {
		pfd, perr := syscall.Openat(dirfd, name, oPath|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if perr != nil {
			return -1, 0, perr
		}
		var st syscall.Stat_t
		if perr = syscall.Fstat(pfd, &st); perr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || uint64(st.Dev) != dev {
			syscall.Close(pfd)
			if perr == nil {
				perr = syscall.EACCES
			}
			return -1, 0, perr
		}
		mode := st.Mode & 0o7777
		magic := "/proc/self/fd/" + strconv.Itoa(pfd)
		if perr = syscall.Chmod(magic, mode|0o700); perr != nil {
			syscall.Close(pfd)
			return -1, 0, perr // not ours (EPERM), or no /proc
		}
		fd, oerr := syscall.Open(magic, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		syscall.Close(pfd)
		if oerr == nil {
			return fd, mode, nil
		}
		err = oerr
		if oerr != syscall.EACCES {
			break
		}
	}
	return -1, 0, err
}

// atRemoveDir is AT_REMOVEDIR: unlinkat as rmdir. syscall.Unlinkat takes
// no flags on Linux, so the call is made raw.
const atRemoveDir = 0x200

func unlinkat(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(flags))
	if e != 0 {
		return e
	}
	return nil
}

func (d *linuxDir) remove(name string) (int64, int, error) {
	e, err := d.stat(name)
	if err != nil {
		return 0, 0, err
	}
	if !e.isDir() {
		// A file, or a link: unlinkat removes the link itself, never what
		// it names.
		if err := unlinkat(d.fd, name, 0); err != nil {
			return 0, 0, &fs.PathError{Op: "unlinkat", Path: name, Err: err}
		}
		return e.size, 1, nil
	}
	c, err := d.child(name)
	if err != nil {
		return 0, 0, err // a mount point (errCrossDevice) stays, whole
	}
	cd := c.(*linuxDir)
	// Writable and enterable first: Go's module cache is 0555 (go clean
	// -modcache does the same), and an overlay's work/work is 000.
	_ = syscall.Fchmod(cd.fd, 0o700)
	var freed int64
	var files int
	var errs []error
	_ = c.names(func(n string) error {
		f, k, err := c.remove(n)
		freed += f
		files += k
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		return nil
	})
	c.close()
	if len(errs) > 0 {
		return freed, files, errors.Join(errs...)
	}
	if err := unlinkat(d.fd, name, atRemoveDir); err != nil {
		return freed, files, &fs.PathError{Op: "rmdir", Path: name, Err: err}
	}
	return freed + e.size, files, nil
}

func (d *linuxDir) rename(oldName, newName string) error {
	if err := syscall.Renameat(d.fd, oldName, d.fd, newName); err != nil {
		return &fs.PathError{Op: "renameat", Path: oldName, Err: err}
	}
	return nil
}

func (d *linuxDir) close() error {
	if d.restore {
		_ = syscall.Fchmod(d.fd, d.mode)
	}
	return d.f.Close()
}

// statfsOf is path's file system: free (to an unprivileged user) and total
// bytes, and its st_dev.
func statfsOf(path string) (free, total int64, dev uint64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, 0, err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, 0, 0, err
	}
	return int64(s.Bavail) * int64(s.Bsize), int64(s.Blocks) * int64(s.Bsize), uint64(st.Dev), nil
}

// trimSupported: Linux deletes through fds (cachefs.go).
const trimSupported = true
