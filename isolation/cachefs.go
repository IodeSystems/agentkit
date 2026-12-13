package isolation

// The file-system layer under the cache trimmer (cachetrim.go): a cache's
// directories opened one at a time, each RELATIVE to its parent's fd, never
// by path string. A cache is written by boxes, and a box can put a symlink
// anywhere it can write: a delete by path ("rm <root>/ab/x-d") follows a
// link planted at "ab" out of the cache, into whatever it names. Opened
// O_DIRECTORY|O_NOFOLLOW from the parent's fd, a link is never a directory
// the trimmer enters, and every unlink names an entry of an fd it already
// holds, so no rename or link swapped in after a check can redirect it.
// Each directory's st_dev is checked against the root's: a mount inside a
// cache (a bind a person made, another disk) is never crossed.
//
// On Linux that is openat/fstatat/unlinkat (cachefs_linux.go). macOS has
// no such calls in package syscall, and this module takes no dependency:
// there a cache is MEASURED by path (Lstat, never following a link) and
// never trimmed (cachefs_darwin.go): an honest "not trimmed here" rather
// than a delete by path. Boxes are Linux; a macOS host is a lima host.

import (
	"errors"
	"io/fs"
	"time"
)

// fsEntry is one directory entry, as lstat sees it (never its link's
// target).
type fsEntry struct {
	mode  fs.FileMode // type bits only
	size  int64       // allocated bytes (st_blocks*512): what the disk gives back
	mtime time.Time
	dev   uint64
	uid   uint32
}

func (e fsEntry) isDir() bool { return e.mode.IsDir() }

// cacheDir is one open directory of a cache.
type cacheDir interface {
	// names calls fn with each entry's name ("." and ".." never), in
	// batches: a directory of 11k entries is never one slice.
	names(fn func(name string) error) error
	// stat is name's entry, not following a link.
	stat(name string) (fsEntry, error)
	// child opens name as a directory: never through a link, never onto
	// another file system (errCrossDevice).
	child(name string) (cacheDir, error)
	// remove deletes name: a file or link with one unlink, a directory
	// whole (made writable first: Go's module cache is read-only), never
	// crossing a file system. It returns what it freed.
	remove(name string) (freed int64, files int, err error)
	// rename moves old to new within this directory.
	rename(oldName, newName string) error
	close() error
}

var (
	// errCrossDevice is a directory on another file system than the
	// cache's root: never entered, never deleted.
	errCrossDevice = errors.New("isolation: a directory on another file system is not part of the cache")
	// errTrimUnsupported is a platform without fd-relative deletes.
	errTrimUnsupported = errors.New("isolation: caches are measured, never trimmed, on this platform (no fd-relative delete in package syscall)")
)

// treeStat is name's whole size, file count and newest mtime (its own
// included), not following links and not crossing file systems: a
// directory is entered through d.child.
func treeStat(d cacheDir, name string) (size int64, files int, newest time.Time, err error) {
	e, err := d.stat(name)
	if err != nil {
		return 0, 0, time.Time{}, err
	}
	if !e.isDir() {
		return e.size, 1, e.mtime, nil
	}
	c, err := d.child(name)
	if err != nil {
		return e.size, 0, e.mtime, err
	}
	defer c.close()
	size, newest = e.size, e.mtime
	err = c.names(func(n string) error {
		s, f, t, err := treeStat(c, n)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			if errors.Is(err, errCrossDevice) {
				return nil // never counted, never entered
			}
			return nil // a racing delete or an unreadable dir: counted as far as it read
		}
		size += s
		files += f
		if t.After(newest) {
			newest = t
		}
		return nil
	})
	return size, files, newest, err
}
