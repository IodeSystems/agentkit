//go:build darwin

package isolation

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// pathDir is a directory measured by path (Lstat: a link is never
// followed). It never deletes: remove and rename are errTrimUnsupported
// (cachefs.go says why).
type pathDir struct {
	path string
	dev  uint64
}

func openCacheRoot(path string) (cacheDir, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	var dev uint64
	if st != nil {
		dev = uint64(st.Dev)
	}
	return &pathDir{path: path, dev: dev}, nil
}

func (d *pathDir) names(fn func(string) error) error {
	f, err := os.Open(d.path)
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		ns, err := f.Readdirnames(1024)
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

func (d *pathDir) stat(name string) (fsEntry, error) {
	fi, err := os.Lstat(filepath.Join(d.path, name))
	if err != nil {
		return fsEntry{}, err
	}
	e := fsEntry{mode: fi.Mode().Type(), size: fi.Size(), mtime: fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		e.size, e.dev, e.uid = st.Blocks*512, uint64(st.Dev), st.Uid
		e.mtime = time.Unix(st.Mtimespec.Sec, st.Mtimespec.Nsec)
	}
	return e, nil
}

func (d *pathDir) child(name string) (cacheDir, error) {
	e, err := d.stat(name)
	if err != nil {
		return nil, err
	}
	if !e.isDir() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
	}
	if e.dev != d.dev {
		return nil, errCrossDevice
	}
	return &pathDir{path: filepath.Join(d.path, name), dev: d.dev}, nil
}

func (d *pathDir) remove(string) (int64, int, error) { return 0, 0, errTrimUnsupported }
func (d *pathDir) rename(string, string) error       { return errTrimUnsupported }
func (d *pathDir) close() error                      { return nil }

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

// trimSupported: false here: measured, never trimmed (cachefs.go).
const trimSupported = false
