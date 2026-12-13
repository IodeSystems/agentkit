//go:build linux && !amd64 && !arm64

package isolation

import "syscall"

// fstatatNoFollow is name's lstat relative to dirfd: an O_PATH|O_NOFOLLOW
// open (it opens a link itself, never its target) and fstat, where package
// syscall has no fstatat for the arch. Two calls more per entry, the same
// answer.
func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	const oPath = 0x200000 // O_PATH
	fd, err := syscall.Openat(dirfd, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Fstat(fd, st)
}
