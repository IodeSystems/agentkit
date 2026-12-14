//go:build linux && arm64

package isolation

import "syscall"

// fstatatNoFollow is fstatat(dirfd, name, st, AT_SYMLINK_NOFOLLOW).
func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	return syscall.Fstatat(dirfd, name, st, 0x100 /* AT_SYMLINK_NOFOLLOW */)
}
