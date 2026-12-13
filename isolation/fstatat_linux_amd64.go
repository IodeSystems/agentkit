//go:build linux && amd64

package isolation

import (
	"syscall"
	"unsafe"
)

// fstatatNoFollow is fstatat(dirfd, name, st, AT_SYMLINK_NOFOLLOW):
// newfstatat on amd64, which package syscall does not export.
func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall6(syscall.SYS_NEWFSTATAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(st)), 0x100 /* AT_SYMLINK_NOFOLLOW */, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}
