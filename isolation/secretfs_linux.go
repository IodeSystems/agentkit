package isolation

import "syscall"

// tmpfsMagic is statfs's f_type for a tmpfs (linux/magic.h).
const tmpfsMagic = 0x01021994

// isTmpfs says whether dir is on a tmpfs: a file secret is written only
// where it never reaches a disk.
func isTmpfs(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return false
	}
	return int64(st.Type) == tmpfsMagic
}
