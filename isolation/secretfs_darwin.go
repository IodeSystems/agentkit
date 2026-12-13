package isolation

import "syscall"

// isTmpfs says whether dir is on a tmpfs (macOS names it in
// f_fstypename; a stock Mac has none, so a file secret is refused there:
// boxes are Linux).
func isTmpfs(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return false
	}
	var name []byte
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	return string(name) == "tmpfs"
}
