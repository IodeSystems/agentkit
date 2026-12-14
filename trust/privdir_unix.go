//go:build unix

package trust

import (
	"errors"
	"os"
	"syscall"
)

func fileUID(fi os.FileInfo) (int, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, errors.New("no owner in the file info")
	}
	return int(st.Uid), nil
}
