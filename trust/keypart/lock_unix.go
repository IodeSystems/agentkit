//go:build unix

package keypart

import (
	"errors"
	"os"
	"syscall"
)

var errWouldBlock = errors.New("would block")

// lockExclusive takes f's flock, exclusive, without waiting (trust's
// filestore_unix.go): held by another open file, this process's
// included, errWouldBlock.
func lockExclusive(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return errWouldBlock
		}
		return err
	}
}
