//go:build !unix

package keypart

import (
	"errors"
	"os"
)

var errWouldBlock = errors.New("would block")

// lockExclusive: FileStore needs flock, which this platform lacks; an
// unlocked file would let two processes overwrite each other's wraps.
func lockExclusive(*os.File) error {
	return errors.New("keypart: FileStore needs flock (unix only)")
}
