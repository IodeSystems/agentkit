//go:build !unix

package trust

import (
	"errors"
	"os"
)

var errWouldBlock = errors.New("would block")

// lockExclusive: FileStore and FileRotation need flock, which this
// platform lacks; an unlocked file would let two processes overwrite
// each other's decisions, so they refuse to open instead.
func lockExclusive(*os.File) error {
	return errors.New("trust: FileStore and FileRotation need flock (unix only)")
}
