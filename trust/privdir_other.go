//go:build !unix

package trust

import (
	"errors"
	"os"
)

// fileUID has no answer here: the private-directory check refuses, as
// peerUID refuses every socket peer on this platform.
func fileUID(os.FileInfo) (int, error) {
	return -1, errors.New("no file owners on this platform")
}
