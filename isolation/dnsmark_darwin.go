package isolation

import (
	"errors"
	"syscall"
)

// markControl: the box resolver is Linux's (its boxes are); on macOS a
// dial through it fails rather than leave the socket unmarked.
func markControl(int) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("isolation: the box resolver runs on Linux only")
	}
}
