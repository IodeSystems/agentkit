//go:build !linux && !darwin

package trust

import (
	"errors"
	"net"
)

// peerUID is not available here: the agent refuses every socket peer
// rather than serve one it cannot check.
func peerUID(net.Conn) (int, error) {
	return -1, errors.New("no peer credentials on this platform")
}
