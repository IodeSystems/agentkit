package isolation

import "syscall"

// markControl sets SO_MARK on the resolver's upstream sockets: the chain
// lets a marked packet reach the upstream's port 53 and nothing else does.
// Setting it takes CAP_NET_ADMIN over the netns, which the guard has and
// no box process does.
func markControl(mark int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return serr
	}
}
