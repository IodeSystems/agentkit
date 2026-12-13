//go:build !linux

// boxrun runs a command in a bwrap box under cgroup limits, which exist
// only on Linux. Elsewhere the binary still builds (go build ./... covers
// every platform agentkit supports) and says so, rather than leaving the
// module unbuildable on macOS.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "boxrun: Linux only (bwrap boxes and cgroup v2)")
	os.Exit(2)
}
