//go:build !linux

package isolation

// A box's filter is Linux's: elsewhere (a macOS host, which compiles and
// explains its lima guest's policy but runs no box of its own that takes
// one) every primitive refuses, and the probe says so.

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"
)

var errNoSeccomp = errors.New("seccomp is Linux's")

func sysSupportHere() sysSupport {
	return sysSupport{Arch: sysArchOf(runtime.GOARCH), Why: "not Linux (" + runtime.GOOS + ")"}
}

func seccompExecMain(args []string) {
	fmt.Fprintln(os.Stderr, "isolation: syscall filter:", errNoSeccomp)
	os.Exit(ExitBootstrap)
}

func seccompCanaryMain(args []string) { os.Exit(2) }

type seccompNotif struct {
	ID    uint64
	PID   uint32
	Flags uint32
	Nr    int32
	Arch  uint32
	IP    uint64
	Args  [6]uint64
}

func sysOpenSelf() (*os.File, error)                           { return nil, errNoSeccomp }
func sysSocketpair() (int, *os.File, error)                    { return -1, nil, errNoSeccomp }
func sysSendProgram(int, []bpfInsn, bool) error                { return errNoSeccomp }
func sysRecvListener(int, time.Duration) (int, bool, error)    { return -1, true, errNoSeccomp }
func sysExecOnly(*os.File) (*os.File, error)                   { return nil, errNoSeccomp }
func sysNotifValid(int, uint64) bool                           { return false }
func sysArgv0(uint32) string                                   { return "" }
func sysPipe() (int, int, error)                               { return -1, -1, errNoSeccomp }
func sysClose(int)                                             {}
func sysWriteByte(int)                                         {}
func sysListen(int, int, func(seccompNotif) (int, bool)) error { return errNoSeccomp }
