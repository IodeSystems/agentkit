package trust

import (
	"syscall"
	"testing"
)

const prGetDumpable = 3

// After Listen, a same-uid process can no longer ptrace the agent or read
// /proc/PID/mem: the kernel's dumpable flag is what both check.
func TestTheAgentProcessIsNotDumpableOnceItListens(t *testing.T) {
	newAgentWorld(t, nil)
	r, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		t.Fatal(e)
	}
	if r != 0 {
		t.Fatalf("PR_GET_DUMPABLE is %d after Listen, want 0", r)
	}
}
