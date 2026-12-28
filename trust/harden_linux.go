package trust

import "syscall"

// prSetDumpable is <linux/prctl.h>'s PR_SET_DUMPABLE.
const prSetDumpable = 4

// hardenProcess makes the agent's process non-dumpable: another process
// of the same uid can no longer ptrace it, read /proc/PID/mem or
// /proc/PID/environ, or get a core dump of it, so the unlocked vault (its
// signing keys, its TOTP seed, every secret) is not one same-uid read
// away. Root still can. Always on: no switch, no cost a person sees.
func hardenProcess() error {
	_, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}
