package isolation

// The graded presets (Carl, 2026-12-13: "open, loose, balanced, secure,
// paranoid: each profile can be shown what it does, and be overlaid with
// overrides or additions"). Each is the one before it plus its own
// entries, so open ⊂ loose ⊂ balanced ⊂ secure ⊂ paranoid in what they
// deny (TestSyscallPresetsAreGraded). Every entry carries its reason as
// DATA: Explain prints it, so a person or a model reading why a call is
// denied reads the same sentence this file was reviewed with.
//
// Binding consumer rules (corrallm's GPU and bench boxes; dun):
//   - NUMA (mbind, set_mempolicy, get_mempolicy, move_pages,
//     migrate_pages) is allowed in every preset: docker gates them on
//     CAP_SYS_NICE, a box has no capabilities, and CUDA, libnuma and
//     PyTorch call them.
//   - perf_event_open is denied from balanced on, and a Spec with
//     GPUProfiling gets a layer allowing it (nsys, ncu): allowed with the
//     profiling bind, never a refused combination (seccomphost.go).
//   - A call with a fallback is ENOSYS, never EPERM: clone3 (glibc and Go
//     fall back to clone, which a rule can read), io_uring (libuv,
//     liburing and Go's runtime poller fall back to epoll or threads).
//   - ptrace, process_vm_readv/writev (dlv, gdb, strace, go test helpers),
//     seccomp and prctl (Chrome installs its own filters), and user
//     namespaces (Chrome's sandbox, rootless tools inside tests) stay
//     allowed through balanced; secure is the first to refuse new user
//     namespaces.

import (
	"fmt"
	"sync"
)

// The preset names.
const (
	SysPresetOpen     = "open"
	SysPresetLoose    = "loose"
	SysPresetBalanced = "balanced"
	SysPresetSecure   = "secure"
	SysPresetParanoid = "paranoid"
)

// SyscallPresets is the presets, weakest first.
var SyscallPresets = []string{SysPresetOpen, SysPresetLoose, SysPresetBalanced, SysPresetSecure, SysPresetParanoid}

// cloneNewUser is CLONE_NEWUSER, the same bit in clone's flags, unshare's
// flags and setns's nstype.
const cloneNewUser = 0x10000000

type sysPresetEntry struct {
	Names  []string
	Action SyscallAction
	Errno  int
	Reason string
}

type sysPreset struct {
	Name    string
	Base    string // the preset this one adds to ("" for open)
	Summary string
	// Default, when set, replaces the base's default for every call no
	// preset names (paranoid's allowlist).
	Default       SyscallAction
	DefaultReason string
	Entries       []sysPresetEntry
	Rules         []SyscallRule
}

var sysPresets = map[string]sysPreset{
	SysPresetOpen: {
		Name: SysPresetOpen,
		Summary: "every native system call is allowed; only a non-native ABI is refused (x32, and int 0x80's i386 table on x86_64). " +
			"The baseline for an observe run, and a guarantee of nothing beyond the arch check",
		Default:       SysAllow,
		DefaultReason: "open allows every native call",
	},
	SysPresetLoose: {
		Name: SysPresetLoose, Base: SysPresetOpen,
		Summary: "denies only host administration and kernel-attack surface no build, test or GPU workload ever needs",
		Entries: []sysPresetEntry{
			{Names: []string{"kexec_load", "kexec_file_load"}, Action: SysDeny, Reason: "replaces the running kernel"},
			{Names: []string{"init_module", "finit_module", "delete_module", "create_module", "query_module", "get_kernel_syms"}, Action: SysDeny,
				Reason: "loads or unloads kernel code"},
			{Names: []string{"reboot"}, Action: SysDeny, Reason: "reboots or halts the machine"},
			{Names: []string{"swapon", "swapoff"}, Action: SysDeny, Reason: "changes the host's swap"},
			{Names: []string{"acct"}, Action: SysDeny, Reason: "process accounting is host-wide"},
			{Names: []string{"iopl", "ioperm"}, Action: SysDeny, Reason: "raw I/O port access (x86 only)"},
			{Names: []string{"settimeofday", "clock_settime"}, Action: SysDeny,
				Reason: "sets the host's clock (adjtimex and clock_adjtime also read it, through a struct the filter cannot see: secure denies those)"},
			{Names: []string{"quotactl", "quotactl_fd"}, Action: SysDeny, Reason: "filesystem quotas are the host's"},
			{Names: []string{"lookup_dcookie"}, Action: SysDeny, Reason: "a kernel profiler's cookie lookup (removed in Linux 6.x); vm86 is i386-only, refused by the arch check"},
			{Names: []string{"mount", "umount2", "pivot_root", "move_mount", "open_tree", "open_tree_attr", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr"},
				Action: SysDeny, Reason: "mounts are the box driver's: inside a user namespace a process could mount over its own view of the box"},
		},
	},
	SysPresetBalanced: {
		Name: SysPresetBalanced, Base: SysPresetLoose,
		Summary: "the docker-like default: loose, plus the kernel interfaces that are recurring escape and exploit surface",
		Entries: []sysPresetEntry{
			{Names: []string{"bpf"}, Action: SysDeny, Reason: "loads programs into the kernel; unprivileged eBPF is a recurring CVE source"},
			{Names: []string{"keyctl", "add_key", "request_key"}, Action: SysDeny, Reason: "the kernel keyring is not namespaced per box"},
			{Names: []string{"perf_event_open"}, Action: SysDeny,
				Reason: "performance counters observe other processes and leak kernel addresses; allowed with Spec.GPUProfiling (nsys, ncu)"},
			{Names: []string{"userfaultfd"}, Action: SysDeny, Reason: "stretches kernel race windows for exploits; no build or test needs it"},
			{Names: []string{"name_to_handle_at", "open_by_handle_at"}, Action: SysDeny,
				Reason: "open_by_handle_at opens a file by handle around path checks (the 'shocker' container escape)"},
			{Names: []string{"io_uring_setup", "io_uring_enter", "io_uring_register"}, Action: SysENOSYS,
				Reason: "a large, often-exploited kernel surface; ENOSYS so libuv, liburing and Go fall back to epoll or threads"},
			{Names: []string{"syslog"}, Action: SysDeny, Reason: "reads the kernel log, kernel addresses included"},
			{Names: []string{"fanotify_init"}, Action: SysDeny, Reason: "watches whole mounts; a host-wide filesystem monitor"},
			{Names: []string{"uselib", "ustat", "sysfs", "_sysctl", "nfsservctl"}, Action: SysENOSYS,
				Reason: "obsolete; ENOSYS is what a kernel without them answers"},
		},
	},
	SysPresetSecure: {
		Name: SysPresetSecure, Base: SysPresetBalanced,
		Summary: "balanced, plus no new user namespaces and the further kernel surface with no build, test or GPU use",
		Entries: []sysPresetEntry{
			{Names: []string{"clone3"}, Action: SysENOSYS,
				Reason: "its flags sit in a struct behind a pointer the filter cannot read; ENOSYS sends glibc and Go back to clone, whose flags the rule reads"},
			{Names: []string{"setns"}, Action: SysDeny,
				Reason: "joins an existing namespace; nstype 0 means any kind, a user namespace included, so CLONE_NEWUSER alone cannot be matched"},
			{Names: []string{"adjtimex", "clock_adjtime"}, Action: SysDeny,
				Reason: "can set the host clock; the struct saying whether it sets is behind a pointer, and reading it (ntp_gettime) is monitoring work, not a build's"},
			{Names: []string{"modify_ldt"}, Action: SysENOSYS, Reason: "16-bit segments for wine and dosemu; old exploit surface, and ENOSYS is a kernel built without it"},
			{Names: []string{"sethostname", "setdomainname"}, Action: SysDeny, Reason: "the box's names are its driver's"},
			{Names: []string{"vhangup"}, Action: SysDeny, Reason: "hangs up the controlling terminal: a console's, not a build's"},
		},
		Rules: []SyscallRule{
			{Name: "clone", Arg: 0, MaskSet: cloneNewUser, Flag: "CLONE_NEWUSER", Action: SysDeny,
				Reason: "a new user namespace hands its process every capability inside it: the door to namespaced kernel code (nftables, overlayfs CVEs)"},
			{Name: "unshare", Arg: 0, MaskSet: cloneNewUser, Flag: "CLONE_NEWUSER", Action: SysDeny,
				Reason: "a new user namespace hands its process every capability inside it: the door to namespaced kernel code (nftables, overlayfs CVEs)"},
		},
	},
	SysPresetParanoid: {
		Name: SysPresetParanoid, Base: SysPresetSecure,
		Summary: "an allowlist for typical toolchains (Go, gcc/nvcc, Python/uv, git, Node) plus NUMA and what CUDA needs; " +
			"everything else is ENOSYS. Expect per-workload layers: that is the point",
		Default: SysENOSYS,
		DefaultReason: "not on paranoid's allowlist; ENOSYS (not EPERM) because an unlisted call is most often a newer one with a fallback " +
			"(statx, openat2, faccessat2, epoll_pwait2 all fall back)",
		Entries: []sysPresetEntry{
			{Action: SysAllow, Reason: "file I/O every toolchain does", Names: []string{
				"read", "write", "readv", "writev", "pread64", "pwrite64", "preadv", "pwritev", "preadv2", "pwritev2",
				"open", "openat", "openat2", "creat", "close", "close_range", "lseek", "stat", "fstat", "lstat", "newfstatat", "statx",
				"statfs", "fstatfs", "access", "faccessat", "faccessat2", "readlink", "readlinkat", "getdents", "getdents64",
				"mkdir", "mkdirat", "rmdir", "unlink", "unlinkat", "rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat",
				"chmod", "fchmod", "fchmodat", "fchmodat2", "chown", "fchown", "lchown", "fchownat", "umask", "truncate", "ftruncate",
				"fallocate", "fsync", "fdatasync", "sync", "syncfs", "sync_file_range", "fadvise64", "readahead",
				"utime", "utimes", "utimensat", "futimesat", "flock", "fcntl", "dup", "dup2", "dup3", "pipe", "pipe2",
				"sendfile", "splice", "tee", "copy_file_range", "mknod", "mknodat", "chdir", "fchdir", "getcwd", "memfd_create",
				"getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr",
				"setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr",
				"inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
			}},
			{Action: SysAllow, Reason: "ioctl: terminals, and the GPU driver's interface on the nodes the box was bound (which nodes is the bind's, never the filter's)",
				Names: []string{"ioctl"}},
			{Action: SysAllow, Reason: "waiting and event loops (Go's netpoller, libuv, asyncio)", Names: []string{
				"poll", "ppoll", "select", "pselect6", "epoll_create", "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait", "epoll_pwait2",
				"eventfd", "eventfd2", "timerfd_create", "timerfd_settime", "timerfd_gettime", "signalfd", "signalfd4",
			}},
			{Action: SysAllow, Reason: "memory management (runtimes, allocators, the CUDA driver)", Names: []string{
				"mmap", "munmap", "mprotect", "mremap", "madvise", "brk", "msync", "mincore", "mlock", "munlock", "mlock2",
				"mlockall", "munlockall", "membarrier", "pkey_mprotect", "pkey_alloc", "pkey_free", "mseal",
			}},
			{Action: SysAllow, Reason: "NUMA: CUDA, libnuma and PyTorch place memory (allowed in every preset)", Names: []string{
				"mbind", "set_mempolicy", "get_mempolicy", "move_pages", "migrate_pages", "set_mempolicy_home_node",
			}},
			{Action: SysAllow, Reason: "processes and threads (clone keeps secure's CLONE_NEWUSER rule; clone3 stays ENOSYS)", Names: []string{
				"clone", "fork", "vfork", "execve", "execveat", "exit", "exit_group", "wait4", "waitid", "kill", "tkill", "tgkill",
				"getpid", "getppid", "gettid", "getpgid", "setpgid", "getpgrp", "getsid", "setsid", "prctl", "arch_prctl",
				"set_tid_address", "set_robust_list", "get_robust_list", "rseq", "futex", "futex_waitv", "futex_wake", "futex_wait", "futex_requeue",
				"sched_yield", "sched_getaffinity", "sched_setaffinity", "sched_getparam", "sched_setparam", "sched_getscheduler",
				"sched_setscheduler", "sched_get_priority_max", "sched_get_priority_min", "sched_rr_get_interval", "sched_getattr", "sched_setattr",
				"getpriority", "setpriority", "getrlimit", "setrlimit", "prlimit64", "getrusage", "times", "sysinfo", "uname",
				"personality", "unshare", "pidfd_open", "pidfd_send_signal", "seccomp", "capget",
				"uretprobe", "uprobe",
			}},
			{Action: SysAllow, Reason: "who the process is (no set*id: a build never changes user)", Names: []string{
				"getuid", "geteuid", "getgid", "getegid", "getresuid", "getresgid", "getgroups",
			}},
			{Action: SysAllow, Reason: "signals", Names: []string{
				"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo",
				"rt_tgsigqueueinfo", "rt_sigsuspend", "sigaltstack", "pause", "alarm", "getitimer", "setitimer", "restart_syscall",
			}},
			{Action: SysAllow, Reason: "clocks and timers (reading only)", Names: []string{
				"clock_gettime", "clock_getres", "clock_nanosleep", "nanosleep", "gettimeofday", "time",
				"timer_create", "timer_settime", "timer_gettime", "timer_getoverrun", "timer_delete",
			}},
			{Action: SysAllow, Reason: "sockets (module downloads, git over https, NCCL, test servers)", Names: []string{
				"socket", "socketpair", "connect", "accept", "accept4", "bind", "listen", "getsockname", "getpeername",
				"sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg", "shutdown", "setsockopt", "getsockopt",
			}},
			{Action: SysAllow, Reason: "System V shared memory and semaphores (PyTorch DataLoader, NCCL, postgres in tests)", Names: []string{
				"shmget", "shmat", "shmdt", "shmctl", "semget", "semop", "semtimedop", "semctl",
			}},
			{Action: SysAllow, Reason: "randomness and the CPU a thread is on", Names: []string{"getrandom", "getcpu", "ioprio_get"}},
		},
	},
}

var (
	presetMu    sync.Mutex
	presetCache = map[string]*sysResolved{}
)

// presetResolved is name's preset resolved (cached; callers clone).
func presetResolved(name string) (*sysResolved, error) {
	presetMu.Lock()
	defer presetMu.Unlock()
	return presetResolvedLocked(name)
}

func presetResolvedLocked(name string) (*sysResolved, error) {
	if r, ok := presetCache[name]; ok {
		return r, nil
	}
	ps, ok := sysPresets[name]
	if !ok {
		return nil, fmt.Errorf("isolation: %q is not a syscall preset (%v)", name, SyscallPresets)
	}
	var r *sysResolved
	if ps.Base == "" {
		r = &sysResolved{names: map[string]*sysByName{}}
	} else {
		b, err := presetResolvedLocked(ps.Base)
		if err != nil {
			return nil, err
		}
		r = b.clone()
	}
	label := "preset " + ps.Name
	if ps.Default != "" {
		r.def = verdictOf(ps.Default, 0)
		r.defO = sysOrigin{Layer: "default of " + label, Kind: "default", Reason: ps.DefaultReason}
		for _, b := range r.names {
			if !b.explicit {
				b.base, b.o = r.def, r.defO
			}
		}
	}
	for _, e := range ps.Entries {
		for _, n := range e.Names {
			if !knownSyscall(n) {
				panic(fmt.Sprintf("isolation: preset %s names %q, not a call on any arch", ps.Name, n))
			}
			b := r.entry(n)
			if b.explicit {
				panic(fmt.Sprintf("isolation: preset %s names %s, which %s already decides", ps.Name, n, b.o.Layer))
			}
			b.base, b.o, b.explicit = verdictOf(e.Action, e.Errno), sysOrigin{Layer: label, Kind: "preset", Reason: e.Reason}, true
		}
	}
	for _, ru := range ps.Rules {
		if err := checkRule("preset "+ps.Name, ru); err != nil {
			panic(err)
		}
		v := verdictOf(ru.Action, ru.Errno)
		ru.Errno = v.Errno
		b := r.entry(ru.Name)
		b.rules = append(b.rules, sysRuleR{SyscallRule: ru, o: sysOrigin{Layer: label, Kind: "preset", Reason: ru.Reason}})
	}
	r.policy = SyscallPolicy{Preset: name}
	if err := r.checkMerged(); err != nil {
		panic(err)
	}
	presetCache[name] = r
	return r, nil
}
