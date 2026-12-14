package isolation

import (
	"io"
	"syscall"
	"time"
)

// The exec contract, the same for every kind and over the wire:
//
//   - argv only: no shell string. A caller that wants a shell says bash -c.
//   - the environment starts EMPTY: the box's Spec.Env, then ExecSpec.Env,
//     then ExecSpec.Secrets. Nothing of the agent's own environment.
//   - stdout and stderr stream separately, in order within each.
//   - an exit code, and ExitBootstrap (125) with Bootstrap set when the
//     command never ran (no such binary, no such cwd, the box not ready):
//     an environment gap, which an engine must not read as the command
//     failing (aw4 maps it to ErrCommandNotFound / ErrCouldNotRun, hostrun's
//     "unit not ready" is the same code).
//   - every exec is its own session and process group (setsid). When the
//     command exits, or its time bound ends, or its ctx is done, the whole
//     group is killed: nothing a foreground exec started outlives it
//     (Background is the explicit exception, and KeepBackground hands
//     what is left to the box as stray jobs instead: stray.go).
//   - KillGrace 0 is SIGKILL at once (aw4's behaviour); above 0, SIGTERM to
//     the group, then SIGKILL after the grace.
//   - OutputGrace bounds how long Wait waits for stdout/stderr to close after
//     the group is killed (os/exec's WaitDelay): a child that escaped the
//     group and holds a pipe once blocked an aw4 call for 47 minutes.

// ExitBootstrap is the exit code of an exec that never ran.
const ExitBootstrap = 125

// Default bounds for an ExecSpec that leaves them zero.
const (
	DefaultOutputGrace = 2 * time.Second
)

// ExecSpec is one command in a box.
type ExecSpec struct {
	Argv []string `json:"argv"`
	// Dir is the working directory; empty is the box's Tree, else /.
	Dir string `json:"dir,omitempty"`
	// Env is KEY=VALUE pairs on top of the box's Spec.Env; an entry with no
	// "=" is an error, as in Spec.Env.
	Env []string `json:"env,omitempty"`
	// Secrets are KEY=VALUE pairs for this exec only. They are never stored
	// on the box, never logged by the agent, never in a JobInfo, and their
	// values are masked in its output (mask.go).
	Secrets []string `json:"secrets,omitempty"`
	// SecretRefs are secrets for this exec only, by reference (secret.go):
	// authorized (OpSecretUse) and resolved at the host agent, which sends
	// them on as Secrets and SecretFiles, so the caller never holds a
	// value. A box agent with no host in front refuses them.
	SecretRefs []SecretRef `json:"secret_refs,omitempty"`
	// SecretFiles are file secrets for this exec only, box path → value:
	// what a host that resolved a File ref sends on, or a caller that holds
	// the value sets. Each path is a name directly under SecretDir, written
	// 0400 on the box's tmpfs (never over a file that is there), removed
	// when the exec ends, and masked like Secrets.
	SecretFiles map[string]string `json:"secret_files,omitempty"`
	// NoMask turns off the masking of THIS exec's own secrets (Secrets,
	// SecretRefs, SecretFiles) in its output streams: the values it alone
	// brought. Every other value delivered in the box (the box's, a
	// grant's, a resource's, another exec's) stays masked: they are not
	// the caller's to unmask. The record and Jobs are masked either way.
	NoMask bool `json:"no_mask,omitempty"`

	// Stdin, when set, is copied to the command's stdin, then closed. Nil is
	// /dev/null.
	Stdin io.Reader `json:"-"`
	// Stdout and Stderr receive the streams; nil discards. They may be the
	// same writer: as os/exec promises, when Stdout == Stderr (interface
	// equality) at most one goroutine calls Write at a time, and neither
	// stream is copied through the writer's ReadFrom (a bytes.Buffer's
	// held the buffer across a blocking read and cut the other stream's
	// output: streams.go). Distinct writers are written concurrently, each
	// in order. On Command (no box agent) these are ignored: Cmd.Stdout
	// and Cmd.Stderr are os/exec's, with that same promise.
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`

	// Timeout bounds the run; 0 is none (the ctx still bounds it).
	Timeout time.Duration `json:"timeout,omitempty"`
	// KillGrace: see the contract above. 0 is SIGKILL at once.
	KillGrace time.Duration `json:"kill_grace,omitempty"`
	// OutputGrace: 0 is DefaultOutputGrace; negative waits forever.
	OutputGrace time.Duration `json:"output_grace,omitempty"`

	// Pty runs the command on a pseudo-terminal: stdout carries the
	// terminal's output, Stderr is unused, Process.Resize works.
	Pty *PtySize `json:"pty,omitempty"`
	// Background makes a job: Exec returns at once, the command survives
	// ctx and the caller's link, its output is kept in a bounded ring for
	// Box.Job to replay, and Host.Release (or the job's own Timeout) ends
	// it. Name is how Jobs lists it. With Pty too, it is a terminal that
	// outlives a desk reload: the ring replays the screen's output.
	Background bool   `json:"background,omitempty"`
	Name       string `json:"name,omitempty"`
	// Main makes a background job the box's main job: a long-lived
	// interactive agent (Claude Code, Codex) that runs INSIDE the box with
	// its own tools, over a pty or stdio, its home in a leased path. Its
	// isolation is fixed for its life. When it exits, a "job.main-exit"
	// event fires and, for a box whose tree is the engine's own (nothing to
	// bring back), the host agent releases the box; otherwise the engine
	// releases it (bringing the changes back). At most one per box.
	Main bool `json:"main,omitempty"`
	// KeepBackground lets what a foreground exec started outlive it (a
	// `server &` an agent starts, then tests): at the exit nothing is
	// killed, Wait returns at once (no OutputGrace on the pipes the
	// leftovers hold), and each leftover process group becomes a job of
	// the box's, Kind "stray", whose output keeps being read into its
	// ring. Its members are signalled one pid at a time, never by group,
	// and the box's release ends them (stray.go has the rules). The cut
	// between Stdout/Stderr and that ring is the exit: every byte the exec
	// wrote before it is in Stdout/Stderr when Wait returns, none in the
	// ring (what the pipes hold once the exit is reaped is read into
	// Stdout/Stderr before the switch, pipehandover.go; a stray's bytes
	// from that moment may land there too, a pipe does not say who wrote,
	// and a tail that may begin a masked secret is the ring's). False is
	// the group kill above. ErrNotImplemented where the process table
	// gives no start times, and with Pty (the terminal's hangup at the
	// session leader's exit would end them anyway).
	KeepBackground bool `json:"keep_background,omitempty"`
	// Syscalls are layers on the box's system-call filter for this exec
	// only (seccomp.go): anyone who may exec may TIGHTEN (each entry
	// checked by the box agent, which knows the box's policy; one that
	// loosens is refused, ErrDenied). On a box with no filter they apply
	// over "open", enforced. Loosening a live box's filter is its owner's
	// (Host.UpdateSyscalls, OpSyscallsLoosen).
	Syscalls []SyscallLayer `json:"syscalls,omitempty"`
	// Profile is this exec's own profile layers (Source exec) on its
	// box's profile: TIGHTENING only (a loosening entry is refused with
	// ErrDenied), and only of what an exec has: syscalls (joined to
	// Syscalls) and secrets (this exec's env or file secrets refused).
	// Refused on a box with no profile.
	Profile []ProfileLayer `json:"profile,omitempty"`
	// sysQuiet: the box's own canary (seccompagent.go): its denials are
	// its Wait's, never the record's.
	sysQuiet bool
	// sysSelf: Argv[0] names the box agent's own binary, which is run from
	// the descriptor the agent opened at its start (seccompagent.go), never
	// looked up by path: the canary. Only through a filter.
	sysSelf bool
}

// PtySize is a terminal's size.
type PtySize struct {
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
}

// Process is one running exec.
type Process interface {
	ID() string
	// Wait blocks until the command has exited and its streams are drained
	// (or OutputGrace ran out), and returns its status. Errors are the
	// link's, not the command's: a command that failed is a nonzero Code.
	Wait() (ExitStatus, error)
	Signal(sig syscall.Signal) error
	// Resize is for a Pty exec; ErrNotImplemented otherwise.
	Resize(size PtySize) error
	// Stdin is the command's input for a handle that did not pass
	// ExecSpec.Stdin: a reattached pty job's keyboard. Nil when there is
	// none (a foreground exec given a Stdin reader, or no input at all).
	Stdin() io.WriteCloser
	// Background promotes a running foreground exec to a job named name
	// without restarting it: the group kill at exit stops applying and the
	// ring starts (dun's exec_promote, an exec past its budget).
	Background(name string) error
	// Detach stops streaming to this handle without stopping a background
	// job. For a foreground exec it is Signal(SIGKILL).
	Detach() error
}

// ExitStatus is how an exec ended.
type ExitStatus struct {
	Code int `json:"code"`
	// Signal names the signal that killed it, "" when it exited.
	Signal string `json:"signal,omitempty"`
	// Bootstrap is set with Code == ExitBootstrap when the command never ran;
	// Reason says why. A command that itself exits 125 has Bootstrap false.
	Bootstrap bool   `json:"bootstrap,omitempty"`
	Reason    string `json:"reason,omitempty"`
	// Unknown: nobody this agent could ask reaped the process, so Code
	// (-1) and Signal say nothing. A stray job (stray.go) whose leader the
	// agent did not reap itself ends so.
	Unknown bool `json:"unknown,omitempty"`
	// TimedOut is set when Timeout (not ctx) ended it.
	TimedOut bool  `json:"timed_out,omitempty"`
	Usage    Usage `json:"usage"`
	// Provided is what the run was isolated by (BoxInfo.Provided).
	Provided Provided `json:"provided"`
	// Syscalls is what the box's filter denied this exec (enforce) or
	// would have (observe), deduplicated per call and argv[0], each also a
	// sys.denied or sys.would-deny event recorded before Wait returned.
	// nil without a filter, or with nothing denied.
	Syscalls []SyscallEvent `json:"syscalls,omitempty"`
}

// JobInfo is one background job.
type JobInfo struct {
	ID      string    `json:"id"`
	Name    string    `json:"name,omitempty"`
	Argv    []string  `json:"argv"`
	Started time.Time `json:"started"`
	Pty     bool      `json:"pty,omitempty"`
	// RingStart and RingEnd are byte offsets into the job's output (stdout
	// and stderr interleaved as written): RingEnd is all it ever wrote, and
	// RingStart the oldest byte still kept.
	RingStart int64 `json:"ring_start"`
	RingEnd   int64 `json:"ring_end"`
	// LastOutput is when it last wrote (zero: never), for a caller that
	// flags a silent job.
	LastOutput time.Time `json:"last_output,omitzero"`
	// Exit is nil while it runs.
	Exit *ExitStatus `json:"exit,omitempty"`
	// Kind is "" for a job an exec made (Background, Main, a promotion) and
	// "stray" for one adopted from a KeepBackground exec's leftovers
	// (stray.go): From is that exec's id, PIDs its members still running,
	// and Argv its group leader's (or, the leader gone, its oldest member's)
	// as the process table shows it.
	Kind string `json:"kind,omitempty"`
	From string `json:"from,omitempty"`
	PIDs []int  `json:"pids,omitempty"`
}
