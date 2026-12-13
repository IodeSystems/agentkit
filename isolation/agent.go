package isolation

// The box agent: the first process in a box, serving the box's Scope to
// the host agent over the link (its stdio; Driver.Start). cmd/box-agent is
// a thin main over ServeBoxAgent.
//
// The invariant (dun, 2026-12-12): nothing in a box gets a link to any host
// agent. The link is a pipe pair, so there is nothing to dial; the agent's
// own fds are what a box process could still reach, through
// /proc/<agent>/fd (same uid in the box's user namespace). The agent makes
// itself non-dumpable before it serves, which hands its /proc entries to
// root and refuses ptrace: a box process can neither open the link's pipes
// nor attach to the agent. A process the agent execs is dumpable again (an
// execve resets it), so the agent still reads ITS /proc (Listeners).

import (
	"io"
	"os"
	"syscall"
)

const prSetDumpable = 4

// ServeBoxAgent serves a LocalScope on rw until the link closes, then ends
// every process the scope started. Its only caller is the box's host
// agent, which decided already: the scope is served with no Owner.
func ServeBoxAgent(rw io.ReadWriteCloser, cfg LocalConfig) error {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return os.NewSyscallError("prctl(PR_SET_DUMPABLE, 0)", e)
	}
	s := NewLocalScope(cfg)
	defer s.Close()
	p := ServeScope(rw, "box", Identity{}, ServeConfig{Scope: s, Tree: s, Record: s.Record})
	<-p.Done()
	return nil
}

// stdioLink is a process's stdin and stdout as one link.
type stdioLink struct{}

func (stdioLink) Read(b []byte) (int, error)  { return os.Stdin.Read(b) }
func (stdioLink) Write(b []byte) (int, error) { return os.Stdout.Write(b) }
func (stdioLink) Close() error {
	os.Stdout.Close()
	return os.Stdin.Close()
}

// BoxAgentMain is a box agent's main: the link is stdio, the scope's env
// and working directory the process's own (the box gave them).
func BoxAgentMain() error {
	dir, err := os.Getwd()
	if err != nil {
		dir = "/"
	}
	return ServeBoxAgent(stdioLink{}, LocalConfig{Env: os.Environ(), Dir: dir})
}
