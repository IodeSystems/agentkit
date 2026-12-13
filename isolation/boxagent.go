package isolation

// Recognising a box agent's own invocation. Every driver starts the box's
// first process as `<agent> box`: bwrap binds the agent at agentInBox
// (/run/isolation/agent), docker at dockerAgentInBox
// (/.isolation/box-agent), and KindHost runs the host's AgentPath as is.
// A binary that embeds isolation and names ITSELF as the agent (one
// binary to ship: a host agent's AgentPath = os.Executable()) must serve
// when it is started so, before its own flag parsing or TestMain sees the
// argument. The argv is this package's private detail; these say it once.

import (
	"fmt"
	"os"
)

// boxAgentArg is the one argument after the agent's path in every
// driver's box start.
const boxAgentArg = "box"

// boxAgentArgv is the box's first process: agent, then boxAgentArg.
func boxAgentArgv(agent string) []string { return []string{agent, boxAgentArg} }

// isBoxAgentArgs reports whether args (os.Args) is a box start's argv:
// exactly the agent's path and boxAgentArg. argv[0] is not checked: under
// KindHost it is whatever path the host was configured with.
func isBoxAgentArgs(args []string) bool {
	return len(args) == 2 && args[1] == boxAgentArg
}

// IsBoxAgent reports whether this process was started as a box's agent
// by any driver (bwrap, docker, host): its argv is `<agent> box`. A binary
// whose own command line can be the single argument "box" cannot also be
// its boxes' agent.
func IsBoxAgent() bool { return isBoxAgentArgs(os.Args) }

// MaybeServeBoxAgent serves the box and exits when this process is a box
// agent (IsBoxAgent): BoxAgentMain, then exit 0, or 1 with the error on
// stderr. Otherwise it returns at once and does nothing. Call it first in
// main, or in TestMain for a test binary that is its own agent, before
// anything reads flags or writes to stdout: stdout is the box's link.
func MaybeServeBoxAgent() {
	if !IsBoxAgent() {
		return
	}
	if err := BoxAgentMain(); err != nil {
		fmt.Fprintln(os.Stderr, "box agent:", err)
		os.Exit(1)
	}
	os.Exit(0)
}
