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
	"syscall"
	"time"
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

// dnsAgentArg is the agent's other mode a driver starts: the box's
// filtering resolver (dnsguard.go), `<agent> dns <config> [-- cmd...]`,
// started from the same AgentPath when a Spec has domain rules.
const dnsAgentArg = "dns"

// isDNSAgentArgs reports whether args is the resolver's start.
func isDNSAgentArgs(args []string) bool {
	return len(args) >= 3 && args[1] == dnsAgentArg
}

// maybeSeccompMode runs the agent's two filter modes when args are one:
// the trampoline that installs an exec's filter (`<agent> seccomp-exec
// <bin> -- <argv...>`, which execs the command) and the guarantee's canary
// (`<agent> seccomp-canary <nr> <arg0>`, or `... filters` for its filter
// count). Neither returns.
func maybeSeccompMode(args []string) {
	if len(args) >= 2 && args[1] == sysExecArg {
		seccompExecMain(args[2:])
	}
	if (len(args) == 4 || len(args) == 3) && args[1] == sysCanaryArg {
		seccompCanaryMain(args[2:])
	}
}

// IsBoxAgent reports whether this process was started by a driver as one
// of the agent's modes: a box's agent (`<agent> box`, any driver) or its
// filtering resolver (`<agent> dns <config> ...`, domain rules). A binary
// whose own command line can be the single argument "box", or "dns"
// followed by arguments, cannot also be its boxes' agent.
func IsBoxAgent() bool { return isBoxAgentArgs(os.Args) || isDNSAgentArgs(os.Args) }

// MaybeServeBoxAgent serves and exits when this process is one of the
// agent's modes (IsBoxAgent): the resolver (DNSGuardMain, which exits with
// its own status), or the box (BoxAgentMain, then exit 0, or 1 with the
// error on stderr). Without the dns mode, an embedding binary's boxes would
// refuse domain rules: their resolver could never start. Otherwise it returns at once and does nothing. Call it first in
// main, or in TestMain for a test binary that is its own agent, before
// anything reads flags or writes to stdout: stdout is the box's link.
//
// It answers the two upgrade modes too (upgrade.go): `<bin> upgrade-check`
// (version, platform, its own hash; exit 0) and `<bin> upgrade-watch
// <record>` (an upgrade's watchdog), so a binary that embeds a fleet
// member is upgradable with no code of its own.
func MaybeServeBoxAgent() {
	maybeSeccompMode(os.Args)
	if len(os.Args) == 2 && os.Args[1] == upgradeCheckArg {
		if err := serveUpgradeCheck(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "upgrade-check:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 3 && os.Args[1] == upgradeWatchArg {
		if err := serveUpgradeWatch(os.Args[2], time.Now, func(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if isDNSAgentArgs(os.Args) {
		// It exits with its own status (125 on a setup failure: the box
		// never starts unfenced).
		DNSGuardMain(os.Args[2:])
		os.Exit(125)
	}
	if !isBoxAgentArgs(os.Args) {
		return
	}
	if err := BoxAgentMain(); err != nil {
		fmt.Fprintln(os.Stderr, "box agent:", err)
		os.Exit(1)
	}
	os.Exit(0)
}
