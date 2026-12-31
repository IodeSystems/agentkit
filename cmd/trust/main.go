// Command trust is agentkit's trust: the local agent (serve, unlock, lock,
// secret, totp, decide, pending), the requester CLI (request run, status,
// wait, enroll), and trust exec, the target's side of a run grant. See
// docs/trust.md.
package main

import (
	"os"
	"runtime"

	"github.com/iodesystems/agentkit/trust"
)

// version is what this binary says it is to trust (trust.ExecInfo): the
// source's trust.ExecVersion, which a build that does set flags may
// override with -ldflags "-X main.version=...". Not debug.ReadBuildInfo:
// embedders build from git archive, which has no VCS info to read.
var version = trust.ExecVersion

// execInfo is this binary's word about itself, on every run.claim and
// host.enroll it sends.
func execInfo() trust.ExecInfo { return trust.ExecInfo{Version: version, Arch: runtime.GOARCH} }

func main() { os.Exit(runCLI(os.Args, os.Stdin, os.Stdout, os.Stderr)) }
