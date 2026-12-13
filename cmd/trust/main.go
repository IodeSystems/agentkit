// Command trust is agentkit's trust: the local agent (serve, unlock, lock,
// secret, totp, decide, pending), the requester CLI (request run, status,
// wait, enroll), and trust exec, the target's side of a run grant. See
// docs/trust.md.
package main

import "os"

func main() { os.Exit(runCLI(os.Args, os.Stdin, os.Stdout, os.Stderr)) }
