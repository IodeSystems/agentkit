// Command box-agent is the first process in an isolation box: it serves the
// box's Scope to its host agent over stdin/stdout (isolation.Driver.Start
// runs it as `box-agent box`). It is not meant to be run by hand.
package main

import (
	"fmt"
	"os"

	"github.com/iodesystems/agentkit/isolation"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "box" {
		fmt.Fprintln(os.Stderr, "usage: box-agent box (run by an isolation host agent, inside a box)")
		os.Exit(2)
	}
	if err := isolation.BoxAgentMain(); err != nil {
		fmt.Fprintln(os.Stderr, "box-agent:", err)
		os.Exit(1)
	}
}
