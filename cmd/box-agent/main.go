// Command box-agent is isolation's agent binary.
//
//	box-agent box           the first process in a box: serves the box's
//	                        Scope on stdin/stdout to its host agent
//	                        (isolation.Driver.Start runs it). Not by hand.
//	box-agent serve <sock>  a long-lived host agent: a LocalHost (this
//	                        binary as its boxes' agent) on a unix socket;
//	                        identity by the peer's uid
//	box-agent dial <sock>   joins stdin/stdout to that socket: the far end
//	                        of `ssh host limactl shell vm -- box-agent dial`
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "box":
		err = isolation.BoxAgentMain()
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = isolation.HostAgentServe(os.Args[2], isolation.HostAgentConfig{})
	case len(os.Args) == 3 && os.Args[1] == "dial":
		err = isolation.HostAgentDial(os.Args[2], 10*time.Second)
	default:
		fmt.Fprintln(os.Stderr, "usage: box-agent box | serve <socket> | dial <socket>")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "box-agent:", err)
		os.Exit(1)
	}
}
