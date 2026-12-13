// Command box-agent is isolation's agent binary.
//
//	box-agent box           the first process in a box: serves the box's
//	                        Scope on stdin/stdout to its host agent
//	                        (isolation.Driver.Start runs it). Not by hand.
//	box-agent serve <sock>  a long-lived host agent: a LocalHost (this
//	                        binary as its boxes' agent) on a unix socket;
//	                        identity by the peer's uid. SIGTERM or SIGINT
//	                        releases every box before it exits.
//	box-agent dns <config> [-- cmd...]
//	                        a box's filtering resolver (isolation's domain
//	                        rules): run by the bwrap and docker drivers
//	                        beside a box, never inside it. Not by hand.
//	box-agent dial <sock>   joins stdin/stdout to that socket: the far end
//	                        of `ssh host limactl shell vm -- box-agent dial`
//	box-agent probe         in a lima guest: the guest's bwrap probe, as
//	                        JSON on stdout (the lima driver's probe runs it
//	                        through limactl shell). Harmless by hand.
//	box-agent run           in a lima guest: one box's helper. Reads the
//	                        box's Spec from stdin, runs it as a bwrap box,
//	                        joins its link to stdin/stdout, and reports its
//	                        release when stdin closes (the lima driver's
//	                        Start runs it). Not by hand.
//	box-agent connect --manager host:port --manager-key <b64> --key <path>
//	                  --pool <name> [--slots N] [--declare declared.json]
//	                  [--evidence-cmd "<cmd>"] [--preempt-cmd "<cmd>"]
//	                        a fleet member: dials OUT to its manager over
//	                        securelink (the manager's key pinned) and serves
//	                        a LocalHost to it (connect.go, isolation/fleet).
//	                        SIGTERM or SIGINT releases every box.
//	                        [--upgrade-binary <path> [--release-key <b64>]...]
//	                        lets the manager upgrade it (fleet.Manager.Upgrade).
//	box-agent upgrade-check the binary's version, platform and own hash, as
//	                        one JSON line (an upgrade's self-test of a
//	                        staged binary; isolation.MaybeServeBoxAgent).
//	box-agent upgrade-watch <record>
//	                        an upgrade's watchdog. Not by hand.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

func main() {
	isolation.MaybeServeBoxAgent() // `box-agent box`: serves and exits
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "serve":
		err = serve(os.Args[2])
	case len(os.Args) >= 3 && os.Args[1] == "dns":
		isolation.DNSGuardMain(os.Args[2:]) // does not return
	case len(os.Args) == 3 && os.Args[1] == "dial":
		err = isolation.HostAgentDial(os.Args[2], 10*time.Second)
	case len(os.Args) == 2 && os.Args[1] == "probe":
		err = isolation.LimaGuestProbe(os.Stdout)
	case len(os.Args) == 2 && os.Args[1] == "run":
		err = isolation.LimaGuestRun(os.Stdin, os.Stdout)
	case len(os.Args) >= 2 && os.Args[1] == "connect":
		err = connect(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: box-agent box | serve <socket> | dial <socket> | probe | run | connect --manager host:port --manager-key <b64> --key <path> --pool <name> [--slots N] [--declare file] [--evidence-cmd cmd] [--preempt-cmd cmd] [--upgrade-binary path [--release-key b64]...] | upgrade-check")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "box-agent:", err)
		os.Exit(1)
	}
}

// serve runs a host agent until a signal, then releases its boxes.
func serve(path string) error {
	ha, err := isolation.NewHostAgent(isolation.HostAgentConfig{})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := ha.Listen(path); err != nil {
		_ = ha.Close()
		return err
	}
	// The ready point: the socket is bound, a client may dial it now.
	fmt.Fprintf(os.Stderr, "box-agent: serving %s\n", path)
	serr := ha.Serve(ctx)
	if cerr := ha.Close(); serr == nil {
		serr = cerr
	}
	return serr
}
