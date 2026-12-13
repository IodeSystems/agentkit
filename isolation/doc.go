// Package isolation is one interface to where code runs: a Host that makes,
// lists and destroys isolations (boxes), and a Box that runs commands, reads
// and writes files, moves trees and forwards ports inside one of them.
//
// It is the shared layer under dun's dun-agent and aw4's sandbox and hostrun
// adapters (the joint design, 2026-12-12). It owns MECHANISM: how a kind of
// isolation is started, what a policy means on the wire and inside the box,
// the exec contract (argv only, an env that starts empty, separate streams,
// exit 125 for "the command never ran", a time bound with a process-group
// kill) and the protocol a host agent and a box agent speak. It does NOT own
// POLICY or PLACEMENT: which tree, which ports, which limits, which host. The
// engine (dun, the aw4 daemon) decides those and passes them in as a Spec.
//
// # Shape
//
//	engine ── Host ──(wire, any io.ReadWriteCloser)── host agent ── driver
//	              └─ Box ─────────────────────────────── box agent (inside)
//
// A Box is one isolation: for the bwrap kind, one pasta network namespace and
// one bwrap user/pid/mount namespace, with a box agent as its first process.
// Every Exec is a child of that agent, so a box starts once (~0.1 s) and its
// commands start as fast as a fork. A caller that wants today's aw4 shape
// (a fresh namespace per command) creates one box per command.
//
// Every kind presents the same Linux interface inside the box; only how the
// box agent gets started differs (Driver). A kind that cannot run here fails
// closed: Create returns *UnavailableError and nothing runs. Nothing falls
// back to the host silently; KindHost exists only as an explicit off-switch.
//
// # Transport
//
// The protocol (wire.go) is newline-framed JSON-RPC 2.0 with a version
// handshake, over any io.ReadWriteCloser. Byte streams (exec stdio, tar in and
// out, a forwarded port's connection, an MCP server's stdio) are multiplexed
// on the same link as numbered streams with credit-based flow control.
// Locating and authenticating the far end (a unix socket, ssh, dun's relay)
// is the implementor's job: this package never dials.
//
// # Dependencies
//
// Standard library only, like the rest of agentkit (CLAUDE.md invariant 0).
package isolation
