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
// # Four concerns (the isolation model, Carl 2026-12-12)
//
//	Capacity            where can it run?            Host (Capacity, Probes)
//	OS isolation        what can the code touch?     Box, picked by guarantees (guarantee.go)
//	Network isolation   who can it talk to?          rules on the Box (network.go)
//	Resource isolation  how do agents share a box?   Workspace + leases (workspace.go)
//
// Across all of them, one access surface (Scope: exec, fs with streaming
// Put/Get and Edit, tcp/udp Dial/Expose, Listeners, MCP, Events), the same
// for a box and a workspace, local or remote, authorized per link identity
// and recorded (access.go).
//
// # Not here
//
// The isolation MCP server (isolation_list, isolation_acquire,
// isolation_release: an agent managing its own boxes) is the ENGINE's,
// built on Host.List, Host.Resolve, Host.Acquire and Host.Release; its
// granting (inside the project's policy: at once; looser: ask the person)
// is the engine's too. This package never provisions or pairs a host.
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
// # Secrets
//
// A secret reaches a box as a value (ExecSpec.Secrets, SecretFiles) or by
// reference (Spec.SecretRefs, ExecSpec.SecretRefs: secret.go). A ref is
// resolved at the LocalHost that owns the box (LocalHostConfig.Secrets,
// isolation/secretstore for Env, File and 1Password backends), after an
// OpSecretUse decision per ref, recorded by ref only, so the client of a
// RemoteHost never holds a value. Values go in as env, or as 0400 files on
// the box's own tmpfs under SecretDir, which fs.* refuses and which an
// exec's files leave when it ends.
//
// Every delivered value is MASKED, on by default, in what flows back from
// the box: an exec's stdout and stderr, a job's ring and its replay, and
// the box's record ("***"; mask.go). It catches the value, its base64
// (and the base64 of `echo "$S" | base64`) and its URL-escaped forms, even
// split across writes. It does NOT catch any other encoding (hex, JSON or
// shell escaping, compression, base64 wrapped across lines), nor base64 of
// a larger blob that holds the value past its start (the alignment
// differs), nor a value a process copies into a file that is then read by
// fs.* or brought back by tree.changes. Masking is a backstop to egress
// rules, not a wall: a box that holds a value can get it out.
//
// # Dependencies
//
// Standard library only, like the rest of agentkit (CLAUDE.md invariant 0).
package isolation
