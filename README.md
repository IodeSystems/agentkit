# agentkit

A **batteries-included** Go client for OpenAI-compatible endpoints.

Most "LLM clients" hand you a `chat()` call and stop. agentkit owns the
**tablestakes** every real agent client re-implements anyway — so you don't
have to wrap them yourself:

- the tool-call **loop** — chat → tool_calls → execute → feed back → repeat
- context **compaction + LOD truncation** to fit the window (the Shaper)
- message / notification **injection** into an in-flight conversation
- queued-message **batching** — N arrivals coalesce into one turn
- **lifting** — async tool results (a slow tool parks the turn, resumes later)
- schema **validation** with a fix loop, and server-side **constrained decoding**
- notification **lifecycle** — supersede, clear, and pre-turn revalidation
- turn **lifecycle** — `OnTurnStart` / `OnTurnEnd` with a typed reason, so a
  host can tell a terminal tool from a reply and a cancellation from a fault
- compaction **lifecycle** — `OnCompactionStart` / `OnCompactionComplete`, so a
  host can say "compacting" while it happens and record the summary as the
  whole record of what was folded
- a fair-share **429/backpressure** retry that honors the server's `retry_after`

What agentkit does **not** own is **orchestration** — roles, your task DAG,
scheduling, when/why to run. That's your harness's job. agentkit gives it a
`Session` to drive and a few small interfaces to implement. (A plan the model
keeps for itself is a tool, not orchestration: optional `taskgraph`.)

```
go get github.com/iodesystems/agentkit
```

Requires Go 1.27.5+.

## Packages

| package  | what it is | dependencies |
|----------|------------|--------------|
| `llm`    | the streaming OpenAI-compatible chat client (tools, tool_choice, grammar, response_format, 429 retry) | stdlib + `openai-claude-api-shim` (ours, stdlib only) for the Claude Messages API |
| `mcpmgr` | MCP server manager — spawn stdio MCP servers, discover tools, call them, per-thread scoping, secret files | stdlib only |
| `agent`  | the tablestakes: `Session.Turn` loop, `Shaper`, injection, lifting, validation, notification lifecycle | `llm` only |
| `files`  | a mountable file toolset — read, edit, write, grep, list (+ opt-in delete, move; read alone also lists a directory and, with grep, searches a file or a tree) rooted at one directory, with capped reads (paged by line, or by byte offset `at` for text with no usable lines), exact-once edits, .gitignore-aware search (`rg` when on PATH), and images/audio/video/PDFs read as media parts under a per-session size policy (scaled with magick/ffmpeg/vipsthumbnail when on PATH, stdlib for png/jpeg/gif) | `llm` only |
| `taskgraph` | a plan the model keeps: a DAG of tasks with `done_when`, the `plan_add`/`plan_update`/`plan_close`/`plan_show` tools, and per-write changes naming which owners (sub-agents sharing the plan) to notify. Storage, permission and delivery are the host's | `llm` only |
| `isolation` | run code in a box and say, per guarantee, what holds and why: bwrap, rootless docker, lima (macOS), landlock, host; profiles, seccomp, workspaces, secrets, the egress broker, fleet | stdlib + `securelink`, `mcpmgr`, `secretmask` |
| `securelink` | Noise_IK_25519_AESGCM_SHA256 links, resumable sessions, a stdlib WebSocket conn | stdlib only |
| `trust` | consent as a library: secrets, permits, lifts, grants and signing a person approves | stdlib + `securelink` |
| `isolation/trustisolation` | wires `trust` into `isolation`: trust:// secrets, profile grants, host lifts | `isolation` + `trust` (neither imports it) |
| `trust/minisign` | **nested module**: minisign-compatible product signing | `golang.org/x/crypto` (opt-in) |
| `adapt` | **nested module**: send the best request and adjust it to the build that answers: a build's fingerprint (`X-Corrallm-Served-Digest`, else a hash of its `/props`), what it does with replayed reasoning (renders, ignores, refuses, requires all) from refusals, a probe, declared capabilities, `/props` and a family table, cached by fingerprint, and the request transform | stdlib only |

The isolation and trust packages, and the programs that come with them, are
described [below](#isolation-and-trust).

**agentkit has no third-party dependencies.** `go.mod` declares a module
path, a Go version and one `require`: `openai-claude-api-shim`, a first-party
iodesystems module that is itself stdlib only. `llm` uses it to speak the
Claude Messages API.

```
$ go list -m all
github.com/iodesystems/agentkit
github.com/iodesystems/openai-claude-api-shim v0.7.0
```

The one exception is a **nested module** with its own `go.mod`:
`trust/minisign` requires `golang.org/x/crypto` (blake2b and scrypt, for
minisign's key and signature files), by Carl's decision of 2026-12-13. The
root module never imports it, so the two lines above stay two lines; a host
pulls x/crypto in only by importing `trust/minisign` itself.

That is a deliberate constraint, not a brag. This library is meant to sit at
the bottom of somebody else's dependency tree, where every module it drags in
is one the host cannot refuse — and where a `go get -u` in an unrelated corner
can break a build nobody touched. It also keeps the supply-chain surface of an
agent loop, which by construction executes tool calls, down to code in this
repo.

Concretely: `mcpmgr` speaks JSON-RPC to MCP servers over stdio itself
(`jsonrpc.go` + `protocol.go`, ~650 lines) rather than vendoring an MCP SDK,
and `agent.NewID` mints RFC 4122 v4 UUIDs from `crypto/rand`.

`llm` and `mcpmgr` are also zero-**internal**-dep — use them standalone.
`agent` imports only `llm` + stdlib; it never sees your storage model.

## Quickstart — a tool-call loop in ~20 lines

```go
client := llm.NewClient("https://llm.iodesystems.com", os.Getenv("AGENTKIT_API_KEY"), "Qwen3-6-27B-MPT")

store := newMyStore()                 // you implement agent.Store (4 methods)
store.Append(ctx, "s1", agent.Entry{Kind: agent.KindUser, Content: "Weather in Denver?"})

sess := &agent.Session{
    SessionID: "s1",
    System:    "You are a helpful assistant. Use tools when they help.",
    Store:     store,
    Runner:    client,                // *llm.Client satisfies agent.LLMRunner
    Tools:     myTools,               // []llm.ToolDef
    Dispatch:  myDispatch,            // func(ctx, llm.ToolCall) (llm.ToolResult, error)
    OnAssistantToken: func(s string) { fmt.Print(s) },
}

res, err := sess.Turn(ctx)            // res.Reply + res.Compactions + res.Usage{Total, Active}
```

That `Turn` call streams the completion, dispatches every tool the model
requests, feeds the results back, re-prompts, and returns when the model stops
calling tools — batching any messages that queued in the meantime, shaping the
context to fit the window, and reporting any compaction + the token tally.

## Runnable example

[`examples/agentkit-demo`](examples/agentkit-demo) is a CLI with one subcommand
per feature, wired to iode's **corrallm** server at `llm.iodesystems.com`:

```
go run ./examples/agentkit-demo chat       # streaming + 429 backpressure retry
go run ./examples/agentkit-demo tools      # local Go tool-call loop
go run ./examples/agentkit-demo schema     # client-side validation + fix loop
go run ./examples/agentkit-demo grammar    # server-side constrained decoding
go run ./examples/agentkit-demo inject     # notification injection + batching
go run ./examples/agentkit-demo lift       # async tool results
go run ./examples/agentkit-demo notify     # supersede / clear / preparer
go run ./examples/agentkit-demo compact    # LOD truncation + compaction
```

The `schema`, `inject`, `lift`, `notify`, and `compact` demos are fully offline
(they exercise the mechanics without the model). `chat`, `tools`, and `grammar`
hit the live model — which is small and **often busy**. A 429 there is a
feature demo, not a bug: the client honors the server's `retry_after` and keeps
trying until `--timeout`.

## Isolation and trust

An agent loop executes tool calls, so somewhere code has to run in a box and a
person has to say yes. These packages are that layer, shared by dun and aw4.
None of them is imported by `llm`, `mcpmgr` or `agent`.

### `isolation` — boxes with stated guarantees

A caller states a `Spec` (a tree, mounts, network, secrets, limits, a
profile); `Resolve` weighs it against the host owner's `HostPolicy` and returns
a `Resolution`: the kind picked and every guarantee with its provenance
(declared, probed, attested) and the reasons any were narrowed. `Acquire`
starts the box, `Release` ends it with a cleanup report. Nothing is promised
that was not measured or declared.

- **Kinds:** `bwrap` (namespaces, pasta + nft egress, cgroups, landlock),
  `docker-rootless` (a pinned image through the CLI), `lima` (a bwrap box in
  an owner's VM on macOS), `landlock`, and `host` only when the owner names it.
- **Profiles** `open`, `loose`, `balanced`, `secure`, `paranoid` grade every
  dimension of a box, with layers and `ExplainProfile`; seccomp takes the same
  five presets.
- **Workspaces and moves**, **secrets** by reference (resolved at the host,
  masked on the way back by `secretmask`), the **egress broker** (the host
  makes the upstream TLS call, the box never holds the credential), storage
  media, limits and GPUs, a machine-wide **admission** slot budget, and
  `isolation/fleet`, a `Manager` that is itself a Host for dial-out members.
- MCP servers a box or a remote host owns are reached through
  `isolation.MCPRoute` and authenticated there (`mcpmgr.MCPAuth`).

Boxes are Linux; the package and its client side build and test on macOS.

Docs: [isolation-security.md](docs/isolation-security.md) (what a box does
not promise; read it before running untrusted code),
[isolation-profiles.md](docs/isolation-profiles.md) (and its
[changelog](docs/isolation-profiles-changelog.md)),
[isolation-broker.md](docs/isolation-broker.md),
[isolation-lima.md](docs/isolation-lima.md).

### The box agent — `cmd/box-agent`

`box-agent box` is the first process in a box. It serves the box's `Scope`
(exec with a pty, jobs, fs, tree push and changes, watch, MCP, endpoints) on
stdio, installs the seccomp filter through its trampoline, and is what a
long-lived box talks over. `ServeHost`/`RemoteHost` put a whole Host on the
far end of a link the same way.

### `securelink` — the link

Noise_IK_25519_AESGCM_SHA256 on the stdlib, wire-compatible with dun's tunnel
(`testdata/dun-vectors.json`), with a resumable `Session`, an `Identity`
interface for the static key (a vault or HSM may hold it), `Fingerprint`, and a
stdlib WebSocket conn. No internal dependencies.

### `trust` — consent as a library

An agent, a box or a script asks for a secret, a permit to call a service, a
profile grant, a run of a script on a host, or a product signature; a person
approves, denies, or asks them to refine. One `Trust` interface comes in three
tiers: `NewAuthority(Hooks)` embedded, the local agent (a vault unlocked by
passphrase + TOTP, on a unix socket gated by SO_PEERCRED), and `Dial` over
securelink. Grants and permits are signed by Ed25519 keys, each with a scope
its verifier checks; `Revoke` and `Withdraw` are enforced at the claim.

- **`cmd/trust`** is the program: the local agent, the requester CLI (the same
  flags and exit codes as iodesystems/trust), and `trust exec`, the target's
  side of a run, which claims online and keeps a root-owned used record.
- **`trust/minisign`** (the nested module) reads and writes minisign key and
  signature files compatible with the reference tool and supplies product
  signers; `cmd/trust-sign` lives there. Test it from its own directory.
- **`isolation/trustisolation`** is the glue: `trust://` secrets per box,
  profile grants as `Trust.Grant` asks, and opt-in host lifts.

Docs: [trust.md](docs/trust.md) (the reference, including the threat model and
its known gaps).

### `boxrun` — heavy commands, one at a time

```
boxrun -- go test ./...
```

Runs a heavy command in a bwrap box under a machine-wide `flock` slot budget
(`isolation.Slots`), with `cpu.max`, `GOMAXPROCS` and `-p` set to match, so
parallel agent sessions on one machine take turns instead of loading it to
100+. Docs: [boxrun.md](docs/boxrun.md).

## Docs

- [docs/concepts.md](docs/concepts.md) — the core model: `Store`, `Entry`, `Session`, `Shaper`, the neutral seam.
- [docs/features.md](docs/features.md) — every tablestake, with code and the demo that shows it.
- [docs/provider.md](docs/provider.md) — connecting to corrallm / any OpenAI-compatible endpoint; 429, grammar, `response_format`, api-key-as-priority.
- [docs/isolation-security.md](docs/isolation-security.md), [docs/isolation-profiles.md](docs/isolation-profiles.md), [docs/isolation-broker.md](docs/isolation-broker.md), [docs/isolation-lima.md](docs/isolation-lima.md) — boxes: what they do not promise, the five profiles, the egress broker, macOS.
- [docs/trust.md](docs/trust.md) — consent: requests, keys and scopes, `trust exec`, the local agent, the threat model.
- [docs/boxrun.md](docs/boxrun.md) — heavy commands in a box under a machine-wide slot budget.

## Status

Pre-release. Module path `github.com/iodesystems/agentkit` is final; nothing
else is, and there are no compatibility shims — things get edited in place.
The next release is v0.51.0 (v0.50.0 was never tagged; its content ships in
v0.51.0): release notes, consumer call-outs and upgrade checklists in
[plan/release-v0.51.md](plan/release-v0.51.md).

Extracted from **autowork3**, which drives `Session` over Postgres event
streams. **dun**, a coding-agent harness, is the second consumer and the more
useful test of the seam: it implements `Store` over a local session file and
composes three MCP servers, so anywhere it had to reach *around* the contract
rather than wrap it is a place the contract is wrong.

## License

[MIT](LICENSE) © IodeSystems
