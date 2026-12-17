# agentkit — plan

> How this plan works: current state + active work + decisions ONLY. Finished work lives in `plan/done.md`, deferred opt-in work in `plan/icebox.md`, the Claude Messages API gaps in `plan/claude-api-plan.md`. Marks: ◻ todo · ◐ in progress · ✅ done · ⏸ parked · ❓ blocked. Every active item carries next / risks / blocking decisions / optional extensions.

## What this is

`github.com/iodesystems/agentkit`: a batteries-included Go client for OpenAI-compatible endpoints (and Claude's Messages API through the shim). It owns the tablestakes every agent client needs: the tool loop, compaction and LOD (the Shaper), injection, lifting, batching, validation, the notification lifecycle, turn and compaction hooks, loop guards. It does NOT own orchestration (roles, a host's task DAG, scheduling). A plan the model keeps for itself is not orchestration: optional `taskgraph` (Carl, 2026-11-03).

Packages: `llm`, `mcpmgr` (+ `mcpmgr/mcpauth`; stdlib only, standalone), `agent` (imports `llm` + stdlib), `files`, `loopdetector`, `taskgraph`, `ragnotify`, `anthropicadmin`, `isolation` (+ `isolation/fleet`, `isolation/trustisolation`), `securelink`, `trust` (+ the nested module `trust/minisign`), `secretmask`, `cmd/toolfmt`, `cmd/box-agent`, `cmd/boxrun`, `cmd/trust`, `examples/agentkit-demo`. Zero third-party dependencies; the one `require` is `openai-claude-api-shim` v0.7.0, ours and stdlib-only. The one exception is the nested module `trust/minisign` (`golang.org/x/crypto`, Carl 2026-12-13), which the root never imports. Layout and invariants: `CLAUDE.md`. External story: `README.md`, `docs/`.

## Current state (2026-12-15)

- **Release: v0.51.0, at the RC stage.** v0.50.0 was never tagged (Carl, 2026-12-15): everything planned for it, plus the `dev` work merged after (key rotation by a signed key list, trust exec's `allow` and `/etc/trust/exec-link.json`, fleet forwarding and client drop, handover slots/push record/timers, typed approval denials, the broker on docker and profile revision v0.51, the language-drift guard, DataPolicy/Route/Generation/ServedDigest, `llm.PartTokens`, Go 1.27.5), ships as v0.51.0. `main` at cf8e3e4 holds it all. The last tag is v0.49.0 (2026-12-08; v0.47.0 to v0.49.0 in `done.md` "Releases"). The content is the `isolation` branch (isolation, securelink, trust) merged into `main` (6c3ec4f), five `llm` commits after v0.49.0, and `dev` (5f904ec..cf8e3e4). What is in it, by package:
  - `isolation`: Spec → `Resolve` (against the owner's `HostPolicy`) → `Acquire`/`Release`, every guarantee with provenance and basis. Kinds bwrap, docker-rootless, lima (macOS), landlock, host (seatbelt a stub). Box agent (`cmd/box-agent`) serving the Scope over a link; `ServeHost`/`RemoteHost`. Network none/egress/full with domain rules, endpoints, HostPorts. Workspaces and `MoveWorkspace`; resources (Postgres example); secrets by reference, masked by `secretmask`; storage Medium, disk/cache budgets, limits by direction (`MaxLimits`, `CPUMax`), GPUs. Five profiles (revisions `v0.50` and `v0.51`, frozen hashes; a bare name is v0.51; `unbrokered` + `net.broker`) and seccomp presets with observe/enforce. Egress broker (`Spec.Broker`). Admission (`isolation.Slots`). `isolation/fleet`: a Manager that is a Host, dial-out members with slots, placement, handovers, signed member upgrades. `MCPRoute` for host-routed MCP.
  - `securelink`: Noise_IK_25519_AESGCM_SHA256, wire-compatible with dun's tunnel; resumable Session, `Identity`, `Fingerprint`, stdlib WebSocket.
  - `trust`: one `Trust` interface in three tiers (embedded `NewAuthority`, the local agent with vault + passphrase/TOTP, `Dial`); scoped signing keys, run grants (`trust exec`, root-owned used record), permits, profile grants, proposals, product signing (`trust/minisign`), `Revoke`/`Withdraw`, key rotation by a signed, chained key list with a two-phase guard. `isolation/trustisolation` wires it into isolation. `cmd/trust` is the program.
  - `mcpmgr`: a frame cap on every read (256 MiB default), no redirects, typed `HTTPStatusError`; one MCP sign-in model for host-routed servers (`MCPConfig.Host`, `MCPAuth`, `AuthGate`, `AuthNotice`, `ErrHostUnavailable`; `isolation.MCPRoute`).
  - `llm`: endpoint profiles as `SourceProfile` capability pins, profile phrases in the input-too-large classifier, the capability precedence ladder; `ChatOpts.DataPolicy` (ZDR/NoTrain), `Route`/`OnRoute`, `Client.Generation`, `Route.ServedDigest`; `PartTokens` media estimates (used by `agent`); module-wide gofmt guard (`fmtcheck`).
  - `loopdetector`: the `script` kind (language drift, `LanguagePolicy`, `ParseLanguageCommand` for a harness `/lang`).
  - `cmd/boxrun`: heavy commands in a bwrap box under the machine-wide slot budget (`docs/boxrun.md`).
- **Release mechanics.** RC branches are `release/v0.51.0-rc.X`, tagged `v0.51.0-rc.N`; `main` fast-forwards to each release tag. Gate: Carl's sign-off → RC → final approval from dun AND aw4 → Carl; diffs go to both. The nested module is tagged `trust/minisign/v0.51.0` after the root tag (its require bumped, `replace` dropped). Release notes, breaking changes, upgrade checklists, the consumer call-outs (§0) and the steps: `plan/release-v0.51.md`. Every security-review finding and not-done item, fixed / accepted / deferred (144 rows, none needing a decision; the name kept): `plan/v0.50-findings.md`.
- **Consumers.** dun and corrallm track the `isolation` branch; aw4 pins 5e8fea8 (asked to re-pin da870ae); iodesystems/trust is the first `trust` embedder; autowork3 v0.6.0. Each has a checklist in `plan/release-v0.51.md` §7.
- Guardrail (Go 1.27.5): `go build ./... && go vet ./... && go test ./...`, plus `go test` from `trust/minisign` and a darwin `go vet`.

## Active work

### ◐ isolation profile gaps for dun (2026-12-16, `isolation-profile-gaps` merged; `isolation-profile-gaps-2` off `dev`)
dun adopted profiles at dun main 3f1cb567 (`internal/isoprofile`) and reported three gaps.
- **built:** `ProfileStamp.Ref`, `VerifyStamp` (`*ProfileHashError`), typed `*ProfileRefError` (`ErrUnknownProfile`, `ErrUnknownProfileRevision`) from `ParseProfileRef`/`LookupProfile` (isolation/profilestamp.go). `CompareProfiles` → `ProfileComparison` per dimension by content over both vocabularies, symmetric, reusing `itemChanges` (now `profileChanges`' item loop) and `syscallChanges` (+ the filter default as item `default`) (isolation/profilecompare.go). `HostPolicy.MinimumProfiles` (every entry binds; branch `-2`) → `*ProfileFloorError` (a breach per minimum broken) at applySpecProfile (Acquire, Resolve, a move's B, fleet members), judgeProfileUpdate (asked and the approver's answer, before the ops), updateSyscallsLocked (asked and stored policy) (isolation/profilefloor.go). Branch `-2`: the zero stamp is no profile, the loosest (no host default exists; it lacks the never-negotiable rules), in `CompareProfiles` and the floor. Both new errors cross the link typed. Tests: profilestamp_test, profilecompare_test, profilefloor_test, profilefloor_linux_test (Acquire, UpdateProfile owner + grant, UpdateSyscalls, move), fleet forwarded update, trustisolation (trust never asked). Docs: docs/isolation-profiles.md "Stamps, comparisons and the host's minimum", isolation-security.md; call-outs `plan/release-v0.53.md` §0.
- **next:** review; merge to `dev`; dun drops `isoprofile.Verify`/`Direction`'s revision rule for `VerifyStamp`/`CompareProfiles` (None as the zero stamp) and sets `MinimumProfiles`.
- **risks:** under a minimum a profileless Spec is refused (not defaulted to the minimum); a handover successor does not re-judge adopted boxes against its minimum.
- **blocking decisions:** none.
### ◐ trust gaps for dun, phase A lib (2026-12-16, merged to `dev`)
Phase A of the keypart design (dun's gap list, dun `docs/decisions.md` ~8505-8519), root only, no new deps.
- **built:** A1 `trust.LooksSecret` + `CheckDecisionReason` (`ErrReasonSecret`, wire `reason_secret`) on every decision path and the agent's handlers before the code is spent; decisions only, not asks (iodesystems/trust does the same); vectors `trust/testdata/looks-secret-vectors.json`. A2 `Decision.Key` through `pick(ctx, o, want)`, Draft/ApproveSigned/Decide, proposals (fixed at the ask), `KeyListDraft(ctx, keys, signer)`, the wire. A3 `NewFileStore` / `NewFileRotation` (flock on `path.lock`, second opener refused: `ErrStoreBusy`), with a Store conformance suite over MemStore and FileStore. A6 `DialOptions.Conn` (rawURL may be "" with it). Docs: docs/trust.md; notes: `plan/release-v0.53.md` §0.
- **built (branch `trust-gaps-lib-2`, after dun checked the API):** `DialOptions.Conn` returns a `securelink.Conn` (message-framed; a byte stream is wrapped with `FrameConn` by the caller; `PeerUID` with it is ErrInvalid); `MemStore.Import` seeds an empty store in one save (rotation needs none); `OpenFileStoreReadOnly` (no lock, reads per call, `ErrReadOnly`).
- **next:** review and merge `trust-gaps-lib-2` to `dev`; the other phase A items (A4 ExecConfig export, A5 `--init --json`, A7 `--drain`/`--watch`) are a parallel branch in cmd/trust.
- **risks:** LooksSecret refuses a legitimate reason with a long mixed-case token (accepted; the error says to rephrase). FileStore writes the whole file per change (O(requests); Sweep bounds it).
- **blocking decisions:** none (design §5 Q5 `Decision.Key` and Q6 decisions-only taken as recommended).
### ◐ dun's trust gaps 3/4/5: exec config, init JSON, the queue (2026-12-16, branch `trust-gaps-exec` off `dev`)
dun `docs/decisions.md` "agentkit gaps"; design `keypart-design.md` §4 gaps 3/4/5.
- **built:** `trust.ExecConfig`/`ExecAllow` moved into package trust (trust/execconfig.go) with `ParseExecConfig` (strict), `Defaults(hostname)` (reads nothing), `Validate(ExecValidation{Hostname, RequireQueue})` (checks a defaulted copy, never mutates; now also `trust_link` hex and `timeout` at load; RequireQueue for drain-driven hosts, dun's note 5); ownership/root-path/legacy pin read stay in cmd/trust. `trust exec --init --json` prints one `trust.ExecInit` (with `queue`; a stderr notice when none). `trust exec --drain DIR` / `--watch DIR` (cmd/trust/queue.go; inotify on Linux, poll elsewhere): an entry is a file named by the grant id, empty or holding it, ≤128 B; Lstat + O_NOFOLLOW|O_NONBLOCK + fstat match, removed before execGrant; as root DIR = exec-link.json's new `queue` field only. Security argument: docs/trust.md "The queue". Call-outs: `plan/release-v0.53.md` §0.
- **next:** merge to `dev`; dun replaces trust-drain.sh with `trust exec --drain` (adding `"queue"` to the exec-link.json it writes), its `ExecLink` mirror with `trust.ExecConfig`, its text parse with `--init --json`.
- **deferred:** `trust exec --serve` (trust pushes approved runs over the link, no queue): needs a new RPC (a host-side subscription on the link) and a decision on who holds the connection open; not started.
- **risks:** a config that loaded with a bad `trust_link` or `timeout` (exec refused at the first grant) now fails at load, `--init` included.
- **blocking decisions:** none.

### ◐ corrallm generation lookup + reply identity (2026-12-15, branch `corrallm-generation` off `dev`)
corrallm v0.4.0-13-g12f88be stamps `provider` (= the served member) on every reply body and answers `GET /api/v1/generation?id=` (body id or ticket) on its root.
- **built:** `Client.Generation` asks corrallm once a corrallm header was heard or `Client.Gateway = GatewayCorrallm`; `ErrNotOpenRouter` → `ErrNoGenerationAPI`; `*GenerationError` (huma or OpenRouter message); `GenerationStats.API`/`APIType`/`FinishReason`/`NativeFinishReason`, `ProviderResponse.ID`. `joinProvider` does not double a provider equal to served (direct corrallm keys stay "member"), `routeMismatch` ignores that stamp. Tests: llm/generation_corrallm_test.go. Docs: docs/features.md, plan/zdr-and-routes.md, CLAUDE.md.
- **built (dun's request):** `Client.Gateway` opt-in: a gateway that enforces OpenRouter's `provider.zdr`/`data_collection` gets them on any dialect instead of a refusal; `zdr_unavailable` (403 either corrallm shape, or a stream event) is `*DataPolicyError{Reason}`, not retried; the context probe is gated as a chat and carries the fields; tokenize/count stay AccountZDR-only. Tests: llm/datapolicy_gateway_test.go.
- **next:** merge to `dev`; ship in v0.52 with `plan/release-v0.52.md` §0.
- **risks:** a corrallm member whose name equals the upstream's provider name (case ignored) is keyed as the member alone. (The stream pin check reading served at the first naming chunk holds: corrallm confirmed the member arrives first.)
- **blocking decisions:** none.

### ◐ v0.51 release (2026-12-15; v0.50.0 never tagged)
- **next:** the RC (`release/v0.51.0-rc.X`, `v0.51.0-rc.N`), then dun and aw4 approve, then Carl; tag `v0.51.0`, then `trust/minisign/v0.51.0`.
- **risks:** `plan/release-v0.51.md` "Docs vs code: fix before tagging" lists the doc drift still to check.
- **blocking decisions:** Carl's sign-off.

### ◐ Closing the v0.50 icebox deferrals
The deferrals of the release gate fail closed today (refused, `ErrNotImplemented`, or no claim). Closed before v0.51.0: fleet forwarding of `host.profile`/`host.move`/`host.syscalls`, the typed grant denial across a link, the broker profile item and docker measurement, expiry timers at release, a move's push record and the admission slot across a handover, a client drop through a fleet Manager, key rotation (`done.md`). Still open: `plan/icebox.md` "isolation v0.50 deferrals" (moves between hosts, the lima broker run and other broker follow-ups, paranoid on Linux and its file secrets, `SecretRef.Broker`) and "trust" (`trust exec --grant`, `ExecProposal`, a stock product-signing agent, the ruby `ReservedEnvName` check, exec's root config back to exec.json). Each closed item moves to `done.md` and its findings-ledger row is updated.
- Not in this release (Carl, 2026-12-14, for v0.50), parked with resume conditions: the AWS provider (design §10c), `WorkspaceSpec.Parent`, `KindSeatbelt`; per-box GPU caps (MPS).

### ◐ Capability record: open gaps (2026-11-07)
Shipped (slices 1–5, passthrough, corrallm publishing, LoadDeclared reader): `done.md` "Per-(endpoint, model) capability record". Design: `plan/capabilities-design.md`.
- **next:** check `LoadDeclared` against a live corrallm `/v1/models` body with `capabilities` (fixture-tested only, c8ccbbf). Waits on corrallm's first learned record (2026-11-09: 5,995 aw4 requests taught nothing, as designed; Fireworks/GLM traffic from dun is the likely first source). corrallm-2c sends the body.
- **gaps:** traffic learning picks `reasoning.off` by ladder order; only the probe picks by observed reasoning tokens. The probe detects a 4xx by matching `llm: status NNN` in the error text (no typed status error). `think_tags` is never learned. Refusals are matched by error text (now gated on 400/422, 994d7b5). Passthrough has no stream observation (icebox).
- **risks:** a record learned from one bad response pins wrong behavior and persists in the host's store; the evidence travels with each fact so a host can expire or override it.
- **blocking decisions:** none open.

### ◐ Reasoning-cut repair (2026-11-16)
Proposed by corrallm-a3; Carl approved 2026-11-16 (on by default, `NoReasoningCutRepair` off switch). Released in v0.31.0: `agent/reasoningcut.go`. aw4 sends `reasoning_budget_tokens=2500`; empties come mostly from max_tokens running out right after llama-server's forced `</think>`. aw4 said it retries length-cut empties itself (unverified; aw4 007de172a is a daemon rebuild-quiet fix, not that retry, aw4-91 2026-11-20).
- **found (2026-11-16, code trace):** an empty reply (no text, no tool call) persists nothing and drops its reasoning (`agent/session.go:508`, `:517`); ends `TurnReply`. finish `length` → `*Overflow` → `OnOverflow`, whose Retry is a plain resend. No prefill anywhere; the shim turns a trailing assistant message into a user "Continue." (shim.go:733). `Usage.CompletionTokensDetails.ReasoningTokens` already parsed.
- **proposed:** detect no text + no tool call + reasoning present, any finish reason (this also covers the open stall re-prompt question). Repair once per turn: hidden notification with the reasoning tail (~2000 chars) + reasoning off for that round via the capability record. Same shape as the repetition re-prompt. `OnReasoningCut(ReasoningCut{Tokens, Finish, Repaired})`; a second empty ends `TurnReasoningCut` (failed).
- **deferred:** prefill continuation (needs `llm.Message` reasoning, per-dialect prefill, a shim change); only after a live check that llama-server continues a prefilled assistant turn with reasoning under Swift's template.
- **risks:** the tail repeats reasoning as visible context; where the record cannot turn reasoning off the repair round thinks again into the same wall.
- **next:** live check on Swift via corrallm (llama.cpp: budget 0 + enable_thinking false on the repair round) once released; aw4 (2026-11-16) adopts it as its only empty-round mechanism: drops its own length-cut retry and capped-empty nudge, keeps the budget message, logs OnReasoningCut, maps TurnReasoningCut to its error path, pins v0.31.0. Baseline before the repair: 0.3% near-empty replies (corrallm, 09:05-10:05, after aw4's 2500 cap); compare after aw4's rebuild.
- **decided (implementation):** a second empty round later in the same Turn, after a successful repair, also ends `TurnReasoningCut`, never a silent `TurnReply`.
- **blocking decisions:** none.
- **corrallm side (live 2026-11-16, v0.3.0-106-g389f3ee):** `completion_tokens_details.reasoning_tokens` on /v1/chat/completions (stream + non-stream; /v1/messages unchanged). Answer-room guard only lowers corrallm's own injected budget (`reasoning-budget-clamped from=N to=M`); a client budget leaving < 2048 for the answer gets `reasoning-budget-short answer_room=N` (life-raglit: 800). No "budget forcing triggered" signal exists anywhere (OpenRouter, vLLM, LiteLLM; llama-server logs it at trace only), so detection is empty text + no tool call + reasoning present.

### ◐ Context overflow: bounded fold + one shrink-retry (2026-11-06)
Shipped in v0.25.0 (`68c81e8` typed overflow, `4a8dd0c` staged fold + one shrink-retry + `ShapeHint`). The aw4 16:59 case is pinned as `TestFold_AW4ScaleBacklogGetsThrough`. dun stacks its own `rescue.go` as a second rung (kept, 2026-11-08).
- **next:** live confirmation. Waits on Carl approving an aw4 daemon rebuild; aw4-3b then counts 400 "exceeds the available context size" (3–13/day since 10-29) and TurnOverflow.
- **risks:** `ShapeHint.Scale` only grows and lives for the Session: one bad estimate (e.g. image-heavy) shrinks every later build. A tight window with a large carried summary makes one fold call per entry (no cap). Only a Shaper honours the hint. `ShapeHint.Window` uses `DefaultOutputReservePct`, not the host's reserve. Not run against a live endpoint.
- **blocking decisions:** the aw4 daemon rebuild (Carl).
- **aw4 side:** treat TurnOverflow as final for the session (aw4 issue i_1m6sy2eb).
- **optional extensions:** log the fold stage count (aw4 asked); decay or reset `Scale` after a successful round; a cap on fold stages.

### ◐ `taskgraph` — a plan the model keeps, shared by sub-agents (2026-11-03)
Ported from dun's `internal/taskgraph`. `Store` is interface-only (host provides it); `Diff`/`Apply` compute per-write `[]Change` with `Tell` = owners to notify (node owner before/after; dependents' owners on a status move; never the actor); `WithOnChange` hands kept changes to the host.
- Decided 2026-11-09 (Carl): node shape is title, details, done_when, needs; `files` removed; `show` lists title, status, done_when, `show <id>` gives details; unknown fields are refused with a hint (v0.27.0). dun v0.4.1 uses it and migrates its own stored plans.
- Decided 2026-11-12 (Carl): four tools with flat schemas and real `required` lists, not one tool with an `action` enum and not oneOf (uneven provider support): `plan_add` (title, done_when), `plan_update` (id), `plan_close` (id, outcome done|block|drop + account/reason), `plan_show` (optional id; folds in `ready`). API like `files/`: `New`, `Defs`, `Dispatch`, `Wrap`, `Has`. Every refusal starts with `ERROR: plan: ` and names the call to retry. Cause: a model (dun, 2026-11-12) sent add without done_when, got a bare refusal, reasoned, and ended the turn; raw traffic was not recorded, so the backend (llama.cpp via corrallm, or OpenRouter/LiteLLM) is not known.
- **next:** confirm `Tell` against a real delegation (needs dun to delegate).
- **risks:** the delegator is NOT told (host adds it; the graph has no delegator record).
- **blocking decisions:** none open.
- **optional extensions:** a per-owner subtree view for a sub-agent's `plan_show`; a `delegate` action.

### ◐ `loopdetector` — loops with no period (2026-10-31)
Owner: centralize loop detection here, input is session + stream chunk (no cache), output is a loop count, the cut is a configurable tolerance. Package and `llm` seam done (`Client.Watch`, `StreamWatcher`, `ToolCallWatcher`); the default guard watches reasoning too; a proxy's `content_filter` + `loop` reads as StopReasonRepetition. Measured on 1,315 sessions of corrallm traffic: fires on 4, including a real 40-sentence reply cycle the exact guard missed.
- Evidence 2026-11-06: dun installs it count-only (`cmd/dun/loopscmd.go`, mode `count`).
- **next:** read dun's counters; the numbers decide when text cutting turns on.
- **risks:** defaults (Window 48, MinShare 0.7, Similarity 0.85): 0 cuts at Tolerance 3 in aw4's 13,454 thinking blocks (48 h); no real runaway in thinking seen yet, so that side is unproven. aw4's tool sequences were not replayed.
- **decisions (owner 10-31):** no polling exemption. dun keeps `loopguard.go` beside this; aw4 keeps `MaxRepeatedExchanges`.
- **assumptions:** `agent` must not import it (invariant 2). Tool arguments get the exact detector only: arguments can rightly hold text from earlier in the conversation. A person asking again is not a loop. Host notices do not end a turn.
- **blocking decisions:** when to turn cutting on (Carl), after the counters.
- **optional extensions:** digit-insensitive matching for random data inside a line.

### ◐ Claude Messages API (`llm/anthropic.go`, `docs/features.md`)
Live against api.anthropic.com through dun. Gaps, proposals, next steps and blocking decisions: `plan/claude-api-plan.md`.

## Decisions / conventions
- Contraction groups 2 (unset knobs) and 3 (unexport tuning) not done: Carl, 2026-11-17, "let's not close down those options".
- Kept in agentkit (Carl, 2026-11-17), not moved to dun: `anthropicadmin` (corrallm should use it too), `ragnotify` (aw4 may use it), `mcpauth` (useful to anyone writing a harness).
- Module path `github.com/iodesystems/agentkit` is final.
- `llm` and `mcpmgr` stay zero-internal-dep (`go list -deps ./llm ./mcpmgr`).
- Neutral seam: `agent` imports only `agentkit/llm` + stdlib. It must never import a host's `events`/storage model. If a host type is tempting, add a field to `Entry` or a method to `Store`.
- Zero third-party dependencies (invariant 0); adding a `require` is a decision.
- Pre-release: no compat shims, edit in place, delete freely.
- Unsupported media fails loudly; agentkit never strips a part (Carl, 2026-11-06).
- Capability record (Carl, 2026-11-07/08): agentkit does not store it (the host does, via OnLearn); limits only narrow downstream (smallest wins, each lowering reported); corrallm publishes it on `/v1/models`, read as `declared`; one resend after a refusal that changed the request, on by default (`NoResendOnRefusal` turns it off; Carl, 2026-11-18, reversing 2026-11-08).
- Provider quirks are learned, not tabled (Carl, 2026-11-26): the aim is a fix-fail probe cache per provider/model (send as asked → a refusal teaches a fact → one resend → cached). A static per-dialect rewrite is a candidate for removal. First case: effort max for openai/openrouter. Claude (shim) and Gemini fixes are next to audit.
- No caller ever gets a tool call it could run with truncated arguments (Carl, 2026-11-08): with loop detection on, corrallm holds tool calls to the end of the reply and drops them on a cut; the shim ends a dropped stream with an `error` event.

## Done pointers
Everything shipped, slices 1–N and the lifecycle, files, money and OAuth work, the capability record slices, the corrallm v0.24.0 upgrade, the releases through v0.49.0, reasoning replay, the boxrun dogfooding fixes: `plan/done.md`.
