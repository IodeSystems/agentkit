# agentkit — plan

> How this plan works: current state + active work + decisions ONLY. Finished work lives in `plan/done.md`, deferred opt-in work in `plan/icebox.md`, the Claude Messages API gaps in `plan/claude-api-plan.md`. Marks: ◻ todo · ◐ in progress · ✅ done · ⏸ parked · ❓ blocked. Every active item carries next / risks / blocking decisions / optional extensions.

## What this is

`github.com/iodesystems/agentkit`: a batteries-included Go client for OpenAI-compatible endpoints (and Claude's Messages API through the shim). It owns the tablestakes every agent client needs: the tool loop, compaction and LOD (the Shaper), injection, lifting, batching, validation, the notification lifecycle, turn and compaction hooks, loop guards. It does NOT own orchestration (roles, a host's task DAG, scheduling). A plan the model keeps for itself is not orchestration: optional `taskgraph` (Carl, 2026-11-03).

Packages: `llm`, `mcpmgr` (+ `mcpmgr/mcpauth`; stdlib only, standalone), `agent` (imports `llm` + stdlib), `files`, `loopdetector`, `taskgraph`, `ragnotify`, `anthropicadmin`, `isolation` (+ `isolation/fleet`, `isolation/trustisolation`), `securelink`, `trust` (+ the nested modules `trust/minisign`, `trust/keypart`), `adapt` (nested), `secretmask`, `cmd/toolfmt`, `cmd/box-agent`, `cmd/boxrun`, `cmd/trust`, `examples/agentkit-demo`. Zero third-party dependencies; the one `require` is `openai-claude-api-shim` v0.7.0, ours and stdlib-only. The one exception is the nested modules `trust/minisign` (`golang.org/x/crypto`, Carl 2026-12-13) and `trust/keypart` (FROST, WebAuthn; Carl), which the root never imports; `adapt` is nested too, stdlib only. Layout and invariants: `CLAUDE.md`. External story: `README.md`, `docs/`.

## Current state (2026-12-23)

- **Releases.** v0.51.0 (2026-12-15, signed), v0.52.0 (2026-12-16, signed), v0.53.0 (2026-12-16, unsigned: Carl, no signature needed). Nested modules: `trust/minisign/v0.53.0`, `trust/keypart/v0.53.0` and `v0.53.1` (x/crypto v0.62.0 clears GO-2026-5932, cbor v2.10.0), `adapt/v0.1.0` (2026-12-19, Carl). Notes and call-outs: `plan/release-v0.51.md`, `release-v0.52.md`, `release-v0.53.md`; manifests `plan/release-v0.51-manifest-*.md`.
  - v0.52.0: corrallm generation lookup and reply identity, `Client.Gateway` (`ErrNoGenerationAPI`, `*GenerationError`, `*DataPolicyError`).
  - v0.53.0: isolation profile gaps for dun (`VerifyStamp`, `CompareProfiles`, `HostPolicy.MinimumProfiles`); trust phase A (`LooksSecret`, `Decision.Key`, `NewFileStore`/`NewFileRotation`, `DialOptions.Conn`); `trust.ExecConfig`, `trust exec --init --json`, `--drain`/`--watch`; the nested module `trust/keypart` (FROST 2-of-3 + WebAuthn, an `ExternalSigner`; docs/trust.md "Integrating keypart in your app"); `Authority.ReloadKeys`; the late served-model comment wins in `Usage.ServedModel`.
  - `adapt` (nested, stdlib only, own tags): one best request, adjusted to what answers, at the route (a gateway) or at the retry (a client); verdicts keyed on a `Fingerprint`, first transform reasoning replay. On `main` at 5df7db8, merged into `dev` 2026-12-23.
- **Release mechanics.** Tag the root at the `dev` commit; merge the tag into `main`; on `main` the nested go.mods require the root tag with no `replace` (dev keeps `replace => ../..`), then tag the nested modules there; MANIFEST (tags, commits, sha256 of a git-archive tarball); Carl signs when he wants a signature; `gh release create`. Gate: dun and aw4 sign off on the RC, then Carl.
- **Consumers.** dun picks up keypart v0.53.1 at its next release cascade; aw4's pin move waits for Carl. iodesystems/trust is the first `trust` embedder; autowork3 v0.6.0.
- Guardrail (Go 1.27.5): `go build ./... && go vet ./... && go test ./...`, plus `go test` from `trust/minisign`, `trust/keypart` and `adapt`, and a darwin `go vet`.

## Active work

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
- **next:** (live check done on basalt, above; no llama.cpp chat model is left on this box to check that path live); aw4 (2026-11-16) adopts it as its only empty-round mechanism: drops its own length-cut retry and capped-empty nudge, keeps the budget message, logs OnReasoningCut, maps TurnReasoningCut to its error path, pins v0.31.0. Baseline before the repair: 0.3% near-empty replies (corrallm, 09:05-10:05, after aw4's 2500 cap); compare after aw4's rebuild.
- **live (2026-12-23, corrallm → basalt v0.10, local-muse-glimmer-1.5-30b, max_tokens 24):** detection and the fail-closed end work: round 1 reasoned 21 tokens, no content, finish length → `OnReasoningCut{Repaired:false}`, notice persisted, one repair round, then `*ReasoningCutError`. The repair cannot recover on basalt: it reasoned 21 tokens again under `chat_template_kwargs.enable_thinking:false` + `reasoning_budget_tokens:0`, and direct requests with `reasoning_effort:"none"` (alone and with `reasoning_format:"none"`) did the same. No llama.cpp chat model is left on this box to check the original target. basalt's switch is a POSITIVE `reasoning_budget_tokens` (a hard cap: budget 1 → 1 reasoning token, then the answer); 0 means uncapped there, and Glimmer has no off (enable_thinking false and effort none map to "low"). `enable_thinking:false` CANCELS the budget (budget 1 + it → 21 reasoning tokens, no answer), so the repair round as sent (both, budget 0) cannot work on basalt. Fix belongs at the route (corrallm final hop: strip enable_thinking false, budget 0 → 1, per build, an `adapt` verdict), not in `reasoningOff`; root cause (Glimmer session, basalt serve/): the budget applies only when basalt thinks the reply thinks (service.py:65); enable_thinking false means not thinking unless the dialect sets `none_effort` (service_prompt.py:136), and MuseGlimmer maps it to effort "low" (which thinks) with `none_effort` False. One-line basalt fix: `none_effort = True` on MuseGlimmer, proposed to Carl as a toolchain patch; with it the repair still needs budget > 0 (0 is uncapped on basalt), so a corrallm final-hop mapping (budget 0 → 1) stays the route-side fix. Wire dumps: `~/.cache/agentkit-verify/livecut-wire-190208/`.
- **live PASS (2026-12-25, after basalt toolchain patch 0005 `none_effort = True` on MuseGlimmer, build 20261225-215238, and corrallm 27035dd v0.4.0-23 mapping thinking-off to `reasoning_budget_tokens` 1 on a Basalt final hop):** round 1 reasoned 21 tokens, no content → `OnReasoningCut{Repaired:false}`; the repair round (sent as before: enable_thinking false, budget 0) reasoned 1 token and answered ("6:44pm", correct) → `OnReasoningCut{Repaired:true}`, TurnReply. No agentkit change. Wire: `~/.cache/agentkit-verify/livecut-wire-1225-135445/`. Caveat (corrallm): the first off request after a new basalt build goes as sent (corrallm learns the build from /props).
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
