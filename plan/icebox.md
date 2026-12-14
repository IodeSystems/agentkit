# agentkit — icebox

> Deferred, opt-in next steps. Each entry: RESUME CONDITION (checkable), WAITS ON
> (a decision / a long agent run / a system), EVIDENCE. No checkable condition means
> a wish, and a wish is deleted, not parked. Active work: `plan/plan.md`. Finished
> work: `plan/done.md`.
> Slice-level "Not done" and "Known limits" lists (slices I, J, K) stay in their
> `done.md` entries; they have no resume condition.

## Media and token counting

### Images in tool results
Today only a USER entry carries `Parts`; `renderEntry` drops them on `KindToolResult`,
and `mcpmgr/protocol.go` renders an MCP `image` block as `[image: <full base64>]`
text. The shim already maps image parts inside a `tool` message to a Claude
`tool_result` image; OpenAI-compatible servers reject images in a `tool` message.
- **Resume condition:** a host needs a tool to show the model a picture.
- **Waits on:** a decision (Carl): tool_result image on Claude + follow-up user
  message elsewhere, vs always a follow-up user message.
- **Evidence:** dun (`images.go`, user-side only, x/image scaling) and aw4
  (`toolpicture`, newest-two-shown aging) each built their own; image aging is the
  part that may belong here. The base64-as-text render is a bug to fix regardless.

### aw4 modelgate counts media parts as free
`aw4/internal/agent/modelgate.go` `promptTokenEstimate` counts `image_url` as 85 and
every other part by `len(p.Text)`, so an `input_audio`, `video_url` or `file` part
counts 0.
- **Resume condition:** aw4 sends a non-image media part to a gated model.
- **Waits on:** aw4 (call a shared estimator or copy the per-kind rules).
- **Evidence:** read 2026-11-06 (lines ~494–520); agentkit's own `messageTokens`
  counts them (`agent/mediatokens.go`).

### shim `EstimateTokens` counts base64 as text
It adds `len(content JSON)/4`, so a 1 MB PDF or image counts ~350k tokens where
Claude bills a few thousand.
- **Resume condition:** a Messages-API front end (corrallm `count_tokens`) answers
  for requests carrying media.
- **Waits on:** a system (corrallm `count_tokens`).
- **Evidence:** `reverse.go` `EstimateTokens`, read 2026-11-06; it errs high, so it
  is a cost of folding early, not a refusal.

## Notifications and RAG

### Daemon-side active recheck
A notice carrying a shell/MCP command the daemon RUNS. NOT built: arbitrary shell
from a notification payload is a privilege-escalation surface. Superseded by the
hook + masked-MCP convention (integrator owns the check, slices 5a/5b).
- **Resume condition:** an explicit execution-context + auth design exists.
- **Waits on:** a decision (Carl).
- **Evidence:** slice 5a reframing, `done.md`; no consumer asked for it since.

### Async RAG-notify (zero hot-path latency)
Slice 8's `FinderPreparer` calls `Find` synchronously before build, so a user-message
turn eats a ragtag round-trip (bounded by `Timeout`, fail-open). Option: kick `Find`
in a goroutine, inject via the inbox, hit lands next Turn (same lag assistant hits
already have).
- **Resume condition:** a measured sync `Find` round-trip hurts turn latency.
- **Waits on:** a system (a latency measurement from a host).
- **Evidence:** none measured; `Timeout` bounds the cost.

### RAG-notify watermark/dedup persistence
Slice 8 keeps watermark + seen-DocID sets in an in-mem closure (one preparer per live
session). A host that recreates the Session/preparer per Turn re-observes history and
re-pings. Fix: make the watermark/seen store pluggable (a small interface, like
`RevalidateStore`).
- **Resume condition:** a host builds a new Session/preparer per Turn.
- **Waits on:** a host (dun and aw4 keep one per live session today; not re-checked
  2026-11-06).
- **Evidence:** `agent/finder.go` closure state.

### Supersede vs. shown stacking
Supersede (merge replace) folds only UNSHOWN accumulators, so a new emit while an old
same-key notice is already shown can briefly leave two in context until the
preparer/TTL/clear catches it. Tighten to "delete prior non-compacted + insert".
- **Resume condition:** two same-key notices seen together in a model context.
- **Waits on:** a host report.
- **Evidence:** acceptable today; reasoning only, never observed.

### `select_indexes` MCP tool (runtime index selection)
- **Resume condition:** a host must change the searched index set mid-session.
- **Waits on:** a host request.
- **Evidence:** slice G: static selection through `ragnotify.MCPFinder`
  `Opts.ExtraArgs {"index":...}` covers the ask (verified over MCP stdio).

### Eager summaries for oversized fragments
- **Resume condition:** pointer-notify (fetch on demand) proves insufficient for
  oversized fragments in real use.
- **Waits on:** a host report; costs extra tokens and goes stale.
- **Evidence:** fragment sizing decision (raglit `6f4a78e`), `done.md`.

### Segmentation quality eval
Segmentation was verified to work (`auth.go` → 4 function-level fragments, live) but
there is no systematic eval across diverse documents or prompt tuning.
- **Resume condition:** a small eval corpus exists, or a real corpus shows bad
  fragment boundaries.
- **Waits on:** a decision (Carl) to build the corpus; the run itself is an agent run.
- **Evidence:** slice F live verification only.

### Real ragtag search-result JSON for `ragnotify.ParseHits`
Only matters when ragnotify points at actual ragtag; raglit's serve output already
matches the parsed shape (loop-closure test in raglit `serve_test.go`). Also confirm
ragtag reranks server-side.
- **Resume condition:** ragnotify is pointed at a real ragtag.
- **Waits on:** Carl, to paste one result.
- **Evidence:** slice 8 and slice 9 entries, `done.md`.

## autowork3 and dun follow-ups

### Slice 3 leftover: the Validator in autowork3
No `ValidatingDispatcher` / `agent.Validator` reference in autowork3; the
dispatcher-enforcement retry for protocol-bound roles under `tool_choice=required`
has not moved onto the primitive. Lifting, injection/batching and the notification
lifecycle are wired (`done.md`).
- **Resume condition:** autowork3 bumps agentkit past v0.6.0 and wants the primitive
  instead of its hand-rolled per-tool rejection (adopting changes behavior).
- **Waits on:** a decision (Carl) and the autowork3 bump.
- **Evidence:** grep of autowork3 at the time of the slice 3 re-check; not re-run
  2026-11-06 (autowork3 go.mod pins v0.6.0).

### Slice 4 leftover: reread dun for reach-arounds
Walk dun for places it reaches AROUND the contract rather than wrapping it; those mark
the contract being wrong. Known so far: func-type seams took wrappers cleanly
(`withLiftedQueue`); the one gap, server→client MCP push, is fixed.
- **Resume condition:** before the next breaking change to `agent.Store`,
  `ToolDispatcher` or `Session` (the reread would shape it).
- **Waits on:** an agent run (read-only review of `../dun`).
- **Evidence:** dun is on agentkit v0.23.0 (read 2026-11-06); no reread has been done.

### Passthrough stream observation for a proxy's capability record
`LearnResponse` learns from a 2xx only `reasoning.efforts.accepted`, and only when the
sent body has `reasoning_effort` (`llm/capabilities_passthrough.go:48`). Usage chunk,
reasoning delta field and forced tool_choice are learned only by agentkit's own
`readStream`, so corrallm cannot learn them from the streams it relays. A passthrough
form would be a watcher the proxy feeds the relayed SSE chunks to, ending in
`observeStream`.
- **Resume condition:** corrallm's `capability` table stays empty or thin after real
  Fireworks/GLM traffic, and Carl wants those facts learned in the proxy.
- **Waits on:** a decision (Carl).
- **Evidence 2026-11-09 (corrallm-2c):** after the v0.2.1 deploy, 5,995 remote
  requests (aw4, anthropic-claude-sonnet-5-5, chat completions, 5,975 × 200, no
  reasoning_effort) recorded no fact; /v1/models has no `capabilities` yet.

### Live PDF to Claude through corrallm
corrallm (v0.24.0 upgrade, `1fc9519`) passes a PDF part to Claude natively and converts it for other backends. Covered by integration tests only; no live check that Claude receives a `document` block.
- **Resume condition:** a caller with Anthropic budget or a claude sub-* login sends a PDF through corrallm.
- **Waits on:** systems (budget or a login).
- **Evidence 2026-11-06:** the anthropic daily budget was spent and the sub path needed a login; corrallm-12 checked Swift text conversion and chandra vision live, not Claude.

## Voice

### Voice conversation: barge-in + phrase splitter (parked 2026-11-17)
- **resume condition:** a host needs voice (an STT/TTS loop driving a Session). **waits on:** a decision (Carl, 2026-11-17: icebox for now). Design below is complete enough to start from; the blocking questions in it were never answered.
Carl: "io listen events that have stt stream input audio that feeds a model", "Conversation." Design only; no code before Carl's OK.
- **split:** the host owns audio, the STT/TTS sockets (WebSocket client is host-side; no provider needs extensions or subprotocols server-side), endpointing, playback position, echo cancel. agentkit owns the turn: a final transcript is a pending user Entry, end-of-turn starts `Turn` (batching collects all pending), barge-in cancels it.
- **found (2026-11-14, code trace):** a canceled stream persists nothing: `streamChat` returns partial text + error, the caller returns at `agent/session.go:449` before the `Append` at :504; reasoning and usage are lost too. `OnAssistantToken` (:42, :986) already gives the host each text delta. No Entry field marks a cut.
- **piece 1, barge-in:** host cancels with `context.WithCancelCause(ctx)` → `cancel(agent.Interrupted{Heard: n})`. `n` = bytes of reply text (as streamed through `OnAssistantToken`) the user heard. Session persists `content[:n]` as the assistant Entry (cut back to a rune boundary), drops reasoning-only and partial tool calls (same rule as truncated arguments), ends `TurnInterrupted`. A plain cancel keeps today's behaviour. How the host gets `n`: ElevenLabs gives per-char `alignment` (`charStartTimesMs`); OpenAI Realtime, Deepgram Aura and Kokoro give none, so the host counts played audio per phrase (whole phrases heard + estimate inside the current one). OpenAI's own `conversation.item.truncate{audio_end_ms}` is the same idea server-side.
- **piece 2, phrase splitter:** stdlib-only, text in, speakable phrases out: split at sentence end, then clause marks past a min length, hard cap; skip fenced code, strip markdown. Needed for whole-text TTS (Kokoro `/v1/audio/speech`, Aura `Speak`+`Flush`). ElevenLabs buffers itself (`chunk_length_schedule` [120,160,250,290]), so there it only sets flush points. Each phrase carries its byte range in the reply, which is what makes `Heard` countable.
- **optional, speculative turn:** Deepgram Flux only (`EagerEndOfTurn` / `TurnResumed` / `EndOfTurn`, needs `eager_eot_threshold`; +50–70% LLM calls per Deepgram). Host starts `Turn` on eager, plain-cancels on `TurnResumed`. Problem: `ClaimPending` already marked the eager transcript shown; the host must replace that user Entry with the final one. Not designed.
- **risks:** `Heard` is an estimate for every provider but ElevenLabs; too high and the model believes it said something unheard. Echo of our own TTS read as user speech triggers false barge-in (host). Split phrases break mid-number or abbreviation ("e.g.", "3.5").
- **blocking decisions (Carl):** (a) where "io" lives (aw4 events, `/para io`, new), which names the first host; (b) the marker for a cut reply: a new `Entry` field (e.g. `Interrupted bool`, the model sees nothing) vs. a following `KindNotification` "user interrupted after: …" the model sees; (c) splitter location: new package `speech/` vs. `llm`; (d) `Heard` in bytes of text (proposed) vs. runes vs. a string prefix.
- **optional extensions:** speculative turn; a reasoning-delta hook beside `OnAssistantToken`; stdlib WebSocket client in agentkit (icebox unless two hosts need it).

### ⏸ mcpmgr outbound request-id hook (2026-11-27)
- **what:** `mcpmgr.WithRequestIDFunc(ctx, func(id json.RawMessage))`, called once a tools/call id is allocated (stdio + http), so dun can route mcpshell's `host/call` `evalRequestId` to the session whose eval it belongs to.
- **status:** Carl approved (2026-11-27). dun-2a then said hold: its pilot (exec moved into eval) showed no gain on Qwen.
- **resume condition:** dun-2a (or Carl) says the exec-in-eval line continues. Capacity: a decision (Carl, via dun).
- **evidence:** dun-2a message 2026-11-27; outbound ids already tracked for cancel in `mcpmgr/jsonrpc.go` `call()` and `mcpmgr/http.go` (6f52d0d).

### ⏸ isolation: per-box GPU memory and compute caps on a shared card (2026-12-13)
- **what:** limit a box's GPU memory and compute share on a card it shares with other boxes (NVIDIA MPS:
  `CUDA_MPS_PINNED_DEVICE_MEM_LIMIT`, `CUDA_MPS_ACTIVE_THREAD_PERCENTAGE`, an MPS control daemon per card).
  v0.50 ships `Spec.GPUs` (device-node scoping, `dev.gpu-scoped`), `GPUExclusive` (refuses a card a box or a
  host process holds), per-box GPU memory in Usage, and NO limits.
- **status:** Carl: "interesting, but for later" (relayed by corrallm, 2026-12-13; corrallm's plan/icebox.md
  has the same entry).
- **resume condition:** Carl asks for it, or a consumer needs two tenants on one card with a memory bound.
- **notes:** MPS changes the failure model (a fault in one client can take the card's other clients with it)
  and needs a per-card daemon the host owns; MIG is the hardware alternative, also out of scope.

## isolation v0.50 deferrals (release gate, 2026-12-13)

Each is in `plan/v0.50-findings.md` as deferred. None leaves a guarantee claimed that does not hold: each fails
closed (refused, `ErrNotImplemented`, or a claim not made), and where a user is exposed meanwhile the caveat is in
docs/isolation-security.md.

### ⏸ Fleet: forward `host.profile` and `host.move`; moves between hosts
- **what:** the fleet's sessionHost and Manager implement neither `UpdateProfile` nor `MoveWorkspace`, so both
  answer `ErrNotImplemented` for a fleet box (design §20 "Not in it", §22 "Open"). A move between two hosts (two
  members) is not built either (both boxes on one LocalHost), and a pushed tree inside a named mount is copied, not
  referenced (the plan does not know the mount's path).
- **resume condition:** a consumer (dun, aw4) updates a profile or moves a workspace on a box it got from a fleet
  Manager.

### ⏸ The typed grant denial across a link
- **what:** `Decision.Err` (a `*trustisolation.GrantDeniedError`: Resubmit, Request) and `Resubmitting(ctx)` are
  in-process; a `RemoteHost` caller gets the `ErrDenied` text (design §21 "Not in it"). Carry the request id and
  Resubmit in the wire error and a resubmission field in the call.
- **resume condition:** a remote caller (dun's daemon over a link) needs to refine and resubmit a denied loosening
  rather than file a new one.

### ⏸ Broker follow-ups
- **what:** `network: broker` as a profile item and `net.broker` as a guarantee (v0.50's profile hashes are frozen,
  so the next revision); a test that measures the broker in docker and lima boxes (the kind table says "not
  measured"); per-route rate limits; routes from `HostPolicy` (the host owner's file) as well as
  `LocalHostConfig.Broker` (docs/isolation-broker.md "Follow-ups").
- **resume condition:** the next profile revision (for the item); a consumer runs a broker route in docker or lima
  (for the measurement, before that consumer relies on it); a host owner asks to configure routes in the policy
  file.

### ⏸ paranoid on Linux, and paranoid's file secrets
- **what:** paranoid needs a VM kind, and lima is the only one, so paranoid is unavailable on every Linux host
  (a layer adding `kinds: bwrap` is the way round). Its "files, removed after first read" is not built, so paranoid
  denies file secrets as well as env (docs/isolation-profiles.md "Safe readings").
- **resume condition:** a Linux VM kind (firecracker, a lima-on-Linux driver) is built, or a consumer asks for
  paranoid on Linux; for the files: a consumer needs a secret in a paranoid box.

### ⏸ Stop the expiry timers at release
- **what:** a `Decision.Until` expiry and a grant layer's expiry are clock timers that are not stopped when the
  box is released (`seccomphost.go`, `profilehost.go`); one that fires finds the box gone. Box ids are never reused
  within an instance, so it cannot act on another box. The cost is a timer held until it fires (the approval's own
  window: a trust grant's is at most `Hooks.MaxGrantTTL`, 24h by default).
- **resume condition:** a host acquires and releases boxes with timed grants fast enough that held timers show in
  its memory, or the next change to either file.

### ⏸ Carry a move's push record across a handover
- **what:** the host's record of the `.git` entries and links it pushed (movepristine.go) is not in
  `BoxHandover`, so after a keep-boxes handover a move refuses a pushed tree's `.git` rather than carry it (fails
  closed, docs/isolation-security.md "Moving a workspace").
- **resume condition:** a consumer moves a workspace whose pushed tree has a `.git` after an upgrade.

### ⏸ A client drop through a fleet Manager
- **what:** a client drop at a ServeHost serving a fleet Manager reaches the member as a Close, so its jobs run on
  (the Box interface has no drop; design §8 "Known limit"). Needs drop propagation through fleetBox.
- **resume condition:** a consumer serves a Manager through ServeHost and relies on a drop killing jobs.

### ⏸ `SecretRef.Broker`
- **what:** reserved in v0.50 (design §9): a ref with Broker is refused (`ErrNotImplemented`). The egress broker
  (`Spec.Broker`) is how a box uses a credential it never holds; this would bind one secret ref to a route.
- **resume condition:** a consumer wants a route's credential named by a SecretRef rather than by the route's
  Authorize hook.

## trust

### ⏸ `trust exec --grant <id>`: run an admitted proposal's action from the CLI (2026-12-13)
- **what:** a CLI form of the proposal consumer for non-Go consumers (shell, cron): claim an admitted
  proposal (KindProposal, trust/proposal.go), verify it by the pinned proposal key, run its bound action,
  report the result. It claims ONLINE, as `trust exec` does today, so Revoke holds; it never runs a grant
  offline from a file.
- **status:** Carl's idea, deferred by Carl.
- **resume condition:** a consumer without Go code needs admitted proposals (the first consumer is Go and
  calls `trust.ClaimProposal` / `trust.ReportProposal`).

### ⏸ ExecProposal: claim + fn + always-report wrapper (2026-12-13)
- **what:** `ExecProposal(ctx, link, id, fn)`: `ClaimProposal`, run fn with the verified action, and
  ALWAYS `ReportProposal` (fn's error and a panic as a failed result, then re-panic; the report on a fresh
  short ctx when ctx was canceled after the claim), over the two primitives in trust/proposal.go.
- **status:** Carl: "maybe icebox for wrap" (2026-12-13). A draft was written and removed.
- **resume condition:** a second consumer repeats the claim/report pattern.

### ⏸ A stock product-signing agent (2026-12-13)
- **what:** `trust serve` sets no `Signers` (the root module cannot import trust/minisign), so the stock agent
  refuses every KindSign ask (`ErrForbidden`); signing needs an embedder's `trust.Agent{Signers: ...}`. A
  `trust-sign serve` (in the nested module) would be the stock one.
- **resume condition:** someone wants product signing from the local agent without writing an embedder.

### ⏸ Check `ReservedEnvName`'s ruby entries against ruby(1) (2026-12-13)
- **what:** the interpreter names in trust/grant.go's reserved list cite ruby(1)'s ENVIRONMENT, but they were
  written without a ruby man page on the machine. Since secreview-4 C1 a secret is set only as
  `TRUST_SECRET_<NAME>`, so the list is a second wall and a missed name exposes nothing.
- **resume condition:** a machine with ruby (and its man page) is at hand; diff its ENVIRONMENT section and
  RubyGems' and Bundler's documented variables against the list.

## Key rotation by a signed key list

Hosts pin a VERSIONED key list (keys, scopes, optional per-key expiry). A host
accepts a new list only if a key it already pins signed it, and only a key whose
scope has a new `keys` permission (the device key; never the server's). The
version is monotonic, so an older list can't be replayed to bring back a retired
key. Hosts pick the list up at their next claim. Rotation: sign a list that adds
the new key, switch trust to it, sign a list that drops the old one. A FROST
device key re-shares with its public key unchanged, so no host changes. The first
list is still placed by hand. Today rotation is a hand edit of every host's
exec.json `keys` (and every consumer's TrustKeys).

**Two phases, never one (iodesystems/trust's lockout, 2026-12-14).** trust
started a new external root key and, at the same restart, denied root to the old
key; hz still pinned only the old key, so the first device-signed grant (the
re-pin itself) was "not pinned" and no root run could reach hz without
break-glass. So: (a) hosts pin old + new first, while the old key can still
grant (the re-pin is the old key's last signature); (b) only then narrow or drop
the old key. Tooling: claims report the host's pins hash, and the Authority
refuses (or warns at start) to narrow a key whose replacement no host has yet
claimed under; the signed key list above is phase (a) by construction.

**Resume:** scheduled by Carl for Tuesday night, 2026-12-15, after v0.50.

## isolation-provider-aws (design §10c)

A nested module providing fleet machines on AWS (its own go.mod, like
trust/minisign, so the root stays dependency-free). Not built for v0.50 (Carl,
2026-12-14); building and testing it needs AWS spend, which needs Carl's OK.

**Resume:** when a consumer needs cloud boxes, with Carl's OK for the spend.

## WorkspaceSpec.Parent

A workspace derived from another (today `ErrNotImplemented`). Not built for v0.50
(Carl, 2026-12-14).

**Resume:** when a consumer needs nested workspaces.

## KindSeatbelt (macOS sandbox-exec boxes)

The kind is a stub; Mac boxes go through lima. Not built for v0.50 (Carl,
2026-12-14).

**Resume:** when Mac boxes must run without a VM.
