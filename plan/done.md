# agentkit — done

> Archive of completed work, moved verbatim from `plan/plan.md` (2026-11-06).
> Active work: `plan/plan.md`. Deferred work: `plan/icebox.md`.
> Marks changed on move, nothing else: `files`, money and limits, MCP OAuth and
> Slice 9 were marked ◐ but are shipped, merged to main and in tags up to v0.24.0.
> Two entries are named "Slice N" (audio/video/files; fair-share tickets). The names are
> kept as written. Slice-level "Not done (icebox)" / "Known limits" notes stay inside
> their entries below.

> Shipped: the profile gaps, trust gaps (phase A lib + exec/init/queue) in v0.53.0 (2026-12-16); corrallm generation lookup in v0.52.0 (2026-12-16); the v0.51 release entry closed with v0.51.0 (2026-12-15). Moved from plan.md 2026-12-23; marks changed, nothing else. Their "next" lines that name dun are dun's to do.
### ✅ isolation profile gaps for dun (2026-12-16, `isolation-profile-gaps` merged; `isolation-profile-gaps-2` off `dev`)
dun adopted profiles at dun main 3f1cb567 (`internal/isoprofile`) and reported three gaps.
- **built:** `ProfileStamp.Ref`, `VerifyStamp` (`*ProfileHashError`), typed `*ProfileRefError` (`ErrUnknownProfile`, `ErrUnknownProfileRevision`) from `ParseProfileRef`/`LookupProfile` (isolation/profilestamp.go). `CompareProfiles` → `ProfileComparison` per dimension by content over both vocabularies, symmetric, reusing `itemChanges` (now `profileChanges`' item loop) and `syscallChanges` (+ the filter default as item `default`) (isolation/profilecompare.go). `HostPolicy.MinimumProfiles` (every entry binds; branch `-2`) → `*ProfileFloorError` (a breach per minimum broken) at applySpecProfile (Acquire, Resolve, a move's B, fleet members), judgeProfileUpdate (asked and the approver's answer, before the ops), updateSyscallsLocked (asked and stored policy) (isolation/profilefloor.go). Branch `-2`: the zero stamp is no profile, the loosest (no host default exists; it lacks the never-negotiable rules), in `CompareProfiles` and the floor. Both new errors cross the link typed. Tests: profilestamp_test, profilecompare_test, profilefloor_test, profilefloor_linux_test (Acquire, UpdateProfile owner + grant, UpdateSyscalls, move), fleet forwarded update, trustisolation (trust never asked). Docs: docs/isolation-profiles.md "Stamps, comparisons and the host's minimum", isolation-security.md; call-outs `plan/release-v0.53.md` §0.
- **next:** review; merge to `dev`; dun drops `isoprofile.Verify`/`Direction`'s revision rule for `VerifyStamp`/`CompareProfiles` (None as the zero stamp) and sets `MinimumProfiles`.
- **risks:** under a minimum a profileless Spec is refused (not defaulted to the minimum); a handover successor does not re-judge adopted boxes against its minimum.
- **blocking decisions:** none.
### ✅ trust gaps for dun, phase A lib (2026-12-16, merged to `dev`)
Phase A of the keypart design (dun's gap list, dun `docs/decisions.md` ~8505-8519), root only, no new deps.
- **built:** A1 `trust.LooksSecret` + `CheckDecisionReason` (`ErrReasonSecret`, wire `reason_secret`) on every decision path and the agent's handlers before the code is spent; decisions only, not asks (iodesystems/trust does the same); vectors `trust/testdata/looks-secret-vectors.json`. A2 `Decision.Key` through `pick(ctx, o, want)`, Draft/ApproveSigned/Decide, proposals (fixed at the ask), `KeyListDraft(ctx, keys, signer)`, the wire. A3 `NewFileStore` / `NewFileRotation` (flock on `path.lock`, second opener refused: `ErrStoreBusy`), with a Store conformance suite over MemStore and FileStore. A6 `DialOptions.Conn` (rawURL may be "" with it). Docs: docs/trust.md; notes: `plan/release-v0.53.md` §0.
- **built (branch `trust-gaps-lib-2`, after dun checked the API):** `DialOptions.Conn` returns a `securelink.Conn` (message-framed; a byte stream is wrapped with `FrameConn` by the caller; `PeerUID` with it is ErrInvalid); `MemStore.Import` seeds an empty store in one save (rotation needs none); `OpenFileStoreReadOnly` (no lock, reads per call, `ErrReadOnly`).
- **next:** review and merge `trust-gaps-lib-2` to `dev`; the other phase A items (A4 ExecConfig export, A5 `--init --json`, A7 `--drain`/`--watch`) are a parallel branch in cmd/trust.
- **risks:** LooksSecret refuses a legitimate reason with a long mixed-case token (accepted; the error says to rephrase). FileStore writes the whole file per change (O(requests); Sweep bounds it).
- **blocking decisions:** none (design §5 Q5 `Decision.Key` and Q6 decisions-only taken as recommended).
### ✅ dun's trust gaps 3/4/5: exec config, init JSON, the queue (2026-12-16, branch `trust-gaps-exec` off `dev`)
dun `docs/decisions.md` "agentkit gaps"; design `keypart-design.md` §4 gaps 3/4/5.
- **built:** `trust.ExecConfig`/`ExecAllow` moved into package trust (trust/execconfig.go) with `ParseExecConfig` (strict), `Defaults(hostname)` (reads nothing), `Validate(ExecValidation{Hostname, RequireQueue})` (checks a defaulted copy, never mutates; now also `trust_link` hex and `timeout` at load; RequireQueue for drain-driven hosts, dun's note 5); ownership/root-path/legacy pin read stay in cmd/trust. `trust exec --init --json` prints one `trust.ExecInit` (with `queue`; a stderr notice when none). `trust exec --drain DIR` / `--watch DIR` (cmd/trust/queue.go; inotify on Linux, poll elsewhere): an entry is a file named by the grant id, empty or holding it, ≤128 B; Lstat + O_NOFOLLOW|O_NONBLOCK + fstat match, removed before execGrant; as root DIR = exec-link.json's new `queue` field only. Security argument: docs/trust.md "The queue". Call-outs: `plan/release-v0.53.md` §0.
- **next:** merge to `dev`; dun replaces trust-drain.sh with `trust exec --drain` (adding `"queue"` to the exec-link.json it writes), its `ExecLink` mirror with `trust.ExecConfig`, its text parse with `--init --json`.
- **deferred:** `trust exec --serve` (trust pushes approved runs over the link, no queue): needs a new RPC (a host-side subscription on the link) and a decision on who holds the connection open; not started.
- **risks:** a config that loaded with a bad `trust_link` or `timeout` (exec refused at the first grant) now fails at load, `--init` included.
- **blocking decisions:** none.

### ✅ corrallm generation lookup + reply identity (2026-12-15, branch `corrallm-generation` off `dev`)
corrallm v0.4.0-13-g12f88be stamps `provider` (= the served member) on every reply body and answers `GET /api/v1/generation?id=` (body id or ticket) on its root.
- **built:** `Client.Generation` asks corrallm once a corrallm header was heard or `Client.Gateway = GatewayCorrallm`; `ErrNotOpenRouter` → `ErrNoGenerationAPI`; `*GenerationError` (huma or OpenRouter message); `GenerationStats.API`/`APIType`/`FinishReason`/`NativeFinishReason`, `ProviderResponse.ID`. `joinProvider` does not double a provider equal to served (direct corrallm keys stay "member"), `routeMismatch` ignores that stamp. Tests: llm/generation_corrallm_test.go. Docs: docs/features.md, plan/zdr-and-routes.md, CLAUDE.md.
- **built (dun's request):** `Client.Gateway` opt-in: a gateway that enforces OpenRouter's `provider.zdr`/`data_collection` gets them on any dialect instead of a refusal; `zdr_unavailable` (403 either corrallm shape, or a stream event) is `*DataPolicyError{Reason}`, not retried; the context probe is gated as a chat and carries the fields; tokenize/count stay AccountZDR-only. Tests: llm/datapolicy_gateway_test.go.
- **next:** merge to `dev`; ship in v0.52 with `plan/release-v0.52.md` §0.
- **risks:** a corrallm member whose name equals the upstream's provider name (case ignored) is keyed as the member alone. (The stream pin check reading served at the first naming chunk holds: corrallm confirmed the member arrives first.)
- **blocking decisions:** none.

### ✅ v0.51 release (2026-12-15; v0.50.0 never tagged)
- **next:** the RC (`release/v0.51.0-rc.X`, `v0.51.0-rc.N`), then dun and aw4 approve, then Carl; tag `v0.51.0`, then `trust/minisign/v0.51.0`.
- **risks:** `plan/release-v0.51.md` "Docs vs code: fix before tagging" lists the doc drift still to check.
- **blocking decisions:** Carl's sign-off.
### ✅ A client drop through a fleet Manager (2026-12-15)
- A client drop at a ServeHost serving a fleet Manager is now a drop at the member, exactly as for a client of
  the member's LocalHost: jobs killed unless Spec.Reattach, the box kept for its orphan timer. A clean Close is
  still a close. Design §8 "As built (Reattach)"; findings N22.
- `isolation.Dropper{Drop() error}` (drop.go), optional on a Box, and `DropBox` (Drop, else Close), which
  ServeHost's teardown calls. LocalHost handle: `dropLink` became `Drop`. RemoteHost box: `Drop` sends `box.drop`,
  served as the link ending under that handle. fleetBox and the fleet's member root box forward Drop.
  dun and aw4 need no change (neither wraps a Box it serves).
- The member losing the Manager was a drop already; unchanged.
- Tests (fleet/clientdrop_test.go, a served Manager and a directly served LocalHost side by side), mutation-checked.
- The icebox entry, as it was:

> ### ⏸ A client drop through a fleet Manager
> - **what:** a client drop at a ServeHost serving a fleet Manager reaches the member as a Close, so its jobs run on
>   (the Box interface has no drop; design §8 "Known limit"). Needs drop propagation through fleetBox.
> - **resume condition:** a consumer serves a Manager through ServeHost and relies on a drop killing jobs.
### ✅ Media priced by kind in token estimates (2026-12-15)
- `llm.PartTokens(part, PartTokenHints{Dialect, Model, Text})` + `llm.ImageTokens`, `llm.ImageSize` (llm/parttokens.go): images by header dimensions through Claude's 28px-patch formula at its tier (4.7+: 2576/4784, else 1568/1568; docs vision + vision-coordinates, read 2026-12-15) or OpenAI's tile/patch tables (images-vision, read 2026-12-15); audio/video by duration (WAV, mp4 `mvhd`, else size); PDFs by pages. agent's `mediatokens.go` moved there; `agent.ImageTokenEstimate` removed; `agent.MediaEstimator` / `PartEstimator` name the endpoint.
- Behavior change on the shared path: the default estimator counts a large image more than the old flat 1,600 (1568² 3,136; URL 14,364) and a small one less (200² 64): folds/LOD sooner on large-image contexts, later on thumbnails. docs/features.md §8.
- Shim: `EstimateTokens` prices image/document blocks (branch estimate-media-tokens, 2000ec7, untagged; agentkit stays on v0.7.0).
- The icebox entry "Images in tool results" was already done in v0.42.0 (`llm.ToolResult`, per-endpoint tool media) and is removed; the aw4 and shim entries are narrowed.
### ✅ Key rotation: the chain, and trustisolation's own refresh (2026-12-15)
- Closes two known gaps of docs/trust.md: "trustisolation does not refresh its ring by itself" and "only the newest list is served".
- trust: lists published one version at a time; `Hooks.KeyListHistory` (default 256) kept by `RotationStore` (`KeyLists(after, limit)`, `PutKeyList(..., keep)`); `Authority.KeyLists` / `Client.KeyLists` (`KeySource`) serve `KeyChain{lists, more}` (bound `MaxKeyListChain` 64); `KeyRing.AcceptChain` + `RefreshRing` walk it (a contiguous refusal stops; a gap may be bridged, else `ErrKeyListGap`: re-pin by hand); `RunClaim.KeyLists` (`key_lists`) replaces `key_list`, the chain after the host's last reported version. `*NotPinnedError{Kind, Key}`.
- Guard: the signer rule is met by a recent host that can follow the chain after this publish's prune (`Authority.followers`); the replacement rule never relaxes (a list is not trust's signing keys). hz lockout test unchanged and passing.
- trustisolation (keys.go): `Options.KeySource` (default: the Trust if it is one), refresh at New, on a `*NotPinnedError` (one per key id per `KeyRefreshEvery`, one per `KeyRefreshEvery/6` overall, singleflighted), never on `ErrOutOfScope`; `OnKeyRefresh`.
- Wire change for iodesystems/trust: `trust.keylist {pins?, after}` → `{lists, more}` (was `{list}`); `run.claim`'s `key_list` → `key_lists: {lists, more}`; publish refuses a version other than current+1.
### ✅ Broker-only boxes: `network: broker` as a profile item, `net.broker` as a guarantee (2026-12-15)
- From the icebox's "Broker follow-ups" (the rest stays there: the lima run, per-route rates, HostPolicy routes).
  Profile revision v0.51: v0.50's tables, plus the network item `unbrokered`. A layer's `add.network.deny:
  [unbrokered]` makes a box broker-only: its default network is none, every other way out is refused, a Spec with
  no route is refused, and `net.broker` is required. The guarantee is claimed per box (`brokerClaim`, the last step of
  `forBox`) with net.policy's provenance. The vocabulary is a revision's and is in the hash from v0.51 on; v0.50's
  hashes are unchanged. A bare name now means v0.51.
- docs/isolation-profiles.md "The broker-only network", docs/isolation-profiles-changelog.md v0.51,
  docs/isolation-broker.md "Broker-only boxes", design §21c "Broker-only boxes".
- Tests mutation-checked: isolation/profilebroker_test.go, isolation/profilebroker_bwrap_linux_test.go,
  TestProfileRevisionHashesAreStable (both revisions pinned).

### ✅ Key rotation by a signed key list, in two phases (2026-12-15)
- Carl scheduled it for 2026-12-15, after v0.50 (not on the release branch). docs/trust.md "Rotating keys".
- `trust/keylist.go`: `KeyList` (`{v,kind "keys",version,keys,issued_at,key}`, canonical, strict `ParseKeyList`) signed under `DomainKeys` ("trust keys v1\n"); scope kind `keys` (never covered by `*`; not in any default scope or DomainSigner default); `Pin.NotAfter` + `Pins.At(now)`; `Pins.Accept(canon, sig, after, now)` (signer pinned for keys, strict, version > held: `ErrRollback`); `KeyRing` (bootstrap + accepted list, persist-before-take); `PinReport`/`PinsHash`.
- `trust/rotation.go`: `RotationStore` (`Hooks.Rotation`, `NewMemRotation`), `Authority.KeyListDraft`/`SignKeyList`/`PublishKeyList(ctx, canon, sig, Override)`/`KeyStatus`/`ReportPins`; `RunClaim.KeyList`; wire `trust.keylist`, `trust.keylist.draft|publish|status` (owner); run.claim/run.report carry `pins`. The guard (`ErrRotation`): a list that narrows/drops a key, and a start whose signing keys changed (`Hooks.RotationOverride`, `Hooks.RotationWindow`), wait for every recent host to pin the replacement; overrides audited `rotation.override`.
- exec: bootstrap pins REPLACED by the accepted list (`key_list`, /etc/trust/keylist.json, atomic, root dir checks); the claim's list is taken BEFORE the grant is checked. `Dial` refuses only a trust holding none of the pins. trustisolation `Options.Keys`. CLI `trust keys draft|publish|status|show`, `trust pubkey --kind keys`.
- Tests mutation-checked: trust/keylist_test.go, trust/rotation_test.go, cmd/trust/keylist_test.go (the hz lockout reproduced and prevented), isolation/trustisolation/keyring_test.go.
- The icebox entry, as it was:

> ## Key rotation by a signed key list
>
> Hosts pin a VERSIONED key list (keys, scopes, optional per-key expiry). A host
> accepts a new list only if a key it already pins signed it, and only a key whose
> scope has a new `keys` permission (the device key; never the server's). The
> version is monotonic, so an older list can't be replayed to bring back a retired
> key. Hosts pick the list up at their next claim. Rotation: sign a list that adds
> the new key, switch trust to it, sign a list that drops the old one. A FROST
> device key re-shares with its public key unchanged, so no host changes. The first
> list is still placed by hand. Today rotation is a hand edit of every host's
> exec.json `keys` (and every consumer's TrustKeys).
>
> **Two phases, never one (iodesystems/trust's lockout, 2026-12-14).** trust
> started a new external root key and, at the same restart, denied root to the old
> key; hz still pinned only the old key, so the first device-signed grant (the
> re-pin itself) was "not pinned" and no root run could reach hz without
> break-glass. So: (a) hosts pin old + new first, while the old key can still
> grant (the re-pin is the old key's last signature); (b) only then narrow or drop
> the old key. Tooling: claims report the host's pins hash, and the Authority
> refuses (or warns at start) to narrow a key whose replacement no host has yet
> claimed under; the signed key list above is phase (a) by construction.
>
> **Resume:** scheduled by Carl for Tuesday night, 2026-12-15, after v0.50.

### ✅ `ShaperPolicy.FoldKeepPct` — a fold keeps the newest entries up to a band (2026-11-18)
- dun-bf: a real fold took 281k → 8.75k (folds everything older than the fixed PreserveLast* tail). Carl approved dun's proposal with review changes. `foldKeep` keeps the largest newest suffix whose prompt (prefix + SummaryCap(SummaryMaxTokens) + pinned + suffix, no LOD) fits FoldKeepPct% of target; pristine tail is the minimum; widened by `keepCallsWithResults`; falls back when the widened suffix overshoots or nothing new would fold. 0 = today's fold exactly.
- `CompactionInfo.KeptCount`, `KeptTokens`, `TokensAfterFull` added; `TokensAfter` unchanged (still what the next build sends). dun sets 55; dun's simulation 295k → 148k (53%).
- Tests: `agent/shaper_foldkeep_test.go` (6). Cost: folds come more often (next after ~45% growth, not ~90%). Not checked live.
- Parked: mid-stream SSE error typing + retry on local branch `sse-stream-error` (956dcec); Carl: no good logs yet.

### ✅ Mid-stream SSE errors: typed, retried before output (2026-11-18)
- Carl saw `agent: chat: JSON error injected into SSE stream` once from llm.iodesystems.com (aw4 issue i_1m7rqbptp6z6f22q6jgff8, project dun; model not confirmed). The text is the endpoint's; llm kept only `error.message`.
- `llm.StreamError{Message, Code, Type, Param, Metadata, Raw, RetryAfter}` + `StreamChunk.StreamErr` / `Err()`; agent wraps it with %w. `Client.pumpStream` retries a `Retryable()` error (429/5xx code, or overloaded/rate limit/unavailable/resource_exhausted) that arrives before anything was forwarded, within RetryBudget, jittered; `RetryStream` events. Usage/observation fire once per call.
- Open: the real event's payload is not captured; if it has no retryable code or word, it is returned typed, not retried.

### ✅ Mid-turn user words land after the round's tool results (2026-11-18)
- dun-bf asked (Gemini via OpenRouter ignores text inside a functionResponse); Carl approved. A host interjects by saving a pending `KindUser`; Turn claims it at the next loop iteration. Bug fixed: entries sort by CreatedAt and a result is stamped when the tool ends, so words typed mid-tool rendered between assistant(tool_calls) and its result. `groupMessages` now holds user/notification/compaction entries until the open calls are answered (`RenderOptions`; Shaper render and prefix fold agree).
- Fallback, off by default: `ShaperPolicy.FoldUserIntoToolResult` / `RenderOptions.FoldUserIntoToolResult` (no Shaper: `DefaultContextBuilderWith`) folds a TEXT user entry after tool results into the last result; an entry with Parts stays a user message.
- Shim v0.5.0 already puts the text after the tool_result blocks in one user turn (`TestMessagesAPI_UserAfterToolResultSharesTheResultsTurn`). Tests: `agent/interject_test.go` (8). The pristine-tail cut keeps calls with results by ToolCallID (`keepCallsWithResults`), so an interleaved user entry does not orphan a result. Not checked live.

### ✅ Effort scale in agentkit (2026-11-18)
- Asked by dun-bf; design `plan/effort-design.md`; Carl took every recommendation (lower-first clamp; OpenRouter native effort; budgets 512/1024/4096 llama, 1024/4096/16k/32k/64k anthropic; old fields removed; no Gemini dialect).
- `llm/effort.go`: `Effort` (unset, none..max), `EffortFor`/`EffortSupport` (pure) + `Client.Effective`/`Client.EffortSupport`, `EffortChoice{Wanted, Effective, Native, Reason, Cause}`. `ChatOpts.Effort` replaces `ReasoningEffort`/`EnableThinking`. `Translation.Reason`, `Key:"effort"` per request when the level or its budget changes. `agent` `reasoningOff` → `EffortNone`.
- Audit (opus) found 4, all fixed: effort refusals and `reasoning.off` bind only effort-field dialects (thinking_only binds all); anthropic budget kept below max_tokens (else none, reported); `ReasoningBudgetTokens` is a cap (min), unset + budget byte-identical; one record snapshot per request (`translateWith`). `thinkingOnlyRe` matches "mandatory".
- Not checked live: xhigh on OpenRouter/Anthropic, max on the Messages API. Breaks callers of the removed fields at compile time (dun `applyEffort`; check autowork3/aw4/corrallm).

### ✅ Split prefix fold, `IsFold`, thinking-only off forms (2026-11-18)
- dun-bf, Carl approved all three. (1) A fold too big for one request now sends its FIRST request as the session prefix with the key (`prefixCut`: the head that fits beside the session's system + tools, never ending on a tool call); later stages are worker-prompt. dun's test showed the split fold is the common case, so v0.33.1 left most folds uncached. The size check now counts the session's system and tools, not the worker prompt. (2) `agent.IsFold(ctx)` marks every fold request's ctx; dun matched the system prompt. (3) `translate` drops `enable_thinking=false` and `reasoning_budget_tokens=0`, and rewrites `reasoning.enabled=false` to the lowest effort, when the record says `reasoning.thinking_only` (Gemini behind llm.iodesystems.com refused all three forms).
- Tests: `TestSplitFoldFirstRequestCarriesPrefixRestStage`, `TestPrefixCutKeepsToolExchangesWhole`, `TestPrefixCutCountsSessionTools`, `TestIsFoldMarksEveryFoldRequest`, `TestThinkingOnly*` (4) and `TestEmptyRecordKeepsOffForms` in llm.
- (4) The resend after a teaching refusal is now ON by default (Carl, option A): `Client.ResendOnRefusal` → `NoResendOnRefusal`. So the first request after a thinking-only refusal succeeds, and so does the reasoning-cut repair round. `TestThinkingMandatoryRefusalIsLearnedAndResentWithoutOffField`; off-path tests set `NoResendOnRefusal`.
- Known limits: pinned entries still cut the fold's cache match. Not checked live.

### ✅ Prefix fold sends the session's cache key (2026-11-18)
- `Shaper.SessionPrefix` (50fb94e, v0.33.0) sent the session's system + tools but no `PromptCacheKey`, so on OpenAI-shaped endpoints and corrallm the fold could miss the slot holding the prefix. Now `compactOldest` derives the session's current key (session id + newest marker before the fold) and the prefix path sends it; a `SummaryOpts` key wins; staged folds send none.
- Tests: `TestPrefixFoldSendsTheSessionsCacheKey`, `TestPrefixFoldKeepsHostSummaryKey`, no-key check in `TestStagedFoldKeepsWorkerPrompt`. Docs: features.md §8, CLAUDE.md mechanics.
- Known limit, not fixed: pinned entries are left out of the fold request, so the cache matches only up to the first pinned entry. Not checked live.
- dun waits on this tag to wire SessionPrefix.

### ✅ `files` — a mountable file toolset (2026-10-22, branch `files-tools`)

USER: dun had no file tools; wanted one "minimal, configurable, but efficient and
complete", modelled on aw4's without aw4's coupling. New package `files/` (llm +
stdlib; shells out to `rg`/`git` when on PATH).

- `New(Config)` → `Defs()` + `Wrap(dispatcher)` / `Dispatch`. Tools read, edit,
  write, grep, list (default), delete, move (opt-in); `ReadOnly`; names
  `file_read`… (`NamePrefix`; dots are refused by providers, so not `file.read`).
- Paths: `Under` refuses `..`, absolute-outside and symlinks whose target is
  outside (inside links followed; writes go to the real path).
- Hooks: `Resolve`, `Refusal` (reasons wrap `ErrEscape`/`ErrNotFound`),
  `AfterWrite`. Read-tracking per Toolset gates write's overwrite.
- grep: rg when on PATH else Go; git ls-files inside a work tree, else a walk with
  a gitignore matcher + skip list. rg/Go output byte-identical (parity test, both
  git and non-git trees).
- dun wires it on branch `files-tools` (worktree), building via a temp go.work.
- read takes `grep` (+ `context`, `glob`) on a file or a tree, lists a directory
  (list's params: `glob`, `sizes`, `max`), and notes size + "search it with grep"
  on a ≥64KB head/tail read (branch `fileread-grep`, for v0.14.0). The grep and
  list tools stay, unchanged. Why: dun benchmark 2026-10-27, a 218KB CI log
  tail-read (~5.8k tokens) where a grep returned 265 bytes.
- **next**: user tags v0.10.0; dun bumps.
- **risks**: rg ≥ 13 assumed for `--no-ignore-dot`/`--no-require-git`; an older rg
  fails and falls back to Go (counted in `rgFailed`). Not tried on Windows.
- **optional extensions**: a file outline tool (aw4's file.structure); a stale-read
  check (mtime since read) on write.

### ✅ Money and limits — `Usage.Cost`, `Usage.Limits`, `Client.KeyBudget` (2026-10-22, branch `llm-cost-limits`)

USER: "parse out any known cost/budget values". Verified against LiteLLM source
(common_request_processing.py, key_management_endpoints.py, schema.prisma),
OpenRouter, OpenAI and Anthropic docs — see `llm/cost.go` header comment.

- `Usage.Cost{Amount, Currency, Reported}`: LiteLLM `x-litellm-response-cost`
  (USD, non-streaming only), else `usage.cost` in the body (OpenRouter credits;
  LiteLLM stream with `include_cost_in_streaming_usage`; currency "" elsewhere).
- `Usage.Limits` (requests / tokens / input / output windows: Limit, Remaining +
  HasRemaining, ResetAt): `x-ratelimit-*`, `anthropic-ratelimit-*`, and both
  under LiteLLM's `llm_provider-` forward prefix. Gateway's own wins per window.
- `Usage.KeyBudget`: LiteLLM `x-litellm-key-spend` / `-key-max-budget` per call.
- `Client.KeyBudget(ctx)`: LiteLLM `GET /key/info`, OpenRouter `GET /api/v1/key`
  (effective_budget preferred); else `ErrBudgetUnsupported`, cached per
  base+key. Transport errors not cached. 5s per probe.
- `Client.OnUsage func(Usage)`: once per response (stream: before close).
- No request flag: OpenRouter's `usage:{include:true}` is deprecated, cost is
  always sent.
- **next**: user review → v0.9.0 (user tags); dun branch `llm-cost` consumes it.
- **risks**: OpenRouter credits↔USD not stated in docs (kept "credits"). LiteLLM
  reset header format undocumented (parser takes duration / seconds / RFC 3339).
  Team/user budgets in LiteLLM not read. Not tried against a live gateway.
- **optional extensions**: LiteLLM `x-litellm-key-remaining-{requests,tokens}-<group>`.

### ✅ MCP over OAuth/OIDC — per-request token + 401 retry (2026-10-22, branch `mcp-token-source`)

USER decision: dun must reach OAuth-protected MCP servers (Snowflake managed
MCP: RFC 9728 discovery; Superset: IdP JWT). Fixed `Headers` could not carry a
refreshed token without a reconnect.

- `MCPConfig.Authorization func(ctx) (string, error)` — asked per request,
  replaces a static Authorization; "" sends none. `json:"-"`.
- `MCPConfig.OnUnauthorized func(ctx, wwwAuthenticate string) error` — on 401,
  then ONE retry. Second 401 / no hook → `*UnauthorizedError`
  (`errors.Is ErrUnauthorized`, carries WWW-Authenticate). 403 unchanged.
  Concurrent 401s serialize on a one-slot gate; a request whose token already
  changed retries without re-running the hook.
- `mcpmgr/mcpauth`: WWW-Authenticate parser, RFC 9728 + RFC 8414/OIDC fetchers
  with path insertion, resource/issuer checks. No browser, no token storage.
- **next**: user review → release v0.8.0 (user tags); dun wires a token cache.
- **risks**: not tried against real Snowflake/Superset. Issuer compare tolerates
  a trailing slash only. DELETE on close is not retried.
- **optional extensions**: 403 `insufficient_scope` step-up; the GET stream.

### ✅ Turn lifecycle hooks — `OnTurnStart` / `OnTurnEnd` (2026-08-31)

Requested by aw4, which needs turn boundaries as events in its own log and a
reason it can key on without parsing error text.

- `TurnEndReason`: `reply`, `terminal_tool`, `max_turns`, `overflow`,
  `repetition`, `canceled`, `error`. `Failed()` splits the two clean exits from
  the rest.
- `Session.OnTurnStart(TurnStart)` fires once before the first chat round;
  `Session.OnTurnEnd(TurnEnd)` fires exactly once on every exit, carrying reason,
  err, rounds, usage and wall-clock duration.
- Why a reason and not just the error: the loop has six exits and two observable
  states. `terminal_tool` and `reply` BOTH return nil, so a host could not
  distinguish a session that closed deliberately from one that stopped talking.
- Reason is set at the exits that know it; the deferred reporter classifies the
  rest, so a `return` added later still reports something honest. Cancellation is
  classified from `ctx.Err()`, not from the error's text, because it arrives
  wrapped in whatever call failed.
- Tests: `agent/turnhooks_test.go` — both clean exits, max_turns, cancellation,
  a plain transport error (guards against classifying everything as canceled),
  and hooks-unset.
- `TurnEnd.Duration` is wall clock: it includes tool execution, client-side 429
  backoff, AND proxy queue time. The type comment says which lever recovers each.

### ✅ Compaction lifecycle — `OnCompactionStart` / `OnCompactionComplete` (2026-08-31)

Asked for by aw4, whose event log is append-only: it wants to store the fold's
SUMMARY as the record rather than flag the entries it replaced.

- `OnCompaction` renamed to `OnCompactionComplete`, and `OnCompactionStart`
  added. Compaction is the one thing that happens to a turn without anyone
  asking, and it costs a summarizer round-trip — with only a completion hook a
  host cannot say "this is compacting" while it happens; the turn stalls and the
  reason arrives after the wait is over.
- `CompactionStart` carries SessionID, TokensBefore, Target and Subsuming, so a
  host can render "folding 12 entries" rather than a spinner. Announced AFTER the
  decision is final — everything before that point can still find nothing to
  fold, and a start with no completion is worse than no start.
- `TokensBefore`/`Target` are passed IN from Build rather than recomputed: Build
  already measured the window to decide, and re-measuring would report a
  different number than the one that triggered the fold. The public `Compact`
  passes zeros — it was asked for, so no budget caused it.
- `CompactionInfo` gains `Duration`. It is the summarizer's round-trip: the part
  of a slow turn that is not the work, and the number that says whether folding
  is cheaper than the context it saves.
- dun updated for the rename (one line, `harness.go`); its suite passes.
- Tests: `agent/compactionhooks_test.go` — start pairs with complete, start
  carries enough to render before the summarizer returns (and asserts
  TokensBefore > Target, i.e. the numbers explain the fold), complete carries
  summary + duration, hooks optional.

### ✅ Server timing — stop billing callers for the queue (2026-08-31)

corrallm has stamped `X-Corrallm-Queued-Ms` / `-Load-Ms` / `-Upstream-Ttfb-Ms` on
every SERVED response for a while, precisely so a caller can subtract the
proxy's overhead from its own wall clock. agentkit read the ticket header and
ignored these, so the information was on the wire and thrown away.

- `llm.ServerTiming` parses the three headers; `Usage.Server` carries them;
  `Usage.WorkMS()` is latency minus overhead.
- `Reported` distinguishes "the proxy said zero" from "nothing told us". A plain
  OpenAI endpoint says nothing, and a confident zero there would let a host
  discount an overhead it never measured. WorkMS falls back to the full latency
  in that case — unmeasured overhead counts as work.
- TTFB is deliberately NOT overhead: it is the model's prompt-eval latency, which
  is execution.
- `TurnEnd.ServerOverheadMS` sums it across the turn's rounds, with
  `ServerTimingSeen` carrying the same known/unknown distinction.
- Tests: `llm/servertiming_test.go` (parse, absent≠zero, malformed ignored,
  WorkMS floors at zero), `llm/servertiming_wire_test.go` (headers survive an
  actual HTTP round-trip into Usage; a plain endpoint reports nothing),
  `agent/turnhooks_test.go` (sums across two rounds; does not invent overhead).

### ✅ Slice 1 — extraction + neutral contract
- `llm` + `mcpmgr` moved into agentkit; all 22 autowork3 import sites
  rewritten to `github.com/iodesystems/agentkit/{llm,mcpmgr}`; both modules
  build + test green (autowork3 server suite ~44s).
- `agent/agent.go` = the CONTRACT (types + method sigs + doc comments; the
  two methods `panic("not yet implemented")`). Compiles.
- **Contract surface** (`agent/agent.go`) — the 5 load-bearing decisions:
  1. Neutral `Store`/`Entry` model — agent works on `llm.Message` (wire) +
     `Entry` (persist/shape); never a host's event types. Host maps its rows
     onto `Entry`. `EntryKind` ∈ {user, assistant, tool_call, tool_result,
     compaction}.
  2. `ToolExecutor func(ctx, llm.ToolCall) (result string, lift *Lift, err)`
     — inline result, OR non-nil `*Lift` to park the turn (async lifting),
     resumed when host feeds a tool_result Entry keyed by `ToolCallID`.
     `Lift.Deadline` (ns) so a stuck tool can't park forever.
  3. `Store.Claim(ctx, sessionID) []Entry` = the inbox → BATCHED into one
     Turn (injection + queued-batching, not one-turn-each).
  4. `Validator interface { Validate(reply string) error }` — grammar/schema
     gate; error message is the fix instruction fed back (the fix loop).
  5. `Session{ID,Client,Store,Exec,Policy,System,Tools,ChatOpts,Validator,
     MaxToolRounds}` with `Turn(ctx)(reply,err)` (the loop) + `Inject(ctx,
     content)` (append to inbox). `ShaperPolicy{BudgetTokens,
     PreserveLastMessages, PreserveLastToolCalls, LODTruncateAboveChars}`.
- **BLOCKING DECISION — RESOLVED.** User green-lit ("lets go — we compacted,
  so lets hit it"). Contract shipped as-is; `Lift`/`Validator`/`Inject`/
  `ToolExecutor` deferred to slice 3 (not in code yet — the working tool seam
  is `ToolDispatcher`, matching the ported impl).

### ✅ Slice 2 — Turn loop + Shaper moved into agentkit
- Ported `harness/session.go` (Turn loop, streamChat, DefaultContextBuilder)
  + `harness/shaper.go` (pristine-tail + LOD + compaction) into `agent/`,
  retargeted from `events` types onto neutral `Entry`/`Store`/`Compaction`.
  Files: `agent/{agent,session,shaper,render,tokens,tracer}.go`.
- **Neutral seam realized:**
  - `Entry` gained `Tag` (opaque display label for notification render) +
    `Origin` (opaque host provenance — round-tripped through `Compaction.
    Subsumes` so the host routes subsumed rows). agent interprets neither.
  - `Store` = `{ClaimPending(→count), Append, Context, Compact}`. The host's
    two-stream merge (deliveries vs private log) collapses into the adapter's
    `Context()`; `Compact` re-splits by `Origin`.
  - `Tracer`/`Span` = tiny nil-safe interface; `SpanPrefix` field (default
    "agent") lets the host keep span labels — autowork3 sets "harness" so
    `harness.Turn`/`.streamChat`/`.Shaper.Build` stay stable for aw log / aw
    cost / api.go LastContext.
- **autowork3 = thin adapter now:** `harness/session.go` holds
  `eventStoreAdapter` (events⇄Entry, incl. marker metadata reconstruction) +
  `traceAdapter`/`spanAdapter`, plus `Session`/`Shaper` wrapper structs
  (native fields) that delegate Turn/Build. `EventStore`/`ShaperCompactor`
  interfaces stay; `LLMRunner`/`ToolDispatcher`/`ContextBuilder`/
  `TokenEstimator`/`ShaperPolicy` are now aliases to `agent.*`; `Default`/
  `Budget` delegate. **Zero churn at the 3 call sites** (scheduler/reviewer/
  api) — same struct literals.
- **Tests:** `TestClassifyPristineCount` + `TestLodStub` moved to
  `agent/shaper_test.go` (rewritten vs `Entry`). All other harness tests
  unchanged — they exercise the wrapper end-to-end (the adapter guardrail).
- **Green:** `agentkit go test ./...` ✅; autowork3 `go build ./...` ✅,
  `go test -count=1 ./internal/harness/... ./internal/server/...` ✅ (server
  42.7s), full `go test ./...` ✅.

### ✅ Slice 3 — remaining tablestakes wired
- **Key reframing:** autowork3's lifting is NOT a goroutine-park — the
  dispatcher rewrites a `{"pending":true,...}` result to "wrap up", the
  session stays active, and `EventLiftResult` re-wakes it via the inbox. And
  BATCHING is already inherent in the Turn loop (claim-all → build → one
  turn). So slice 3 was NOT Turn surgery — it was making these reusable +
  adding the one genuinely-missing piece (schema validation).
- **Added to `agent` (pure additions, zero autowork3 behavior change):**
  - `lift.go` — `LiftRequest` + `ParseLiftRequest` + `PendingResult`: the
    async-tool wire shape + canonical "pending, wrap up" message as a shared
    primitive. Host keeps the pending table + redelivery + deadline GC.
  - `validate.go` — `Validator` iface + `SchemaValidator` (dependency-free:
    required-keys + JSON-kind checks from the tool's own schema) +
    `ValidatingDispatcher` (validates args pre-dispatch; on failure returns
    the fix instruction as a soft result → session stays active → model
    retries = the fix loop). Drops into the existing loop, no Turn surgery.
  - `Session.Inject(ctx, Entry)` — self-inbox injection primitive; +doc that
    batching is inherent.
  - Tests: `slice3_test.go` (lift/validate/batching/inject) + `mem_test.go`
    (in-memory Store + scripted runner).
- **Dogfooded in autowork3:** `server/pending_lifts.go::maybeOpenLift` now
  uses `agent.ParseLiftRequest` + `agent.PendingResult` (wording identical →
  behavior-preserving). Proves the primitive against the real consumer.
- **Green:** agentkit `go test ./...` ✅; autowork3 `go build` ✅,
  `go test -count=1 ./internal/server/...` ✅ (41.6s).
- **NOT adopted by autowork3 (deliberate):** the generic `SchemaValidator` /
  `ValidatingDispatcher` — autowork3 keeps its hand-rolled per-tool rejection
  (works; adopting would be behavior-changing). Primitives exist for the 2nd
  consumer + optional future adoption.

### ✅ Slice 4 — notification lifecycle: supersede + clear + stale-waiter
- **Problem (user, real pain):** MCP LSP emits many notifications; stale
  in-flight ones cost the model a re-validation every Turn. Merge folds
  repeats but NEVER removes and can't catch staleness. User picked **both
  tiers + both clear signals**.
- **Delivered (all keyed on the existing `(type, groupByKey)` partition):**
  - **Supersede** — `MergeSpec.Strategy="replace"`: a re-emitted notice for
    the same key overwrites the prior unshown one wholesale (content AND
    metadata — so TTL/correlation refresh). Inbox holds ≤1 live notice/key.
  - **Explicit clear** — `Store.ClearDeliveries(thread, session, type,
    groupBy, key)` deletes unshown matching notices (session-scoped or
    thread-wide). Integration emits it on resolve. Zero model cost.
  - **Stale-waiter (TTL)** — `ttl_s` on a notice → `stale_after` in metadata;
    scheduler tick pass `Store.ClearStaleDeliveries(now)` retracts expired
    unshown notices (integration went quiet/died). Mirrors the pending-lift
    deadline pass.
  - **Endpoint:** `IngestNotification` gained `group_by` (supersede),
    `clear` (retract, target="clear", returns count), `ttl_s`.
  - **agentkit:** `agent/clear.go` — `ClearRequest` + `ParseClearRequest`
    wire primitive (a tool result / integration callback can retract).
- **Files:** `internal/events/{store,postgres,memory,merge}.go`,
  `internal/server/{notifications,scheduler}.go`, `agentkit/agent/clear.go`.
  No schema migration needed — `stale_after` rides in existing JSONB
  metadata (sentinel-style, per the codebase ethos).
- **Tests:** `events/lifecycle_test.go` (supersede, clear, thread-scope,
  stale + refresh-on-supersede), `server/notifications_test.go` (endpoint
  supersede+clear), `agentkit` clear parse. **Full autowork3 suite +
  agentkit green.**
### ✅ Slice 5a — active-revalidation seam (agentkit side)
- **Reframing (user):** the deferred active re-check should NOT be daemon
  shell (privilege-escalation surface). It belongs at a
  `prepareNotificationsBeforeSend` HOOK on the integrator side. And since MCP
  has no notification API, wire MCP revalidation via a masked-tool CONVENTION.
  User: "a mcp revalidator convention is nice, but so is the hook" → ship
  BOTH: the hook is the base seam, the convention is one preparer on it.
- **Delivered in `agent/prepare.go` (+ `session.go` wiring):**
  - `NotificationPreparer` hook + `Session.Preparer`, invoked at the top of
    every Turn iteration (after ClaimPending, before build) so a resolved
    notice is cleared before it's rendered. Any integrator plugs in a Go
    preparer (HTTP, direct query, in-process shell — whatever it trusts).
  - `MCPPreparer(RevalidateStore, Revalidator)` — the ready-made preparer for
    the masked-MCP convention: per pending notice, call the integration's
    designated tool for the group key; **empty "current truth" → clear**
    (ratified). Fail-open on a flaky tool.
  - `IsResolvedTruth` (empty/null/{}/[]/"" = resolved). Two host interfaces
    (`RevalidateStore`, `Revalidator`) keep the convention logic tested in
    agentkit; the host implements the store + tool-call halves.
  - `harness.Session.Preparer` passthrough added (nil today).
- **Tests:** `prepare_test.go` (IsResolvedTruth, MCPPreparer clears-resolved/
  keeps-live/keeps-unconfigured) + `slice3_test.go` (hook runs before send &
  drops a stale notice). agentkit green; autowork3 builds.
- **Ratified decisions (for 5b):** designation = explicit `revalidators`
  map `{"<groupBy>": "<toolName>"}` on the MCP integration config; result
  shape = return current truth, empty = clear.

### ✅ Slice 5b — autowork3 MCP-convention wiring
- `internal/server/notify_revalidate.go`: `parseRevalidators` (a
  `revalidators` {groupBy:toolName} map on the MCP integration config, parsed
  host-side — mcpmgr stays notification-agnostic); `threadRevalidators` walk;
  `mcpRevalidator` (agent.Revalidator over `mcpMgr.CallTool`); `noticeStore`
  (agent.RevalidateStore over the events substrate — `PendingNotices` filters
  `ListContextDeliveries` to notices with metadata.group_by, `Clear` →
  `ClearDeliveries`); `notificationPreparer` → `agent.MCPPreparer` or nil.
- scheduler: `Session.Preparer` set per session; `attachMCP` masks revalidator
  tool names from the model's surface.
- `IngestNotification` stores `group_by` in metadata.
- **Slice-4 semantics fixed:** `ClearDeliveries`/`ClearStaleDeliveries` now
  retract non-compacted deliveries regardless of `shown_at` — the dominant
  waste is a notice already shown once then re-read every Turn (build renders
  all non-compacted deliveries); the old `shown_at IS NULL` guard only caught
  not-yet-delivered notices.
- Tests: `notify_revalidate_test.go` (parse + end-to-end glue) + flipped
  lifecycle assertion. Committed `646d348`. Full suite + agentkit green.

### ✅ Slice 6 — public-facing docs + runnable example + grammar passthrough
- **Goal (user):** show integrators the value — README, CLAUDE.md, docs, and a
  CLI example against corrallm (`llm.iodesystems.com`) demonstrating every
  major feature (tool loop, injection, local tools, schemas, grammar, …).
- **Verified provider facts:** endpoint live, OpenAI-compatible; chat model
  `Qwen3-6-27B-MPT` (~220k ctx); no auth for reads; api-key = scheduling
  priority. 429 backpressure returns `retry_after` in a JSON BODY
  (`{"error":{"reason":"queue-timeout","retry_after":10}}`), NOT the
  `Retry-After` header. Backend is single-capacity + usually busy.
- **Library changes (additive, tested):**
  - `llm.ChatOpts` gained `Grammar` (GBNF) + `ResponseFormat` (any) → forwarded
    raw into the request body when set; omitted when unset. This is the ONLY
    reason server-side constrained decoding didn't work before — the client
    never sent the fields (backend/config were fine). `tool_choice` already
    shipped.
  - 429/5xx retry now honors `retry_after` from the JSON body too, not just the
    `Retry-After` header (`retryAfterFrom` helper; header wins, body falls
    back, clamped to ceiling). Directly addresses corrallm's backpressure shape.
  - **Retry is now BOUNDED (was infinite-until-ctx).** `Client.RetryBudget`
    (default `defaultRetryBudget` = 5m) caps total wall-clock spent retrying;
    ctx deadline still wins if shorter. Reverses the prior deliberate
    infinite-429 policy per user ("super busy box, exponential retry to a
    limit, timeouts configurable 5m"). Demo `--timeout` (default 5m) drives
    both the ctx deadline and `client.RetryBudget`.
  - Tests: `TestRetryAfterFrom`, `TestPostChatWithRetry_RespectsBodyRetryAfter`,
    `TestPostChatWithRetry_GivesUpAfterRetryBudget`,
    `TestChatStream_ForwardsConstrainedDecoding`.
  - ✅ **Retry sleeps are jittered** (`retryJitterFraction` = 0.20, `jittered()`
    in `llm/client.go`; all three sleep sites — transport, 429, 5xx). Without
    it the schedule was a synchronization primitive: corrallm hands every
    caller rejected in one moment the SAME `Retry-After` (lane state, rounded
    to whole seconds — `writeBackpressure` in corrallm
    `internal/proxy/proxy.go`), and the client slept it exactly, so N callers
    woke together and each re-POSTed a FULL payload (`postWithRetry` resends
    the same bytes every attempt) into the box that had just rejected them.
    **Additive only** — `[d, d*1.2)`, never earlier than the server asked,
    since a draw below `Retry-After` buys a guaranteed second 429. Drawn from
    the clean `backoff` before the deadline check, so budget accounting matches
    the real sleep and the slack never compounds with the doubling. Tests:
    `llm/jitter_test.go`.
- **corrallm side (ml-kit/corrallm.yaml):** added a random-minted interactive
  key `sk-agentkit-…25` for the demo. corrallm loads keys once at boot →
  **needs a restart to activate** (not done: can't fully reconstruct the live
  launch env — ADDR etc. — and it'd bounce the 2.5-day prod server + evict
  Qwen + interrupt aw3). Staged only; user owns the restart.
- **Example `examples/agentkit-demo/`** (same module, package main): subcommands
  chat/tools/schema/grammar/inject/lift/notify/compact. `store.go` = a complete
  in-mem `agent.Store` (+ RevalidateStore) integrators can copy. Offline demos
  (schema/inject/lift/notify/compact) are deterministic (compact uses a
  stubRunner for the summarize step); live demos (chat/tools/grammar) hit the
  model and degrade gracefully on 429 with an explanation. All offline demos
  run-verified; live path confirmed to honor backpressure to `--timeout`.
- **Docs:** `README.md`, repo `CLAUDE.md` (invariants + guardrails), `docs/
  {concepts,features,provider}.md`, `examples/agentkit-demo/README.md`.
- **Kitchen-sink continuation (round 2):**
  - `mcp` demo — real mcpmgr integration (`mcp.go`: `mcpToolDefs` +
    `mcpDispatcher` bridges); spawns `npx @modelcontextprotocol/server-everything`.
    **Live-confirmed** (model called `echo` through MCP).
  - `structured` demo — reliable typed extraction stacking tool_choice +
    SchemaValidator + ForcedTerminalTool + ErrSessionClosed. **Live-confirmed.**
  - `--trace` flag + `trace.go` — a ~40-line stdout `agent.Tracer` (nested
    Turn/streamChat spans + timings). **Live-confirmed.**
  - **llm.Client now surfaces the 4xx/5xx BODY** (`statusError`) instead of an
    opaque "status N" — this is how we found the MCP bug. +test.
  - **mcpmgr bug fixed:** a tool with no required fields emitted
    `"required": null`, which llama.cpp rejects ("type must be array, but is
    null") → the whole chat 400s. `normalizeSchema` defaults nil→[]/{} and
    empty type→object. +test. Benefits autowork3 too.
  - `serve` demo — SSE relay via `llm.StreamChunkToSSE`. **Live-confirmed.**
  - `lift` demo upgraded to a live end-to-end park+resume across two Turns.
  - `converge` capstone demo + `docs/concepts.md` "coalescing turn boundary"
    section — names the composite pattern (a lifted result + queued messages +
    notifications merge into ONE next-turn context). This was the underdocumented
    headline of the event-driven turn model. **Live-confirmed.**
  - `llm.Client` surfaces the 4xx/5xx BODY (`statusError`) not opaque status.
- **Green:** `go build ./... && go vet ./... && go test ./...` ✅ (all live
  demos except MCP/structured/grammar are offline-deterministic; those three +
  chat/tools confirmed live via the dedicated `agentkit` key).
- **NOT done / next:** not committed yet; live grammar/tool_choice not yet
  confirmed against corrallm end-to-end (model was saturated — 429 the whole
  session). Confirm when the backend is idle.

### ✅ Slice 7 — v0.2.0: cache-aware shaping + surfacing + token accounting
- **User spec:** LOD should trigger on ~10k tokens *remaining* (not eager —
  each LOD/compaction rewrites the prompt prefix + blows the KV cache), LOD
  before compaction; emit the compaction summary as a hidden field + continue
  the same turn with meta; emit token usage total + active(current window).
- **Delivered (breaking — Turn signature changed):**
  - `ShaperPolicy.LODHeadroomTokens` (0→10k default; <0 disables). `shapeTarget()`
    = Budget−headroom; Build reshapes to the target so a restructure leaves
    runway. Phase 0 leaves the prefix untouched (cache intact) until crossed.
  - `CompactionInfo{Summary,SubsumedCount,TokensBefore,TokensAfter}` surfaced
    via a **ctx compaction sink** (Shaper→Session, no ContextBuilder sig change)
    → `TurnResult.Compactions` + `Session.OnCompaction`. Same-turn continuance
    already inherent (compaction is inside Build).
  - `Turn` now returns `TurnResult{Reply, Compactions, Usage}` (was `(string,
    error)`). `TokenUsage{Total,Active}`: Total=cumulative billed this session,
    Active=current live (compacted+LOD) window. `Session.OnUsage` callback.
    `streamChat` now returns usage; Session accumulates `usageTotal`.
  - Surfacing = BOTH (callbacks + TurnResult), model-ctx = host-provides (per
    user).
- **Tests:** `shape_v2_test.go` (shapeTarget cases + Turn surfaces compaction &
  usage). Example: `compact` demo rebuilt to run a Session.Turn showing
  OnCompaction (summary as hidden field, 1150→28 tokens) + total/active tally;
  `tools`/`converge` print usage. Docs (concepts/features/README) updated.
- **Green:** `go build/vet/test ./...` ✅. autowork3 INSULATED on v0.1.0 (not
  bumped — its 3 Turn call sites would need updating for the new signature).
- **Next:** tag v0.2.0; optionally bump+adapt autowork3 to it.

### ✅ Slice 8 — proactive retrieval (RAG-notify finder)
- **Ask (user):** a "listen to the conversation and ping relevant docs" add-on
  over their **ragtag** service (ingests + indexes + RAG-queries docs). Wants
  BOTH an explicit MCP search tool AND background pings off user/agent messages
  even when the model never searches.
- **Design decisions (user-chosen):** new sibling pkg + neutral seam · ragtag is
  already an MCP server · notices are **pointer-only** (id+title+score+line, not
  the body).
- **Validated against industry practice** (research, 2024–2026): the seam
  placement (retrieval on a pre-model hook — LangGraph `pre_model_hook`, Claude
  Code `UserPromptSubmit`, Zep `get_user_context`), pointer-not-payload
  (claude-mem's index+pull), dual-channel (tool-call vs always-on is a
  latency/UX call), and MCP `tools/call` pull-transport (nobody uses MCP push
  for retrieval) are all mainstream. Two additions the research forced:
  `Timeout` (hot-path latency — folded in) and the written assumption that
  **RERANKING lives server-side in ragtag**, not in the finder (the #1 quality
  lever; a raw-vector-top-k finder is noisy regardless of MinScore).
- **Delivered:**
  - `agent/finder.go` — `DocFinder` neutral interface + `DocHit` + `FinderOpts`
    (`MinScore`/`MaxHits`/`Tag`/`Kinds`/`Timeout`/`Render`/`Now`) +
    `FinderPreparer`: a `NotificationPreparer` that observes entries past a
    per-session watermark, queries the finder, injects one pointer
    `KindNotification` per fresh (unseen, above-threshold) hit, capped best-first
    at MaxHits. Fail-open (Find error/timeout → skip, **don't advance
    watermark** → retry next pass). Dedup by DocID per session (in-mem closure
    state, like MCPPreparer leaves state host-side). No new Store method, no
    Entry field, invariant #2 intact (`go list -deps` clean).
  - `ragnotify/` sibling pkg (imports agent + mcpmgr only) — `MCPFinder` over an
    MCP search tool + `ParseHits` (lenient: bare array or `hits`/`results`/
    `documents` wrapper; `doc_id`|`id`, `snippet`|`text`|`content`; id-less hits
    dropped). Same MCP server feeds both channels.
  - `examples/agentkit-demo ragnotify` — offline keyword-stub finder; shows
    pointer notice + MinScore threshold + per-doc dedup across 3 passes.
- **Tests:** `agent/finder_test.go` (threshold, MaxHits best-first, dedup across
  passes, watermark gates re-query, unobserved kinds skipped, fail-open retry) +
  `ragnotify/ragtag_test.go` (parse shapes, id-less/empty drop, clip). Green:
  `go build/vet/test ./...` ✅; ragnotify demo run-verified.
- **Timing (documented, honest):** a USER message → pointer lands in the SAME
  iteration (preparer runs pre-build). An ASSISTANT reply is observed on the
  NEXT pass/Turn (the loop only re-enters a preparer when the turn continues or
  a new Turn starts) — the inherent one-turn lag of the event-driven model.
- **BLOCKING (user owns):** paste one real ragtag search-result JSON so
  `ParseHits` matches it exactly instead of the assumed shapes. Confirm ragtag
  reranks server-side.
- **NOT committed yet.**

### ✅ Slice 9 — local composable RAG tool (NEW separate module) + multimodal enabler
- **Ask (user):** build a local, composable doc-RAG tool ON agentkit — BM25 +
  PDF pagify/OCR via a media-capable LLM + sqlite `document:page:fragment`
  index (+ a custom NSW/HNSW sidecar only IF cosine similarity underperforms).
  Strategy: "worm into workflows via simple composable tools that scale" —
  candidate to **supersede ragtag**.
- **Decisions (user-chosen):**
  - **Lives in a NEW separate module** that depends on agentkit (keeps
    agentkit's dep hygiene — sqlite/PDF deps stay out of llm/mcpmgr/agent).
    Module name/path: ✅ **RESOLVED — `github.com/IodeSystems/raglit`**, on
    `main` with a remote. This entry read "UNDECIDED — blocking the scaffold"
    long after slices A–I had shipped.
  - **Multimodal `llm` FIRST** (reusable beyond this tool). ✅ DONE — see below.
  - **PDF→image: pure-Go, assume image-PDFs** (extract embedded page images
    via pdfcpu; born-digital vector-text PDFs out of scope for v1). No native
    dep, no CGo.
- **Design ratified for the new module:**
  - **SQLite FTS5 = BM25 + the index in ONE pure-Go dep** (`modernc.org/sqlite`,
    CGo-free → single static binary). Schema: documents / pages / fragments
    (+ `fragments_fts` fts5, `bm25()` ranking). One `.sqlite` file IS the index.
  - Composable CLIs, Unix-pipeable, each a lib too: `pagify` (pdfcpu image
    extract) · `ocr` (multimodal llm → vision model) · `index` · `search`
    (BM25) · `serve` (MCP tool + **`agent.DocFinder`**). The DocFinder seam
    (slice 8) makes local↔remote-ragtag a swap, not a rewrite.
  - Vectors deferred: add sqlite-vec or a custom NSW file only if FTS5 lexical
    proves insufficient (ragtag already deleted its file-vector store `pkg/zvec`
    in favor of PG+HNSW — don't rebuild it speculatively).
- **✅ Multimodal enabler (in agentkit `llm`, this repo):** `Message.Parts
  []ContentPart` + `ContentPart`/`ImageURL` + `TextPart`/`ImagePart`/`ImageData`
  helpers + custom `Message.MarshalJSON` — Parts (when set) owns `content` and
  marshals OpenAI's array-of-parts shape; the plain-string path is byte-for-byte
  unchanged (test-pinned). Send-only (replies are text). stdlib-only
  (`encoding/base64`) → invariant #1 intact (`llm` still zero third-party dep).
  Tests: `llm/multimodal_test.go` (string-unchanged, multimodal array, ImageData
  URI, tool-fields-unaffected). Green.
- **Sequencing:** A = lexical core (FTS5 + index/search + DocFinder + MCP, fully
  offline) · B = multimodal llm ✅ · C = PDF pagify+OCR · D (opt-in) = vectors.
- **✅ Module scaffolded: `github.com/iodesystems/raglit`** at
  `~/local/src/iodesystems/raglit` (replace → ../agentkit during dev).
  - `store.go` — SQLite FTS5 store: `documents`/`fragments` + `fragments_fts`
    (external-content, trigger-synced) + `bm25()` ranking. `Open`/`Ingest`
    (idempotent replace-on-reingest)/`Search`. `ftsQuery` quotes tokens so
    user punctuation/operators can't break MATCH; `Hit.Score = -bm25` (higher =
    better, agentkit convention). Pure-Go `modernc.org/sqlite@v1.51.0`.
  - `finder.go` — `Finder` = `agent.DocFinder` over the Store; collapses
    fragments → one DocHit per document (best passage as the pointer line).
  - `cmd/raglit` — `index` (walk dir, paragraph-split text/md) + `search` CLIs.
  - `README.md`. Tests: BM25 ranking, idempotent reingest, punctuation-safe
    query, Finder best-per-doc. **Green** (`go build/vet/test ./...`).
  - **End-to-end run-verified:** indexed a 2-doc corpus, "why does my refresh
    token expire" → correct auth fragment top (score 1.882); "rollback deploy"
    → deploy fragment top. One portable `.sqlite` file.
- **✅ Slice A complete — `raglit serve` (MCP):** `cmd/raglit/serve.go` — stdio
  MCP server (mark3labs/mcp-go server side) with one `search` tool. `hitsJSON`
  emits `{hits:[{doc_id,title,page,score,snippet}]}` — the exact shape
  `ragnotify.ParseHits` consumes, so ONE raglit server drives BOTH channels
  (explicit tool + proactive DocFinder). **Verified two ways:** (1) driven raw
  over stdio (initialize→tools/call) → correct ranked JSON; (2) `serve_test.go`
  loop-closure — raglit `hitsJSON` output → `ragnotify.ParseHits` → DocHits, in
  code. raglit now requires agentkit at test scope (imports ragnotify).
- **✅ Slice C — PDF pagify + vision-LLM OCR** (raglit commit `383cd9e`):
  `pagify.go` (pdfcpu embedded-image extraction, image/scanned PDFs only;
  `ErrNoPageImages` for born-digital), `ocr.go` (`OCR.Page` via multimodal
  `llm.Message`; `Chatter` iface for stubbing), `Store.IngestPDF` (pagify→OCR→
  index with real page nums; images persist under `<home>/pages/`), CLI `pagify`
  + `ocr` + `index` PDF routing. **LIVE-VERIFIED** end-to-end: rendered text →
  PDF → OCR → index → search hit.
- **bonsai reality (resolved):** the vision model is **`ternary-bonsai-27b`**
  (llm.iodesystems.com, key `raglit`) — live, accepts images, confirmed OCR.
  `gemma-4-12b` and `Qwen3-6-27B-MPT` were "no backend available" (down) at test
  time. CLI `--llm-model` defaults to `ternary-bonsai-27b`. Also available:
  `nomic-embed-text` (embeddings) → unlocks Slice D vectors when wanted.
- **✅ Slice D — vectors** (raglit `c6c9419`; agentkit `cd6ea06`): agentkit
  `llm.Client.Embed` (OpenAI `/v1/embeddings`, shared retry via `postWithRetry`).
  raglit `embed.go` (Embedder + nomic prefixes + float32 BLOB codec + cosine),
  `fragment_vectors` table (FK-cascade), `Store.VecSearch` (brute-force cosine —
  pure-Go, modernc can't load sqlite-vec) + `HybridSearch` (BM25 ⊕ vec RRF);
  `Ingest` takes ctx + embeds when `SetEmbedder`; Finder goes hybrid when an
  embedder is set. CLI `index --embed` / `search --mode bm25|vec|hybrid`.
  **LIVE-VERIFIED** vs `nomic-embed-text`: zero-lexical-overlap query hit the
  right fragment. Custom NSW sidecar deferred — only if a linear scan gets slow.
- **✅ init wizard + config** (raglit `7c882b0`): raglit is unusable until
  configured (per user — "not everyone is as good as corrallm"). `raglit init`
  wizard prompts OpenAI-compatible base URL + token, queries `/v1/models`, picks
  a vision model + an embedding model → `<home>/config.json` (0600). No-arg
  `raglit` runs the wizard when uninited. Flags default from config→env→OpenAI
  fallback; `requireVision`/`requireEmbed` emit a "run raglit init" hint.
  **LIVE-VERIFIED** wizard + config-driven commands vs bonsai.
- **✅ Slice E — lazy ingest queue + URL fetch + status + demo** (raglit
  `f092fc5`): `ingest_jobs` table + `Enqueue`/`claimNextJob`/`IndexStatus`
  (doc/fragment counts, per-state job counts, recent rate jobs/min, per-item ETA
  = queue-pos × avg duration); `Fetch` (file://, http(s)://, bare path; PDF by
  ext/content-type; 64 MiB cap); `Worker` (ProcessOne/Drain/Run — per-URL fail
  recorded, never fatal). serve gained a background worker + `ingest` +
  `index_status` MCP tools (alongside `search`). CLI `ingest [--now]` / `work` /
  `status`; `demo` = self-contained offline tour (embedded corpus → lazy queue →
  drain-with-status → search). **VERIFIED:** `raglit demo` end-to-end + serve
  MCP loop (ingest → bg worker → index_status done → search).
- **raglit status: A–E shipped + committed** on `main` (`85e2533` core+home,
  `383cd9e` OCR, `c6c9419` vectors, `7c882b0` init, `f092fc5` lazy-ingest+demo).
  None pushed. Full spine: init → index/ingest (local + URL, lazy, text+PDF,
  ±embed) → status → search (bm25/vec/hybrid) / serve (MCP: search+ingest+
  index_status, both channels). Single static binary, pure-Go.

### ✅ Slice F — LLM-segmented ingest engine (raglit) — SHIPPED
- Unified segmentation: VISION model for page images, TEXT model for on-disk
  text/code — same schema, continuation, pipeline. Per unit the LLM emits
  schema-validated `{continues_previous, fragments:[{text}]}` (an `emit_fragments`
  ToolDef + `agent.SchemaValidator` fix-loop → fallback to whole-unit fragment).
  Fragments are model-judged coherent chunks (bind small related units — several
  short funcs, list clusters; no pathological atoms).
- **Continuation + deferred embed:** one OPEN fragment carried across units;
  a unit's first fragment extends it when continues_previous (keeps start
  page/ord) else closes it; the OPEN fragment is NOT embedded until the next
  unit/EOF resolves it.
- **Two concurrent in-process pipelines:** segment goroutine (sequential units)
  → channel → embed goroutine, at once.
- **Context discovery (not compaction):** text/code windows sized to the model
  context, found by BLOWING the limit (probe until overflow, cache per
  endpoint+model). `DiscoverContext` → agentkit `llm` (reusable).
- **✅ ALL PHASES SHIPPED** (raglit `9502004` p1, `47b5113` p2, agentkit
  `e77afef` DiscoverContext, raglit `65ecb1d` p3+4):
  - **p1 segment.go** — `Segmenter` (SegmentImage/SegmentText, SchemaValidator
    fix-loop + fallback) + `Assembler` (deferred open fragment, cross-unit merge).
    Live: bonsai bound two short funcs into one fragment.
  - **p2 pipeline.go** — `ingestUnits`: segment → insert (BM25) + CONCURRENT
    embed goroutine; `IngestPDF` rewritten to segment page images. Live PDF OK.
  - **p3 window.go + llm.DiscoverContext** — text windows sized to the probed
    context (÷2 for the echoed output), cached in `config.ContextTokens`, lazy
    on first text job. `ingestText` windows + segments code/text.
  - **p4** — `index` now enqueues+drains through the one pipeline; duplicate
    `readDoc` deleted.
  - **Live-verified end-to-end:** `index auth.go` → bonsai segmented it into 4
    function-level fragments (each func + doc comment bound); hybrid search for
    "what happens if a refresh token is reused" returned the rotateRefresh
    fragment. The whole "very good at code on filesystem" goal, working.
  - Risks that materialized as designed: small-model JSON absorbed by fix-loop +
    fallback; continuation keeps OCR sequential, embed runs concurrently.
  - **Context handling — final shape** (agentkit `1d82331`, raglit `2a3f989`,
    `f5fc108`): FOUND corrallm/bonsai accepts 60k-token prompts at HTTP 200 (no
    overflow error, no advertised n_ctx) — so blow-the-limit has no boundary.
    bonsai's real context is **256k** (user). Resolution: **config + smart
    default, NOT an ingest-path probe.** `WindowCharsForHome` = configured
    `ContextTokens` or `defaultContextTokens` (131072); window is
    output-reliability-capped (`maxWindowChars` ~16k tok / 64k chars), so any
    context ≥ ~40k gives the same window → the exact number rarely matters.
    `DiscoverContext` bounded at 32k (`contextProbeCeiling`, safe lower bound on
    tolerant servers; real boundary on rejecting servers) and kept as the wizard
    "probe" option. `--context-tokens` flag overrides. Live: config-only home
    (no flags) segments via bonsai; DiscoverContext → 32768 in 15s.

### ✅ Slice H — folder ingest + daemon mode + publish (raglit `a006e5c`, `6038261`)
- `ingest` accepts folders/files/bare paths (walk → queue) alongside URLs.
- **Daemon:** `raglit daemon` = HTTP server owning the registry + background
  workers (`/health`,`/indexes`,POST `/ingest`,`/search`,`/status`).
  ingest/search/status gain `--daemon URL` / `$RAGLIT_DAEMON` → call into it
  (no SQLite contention; remote-capable). Client expands folders locally, posts
  paths/URLs; daemon reads its own FS. Localhost, no auth yet (roadmap).
  Verified end-to-end via HTTP.
- **README** rewritten as a 3-command quickstart (init → ingest folder → search).
- **PUBLISHED:** agentkit branch `fix/cached-token-accounting` pushed to
  `github.com/IodeSystems/agentkit`. raglit created + pushed to
  **`github.com/IodeSystems/raglit`** (public), `main`.
- **Index selection:** `--index` on every command + MCP/daemon index arg; wizard
  now sets `config.default_index` (raglit `e592ea7`) so unset --index uses it.
- **Roadmap:** daemon auth + remote file upload; vector reranking; opt-in
  summaries.

### ✅ Slice I — output transclusion + tool-result truncation (agent `transclude.go`)
- **Problem:** to show a tool's output verbatim, the model retypes it into its
  reply — OUTPUT tokens (serial decode, slow, drift) for bytes already in INPUT
  context. Inverse of lifting: lifting DEFERS a result, transclusion FORWARDS
  one verbatim.
- **Design pivots (this arc, keep the history so we don't re-tread):**
  1. Built model-driven transclusion (`{OUTPUT}`/`{name}`).
  2. Added a TOOL-driven passthrough (`display.go` JSON wire shape +
     `Entry.Display`). **Reverted** — user: "we don't need print; the tool's
     last expression is just the string, maybe xml-tag separated." The
     string+tags convention subsumes the wire shape.
  3. Landed on: **agentkit stays dumb** (capture slots + mechanically truncate);
     the *convention* lives in the **system prompt** (`SlotSystemNote`), not in
     engine-aware `<summary>` handling. mcpshell's `print()` accumulator (buffer
     → tool result, optional last-expr summary) is mcpshell's concern — agentkit
     just eats the final string.
- **Transclusion:** model writes `{OUTPUT}` (whole most-recent result) or
  `{name}` (a `<name>...</name>` section — captured from EVERY tool's output,
  not a designated one). `captureSlots` (from the RAW result, pre-encode, so
  {OUTPUT} is human-readable) + `expandSlots` (KNOWN names only; unknown
  `{token}` passes through so JSON/code braces survive). Section grammar narrow
  (`[A-Za-z_]\w*`) so stray `</div>`/generics aren't slots.
- **Truncation (`Session.MaxToolResultChars`, 0=off):** `truncateToolMessages`
  caps the MODEL's per-round view of each tool result (head+tail + a
  `[truncated N of M — write {OUTPUT} …, or a section: {x}]` marker, rune-safe
  cuts). **View-only** — storage keeps the COMPLETE result and `{OUTPUT}`/`{name}`
  still surface it whole to the user. So the model can show a big result it
  never fully read.
- **Auto-taught convention:** `Turn` appends `SlotSystemNote` to the system
  prompt when `len(Tools) > 0` (placeholders are meaningless with no tools).
  Opt out with `Session.OmitSlotInstructions`. So `{OUTPUT}`/`{name}` work out
  of the box for any tool-bearing host (dun gets it free via its MCP tools) —
  no host wiring needed.
- **Layer boundary (settled):** the `{OUTPUT}` trick + truncation live in
  agentkit (engine — tool-result flow + reply expansion). The tool-call
  *viewer* (open a call → scrollable input/output sub-frames with `less`-style
  `/?n|` search) belongs in **dun** (the TUI host; has bubbletea/glamour,
  consumes agentkit). agentkit already stores what that viewer needs: input =
  `KindToolCall.Content`, complete output = `KindToolResult.Content`, joined by
  `ToolCallID`. mcpshell's `print()` accumulator is mcpshell's.
- **Persist raw, expand for display:** assistant Entry stores the placeholder
  (lean replay); `TurnResult.Reply` expanded (live path); `ExpandEntries`
  re-expands stored history. Slots reset per Turn, captured in the dispatch loop
  from raw results; last-writer-wins, `{OUTPUT}` = most recent. Additive — a
  host that ignores placeholders / leaves MaxToolResultChars=0 is unaffected.
- **Demo/tests:** `agentkit-demo print` (offline: transclusion + big-output
  {OUTPUT}-beats-truncation). `transclude_test.go` — capture, known-only expand,
  mismatched-tag guard, no-mutate ExpandEntries, e2e Turn, truncateForModel
  (marker/head-tail/section-names/rune-safe), e2e truncation keeps {OUTPUT}
  complete + model view actually cut.
- **Known limits (icebox candidates):** no nested sections (RE2, no backrefs —
  mismatched pairs skipped); `{OUTPUT}` ambiguous across multiple results (use
  named sections); slots reset per Turn → a reply can only `{OUTPUT}` a result
  from the SAME Turn (cross-Turn ref leaks the literal placeholder; seed slots
  from Store at Turn start if needed); a compaction dropping the source result
  leaves a dangling `{name}` on re-render; live-streaming hosts stream the raw
  placeholder then render from the expanded `Reply` at end-of-turn.

### ✅ Slice J — runaway-loop detection (`llm/repetition.go`, `agent/session.go`)
- **Problem (measured):** a generation collapsed into repetition and burned
  **~30 minutes** re-emitting an 85-char fragment of a legal property
  description, to the server's context limit. `ChatOpts.Stop` can't catch it
  (the text isn't known in advance), a grammar can't (the output was
  well-formed). Only the party watching bytes arrive can — `readStream`.
- **`llm.RepetitionGuard` (zero value = ON):** per-stream periodicity watcher
  over the tail; scans every 256B for a suffix of ≥3 identical blocks covering
  ≥512B with a period in [24, 1024]. Trips → close body → **disconnect**, which
  is what makes the server abandon the generation. Caller gets
  `Done + StopReason=repetition + RepetitionInfo`.
- **Both channels.** The measured loop was inside a tool call's `arguments`
  (the fragment carried literal `\n` escapes — already JSON-encoded), so a
  content-only detector would have watched the 30 minutes go by. The
  mid-loop call is DISCARDED, never flushed.
- **MinPeriod is tested against the MINIMAL period.** Without reducing first it
  was decorative — every multiple of a period is also a period, so `"abab…"`
  matched at p=24 and cleared a MinPeriod of 24. Measured false positives on
  blank lines + indentation. Consequence, deliberate: a cycle shorter than
  MinPeriod is never reported (MaxTokens is that backstop).
- **`agent` side — recoverable, not fatal:** Turn trims the redundant copies off
  the reply *before persisting* (else the retry is built from a context primed
  to continue the loop), injects a `[repetition]` notification, re-prompts.
  Bounded by `MaxRepetitionRetries` (default 2 consecutive) — past that the
  retries reproduce the cost in installments. Heredoc parsing is skipped on a
  cut stream (an open block is incomplete by construction).
- **Turn-level loop (`MaxRepeatedExchanges`, default 5):** consecutive rounds
  whose calls AND results are byte-identical. Signature covers the RESULTS on
  purpose — polling is a legitimate repeated call, so keying on the call alone
  kills a correctly-waiting job. Warn at 5 (the model may have a real reason to
  wait; only it knows the alternative move), stop at 10. Negative = off.
- **Consumer call-out (autowork3):** behavior change on a shared path. Turn can
  now inject two new `KindNotification` tags (`repetition`, `tool_loop`) and can
  return two new errors. Defaults are on; opt out per Session with
  `MaxRepetitionRetries: -1` / `MaxRepeatedExchanges: -1`, or per Client with
  `llm.RepetitionGuard{Off: true}`.
- **Tests:** `llm/repetition_test.go` (trips on the measured loop within ~700B;
  no false positive on blank lines / table rules / indentation / recurring
  boilerplate; MinPeriod; e2e cut of a 5000-block SSE stream, content + tool
  args). `agent/repetition_test.go`, `agent/toolloop_test.go` (retry-not-fatal,
  trimmed persistence, notice reaches the retry, give-up bound, polling NOT
  killed).
- **Not done (icebox):** `Client.MaxStreamDuration` wall-clock cut — needs a
  timer closing the body from another goroutine, and its error path currently
  reads as a transport fault. Non-zero default `MaxTokens` also unaddressed.

### ✅ Slice K — drop mark3labs/mcp-go, own the MCP client (`mcpmgr/jsonrpc.go`, `mcpmgr/protocol.go`)
- **Motivation:** mcp-go was the only heavy dependency in the module — 26,801
  LOC / 3.6 MB plus five transitive modules (`google/jsonschema-go`,
  `santhosh-tekuri/jsonschema/v6`, `spf13/cast`, `yosida95/uritemplate/v3`,
  `golang.org/x/text`) — and `go list -deps ./mcpmgr` also pulled in
  `mcp-go/server`, the server half, via `client/inprocess.go`. We used three
  constructors, seven methods and eight DTOs of it, all inside `manager.go`.
  Unused and paid for: HTTP/SSE/streamable transports, OAuth, sampling,
  elicitation, roots, in-process transport, OTel tracing.
- **Prerequisite done first: coverage.** Every pre-existing `mcpmgr` test
  skipped unless `poly-lsp-mcp` was on PATH, so the protocol layer was
  effectively untested — no basis for swapping anything. `fakeserver_test.go`
  re-execs the TEST BINARY as an MCP server (`MCPMGR_FAKE_SERVER=<scenario>`,
  the os/exec TestHelperProcess pattern): hermetic, no `go build` step, no
  testdata binary to keep in sync. Scenarios: happy / notify / stderr-die /
  hang / bad-init / slow-tools.
- **Order of operations (deliberate):** wrote `protocol_test.go` against the
  EXISTING mcp-go-backed manager first and got it green, so the tests describe
  mcpmgr's promises rather than the new implementation's behaviour. The one
  test that failed at that point — `TestToolSchemaKeepsFullFidelity` — was the
  bug being fixed, not a flaw in the harness.
- **The fidelity bug it caught:** mcp-go decodes `inputSchema` into
  `ToolArgumentsSchema{Defs, Type, Properties, Required, AdditionalProperties}`
  and `normalizeSchema` read only three of those. Measured loss on a realistic
  schema: `$defs`, `$schema`, `title` and `additionalProperties` all silently
  dropped before any caller saw the tool — i.e. a `$ref` that no longer
  resolves. `inputSchema` is now `map[string]any` round-tripped verbatim;
  `normalizeSchema(raw)` only fills nil `type`/`properties`/`required` and
  copies the rest through (and no longer mutates its argument).
- **Replacement, ~600 lines in two files.** `jsonrpc.go`: subprocess spawn,
  newline-framed JSON-RPC 2.0, id correlation, notification dispatch, teardown
  ladder. `protocol.go`: initialize + notifications/initialized + tools/list +
  tools/call, schema normalization, content rendering.
- **Bugs deliberately carried over from mcp-go** (they were fixed there for
  real reasons): cleanup runs under a second `sync.Once` so a server that died
  on its own still gets its FDs closed and reaped; the read loop closes `done`
  so in-flight calls unblock instead of hanging; a call woken by `done` drains
  its response channel first, since a valid reply can land in the same instant
  as EOF.
- **Fixed while passing through:** (1) `exec.Command`, not `CommandContext` —
  the old code needed a comment warning that a caller's `defer cancel()` would
  kill the server, and now the child's lifetime is owned by `close()` alone;
  (2) `tools/list` follows pagination cursors (bounded at 100 pages, stops on a
  repeated cursor, logs if it truncates) — mcp-go's `ListTools` returned page
  one only; (3) `tools/call` sends `{}` rather than `null` for absent
  arguments; (4) server→client requests get a method-not-found reply instead of
  silence, so a server that blocks on one doesn't wedge; (5) the handshake now
  identifies as `agentkit-mcpmgr`, not the hardcoded `"autowork3"`.
- **Protocol-version policy, deliberate deviation:** mcp-go rejects any version
  not in its known list. We accept any non-empty one. We speak a four-method
  subset that has not changed across revisions, so policing it would break
  working setups against servers newer than this library to enforce nothing.
- **Tests** (`mcpmgr/protocol_test.go`, all green under `-race -count=3`):
  handshake + discovery; no-nulls schema; full schema fidelity; every content
  kind (text / multi-block / image / unknown→JSON / isError); a **4 MB single
  frame** (guards `bufio.Reader` over `Scanner` — one frame is one line);
  24 concurrent calls not crossing wires (guards id correlation, which a
  single-threaded test can never catch); cancelled context; notifications
  emitted DURING initialize and after initialized; stderr tail on a refusing
  server; initialize error; stalled tools/list → `ServerReadyErr`; thread
  scoping incl. isolation from project scope and other threads; and the full
  graceful→SIGTERM→SIGKILL ladder verified by PID (measured 5.00s against a
  server that ignores both, process confirmed reaped).
- **Real-server check:** the pre-existing `poly-lsp-mcp` tests pass unchanged
  against the new client.
- **Result:** `go list -deps ./llm ./mcpmgr` → `gopkg.in/yaml.v3` and nothing
  else. `mcpmgr`'s remaining dep is yaml purely for `RenderSecret`'s yaml
  output format.
- **Not done (icebox):** no `Setpgid` — an MCP server that spawns its own
  children still orphans them on kill (unchanged from mcp-go, but now ours to
  fix). No HTTP/SSE/streamable-HTTP transport: `mcpmgr` is stdio-only, and
  remote MCP would need a second transport under the same `call/notify` seam.
  No sampling/elicitation/roots (server→client requests are refused, not
  handled). Dropping `yaml.v3` and `google/uuid` for a truly zero-dep module is
  separately cheap and separately deferred.

### ✅ Slice L — zero third-party dependencies (`agent/id.go`, `mcpmgr/render.go`)
- **Result:** `go.mod` is a module path and a Go version, nothing else.
  `go list -m all` → one line. `go.sum` deleted (it was empty). Every package
  in the module is stdlib-only apart from internal imports.
- **`google/uuid` → `agent.NewID`.** The case was not size (1,323 LOC) but that
  invariant #2 — "`agent` imports ONLY agentkit/llm, agentkit/mcpmgr, and
  stdlib" — was **documented and false**: `go list -deps ./agent` returned
  `github.com/google/uuid`. Now ~20 lines of `crypto/rand` + `encoding/hex`.
  Returns one value, not two: as of Go 1.24 `crypto/rand.Read` never errors.
- **Format is the compatibility surface, not the implementation.** Hosts store
  these beside IDs they minted themselves with google/uuid (autowork3:
  `schema/deployed.sql` documents TEXT columns as "UUID v4 strings", and it
  still uses google/uuid for its own). Output is byte-identical — lowercase
  8-4-4-4-12, version nibble 4, variant bits 10 — so the two stay
  interchangeable in one column. `agent/id_test.go` pins it: canonical-form
  regex over 1000 draws, plus a bit-level pass over 2000 asserting the fixed
  positions are fixed (hyphens/version/variant) AND that every other position
  actually varies — a stuck nibble is what slicing the wrong bytes looks like,
  and a regex over random samples walks straight past it.
- **Note:** this does NOT remove uuid from autowork3, which keeps its own. The
  win is that agentkit is self-contained, not that anything downstream shrinks.
- **`gopkg.in/yaml.v3` → the `yaml` secret format DELETED.** 11,285 LOC (plus
  the three indirect test-only entries it put in go.mod) for one branch of
  `RenderSecret`, on a flat `map[string]string`. Checked before cutting: no
  user — every secret config in autowork3 is `secret_format: env`.
- **Why deleted rather than hand-rolled** (user's call; both were costed): a
  ~15-line emitter was viable — YAML 1.2 is a superset of JSON, so
  `json.Marshal` per key and value produces a valid double-quoted scalar by
  construction and there is no escaping logic of ours to get wrong — but it
  would still have changed the output bytes to `"KEY": "value"`. Deleting an
  unused format is the smaller surface. Same escape hatch either way: a server
  that wants YAML takes `json`, since a JSON object IS a YAML document.
- **Removal is loud, per invariant 4 (no compat shims):** `secret_format: yaml`
  now errors at spawn with `want env|properties|json`, wrapped by
  `materializeSecret`, rather than writing a file the server cannot parse.
  Guarded by `render_test.go`'s "removed yaml format" case.
- **Guardrail:** `go build ./... && go vet ./... && go test ./... -race` green;
  offline demos (`notify`, `schema`) run.
- **Icebox:** nothing left to remove. The standing constraint is now in
  CLAUDE.md as invariant 0 — adding a `require` is a decision, not a
  convenience.

### ✅ Slice M — reasoning budgets, mapped per provider (`llm/reasoning.go`)
- **Why it is a library concern at all:** the two providers use different fields
  and **neither rejects the other's**. Measured 2026-08-14 — llama.cpp b10380 and
  Anthropic's OpenAI-compat endpoint were each sent the wrong field and each
  answered **200 with a normal completion**. A misspelled `reasoning_budget`
  behaves exactly like one that worked, so the mapping has to live where a typo
  is a compile error.

      llama.cpp   reasoning_budget_tokens: N  (+ reasoning_budget_message)
      Anthropic   thinking: {type: "enabled", budget_tokens: N}

- **Dialect is detected, not probed** (`anthropicDialect`), unlike
  `tokenizeRoute`. There is nothing to probe for: both dialects share
  `/v1/chat/completions` and both swallow the foreign field, so a probe returns
  200 either way and learns nothing. Keyed on a `claude-*` model id or an
  `api.anthropic.com` host — the same globs corrallm's passthrough uses.
- **`AutoReasoningBudget` sizes from the real window**, using the two discovery
  paths that already existed: `ContextWindow` (`/props`, or corrallm's
  `/upstream/<model>/props`) and `CountPrompt`. Verified live against corrallm:
  window **188160** → budget **122705** (65%).
- **The 2/3 share is Qwen3.8's own ratio**, not a guess: its card recommends
  262,144 reasoning against 131,072 final response. Those absolutes are quoted
  "within the 1M context length" and do not survive a smaller window; the ratio
  does, and that is the only part carried over.
- **ok=false sends NO budget.** When the window or the prompt size cannot be
  learned, an estimate would be worse than nothing — it inflates the budget, the
  request overruns the context, and the failure surfaces on the request rather
  than at the guess.
- **`ReasoningBudgetMessage` is worth sending on every budgeted llama.cpp
  request.** The cut is HARD: measured on Qwen3.8-27B the reasoning stopped
  mid-word and the message was appended to the fragment. llama.cpp PR #25961
  adds a soft ratio (warn at a fraction of the budget, wait for a newline) but
  is a DRAFT and not upstream; until it merges the message is the only thing
  that tells the model what happened.
- **`EnableThinking` exists because the server flag is only a default.**
  Qwen3.8 ships thinking ON; a deployment may launch with `--reasoning off`, and
  llama.cpp reads `chat_template_kwargs.enable_thinking` off each request to
  override it. Anthropic has no separate toggle — a budget IS the toggle — so
  the field is unused on that dialect.
- **Not verified:** whether Anthropic's compat layer honours the budget
  *precisely*. Evidence that it honours it at all: the same message with
  `thinking` set returned prompt_tokens 46 / completion 182 against 17 / 53
  without it. Thinking content is not surfaced in the OpenAI response shape.

### ✅ Slice N — audio, video and files on a user message (`llm/client.go`, `agent/mediatokens.go`, 2026-11-06)
- `ContentPart` gains `InputAudio` (`input_audio`, BARE base64 + format),
  `VideoURL` (`video_url`: vLLM's shape, and llama.cpp's alias of its
  `input_video`), `File` (`file`, data: URI in `file_data`). Helpers `AudioData`,
  `VideoPart`/`VideoData`, `FileData`/`PDFData`. Wire shapes verified in source:
  vLLM main b2094acc, llama.cpp master 6c01da62.
- shim v0.5.0 (`dd29649`): a file → `document` (PDF base64, text → plain-text
  source); audio, video, file_id, file by URL, other mimes → error wrapping
  `ErrUnsupportedContent` (re-exported as `llm.ErrUnsupportedContent`); reverse
  maps a base64 PDF document back to `file`. Refused before any HTTP.
- **Decision (Carl, 2026-11-06):** unsupported media FAILS LOUDLY; agentkit never
  strips a part. The fallback (transcribe, describe, caption) is host policy.
- `messageTokens` → `partTokens`: PDF = pages × (3000 + 1600), page objects
  counted, else 1 per 100 KB; audio 32 tok/s (WAV header, else 128 kbps); video
  300 tok/s at 1 Mbps, URL = 60 s; text file = its text. All err high.
- **Not verified:** the token constants against a real server's Usage; no live
  test run (llama.cpp refuses a `file` part — corrallm converts PDFs first).

## Closed from "What's next"
- ~~**Repos/publish**~~ ✅ **DONE.** agentkit is on `main` at
  `github.com/IodeSystems/agentkit`, pushed and green (no
  `fix/cached-token-accounting` branch — that was stale). raglit has a remote
  (`github.com/IodeSystems/raglit`) and is on `main`. dun likewise.

### ✅ Slice G — multi-index + selection (raglit `400c8a0`) — SHIPPED
- `OpenIndex(home,name)` — "default"=index.sqlite, others=index-<name>.sqlite,
  sharing originals/pages; name sanitized to [a-z0-9_-] (no traversal).
  `Registry` (Get caches/creates, Names scans disk, SetEmbedder-all).
- serve hosts the registry: `search` defaults to ALL (RRF-merged, hits tagged by
  `index`) or a comma-set; `ingest` targets an index (created on demand);
  `index_status` per-index/aggregate; `list_indexes`. One background loop drains
  every index round-robin (per-index workers cached). `--index` on single-index
  CLI (default "default" = existing file, back-compat).
- **Live-watch selection: no code needed** — `ragnotify.MCPFinder` passes
  `Opts.ExtraArgs {"index":...}` to search (default all = omit). Runtime
  `select_indexes` tool DEFERRED (static/initial selection covers the ask).
- **Verified over MCP stdio:** ingest to two indexes, list_indexes, search-all
  (both, tagged) + scoped search. Registry unit tests green.

### Fragment sizing (raglit `6f4a78e`) — decided + shipped
- ~500-word floor: below it a hit can't concept-chain. Assembler greedily
  absorbs sub-floor sibling fragments (MinChars ~3000) up to a ceiling
  (MaxChars ~9000). Oversized fragments → pointer notifications (fetch on
  demand), NOT summaries (deferred; extra cost + staleness). Prompt asks ~400-800
  words.
- **Committed:** agentkit `9471217` (multimodal llm) + `f7af638` (ragnotify),
  on `fix/cached-token-accounting`. raglit new repo `main`: `85e2533` (core +
  home) + `383cd9e` (OCR). None pushed.
- **Still open (user):** ragtag search-result JSON shape for
  `ragnotify.ParseHits` (carried from slice 8; raglit's serve output already
  matches it, so this only matters for pointing ragnotify at real ragtag).

## Status: the whole arc (slices 1–5b) is SHIPPED + committed
- agentkit: initial commit `e152268` (not pushed; not yet its own remote).
- autowork3: branch `agentkit-extraction`, commits `840d37c` (extraction +
  notification lifecycle) + `646d348` (5b). Not pushed.

## Slice 3 and 4 follow-ups: the parts already done
(The open leftovers moved to `plan/icebox.md`. Original text below, unchanged.)

### (leftover moved to icebox.md) Slice 3 — wire the remaining tablestakes (autowork3 side)
Status re-checked by grepping autowork3, not assumed:
- ✅ **lifting** — `internal/server/pending_lifts.go` uses
  `agent.PendingResult`.
- ✅ **injection/batching** — `internal/harness/session.go` implements
  `ClaimPending` over `thread_event_deliveries`.
- ✅ **notification lifecycle** — `agent.NotificationPreparer` +
  `RevalidateStore`/`Revalidator` wired in `internal/server/notify_revalidate.go`.
- ◻ **grammar/schema Validator** — the ONLY one still open. No
  `ValidatingDispatcher` / `agent.Validator` reference anywhere in autowork3;
  the dispatcher-enforcement retry for protocol-bound roles under
  `tool_choice=required` has not been moved onto the primitive.

### (leftover moved to icebox.md) Slice 4 — collapse the harness to a thin adapter
- Delete the now-moved loop/shaper code from autowork3; `harness` package
  becomes orchestration-only (roles, scheduler, provider lanes stay in
  autowork3). Verify full suite green.
- ✅ **The 2nd consumer already exists: `dun`** (`../dun`, coding-agent harness,
  `replace` directive). It implements `Store` over a local session file, drives
  `Session.Turn` over three MCP servers, and is in daily use — a stronger test
  of host-neutrality than a purpose-built second consumer would have been.
  What it proved: the seams that are func types (`ToolDispatcher`) took
  wrappers cleanly (`withLiftedQueue`); the one gap it had to route around was
  server→client MCP push, since fixed. **Still open:** the deliberate reread —
  walk dun for places it reaches AROUND the contract rather than wrapping it,
  because those mark the contract being wrong. Not yet done.

### ✅ Slice N — fair-share tickets: a retry that is the same caller (`llm/backpressure.go`, `llm/client.go`)

- **The problem is on the server's side of the wire, but only the client can fix
  it.** corrallm cannot tell a caller returning for the fourth time from one
  arriving for the first, so on a one-slot backend the returning caller starves:
  every retry is outranked by somebody's first attempt. Measured on the live box
  before this landed — **dun 175 queue-timeouts in 7 days, yscr 157**, all
  against `maxConcurrent: 1`.
- **`Backpressure.Ticket`** reads the id corrallm mints on a 429 (header
  `X-Corrallm-Ticket` wins over `error.ticket`; an intermediary can rewrite one
  and not the other). `postWithRetry` echoes it as `X-Corrallm-Request-Id` on
  every later attempt, and never clears it once set: a 429 that omits it must
  not silently turn this caller back into a stranger.
- **`ChatOpts.RequestID`** seeds that from OUTSIDE the loop, which is the case
  the echo alone misses: a turn-scope retry (host re-runs the whole turn after a
  mid-stream death) builds a fresh `postWithRetry` and would arrive as a
  stranger having forfeited the waiting it already did. `callIdent` carries it
  beside `TraceID` so two optional strings cannot be swapped positionally.
- **Pass back the SERVER's ticket, not an id of your own.** corrallm signs what
  it mints and grants queue age only to those; an arbitrary id groups its log —
  worth having — but earns no priority, since otherwise priority would be a
  header anyone can write. Hosts learn it from `RetryEvent.BP.Ticket`.
- Nothing is required of a server that does not issue tickets: the header is
  only sent once one arrives, so a plain OpenAI endpoint never sees it. No new
  dependency; one field on `Backpressure`, one on `ChatOpts`.

## Claude Messages API: finished gaps (moved from `plan/claude-api-plan.md`, 2026-11-06)

Gap rows marked ✅, unchanged (columns: #, status, gap, now, proposal / result; the first table has 4 columns, the second has 5 with Size):

| 1 | ✅ | Forced `ToolChoice` (object or `required`) | `required` is `{type:any}`, a named function `{type:tool,name:X}` | Done. On Opus 5.5, Sonnet 5.5, Fable 5.1 and Mythos 5.1, which return a 400, it is `auto`; a named function is then the only tool sent, and `required` stays `auto` over every tool (`noForcedToolChoice`) |
| 7 | ✅ | Rate limits and cost | Response headers read as on any provider | Check Anthropic's header names reach `rateLimitsFrom` | Small |
| 8 | ✅ | Retries | The client's own retries, `RetryBudget` and `OnRetry` | Done by the shim move | Done |
| 13 | ✅ | Spend | The shim estimates usage from Anthropic's list (`price.go`) and marks it; agentkit reports it as `CurrencyUSDEstimate`, never summed with a reported figure. A host overrides with `Client.ClaudePrices`, each from its own file | Keep `PricesAsOf` current | Done |

Note on gap 1 (forced `ToolChoice`): its supporting text (dun `fork.go`, the cache-miss cost) stays in `claude-api-plan.md` under "Only slice 1 mattered".

### Release (done: agentkit v0.24.0 is tagged; the version question is closed)

◻ Tag agentkit, then dun bumps it. dun needs no code change.

**blocking decisions:** the version (Carl). Slice 1 is in; slice 2 has no consumer
and need not block it.


## Moved 2026-11-11

> Moved verbatim from `plan/plan.md`; only the marks changed. Open gaps of the
> capability record stay in plan.md; the live PDF check is in icebox.md.

### ✅ `files` read: byte-offset paging, grep windows in long lines (2026-11-06)
For dun retiring its `read_saved` tool (dun aw4 issue i_1m6t8yrva6w1app5mjdwv5): saved output becomes a file under /tmp that `read` must handle as well as `read_saved` did. Owner's rule from dun (docs/decisions.md): line-based readers are useless on text with no lines. `read` takes `at` (byte offset; pages up to ReadMax, rune-safe both ends, header names the next `at`; negative counts from the end; not with offset/limit). A line cut for exceeding the cap names the `at` that continues it. `grep` shows a match past a long line's first 300 bytes as a window around it (was: the head, without the match), with the `at` of the window (rg: `absolute_offset`; Go engine: counted).
- Tests: `files/page_test.go`; both engines verified with rg 14.1.0 (rg is not on PATH on the dev box; the rg test variant skips without it).
- **next:** released in v0.25.0; dun bumps and retires `read_saved`.
- **risks:** grep output changes for every host (aw4 builds from source via replace): a long match line now starts with `…`. `at` adds ~170 chars to the read schema on every request. A multi-match line shows only the window of its first match.
- **blocking decisions:** none.
- **optional extensions:** a window per match on a line with several.

### ✅ Per-(endpoint, model) capability record (2026-11-07)
Requested by dun-bb, owner direction (aw4 issue i_1m6v7hgpwcwrk5pbswp0w6, project agentkit, 4 attachments). agentkit keeps a capability record per (endpoint, model) and translates requests by it, so dun works on any OpenAI-compatible API plus Anthropic. Learning is client-side and costs no extra requests:
- from normal traffic: the reasoning tokens reported for the control that was sent;
- from refusals: a 400 that names a field updates the record and the request is sent again, once;
- from declared metadata when the endpoint has it (corrallm `thinking_*`, OpenRouter `supported_parameters`);
- an explicit probe only on dun's `/model probe`. Extend `llm.ProbeToolSurface`; do not start a second prober.

Scope: reasoning (off, efforts, budget field and its minimum), real context and output limits, tool calls (parallel, tool_choice forcing, argument fidelity), streaming (usage in the stream, reasoning field shape), sampling (logit_bias, banned strings, DRY), constrained decoding (GBNF, response_format json_schema, vLLM guided_*, strict tools), modalities. corrallm should use these helpers and not build its own.
- Evidence (dun-bb, Fireworks GLM-5.3, 2026-11-07): `reasoning_effort: "none"` → 400 (thinking-only); unset → 300 max_tokens all thinking, empty content; "low", "minimal" and an integer (64) accepted; `thinking.budget_tokens` must be ≥ 1024. Median reasoning: 791 tokens at the default, 103 at low.
- Decided (Carl, 2026-11-07, "use the most open standard"): the openai dialect sends the OpenAI Chat Completions values as given (none, minimal, low, medium, high, xhigh); off is "none". This replaces dun-bb's stopgap `bbead4f` (off → "low"). GLM-5.3's 400 on "none" is a per-model gap for the record, not a global mapping; until the record exists, dun sets "minimal" for that provider.
- Design: `plan/capabilities-design.md` (2026-11-07). Slices: 1 core, 2 learn (+ reasoning translation), 3 declared (corrallm/OpenRouter `/models`), 4 probe, 5 hosts.
- Slices 1–4 done 2026-11-07 (not pushed, not tagged): core `2944095`, declared `e209053`+`c9ef602`, probe `ef35608`, learn+translate `840ff6c` (SHARED PATH: `chatBody`/`sendChat`/stream reader), integration fix `a5d91b1` (probe requests are raw: no translation, no traffic learning). API: `SetCapabilities`, `Capabilities()`, `OnLearn`, `OnTranslate`, `ResendOnRefusal` (false), `LoadDeclared` (uses `/v1/models` when the base lacks `/v1`), `ProbeCapabilities(ctx, c, ProbeOpts{Context})`.
- Slice 5, dun: done on dun branch `capabilities` (dun-bb, 2026-11-07, built via GOWORK against `a479e71`). `TrackCaps` in `tuneClient` covers main and child clients; record in `$DUN_HOME/capabilities/<sha(endpoint\nmodel)>.json`; `effort_off` pinned as SourceHost; `/model caps`, `/model probe`. dun main keeps `d41e9a1` until a tag.
- Passthrough for proxies (Carl, 2026-11-07): `Client.TranslateBody(map)` and `Client.LearnResponse(sent, status, body)` for a body the Client did not build (corrallm forwards raw bodies). Also fixed: a JSON-decoded `max_tokens` (float64) read as unset, so the output cap RAISED it.
- Released 2026-11-09: agentkit v0.27.0: LoadDeclared reads corrallm's published `capabilities` (c8ccbbf; not yet checked against a live /v1/models body, corrallm-2c sends one when its table has a record); taskgraph node shape and unknown-field refusal (ad9e4b3, 95fcc26). corrallm v0.2.1 and dun v0.3.0 (on v0.26.0) released.
- Released 2026-11-08: agentkit v0.26.0 (5b4c6ee, shim v0.5.0) and shim v0.6.0 (290b9de). **next:** dun merges `capabilities` and bumps; corrallm (slice 5b) wires the passthrough pair into its per-candidate rewrite sequence. corrallm-2c's placement (2026-11-07, no diff yet): TranslateBody after each `withSampling` (chat completions; /v1/messages turned into chat), not on nativeMessages; LearnResponse in the deferred finish with the pre-shim body, Anthropic targets included; a record-only `llm.Client` per (Target URL, upstreamID), stored in SQLite; `clampMaxTokens` stays; remote OpenAI-API backends only. Decided (Carl, 2026-11-07): the metadata transform runs on ALL upstream proxy providers (remote targets, Anthropic included), never per key. Probes yes, but only run manually (admin action per backend/model). corrallm gets a single extensible transform chain (request side + response-side writers); the OpenAI alignment (TranslateBody/LearnResponse) is one transform; the guardrails (P67, input and guardOutWriter) use the same chain. corrallm-2c's chain design (2026-11-07) reviewed and OK'd with changes: guard-in as a stage of a once-per-request chain (same interface); Applies evaluated at position; a test for the /v1/messages reorder; an innermost raw tap (8 KiB, error bodies) so LearnResponse sees Anthropic's own bytes; native /v1/messages to Anthropic skips align (known gap); no resend after a taught refusal. Commits: 1 chain refactor (no agentkit bump), 2 raw tap + align + capability table/registry (needs the tag), 3 manual probe endpoint `POST /api/v1/capabilities/probe`. Waits on: commit 1 diff; a tag.
- dun stores the whole `Capabilities()` snapshot under its store lock on each OnLearn (no out-of-order writes) and drops SourceHost facts before storing, so a pin lives only as long as its config line.
- **gaps:** traffic learning picks `reasoning.off` by ladder order; only the probe picks by observed reasoning tokens (dun: GLM `low` 107 chars < `minimal` 220, one sample). The probe detects a 4xx by matching `llm: status NNN` in the error text (no typed status error). `think_tags` is never learned (no inline-think detection to hook).
- **risks:** a 400-then-resend is a second retry rung beside the overflow resend; both must stay bounded to one. A record learned from one bad response pins wrong behavior (the same trap as `ShapeHint.Scale`), and now persists in the host's store too: the report must carry its evidence (what was sent, what came back) so a host can expire or override it.
- Decided (Carl, 2026-11-07): agentkit does not store the record. What it learns is reported to the holder (a callback on the Client), and corrallm and dun each store it themselves; the host seeds the Client from its store at start. agentkit keeps only the in-memory copy for the Client's life.
- Decided (Carl, 2026-11-08, "dun (through agentkit) can make corrallm ctx smaller"): limits only narrow downstream. corrallm's window and `clampMaxTokens` are the ceiling; dun (via agentkit: the record's `limits.*`, `ShapeHint.Window`, `applyGeneration`) may ask for less, never more. The smallest value wins by design; each layer that lowers `max_tokens` says so (agentkit `OnTranslate`, corrallm activity note), so it is not silent.
- Decided (Carl, 2026-11-08): corrallm publishes the record on `/v1/models`: per model a `capabilities` field, key → `{value, source, at}` (evidence stays on the dashboard). agentkit `LoadDeclared` reads it as `declared` (a proxy's evidence is not this Client's evidence), so a Client's own refusals and observations still win.
- Decided (Carl, 2026-11-08, "sensible stuff", my calls): `ResendOnRefusal` stays off by default (a host opts in; corrallm never resends after a taught refusal); dun keeps `rescue.go` as a second rung.
- Decided (Carl, 2026-11-08): no caller ever gets a tool call it could run with truncated arguments. With loop detection on, corrallm holds tool calls to the end of the reply on every path (native and converted /v1/messages: a6d67d0; plain chat: asked of corrallm-2c), and drops them on a cut. The shim's `ReverseStream.End()` with no finish_reason sends an `error` event instead of a normal end (shim 290b9de, not tagged; corrallm passes it through while holding).
- **next (agentkit):** `LoadDeclared` reads corrallm's `capabilities` field (after corrallm ships it; fixture from the live body).
- **blocking decisions:** none open.

### ✅ corrallm upgrade to agentkit v0.24.0 + shim v0.5.0 (2026-11-06)
corrallm committed the bump as `a18fe07` (go.mod/go.sum only, no code changes), then the PDF rule as `1fc9519` (replaced the unpushed `5cd7b16`). By its own report, build, vet and `go test ./...` pass with GOWORK=off. Deployed 2026-11-06 as v0.1.0-97-g1fc9519 (pushed af31a95..1fc9519). Live checks by corrallm-12: Swift alias → text conversion OK; chandra → vision OK.
- **remaining:** a live PDF to Claude, not verified. The anthropic daily budget was spent and the claude sub-* path needs a caller login. Covered by integration tests only. Waits on: budget reset (23:59 UTC) or a sub login.
- **next:** fold corrallm's translator use of the shim into `claude-api-plan.md` "Future: corrallm owns Claude".
- **risks:** conversion runs once, before the lane walk, using the lane's first member's strategy, so in lane [claude-sub-*, Swift] the Swift fallback gets the default text, not its own `pdf: vision` (behavior that already existed). No live check yet that Claude receives a `document` block. Shim errors (incl. `ErrUnsupportedContent`) surface as 400 `invalid_request_error`.
- **decided (Carl, 2026-11-06, revised):** native first, else convert. A model that reads PDFs natively (Claude) gets the part unchanged. Otherwise the configured `pdf:` strategy is used, else the built-in `text` default. This replaces corrallm `5cd7b16` (strategy-only, which cost the fireworks models PDF reading). Implemented in `1fc9519`: the native signal is the backend's `api: anthropic`. A native backend ignores an explicit strategy; no Claude model sets one today. One test per branch, `go test ./...` green by corrallm-12's report. Swift's own strategy is `pdf: text` (live config rev 239, after it OOM-crashed on `pdf: vision`; chandra2 is the PDF/image model, Carl). ConvertFor now resolves aliases (`b7d2be9`, pushed, not deployed).
- **optional extensions:** `count_tokens` in corrallm (see icebox: shim `EstimateTokens` counts base64).

### Releases
- 2026-12-08: agentkit v0.49.0: loopdetector `short` kind for short-period loops with irregular whitespace (9452d73); a context refusal inside a started stream is `InputTooLargeError` (3eac268).
- 2026-12-08: agentkit v0.48.1: more servers' context refusals are `InputTooLargeError`, with counts (fcf7a87).
- 2026-12-08: agentkit v0.48.0: the over-target LOD boundary is sticky, so builds extend each other (1658ddc); taskgraph `plan_add` resolves a need named by exact title (508ceb9).
- 2026-12-08: agentkit v0.47.1: the prefix fold renders the entries the session sent, not the store's now (6abdf98).
- 2026-12-08: agentkit v0.47.0: the prefix fold renders history as the session's last build did (ac9fdf2, 5eb9d75); endpoint profiles (63d65bc, baabb24); reasoning.replay refusal precedence and `wanted` (99c58f4..3445dd7); opt-in prompt-too-large rescue and overflow policy (8162890, 07083d0); Shaper render-time cap (9a87b20); compress rule moved to loopdetector (f7f881f).
- 2026-11-30: agentkit v0.46.0: overflow finish reason + output cap (bf357b5), compress loop cut (159550d, args opt-in), loopdetector compress + letterless (84887f2). dun-2a asked for the dun release; Carl approved here.
- 2026-11-28: agentkit v0.45.0: mcpmgr CallToolRaw/OutputSchema/Annotations (e5ece35), openai-dialect reasoning budget (ab5754e), Manager.RefreshTools (0e21cfe). dun-2a asked for dun lean release; Carl approved here.
- 2026-11-27: agentkit v0.44.3: llama.cpp template effort refusal + listed-level learning (90a41ce). dun-2a asked (L2 eval on local Qwen blocked); Carl approved here.
- 2026-11-27: agentkit v0.44.2: taskgraph Report/Result (c826b4b). dun-2a asked; Carl confirmed here.
- 2026-11-27: agentkit v0.44.1: taskgraph Markdown owner line + section rule (c109353). dun-2a asked; Carl approved here.
- 2026-11-27: agentkit v0.44.0 + shim v0.7.0: reasoning replay (c82e9ec, 47bba77, c4628db; shim 66adce2), taskgraph Effort/Meta/Markdown/Validate (ca3fdbf, f5d8c5b). dun-2a asked (4.6x pi's cost on DeepSeek; plan as a Markdown file); Carl approved here.
- 2026-11-27: agentkit v0.43.1: MCP cancellation both directions + `RequestID` (6f52d0d). dun-2a asked for mcpshell host callbacks; Carl approved here.
- 2026-11-26: agentkit v0.43.0: effort max sensed (bffdc2b, eb91e1c), provider-keyed capability record (4162336, 89bc8d2). dun-2a asked (frontier-harness-eval forces max); Carl confirmed here, picked provider/model keying, pin-else-narrowest, one release.
- 2026-11-25: agentkit v0.42.0: tool-result media (5d7ac62, 26f7fd5, df8fd93), read_file media + scalers (bb169a6, 697cb5d), e2e test (bfac4cc), media stubs + `media:` recall, stub as string. dun-2a asked (Carl, from the dun session); Carl approved here.
- 2026-11-25: agentkit v0.41.2: cost currency from body `usage.cost_currency`, corrallm `cost_source` stopgap, OpenRouter USD, `CurrencyCredits` removed (0780de0). dun-2a asked (Air shows no price unless USD); Carl approved.
- 2026-11-25: agentkit v0.41.1: malformed-call repair + same-reason resend stop (5eb3abf); wire dump `AGENTKIT_WIRE_DUMP` (6c02b08); OnUsage final finish reason (e650832). Carl saw MALFORMED_FUNCTION_CALL repeat on resend (via dun-2a); Carl approved.
- 2026-11-25: agentkit v0.41.0: provider-failure resend, `MaxProviderFailRetries`/`OnProviderFailRetry` (f4ac2c2, dun-2a relayed Carl; rule from pi 9b911b4); stream error status decides retry for a string code (eaadc44, dun-2a found, corrallm-72 confirmed); no-prefill tests (0dbfca5, another session). Carl approved.
- 2026-11-22: agentkit v0.40.0: trace and response ids (d3c05f8); queue-timeout stream parity (6ce5636, corrallm-72 asked); taskgraph close attribution (849b13c, dun-2a asked); other sessions ca4c45d..7ea2db7. Carl approved.
- 2026-11-20: agentkit v0.39.0: fold accounting on one basis, `SummaryTokens`/`PinnedTokens` (bae18ec); `FoldMidLOD` (71eaf5b, docs 139a449); `FirstByteTimeout` 15m (8049994+, aw4-91 found corrallm holds queued requests up to 12m); batch path + citations (9f47e91..281f83d, another session). dun-2a asked; Carl approved.
- 2026-11-19: agentkit v0.38.0: `TokensAfter` without LOD, `TokensAfterFull` removed (b07910f); typed `StreamError` + pre-output retry (4756827); `Usage.Model` (2fbed55); finish_reason/native_finish_reason + `reasoning_details` (8eb66eb); mcpmgr roots (85c5b08); taskgraph `Graph.NoNode` (43c75db); `ErrEmptyReply` (cab0015); stall timeouts + transport (aad69ca); mandatory-reasoning fold tests (f9a4fbb). dun-bf asked; Carl approved.
- 2026-11-18: agentkit v0.37.0: `ShaperPolicy.FoldKeepPct`, `CompactionInfo.KeptCount/KeptTokens/TokensAfterFull` (96cdd09; dun-bf proposed, dun sets 55).
- 2026-11-18: agentkit v0.36.0: mid-turn user words render after the round's tool results; `RenderOptions`/`ShaperPolicy.FoldUserIntoToolResult`, `DefaultContextBuilderWith` (fac03c4; dun-bf asked).
- 2026-11-18: agentkit v0.35.0: one effort scale, `ChatOpts.Effort`, lower-first clamp, `EffortChoice`/`EffortSupport` (d196fd9, docs b3051ca; dun-bf asked; breaks dun `applyEffort` and aw4 `thinking.go` at compile time).
- 2026-11-18: agentkit v0.34.0: split prefix fold + `IsFold` (b472cb2), thinking-only off forms (9773824), resend on by default, `ResendOnRefusal` → `NoResendOnRefusal` (635dc26).
- 2026-11-18: agentkit v0.33.1: the prefix fold sends the session's PromptCacheKey (4793552; dun waits on it to wire SessionPrefix).
- 2026-11-18: agentkit v0.33.0: `Shaper.SessionPrefix` lets a single-stage fold reuse the session's cached prefix (50fb94e; opt-in; the fold request does not set PromptCacheKey yet, so dun waits to wire it).
- 2026-11-17: agentkit v0.32.2: `Session.UnrunResult` words the result of a call a cancel skipped (81801e4; dun asked, its interrupt wording).
- 2026-11-17: agentkit v0.32.1: a canceled Turn never leaves a tool call without a result (f3cbe0b).
- 2026-11-17: agentkit v0.32.0: `ShaperPolicy.PinLatestUser` keeps the turn's ask through folds (880eed7; dun-bf asked, dun v0.6.0 waits on it).
- 2026-11-16: agentkit v0.31.0: a reasoning-only round is repaired once per Turn, `TurnReasoningCut` (8f2352c); a spent 402 takes AskedWait from retry_at, the regain date or Retry-After (b3a7368).
- 2026-11-15: agentkit v0.30.0: `prompt_cache_key` per session and compaction marker, refused → learned and dropped (fbab5f2); a provider's billing 400/403/429 is `BudgetSpentError` typed `upstream_funds_exhausted` (f35ec49).
- 2026-11-12: agentkit v0.29.0: taskgraph split into four tools, `ERROR: plan: ` refusals (ee3007a).
- 2026-11-11: agentkit v0.28.0: Usage.ServedModel/RequestID and agent.EntryUsage per round (3a2a367, c11ed28).
- 2026-11-11: agentkit v0.27.1: refusal facts learned only from a 400 or 422 (994d7b5).
- 2026-11-09: agentkit v0.27.0: LoadDeclared reads corrallm's `capabilities` (c8ccbbf); taskgraph node shape (ad9e4b3) and unknown-field refusal (95fcc26).
- 2026-11-08: agentkit v0.26.0 (5b4c6ee, shim v0.5.0) and shim v0.6.0 (290b9de).
- Consumers at the time: corrallm v0.2.1 → v0.2.2 (learn() skipped after a funds rewrite, de207fb); dun v0.3.0 (v0.26.0), v0.4.1 (v0.27.0).

### ✅ Cancel during tool dispatch no longer leaves orphan tool calls (2026-11-17, Carl approved)
Once ctx is done the dispatch loop stops, answers the current and remaining calls with `ERROR: canceled before this call ran`, writes every result under `context.WithoutCancel`, and Turn returns ctx.Err() (TurnCanceled) with no further chat round. Tests: `agent/cancel_dispatch_test.go`. Synthetic results skip slot capture and EncodeToolResult (no per-result hook exists). The KindToolCall persist also runs under `WithoutCancel`, so a round the model already returned is written whole and then answered.
- 2026-11-30: compress loop rule moved from `llm.RepetitionGuard` to `loopdetector` (Carl: heuristic with false positives, so opt-in, content/reasoning only). Removed `CompressWindow`/`CompressRatio`/`CompressArgs`/`RepetitionInfo.Rule`/`Ratio`, `RuleCompress`/`RulePeriod`; new `loopdetector.Config.CompressWindow`/`CompressRatio`, `llm.KindCompress`. Supersedes the compress lines of v0.46.0.

## Moved 2026-12-15

> Moved verbatim from `plan/plan.md` when "Current state" was rewritten for
> v0.50; only the marks changed (reasoning replay ◐ → ✅: its "next" is done,
> shim v0.7.0 is tagged and required, released in v0.44.0; its live-check risks
> still hold).

### "Current state (2026-11-11)", as it stood
- Release: agentkit v0.46.0 (`agent.Overflow.FinishReason`/`NativeFinishReason`/`MaxTokens` from new `llm.Usage.MaxTokens` (cap on the wire after the clamp, shim default on the Messages API); RepetitionGuard compressibility cut, default on for content and reasoning (`CompressWindow` 4096, `CompressRatio` 20), tool-call arguments only with `CompressArgs`; `RepetitionInfo.Rule`/`Ratio`; loopdetector `KindCompress` + opt-in `Config.Letterless`; not checked on real model streams). Before it, v0.45.0 (mcpmgr raw tool surface: `MCPTool.OutputSchema`/`Annotations` verbatim, `Manager.CallToolRaw` → `*CallToolResult`, `Manager.RefreshTools` re-lists on the live connection; openai dialect sends `reasoning_budget_tokens` (+ `_message`) for an explicit budget above none, a refusal is learned and the fields dropped; list_changed over http and CallToolRaw scoping/secrets untested). Before it, v0.44.3 (llama.cpp `reasoning_effort "X" is not supported by the chat template` teaches a refusal anchored to the sent effort; a body listing supported levels (llama.cpp, OpenAI) teaches the whole set in one 400, `none` untouched; OpenAI's list now also refuses xhigh). Before it, v0.44.2 (taskgraph `Node.Report` (plan_add + plan_update, `report:` line) and `Node.Result` (host-set, plan_update only, `result:` line), single-line, plan_show prints both). Before it, v0.44.1 (taskgraph Markdown: optional `owner:` line ↔ `Node.Owner`; only `## <id> [<box>] <title>` starts a step, other `##` lines are body; a mistyped box is a Problem with its line). Before it, v0.44.0 (reasoning replay: `Message.Reasoning`/`ReasoningOpaque` (reasoning_details shape for every provider), `Entry.ReasoningOpaque`, `ShaperPolicy.ReplayReasoning` none (default, byte-identical)/turn/all; wire: reasoning_content (openai, llama.cpp), OpenRouter reasoning_details or reasoning, Messages API signed thinking via shim v0.7.0 (unsigned dropped); refusal learned as `reasoning.replay`; details text counts as reasoning only while no plain reasoning delta came; taskgraph `Node.Effort`/`Meta`, `Graph.Goal`, `Graph.Markdown`/`ParseMarkdown`/`Validate` (Owner/ClosedAt/ClosedBy/Meta not in the format); not checked live). Before it, v0.43.1 (MCP cancellation, stdio + http: a server's `notifications/cancelled` cancels that server→client handler's own ctx and suppresses its reply; a cancelled outbound call sends `notifications/cancelled {requestId, reason}`, never for initialize; `mcpmgr.RequestID(ctx)`; initialize exclusion untested; not checked live against mcpshell). Before it, v0.43.0 (effort max sent as asked on openai/openrouter, a refusal teaches and steps down to xhigh, probe ladder has max, OpenRouter `reasoning.effort` now learned; capability record keyed endpoint+model+provider: route from `X-Corrallm-Served` + body `provider`/`error.metadata.provider_name`, `ChatOpts.Provider` pin, unpinned = narrowest of all routes, `ProviderCapabilities()`, `LearnResponseFrom`, accepted effort learned at body/stream end; breaks record storage in dun/corrallm; silent OpenRouter effort downgrade not learnable (no response field), waits on a wire dump; not checked live). Before it, v0.42.0 (media in tool results: `llm.ToolResult`, `agent.ToolDispatcher` returns it (breaks every dispatcher), `Session.PrepareToolResult`; llm routes tool media per endpoint (Messages API native, OpenAI format "<mime> is attached in the next user message" + one user message after the run, unsupported kinds omitted with a label); files read returns image/audio/video/PDF under `MediaPolicy` (on, 5 MiB, 1568 px; magick/convert/ffmpeg/vipsthumbnail/stdlib scaling, safe exec), `Config.OnMedia`; `ShaperPolicy.StubMediaOlderThan` + `media:` refs read back via `Config.MediaRef`/`Session.MediaRef`; MCP media declined (shrink MCP surface); ffmpeg/vipsthumbnail real runs and llama.cpp/vLLM templates not checked). Before it, v0.41.2 (cost currency: body `usage.cost_currency` first, `usage.cost_source` (corrallm) → USD, OpenRouter → USD, `CurrencyCredits` removed; breaks readers of `CurrencyCredits`; cost_currency not live on corrallm yet). Before it, v0.41.1 (MALFORMED_FUNCTION_CALL is not resent: a cause-naming repair, `MalformedCallTag`, `Session.MaxMalformedCallRepairs` (3, own budget), then `ErrEmptyReply`; a resent native reason stops after 2 in a row; `AGENTKIT_WIRE_DUMP=<dir>` raw wire dump, one file per HTTP attempt, auth redacted; `Client.OnUsage` gets the stream's final finish reason; not checked live). Before it, v0.41.0 (a provider failure reported as a stop is resent before the repairs: empty round, finish "stop", native reason off the clean-stop allowlist, `Session.MaxProviderFailRetries` (10, backoff 1s doubling capped 5m), `Session.OnProviderFailRetry`; a stream error with a string code retries on its 429/5xx `status`; not checked live). Before it, v0.40.0 (trace ids: `Usage.TraceID`/`ResponseID`, `llm.WithTraceID`, `ChatOpts.Headers`; a queue-timeout stream event retries like a queue-timeout 429, `StreamError.Reason`/`Status`; taskgraph `Node.ClosedAt`/`ClosedBy`, `WithClosedBy`; plus other sessions: speech package, strict tools on the Claude wire, fold usage in the session ledger, `StallTimeout` 5m; X-Generation-Id and the speech package not checked live). Before it, v0.39.0 (fold accounting on one basis: `CompactionInfo.SummaryTokens`/`PinnedTokens`, kept/after measured after `Store.Compact`, `TokensBefore`/`TokensAfter` exclude the system prompt; `messageTokens` counts tool calls; opt-in `ShaperPolicy.FoldMidLOD`; `FirstByteTimeout` default 15m; batch path `ChatOpts.Batch`/`Usage.Batch`/`BatchRate`, citation metadata; FoldMidLOD and batch not checked live). Before it, v0.38.0 (`TokensAfter` is what the next build sends, `TokensAfterFull` removed; typed `StreamError` + pre-output stream retry; `Usage.Model`; finish_reason/native_finish_reason; OpenRouter `reasoning_details`; mcpmgr roots: `ClientCapabilities`, `SetRequestHandler`, `Notify`; taskgraph unknown-id error lists nodes; empty round repaired once then `ErrEmptyReply`; `FirstByteTimeout`/`StallTimeout`, `StallError`, client-owned transport with HTTP/2 pings; breaks `TokensAfterFull` readers; stall and empty-reply not checked live). Before it, v0.37.0 (`ShaperPolicy.FoldKeepPct`; `CompactionInfo.KeptCount/KeptTokens`). Before it, v0.36.0 (words typed during a tool render after its result; `FoldUserIntoToolResult` fallback). Before it, v0.35.0 (one effort scale: `ChatOpts.Effort` replaces `ReasoningEffort`/`EnableThinking`, `EffortFor`/`EffortSupport`, lower-first clamp; breaks callers of the removed fields). Before it, v0.34.0 (split fold's first request is the session prefix; `agent.IsFold`; thinking-only off forms dropped; resend after a teaching refusal ON by default, `NoResendOnRefusal`). Before it, v0.33.1 (prefix fold sends the session's PromptCacheKey), v0.33.0 (`Shaper.SessionPrefix`), v0.32.2 (`Session.UnrunResult`), v0.32.1 (cancel answers every unrun tool call), v0.32.0 (`ShaperPolicy.PinLatestUser`), v0.31.0 (reasoning-cut repair, `TurnReasoningCut`; spent-402 AskedWait from retry_at / regain date / Retry-After; neither checked live). Before it, v0.30.0 (`ChatOpts.PromptCacheKey`, derived by Session from SessionID + newest compaction marker, for corrallm's slot affinity; billing refusals sent as 400/403/429 are `BudgetSpentError`; neither checked live). Before it, v0.29.0 (taskgraph split into plan_add/update/close/show, `ERROR: plan: ` refusals; breaks `taskgraph.Tool` callers). Before it, v0.28.0 (Usage.ServedModel/RequestID from corrallm, OpenAI, Anthropic, LiteLLM headers and the reply's model; not yet checked live, dun-bf asked 2026-11-11), shim v0.6.0. v0.17.0 is retracted (carried the Anthropic SDK). Release history: `done.md` "Releases".
- Consumers, by their peers' reports: dun v0.4.1 on agentkit v0.27.0 / shim v0.6.0 (2026-11-09); corrallm v0.2.2 on v0.26.0 / shim v0.6.0, deployed on box1 (2026-11-10); autowork3 v0.6.0; aw4 uses `replace => ../agentkit`.

### ✅ mcpx surface + openai budget → released v0.45.0 (2026-11-28)

### ✅ Overflow cap + compress loop cut → released v0.46.0 (2026-11-30)
On main after it: the compress rule moved from the guard to `loopdetector` (opt-in, content/reasoning only, no tool-argument option; `done.md`). Held for the next batch.

### ✅ Effort selector rooted in agentkit → `done.md` (2026-11-18, not tagged)

### ✅ Reasoning replay (2026-11-27, Carl approved incl. Anthropic)
Built, not released: `llm/replay.go`, `agent/replay.go`, shim branch `reasoning-replay` (66adce2, not tagged). `Message.Reasoning`/`ReasoningOpaque`, per-dialect wire field, `reasoning.replay=refused` learning + one resend, `Entry.ReasoningOpaque`, `ShaperPolicy.ReplayReasoning` none/turn/all. Docs: `docs/features.md` §1, §8; CLAUDE.md key mechanic.
- **next:** Carl tags the shim (v0.7.0) and bumps the require; `TestReplayAnthropicSignatureRoundTripsThroughTheShim` skips until then (verified passing via GOWORK).
- **risks:** not checked live on any endpoint. Refusal wordings are from docs/memory, none captured (DeepSeek "remove the reasoning_content", Anthropic bad signature). llama.cpp accepting `reasoning_content` on input is from memory of `common/chat.cpp`, not measured. OpenRouter fragment merge by `index` is an assumption (docs say only "concatenate chunks in order"). The shim merges two consecutive assistant turns, which can put a thinking block after text.
- **blocking decisions:** none.
- **optional extensions:** reverse direction (corrallm's /v1/messages) passing real signatures through; dun/aw4 turning on `ReplayTurn` and measuring the token cut.

### ✅ Dogfooding findings from boxrun (2026-12-13), fixed before the v0.50 RC
1. `Limits` has no CPU cap (cpu.max). CPUWeight is written on the box's own cgroup, which has no siblings, so it has no effect. Add CPUMax, and apply the weight one level up, or document it. DONE: `Limits.CPUMax` (thousandths of a CPU, cpu.max; docker --cpus; a ceiling in the raise/lower labels and MaxLimits); CPUWeight documented as a share among the box cgroup's siblings under its CgroupParent, the session-level weight goes on a DelegatedCgroup parent.
2. There is no helper to find or make a delegated `CgroupParent`. The tests, docker.go and boxrun each work it out separately. DONE: `isolation.DelegatedCgroup(name)` (beside this process's cgroup, else app.slice; a slice under a slice, so docker takes it); boxrun, the tests and dockerSlice use it.
3. KindHost refuses Limits and Cgroup. A host-kind run should be able to take a cgroup with limits. DONE: KindHost takes Spec.Cgroup, or CgroupParent + Limits (cloned into its own cgroup, removed at release, in the handover record); limits.cgroup claimed only then. boxrun -host uses it.
4. A named mount can't share the user's warm build cache. Shared RW is refused, and an owner-scoped mount starts cold. Allow it opt-in, with cache.no-poison dropped (the claim logic already does that). DONE: `NamedMount.SharedRW` (HostPolicy only; Scope shared + RW, no Overlay, no Verified): Src itself read-write in every box; cache.no-poison dropped, never declared, Narrowed names the mount; profiles: the existing caches item shared-rw (open/loose allow, balanced+ refuse unless a layer allows), v0.50 hashes unchanged. boxrun `-warm-cache go` (default: GOCACHE SharedRW, GOMODCACHE shared RO) | `none` (GOCACHE in the box's /tmp). Design §6.
5. There is no admission across processes. A LocalHost belongs to one process. A machine-wide slot budget (boxrun's flock slots) may belong in isolation. DONE: `isolation.Slots` (slots.go) + `LocalHostConfig.Admission` / `CommandOptions.Admission` (`Admission{Slots, Hold box|start, Wait}`); boxrun uses isolation.Slots and its copy is deleted. Design §6a.
