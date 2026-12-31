# CLAUDE.md — agentkit

Guidance for agents working in this repo. (User/global conventions still apply.)

## What this is

`github.com/iodesystems/agentkit` — a batteries-included Go client for
OpenAI-compatible endpoints. It owns the tablestakes every agent client needs
(tool loop, compaction, injection, lifting, batching, validation, notification
lifecycle) but **NOT** orchestration (roles, the host's task DAG, scheduling:
which session runs, when, why). A plan the MODEL keeps for itself is not
orchestration and lives in the optional `taskgraph` (Carl, 2026-11-03). A host
(autowork3 is the first consumer) drives an `agent.Session` and implements the
small interfaces. See `README.md` + `docs/` for the external story.

## Layout

```
llm/      OpenAI-compatible streaming chat client; the Claude Messages API goes
          through openai-claude-api-shim (ours, stdlib only). Multimodal user
          parts: text, image, audio, video, file.
mcpmgr/   MCP server manager (spawn/discover/call, thread scoping, secrets).
          Own JSON-RPC stdio client (jsonrpc.go + protocol.go). stdlib only.
agent/    the tablestakes engine: Session.Turn loop + Shaper + primitives. imports llm + stdlib only.
          Media in its token estimates: llm.PartTokens (llm/parttokens.go).
files/    mountable file toolset (read/edit/write/grep/list, opt-in delete/move) for a
          host's tool list: Defs() + Wrap(dispatcher). imports llm + stdlib only;
          shells out to rg/git when on PATH, works without either. read returns
          media files as parts under a MediaPolicy (media.go, scale.go, stdscale.go).
loopdetector/  opt-in loop detection from session + stream: a count and a tolerance.
          imports llm + stdlib only. Hosts install it; agent does not import it.
taskgraph/  opt-in model-kept plan: DAG of nodes, the four `plan_*` tools (`taskgraph.New`: Defs/Wrap/Dispatch), and Diff/Apply
          (what a write changed, which owners to tell). Shared by a main agent and
          its sub-agents through ONE host-provided Store (no impl shipped). Owner is
          opaque; permission, approval, delegation and delivery are host hooks.
          `Node.Effort` (low/medium/high, step difficulty; opaque, not a provider level),
          `Node.Report` (brief for the step's report back; plan_add/update) and `Node.Result` (where it is; plan_update) and
          `Node.Meta` (host hints, no tool field). `Graph.Markdown`/`ParseMarkdown`/`Validate`
          (markdown.go): plan as editable text + the checks a host runs on an edit.
          imports llm + stdlib only; agent does not import it. Ported from dun.
mcpmgr/mcpauth/  OAuth discovery for MCP servers (RFC 9728 / 8414). Used by dun.
agent/toolfmt/   token-lean re-encoding of tool results (EncodeTightC).
cmd/toolfmt/     stdin→stdout CLI over agent/toolfmt (tightc's conformance test).
ragnotify/       parses a retrieval MCP server's hits into []agent.DocHit (ParseHits).
anthropicadmin/  an Anthropic org's real spend, by Admin key or `ant` login. Used by dun.
isolation/       the shared isolation layer for dun and aw4: Driver (bwrap boxes:
                 pasta + nft egress, cgroups, landlock; rootless docker
                 containers of a pinned image, docker.go, via the CLI), Scope (exec, fs, net,
                 MCP) served over a link (ServeScope, ServeHost/RemoteHost),
                 Policy → Resolve, Probes, Slots/Admission (a cross-process flock
                 budget, slots.go). Profiles open..paranoid (profile.go, versioned stamps;
                 VerifyStamp, CompareProfiles by content per dimension, the host floor
                 HostPolicy.MinimumProfiles, every entry binds → *ProfileFloorError
                 naming each broken; the zero stamp is no profile: profilestamp.go,
                 profilecompare.go, profilefloor.go). Boxes are Linux; the package and its
                 client side build and test on macOS too (sys_linux.go /
                 sys_darwin.go). stdlib + securelink, mcpmgr (+ mcpauth: the one MCP
                 sign-in model) and secretmask only.
securelink/      Noise_IK_25519_AESGCM_SHA256 on the stdlib, wire-compatible with
                 dun's internal/tunnel (testdata/dun-vectors.json), plus a
                 resumable Session (ResumeServer/ResumeClient), the static key behind
                 `Identity` (PublicKey/DH: a vault or HSM may hold it), Fingerprint,
                 and a stdlib WebSocket Conn (ws.go: WSDial/WSAccept). No internal deps.
trust/           consent as a library (docs/trust.md): Trust (Secret/Permit/Lift/Grant/Sign)
                 in three tiers: NewAuthority(Hooks) embedded, the local Agent
                 (vault + passphrase/TOTP unlock, a SO_PEERCRED-gated unix socket:
                 own uid, root, Agent.RequesterUIDs (the agent as its own user: 0666 in a
                 0755 dir, MakeSharedDir/CheckSharedDir); non-dumpable on Linux, harden_linux.go),
                 Dial over securelink. Run grants and permits signed by Ed25519
                 (trust-vectors.json from iodesystems/trust's code), Resolver for
                 isolation's trust:// refs. stdlib + securelink only. Proposals
                 (proposal.go, KindProposal): a run whose action is the requester's own
                 code; the approval signs an admission (DomainProposal), ClaimProposal
                 verifies it by the link's pins, ReportProposal records the result.
                 CanonicalJSON (canonjson.go, JCS + refusals). Product signing:
                 SignProduct in Decide (whole key), or Authority.Signed (an embedder's
                 ceremony's .minisig, verified by stdlib Ed25519 over the ask's prehash;
                 SignProduct answers ErrSignExternal; wire `sign.signed`, owner only).
                 Key rotation (keylist.go, rotation.go): a signed versioned KeyList (DomainKeys, scope kind
                 `keys` that * never covers) a verifier's KeyRing accepts by Pins.Accept, published one version
                 at a time, the newest Hooks.KeyListHistory kept, served as a CHAIN (trust.keylist {after},
                 RunClaim.KeyLists; KeyRing.AcceptChain/RefreshRing walk it, ErrKeyListGap = re-pin by hand),
                 behind a two-phase guard (ErrRotation) fed by the hosts' PinReports (signer rule met by a host
                 that can follow the chain after the publish's prune; the replacement rule never relaxes).
                 trustisolation refreshes Options.Keys itself (keys.go: at New, on a *NotPinnedError, rate-limited).
                 SCOPED keys (scope.go, docs/trust.md "Keys and their scopes"):
                 Keys.Signing() is []SigningKey{Signer, Scope} (re-read by Authority.ReloadKeys,
                 same checks + rotation guard, swapped whole); trust signs with the
                 narrowest server-held key covering the ask (once a key list is published,
                 only keys it pins with a covering scope, else ErrNoKey), else an ExternalSigner via
                 Draft/ApproveSigned (wire `request.draft`/`request.approve_signed`).
                 Every VERIFIER checks the body's key id against its OWN Pins and that
                 pin's Scope (ErrNotPinned/ErrOutOfScope), never the signer's word. Bodies
                 are v2 (they name their key). exec-link.json `keys` (legacy `trust_pub` = one
                 run-only pin, with a notice). exec-link.json is `trust.ExecConfig`
                 (execconfig.go: ParseExecConfig strict, Defaults(hostname) reads nothing,
                 Validate(ExecValidation{Hostname, RequireQueue}) checks a defaulted COPY, never
                 mutates; `ExecInit` is `exec --init --json`); ownership and root paths stay
                 in cmd/trust.
                 Exec versions (version.go): ExecVersion (a source constant, the tag on a tagged commit,
                 <tag>-dev after), ExecInfo{Version, Arch} on run.claim/host.enroll "exec" (absent = pre-v0.56
                 = zero), HostRecord.Exec, Hooks.ClaimPolicy → ErrUnsupportedExec (unsupported_exec) before any
                 secret read or state change; the no-secret install path is frozen (docs/trust.md "Compatibility").
                 Revoke (owner, approved+unclaimed run/secret/permit/grant -> revoked, wire
                 `run.revoke`) and Withdraw (requester's own pending or unclaimed -> withdrawn,
                 `request.withdraw`; merged refused): revoke.go. Enforced at the claim: exec
                 runs only what ClaimRun hands out.
                 A decision reason that LooksSecret (reason.go) is ErrReasonSecret, before
                 anything is recorded; ask reasons are not checked. Decision.Key picks the
                 signing key of a run/proposal (pick(ctx, o, want); KeyListDraft's signer).
                 NewFileStore/NewFileRotation (filestore.go): MemStore + a save, flock on
                 path.lock, a second opener ErrStoreBusy; MemStore.Import seeds an
                 empty one; OpenFileStoreReadOnly reads with no lock, per call.
                 DialOptions.Conn: Dial over a securelink.Conn.
                 Sealed run secrets (sealed.go): HPKE X25519 boxes to a host's link key (info = aad =
                 key id + name + version; testdata/sealed-vectors.json is the JS contract), from an optional
                 SealedSecretStore on Hooks.Secrets into RunClaim.Sealed; exec opens them before the used
                 record and reports LiftResult.SecretVersions. View: host_keys, replace_key (TOFU pins).
trust/internal/minisig/  the ONE strict .minisig/key-line parser (stdlib), used by trust
                 (Signed) and by trust/minisign and trust/keypart across the module line
                 (internal is by path).
trust/minisign/  NESTED MODULE (own go.mod; x/crypto allowed here: blake2b +
                 scrypt, Carl 2026-12-13): minisign key/signature files compatible with the
                 reference tool (testdata made by minisign 0.12, committed), strict Verify
                 (parsing is trust/internal/minisig's),
                 Products (a trust.ProductSigners: Hooks.Signers / Agent.Signers), and
                 cmd/trust-sign. Requires the root via `replace => ../..`; the root never
                 imports it. Test it from its own directory.
trust/keypart/   NESTED MODULE (own go.mod: bytemare/frost (RFC 9591, a pseudo-version: no
                 tags), filippo.io/edwards25519, go-webauthn). Split keys for trust
                 (docs/trust.md "Integrating keypart in your app"): FROST 2-of-3 parts
                 (host part 1, device part 2 behind a passkey, backup part 3; part text
                 trust-part-v1, device records v1: iodesystems/trust's, testdata made by its
                 JS), keypart.New(Config{Store, RP (ID+Origins or Check), Approve, Notify})
                 → Serve(ctx, who, method, path, body) (Handler wraps it) + Keys(base) (a
                 trust.Keys; a proof calls Authority.ReloadKeys) + Products (ErrSignExternal,
                 two rounds → .minisig → Signed) + key lists + the draft kind (sign another
                 Authority's Draft). Approval fails closed: Approve hook or Person.MayApprove
                 (a part is not authority). PasskeySource required, PasskeyRegistry optional.
                 One tap per ceremony, its challenge bound to the bytes, PRF results refused;
                 RefusePart keeps parts out of free text. testdata/client_vectors.json is the
                 JS client's contract. Mem/File stores, keyparttest (a software authenticator
                 + Go device), cmd/keypart. Test it from its own directory.
adapt/           NESTED MODULE, stdlib only, own tags (adapt/vX.Y.Z; Carl 2026-12-19): one best
                 request, adjusted to what answers, at the route (a gateway such as corrallm) or
                 at the retry (a direct client), keyed on a Fingerprint of the build, not the
                 model's name. First transform: reasoning replay. Used by corrallm and aw4;
                 agentkit's own llm does not import it. Test it from its own directory.
secretmask/      the output masker (New/Extend/String/Stream): an accident guard,
                 not a boundary (docs/isolation-security.md "Masking").
isolation/trustisolation/  the glue of isolation and trust (imports both; neither imports it):
                 New(trust.Trust, Options) + Apply(*LocalHostConfig) wires trust:// secrets per box,
                 profile grants (owner-loosen ops → Trust.Grant via Pending; signed grant layers
                 checked by VerifyGrant; expiry tightens at the time) and opt-in host lifts
                 (HostPolicy.Remedy: static-table root rows by key, singleflight, 3/hour). Design §21.
cmd/trust/       the trust program: `trust exec` (iodesystems/trust's exec.go ported
                 line by line, over the link; root reads /etc/trust/exec-link.json only, beside
                 trust's exec.json; its `allow` block is trust's host caps, checked after the pin's
                 scope; `--drain DIR`/`--watch DIR`, queue.go: root claims each queued id
                 for a requester with no sudo, as root DIR = exec-link.json `queue` only;
                 unreported.go: the report retried 1s..60s for 10m, then spooled 0600 per id in
                 exec-link.json `unreported` (default beside the used record), resent once at each start),
                 the requester CLI (cli.go's flags and
                 exit codes 0-6, stdlib flag), the agent's commands.
cmd/box-agent/   isolation's agent binary: `box-agent box`, the first process in a
                 box, serving its Scope on stdio.
cmd/boxrun/      `boxrun -- go test ./...`: a heavy command in a bwrap box (isolation.LocalHost,
                 its own box agent) under a machine-wide isolation.Slots budget
                 ($XDG_RUNTIME_DIR/boxrun), -warm-cache go|none (SharedRW GOCACHE), cpu.max/weight, GOMAXPROCS + -p. docs/boxrun.md.
examples/agentkit-demo/  runnable CLI, one subcommand per feature.
plan/     living plan. plan.md = current state + active work + decisions;
          done.md = archive of finished work; icebox.md = deferred, opt-in
          steps (each with a resume condition); claude-api-plan.md = gaps
          between the OpenAI shape and the Claude Messages API.
```

## Invariants — do not break

0. **The module has NO third-party dependencies.** `go.mod` declares a module
   path, a Go version and one `require`: openai-claude-api-shim, which is ours and
   standard-library only (Carl, 2026-11-01). Verify with `go list -m all` — two
   lines. The exceptions are NESTED modules with their own go.mod, which the
   root never imports: an opt-in a host chooses by importing it.
   `trust/minisign` (golang.org/x/crypto, Carl 2026-12-13) and `trust/keypart`
   (bytemare/frost, filippo.io/edwards25519, go-webauthn: real FROST and
   WebAuthn, never hand-rolled, Carl 2026-12-16). Adding a `require` is a decision, not a convenience: this library sits
   under a host's tree where every module it pulls in is one the host cannot
   refuse, and it runs a loop that executes tool calls. Reach for stdlib, or
   write the ~50 lines. (What that bought so far: mark3labs/mcp-go → `mcpmgr`'s
   own JSON-RPC client; google/uuid → `agent.NewID`; gopkg.in/yaml.v3 → deleted
   the unused `yaml` secret format.)
1. **`llm` and `mcpmgr` stay zero-internal-dep.** They must be usable
   standalone. Verify with `go list -deps ./llm ./mcpmgr` — no `agentkit/agent`.
2. **The neutral seam.** `agent` imports ONLY `agentkit/llm` and stdlib.
   It must NEVER import a host's storage/event model. If a host type
   feels necessary, add a field to `Entry` (round-tripped verbatim, like `Tag`
   and `Origin`) or a method to `Store` instead — never a concrete host import.
3. **`agent` works on two shapes only:** `llm.Message` on the wire, `Entry` for
   persistence/shaping. The host maps its own rows onto `Entry` and back.
4. **Pre-release: no compat shims.** Edit in place, delete freely, no deprecation
   dance. The module path is final; nothing else is.

## The contract (what a host implements)

- `agent.Store` — 4 methods: `ClaimPending`, `Append`, `Context`, `Compact`
  (+ the host's own inbox/publish helpers, not part of the interface).
- `agent.ToolDispatcher` — `func(ctx, llm.ToolCall) (llm.ToolResult, error)`.
  `ToolResult{Text, Parts}`: Parts are media (any `llm.ContentPart` kind),
  persisted on the KindToolResult Entry as `Parts` (Content = Text; the Store
  owns blob/ref handling) and rendered as one tool message, text part first.
  Errors meant for the MODEL go INTO Text; any other returned Go error is
  recorded as an `ERROR: ...` tool result and the loop continues (it does not
  abort the Turn). Return `agent.ErrSessionClosed` from a terminal tool to stop the loop.
  `Session.PrepareToolResult` (optional) sees every dispatched result before it
  is persisted: keep, describe (media → text) or drop parts; its error is an
  `ERROR: ...` result.
  It is a func type, so DECORATING it is the extension seam — `ValidatingDispatcher`
  is one, and dun's `withLiftedQueue` (fold buffered news into the in-flight
  tool's result) is another. Reach for a wrapper before a new primitive.
- `agent.LLMRunner` — one streaming round-trip; `*llm.Client` already satisfies it.
- `Session.OnToolCalls func([]llm.ToolCall) []llm.ToolCall` — optional hook to
  rewrite the model's tool calls before they are persisted and dispatched. Hosts
  use it to INJECT calls of their own so they land as a proper
  assistant(tool_calls) → tool(result) pair rather than a disembodied notice.
- `agent.NewID()` — canonical RFC 4122 v4, for hosts that don't mint their own
  Entry IDs. Format is the compatibility surface; see `agent/id.go`.
- optional: `agent.Validator`, `agent.NotificationPreparer`, `agent.Tracer`,
  `agent.RevalidateStore` + `agent.Revalidator` (the MCP-revalidator convention).

## Key mechanics (so you don't re-derive them)

- **`mcpmgr` owns its MCP client.** `jsonrpc.go` = subprocess + newline-framed
  JSON-RPC 2.0 + id correlation + the teardown ladder (close stdin → 2s →
  SIGTERM → 3s → SIGKILL → 3s). `protocol.go` = the four methods we speak
  (initialize, notifications/initialized, tools/list, tools/call) + schema
  normalization + content rendering. This replaced mark3labs/mcp-go, of which
  we used seven methods: 22.4k LOC of its packages were compiled in, 68k with
  the transitive modules that came along (a JSON Schema validator, a
  URI-template engine, ~20k of `golang.org/x/text` to translate errors from a
  validator we never called). Three things are load-bearing and easy to undo
  by accident: (1) `exec.Command`, NOT
  `CommandContext` — binding the child to a caller's ctx meant a `defer
  cancel()` killed the server; (2) `bufio.Reader.ReadString`, never a
  `Scanner` — one frame is one line and a tool result is routinely megabytes;
  (3) `close()`'s cleanup runs under `cleanupOnce` regardless of who closed
  `done` first, or a server that died on its own leaks FDs and a zombie.
- **Every MCP read is under a frame cap** (framecap.go: `MCPConfig.MaxFrameBytes`, else `Manager.SetMaxFrameBytes`, else `DefaultMaxFrameBytes` 256 MiB; `HTTPRelayConfig.MaxFrameBytes` for the relay): a stdio line, an HTTP JSON body, an SSE line and one event's data, via `frameReader.readLine` (ReadString semantics, not a Scanner). Over it: `*FrameTooLargeError` (`ErrFrameTooLarge`) naming the cap and the option; stdio closes the connection and runs the ladder from the read loop (`fail`), HTTP fails that request only.
- **MCP cancellation is both ways, on stdio and HTTP.** A server's `notifications/cancelled` cancels the ctx of that server→client request's handler (own ctx per request, from `inflight` in request.go; `mcpmgr.RequestID(ctx)` names it) and no reply is written. A caller's ctx done before a response sends `notifications/cancelled {requestId, reason}` from a goroutine, write errors ignored, never for `initialize`.
- **Tool `inputSchema` is round-tripped VERBATIM** as `map[string]any`.
  `normalizeSchema` only fills nil `type`/`properties`/`required` (a null
  `required` makes llama.cpp reject the whole chat request) and copies
  everything else through untouched. Decoding it into a struct — what mcp-go
  did — silently deleted `$defs`, `$schema`, `title`, `additionalProperties`
  before any caller saw them. `TestToolSchemaKeepsFullFidelity` guards this.
- **One MCP auth / host-routing model (mcpmgr owns it; isolation uses it).** `MCPConfig.Host` routes a server through a registered `Host` (`Reach` → `HostConn` Call/Notify, no fallback; failure `*HostUnavailableError{Server, Host, Err}`, the ONE `ErrHostUnavailable`, which isolation also uses for boxes/links with Server ""). `MCPAuth{Headers(ctx, server), Reauth(ctx, server, Challenge)}` runs where the credential lives: isolation's relay host (`LocalHostConfig.MCPAuth`) or the engine for an in-process host (`RegisterMCPAuth`). A challenge is `isChallenge`: 401, or 403 WITH `WWW-Authenticate` (insufficient_scope, `Challenge.Status` 403); a bare 403 is never retried. One `AuthGate` type (relay: per server; Manager: per host): generation counter, a caller that gave up is not recorded, the episode rides the ctx as a CHAIN so a Reauth calling back behind its own gate fails instead of deadlocking. `RunReauth` publishes `mcp.auth-needed` then `mcp.auth-done` with one `AuthNotice` (URL without query/userinfo, never a token). Host path: `hostTransport` caps the returned result at the frame cap and returns on ctx done even if the host ignores ctx; `NewStreamConn` (a stream HostConn; `isolation.MCPRoute`) caps every line and sends notifications/cancelled. Pushes from a host-routed server reach no engine sink.
- **Raw tool surface.** `MCPTool.OutputSchema`/`Annotations` are tools/list's JSON
  verbatim (nil when absent). `Manager.CallToolRaw` returns `CallToolResult`
  (blocks with `Raw`, `StructuredContent`, `IsError` as data) over the same
  `callToolWire` as `CallTool`. `tools/list_changed` already reaches
  `SetNotificationHandler` (stdio + HTTP); no separate hook. `Manager.RefreshTools`
  re-runs tools/list on the live connection and swaps the cached slice under
  `m.mu`; never automatic, the host calls it (off the handler goroutine).
- **`mcpmgr` tests need no external binary.** `fakeserver_test.go` re-execs the
  TEST BINARY as an MCP server (`MCPMGR_FAKE_SERVER=<scenario>`), so the
  protocol layer has real coverage without a cross-repo build. Scenarios:
  happy / notify / stderr-die / hang / bad-init / slow-tools. The older
  `poly-lsp-mcp` tests still run when that binary is on PATH and are the
  real-server check.
- **One effort path.** `ChatOpts.Effort` (none..max) → `EffortFor` clamp (record
  refusals, lower level first, never down to `none`) → the dialect's fields.
  `ReasoningBudgetTokens` is a cap: min(level budget, explicit); with no Effort it is sent as before. Refusals (`reasoning.efforts.refused`, `reasoning.off`) bind only dialects that send an effort field; `thinking_only` binds all. Anthropic-compat budgets stay below max_tokens. The openai dialect sends `reasoning_budget_tokens` (+ `_message`) only for an explicit positive budget at a level above none, no table; a 400 naming either field is learned (`sampling.<field>`) and both are dropped after.
  The change is reported via `OnTranslate` with `Key` "effort" and a `Reason`.
  `ReasoningEffort`/`EnableThinking` no longer exist.
  openai and openrouter have NO static max row: max is sent as asked and sensed
  per endpoint+model. A 400 naming it (`sentEffort` reads `reasoning_effort` or
  OpenRouter's `reasoning.effort`) → `reasoning.efforts.refused` += max → one
  resend, clamped to xhigh (then high); a 200 → accepted. The probe ladder
  (`effortLadder`) includes max. Do not add a dialect row for a per-model gap.
- **The capability record is keyed endpoint+model+PROVIDER** (capabilities_provider.go).
  Route = `providerOf`: `X-Corrallm-Served` (late SSE `: x-corrallm-served:` comment
  wins) + OpenRouter body `provider` (else `error.metadata.provider_name`), joined
  `served/provider` (`joinProvider`; a provider EQUAL to served, case ignored, is
  corrallm's own stamp of its member since v0.4.0-13, so the key stays `served`, and
  `routeMismatch` ignores it too); "" = direct endpoint and the endpoint-wide record (declared,
  probed). `capRecord.facts` is provider → key → Fact; traffic writes the route's
  record (`apply(provider, …)`), so an accepted effort is learned AFTER the body
  (ChatWithOpts) or at stream end (observeStream), not at the 200. A request uses
  `capsFor(pin)`: `ChatOpts.Provider` pinning routes with no fallback → "" + those;
  else every record, merged narrowest (`mergeNarrowest`). `Capabilities()` is that
  unpinned view; hosts STORE via `OnLearn` (`Learned.Provider`) or
  `ProviderCapabilities()` and seed each with `SetCapabilities` (replaces only
  `in.Provider`). Silent effort downgrades are NOT learned: no response field
  states the applied effort (plan/capabilities-design.md).
- **Mid-turn user words render AFTER the round's tool results.** A host saves a
  pending `KindUser` while a tool runs; `ClaimPending` picks it up next
  iteration. It sorts before the result (`CreatedAt`), so `groupMessages` holds
  every non-assistant/call/result entry while calls are unanswered and emits it
  after the last open result (original index kept for `contentOf`). Order is a
  pure function of the entries, so round N is a prefix of round N+1.
  `RenderOptions.FoldUserIntoToolResult` (`ShaperPolicy` field;
  `DefaultContextBuilderWith` without a Shaper) folds text user entries into
  the last tool result for templates that refuse user-after-tool. Parts stay.
- **Batching is inherent in `Turn`:** `ClaimPending` marks ALL pending arrivals
  shown at the top of an iteration, and `build()` renders every non-subsumed
  entry — so N queued messages are seen in ONE turn.
- **Lifting is NOT a goroutine park.** A tool returns `{"pending":true,...}`;
  the dispatcher rewrites it to `PendingResult`, the turn ends, the session
  stays active, and the host re-injects the real result as a `KindToolResult`
  Entry keyed by the same `ToolCallID`. Storage + deadline GC stay host-side.
- **Validation is a soft fix loop.** `ValidatingDispatcher` returns the fix
  instruction as a (non-error) tool result → session stays active → model
  retries. It never calls the inner dispatcher on a bad call.
- **Cancel never leaves an orphan tool call.** Once ctx is done the dispatch
  loop stops and answers the current and remaining calls with `ERROR: canceled
  before this call ran`; the call and result appends use `context.WithoutCancel` (the host
  canceled the turn, not the history). Strict endpoints refuse a tool call
  with no result. Never use WithoutCancel for dispatch. `Session.UnrunResult`
  (gets the canceled ctx) lets a host word that result, e.g. who stopped the turn.
- **A prefix fold must look like a session round to the cache.**
  `Shaper.SessionPrefix` sends the session's system + tools byte-identically AND
  the session's current `PromptCacheKey` (`promptCacheKey(sessionID, newest
  marker)`, the same derivation as `streamChat`), the history as the session's LAST BUILD rendered it
  (`sessionView`: Build records the entries it read (whole, not only IDs: a
  host rewrites entries in place before a fold, dun's clip) and
  pristine/lod/policy per session in `sent`;
  pins in place, LOD/media stubs/caps over that build's whole list, not the
  cut; `renderPrep` is render less grouping), and NO `tool_choice` (llama.cpp
  drops the tools block under "none"; a tool-call or empty reply refolds staged). Drop the key and the fold
  can be routed off the slot that holds the prefix. A fold too big for one
  request sends its FIRST request this way (`prefixCut`: the head that fits
  beside the session's system AND tools, never ending on a tool call); later
  stages carry a running summary, so they use the worker prompt, no tools, no
  key. Every fold request's ctx is marked: `IsFold(ctx)`.
- **A fold keeps the pristine tail, or more with `ShaperPolicy.FoldKeepPct`.**
  `foldKeep` (shaper.go) picks the largest newest suffix whose rebuilt prompt
  (caller's system message + `SummaryCap(SummaryMaxTokens)` + pinned + suffix,
  rendered as the next build under target renders it: `underTarget`) fits that
  percent of target, widened by `keepCallsWithResults`; it falls back to the
  pristine tail when the band is no wider or nothing new would fold. 0 is the
  old behavior exactly.
- **Fold accounting is on one basis.** Every after-number is measured on the
  store AFTER `Store.Compact`, from the `underTarget` render: the snapshot the
  fold read goes stale during the summary call (a second fold, a drop).
  `SummaryTokens + PinnedTokens + KeptTokens == TokensAfter` exactly.
  `CompactionInfo.TokensBefore`/`TokensAfter` exclude the system prompt and
  tools; `CompactionStart.TokensBefore` includes the system prompt (it is
  compared with `Target`, and decides the fold). `messageTokens` counts native
  tool calls (name + arguments).
- **`ShaperPolicy.FoldMidLOD` (off = old render).** Once the context holds a
  `KindCompaction` entry, a build UNDER target stubs entries older than
  `lodBoundary` (LODStep-stepped, the same as phase 1's first step), so the
  cached prefix breaks once per step. Pins, markers, the pristine tail stay
  verbatim; call/result pairs stay intact. With stubs the band's size drops at
  each step (not monotone in k), so `foldKeep` searches the last step whose
  first k fits, then within it. AlwaysLOD wins over it.
- **The over-target LOD boundary is sticky (`ShaperPolicy.LODHysteresisPct`,
  default 50; negative = the stateless `LODStep` boundary; AlwaysLOD bypasses
  it).** `buildSticky`: hold `lastRender.cut.lodEnd` while the record matches
  (`heldBoundary`), so builds extend each other; over target, `lodMove` binary
  searches the nearest boundary at target less the band (stubbing more never
  adds tokens), else the tail edge; short of the mark Rehead runs AT the move
  (attempts after it aim at the mark, not the target), then the fold. The
  render cap stops at max(held, lodBoundary(tail edge)), media at its own
  stepped boundary: nothing moves per round. `renderCut` separates the three
  ends (pristine for media, lodEnd, capEnd); `render(pc, lod)` is `cutOf`. A
  fold resets it (record mismatch); a restart costs one move. `NoFold`: the
  build returns its render instead of folding (dun's fold backoff).
- **Media is priced by kind, never by base64 length (`llm.PartTokens`, llm/parttokens.go).**
  `messageTokens` → `partTokens` → `PartTokens(part, PartTokenHints{Dialect, Model, Text})`:
  an image by header dimensions (`image.DecodeConfig` over a streaming base64
  decoder, webp chunk) through Claude's 28px-patch formula at its tier (4.7+:
  2576 px / 4784; else 1568 / 1568) or OpenAI's tile/patch tables; audio/video
  by duration (WAV, mp4 `mvhd`, else size); PDF by pages. Model id picks the
  family before the dialect; none known = the MOST of both (default estimator,
  errs high). A host names its endpoint with `Estimate: agent.MediaEstimator{…}`
  (any `PartEstimator`). The shim's `EstimateTokens` carries the Claude half
  (shim branch estimate-media-tokens, past v0.7.0). Payloads are hostile: every
  header size is bounds-checked against the bytes present BEFORE a type match or
  slice (`mp4Box`: a 64-bit size near MaxUint64 once wrapped and panicked, for
  good, since the entry persists), durations cap at `maxMediaSeconds` (1 day)
  and pages at `maxPDFPages` before the int conversion, a WAV byte rate floors at
  `wavMinByteRate` (1 kB/s); `FuzzPartTokens*` guard it. agent's `partTokens`
  still recovers an estimator panic as `partPanicTokens` (one minute of video)
  and `messageTokens`/`Shaper.tokens`/`estimateTokens` sum with `satAdd`
  (saturate, negatives = 0). A PDF's page count is cached by sha256 of the whole
  data: URI (`pdfCache`, 256 entries, FIFO; the scan is ~300 ms at 5 MiB).
- **Old media is stubbed, and recoverable by ref (`ShaperPolicy.StubMediaOlderThan`,
  0 = old render).** LOD keys on TEXT length, so a short-text read with a big
  image rode every request. `render` passes a COPY of the entries through
  `stubMedia` (mediastub.go): KindToolResult/KindUser entries before
  `mediaBoundary` (the start of the N-th newest model round, capped at the
  pristine tail, rounded down by `lodBoundary`) get each media part replaced by
  a text label naming `llm.MediaRef` (`media:` + 16 hex of sha256 of the
  decoded bytes; a URL/file id hashes its string). Text unchanged, Store
  untouched, pins keep media. Recovery is read, not a new tool:
  `files.Config.MediaRef = Session.MediaRef` (looks in `Store.Context` now; a
  folded-away entry → not found). A `media:` read path never reaches `resolve`;
  `./media:x` is the file. `MediaReadTool` names the tool in the label.
- **Reasoning replay is opt-in and per dialect (`llm/replay.go`, `agent/replay.go`).**
  `Message.Reasoning`/`ReasoningOpaque` are `json:"-"`; `chatBody` sets an
  unexported wire field on a COPY of assistant messages only: llamacpp/openai →
  `reasoning_content`, openrouter → `reasoning_details` (opaque) else `reasoning`,
  Messages API → `reasoning_details`, which the shim turns into signed thinking /
  redacted_thinking blocks first in the turn (unsigned dropped), anthropic-compat →
  nothing. Opaque = OpenRouter `reasoning_details` array, merged by index in the
  stream, on the Done chunk; the shim emits one complete item per thinking block at
  `content_block_stop`, so details text is read only while no plain reasoning field
  was seen. A 400 naming the sent field (not "missing") teaches
  `reasoning.replay=refused` → one resend without it. `ShaperPolicy.ReplayReasoning`
  none (default: byte-identical) / turn (after the newest KindUser of the WHOLE
  context; the prefix fold passes that boundary in) / all; a stubbed entry drops it.
- **Constrained decoding is server-side + separate.** `ChatOpts.Grammar`
  (GBNF) and `ChatOpts.ResponseFormat` are forwarded raw to the server (hard
  guarantee). The Validator is the client-side (soft) counterpart. Different
  tools; document both.
- **A reasoning-only round is repaired once per Turn.** No text + no tool call +
  reasoning (any finish) is checked BEFORE the overflow path (a length cut inside
  a tool call is not empty and stays there). `reasoningcut.go`: a
  `ReasoningCutTag` notification with the reasoning tail, one round with a COPY
  of the opts set off (`reasoningOff`; `s.ChatOpts` is never mutated), no empty
  assistant entry persisted. A second empty round ends `TurnReasoningCut` +
  `*ReasoningCutError`. A round with NO reasoning either (nothing at all, not a
  length cut) shares the same one-repair budget: `EmptyReplyTag` notice, one
  round with the host's opts UNCHANGED, then `TurnEmptyReply` +
  `*EmptyReplyError` (`errors.Is(err, ErrEmptyReply)`; carries finish_reason and
  native_finish_reason). Never `TurnReply` with Reply "". An empty length cut
  stays with the overflow path. `NoReasoningCutRepair` turns off both repairs;
  an empty round then returns the error with no repair round.
  BEFORE both repairs (`providerfail.go`): an empty round (reasoning does not
  count) with finish "stop" and a native reason off the clean-stop ALLOWLIST
  (OpenRouter's MALFORMED_RESPONSE, Gemini OTHER) is a provider fault: discarded
  unpersisted and resent unchanged (a pending repair stays pending), 1s doubling
  to 5m + additive jitter, `MaxProviderFailRetries` per Turn total (0 → 10,
  negative off), `OnProviderFailRetry` before each sleep; then the repairs.
  The same native reason (case-insensitive) after 2 resends in a row is not
  resent (`maxProvFailStreak`); a different reason, or any round that is not a
  provider failure, resets the streak. `MALFORMED_FUNCTION_CALL` is NOT resent:
  the model wrote the bad call and the same request repeats it
  (`malformedcall.go`). An empty round with that native reason, ANY finish
  ("stop" or "error"), ahead of the shared repair: a `MalformedCallTag` notice
  naming the fixes, one round with opts unchanged, `MaxMalformedCallRepairs`
  per Turn on its OWN budget (0 → 3, negative → old resend path; NOT governed by
  `NoReasoningCutRepair`). Spent → `TurnEmptyReply` + `*EmptyReplyError` at once.
- **Loop guards are ON by default, at two levels.** `llm.RepetitionGuard`
  watches each stream (content AND tool-call arguments — the measured 30-minute
  loop was inside `arguments`) for a periodic suffix and CLOSES THE BODY; the
  disconnect is what makes the server abandon the generation. `MinPeriod` is
  tested against the block's MINIMAL period — skip that reduction and it is
  decorative, since every multiple of a period is also a period. The guard has
  the period rule ONLY (Carl, 2026-11-30): short cycles and period-free junk
  ("." x20000, "the quick fox " x1500) run to `MaxTokens` unless the host
  installs `loopdetector`, whose `compress` kind (compress.go) is opt-in because
  a ratio rule has false positives (a file of zeros is 105x): the last
  `Config.CompressWindow` (4096) bytes, every 1 KB, deflated at BestSpeed
  (pooled writer, ~39 us/check); ratio >= `CompressRatio` (20) counts, with the
  ratio as the count, so Tolerance decides the cut. Content and reasoning ONLY;
  tool-call arguments are never read and there is no option for them. Legit
  measured <= 11.5x, junk >= 34x. `Kind` "compress", Period 0; Trailing = the
  region (`degenerateStart`: 128-byte steps that deflate to < step/ratio) less
  its first 200 bytes. `agent` treats
  a cut as recoverable: trim the redundant copies BEFORE persisting (or the
  retry is primed to continue the loop), notify, re-prompt, bounded by
  `MaxRepetitionRetries`. Separately `MaxRepeatedExchanges` catches the
  turn-level loop; its signature includes the RESULTS so legitimate polling
  never trips it. `loopdetector` also has an opt-in `Letterless: N` (N replies
  in a row with no letter/digit, whole history, not the turn), and the `short`
  kind (short.go, on by default): whitespace dropped, a period of 1..48 bytes
  covering `ShortMinBytes` (2048), per-byte run counters per period; exempt
  blocks with `|` or a digit, or letters with < 2 distinct or no space in the
  run (tables of zeros, hex, base64). Reps = copies; Trailing as compress. The opt-in `script` kind
  (script.go, language.go) cuts a reply that drifts out of `Config.Languages`
  (a `LanguagePolicy`: allow/deny ISO 639-1 codes or script names, deny wins,
  Latin rides along with any allowed script, `Auto` adds the latest person
  message's `ScriptsOf`; same-script pairs like en/fr are refused at parse):
  >= `ScriptRatio` (0.5) of the last `ScriptWindow` (64) letters off-policy and
  >= `ScriptMinLetters` (24), code skipped, content only unless
  `ScriptReasoning`, never tool args; Trailing = from the drift's first letter,
  agent notifies under `LanguageDriftTag` on the same consecutive streak as
  `MaxRepetitionRetries`. `SetLanguages` is an atomic swap for a harness
  `/lang` (`ParseLanguageCommand`).
- **429 retry honors `retry_after` from header OR body, bounded by a budget.**
  corrallm's fair-share proxy returns the hint in a JSON backpressure body
  (`{"error":{"reason":"queue-timeout","retry_after":10}}`), not the
  `Retry-After` header. `retryAfterFrom` checks header first, then body. Retry
  is NOT infinite: `Client.RetryBudget` (default `defaultRetryBudget` = 5m)
  caps total wall-clock spent retrying 429/5xx; ctx deadline still wins if
  shorter. The api key is the scheduling IDENTITY (Authorization Bearer →
  priority), not the trace header. A transient `{"error":{...}}`
  SSE event inside a 200 stream is retried by `pumpStream` on the same budget and
  jitter ONLY while nothing was forwarded to the caller (`streamAttempt`'s
  `forwarded` flag; the failed attempt skips OnUsage/observeStream); it is kept
  as `*llm.StreamError` (`StreamChunk.StreamErr`, `chunk.Err()`).
  A stream error event with `reason` "queue-timeout" (corrallm, after a queued
  request: `StreamError.Reason`; `Status` stands in for a missing or non-numeric `code`) takes
  the SAME fast retry as the 429: `immediateQueueRetry`, one helper, one
  `maxQueueTimeoutStreak`; other reasons keep the `retry_after`/backoff sleep.
  X-Trace-Id: `ChatOpts.TraceID`, else `WithTraceID(ctx)`; `Client.do` adds the
  ctx id to any request without one (probes, embed, transcribe). `Usage.TraceID`
  = what was sent, `Usage.ResponseID` = body `id`. `ChatOpts.Headers` never
  overrides Authorization, Content-Type, X-Api-Key.
- **A silent link is ended by a watchdog, not by `http.Client.Timeout`.**
  `Client.do` (stall.go) wraps every request: `FirstByteTimeout` (default 15m:
  llama.cpp is silent while it processes a prompt) until the first body byte,
  then `StallTimeout` (5m) per body Read. 0 = default, negative = off. The timer
  resets at the io.Reader, BELOW the SSE parser, so `: keep-alive` comments count;
  it runs only while a Read blocks, so a slow consumer is not a stall. Failure is
  `*StallError`, transient: retried (`RetryStall`) inside `RetryBudget` before
  anything was forwarded (`postWithRetry`, `pumpStream`, `chatBodyBytes`),
  returned after (`StreamChunk.Stall`). A caller cancel wins and stays ctx.Err().
  The Client owns its Transport (clone of default + HTTP/2 `SendPingTimeout` 30s,
  `PingTimeout` 15s). There is no host-supplied http client field.
- **Body cost currency has one precedence list, in `llm/cost.go`.** estimated
  (`USD estimate`) > `usage.cost_currency` > `usage.cost_source` present (corrallm
  stopgap, USD) > LiteLLM header (USD) > `openrouter.ai` URL (USD: credits are
  dollars, openrouter.ai/docs/faq) > "". `CurrencyCredits` no longer exists.
- **`files` read sends media under a policy; scaling tools are held down.**
  Sniffed by content (media.go `sniffMedia`; ftyp FIRST, since
  DetectContentType calls an m4a video/mp4). Over a cap (5 MiB per kind) or the
  1568 px edge → the first of magick, convert (not Windows), ffmpeg,
  vipsthumbnail, stdlib (png/jpeg/gif); one harder retry; else refused with
  "the user can raise the limit". `Config.OnMedia` fires on every limit hit;
  `SetMediaPolicy` is an atomic swap, read per call. Every tool run: no shell,
  `runTool` timeout + WaitDelay, absolute input path, ImageMagick coder prefix
  from the SNIFFED type (never let it pick a coder from content: MVG/MSL/URL
  read other files) and `-limit`s, ffmpeg `-protocol_whitelist file` +
  `file:` URL, output to stdout or a 0600 temp file in a removed MkdirTemp,
  capped read-back. `scale_test.go` re-execs the test binary as the tool to
  assert the argv; real magick/ffmpeg tests skip when absent.
- **Every retry sleep is jittered, additively.** `jittered()` adds a random
  `[0, retryJitterFraction)` of the sleep — never subtracts. corrallm hands
  every caller rejected in the same moment the IDENTICAL `Retry-After`, and an
  exact sleep turns the schedule into a synchronization primitive: N callers
  wake together and each re-POSTs a FULL payload (`postWithRetry` resends the
  same bytes every attempt) at the worst possible instant. Subtractive jitter is
  wrong here — a draw below `Retry-After` is a guaranteed second 429. The slack
  is drawn from the CLEAN `backoff` (so it never compounds with the doubling)
  and BEFORE the deadline check (so the budget measures the real sleep). An
  outer retrier built on `RetryPolicy()` gets the unjittered numbers and should
  jitter them itself.
- **trust: `trust exec` reads ONE used record, root's `/var/lib/trust/used`**
  (`<id> <nonce> <RFC3339>`, flock + fsync, written BEFORE the script runs; an
  id OR nonce match refuses). Never a record in the vault: a user's agent can
  edit or roll that back. The claim's secret names must equal the grant's
  (exact set), values come with `RunClaim.Secrets` (fetched at claim time, never
  in the Store/Audit). Ownership checks use `expectedOwner` (tests inject it).
  The queue (`exec --drain`/`--watch`, queue.go) is untrusted input and only
  hands execGrant an id: entry NAME matched by GrantIDRE, Lstat regular, opened
  O_NOFOLLOW|O_NONBLOCK and fstat-matched, capped (128 B), removed BEFORE the
  run; the used record and the grant check stay the gate.
- **trust: every state change is one `Store.Update` (CAS)**, and the limits and
  merge are one `Store.CreateIf`: claim-once, decide-once, finish-once hold under
  any embedder concurrency. Expiry is settled inside those Updates. Requests key
  on `Requester.ID` (host = securelink.KeyID, token = "token:"+id), never a name.
  Enrollment: the key is the LINK's, never a body field; Standing never answers it;
  approval re-checks names, aliases and the replaced key. Trust's signing key signs
  only under `DomainGrant`/`DomainPermit`/`DomainProfile`/`DomainProposal` (DomainSigner), checked before each
  signature (`checkKey`). `Decision.Fresh` is the embedder's word (the agent: a TOTP
  code); TOTP gates the running agent, never the vault file (the KDF does).
  A fresh approval must name the request's FINGERPRINT (`Decision.Fingerprint`,
  fingerprint.go: 6 base32 from crypto/rand at the filing, unique among pending
  via CreateIf's check; a request filed for a person is quarantined 10m, 65536
  overall, 4096 per requester; refused/merged/standing asks take no slot) unless
  the Policy is a `CodeOnlyPolicy` saying so. PolicyFile's default (nil/empty too)
  needs code + fingerprint for every class (`FreshClasses`; opt-outs `fresh.no_code`,
  `fresh.code_only`); the agent checks the fingerprint BEFORE spending the code,
  and `totp.enroll` and (while secrets need a code) `secret.get` need the passphrase.
- **Data policy and route (llm/datapolicy.go, route.go, generation.go).** `ChatOpts.DataPolicy` (NoTrain/ZDR; `Client.DataPolicy` a default it only tightens; Unset = old bytes, golden-tested) merges `provider.data_collection:"deny"` (+`zdr:true`) on the OpenRouter dialect, or on ANY dialect for a named `Client.Gateway` (`GatewayCorrallm`/`GatewayProviderFields`: the gateway ENFORCES those per-request fields; header evidence never opens it), tightening a host's `provider`. Every other case refuses before send (`ErrDataPolicyUnsupported`) unless `Client.AccountZDR` (an ACCOUNT-level agreement: no field sent); openai then sends `store:false`. ZDR refuses `Batch` and `file_id` parts even with AccountZDR. Non-chat requests under `Client.DataPolicy` need AccountZDR (no `provider` object on them), except the context probe, a chat (`checkProbePolicy`, fields on its body). The gate and `Client.Generation` trust OpenRouter by HOST (`openRouterVerified`: `openrouter.ai`/`*.openrouter.ai`, or `SetReasoningDialect(DialectOpenRouter)`), not by the reasoning dialect's "openrouter" substring (which still picks reasoning fields): a proxy fails closed until named. OpenRouter's 404 "no endpoints … data policy" and a gateway's `zdr_unavailable` (any 4xx body naming it; a stream error event → `StreamChunk.DataPolicy`, `StreamError.Retryable` false) are `*DataPolicyError` (`Reason`), checked in sendChat BEFORE chatRefusal: never learned, resent or transient. `Route` (provider, requested/body model, served, served digest (`X-Corrallm-Served-Digest`, late SSE comment wins as for served; opaque, not a content hash; audit by corrallm's admin `GET /api/v1/activity/by-request?id=<request id>`), lane, gen id, every id header, fingerprint, policy, status, times) rides on `Usage.Route` (OnUsage, success only, unchanged) and `OnRoute(Route, error)` per response received (`callIdent.onResponse` hears the retry loop's 429/5xx/402s). A reply outside a no-fallback pin is `*RouteMismatchError` (a stream stops at the first naming chunk). `Client.Generation` = the gateway's GET /generation stats, Raw kept, never automatic; nothing proves ZDR was honoured. Which gateway (`generationAPI`): an openrouter.ai host → OpenRouter; else a corrallm header heard (`noteCorrallm` in `Client.do`: `X-Corrallm-Request-Id`/`X-Corrallm-Served`) or `Client.Gateway == GatewayCorrallm` → corrallm at `<base less /v1>/api/v1/generation` (body id or ticket; huma errors → `*GenerationError`); else a named openrouter dialect → OpenRouter; else `ErrNoGenerationAPI`, nothing sent.
- **`AGENTKIT_WIRE_DUMP=<dir>` captures raw wire bytes** (wiredump.go), read per
  request in `Client.do`, so every request (chat, probes, embed, transcribe) is
  covered. One text file per HTTP attempt (`<UTC>-<seq>-<trace>-a<N>.txt`): request
  line + headers + body verbatim, status + headers, then every body line with a
  relative time (comments, `[DONE]` included), then how it ended. Credential
  headers and `?key=`-style query values are redacted; the BODY is not. The dump
  wraps OUTSIDE `watchBody` so a stall is recorded. A write failure stops that
  dump silently. Off = one Getenv per request, no body wrapper.

## Build / test guardrail (run after every change)

```
go build ./... && go vet ./... && go test ./...
```

The example is part of the module — `go build ./...` covers it. Offline demos
(`schema`, `inject`, `lift`, `notify`, `compact`) run without the model and are
the quickest smoke test of the primitives:

```
go run ./examples/agentkit-demo notify
```

## Conventions

- Match the existing house style: heavy doc comments explaining WHY (the
  tradeoff), not just what. Test names describe the failure mode they guard.
- New primitives go in a focused file (`lift.go`, `validate.go`, `clear.go`,
  `prepare.go`) with a top-of-file doc block framing the feature.
- Keep the consumers in mind — **autowork3** (first; drives `Session` over
  Postgres event streams) and **dun** (a coding-agent harness; `../dun`, uses a
  `replace` directive). Additive changes only unless the plan says otherwise.
  dun is the useful second opinion on the contract: where it had to write a
  wrapper, the seam was probably in the right place; where it had to reach
  around one, it wasn't.
- **A behaviour change on a shared path gets a call-out IN THE SAME COMMIT**, in
  the current `plan/release-vX.md` (the newest one not yet released): what
  changed, who notices (aw4, dun, any `llm`/`agent`/`trust` caller), and whether
  it is on by default. A shared path is a default, a limit, a timeout, a wire
  field or error, a refusal, or anything a host sees without opting in. When in
  doubt, write it: a needless call-out costs a line, a missing one costs a
  consumer a debugging session. Releases are cut from `dev`; never push `main`
  or tags.
