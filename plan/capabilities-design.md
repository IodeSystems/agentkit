# Capability record — design note (2026-11-07)

> Status: design, for Carl. Plan item: `plan.md` "Per-(endpoint, model) capability record". Requested by dun (aw4 issue i_1m6v7hgpwcwrk5pbswp0w6); corrallm will consume it and not build its own.

## Problem

Two endpoints that both speak "the OpenAI API" differ on almost every optional field, and they differ silently. Measured cases:

- Fireworks GLM-5.3 answers 400 to `reasoning_effort: "none"`. Sending nothing makes it think at full strength (median 791 reasoning tokens against 103 at `low`), and a fold with a small `max_tokens` came back empty.
- A llama.cpp template answered 500 to `"high"` (Qwen3.8). For this reason the `openai` dialect is named, never detected.
- The window is unknown on Fireworks. dun's `windowTokens` is 0 there, so it cannot tell a crowded prompt from a reply that hit the output cap.
- llama.cpp refuses a grammar combined with tools. `ProbeToolSurface` measures this, but only on demand, and nothing keeps the answer.

Today each host learns these by hand (dun's `effort_off`, `DUN_REASONING`) or not at all.

## Decisions already made (Carl)

1. Open standard first: the `openai` dialect sends the OpenAI Chat Completions values as given. A model that refuses a standard value is a per-model gap that the record handles, not a global mapping (`6e9c828`).
2. agentkit does not store the record. What it learns is reported to the holder through a callback. dun and corrallm each store it and pass it back when they create a Client. agentkit keeps only the in-memory copy for the Client's life.

## Shape

New file `llm/capabilities.go`. It uses stdlib only, and `llm` stays standalone.

```go
// Capabilities is what one (endpoint, model) is known to do.
type Capabilities struct {
    Endpoint string          // normalized base URL (scheme+host+path, no trailing slash)
    Model    string          // the model name the Client was given, not a resolved alias
    Facts    map[string]Fact // keyed by the Cap* constants below
}

type Fact struct {
    Value    string    // canonical text form; typed getters parse it
    Source   Source
    Evidence string    // what was sent and what came back, short: "sent reasoning_effort=none → 400 'thinking cannot be disabled'"
    At       time.Time
}

type Source string
const (
    SourceHost     Source = "host"     // pinned by the host's config; never overwritten by learning
    SourceRefused  Source = "refused"  // a 4xx naming the field
    SourceObserved Source = "observed" // read off normal traffic
    SourceProbed   Source = "probed"   // an explicit ProbeCapabilities run
    SourceDeclared Source = "declared" // the endpoint's own /models metadata
)
```

The facts are a keyed map of strings, not a struct with typed fields. Three reasons:

- dun's `/model` command shows every fact with its provenance.
- A host stores the record without knowing its keys.
- A key added later does not break a stored record.

Typed getters (`c.Caps().ContextWindow()`, `.OffEffort()`, `.ToolChoiceHonored()`) parse the values and return `(value, known bool)`.

Keys. The first slice implements the ones marked ★.

| key | value | learned from |
|---|---|---|
| ★ `reasoning.off` | the effort that turns thinking off or lowest: `none`, `minimal`, `low` | refusal, observed, declared, probe |
| ★ `reasoning.efforts.accepted` / `.refused` | comma list | refusal, observed |
| ★ `reasoning.thinking_only` | bool | refusal ("cannot be disabled"), declared (`thinking_modes` without `off`) |
| `reasoning.budget_field`, `reasoning.budget_min` | name, int | refusal (GLM: `thinking.budget_tokens` ≥ 1024), probe |
| ★ `limits.context` | int tokens | `InputTooLargeError.ContextTokens`, declared `context_length`, `DiscoverContext` |
| `limits.output` | int tokens | refusal ("max_tokens must be ≤ N"), declared (`modalities.text.maxTokens`, OpenRouter `top_provider.max_completion_tokens`) |
| ★ `stream.usage` | bool | observed (a usage chunk arrived) |
| ★ `stream.reasoning_field` | `reasoning_content`, `reasoning`, `reasoning_details`, `think_tags` | observed (which delta field carried it) |
| ★ `tools.choice_forced` | bool | observed (`tool_choice` required/named, and the reply had no call → false), probe |
| `tools.parallel`, `tools.arg_fidelity` | bool, `exact`/`lossy` | observed, probe (`ProbeToolSurface` echo) |
| `sampling.<param>` | `accepted`/`refused` (logit_bias, banned strings, DRY, `prompt_cache_key`, …) | refusal |
| `decode.grammar`, `decode.grammar_with_tools`, `decode.json_schema`, `decode.guided`, `decode.strict_tools` | bool | refusal, probe |
| `modality.<image\|audio\|video\|file>` | bool | declared (`modalities`), refusal, `ErrUnsupportedContent` |

## Precedence

When a new fact arrives for a key that already has one, the ladder is
`host` > evidence > `declared` > `profile`. A write replaces the stored fact
only when it ranks above it, or is on the same rung:

1. `host` is never replaced by learning; only `SetCapabilities` pins it. It is
   the host's override (dun's `effort_off`).
2. Otherwise, a fact backed by evidence (`refused`, `observed`, `probed`)
   replaces a `declared` fact, a `profile` fact and an older evidence fact of
   the same key. The latest evidence wins, so a model that is fixed upstream
   gets learned again.
3. `declared` replaces `declared` and `profile`.
4. A `profile` fact (pinned by a loaded endpoint profile, `LoadProfiles` plus
   `ProfileSet.Attach`) replaces only another `profile` fact, so within the
   profile set the application order decides: Attach applies nearer-scoped
   directories last, and they win per key.

Profile facts sit at the bottom of the ladder: a profile never silently
overrides a host pin, a learned fact or the endpoint's own metadata, and every
source above it replaces it. `TestProfilePrecedenceMatchesDocumentedLadder`
asserts this ladder for every adjacent pair, so document and code cannot drift
apart; `replaces` (llm/capabilities.go) is the implementation.

A seeded record keeps the sources it was stored with, so a stored `refused` still beats a fresh `declared` after restart. That is the rule from the last conversation: the stored record wins only where the endpoint was seen to refuse or accept, and the endpoint's own metadata wins elsewhere.

There is a trap: a fact learned from one bad response would otherwise persist forever, and now in the host's store as well. This is the same trap as `ShapeHint.Scale`. Every fact therefore carries `Evidence` and `At`, so a host can expire or override it. An observed fact only flips on a clear signal, never on a count of zero alone. The thresholds per key are fixed in the code, with the measurement that set them.

## API

```go
func (c *Client) SetCapabilities(Capabilities)       // seed in.Provider's record from the host's store; call before first use
func (c *Client) Capabilities() Capabilities         // the unpinned view: every provider merged, narrowest wins (display)
func (c *Client) ProviderCapabilities() []Capabilities // each provider's record as learned (storing)
OnLearn func(Learned)                                // Client field, like OnRetry/OnUsage
type Learned struct { Endpoint, Model, Provider, Key string; Fact Fact; Previous *Fact }
func (c *Client) LoadDeclared(ctx) error             // one GET {base}/models, opt-in
func ProbeCapabilities(ctx, c) (Capabilities, error) // explicit; dun's /model probe
```

- `OnLearn` is called synchronously after the record's lock is released, from the goroutine that made the request, as `OnRetry` is. It must not block, and it must not re-enter the Client. It fires only when a value or source changes, not on every confirmation.
- Child clients: each Client has its own record keyed by its own (endpoint, model). dun seeds each of its `childClients` from its store separately. agentkit does not share records between Clients.
- `LoadDeclared` is opt-in because it is an extra request. It reads two shapes and ignores fields it does not know:
  - corrallm: `context_length` where > 0, `modalities` keys, and `thinking_default`/`thinking_modes`/`thinking_effort` when present. Only canonical ids are listed, so it matches a lane or alias by id only. A miss is not an error.
  - OpenRouter: `supported_parameters`, `context_length`, `top_provider.max_completion_tokens`.
  - corrallm's `thinking_budget` is corrallm's own cap, not a model limit. It is not read as `reasoning.budget_min`.
- `ProbeCapabilities` wraps `ProbeToolSurface` (echo fidelity, grammar, grammar+tools) and adds:
  - one short request per effort in the standard ladder, which also learns `reasoning.off`
  - one `tool_choice: required` request
  - the window from `DiscoverContext` where the endpoint has a boundary

  It reports each result as a `probed` fact through `OnLearn`, and returns the whole record. It is the only path that spends requests for learning.

## Provider records (Carl, 2026-11-26)

The record is keyed endpoint+model+PROVIDER. A gateway serves one model id from several routes that differ (OpenRouter's upstreams, corrallm's failover lanes). Code: `llm/capabilities_provider.go`.

- **Route** (`providerOf`): `X-Corrallm-Served` header (on SSE, a late `: x-corrallm-served: …` comment replaces it), then OpenRouter's body top-level `provider` (reply body, stream chunks), else `error.metadata.provider_name`. Joined `served/provider` when both; `""` for a direct endpoint.
- **Shape**: one Client still holds one endpoint+model. Inside, `capRecord.facts` is `provider → key → Fact`. `""` is the endpoint-wide record: declared (/models), probed, and any fact from a response that named no route. Traffic facts go to the route's record (`apply(provider, …)`); a stream's accepted effort is learned at the stream's end, a reply's after its body is read, because the route is in the body.
- **Which record a request uses** (`capsFor`): `ChatOpts.Provider` (`ProviderRouting{Order, Only, AllowFallbacks}`, sent as OpenRouter's `provider` object) pins when it names routes with no fallback (`Only`, or `Order` + `allow_fallbacks:false`): `""` + those routes' records. Otherwise every record. Several records merge narrowest (`mergeNarrowest`): a host fact wins; refused lists union, accepted = union minus refused; `limits.*` smallest, `budget_min` largest; `sampling.*` refused if any; `thinking_only` true if any; `arg_fidelity` lossy if any; other booleans false if any; the rest newest. Route names match without case, on the key's last segment (UNVERIFIED that OpenRouter's request slugs equal its response names lowercased).
- **Passthrough**: `TranslateBody` reads the pin from the body's own `provider`; `LearnResponseFrom(sent, status, headers, body)` takes the backend's headers.
- **Silent downgrade (B)**: not implemented. OpenRouter maps an effort a model lacks to the nearest level and answers 200 (docs, reasoning-tokens page); no response field is documented to echo the applied effort (body, usage, `reasoning_details` items: `type/text/signature/id/format/index`). A low `reasoning_tokens` count is not evidence. Candidates: OpenRouter `/api/v1/models` `reasoning.supported_efforts` (declared, not response), OpenAI Responses API `reasoning.effort` echo (we speak Chat Completions). Needed first: an `AGENTKIT_WIRE_DUMP` of one OpenRouter reply at an effort the model lacks, showing an explicit field.

## Translation (what the record changes on the wire)

There is one hook, in `applyReasoning` and in `chatBody` (shared by `Chat`, `ChatStream` and `ChatWithOpts`). The first slice changes only reasoning:

- An off request (`Effort: none`) sends `reasoning.off` when the record knows it. Otherwise it sends the standard `"none"`.
- An effort in `reasoning.efforts.refused` is replaced by the nearest accepted effort below it (above only if none is below; changed from above-first, Carl 2026-11-18), and the substitution is noted in the RetryEvent-style hook (see below) so it is never silent.
- A known `limits.output` caps `max_tokens`.

Everything else in the table is read-only for hosts at first (dun asked for `limits.context`, `tools.choice_forced` and `stream.reasoning_field`). The wire changes for those come one key at a time, each with its own call-out.

## Learning from refusals, and the open decision

A 400 whose body names a request field is parsed by `refusalFacts(body, sent)`. This is a table of patterns, each with the server that produced it. Examples:

- `"'none' is not one of"`
- `"Unrecognized request argument supplied: X"`
- `"Unsupported parameter: 'X'"`
- `"Extra inputs are not permitted"` with `loc`
- `"thinking cannot be disabled"`
- `"budget_tokens must be >= N"`

It records the facts and the request still fails as today.

**Decided (Carl, 2026-11-18): `llm` sends the request again, once, translated by the new fact.** This reverses the 2026-11-08 call (off by default). The case that decided it: a thinking-only Gemini refused reasoning off, the record learned it, and the caller still got the 400 on every first request, including the Session's reasoning-cut repair round. The arguments as they were weighed:

- **For:** this is the only way the first request to a new model succeeds without a probe, and dun asked for it.
- **Against:** it would be a second automatic resend in a path every host shares, beside the overflow resend in `Session.Turn`.

It is on by default; `Client.NoResendOnRefusal` turns it off. It is bounded to one resend per call, only for a refusal whose fact changed the request bytes. A refusal that teaches nothing new is returned as is. The passthrough path (`LearnResponse`, corrallm) never resends: that is the proxy's decision.

## Slices

1. **core**: types, precedence, `SetCapabilities`/`Capabilities`/`OnLearn`, typed getters, tests. Independent of the wire.
2. **learn**: observed facts (stream usage, reasoning field, reasoning tokens against the effort sent, `InputTooLargeError` counts, `tool_choice` honored), the refusal parser, and the reasoning translation. The resend shipped off; on by default since 2026-11-18.
3. **declared**: `LoadDeclared` for the corrallm and OpenRouter shapes, from fixtures of the live bodies.
4. **probe**: `ProbeCapabilities` over `ProbeToolSurface`.
5. Hosts: dun replaces `effort_off` (`d41e9a1`) with the record, stores records in `DUN_HOME`, and shows them on `/model`. corrallm stores per (backend, model) for its dashboard. Both run in their own sessions, and both route changes through agentkit-f2.

Slice 1 lands first. Slices 2, 3 and 4 touch different files (`capabilities_learn.go`, `capabilities_declared.go`, `capabilities_probe.go`), so they can run in parallel. The two shared hooks, in `applyReasoning`/`chatBody` and in the stream reader, belong to slice 2 only.

## Not in scope

- Any storage in agentkit.
- A shared registry across Clients.
- Cost or price facts (`shim.Prices`).
- Learning sampling quality, such as whether DRY helps. The record says what a model accepts, not what works well on it.
