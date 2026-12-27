# Features

Each tablestake, the code that uses it, and the demo that shows it. Run any
demo with `go run ./examples/agentkit-demo <name>`.

## 1. Streaming chat + fair-share 429 retry — `chat`

`llm.Client.ChatStream` returns a channel of `StreamChunk` (content deltas,
then tool calls, then a final chunk carrying `Usage`). Content streams token by
token; tool-call fragments are reassembled internally before emission.

Rate limits are handled **inside** the client. On 429 it waits and retries,
honoring the server's `retry_after` — from the `Retry-After` header **or** a
JSON backpressure body like corrallm's:

```json
{"error":{"reason":"queue-timeout","retry_after":10,"type":"backpressure"}}
```

429 retries until a slot frees, bounded by `Client.RetryBudget` (default 5m) and
your `ctx` deadline, whichever is shorter — on a contended endpoint another wait
is another shot at a slot, but the budget stops it hanging forever. 5xx retries
a bounded number of times then fails. A billing refusal (corrallm's 402, or a provider's own 400/403/429 saying the credit balance, quota or workspace limit is spent) is never retried: it returns `*llm.BudgetSpentError`, typed `upstream_funds_exhausted`, so a host can fall back. A retry delay is always clamped to a
safety ceiling.

**Finish reasons.** `finish_reason` and OpenRouter's `native_finish_reason` (e.g. `MALFORMED_FUNCTION_CALL`) are kept verbatim: `StreamChunk.FinishReason`/`NativeFinishReason` on the Done chunk, the same names on `llm.Usage` (streaming and non-streaming), and `agent.TurnResult.FinishReason`/`NativeFinishReason` for the Turn's last round.

**OpenRouter `reasoning_details`.** Its `reasoning.text` and `reasoning.summary` entries stream as `StreamChunk.Reasoning` only while no delta of the stream has carried `delta.reasoning` or `delta.reasoning_content` (OpenRouter often sends both, and the shim repeats a thinking block's text with its signature; the text is never doubled). Every item, `reasoning.encrypted` included, is kept verbatim and merged by `index` (text and summary concatenate, the signature joins its item) into `StreamChunk.ReasoningOpaque` on the Done chunk; `ChatResult` has `Reasoning` and `ReasoningOpaque`. The capability record's `stream.reasoning_field` can read `reasoning_details`.

**Reasoning replay.** `Message.Reasoning` (text) and `Message.ReasoningOpaque` (the provider's record, an array in the `reasoning_details` shape) on an assistant message are sent back in the endpoint's own field, only when set: llama.cpp and openai dialects (DeepSeek, vLLM) get `reasoning_content`; OpenRouter gets `reasoning_details` when the opaque record is there, else `reasoning`; the Claude Messages API gets the opaque record, which the shim turns into thinking and `redacted_thinking` blocks ahead of the text and `tool_use` (text with no signature is never sent: Anthropic refuses it); Anthropic's OpenAI-compatible endpoint gets nothing. A 400/422 that names the field it was sent (or, on the Messages API, a bad signature) teaches `reasoning.replay=refused` for that endpoint+model+provider; the request is resent once without it, and later requests skip it, reported through `OnTranslate` as key `messages.reasoning`. A body asking for MORE reasoning ("Missing `reasoning_content`") teaches nothing. `agent` stores both on the round's entry and sends them under `ShaperPolicy.ReplayReasoning` (section 8). Thinking models re-derive their plan each request without it (dun: 4.6x pi's cost on DeepSeek; replaying cut reasoning tokens ~40%). The Anthropic round trip needs the shim's reasoning-replay release.

A provider can also fail with HTTP 200 and then an `{"error":{...}}` SSE event. The client keeps the whole object as `*llm.StreamError` (message, code as number or string, type, param, raw `metadata`, `retry_after`), on `StreamChunk.StreamErr` and as the Turn's error (`errors.As`). If such an error arrives before any content, reasoning, tool call or usage was forwarded and looks transient (code 429 or 5xx, or "overloaded", "rate limit", "unavailable" in code, type or message), the request is re-sent inside the same `RetryBudget`, jittered, honoring the error's `retry_after`; the caller sees one stream. An event with `"reason":"queue-timeout"` (corrallm, after it queued the request; `StreamError.Reason`, and `Status` counts when `code` is absent) retries immediately like a queue-timeout 429, at most `maxQueueTimeoutStreak` (5) times in a row, then backs off. After the first forwarded chunk it is not retried.

An error event whose payload is a context refusal (the same classifier as an HTTP 400 body: basalt's "exceeds the context window", llama.cpp's `exceed_context_size_error` or batch overflow, OpenAI/vLLM/SGLang wording) is typed `*llm.InputTooLargeError` instead, with `PromptTokens`/`ContextTokens` read from the payload, on `StreamChunk.InputTooLarge` and as `Err()`; it unwraps to the `*StreamError` (`InputTooLargeError.Stream`). `Status` is the event's own HTTP-like code (llama.cpp: 400) or 200. It is never re-sent, before or after output. Content and tool calls already streamed stay delivered; the refusal is the last chunk, with `PartialToolCalls`. `agent.Session` does not persist the partial reply of a failed round, so its refusal handling (shape-hint rebuild or `OnPromptTooLarge`) resends a rebuilt request and the round is regenerated; text a host already showed through `OnAssistantToken` is superseded.

A silent link is bounded too. After a network change a socket can stay open and deliver nothing, and no retry starts because no attempt ends. Two limits end such an attempt: `Client.FirstByteTimeout` (request sent until the first response byte, default 15m, long because llama.cpp sends nothing while it processes a long prompt and corrallm can hold a queued request up to 12m with no bytes) and `Client.StallTimeout` (gap between bytes once the first arrived, default 2m). 0 means the default, negative turns the limit off. Any bytes count, SSE comment lines such as `: keep-alive` included. The failure is `*llm.StallError{Phase: "first_byte" | "between_chunks", After}`, transient for `llm.TransientUpstream`. Before anything reached the caller it is retried inside `RetryBudget`, jittered, reported as `RetryStall`; after output was forwarded it is returned (`StreamChunk.Stall`, the Turn's error) and not resent. A caller cancel stays `ctx.Err()`. The client also owns its HTTP transport (a clone of the default, one per client) with HTTP/2 pings: a connection silent for 30s is pinged and closed if no answer in 15s.

```go
client := llm.NewClient(baseURL, apiKey, model)
client.RetryBudget = 5 * time.Minute // cap total time spent retrying one request
```

```go
ch, err := client.ChatStream(ctx, msgs, tools, &llm.ChatOpts{TraceID: "thread-42"})
for chunk := range ch {
    fmt.Print(chunk.Content)
    if chunk.Usage != nil { /* prompt/completion/total (+ cache fields if reported) */ }
}
```

> The API key is your **scheduling identity** (`Authorization: Bearer …` → a
> priority on the fair-share proxy), not just auth. `TraceID` is correlation
> only (an `X-Trace-Id` header for server logs).

Correlation ids. `llm.WithTraceID(ctx, id)` sets the `X-Trace-Id` for calls that have no `ChatOpts` (embed, transcribe, `DiscoverContext`, probes); a chat call uses `ChatOpts.TraceID` first, then the ctx id. Every `Usage` carries `TraceID` (what was sent) and `ResponseID` (the reply body's `id`, first non-empty chunk id on a stream; the key for a provider's generation lookup). `ChatOpts.Headers` adds per-request headers (for example OpenRouter `x-openrouter-trace-<key>`); `Authorization`, `Content-Type` and `X-Api-Key` are ignored.

Cost currency. `Usage.Cost.Currency` for a `usage.cost` in the body, first match wins: `cost_estimated` true gives `"USD estimate"`; else `usage.cost_currency` (trimmed; `usd` in any case is `USD`, other codes kept as sent); else a `usage.cost_source` field (corrallm only; stopgap until it sends `cost_currency`) gives `USD`; else the LiteLLM header gives `USD`; else an `openrouter.ai` base URL gives `USD` (OpenRouter credits are dollars, per its FAQ); else `""`. OpenRouter key budgets are USD too.

### Data policy (ZDR) and the route record

**Only OpenRouter accepts a per-request flag.** `ChatOpts.DataPolicy` (or a client-wide `Client.DataPolicy` that `ChatOpts` can only tighten) is `DataPolicyNoTrain` or `DataPolicyZDR`. On the OpenRouter dialect it is merged into `provider` as `data_collection: "deny"` (and `zdr: true` for ZDR), tightening the host's own routing, never loosening it. OpenRouter ORs these with the account's settings. On every other provider (OpenAI, Anthropic, Azure, Bedrock and the rest), ZDR is an account or org arrangement with no request field. So the openai, llamacpp, anthropic-compat and Messages API dialects refuse a policy with `ErrDataPolicyUnsupported` before a byte is sent, unless the host sets `Client.AccountZDR` to vouch for its account. With it, the openai dialect also sends `store: false` (this does not remove OpenAI's 30-day abuse logs; only the account's ZDR does).

- **Fail closed behind a proxy.** The policy is sent only when the base URL's host is `openrouter.ai` or a subdomain of it, or the host named the dialect with `SetReasoningDialect(DialectOpenRouter)`. A proxy in front of OpenRouter is refused until it is named, even one whose address contains "openrouter" (`http://127.0.0.1/litellm/openrouter/v1`, `https://openrouter.ai.evil.example`): that substring still picks the reasoning dialect, but it does not vouch for `provider.zdr` being honoured. `Client.Generation` asks OpenRouter only on the same evidence (or corrallm, on its own evidence: see below).
- **A gateway that enforces the fields.** A gateway that is not OpenRouter but reads and enforces `provider.zdr` / `provider.data_collection` is named with `Client.Gateway`: `GatewayCorrallm` (corrallm filters the lane to its ZDR-eligible members) or `GatewayProviderFields` (any other gateway that does the same). The fields are then sent on whichever dialect is in force (llamacpp, openai, openrouter), merged into the host's `provider` exactly as for OpenRouter, and the request is not refused. Header evidence of corrallm does not open this gate: the first request has heard nothing, and a request must not pass or fail by history. An unknown `Gateway` value names nothing.
- **AccountZDR and Gateway are different promises.** `AccountZDR` says an account-level agreement exists: the request goes with no field (openai adds `store:false`), and nothing on the wire can be refused for it. `Gateway` says the gateway enforces the per-request fields: they are sent, and a gateway with no eligible route refuses the request. Both may be set; the fields are then sent too.
- **Features that keep data.** Under ZDR, `ChatOpts.Batch` and a file part by `file_id` are refused even with `AccountZDR`.
- **Requests that are not chat.** Under `Client.DataPolicy`, embeddings, transcription, tokenize and token counting go only with `AccountZDR`, even with a `Gateway`: their shapes (`/tokenize`, corrallm's `/upstream/<model>/tokenize`, `/v1/tokenize`, `/v1/messages/count_tokens`, embeddings) carry no `provider` object, and corrallm's `/upstream` path reaches the named model's backend without the lane's ZDR filter. `DiscoverContext` is a chat request, so it is gated as a chat is: it goes where the fields are honoured (OpenRouter, a `Gateway`) with them on every probe, or with `AccountZDR`.
- **When no endpoint matches.** OpenRouter's refusal (404 "No endpoints found matching your data policy") and a gateway's reason `zdr_unavailable` (corrallm's 403, as `{"error":{"reason":…}}` or huma's `{"title","status","detail"}`, or the same reason in a stream's error event: `StreamChunk.DataPolicy`, returned by `Err()`) are `*DataPolicyError` (`Reason` is `zdr_unavailable` for the gateway's, "" for OpenRouter's). It is not retried, not resent without the flag and not learned. The context probe returns it too.

**No response proves ZDR was honoured.** `Usage.Route.DataPolicy` records what was asked. The evidence is `Client.Generation(ctx, Route.GenerationID)`, OpenRouter's own record: `provider_name`, `upstream_id`, `router`, `data_region`, `request_id`, and `provider_responses[]` with `endpoint_id`, `model_permaslug` and `status`, one entry per fallback attempt. The counts are typed too: `TokensPrompt`/`TokensCompletion` (the gateway's normalized count), `NativeTokensPrompt`/`NativeTokensCompletion`/`NativeTokensReasoning`/`NativeTokensCached` (the upstream's own), `Latency` and `GenerationTime` (ms, floats), `TotalCost` and `Usage` (both cost fields, verbatim), and `ProviderResponse.Latency`; absent or null is 0. The raw JSON is kept in `Raw`. Check those endpoint ids against `GET /api/v1/endpoints/zdr` at the time. Fetch soon after the call and store the result: retention and the delay before it is available are undocumented. agentkit never calls it itself.

**Generation stats from corrallm.** corrallm (v0.4.0-13+, `reply_identity` in `GET /v1/capabilities`) answers the same `GET /api/v1/generation?id=` on its own root with the same `{"data":{…}}` envelope, keyed by the reply body's `id` (`Route.GenerationID`: the upstream's, or corrallm's ticket when the upstream sent none) or by the `X-Corrallm-Request-Id` ticket (`Route.RequestIDs`). Its record adds `request_id` (the ticket), `upstream_id`, `router` (the lane, when it differs from the member), `api_type`, the finish reasons, and `provider_responses[]` oldest first, whose `endpoint_id` is the member's served digest and `id` the attempt's. The client asks corrallm once any response carried `X-Corrallm-Request-Id` or `X-Corrallm-Served` (noted per Client, on every request), or when the host sets `Client.Gateway = GatewayCorrallm` (an audit client that has made no call). corrallm confirmed the lookup also covers `/v1/messages` requests, by `tkt_…` and `msg_…` ids (`api_type` "completions", no body provider), so a Messages API client through corrallm may call it. The URL is the base less its `/v1` plus `/api/v1/generation` (`http://h:8080/v1` → `http://h:8080/api/v1/generation`; a mount prefix is kept). An `openrouter.ai` host is always OpenRouter. An endpoint shown to be neither is refused with `ErrNoGenerationAPI` before anything is sent. `GenerationStats.API` names which answered. A non-2xx is `*GenerationError{API, ID, Status, Message}`, the message read from corrallm's huma `{"title","detail"}` or OpenRouter's `error.message` (corrallm: 401 no or unknown key, 404 no such id or another key's).

**Route.** Every chat response says what it can about the route: `Provider` (the body `provider`, verbatim; from a direct corrallm v0.4.0-13+ it is the member, equal to `Served`; corrallm sends the served member before the first data event carrying it, so the stream's pin check knows it in time), `RequestedModel` (what was sent), `Model` (the body `model`), `Served` (corrallm's `X-Corrallm-Served`; a stream's late comment wins), `ServedDigest` (corrallm's `X-Corrallm-Served-Digest`, `sha256:<16 hex>`, sent exactly when `Served` is and read the same way), `Lane` (`X-Corrallm-Requested`), `GenerationID` (the body `id`), `RequestIDs` (every id header by name: `X-Request-Id`, `Request-Id`, `X-Corrallm-Request-Id`, `X-Litellm-Call-Id`, `Cf-Ray`, any `*-Request-Id`/`*-Call-Id`/`*-Generation-Id`), `Fingerprint` (`system_fingerprint`), `DataPolicy`, `Status`, `Requested`, `Completed`.

- **How it is delivered.** On success it rides on `Usage.Route` through `OnUsage`. `Client.OnRoute(Route, error)` fires once per response received, failures included: a refusal, each 429/5xx/402 the retry loop consumed, a failed stream, a pin mismatch. `OnUsage` still fires on success only, so spend totals are unchanged.
- **A pinned route.** A request pinned with `Provider.Only`, or `Order` with `AllowFallbacks: false`, whose reply names another provider is returned as `*RouteMismatchError`, with the Route. A stream ends at the first chunk that names that provider.
- **Which model answered.** For an OpenRouter alias (`~…-latest`), the body `model` names the concrete version per OpenRouter's latest-resolution docs. `GenerationStats.Model` and `model_permaslug` are OpenRouter's own record of it. Behind corrallm, `Served` is the configured member's model name, never a build or weights hash, and the body `model` is the upstream's own. `ServedDigest` identifies what served without being a content hash: for a local backend corrallm hashes the spawned command plus the path, size and mtime of the files on it; for a remote one, the upstream URL plus the model name. Equal digests mean the same thing served. The audit lookup is corrallm's `GET /api/v1/activity/by-request?id=<X-Corrallm-Request-Id>` (admin only), whose answering row carries `servedDigest`.
- **It is the response's word.** The body fields are OpenRouter's word, and any proxy in the path can rewrite them.

## 2. The tool-call loop — `tools`

`Session.Turn` runs chat → tool_calls → dispatch → feed back → repeat. You
supply `Tools []llm.ToolDef` and a `Dispatch`:

```go
func dispatch(ctx context.Context, tc llm.ToolCall) (llm.ToolResult, error) {
    switch tc.Function.Name {
    case "get_weather":
        // parse tc.Function.Arguments (JSON), do the work, return the text
        return llm.TextResult(result), nil
    case "screenshot":
        // media rides in Parts: any llm.ContentPart kind
        return llm.ToolResult{Text: "the screen", Parts: []llm.ContentPart{llm.ImagePart(dataURI)}}, nil
    default:
        return llm.TextResult(fmt.Sprintf("ERROR: unknown tool %q", tc.Function.Name)), nil // note: not a Go error
    }
}
```

Errors meant for the **model** (unknown tool, bad args) go into the result's
Text so the loop stays alive and the model can recover. A result's Parts are
persisted on the tool-result Entry (`Entry.Parts`; the Store decides how media
bytes are kept) and rendered as one tool message: a text part, then the media.
An LOD stub or summary drops them. `Session.PrepareToolResult` sees every
dispatched result before it is persisted, so a host can keep a part, replace it
with a text description, or drop it (a model that cannot take that kind); an
error from it is recorded as an `ERROR: ...` result. A returned Go error
is recorded as an `ERROR: ...` result and the loop continues. A terminal tool returns `agent.ErrSessionClosed` to stop the
loop after its result is persisted (used with `tool_choice=required` roles).

### Media from the file toolset's read

`files`' read returns an image, a recording, a video or a PDF as a media part of
its result, with a one-line label (`shot.png: image/png, 1920×1080, 402.3KB`).
Detection is by content (`http.DetectContentType` plus magic bytes for webp,
heic/avif, tiff, wav, mp3, flac, ogg, m4a, mp4/mov, webm/mkv), never by
extension. Parts: image → `image_url` data URI; audio → `input_audio` (bare
base64 + format); video → `video_url` data URI; PDF → `file`. Any other binary
is refused as before.

A media part stays in the history and rides every later request, so each kind
has a policy (`files.MediaPolicy`; `Config.Media` to start, `Toolset.SetMediaPolicy`
to change it while the session runs; takes effect on the next read):

| field | default | effect |
|---|---|---|
| `Image/Audio/Video/PDF.Mode` | `send` | `off` → a text label "… media is off for this session" |
| `….MaxBytes` | 5 MiB each | over it → shrunk, else refused ("… the user can raise the limit") |
| `MaxLongEdge` | 1568 px | an image over it is scaled down (Claude scales to this anyway) |
| `ScaleAlways` | false | re-encode every image, not only one over a limit |
| `Tools` | PATH | pin a tool's path; `None` looks nothing up |
| `Scaler` | — | a host func that replaces the built-in tools |
| `Timeout` | 30s | one tool run; a hung tool is killed and the file refused |

A file over a limit is shrunk by the first tool found: ImageMagick `magick`,
else `convert` (not on Windows), then `ffmpeg`, then `vipsthumbnail`, then the
stdlib (png/jpeg/gif only: box filter, jpeg q85, png when the source has
alpha). Audio and video need `ffmpeg`: audio → mono mp3 64 kbit/s, video →
H.264/AAC mp4 at most 720p. A pass still over the cap is retried once harder
(70% edge, q60, 32 kbit/s, 480p), then refused. webp with no tool is sent as is
when under the cap; heic/avif/tiff/bmp/mkv are always converted, and refused
with no tool. A PDF over its cap is refused, never shrunk.

The tools parse whatever file the model names, so every run is exec with an
argument list (no shell), under the timeout, with an absolute input path.
ImageMagick gets an explicit coder from the sniffed type (`png:/abs/x.png[0]`,
never a coder chosen from content), `-limit memory 256MiB -limit map 512MiB
-limit time 30 -limit disk 1GiB`, and is never run on a non-image. ffmpeg gets
`-nostdin -protocol_whitelist file -i file:/abs/path`. Output is stdout or a
0600 file in a fresh temp dir that is removed; what is read back is capped.

`Config.OnMedia(files.MediaEvent)` fires whenever a limit applied (over a cap
or the edge, scaled, converted, refused, off): path, MIME, kind, bytes and
pixels before/after, `Scaled`, `Tool` (`magick`, `convert`, `ffmpeg`,
`vipsthumbnail`, `stdlib`, `host`, `none`), `Refused`, `Reason`. A file sent
unchanged fires none.

### Claude Messages API

A client pointed at `api.anthropic.com` (or with `MessagesAPI: true`) talks to
`/v1/messages`. Callers change nothing: messages, tools, options and stream chunks
stay in the OpenAI shape. The body is built as for any provider, translated by
[openai-claude-api-shim](https://github.com/iodesystems/openai-claude-api-shim), and
sent through the same retries; the reply is transcoded back into what `readStream`
reads. The decision is per client, so a parent on one provider can run a child on
another. The reason is cost: Anthropic's OpenAI-compatible endpoint reads nothing from
the prompt cache, and the shim places breakpoints.

`ChatOpts.Effort` becomes `output_config.effort`; thinking cannot be switched off on
every model, so `none` is `low`. A refusal is a stream error. The client needs a key:
Workload Identity Federation went with the SDK. What the shape cannot carry is listed
in the shim's README.

### Effort levels

`ChatOpts.Effort` is the one setting for how hard the model thinks. Levels, lowest
first: `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`. The empty value
(`EffortUnset`) sends nothing and the server decides. `llm.Efforts` lists the levels;
`llm.ParseEffort` reads a name; `llm.EffortAbout` has one line per level.

The client maps the level to the endpoint's fields. In brief:

| level | openai | openrouter | llama.cpp | anthropic compat | Messages API |
|---|---|---|---|---|---|
| none | `none` | thinking off | thinking off, budget 0 | no thinking | `low` |
| minimal | `minimal` | `minimal` | budget 512 | budget 1024 (`low`) | `low` |
| low, medium | as is | as is | budget 1024, 4096 | budget 1024, 4096 | as is |
| high | `high` | `high` | thinking on, no budget | budget 16k | `high` |
| xhigh | `xhigh` | `xhigh` | `high` | budget 32k | `xhigh` |
| max | `max`* | `max`* | `high` | budget 64k | `max` |

\* Sent as asked, with no static rewrite. An endpoint and model that refuse `max`
with a 400 that names it get it recorded in `reasoning.efforts.refused`; the request is
resent once at `xhigh` (then `high` if `xhigh` is refused too), and later requests go
there directly. A 200 records `max` as accepted. `ProbeCapabilities` tries `max` too.

A Messages API model that predates the effort field gets nothing. `ReasoningBudgetTokens`
is an explicit cap: with a level it sends min(level budget, explicit); with no level, the explicit budget alone; at `none`, nothing. The openai dialect sends `reasoning_budget_tokens` (and `reasoning_budget_message` when set) only for an explicit budget above 0 at a level above `none`; there is no level table, and the effort Translation's `Reason` reports the budget sent. An endpoint that refuses either field by name is learned and both are dropped. Anthropic-compat keeps the budget below `max_tokens` (or sends no thinking block if under 1024). The record's refusals and `reasoning.off` bind only openai, openrouter and the Messages API; llama.cpp and anthropic-compat ignore them, while `thinking_only` binds all.

**Clamp.** If the capability record refuses a level, the client sends the nearest
lower level that is allowed. If none is lower, it sends the nearest higher one. It never
steps down to `none`: that is a different request. A `none` request that the record
refuses (`thinking_only`) goes to the lowest level allowed. If no level is left, the
client sends nothing and says why.

**Read the result.** `Client.Effective(level)` returns an `EffortChoice`: `Wanted`,
`Effective`, `Native` (false when a token budget stands in for the level), `Reason`
(empty when `Effective` equals `Wanted`) and `Cause`. `Client.OnTranslate` reports each
request whose level changed, with `Key` `"effort"` and `Reason` set. A refusal that
teaches a fact rebuilds the request, so the new level is reported in the same call.

**Pickers.** `Client.EffortSupport()` returns one `EffortChoice` per level. A row whose
`Effective` differs from `Wanted` is not available as asked; `Reason` says why. The
pure form, `llm.EffortSupport(dialect, messagesAPI, model, caps)`, needs no Client.

### Runaway-loop detection (on by default)

Two different failures, two guards.

**A generation that collapses into repetition.** Measured: ~30 minutes spent
re-emitting an 85-character fragment, to the server's context limit. `Stop`
can't catch it (the text isn't known in advance) and a grammar can't (the
output is well-formed) — only something watching the bytes arrive can, so
`llm.Client` does. It watches content, reasoning **and** tool-call arguments (the
measured loop was inside `arguments`), and on a trip it closes the stream, which
disconnects and makes the server abandon the generation.

The caller sees a final chunk carrying the reason; `Session.Turn` handles it for
you — it trims the redundant copies off the reply *before* persisting it (so the
retry isn't built from a context primed to continue the loop), tells the model
what it did, and re-prompts. Two consecutive collapses are retried; a third
fails the Turn rather than paying the same cost in installments.

```go
client.Repetition = llm.RepetitionGuard{Off: true}   // disable entirely
client.Repetition = llm.RepetitionGuard{MinSpan: 2048} // or just loosen it
session.MaxRepetitionRetries = -1                    // never give up (MaxTurns still bounds)
```

It has one rule, the **period** rule: one block of at least `MinPeriod` (24
bytes) back to back. Its thresholds are set so that ordinary repetition — blank
lines, markdown table rules, indentation, recurring boilerplate — never trips it.
That leaves short cycles and output with no period ("." for 20 KB, "." with
newlines at irregular gaps, "the quick fox " ×1500), which run to `MaxTokens`
unless the host installs `loopdetector` (below) and keeps its opt-in **compress**
kind: it deflates the last `CompressWindow` (4096) bytes of content and
reasoning, never tool-call arguments, and counts a ratio of `CompressRatio` (20)
or more. It is not in the guard because it is a heuristic with false positives:
legit output measured 11.5× at most, degenerate output 34× and up, but a table of
zeros (105×) is a real file. A host that keeps compress off still has the **short** kind:
a block of at most 48 bytes, whitespace removed, repeated over `ShortMinBytes`
(2048) non-whitespace bytes, unless the block holds `|` (table markup) or a digit,
or is letters with fewer than two distinct ones or no space in the run (base64,
hex).

**A reasoning-only round.** A reply with reasoning and no text and no tool call
(a thinking budget ate the room, or the model stopped after a failed call) used
to persist nothing and end the Turn as `TurnReply`. Now the loop appends a
notification tagged `agent.ReasoningCutTag` holding the last ~2000 bytes of the
reasoning, and runs one repair round with reasoning off (`Effort`
`none` and a reasoning budget of 0; the capability record rewrites the level per
model). One repair per Turn. If that round is empty too, the Turn
ends `TurnReasoningCut` with `*agent.ReasoningCutError`. `Session.OnReasoningCut`
reports the cut (`Repaired` false) and the recovery (`Repaired` true);
`Session.NoReasoningCutRepair` turns the repair off.

**An empty round.** A round with no text, no tool call and no reasoning (seen:
Gemini through OpenRouter; `MALFORMED_FUNCTION_CALL` now has its own repair,
below) used to end
the Turn as `TurnReply` with `Reply` "" and a nil error. Now it gets the same
single repair, shared with the reasoning cut (one per Turn in total): a
notification tagged `agent.EmptyReplyTag`, then one round with the host's opts
unchanged. If the next round is empty too, the Turn ends `TurnEmptyReply` with
`*agent.EmptyReplyError`, which holds `FinishReason` and `NativeFinishReason`
and matches `errors.Is(err, agent.ErrEmptyReply)`. An empty round with finish
`length` is not this: it follows the overflow path. With
`Session.NoReasoningCutRepair` set there is no repair round and an empty round
returns the error at once. Hosts that treated `Reply == ""` with a nil error as
"nothing to say" must now handle the error.

**A provider failure dressed as a stop.** OpenRouter reports an upstream failure
it does not recognize as finish `stop` and puts the real reason in
`native_finish_reason` (seen: Gemini streams reasoning, then fails with
`MALFORMED_RESPONSE`). An empty round (no visible text, no tool call; reasoning
does not count) with finish `stop` and a native reason that is not a clean stop
(`stop`, `end_turn`, `stop_sequence`, `eos`, `complete`, `completed`,
`pause_turn`, `compaction`, `end_of_stream`, any case) is not sent to the
repairs above: it is discarded and the same request is resent, with no notice
and the opts unchanged. Resends back off from 1s, doubling, each sleep capped at
5 minutes, plus additive jitter; at most `Session.MaxProviderFailRetries` per
Turn (0 means 10, negative turns it off). They do not count against `MaxTurns`
or the one repair. `Session.OnProviderFailRetry` gets each resend (attempt,
native reason, the wait) before the sleep. A reason that repeats stops the
resends sooner: after 2 resends in a row that came back with the same native
reason (any case), the round is not resent again; a different reason starts the
count again. When the resends stop, the round goes to the repairs. A round with
visible text is kept as the reply whatever its native reason says.

**A malformed tool call.** Gemini ends a round with native reason
`MALFORMED_FUNCTION_CALL` (OpenRouter reports it with finish `stop` or `error`)
when the model wrote a tool call the provider could not parse. Resending the
same request gets the same bad call, so it is not resent. An empty round with
this native reason, whatever the finish, gets a notification tagged
`agent.MalformedCallTag` that names the cause and the usual fixes (call the
tool by name with one JSON object, not `default_api.fn(...)`; escape newlines
and quotes; keep long arguments short), then one round with the host's opts
unchanged. At most `Session.MaxMalformedCallRepairs` per Turn (0 means 3,
negative turns it off and the round is resent as above). This budget is apart
from the one shared repair and from the resends, and `NoReasoningCutRepair`
does not turn it off. When it is spent the Turn ends `TurnEmptyReply` with
`*agent.EmptyReplyError` holding the native reason.

**A turn-level loop:** the same call returning the same result, round after
round. Every round is well-formed, so only the repetition across rounds shows
it. `MaxRepeatedExchanges` (default 5) warns the model at 5 identical
call+result exchanges and stops the Turn at 10.

The **result** is part of that comparison on purpose: polling is a legitimate
reason to repeat a call, so a guard keyed on the call alone would kill a job
that is correctly waiting. A poll whose result advances never trips this.

```go
session.MaxRepeatedExchanges = -1 // off
```

**A loop with no period: `loopdetector`.** Opt-in. The guards above need identical
bytes back to back or identical rounds. A model can also go round many variations,
in any order, with other output between the copies: one production reply was 291
sentences of which 40 were distinct, each said about 21 times, and no exact guard
saw it. `loopdetector.LoopDetector` finds those.

Its input is the session plus the stream: `Begin(history)` takes the request's
messages, `Watch(channel, delta)` the reply as it arrives, thinking included. There
is no cache; nothing outlives the reply. Its output is a count, and `Tolerance` says
at what count the stream is cut:

```go
d := loopdetector.New(loopdetector.Config{
	Tolerance: 3, // cut at 3 loops. Negative: count, never cut
})
d.Install(client) // replaces client.Repetition for this client's streams

// Or feed it yourself, which is what a proxy does:
s := d.Begin(messages)
if info := s.Watch(llm.ChannelReasoning, delta); info != nil { /* cut */ }
loops, kind := s.Loops()
d.Counters() // totals, for metrics
```

It finds eight kinds: `exact` (the guard's period rule), `compress` (`CompressWindow`/`CompressRatio`; content and reasoning only; negative turns it off), `short` (a block under 48 bytes repeated over `ShortMinBytes`, 2048, non-whitespace bytes with whitespace ignored, so irregular newlines do not hide it; not table markup, digits, or base64/hex; `Period` is the block's length without whitespace, `Reps` its copies; content and reasoning only; negative turns it off), `letterless`
(opt-in, `Letterless: N`: N assistant replies in a row with no letter or digit, such
as "....", counted over the whole history; a reply built now is cut once it has 32
non-space bytes and still none), `cycle` (the same sentences recurring),
`phrase` (the same, a little reworded, matched by BM25) and `tool` (the same call
with the same result; no tool is exempt, so polling for an unchanged result counts,
and a host should wait on an event instead). A window of recent sentences has to be mostly repeats, so a
sentence the model says often is not a loop. History is read from the last message by a
person on, so a person asking again is not a loop, and a loop that goes on only
across their messages is not seen. Host notices (`[tag] text`) do not end a turn. History is counted but cannot cut: only a reply
that continues the loop is interrupted. `ToolTolerance` counts tools while text is
cut. A finding carries `First` and `Last`, the earliest repeat in view and the one
that tripped it, capped at `SampleBytes`. `Finding()` returns it whether or not the
stream was cut. A proxy that found a loop and let the stream pass sends it on the
final event, where it arrives as `StreamChunk.Repetition` with no `StopReason`:
nothing was cut, and what it means is the caller's to judge. Random data inside every copy
of a line, and real churn that is new text each time, are not found.

**Language drift: the `script` kind.** Opt-in. Models trained mostly on Chinese
switch into Chinese part-way through an English answer. `Config.Languages` (a
`LanguagePolicy`) names the languages a reply may use; a reply that leaves them is
cut at the switch, the text before it is persisted, and the agent re-prompts under
`agent.LanguageDriftTag` with the allowed language named (the drifted text is not
quoted back). It shares `MaxRepetitionRetries`' streak of consecutive cut rounds.

```go
p, err := loopdetector.NewLanguagePolicy([]string{"en"}, nil, true) // allow, deny, auto
d := loopdetector.New(loopdetector.Config{Languages: p})

// a harness /lang command: "+zh -ru", "allow ja", "deny ar", "auto", "reset", "off"
p, err = loopdetector.ParseLanguageCommand(d.Languages(), base, arg)
d.SetLanguages(p) // atomic; a reply being watched reads it at its next delta
fmt.Println(p)    // "allow en, zh (Han, Latin); auto (the user's own language is allowed)"
```

It sees Unicode **scripts**, not languages: names are ISO 639-1 codes (mapped:
`zh` Han, `ja` Han + Hiragana + Katakana, `ko` Hangul + Han, `ru` Cyrillic, ...) or
script names. en, fr and de are all Latin, so "allow en, deny fr" is refused with an
error (`ErrIndistinguishable`); unknown names are `ErrUnknownLanguage`, listing the
valid ones. Deny wins over allow; Latin is allowed beside any allowed script unless
denied (a Chinese user reads identifiers and English terms); Common/Inherited letters
are neutral. `Auto` allows the scripts of the latest person message
(`loopdetector.ScriptsOf`, scripts with a fifth of its letters). It trips when
`ScriptRatio` (0.5) of the last `ScriptWindow` (64) letters are off-policy and at
least `ScriptMinLetters` (24) are: a quoted name, term or 25-character line in an
English answer is not cut, a switch is cut within a sentence. Fenced and inline code
are skipped; content only unless `ScriptReasoning`; tool arguments never. A host that
asks for a translation allows the target language first. `Tolerance: -1` counts it
without cutting.

## 3. Schema validation + fix loop — `schema`

`tool_choice=required` forces the model to *call* a tool, not to fill it
correctly. `ValidatingDispatcher` closes that gap: a call whose arguments fail
validation is rejected with a **fix instruction as its tool result** — the
session stays active and the model retries. The inner dispatcher never runs on
a bad call.

```go
v := agent.NewSchemaValidator(tools)                 // required-keys + JSON-kind checks from the tools' own schemas
dispatch := agent.ValidatingDispatcher(realDispatch, v)
```

`SchemaValidator` is dependency-free and conservative (object shape, required
fields present + non-null, primitive type match). For stricter guarantees, plug
your own `agent.Validator` (e.g. a full JSON-Schema library) — the interface is
the seam.

## 4. Server-side constrained decoding — `grammar`

The **hard** counterpart to the (soft) validator: the server constrains token
sampling so the output *cannot* violate the shape. Two knobs on `ChatOpts`,
forwarded raw to the endpoint (llama.cpp / corrallm honor them; others ignore):

```go
// GBNF grammar — output must match the grammar.
&llm.ChatOpts{Grammar: `root ::= "red" | "green" | "blue"`}

// JSON mode — output is guaranteed valid JSON.
&llm.ChatOpts{ResponseFormat: map[string]any{"type": "json_object"}}

// or a full json_schema response format:
&llm.ChatOpts{ResponseFormat: map[string]any{
    "type": "json_schema",
    "json_schema": map[string]any{"name": "weather", "schema": schemaObj},
}}
```

Use constrained decoding when the structure must be guaranteed; use the
Validator when you want the model to self-correct with feedback. They compose.

## 5. Notification injection + batching — `inject`

Inject a message or system notification into a session; the next `Turn`
renders it inline:

```go
sess.Inject(ctx, agent.Entry{Kind: agent.KindNotification, Tag: "deploy",
    Content: "Deploy #42 succeeded on prod."})
```

**Batching is inherent:** `ClaimPending` marks *all* pending arrivals shown at
the top of a turn, and the context builder renders every non-subsumed entry —
so several messages that queued between activations reach the model in **one**
turn, not one turn each.

### Interjecting while a turn runs

A person's words typed while a turn is in flight are delivered as a real
`role: user` message, not text inside a tool result (some models, Gemini via
OpenRouter among them, ignore text inside a functionResponse). The host saves a
pending `KindUser` entry to the store; `Turn` claims pending entries at the top
of every loop iteration, so the next request carries it and the loop goes on.

Where it lands: entries sort by `CreatedAt`, and a tool result is stamped when
the tool finishes, so words typed while a tool ran are older than its result.
The renderer holds any user, notification or compaction entry back while a
round's tool calls are unanswered and emits it right after the last result:
`assistant(tool_calls) -> tool -> user`. On the Claude Messages API the shim
puts the text in the same user turn as the tool_result blocks, after them.

Some chat templates refuse a user message right after tool results. Set
`ShaperPolicy.FoldUserIntoToolResult` (or `RenderOptions.FoldUserIntoToolResult`
through `DefaultContextBuilderWith`, as the Session's `Build`) and a text user
entry that follows tool results is appended to the last result as
`[the user wrote, while this ran] <text>`. An entry with multimodal `Parts`
stays a user message. Off by default.

Cache: the order depends only on the stored entries, so each round's messages
are a prefix of the next round's.

## 6. Async tool results (lifting) — `lift`

A tool that can't answer inline (kicked off a job, an approval, a long shell)
returns the lift wire shape instead of a result:

```json
{"pending": true, "correlation_id": "job-7", "ttl_s": 30}
```

The dispatcher recognizes it and substitutes a "pending, wrap up" message:

```go
if lr, ok := agent.ParseLiftRequest(result); ok {
    result = agent.PendingResult(lr.CorrelationID, tc.ID, lr.TTLSeconds)
    // record the pending call host-side, keyed by tc.ID
}
```

The turn ends normally; the **session stays active**. When the upstream
completes, the host injects the real payload as a `KindToolResult` Entry keyed
by the same `ToolCallID` (`sess.Inject`), and the **next Turn reconciles** it.
The `lift` demo runs this end to end: Turn 1 parks on the async tool and the
model acknowledges; the host injects the finished result; Turn 2 resumes and
answers — the turn never blocked on the job. agentkit owns only the wire shape +
wording; storage, the completion endpoint, and deadline GC stay with you.
Lifting is event-driven, never a blocked goroutine.

## SSE streaming to a UI — `serve`

`llm.StreamChunkToSSE` formats a `StreamChunk` as a Server-Sent Events frame —
content deltas as `data: {"type":"content","text":"…"}`, tool calls as
`{"type":"tool_call",…}`, plus `[DONE]` and errors. Relaying a live completion
to a browser is then a ~10-line handler:

```go
ch, _ := client.ChatStream(r.Context(), msgs, tools, nil)
w.Header().Set("Content-Type", "text/event-stream")
for chunk := range ch {
    io.WriteString(w, llm.StreamChunkToSSE(chunk))
    w.(http.Flusher).Flush()
}
```

The `serve` demo stands up this endpoint and self-requests it, printing the raw
frames a browser's `EventSource` would receive.

## 7. Notification lifecycle — `notify`

Notifications are cheap to publish but expensive to *consume*: a stale in-flight
notice (an MCP-LSP "bad build" for a file that now compiles) is re-validated by
the model every turn until it's cleared. Three primitives, keyed on a notice's
`(groupBy, key)` partition:

- **supersede** — a re-emit for the same key replaces the prior unshown notice
  (newest wins) instead of stacking. The inbox holds ≤1 live notice per key.
- **clear** — retract the notice when its condition resolves. A tool result or
  integration callback carries `agent.ClearRequest`
  (`{"clear":true,"group_by":"file","key":"main.go"}`); `ParseClearRequest`
  reads it. Zero model cost.
- **preparer** — the `NotificationPreparer` hook runs at the top of every turn
  (after claim, before build) so a resolved notice is gone before it renders.
  `agent.MCPPreparer` is the ready-made preparer for the MCP-revalidator
  convention: for each pending notice, call the integration's masked
  revalidator tool for its group key; an empty "current truth" means resolved →
  clear (`agent.IsResolvedTruth`). Fail-open on a flaky tool.

This is where an *active* "check back" belongs — an integrator-owned hook that
runs whatever it trusts, not daemon-side shell.

## 8. Context shaping — `compact`

`Shaper.Build` fits history to the window (see [concepts.md](concepts.md#shaper--fitting-the-context-window)):
pristine tail → LOD truncation → compaction. LOD is pure render-time (the
stored entry keeps its full content behind an `event_id` pointer); compaction
folds the oldest prefix into a summary marker via `Store.Compact`.

To protect the KV cache, reshaping is deferred until the context would cross
`BudgetTokens − LODHeadroomTokens` (default ~10k), then done in one decisive
pass with runway — not eagerly every turn. A compaction is **surfaced**
(`OnCompaction` + `TurnResult.Compactions`) with its summary + before/after
tokens, and the same turn continues to the reply. Every Turn also reports
`TurnResult.Usage` — **Total** billed vs **Active** window. The `compact` demo
shows a compaction folding `1150→28` tokens, the summary emitted as a hidden
field, and the `total`/`active` tally.

**The LOD boundary is sticky (`ShaperPolicy.LODHysteresisPct`, default 50).**
Stubbing the least that fits leaves the prompt just under target, so the next
round's result pushes it over and one more already-sent result becomes a stub:
the request no longer extends the previous one, and a prompt cache keyed on
the prefix misses from that entry on, every round. Instead `Build` holds the
boundary it last sent per session (in the record the prefix fold replays):
entries before it are stubbed, every entry after it is sent verbatim, even
when it has left the newest round, so consecutive requests extend each other
byte for byte. Only when that render is over target does the boundary move,
and then to where the prompt is at the low-water mark, target less
`LODHysteresisPct` percent, so the next move is that much new history away. If
LOD cannot reach the mark, `Rehead` runs at the same build (its rewrite shares
the move's cache break), then a fold if still over target. The render cap
(`RenderCapChars`) stops at the larger of the held boundary and the
`LODStep`-stepped tail edge, so it moves in steps too; media stubs keep their
own stepped boundary. A fold resets the boundary; a new process starts with
none, which costs one cache miss. Negative turns it off (the stateless
`LODStep` boundary), and `AlwaysLOD` ignores it: its contract is every entry
older than the pristine tail stubbed on every build. Why 50 is in the field's
comment. `NoFold` makes a build return its render rather than fold (a host's
fold backoff).

**Reasoning replay (`ShaperPolicy.ReplayReasoning`, opt-in).** A round's reasoning
is stored on the entry that carries its usage (the reply, or the first call of a
round with no prose): `Entry.Reasoning` and `Entry.ReasoningOpaque`, the latter
round-tripped verbatim like `Tag`/`Origin` (a re-encoded signature is refused). A
round cut for repetition stores none. `agent.ReplayNone` (default) renders none,
so the requests are byte-identical to before; `ReplayTurn` renders the reasoning
of assistant entries after the newest `KindUser` (the current tool loop: what
DeepSeek and Anthropic ask for); `ReplayAll` renders every one. Without a Shaper,
`RenderOptions.ReplayReasoning` with `DefaultContextBuilderWith`. An entry's
rendering depends only on the entries, so the cached prefix holds within a turn;
under `ReplayTurn` a new user message drops the earlier reasoning once (one cache
break per user turn), and an entry LOD stubs loses its reasoning with its content.
The token estimate counts the replayed text; the prefix fold uses the session's
turn boundary, not the folded part's.

**A fold can keep more than the pristine tail (`ShaperPolicy.FoldKeepPct`, opt-in).**
By default a fold keeps only the `PreserveLast*` tail, so the window is nearly
empty after it and the next fold comes soon. With `FoldKeepPct` set (say 55) and
a target, the fold keeps the largest newest suffix whose rebuilt prompt (the
caller's prefix, a summary at its cap, pinned entries, the suffix; no LOD) fits
that percent of the target. The pristine tail is the minimum, the suffix is
widened so no result loses its call, and when the band holds nothing more the
fold is the default one.

**What a fold reports (`CompactionInfo`).** All after-numbers are measured on
the store after the fold, from the render the next build sends, and are
conversation tokens: the system prompt and tool definitions are not counted.

| field | meaning |
|---|---|
| `TokensBefore` | the render that decided the fold, less the system prompt |
| `TokensAfter` | what the next build sends, less the system prompt |
| `SummaryTokens` | the marker this fold wrote |
| `PinnedTokens` | pinned entries older than the kept part (a fold skips them) |
| `KeptTokens`, `KeptCount` | everything else: normally the newest entries kept verbatim |

`SummaryTokens + PinnedTokens + KeptTokens == TokensAfter`. The fold decision
itself still counts the system prompt: `CompactionStart.TokensBefore` is that
number, compared with `Target`.

**Old results can be stubbed under target after a fold (`ShaperPolicy.FoldMidLOD`, opt-in).**
Under target a build normally sends every entry verbatim, so a wide kept band
refills the window with results that were already sent whole. With
`FoldMidLOD`, once the context holds a compaction marker, a build under target
stubs oversized entries older than the LOD boundary, stepped by `LODStep`: the
prompt prefix changes once per step, not on every round. The pristine tail, the
pins and the markers stay verbatim, and every call keeps its result. The fold
sizes its kept band with the same render, so `FoldKeepPct` keeps more entries,
and `TokensAfter` is that render. Off, the render is the old one.

**What media costs in the budget (`llm.PartTokens`, `agent.MediaEstimator`).**
Every estimate the Shaper and the Session make (the fold decision, LOD, the
fold accounting, `Usage.Active`, `OutputBudget`) counts a content part through
`llm.PartTokens(part, llm.PartTokenHints{Dialect, Model, Text})`, never by its
base64's length:

| kind | priced by |
|---|---|
| image | pixel size from the header (`image.DecodeConfig`, webp chunk; no pixels decoded) through the provider's published formula: Claude `ceil(w/28)·ceil(h/28)` after its downscale to the tier (Claude 4.7+: 2,576 px / 4,784 tokens; earlier: 1,568 / 1,568); OpenAI tiles (gpt-4o, gpt-4.1, gpt-5, gpt-5.1, o1, o3: base + per 512 px tile after the 2048/768 fit; `low` = base) or 32 px patches × the model's multiplier under the detail's budget (newer and -mini/-nano models). By URL or unreadable: Claude's tier cap, or OpenAI's charge for a 12 MP photo or a 2048×768 strip, whichever is more |
| audio | duration (WAV header, mp4/m4a `mvhd`, else size at 128 kbps) × 32 tokens/s |
| video | duration (`mvhd`, else size at 1 Mbps) × 300 tokens/s; by URL, one minute |
| file | PDF: page objects (else one per 100 KB) × (3,000 + 1,600); text/json/xml: its text; else one page |

A header is the payload's own word, so it is read defensively. Every box and chunk size is checked against the bytes present before it is used. A duration is capped at one day and a PDF at 100,000 pages. Both caps are still past every context window, so a crafted header counts high instead of overflowing. A WAV byte rate under 1 kB/s is read as 1 kB/s. A PDF's page count is cached by the SHA-256 of its whole data URI (256 entries). agent recovers a panic in any part estimator and counts that part as one minute of video (18,000 tokens), and it sums estimates with saturation.

The formula comes from the model id first (`anthropic/claude-…` on OpenRouter
is Claude), then the dialect. A plain `TokenEstimator` names neither, so an
image counts as the MOST any formula charges (Claude's high-resolution tier or
OpenAI's newest row); a host that knows its endpoint sets
`Estimate: agent.MediaEstimator{Text: agent.CharsByThree{}, Dialect: llm.DialectAnthropic, Model: "claude-haiku-4-5"}`
and gets that provider's number.

This replaced a flat 1,600 per image, a behavior change on the shared path. On
the default estimator a large image now counts more (1568×1568: 3,136; a 4K
screenshot: 9,792, OpenAI's newest "original" row; an image by URL: 14,364), so
folds and LOD come SOONER on contexts of large or unsized images, and a small
image counts its size (200×200: 64), so they come LATER on contexts of icons
and thumbnails. With a `MediaEstimator` for Claude's standard tier a large
image is at most 1,568, about the old number.

**Old media stops riding every request (`ShaperPolicy.StubMediaOlderThan`, opt-in).**
LOD stubs an entry by the length of its text, and a read's text is a one-line
label, so a screenshot read once was resent whole on every later request. Set
`StubMediaOlderThan: N` and a tool result or user entry that N model rounds
have followed renders with each media part replaced by a label; its text is
unchanged and the Store keeps the parts:

```
[image/png media:3f9a0c2e7b1d4458 from file_read "shots/home.png", not resent; call file_read with path "media:3f9a0c2e7b1d4458" to see it again]
[image/jpeg media:… from an earlier message, not resent; call file_read with path "media:…" to see it again]
```

The reference is `llm.MediaRef`: `media:` + the first 16 hex characters of the
sha256 of the part's decoded bytes (a URL or file id part: of that string), so
the same bytes have one name wherever they occur. The boundary is stepped by
`LODStep`, as `FoldMidLOD`'s is, so the prefix changes once per step; the
pristine tail and the pins keep their media. `MediaReadTool` is the tool the
label names ("" → "the read file tool"). To make the label work, wire the files
toolset's resolver to the session:

```go
var s *agent.Session
ts, _ := files.New(files.Config{Root: root,
    MediaRef: func(ctx context.Context, ref string) (llm.ContentPart, bool) { return s.MediaRef(ctx, ref) }})
sh := &agent.Shaper{Store: store, Policy: agent.ShaperPolicy{StubMediaOlderThan: 2, MediaReadTool: ts.Name(files.Read)}}
s = &agent.Session{Store: store, Build: sh.Build, Tools: ts.Defs(), Dispatch: ts.Wrap(inner) /* … */}
```

read on `media:<hex>` returns the stored part as it was, under the current
`MediaPolicy` (a kind that is off → a label; over a cap lowered since → scaled
the same way as a file, from a private temp copy), and `OnMedia` fires as for a
file. `Session.MediaRef` looks in what `Store.Context` returns now: once a fold
has summarized the entry away, the read says "media:… is no longer in this
session". Without `Config.MediaRef` it says "media references are not available
in this session". A `media:` path never reaches the filesystem; a real file of
that name is read as `./media:…`.

**A fold can reuse the session's cache (`Shaper.SessionPrefix`, opt-in).** Set
`SessionPrefix{System, Tools}` to the session's EFFECTIVE system prompt and the
exact tool defs it sends. The fold's FIRST request is then sent as the session's
own prefix: that system, the history as messages exactly as the session's last
build rendered them (pinned entries in their place, and the same LOD stubs,
media stubs and render-time caps, decided over the whole context that build
rendered and with the policy it read; the Shaper records each session's last
render), the session's tools with no
`tool_choice` of its own, the summary instruction last, and the session's current
`PromptCacheKey` (session id + newest marker before the fold; a key in
`SummaryOpts` wins), because that key routes the request to the slot holding the
prefix. When the whole fold fits, that request is the fold. When it does not
(the common case: a fold is triggered near the budget), it covers the longest
head of the history that fits beside the session's system and tools, never
splitting a tool call from its result; the staged worker-prompt loop folds the
rest on top of its summary, with no session tools and no key. A prefix request
refused with `InputTooLargeError` falls back to the staged loop from the start.
`tool_choice: "none"` is not sent because it breaks the match: llama.cpp's
template drops the tools block under it, and Anthropic invalidates the message
cache when `tool_choice` changes. The instruction asks for a plain-text reply
instead; a reply that calls a tool, or has no text, also falls back to the
staged loop from the start. Pinned entries are shown to the summarizer but
never subsumed: they stay verbatim beside the new marker.

**Telling a fold from a round: `agent.IsFold(ctx)`.** Every model request the
Shaper sends to fold carries a ctx mark. A host that wraps the `LLMRunner` (to
count fold usage apart, or route it) reads `IsFold(ctx)` instead of matching the
system prompt, which a prefix fold shares with the session.

## 9. MCP tools — `mcp`

`mcpmgr.Manager` spawns stdio MCP servers, discovers their tools, and calls
them, with project-scoped (shared) and thread-scoped (per-workspace) instances,
plus 0600 secret-file materialization for servers that need credentials. The
entire integration is two bridges:

```go
mgr := mcpmgr.NewManager()
mgr.StartServer(ctx, mcpmgr.MCPConfig{ID: "everything", Command: "npx",
    Args: []string{"-y", "@modelcontextprotocol/server-everything"}})
tools := mgr.GetTools()                       // discovered MCPTools

defs := mcpToolDefs(tools)                     // MCPTool → llm.ToolDef (advertise)
dispatch := mcpDispatcher(mgr, tools)          // route calls → Manager.CallTool
```

`mcpToolDefs` copies name/description and drops the MCP `InputSchema` straight
into `ToolDef.Parameters` (it's already JSON Schema); `mcpDispatcher` maps each
tool name to its owning server and calls `Manager.CallTool`. See
`examples/agentkit-demo/mcp.go`. mcpmgr is independent of `agent` — use it
wherever you build tool defs.

**Roots and other server requests.** By default the client sends `capabilities:
{}` and answers every server-initiated request -32601. To serve `roots/list`,
set `MCPConfig.ClientCapabilities` (`{"roots":{"listChanged":true}}`) and
`Manager.SetRequestHandler` (before `StartServer`; the handler gets the server
id, runs in its own goroutine, and its ctx ends with the connection; return
`*RequestError` for a specific JSON-RPC code, `ErrMethodNotFound` to decline).
`Manager.Notify(serverID, "notifications/roots/list_changed", nil)` tells the
server the list changed. Works on stdio and HTTP.

**Frame cap.** Every frame a server sends is read under a cap, so one endless
line from a broken or hostile server (a remote one over HTTP above all) cannot
exhaust the host's memory: a stdio line, an HTTP JSON body, an SSE line, and the
data of one SSE event. The default, `mcpmgr.DefaultMaxFrameBytes`, is 256 MiB,
far above any legitimate tool result. Raise it per server with
`MCPConfig.MaxFrameBytes` (`maxFrameBytes` in JSON), for every server started
after with `Manager.SetMaxFrameBytes(n)`, or for a relay with
`HTTPRelayConfig.MaxFrameBytes`; 0 means the default. Past the cap the read
stops and the error is a `*mcpmgr.FrameTooLargeError` (`errors.Is(err,
mcpmgr.ErrFrameTooLarge)`) naming the cap and the option. A stdio server's
connection is then closed and its process torn down; on HTTP only that request
fails.

**Servers owned by another machine: `MCPConfig.Host`.** A server behind the corp
VPN, or one whose OAuth flow needs a browser and a keychain, is reached and
authenticated from the paired laptop while the engine runs elsewhere with no
GUI. Name the owner in `MCPConfig.Host` and register it with
`mgr.RegisterHost("laptop", host)` before `StartServer`. The manager then never
spawns `Command` and never dials `URL` — it asks the host for a `HostConn`
(raw JSON-RPC `Call`/`Notify`, no wire in sight) and speaks MCP over that,
exactly as over stdio or HTTP. `URL` stays the server's address, as information
for the host. An owner that is not registered, or that cannot reach the server,
fails the start with an `*mcpmgr.HostUnavailableError` (`errors.Is
mcpmgr.ErrHostUnavailable`; `Server` and `Host` named, the host's own error kept
as the cause) and there is **no local fallback** — the decision is made before
any transport is built, so there is no other address for a host-routed server.
`secret_ref` with `Host` is refused: a rendered secret file is for a process
this machine spawns. The seam is engine→host only, so a host-routed server
pushes nothing (its notifications are dropped, its server→client requests
answered method-not-found by `NewStreamConn`) and its challenge must be
reported by the host. The engine holds what `HostConn.Call` returns to the
server's frame cap (`Reach` is told it in `cfg.MaxFrameBytes`) and returns
`ctx.Err()` at once when a call's ctx ends, even from a host that ignores ctx;
bounding the read itself and sending `notifications/cancelled` are the
host's. A host that hands over a stream gets both from
`mcpmgr.NewStreamConn(rwc, cfg.MaxFrameBytes)`. See `mcpmgr/host.go`.

isolation's host agents are such hosts: `mgr.RegisterHost("laptop",
isolation.MCPRoute(remoteHost))` routes every `MCPConfig{Host: "laptop"}` server
through `RemoteHost.MCP(name)` (the host's `mcp.open` gate, its network, its
`MCPAuth`), over a `NewStreamConn`. The host answers its own challenges there,
so no 401 reaches the engine through a route. See `isolation/mcproute.go`.

**Authenticating a server whose credential the engine does not hold:
`MCPAuth`.** One type, `mcpmgr.MCPAuth{Headers(ctx, server), Reauth(ctx, server,
Challenge)}`, run where the credential lives: on an isolation host agent
(`LocalHostConfig.MCPAuth`, for the relay of its "http" servers) or, for a
host-routed server whose host is in-process, on the engine
(`mgr.RegisterMCPAuth("laptop", auth)`). `Headers` is applied by whoever sends
the request — what crosses to the engine is the server's JSON-RPC answer and
nothing else. A **challenge** is one rule everywhere: a 401, or a 403 carrying
`WWW-Authenticate` (MCP's `insufficient_scope`, step-up: a valid credential too
narrow, cured by the same re-authorization asked for a wider scope); a bare 403
is a refusal, never retried. A host reports a challenge out of `HostConn.Call`
as a `*mcpmgr.UnauthorizedError` with `Status` and `WWWAuthenticate`. `Reauth`
gets a `mcpmgr.Challenge{Status, WWWAuthenticate, ResourceMetadata}`
(`ResourceMetadata` is the RFC 9728 URL only when mcpauth's discovery rules
allow fetching it). Concurrent challenges run ONE `Reauth` through a
`mcpmgr.AuthGate` (the relay's per server, the Manager's per owning host), and a
`Reauth` that calls back in behind its own gate fails on its own merits instead
of deadlocking (the episode rides the ctx; the marker is a chain, so a nested
call for another host is an ordinary one). Every episode is announced by
`mcpmgr.RunReauth`: `mcp.auth-needed` before `Reauth` (it is the interactive
one) and `mcp.auth-done` after, both carrying a `mcpmgr.AuthNotice{Server,
Host, URL, Status, Outcome}` — the URL without its query or userinfo, never a
token, header, challenge or body. The Manager publishes them as Notifications
(`mcpmgr.AuthNoticeOf(n)` reads one back); isolation writes them into the root
box's record as `Event.MCPAuth`. With no `Reauth` registered the needed notice
still goes out on the engine and the challenge is the caller's error. A second
challenge after the retry reaches the caller as an error rather than a second
episode. See `mcpmgr/hostauth.go` and `mcpmgr/authgate.go`.

*Not on base:* the Authorizer's `mcp.use` op — a host saying which of its
servers a session may use — is written on a branch whose landing is held for a
person's approval. It is not part of the surface above, and none of it is owed
until that op lands.

## 10. Reliable typed extraction — `structured`

The features compose. To get *guaranteed* typed data out of a model, the
`structured` demo stacks four of them: `tool_choice` forces the model to call a
specific tool, the `SchemaValidator` fix loop gates its arguments,
`ForcedTerminalTool` makes it the session's only exit, and `ErrSessionClosed`
ends the loop the instant valid data arrives. Add `ChatOpts.Grammar` /
`ResponseFormat` for a hard server-side guarantee instead of the soft fix loop.

## 11. Observability — `--trace`

Every `Session` and `Shaper` takes an optional `agent.Tracer` (nil = zero
overhead). It captures spans for `Turn`, `streamChat`, and `Shaper.Build` with
attributes (message count, tool calls, token usage). A host adapts its own
tracing onto the two-method interface; `examples/agentkit-demo/trace.go` is a
~40-line stdout implementation you get with `--trace`:

```
┌ agent.Turn
│ ┌ agent.streamChat
│ └ agent.streamChat (16.9s)  n_messages=2 n_tool_calls=1 total_tokens=410
└ agent.Turn (16.9s)
```

### Raw wire dump — `AGENTKIT_WIRE_DUMP`

For a provider bug the parser hides (a malformed event, a comment line, a
stream that ends oddly), set a directory and reproduce:

```
AGENTKIT_WIRE_DUMP=/tmp/agentkit-wire ./your-host
```

Every HTTP request the `llm.Client` makes writes one file there (created 0700,
files 0600), named `<UTC time>-<seq>-<trace id>-a<attempt>.txt`; a retry is a
new file with the next attempt number. Each file holds the request line,
headers and body byte for byte, the response status and headers, every response
line as received with a time offset (`: keep-alive`, `event:`, `data:`,
`[DONE]`), and how the body ended (eof, read error such as a stall, or closed
early). The variable is read per request, so a host can turn it on and off
without a restart; unset or empty is off.

Redacted: `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`,
`Cookie`, `Set-Cookie`, any header or URL query parameter whose name contains
`key`, `token` or `secret`, and a URL password. **The bodies are not redacted**:
a dump holds the full prompt, the tools and every tool result. Treat it as
sensitive. A failure to write the dump never fails the request; that dump just
stops.

## 12. Putting it together — `converge`

The features above are not independent — they **coalesce**. A lifted tool
result, user messages that queued, and live notifications all converge into one
merged context at the next turn (see
[concepts.md → the coalescing turn boundary](concepts.md#the-coalescing-turn-boundary)).
The `converge` demo runs it end to end: a tool call parks, then a resolved
result + a user message + a notification accumulate while the model is idle, and
the next Turn delivers all three together — the model addresses them in one
reply. This convergence is the point of the event-driven turn model.
