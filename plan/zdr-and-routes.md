# Asking for ZDR, and recording the route (research, 2026-12-15; BUILT 2026-12-15)

**Built:** `ChatOpts.DataPolicy`/`Client.DataPolicy`/`Client.AccountZDR`, `*DataPolicyError`, `Usage.Route` + `Client.OnRoute`, `Client.Generation`, `*RouteMismatchError` (llm/datapolicy.go, route.go, generation.go; docs/features.md "Data policy (ZDR) and the route record"). The proposal below is kept as written.

**corrallm (2026-12-15, after corrallm v0.4.0-13-g12f88be):** corrallm now stamps `provider` (= the member, the `X-Corrallm-Served` value) on every reply an upstream did not name itself in, and answers the same `GET /api/v1/generation?id=` on its root (body id or ticket; huma errors). `Client.Generation` asks it once a corrallm header was heard or `Client.Gateway = GatewayCorrallm` (the lookup covers /v1/messages requests too, by `tkt_…`/`msg_…`, corrallm confirmed; so does the served member arriving before the first data event carrying `provider`) (`ErrNotOpenRouter` → `ErrNoGenerationAPI`, `*GenerationError`, `GenerationStats.API`/`APIType`/finish reasons, `ProviderResponse.ID`). The capability key does not double a provider equal to served (a direct corrallm route stays "member"; corrallm in front of OpenRouter stays "member/Provider"), and a pin mismatch ignores that stamp. `plan/release-v0.52.md` §0.

**Gateway opt-in (2026-12-15, dun's request):** corrallm reads OpenRouter's `provider.zdr`/`data_collection` and enforces them (filters to ZDR-eligible members, else 403 reason `zdr_unavailable`). `Client.Gateway` (`GatewayCorrallm`, `GatewayProviderFields`) sends the fields on any dialect and opens the gate; header evidence does not. `AccountZDR` stays the account-level promise with no field. `zdr_unavailable` (403 in either corrallm shape, or a stream error event) is `*DataPolicyError` with `Reason`, never retried. The context probe is gated as a chat and carries the fields; tokenize/count_tokens/embeddings/transcription still need AccountZDR (no `provider` object; `/upstream` skips the lane filter). dun's v0.51 setup sent nothing to corrallm under zdr because it sets AccountZDR for local addresses (by design, not a bug).

Carl: "We want to be able to proactively request ZDR, and to also know what
provider was used so we can back research compromised routers."

## Findings (official docs, checked 2026-12-15)

- **Per-request ZDR exists ONLY on OpenRouter.**
  - `provider.zdr: true` limits routing to ZDR endpoints. It is ORed with the account and guardrail settings, so a request can tighten but never loosen.
  - `provider.data_collection: "deny"` excludes endpoints that store data and may train on it.
  - With no eligible endpoint the request fails (a reported 404 "No endpoints found matching your data policy"; the response is undocumented).
  - `GET /api/v1/endpoints/zdr` lists the eligible endpoints.
- **Everywhere else ZDR is an account or org arrangement,** with no request flag:
  - OpenAI: ZDR or Modified Abuse Monitoring by approval. `store:false` does NOT remove the 30-day abuse logs.
  - Anthropic: org-level ZDR. Batch, Files, code execution and the MCP connector are not eligible, and the API does not block them.
  - Azure: Modified Abuse Monitoring by approval.
  - Vertex: disable the per-project cache.
  - Bedrock: stores nothing; retention mode `none`.
  - Groq and Together: self-serve toggles.
  - Fireworks: ZDR by default for open models.
  - Mistral: on request.
  - DeepSeek: none found.
- **No provider states in a response that ZDR was honoured.** The evidence is what was asked, plus OpenRouter's generation stats (`endpoint_id`, `provider_name`) checked against `/endpoints/zdr` at the time.
- **Forensics:**
  - The body `provider`, `model` and `id` (`gen-…`) are OpenRouter's word, and any proxy in the path can rewrite them.
  - `GET /api/v1/generation?id=` (asked directly with our key) is the strongest record. It gives `provider_name`, `upstream_id`, `router`, `data_region`, `request_id`, `created_at`, and `provider_responses[]` with one entry per fallback attempt (`endpoint_id`, `model_permaslug`, `status`).
  - Its retention and the delay before it is available are undocumented, so fetch it soon after the call and store it.

## agentkit today

- `ChatOpts.Provider` sends {order, only, allow_fallbacks}.
- `providerOf` reads `X-Corrallm-Served` and the body `provider`, but only for the capability record.
- `Usage` has `ResponseID`, `TraceID`, `RequestID` (the first header only) and `ServedModel`, but no provider and no generation-stats call.
- Dialect detection is by URL, so a proxy in front of OpenRouter detects as llamacpp.

## Proposal (built)

- **`ChatOpts.DataPolicy`** {Unset, NoTrain, ZDR}.
  - OpenRouter: merge `zdr:true` and `data_collection:"deny"` into `provider`.
  - Every other dialect: refuse before sending (`ErrDataPolicyUnsupported`) unless `Client.AccountZDR` (the host vouches for its account). With it, also force `store:false` on OpenAI and refuse features known to retain data.
  - A data-policy 404 is `*DataPolicyError`: not retried, not relaxed, not learned.
- **`Usage.Route`** {Provider, Served, Model, GenerationID, RequestIDs (every id header, by name), Fingerprint, DataPolicy asked, Requested, Completed}. It is delivered via OnUsage on success AND on error paths.
- **`Client.Generation(ctx, id)`** returns the stats with the raw JSON kept. The host calls it soon after each request and stores the result with Route in its own audit log; it is not called in the hot path.
- **A reply that names a provider outside a no-fallback pin** is an error.

Sources: see the research report (OpenRouter provider-selection, features/zdr,
generations/get-generation, endpoints/list-endpoints-zdr; OpenAI your-data;
platform.claude.com api-and-data-retention; Azure data-privacy; Bedrock
data-protection/data-retention; Groq, Together, Fireworks, Mistral ZDR pages).
