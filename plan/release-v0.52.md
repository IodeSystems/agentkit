# agentkit v0.52.0: release notes (DRAFT, 2026-12-15)

Started after v0.51.0 (7802ca1). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

1. **`llm.ErrNotOpenRouter` is renamed `llm.ErrNoGenerationAPI`, and `Client.Generation` also asks corrallm**
   (branch `corrallm-generation`). corrallm v0.4.0-13+ answers `GET /api/v1/generation?id=` on its root (the
   base URL less `/v1`), keyed by the reply body's id (`Route.GenerationID`) or the `X-Corrallm-Request-Id`
   ticket. The client asks it once any response carried `X-Corrallm-Request-Id` or `X-Corrallm-Served`, or when
   `Client.Gateway = GatewayCorrallm` (item 3); an `openrouter.ai` host is always OpenRouter; anything else is refused before a byte
   is sent, as before. A non-2xx is now `*llm.GenerationError{API, ID, Status, Message}` (it was a plain error
   with the status in its text). `GenerationStats` gains `API`, `APIType`, `FinishReason`, `NativeFinishReason`;
   `ProviderResponse` gains `ID`. *Behaviour change:* a client with `SetReasoningDialect(DialectOpenRouter)` whose
   base is a corrallm (a header heard) now asks corrallm's lookup, not `<base>/v1/generation`, which corrallm
   does not serve. *Do:* replace `ErrNotOpenRouter` with `ErrNoGenerationAPI`; match errors with
   `errors.As(err, *GenerationError)`. *Who:* dun, aw4 (any `Generation` caller).
2. **The capability route key does not double corrallm's own provider stamp.** corrallm v0.4.0-13+ sets the body
   `provider` to the member that answered (the `X-Corrallm-Served` value) unless the upstream named its own.
   Joined as before, a direct corrallm route's key would have become `member/member` and every record a host
   stored under `member` would have stopped matching. `joinProvider` now keys a provider equal to served (case
   ignored) as `served` alone, so keys are UNCHANGED for hosts: `member` for a direct corrallm route,
   `member/Provider` for corrallm in front of OpenRouter. `Route.Provider` stays the body's word verbatim (now the
   member on a direct corrallm route; it was ""). A no-fallback pin (`ChatOpts.Provider`) does not report
   `*RouteMismatchError` for that stamp, as before corrallm sent it. *Who:* hosts storing capability records
   (dun, aw4): nothing to do; hosts reading `Route.Provider` from corrallm: it is no longer empty.
3. **`Client.Gateway`: a gateway that enforces OpenRouter's data-policy fields** (dun's request). Values
   `GatewayCorrallm`, `GatewayProviderFields`; anything else names nothing. With it, a chat request under a
   `DataPolicy` is sent with `provider.zdr` / `provider.data_collection` on whatever dialect is in force (it was
   refused with `ErrDataPolicyUnsupported`), and the gateway decides: corrallm filters to ZDR-eligible members.
   `GatewayCorrallm` also lets `Generation` use corrallm's lookup before a reply was heard. Header evidence never
   opens the data-policy gate. `AccountZDR` is unchanged and means something else: an ACCOUNT-level agreement, no
   field sent. *Do (dun):* for a corrallm provider, set `Gateway = GatewayCorrallm` so zdr is enforced per request;
   keeping `AccountZDR` as well still sends the fields. Today (v0.51) dun's `AccountZDR` for local addresses sends
   nothing, so corrallm enforces nothing on those requests.
4. **`zdr_unavailable` is a `*DataPolicyError`.** corrallm's 403 with reason `zdr_unavailable` (`{"error":{"reason":…}}`
   or huma's `{"title","status","detail"}`), or the same reason in a stream error event, is `*DataPolicyError` with
   the new `Reason` field (`ReasonZDRUnavailable`; "" for OpenRouter's 404), never retried, resent or learned. A
   stream carries it on the new `StreamChunk.DataPolicy`, which `Err()` returns. `StreamError.Retryable` is false
   for it (its text holds "unavailable"). *Who:* hosts that match data-policy refusals: `errors.As` still works.
5. **`DiscoverContext` under a data policy is gated as a chat request.** It was refused without `AccountZDR` on
   every endpoint; now it also goes where the fields are honoured (OpenRouter by host or named dialect, a
   `Gateway`), with the fields on every probe body, and a refusal ends it as `*DataPolicyError`. Tokenize, token
   counting, embeddings and transcription still need `AccountZDR` (no `provider` object on those shapes; corrallm's
   `/upstream` path skips the lane's ZDR filter). *Behaviour change:* an OpenRouter client with `Client.DataPolicy`
   now probes instead of refusing.
6. **Confirmed by corrallm** (no change): the served member arrives before the first data event carrying
   `provider` (the stream pin check relies on it), and `/api/v1/generation` covers `/v1/messages` requests by
   `tkt_…` and `msg_…` ids (`api_type` "completions", no body provider).

