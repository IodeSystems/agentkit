# agentkit v0.52.0: release notes (DRAFT, 2026-12-15)

Started after v0.51.0 (7802ca1). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

1. **`llm.ErrNotOpenRouter` is renamed `llm.ErrNoGenerationAPI`, and `Client.Generation` also asks corrallm**
   (branch `corrallm-generation`). corrallm v0.4.0-13+ answers `GET /api/v1/generation?id=` on its root (the
   base URL less `/v1`), keyed by the reply body's id (`Route.GenerationID`) or the `X-Corrallm-Request-Id`
   ticket. The client asks it once any response carried `X-Corrallm-Request-Id` or `X-Corrallm-Served`, or when
   `Client.Corrallm` is set; an `openrouter.ai` host is always OpenRouter; anything else is refused before a byte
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
