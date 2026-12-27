# agentkit v0.54.0: release notes (DRAFT, 2026-12-27)

Started after v0.53.0 (8050edc). Items are added as work lands on `dev`.

## 0. Call-outs: what a consumer must act on

1. **A host key made by `trust exec --init` works with `trust enroll --client-key`** (cmd/trust, reported by
   iodesystems/trust). `--init` writes a header line then the hex, and its message says to enroll with that key,
   but `clientKey` hex-decoded the whole file and refused it ("not a client key"). It now reads the last
   non-comment line (`trust.LastLine`), as `readHostKey` does; a bare-hex key reads as before. *Who:* anyone who
   worked around it by writing a bare-hex key (iodesystems/trust's `deploy/link-setup.sh`): the workaround keeps
   working and is no longer needed.
2. **`GenerationStats` types the counts** (additive). `TokensPrompt`, `TokensCompletion`, `NativeTokensPrompt`,
   `NativeTokensCompletion`, `NativeTokensReasoning`, `NativeTokensCached` (int64), `Latency`, `GenerationTime`,
   `TotalCost`, `Usage` (float64), and `ProviderResponse.Latency`; absent or null is 0 (read `Raw` where that
   matters). Latency and cost are floats so a fractional value decodes instead of failing the lookup. Checked live
   against corrallm v0.4.0-23. *Who:* dun, aw4 (any `Generation` caller that read these from `Raw`).

## Also in this release (no action)

- `openai-claude-api-shim` v0.8.0 (was v0.7.0): `EstimateTokens` prices images and PDFs by pixels and pages, not
  their base64 (the Claude half of `llm.PartTokens`). corrallm's `count_tokens` fallback uses it.
- Image estimates checked live on Glimmer (basalt, through corrallm), no change: `llm.ImageTokens` for an unknown
  model gave 361 / 1,369 / 4,070 against a measured 363 / 1,371 / 4,017 at 512², 1024², 2048x1536 (28 px
  patches, no downscale up to 2048). The planned Qwen formula is dropped (Qwen is no longer served).

- `adapt` (nested module, `adapt/v0.1.0`, Carl 2026-12-19) is on `dev` (merged from `main`).
