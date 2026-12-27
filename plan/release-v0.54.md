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

- `adapt` (nested module, `adapt/v0.1.0`, Carl 2026-12-19) is on `dev` (merged from `main`).
