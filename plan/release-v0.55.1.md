# agentkit v0.55.1: release notes (DRAFT, 2026-12-28)

A patch on v0.55.0.

## 0. Call-outs: what a consumer must act on

1. **A missing path's "Files with that name" hint is bounded in time: 150 ms** (files, `path.go` `sameName`; dun's
   finding on v0.55.0). The walk for same-named files stopped only after 50,000 files; with the root at `$HOME` on
   a loaded box that took 4.5-8.3 s on every read, edit, list, grep or write of a missing path (dun: p50 4.5 s,
   against 19 ms for a read that exists). It now also stops at `sameNameBudget` (150 ms), and the deadline rides
   the ctx, so a slow `git ls-files` is killed. *Behaviour change:* on a big or slow tree the refusal lists fewer
   same-named files, or none; the nearest-names listing of the directory is unchanged. *Do:* nothing. *Who:* every
   `files` host (dun, aw4).
