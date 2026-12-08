# Test plan: st_1m9ay7kyc9jwwe82d65jyj

Media limits come from the profile, never a hard-coded default.
`TestProfileMediaLimitsFromProfile` covers: a profile pinning `image_long_edge`
and byte caps → `MediaLimits` returns exactly those pins; a non-matching
endpoint/model → zero values; no profiles at all → zero values; a profile with
no media block → zero values (the host default then applies); and nearer-scoped
directory wins per field over a farther one, with the farther filling what the
nearer does not pin. Zero means "not pinned": `llm` substitutes no default of
its own, the host maps the struct onto its own policy (`files.MediaPolicy`).
The whole `llm` suite runs after, to show the addition breaks nothing.

```sh
cd "$(git rev-parse --show-toplevel)"
set -o pipefail
go test ./llm -run 'TestProfileMediaLimitsFromProfile' -count=1 -v 2>&1 | tail -5
go test ./llm -count=1 2>&1 | tail -1
```
