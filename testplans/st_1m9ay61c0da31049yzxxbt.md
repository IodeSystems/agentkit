# Test plan: st_1m9ay61c0da31049yzxxbt

The profile loader (format, directory load in caller order, skip-and-report-once) is gofmt-clean, vets clean, and the spec's proof test `TestProfilesMalformedFileSkippedNotFatal` passes: a malformed file is reported once by name with a reason, the remaining profiles still load, an only-malformed directory yields an empty set, and an unreadable entry (dangling symlink) plus an unreadable directory are reported the same way and are never fatal. `TestProfilesLoadOrderAndValidation` and `TestProfileGlobMatch` cover load order, per-file validation errors and the glob compiler.

```sh
cd "$(git rev-parse --show-toplevel 2>/dev/null || echo .)"
leftover=$(gofmt -l llm/)
test -z "$leftover" || { echo "unformatted:"; echo "$leftover"; exit 1; }
go vet ./llm/
go test ./llm/ -run 'TestProfiles|TestProfileGlob' -count=1 -v
```
