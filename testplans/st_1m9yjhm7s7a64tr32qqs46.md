# Test plan: st_1m9yjhm7s7a64tr32qqs46

```sh
set -eu
out="$OUT/probe.log"
: > "$out"
rc=0
for mv in github.com/iodesystems/agentkit@v0.51.0-rc.1 github.com/iodesystems/agentkit@v0.51.0 github.com/iodesystems/agentkit/trust/minisign@v0.51.0; do
  echo "### $mv" >> "$out"
  go mod download -json "$mv" >> "$out" 2>&1 || rc=1
done
cat "$out"
exit $rc
```

```sh
set -eu
gofmt -w fmtcheck/release_manifest_test.go
gofmt -l . | grep -v '^$' && { echo "unformatted files above"; exit 1; } || true
go test ./fmtcheck/
```

```sh
set -eu
out="$OUT/nested-install.log"
: > "$out"
# Does `go install .../trust/minisign/cmd/trust-sign@v0.51.0-rc.1` have a version to resolve to?
# trust/minisign is its own module, so that needs refs/tags/trust/minisign/v0.51.0-rc.1.
for mv in github.com/iodesystems/agentkit/trust/minisign@v0.51.0-rc.1 github.com/iodesystems/agentkit/trust/minisign@v0.51.0 github.com/iodesystems/agentkit@v0.51.0-rc.1; do
  echo "### go list -m $mv" >> "$out"
  go list -m "$mv" >> "$out" 2>&1 || true
done
cat "$out"
```

```sh
set -eu
out="$OUT/nested-commit-forms.log"
: > "$out"
# What commit-pinned form of the signer resolves at the RC commit 7802ca126a?
for mv in github.com/iodesystems/agentkit/trust/minisign@7802ca126a32877073f1add77b92163954370fb0 github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0; do
  echo "### go list -m $mv" >> "$out"
  go list -m "$mv" >> "$out" 2>&1 || true
done
# And what did the nested go.mod say at the RC commit (replace or not)?
echo "### go mod download -json nested@7802ca126a" >> "$out"
go mod download -json github.com/iodesystems/agentkit/trust/minisign@7802ca126a32877073f1add77b92163954370fb0 >> "$out" 2>&1 || true
cat "$out"
```

```sh
set -eu
out="$OUT/nested-install-real.log"
: > "$out"
mkdir -p "$OUT/bin"
# `go list -m` treats the whole path as a module path; `go install pkg@ver` does not.
# So measure the real command the manifest would hand the owner.
for spec in \
  "github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0" \
  "github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.0.0-20261216041028-7802ca126a32" \
  "github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0-rc.1" ; do
  echo "### GOBIN=$OUT/bin go install $spec" >> "$out"
  GOBIN="$OUT/bin" go install "$spec" >> "$out" 2>&1 || true
done
echo "### built:" >> "$out"
ls -l "$OUT/bin" >> "$out" 2>&1 || true
cat "$out"
```

```sh
set -eu
gofmt -w fmtcheck/release_manifest_test.go
unformatted=$(gofmt -l . || true)
[ -z "$unformatted" ] || { echo "unformatted:"; echo "$unformatted"; exit 1; }
go vet ./fmtcheck/
go test ./fmtcheck/ -run 'TestReleaseManifest' -v 2>&1 | tail -40
```

```sh
set -eu
# Every manifest must end in a newline (the finding the guard was sent back with).
for f in plan/release-v0.51-manifest-*.md; do
  if [ -n "$(tail -c1 "$f")" ]; then printf '\n' >> "$f"; echo "added newline to $f"; fi
done
gofmt -w fmtcheck/release_manifest_test.go
unformatted=$(gofmt -l . || true)
[ -z "$unformatted" ] || { echo "unformatted:"; echo "$unformatted"; exit 1; }
go vet ./fmtcheck/
go test ./fmtcheck/ -run 'TestReleaseManifest' 2>&1 | tail -30
```

```sh
set -eu
gofmt -w fmtcheck/release_manifest_test.go
unformatted=$(gofmt -l . || true)
[ -z "$unformatted" ] || { echo "unformatted:"; echo "$unformatted"; exit 1; }
go vet ./fmtcheck/
go test ./fmtcheck/ 2>&1 | tail -20
echo "--- manifest tails (last byte must be a newline) ---"
for f in plan/release-v0.51-manifest-*.md; do printf '%s: ' "$f"; [ -z "$(tail -c1 "$f")" ] && echo ok || echo MISSING; done
echo "--- the rc.1 install section ---"
sed -n '/## The owner.s signing commands/,/^Ask for the signature/p' plan/release-v0.51-manifest-v0.51.0-rc.1.md
```
