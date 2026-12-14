# Test plan: st_1m9s3gftvat28vfdppkkm8

The declared check is `go vet ./...`, which passes over a tree that is not gofmt-clean; the gofmt guarantee is carried by `fmtcheck.TestTreeIsGofmtClean`.

**Fix (one-time, by hand).** `mcpmgr/host.go` and `mcpmgr/host_test.go` were committed without a trailing newline, so `gofmt -l` listed both. The file-editing surface available in this session cannot emit a trailing newline (it strips one), so `gofmt -w` applies the fix. The block then asserts the module lists nothing, which is what makes it a fix rather than a cover: if gofmt cannot parse or fix a file, the listing is non-empty and the block fails.

```sh produces=fix.log inputs=mcpmgr/host.go,mcpmgr/host_test.go
set -uo pipefail
out="${OUT:-/tmp}/fix.log"
{
  echo "== before =="
  gofmt -l .
  gofmt -w mcpmgr/host.go mcpmgr/host_test.go
  echo "== after =="
  bad=$(gofmt -l .)
  if [ -n "$bad" ]; then echo "$bad"; else echo "<clean>"; fi
} > "$out" 2>&1
[ -z "$(gofmt -l .)" ]
```

The guard and the two tests the feature is judged by. `gofmt -l .` over the module must list nothing; the two host-routing tests must pass, each with its positive half (the host is asked, its tools come back) and its absence half (the local counting server sees no request).

```sh produces=gofmt.log inputs=mcpmgr/host.go,mcpmgr/host_test.go,mcpmgr/manager.go
set -uo pipefail
out="${OUT:-/tmp}/gofmt.log"
bad=$(gofmt -l .)
{
  echo "== gofmt -l . =="
  if [ -n "$bad" ]; then echo "$bad"; else echo "<clean>"; fi
  if [ -n "$bad" ]; then
    echo "== gofmt -d =="
    gofmt -d $bad
    echo "== last bytes of each =="
    for f in $bad; do echo "-- $f"; tail -c 16 "$f" | od -c; done
  fi
} > "$out" 2>&1
if [ -n "$bad" ]; then exit 1; fi
echo "== spec tests ==" >> "$out"
go test ./mcpmgr/ -count=1 -v -run 'TestHostRoutedServerIsReachedThroughThePairedHostAndNeverLocally|TestUnavailableHostFailsWithErrHostUnavailableAndDoesNotFallBackLocally' >> "$out" 2>&1
```
