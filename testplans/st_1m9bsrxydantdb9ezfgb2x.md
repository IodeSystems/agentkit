# Test plan: st_1m9bsrxydantdb9ezfgb2x

The tree at base is NOT gofmt-clean: `gofmt -l` lists 12 pre-existing files (agent/overflowpolicy.go, agent/overflowpolicy_test.go, agent/rescue.go, agent/rescue_test.go, agent/shaper_prefix_test.go, agent/shapercap_test.go, llm/profiles_attach.go, llm/profiles_attach_test.go, llm/replay_absence_test.go, speech/stt_test.go, speech/ws.go, speech/ws_test.go). This block fixes them with `gofmt -w .` (file.edit cannot be trusted for EOF whitespace) and proves `gofmt -l` then lists nothing.

```sh
set -e
echo "cwd: $(pwd)"
echo "== before =="
gofmt -l . | sed 's/^/unformatted: /' || true
gofmt -w .
echo "== after =="
left=$(gofmt -l .)
if [ -n "$left" ]; then
  echo "still unformatted:"
  echo "$left"
  exit 1
fi
echo "gofmt -l lists nothing: tree is clean"
```

The new guard test `TestTreeIsGofmtClean` (package `fmtcheck`) passes on the now-clean tree, and the declared check `go vet ./...` still passes. The test itself proves it can fail: it plants a misformatted file in a temp dir and asserts `gofmt -l` lists it.

```sh
set -e
go test ./fmtcheck/ -run TestTreeIsGofmtClean -v
go vet ./...
echo "guard test passes; vet clean"
```
