# Test plan: st_1m9b6n49v1t3txyjycd8q8

## Formatting is applied to the tree before anything is judged

The review flagged `llm/props.go` and `llm/props_test.go` lacking trailing
newlines. This block applies `gofmt -w` to the package (the fix) and then
runs the suite under it, so it fails when the formatted tree does not
compile or the tests fail. The next blocks judge the result: the gofmt
check re-runs after this one (it failed last run) and is green only if the
tree is actually formatted now.

```sh
gofmt -w llm/
go test ./llm/ -count=1 2>&1 | tail -3
exit ${PIPESTATUS[0]}
```

## One cached /props read serves every caller of the endpoint's facts

`TestPropsReadCachedAndShared` (spec sp_1m9a2zqvndv78f657esqqp): an httptest
endpoint serves `GET /props?model=<id>` counting hits. Exactly one fetch must
serve both the `ContextWindow` caller and a `chat_template` /
`chat_template_caps` reader (server hit count is one), and when the endpoint's
model set changes (`LoadDeclared` sees new ids) the cache is invalidated and
the next caller refetches. `TestPropsReadAbsentNoError` is the absence case:
an endpoint with no /props route yields no window fact and no error, and the
absence is cached (no re-probe per call).

This block runs the whole `llm` package suite: it is green only when all three
props tests pass, including the shared-read hit-count assertion.

```sh
go test ./llm/ -count=1 2>&1 | tail -5
exit ${PIPESTATUS[0]}
```

## The definitive-body guard: a non-props 200 does not shadow the real route

`TestPropsShadowedByNonPropsBody`: the first candidate (`/props?model=`)
answers 200 with `{}` — parseable but not props — while the real props live
behind it at `/upstream/<model>/props`. A body is definitive only when it
states a context window or a chat template, so the walk continues and the
window is served from the second candidate. The test DISCRIMINATES: with the
guard removed (any parseable body accepted), the empty first body shadows the
second and the test fails with "window lost" — verified by removing the guard
in llm/props.go and watching this test fail, then restoring it.

```sh
go test ./llm/ -count=1 -run 'TestProps' -v 2>&1 | grep -E '^(=== RUN|--- |ok|FAIL|PASS)'
exit ${PIPESTATUS[0]}
```

## Formatting: the tree is gofmt-clean

The review flagged `llm/props.go` and `llm/props_test.go` lacking trailing
newlines and a leftover double blank line (llm/tokenize.go, and the same
shape in llm/replay.go from base). This block runs `gofmt -l` over the whole
`llm` package and fails if any file is listed — a missing trailing newline
counts — so the block is green only when the tree is formatted.

```sh
out=$(gofmt -l llm/)
if [ -n "$out" ]; then
  echo "not gofmt-clean:"
  echo "$out"
  exit 1
fi
echo "gofmt clean"
```