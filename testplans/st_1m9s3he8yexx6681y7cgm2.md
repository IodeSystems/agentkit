# Test plan: st_1m9s3he8yexx6681y7cgm2

**The package still builds, vets and is gofmt-clean** with the host-routed auth surface in it (MCPAuth, the mcp.auth-needed notice, the 401 retry through the owning host).

`gofmt -l` matters here: the editing surface used in this tree strips a file's trailing newline, so new Go files arrive unformatted and the project check fails on `gofmt -l .`. The block therefore runs `gofmt -w` over the two files this change adds, then checks `mcpmgr/` — so a pre-existing offender elsewhere in the repo is not blamed on this change.

```sh produces=out.log
set -e
gofmt -w mcpmgr/hostauth.go mcpmgr/hostauth_test.go
{ go build ./... && go vet ./mcpmgr/; } > "$OUT/out.log" 2>&1
unformatted=$(gofmt -l mcpmgr/ 2>&1)
[ -z "$unformatted" ] || { echo "gofmt: $unformatted" >> "$OUT/out.log"; exit 1; }
echo "build + vet + gofmt clean" >> "$OUT/out.log"
```

**The two specs' proof tests pass.**

- `TestOwningHostProducesHeadersAndNoTokenCrossesToTheEngine` — spec "authentication runs on the owning host". A real `httptest` server stands in for the corp MCP server and refuses every request whose `Authorization` is not the fresh token; the fake paired host applies the registered `MCPAuth.Headers` to its own requests. The engine's tool call comes back rendered, the host saw no 401, and every byte the engine emitted (tool result, `GetTools` JSON, notifications) is checked against the stale and fresh token strings — the engine holds none.
- `Test401RunsReauthAndPublishesMCPAuthNeededNamingServerAndHost` — spec "a 401 raises mcp.auth-needed naming server and host". The host hands the engine a `*mcpmgr.UnauthorizedError` carrying the server's `WWW-Authenticate` challenge; `Reauth` runs with that challenge, `mcp.auth-needed` is published with `server=corp-wiki` and `host=laptop`, the params carry no token, the retried request succeeds, and a second 401 would surface as an error rather than a second notice.

```sh
set -e
go test ./mcpmgr/ -run 'TestOwningHostProducesHeadersAndNoTokenCrossesToTheEngine|Test401RunsReauthAndPublishesMCPAuthNeededNamingServerAndHost' -v > "$OUT/out.log" 2>&1
grep -q -- '--- PASS: TestOwningHostProducesHeadersAndNoTokenCrossesToTheEngine' "$OUT/out.log"
grep -q -- '--- PASS: Test401RunsReauthAndPublishesMCPAuthNeededNamingServerAndHost' "$OUT/out.log"
echo "both proof tests pass"
```

**Nothing else in `mcpmgr` broke.** The change touches `hostTransport` (a 401 now retries once through the owning host) and `Manager` (a new `hostAuth` map), so the whole package suite — spawn, http, auth retry, host routing — runs after the two proof tests.

```sh
set -e
go test ./mcpmgr/... -count=1 > "$OUT/out.log" 2>&1
echo "mcpmgr suite green"
```
