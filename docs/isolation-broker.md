# The egress broker

A box never holds a credential for an upstream API. Code in the box sends
**plain HTTP** to its broker; the **host** checks the call against its route
table, attaches the credential (a token, or a trust permit minted for exactly
this call), makes the upstream **TLS** call itself with normal CA
verification, and streams the answer back with the credential masked out.
There is no MITM CA, and the box's own TLS is never intercepted: the broker
is a named service, not a proxy.

Code: `isolation/broker.go` (the mechanism), `isolation/brokerhost.go` (the
LocalHost's side). Design: `plan/isolation-v0.50-design.md` §21.

## In the box

```sh
curl "$ISOLATION_BROKER/gh/repos/iodesystems/agentkit"      # http://127.0.0.1:4480
curl http://broker.isolation:4480/gh/repos/iodesystems/agentkit   # bwrap's /etc/hosts
```

The first path segment is the route. The rest is the upstream path, after
the route's base. The query is passed through as sent.

## On the host

```go
b, err := isolation.NewBroker(isolation.BrokerConfig{
    Routes: []isolation.BrokerRoute{{
        Name:     "gh",
        Upstream: "https://api.github.com",        // https only; an optional /base
        Methods:  []string{"GET", "HEAD"},          // nil: GET, HEAD
        Paths:    []string{"/repos/iodesystems/"},  // "/" ends a prefix; else exact
        Headers:  []string{"Authorization"},        // what Authorize may set
        Authorize: func(ctx context.Context, r isolation.BrokerRequest) (http.Header, error) {
            return http.Header{"Authorization": {"Bearer " + token}}, nil
        },
    }},
})
h, err := isolation.NewLocalHost(isolation.LocalHostConfig{AgentPath: agent, Broker: b})
box, _, err := h.Acquire(ctx, isolation.Spec{Kind: isolation.KindBwrap, Broker: []string{"gh"}})
```

`Spec.Broker` names the routes a box may use. The routes themselves are only
ever the host's: a Spec cannot define one. If a name is not on the host, or
the host has no broker, the Spec is refused before anything starts
(`ErrDenied`).

### The hook, and trust

`BrokerRoute.Authorize` is the only place a credential comes from. It runs
at the host for every call, before the upstream is dialled, and sees a
`BrokerRequest`:

- `Box`, `Owner`, `Labels`: from the box's record;
- `Route`;
- `Aud`: `scheme://host:port`, normalized as `trust.NormalizeAud` does;
- `Method`;
- `Path`: the raw upstream path as it will be sent;
- `Query`.

If Authorize returns an error, the box gets a 403 with the error's text,
masked. If it returns a header the route does not list, the call is refused
(502) and nothing is sent.

A route with `Permit: true` needs a `Trust-Permit` header from Authorize on
every call, or the call is refused (fail closed). isolation does not import
trust. A glue package does that, and builds the authorizer from
`trust.Trust.Permit`:

```go
Authorize: func(ctx context.Context, r isolation.BrokerRequest) (http.Header, error) {
    p, err := t.Permit(ctx, trust.PermitAsk{Aud: r.Aud, Method: r.Method, Path: r.Path,
        TTL: time.Minute, Ctx: trust.Context{Box: r.Box, For: r.Owner}})
    if err != nil {
        return nil, err
    }
    return http.Header{isolation.BrokerPermitHeader: {p.Header}}, nil
}
```

Each call gets its own single-use permit for its own method and path, and
the service checks it with `trust.VerifyPermit` and the pinned key. A permit
does not cover the query. A static credential comes the same way, through
`trust.Trust.Secret`.

`isolation/broker_trust_test.go` runs this against an in-process
`trust.Authority`: a standing policy approves `/v1/`, and the service
verifies each permit. The box sees `***` where the service echoed the
permit back.

## The mechanism: why the box's own loopback

The box agent listens at `127.0.0.1:<port>` **inside the box's network
namespace** (`Scope.Expose`). Each connection is ferried over the box's own
agent link to the host agent, which hands it to that box's
`BrokerBinding`.

- **Identity comes from the transport.** A connection reaches the binding of
  the box whose link carried it. Nothing the box sends can name another box:
  not a Host header, an `X-Box` header or a forged address. The test
  `TestOnlyItsOwnBoxReachesABrokerAndTheHostHasNoListener` checks this.
- **It works in every network mode whose namespace is the box's own.** A
  namespace always has its loopback, and the egress chain's first line
  accepts `lo`. That covers none, egress and domain rules. No nft rule, host
  port or socket in the box's file system is added.
- **Network full is refused for bwrap and lima.** bwrap unshares the network
  only for none (pasta makes one for egress and domain rules); under full
  the box's loopback IS the host's (in lima, the guest's). A listener there
  would take a connection from any process on the machine and any other
  NetFull box, call the box's routes with its credential and record it as
  the box's; a second such box would fail with `EADDRINUSE` (security
  review 4). The pick leaves such a box out for a `Spec.Broker`: Resolve
  and Acquire say why (`ErrUnavailable`, "Spec.Broker: a bwrap box with
  network full shares its network namespace ..."). docker is never in the
  host's namespace (`--network none` or `bridge`), so every mode takes it.
- **No other box reaches it, and neither does the LAN.** The listener is on
  the box's own loopback, and there is no host-side listener at all.
  `TestOnlyItsOwnBoxReachesABrokerAndTheHostHasNoListener` checks, in none,
  egress and domain rules, that a box without the broker, a NetFull box and
  a dial from the host all fail, and that a second broker box starts.
  `TestADockerBoxReachesItsBrokerRouteAndNoOtherBoxOrTheHostDoes` checks the
  same for docker, and under full that another box on the bridge, which
  reaches a listener of the broker box's own there (the control), does not
  reach the broker at the box's bridge address.
- **Alternatives, and why not.**
  - A host loopback port that only one box's nft rules allow would need a
    rule per box, would not exist under NetFull, and would identify the box
    by its address.
  - A unix socket bound into the box would need a per-box host directory and
    a client that speaks unix sockets.

  Both mean more than the existing ferry does.

| Kind  | v0.51.0 |
|-------|---------|
| bwrap | none, egress, domain rules: supported, measured end to end (`broker_bwrap_test.go`). full: refused (`ErrUnavailable`): the host's namespace |
| docker-rootless | every mode, by the same path (the agent in the container's namespace); measured end to end in none, full and (with a NetHelper) egress (`broker_docker_test.go`: the box's route answers; a box without the broker, a full box at the broker box's bridge address, and the host reach no listener; only the box's calls are recorded as its). Only `$ISOLATION_BROKER` names it: no `/etc/hosts` entry |
| lima  | none, egress: supported by the same path (the guest's bwrap box, its agent over the lima link). The test is written (`broker_lima_test.go`, behind the real-instance switch `ISOLATION_LIMA_INSTANCE`/`_AGENT`/`_MOUNT`) but not yet run: no lima where it was written; the Mac run measures it. full: refused: the guest's namespace |
| host, landlock | refused (`ErrUnavailable`, from the pick): no namespace of their own, so the listener would be the host's loopback |
| `Command` (one-shot) | refused: no box agent |

## Broker-only boxes: `net.broker` and the profile item

A box whose broker routes are its **only** network claims the guarantee
`net.broker`. The box must have network none with at least one route, and
no network rule (allow or deny), host port, use of an endpoint or exposed
endpoint. Its kind must give it a network namespace of its own and claim
`net.policy` for it (docker: on `--network none`; a none box with a domain
rule is fenced on the bridge and has no `net.policy`). `net.broker` takes
`net.policy`'s provenance. Nothing else claims it: a declared `net.broker`
is dropped where these conditions fail. A `Policy` can require it like any
guarantee.

A box that claims `net.broker`, or whose profile denies `unbrokered`,
refuses `Box.Expose` and `Box.Dial` (and a workspace's) with `ErrDenied`:
neither goes through `Spec.Rules`, and either is a way out or in that is
not a route. A pathname unix socket mounted into the box (in a `Mount`, an
`Overlay` or the `Tree`) is reached through the file system, not the
network, so it is still a way out: mount none into a broker-only box.

Under a profile (revision v0.51 on), a layer opts a box in by denying the
network item `unbrokered`:

```go
spec.Profile = &isolation.ProfileSpec{Name: "balanced", Layers: []isolation.ProfileLayer{{
    Source: isolation.SourceUser,
    Layer:  isolation.Layer[isolation.ProfileSet]{Add: isolation.ProfileSet{Network: isolation.ProfileItems{Deny: []string{"unbrokered"}}}},
}}}
```

The box then defaults to network none and requires `net.broker`. Every
other way out is refused, naming its Spec field, and so is a Spec with no
`Broker` route. docs/isolation-profiles.md "The broker-only network" has
the details. No profile denies the item by default. Without the layer,
`Spec.Broker` is gated only by the host's route table, as before.

## What it checks

Each check refuses a request. None repairs it: a request that needs cleaning
is not the one the route allows.

| Check | Rule |
|---|---|
| Target | Origin form only. Absolute form, `*`, `CONNECT` and `Upgrade` are refused. The Host header is never read: the route picks the scheme, host and port. |
| Path | `trust.NormalizePath`'s rules (`TestBrokerPathRulesAreTrustsRules` holds the copy to them). No `.` or `..` segment, no `//`, no `%2f %2e %5c %25`, no `\`, `;`, `#` or control characters. The broker's own, beyond trust's: the path is UTF-8, every escape is well formed, and it DECODES to UTF-8 with no control character, so `%00`, `%0a`, `%0d`, `%7f`, `%ff` and overlong forms (`%c0%af`) are refused. The route name is the first segment, matched exactly. The rest must fall under one of the route's paths. The path is forwarded byte for byte, and other escapes stay as sent. |
| Request headers | Dropped:<br>• every name with `_` in it: CGI, WSGI, Rack, PHP and nginx's `underscores_in_headers` read `X_Forwarded_For` as `X-Forwarded-For` (both are `HTTP_X_FORWARDED_FOR`);<br>• credentials and routing: `Authorization`, `Cookie`, `Proxy-*`, `X-Forwarded-*`, `Forwarded`, `Via`, `X-Real-Ip`, `X-Client-Ip`, `True-Client-Ip`, `Host`, `X-Envoy-*`;<br>• hop by hop: the hop-by-hop set and whatever `Connection` lists;<br>• overrides: `X-Original-Url`, `X-Original-Uri`, `X-Original-Method`, `X-Rewrite-Url`, `X-Http-Method-Override`, `X-Http-Method`, `X-Method-Override`;<br>• `Trust-Permit`;<br>• `Accept-Encoding`, so the host asks for gzip, decodes it and masks the text;<br>• every header the route adds. |
| Response | `Set-Cookie` is dropped unless `KeepSetCookie`. Hop-by-hop headers are dropped. Every header value, every header NAME (matched case-insensitively: names arrive canonicalized) and the body are masked with the values Authorize returned (`secretmask`). A response in an encoding the mask cannot read (`br`, say) is refused. |
| Redirects | Never followed. A 3xx goes back to the box with `Location` as the upstream sent it. |
| Request body | `MaxRequestBody` (default 1 MiB). Over it: 413, whether the body is sized or chunked. |
| Response body | `MaxResponseBody` (default 64 MiB). A declared size over it: 502. Over it while streaming: the response is cut, and the box sees a short body, never a complete-looking one. |
| Timeouts | `Timeout` for the whole call (5m), `FirstByteTimeout` for the headers (1m), `StallTimeout` for each body read (1m). A call over its timeout or first-byte limit gets 504. A stall cuts the response. |
| Per box | `MaxConcurrent` calls in flight (default 8). `Rate`/`Burst` is a token bucket (10/s, 20). Over either: 429, with `Retry-After` for the rate. |
| Record | Every call is an Event `net.broker` with `Broker`: route, method, path (no query), status, bytes in and out, duration and error. A refused call is recorded too. Events go into the box's record and to `OnEvent`, masked, and never carry a header value. |

## What it does not do

- **It is not a guard against the box's intent.** Masking catches a
  credential echoed back by accident: in a body, a header or an error. The
  box can still use the route for anything the route allows. A route's paths
  and methods, and the permit's approval, are the controls.
- **A permit does not cover the query or the body.** Only the method and
  path do (wire §8).
- **The path is matched as bytes,** so case is significant. If an upstream
  routes paths case-insensitively, give its route exact paths, not prefixes.
  The same holds for Unicode: an escape that decodes to valid UTF-8 passes
  (`%ef%bc%8e`, a full-width dot), so an upstream that normalizes Unicode
  (NFKC) before it routes could read `．．` as `..`. Give such an upstream
  exact paths too.
- **There is no WebSocket, `CONNECT` or HTTP/2 to the broker.** Upstream
  calls use HTTP/2 when the upstream offers it.

## Across a handover

A keep-boxes handover (§17) keeps a box's broker with no re-acquire. The box
agent never notices the handover and goes on listening. Its connections
arrive as `net.accept` naming the exposure's id. `BoxHandover.Broker` carries
that id, and `ExposeNext` carries the link's last exposure number, so a later
`Expose` never reuses an id the agent still holds.

- **In the successor,** a binding of its own is made from the carried record
  (the box's id, owner, labels and routes) on the successor's
  `LocalHostConfig.Broker`. It is registered under the same id. The identity
  is still the link's.
- **After a thaw** (a failed exec), the predecessor's binding is registered
  on the new link.
- **When the successor has no broker,** or no longer has the box's routes,
  it records `box.broker-lost` and the box runs on without one.

## Follow-ups (not in v0.51.0)

- **A measured lima run.** `broker_lima_test.go` is written; it runs on a
  Mac with a real instance (docker is measured: `broker_docker_test.go`).
- **Per-route rate limits.**
- **Routes from the HostPolicy** (and so from the host owner's file) as well
  as from `LocalHostConfig.Broker`.
