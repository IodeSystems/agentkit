# agentkit v0.51.0: release notes (DRAFT, 2026-12-15)

**v0.50.0 was never tagged; its content ships here.** Carl, 2026-12-15: everything planned for v0.50, plus the
work merged from `dev` after it, ships as v0.51.0. There is no v0.50.0 tag and no `v0.50.0-rc.N`; a consumer that
was waiting for v0.50.0 takes v0.51.0. The ledger keeps its name (`plan/v0.50-findings.md`), and profile revision
`v0.50` is a real, frozen revision that v0.51.0 still serves.

Drafted from `main` at cf8e3e4. The v0.50 part was drafted from `isolation` at b019b18 (274 commits, 93 merges past
`main`'s merge base 3b9c484; 445 files, +152k lines by `git diff --stat main...isolation`); the `dev` part is
`5f904ec..cf8e3e4` (33 commits, 117 files, +12.4k lines). For the consumers: dun, aw4, corrallm, iodesystems/trust.
Whatever you pin, read section 0 first, then section 3 for your packages and section 7 for your checklist.

The last tag is v0.49.0. Five `llm` commits after it are in this release too: endpoint profiles applied as
`SourceProfile` capability pins, profile error phrases that extend the input-too-large classifier, the capability
precedence ladder written down and tested pairwise, and the module-wide gofmt guard (`fmtcheck`).

## 0. Call-outs: what a consumer must act on

Items 1 to 19 are the changes since the v0.50 draft (the `dev` merges) that a consumer must act on or should know
will change its numbers; items 20 to 25 are the v0.50-era breaks a consumer coming from v0.49.0 hits in packages it
already uses. Everything else is in section 3.

1. **Go 1.27.5 is required** (root and `trust/minisign` go.mod). `trust/minisign` requires
   `golang.org/x/crypto v0.62.0` (was v0.61.0). *Who:* everyone; bump your toolchain and CI images.
2. **`trust.Dial`'s pin check is relaxed** (45f5d7b): it refuses only when trust holds NONE of the pinned keys (it
   refused when any one was missing), so a host mid-rotation still reaches the claim that delivers its new list.
   The real check stays the verifier's per object (`ErrNotPinned`/`ErrOutOfScope`). *Who:* dun, aw4, any `Dial`
   caller that read a Dial failure as "a pin is stale": it no longer fails for that.
3. **Typed approval denials, and `trustisolation.Resubmitting` is gone** (2560c3d). `*isolation.ApprovalDeniedError
   {Op, Box, Request, Resubmit, Reason, Err}` is a wire type; `trustisolation.GrantDeniedError` embeds it and
   unwraps to it. `Resubmitting`/`ResubmitOf` moved to `isolation` (`isolation.Resubmitting(ctx, Request)`).
   *Do:* replace `trustisolation.Resubmitting` with `isolation.Resubmitting`; match denials with `errors.As` into an
   `*isolation.ApprovalDeniedError` (it now arrives typed over `RemoteHost`/`ServeHost` and through a fleet).
4. **A resubmission is accepted only for a recorded refine denial** (2560c3d). trustisolation honours a
   `ResubmitOf` only for a denial with `Resubmit` that it recorded for the SAME box and caller (the last 1024, in
   this process); otherwise the update is denied before trust is asked. *Behaviour change:* an in-process
   resubmit naming another box's or another caller's denial, or a denial from before a restart, is refused.
   *Who:* dun, aw4 (any refine-and-retry loop).
5. **`trust exec` as root reads `/etc/trust/exec-link.json`, not `/etc/trust/exec.json`** (4750956), so it can run
   beside iodesystems/trust's exec during hz's cut-over. The used record stays `/var/lib/trust/used`, shared, same
   format. `--config` / `TRUST_EXEC_CONFIG` are for unprivileged use only. *Do:* on every target running
   agentkit's exec, move (or copy) the config to `exec-link.json`, with `url` = the link, `trust_link`, a link
   `host_key` of its own path, and the `allow` block copied over. *Who:* iodesystems/trust, hz.
6. **exec-link.json `allow`** (4750956): `run_as`, `secrets`, `max_grant_life`, iodesystems/trust's block and
   meaning, checked after the signature and the pin's scope. A bad duration, a bad name or a name listed twice now
   fails the config at load. *Who:* iodesystems/trust (copy its hosts' blocks over).
7. **`OnRoute` vs `OnUsage`** (860f2d9). `Usage.Route` rides `OnUsage` on success only; the new
   `Client.OnRoute(Route, error)` fires once per response received, failures included (each 429/5xx/402 the retry
   loop consumed, a refusal, a failed stream, a pin mismatch). *Do:* record routes from `OnRoute`; keep spend
   totals on `OnUsage` (unchanged). Do not sum anything from `OnRoute`. *Who:* corrallm, dun, aw4.
8. **`*llm.DataPolicyError` on a data-policy 404, even with no policy set** (860f2d9). OpenRouter's 404 "No
   endpoints found matching your data policy" is `*DataPolicyError` (`Asked` = "" when the account's own settings
   refused): not retried, not resent, not learned. It used to be an ordinary 404. *Do:* match it with `errors.As`;
   it is final for that request. *Who:* anyone on OpenRouter.
9. **`ChatOpts.DataPolicy` / `Client.DataPolicy` fail closed off OpenRouter** (860f2d9): every other dialect
   refuses with `ErrDataPolicyUnsupported` before sending unless `Client.AccountZDR`; a proxy in front of
   OpenRouter is refused until named with `SetReasoningDialect(DialectOpenRouter)`. ZDR refuses `Batch` and
   `file_id` parts. Unset is byte-identical. A pinned route (`Provider.Only`, or `Order` with no fallbacks) whose
   reply names another provider is `*RouteMismatchError`. *Who:* only hosts that set a policy or pin a provider.
10. **Image token counts changed, so fold timing changes** (d8126a1). The default estimator priced every image at a
    flat 1,600; `llm.PartTokens` prices by pixel size and provider. A large image counts more (1568x1568: 3,136;
    by URL: 14,364), so folds and LOD come SOONER on large-image contexts; a small one counts its size (200x200:
    64), so they come LATER on thumbnails. `agent.ImageTokenEstimate` is removed. *Do:* set `Estimate:
    agent.MediaEstimator{Text, Dialect, Model}` naming your endpoint for that provider's number (Claude's standard
    tier caps at 1,568, about the old number). *Who:* dun, aw4 (image-heavy sessions; aw4's modelgate).
11. **The agent trims a cut reply when `Trailing == len(reply)`** (c005621). A repetition cut whose
    `RepetitionInfo.Trailing` equals the whole reply now persists nothing (it was kept whole: the check was
    `Trailing < len`). A language drift can start at the first byte. *Who:* a host that installs a detector
    emitting such a Trailing, or that counts persisted assistant entries per cut.
12. **`box.drop` needs members upgraded with the Manager** (9653321). A client drop at a `ServeHost` serving a
    fleet Manager now reaches the member as a drop (jobs killed unless `Spec.Reattach`, the box kept for its orphan
    timer), via the new `box.drop` op. A member older than `box.drop` answers it `ErrNotImplemented` and its handle
    stays open until the Manager's link ends. The same holds for the forwarded `host.profile`, `host.move`,
    `host.syscalls` and `member.authorize`: an older member does not serve them. *Do:* upgrade members and the
    Manager together. A Box wrapper you serve should forward `Drop` (`isolation.Dropper`), or a drop through it is
    a close.
13. **Fleet forwarding: loosenings now reach the fleet's Authorizer** (37e97d4, ba33e44). `UpdateProfile`,
    `MoveWorkspace` (same member only; a `Spec.Target` elsewhere is `ErrNotImplemented`) and `UpdateSyscalls` on a
    fleet box are forwarded to its member, and every loosening (`box.profile`, `box.raise-limits`,
    `box.secrets-loosen`, `box.syscalls-loosen`, `box.move-loosen`) is relayed back through `member.authorize` to
    `Config.Authorizer` as the caller the Manager recorded, Sideways. With no fleet Authorizer only the fleet's
    owner loosens. *Before,* these answered `ErrNotImplemented` (profile, move, syscalls) or a member's
    `ManagerDecides` allowed the loosening unasked (`sessionHost.UpdateSyscalls`). *Who:* aw4, dun on a fleet.
14. **`trust.RotationStore` is a new interface an embedder implements** (45f5d7b, 77490ce), behind `Hooks.Rotation`
    (nil: `NewMemRotation`, which forgets the guard's memory and the history at a restart):
    `KeyList(ctx)`, `KeyLists(ctx, after, limit)`, `PutKeyList(ctx, s, version, keep)` (one compare-and-swap,
    `ErrRollback` when not above the stored version, then prune to `keep`), `UpdateHost`, `Hosts`, `Signing`,
    `PutSigning`. Between the two dev merges `KeyLists` was added and `PutKeyList` gained `keep`.
    *Do:* iodesystems/trust stores it where it stores requests.
15. **Wire changes iodesystems/trust must adopt** (77490ce): `trust.keylist` params gain `after` (the version the
    host holds, 0 its bootstrap) and the answer is `{lists, more}` (was `{list}`); `run.claim`'s `key_list` becomes
    `key_lists: {lists, more}` (at most 64, oldest first); `trust.keylist.publish` takes only version current+1
    (`ErrInvalid` otherwise). New owner calls: `trust.keylist.draft`, `trust.keylist.publish`,
    `trust.keylist.status` (errors `rollback`, `rotation`, 409). Claims, reports and `trust.keylist` carry a
    `PinReport`; an embedder serving its own claim calls `Authority.ReportPins`.
16. **The rotation guard can refuse a publish or a start** (`ErrRotation`, naming the hosts): a list that drops or
    narrows a key while a recent host does not already pin the replacement, an add-and-drop in one list, and a
    `NewAuthority` whose signing keys changed since the last start while recent hosts do not pin the new ones. A
    recent host that claims with no `PinReport` (an exec from before key lists, a vouched claim) blocks every
    narrowing. *Do:* rotate in two phases (add, wait for `trust keys status`, then drop);
    `Hooks.RotationOverride` / `--override` is the audited break-glass.
17. **A bare profile name now resolves to revision v0.51** (b832a2f). The decisions are v0.50's, but a box acquired
    as `balanced` records `v0.51` and v0.51's hash (`a6751b977114b712`, etc.). v0.50's hashes are unchanged and
    still served when named. A v0.50 layer naming `unbrokered` is refused, naming v0.51. *Do:* a consumer that
    compares recorded profile stamps or hashes updates its expected values, or names `v0.50` explicitly.
18. **Handover over-slots count against new acquires** (fa10dfc). A box adopted in a keep-boxes handover keeps its
    admission slot (the fd is dup'd across the exec); one carried with none while the budget is full is adopted on
    an over slot (`<Dir>/over-<i>`, `box.admission-over`), and new acquires wait until used + over < N. A move after
    a handover now works (the push record rides `BoxHandover.Pristine`, at most 2^17 entries; past the cap the move
    refuses). *Who:* aw4, dun with keep-boxes.
19. **trustisolation can refresh its own ring** (77490ce). `Options.Keys` (a `*trust.KeyRing`, one of it and
    `Options.Pins`) with a `KeySource` (default: the `Trust` given to `New`, if it is one) refreshes at `New` and on a
    `*trust.NotPinnedError` (new; carries the key id, `errors.Is ErrNotPinned`), rate-limited by
    `KeyRefreshEvery` (1m per key id, 10s overall), never on `ErrOutOfScope`. *Do:* move from `Options.Pins` to
    `Options.Keys` to follow rotations without a hand re-pin.

### Since v0.49.0: what a consumer on the last tag hits first

dun and aw4 jump from v0.49.0, so these v0.50-era changes to packages that v0.49.0 already had (`mcpmgr`,
`mcpauth`) are call-outs too (`git log v0.49.0..cf8e3e4`; `llm`, `agent`, `files`, `taskgraph` changed only as
above or additively). isolation, securelink and trust are new since v0.49.0: section 3.

20. **`mcpauth.FetchResourceMetadata` with resource `""` is refused** (64e7fef, M9). *Do:* pass the MCP server's URL,
    or `mcpauth.AnyResource()` if the caller checks the resource itself. The document's resource must be
    non-empty and cover the server.
21. **mcpauth refuses plain http, even to loopback, unless `mcpauth.AllowLoopback()` is passed** (64e7fef), for
    tests and local IdPs. It applies to `FetchResourceMetadata`, `FetchAuthServerMetadata` and `CheckURL`. Private
    ranges (a LAN IdP) need `mcpauth.AllowPrivate()` (https only); link-local and metadata addresses are always
    refused, the check runs at dial time, redirects are not followed, and endpoints in the metadata must be https.
22. **mcpmgr's HTTP error text prints only the server's origin** (`scheme://host[:port]`), never the URL's path,
    query or userinfo (64e7fef, M8); the relay's errors name no URL at all. *Do:* callers matching the text match
    `*mcpmgr.HTTPStatusError` instead (`Status`, `URL` whole, `SessionEnded` for a 404 to a session, `Body`; a2f752f).
    A 401 stays `*UnauthorizedError` and unwraps to an `HTTPStatusError` of the same status.
23. **mcpmgr's HTTP client refuses redirects** (64e7fef, H6): a 3xx is an `*HTTPStatusError` naming the status.
    *Do:* configure the final URL.
24. **mcpmgr refuses to send credentials over plain http to a non-loopback host** (64e7fef): an Authorization
    header (static or from the hook), URL userinfo, or any `MCPConfig.Headers` entry. *Do:* use https.
25. **Every MCP read is under a frame cap, 256 MiB by default** (a377d0b): `*FrameTooLargeError` /
    `ErrFrameTooLarge`; stdio closes the connection, HTTP fails that request. *Do:* raise `MCPConfig.MaxFrameBytes`
    (or `Manager.SetMaxFrameBytes`) for a server that returns more.

From the pre-release security review (Review 5 in plan/v0.50-findings.md):

26. **A docker `none` box with any domain rule (allow or deny) no longer claims `net.policy`** (50e40db): it runs
    fenced on the bridge, not under `--network none`. *Do:* a policy requiring `net.policy` there picks bwrap or
    drops the rule.
27. **`Dial` and `Expose` are refused on a box that claims `net.broker` or denies `unbrokered`** (50e40db), with
    or without a profile. *Do:* a preview that dials into such a box must route through the broker instead.
28. **Every `Spec.Rules` entry, deny included, is refused under `unbrokered` denied** (50e40db).
29. **A key list must keep, for each kind trust signs today, a key trust holds, and one keys key without
    `not_after`** (a0ebcc7). `Override` cannot pass the first. *Do:* start trust holding the new key before
    publishing a list that drops the old one. The local Agent tier refuses key lists (`ErrForbidden`).
30. **`trust exec` locks the key list's directory** (a0ebcc7): it refuses the claim if the directory fails the
    ownership checks, and never writes over a newer stored list (`ErrRollback`).
31. **A ring `Client` checks permits, and hand-placed pins expire at `not_after`** (a0ebcc7).
32. **ZDR is recognized only on the real OpenRouter host** (3925e0a): `openrouter.ai`, or `*.openrouter.ai`, or
    `SetReasoningDialect(DialectOpenRouter)`. A proxy URL containing "openrouter" is now refused under a policy.
33. **A sideways fleet move is placed, and asked about, as the old box's owner** (5911c7c, bfa7a15). A sideways
    mover may not add a manager secret ref the old box did not carry.
34. **Once a key list is published, trust signs only with keys that list pins** (5fd111a). An ask no pinned key
    covers fails with `ErrNoKey` at Draft or approval, instead of producing a grant hosts refuse. Permits and
    profile grants need a server-held key the list pins. *Do:* match `ErrNoKey`, not the old message text.

## 1. What v0.51 is

Everything below in this section was planned as v0.50.0; section 2 is what came in from `dev`.

**isolation** (new). It runs code in a box and tells you, per guarantee, what holds and why. A caller states a
`Spec` (a tree, mounts, network, secrets, limits, a profile). `Resolve` turns the Spec and the host owner's
`HostPolicy` into a `Resolution`: the kind picked, every guarantee with its provenance (declared, probed,
attested) and basis, and the reasons any were narrowed. `Acquire` starts the box and `Release` ends it with a
`CleanupReport`. Nothing is promised that was not measured or declared. `docs/isolation-security.md` lists what a
box does not promise.

- **Kinds.** `bwrap` (user/pid/mount namespaces in a pasta netns with an nft egress table, cgroups, landlock),
  `docker-rootless` (a container of a pinned image, through the CLI; a root socket is refused), `lima` (a bwrap box
  in an adopted lima/vz VM on macOS), `landlock`, and `host` (no isolation, only when the owner names it).
  `seatbelt` is a stub. The package and its client side build and test on macOS.
- **Long-lived boxes.** A box agent (`cmd/box-agent`) serves the box's `Scope` (exec with pty, jobs, fs, tree
  push/changes, watch, MCP, endpoints) over a link. `ServeHost`/`RemoteHost` put a Host on the other end of a link.
  The link uses tree.gzip and a stream window.
- **Network.** none, egress (the internet, minus private, special and host addresses), full. Domain rules come from
  a filtering resolver per box. Named endpoints, HostPorts, and box-to-box uses.
- **Workspaces** at Acquire and on a running box. **Moves:** `MoveWorkspace` carries a workspace into a new box
  with a different Spec. Every loosening is asked, the tree is verified by digest on both sides, and only then is
  the old box released.
- **Resources** (lease providers, manifests, runtime acquire, TTL). Postgres is an example catalog:
  `examples/resources/postgres/`.
- **Secrets** by reference, resolved at the host (or a fleet manager), masked on the way back (`secretmask`, one
  masker per box). Masking is an accident guard, not a wall.
- **Storage and limits.** A per-use storage Medium (disk by default, memory opt-in and always sized). Disk and cache
  budgets with a disk floor. Limits by direction: a raise is its own op, and `HostPolicy.MaxLimits` is the ceiling.
  GPUs (`Spec.GPUs`, `GPUExclusive`), with no per-box GPU caps.
- **Profiles.** `open`, `loose`, `balanced`, `secure` and `paranoid` grade every dimension of a box (kinds,
  network, filesystem, caches, limits, GPUs, secrets, syscalls). Revisions `v0.50` and `v0.51` (section 2), each
  with frozen hashes, and layers come from host, grant, user, project, spec and exec. `ExplainProfile` shows what a
  Spec would get, and `UpdateProfile` changes a live box with direction labels. A Spec with no `Profile` behaves as
  before.
- **Seccomp.** `Spec.Syscalls` takes the same five presets plus layers, in observe or enforce mode. There are
  `Explain`/`Propose` calls and live `UpdateSyscalls`, and timed approvals (`Decision.Until`) take back every
  loosening they made. The box agent installs every filter through its trampoline, and `proc.syscalls` is claimed
  only after the box's canary.
- **Fleet** (`isolation/fleet`). `fleet.Manager` is itself a Host. Members dial out to it and have slots. It covers
  placement (GPU- and disk-aware), reuse and the after-policy, taints, a Ceiling, Detach/Reattach, keep-boxes
  handovers, and manager-driven member upgrades (unsigned for dev, signed for prod, with rollback).
- **Egress broker** (`Spec.Broker`). The box sends plain HTTP to `$ISOLATION_BROKER/<route>/...` on its own
  loopback. The host checks the route table, asks the route's Authorize hook (a trust permit fits it), makes the
  upstream TLS call and masks the credential out of the answer. There is no MITM CA and no listener on the host.
- **Admission.** `isolation.Slots` is a machine-wide flock slot budget, used through `LocalHostConfig.Admission`
  and `CommandOptions.Admission`.
- **boxrun** (`cmd/boxrun`). Runs a heavy command (`go test ./...`) in a bwrap box under that budget, with cpu.max,
  GOMAXPROCS and `-p` set to match. See `docs/boxrun.md`.

**securelink** (new on this branch). Noise_IK_25519_AESGCM_SHA256 on the stdlib, wire-compatible with dun's tunnel
(`testdata/dun-vectors.json`). It has a resumable Session whose resumed transports must prove themselves within
30 s, an `Identity` interface (a vault or HSM may hold the key), `Fingerprint`, refusal of an all-zero DH result,
and a stdlib WebSocket Conn.

**trust** (new). Consent as a library. One `Trust` interface (Secret, Permit, Lift, Grant, Sign) comes in three
tiers:

- `NewAuthority(Hooks)`, embedded; iodesystems/trust is the first embedder;
- the local agent: a vault unlocked by passphrase plus TOTP, served on a unix socket gated by SO_PEERCRED;
- `Dial`, over securelink.

Its parts:

- **Scoped keys.** There are no fixed key roles. trust holds a list of signing keys, each with a scope, and every
  verifier checks a signature against its own pin's scope. External keys (a FROST split on the person's device) go
  through `Draft`/`ApproveSigned`.
- **What it signs.** Run grants, executed on the target by `trust exec`, which claims online and keeps a root-owned
  used record. Permits for the broker. Profile grants, which `isolation/trustisolation` wires to isolation together
  with trust:// secrets and opt-in host lifts. Proposals: a run whose action is the consumer's own code
  (`ClaimProposal`/`ReportProposal`, `CanonicalJSON` per RFC 8785). Product signing (`Sign`, minisign; see the
  nested module). Key lists (section 2).
- **Taking it back.** `Revoke` is the owner's and `Withdraw` the requester's. Both are enforced at the claim.

`docs/trust.md` is the reference, and design §21 covers the isolation glue.

**mcpmgr.** A frame cap on every MCP read (256 MiB by default). Redirects are refused, credentials are never sent to
a non-loopback `http://` URL, and errors name a server by its origin only. Typed `HTTPStatusError`. MCP reached and
authenticated on the host that owns it (design §13). mcpauth discovery is hardened (see section 3).

## 2. What came in from `dev` (5f904ec..cf8e3e4)

### trust: key rotation by a signed key list (45f5d7b, 77490ce; docs/trust.md "Rotating keys")

- **The list.** A `KeyList` (`{v, kind "keys", version, keys: [{pub, scope, not_after?}], issued_at, key}`,
  canonical, strict) signed under the new `DomainKeys` by a key whose CURRENT pin allows the new scope kind `keys`.
  `keys` is never covered by `*`, is in no default scope and is no `DomainSigner` default: it belongs on an external
  device key. A list must keep at least one key that may sign `keys`.
- **The verifier.** `KeyRing` holds the bootstrap pins (exec-link.json `keys`, or the legacy `trust_pub`) and the
  newest list it accepted (`Pins.Accept`: signer pinned for `keys`, strict parse, version above the held one, else
  `ErrRollback`). The list REPLACES the bootstrap pins; a key past its `not_after` is dropped at use (`Pins.At`).
- **The chain.** trust publishes one version at a time and keeps the newest `Hooks.KeyListHistory` (default 256).
  `trust.keylist` and every run claim (`RunClaim.KeyLists`) answer `KeyChain{lists, more}`, the lists after the
  host's version, oldest first, at most `MaxKeyListChain` (64). `KeyRing.AcceptChain` / `RefreshRing(ctx,
  KeySource, ring, now)` walk it, each list checked by the pins the one before gave; a pruning gap may be bridged
  by a later list the host still pins, else `ErrKeyListGap` says to re-pin by hand. `Client.RefreshKeys`;
  `TrustKeys.Ring` reports the ring's pins with every claim, report and `trust.keylist`.
- **exec** accepts the chain BEFORE it verifies the claim's grant (a grant by a key the chain adds runs in the same
  claim) and stores it atomically at `key_list` (default `/etc/trust/keylist.json`, beside the host key) under the
  used record's directory checks; a list it cannot keep is not honoured.
- **Publishing (owner).** `Authority.KeyListDraft`, `SignKeyList` (server-held keys key; `ErrExternal` otherwise),
  `PublishKeyList(ctx, canon, sig, Override)`, audited `keylist.published`. CLI: `trust keys draft|publish|status`
  (owner) and `trust keys show` (a host); `trust pubkey --kind keys`.
- **The two-phase guard** (the 2026-12-14 hz lockout). Claims report the host's pins (`PinReport{Version, Hash,
  Keys}`), recorded per host in `Hooks.Rotation`; a host is recent within `Hooks.RotationWindow` (30 days). A list
  that drops or narrows a key, and a start whose signing keys changed, are refused (`ErrRotation`) while a recent
  host does not pin the replacement. The signer rule relaxes for a host that can follow the chain after this
  publish's prune; the replacement rule does not. Overrides are audited (`rotation.override`).
- **trustisolation** takes `Options.Keys` and refreshes its ring itself (section 0, item 19; `OnKeyRefresh`).

### trust exec: `allow` and `/etc/trust/exec-link.json` (4750956; docs/trust.md "`allow`", "The config path")

iodesystems/trust's exec.json `allow` block (`run_as`, `secrets`, `max_grant_life`) is ported as is, checked after
the signature and the pin's scope; an empty list allows any. Refusals are trust's (state `error`, exit 2,
`refused: exec-link.json allow.<field>`), before the used record or the script. As root, the config is
`/etc/trust/exec-link.json` only, so agentkit's exec runs beside trust's own during hz's cut-over (trust's exec keeps
exec.json, whose `url` is its HTTP base). Moving back is one constant (`defaultExecConfig`; plan/icebox.md).

### isolation/fleet: forwarding, client drop, handovers

- **Forwarding** (37e97d4, ba33e44). `Manager.UpdateProfile`, `Manager.MoveWorkspace` and `Manager.UpdateSyscalls`
  (a served Manager answers `host.profile`, `host.move`, `host.syscalls`) forward to the member that holds the box,
  as the caller, after `box.sideways` at the fleet for a caller sideways to the box. The member's host judges them
  (direction, fixed dimensions, the profile's refusals; typed errors cross both links). Loosenings are relayed to
  the Manager by `member.authorize`, which decides them with `Config.Authorizer` only while a call on that box is
  in flight. A move stays on its member (the new box takes the old one's slot in both counts). `host.move` carries
  a forwarding link's resolved secrets, as `host.acquire` does.
- **Client drop** (9653321). `isolation.Dropper{Drop() error}` (drop.go), optional on a Box, and `DropBox` (Drop,
  else Close), which `ServeHost`'s teardown now calls. A RemoteHost box's Drop sends `box.drop` (not gated, as
  `box.close` is not); `fleetBox` and the member root box forward it. A clean Close is still a close.
- **Handovers** (fa10dfc; findings N7, N10, N11). The admission slot rides `BoxHandover.Slot` (the fd dup'd, so the
  flock has no gap), with over slots counted; the push record is hashes only and rides `BoxHandover.Pristine`;
  approval-end and grant-layer expiry timers live in the box's set (boxtimers.go) and the release stops them.

### isolation: typed approval denials, the resubmission binding (2560c3d)

`*isolation.ApprovalDeniedError{Op, Box, Request, Resubmit, Reason, Err}` is a wire type (approvaldenied.go,
wireerr.go), decoded from host peers only (a box agent's frame naming it is `ErrDenied` and its text). The fleet
relay carries it too (`relayResp{Decision, Denied}`), and the fleet's `authorizeDecision` wraps a Deny's
`Decision.Err` with `%w`, so a forwarded `UpdateSyscalls`, `UpdateProfile` or `MoveWorkspace` caller can
`errors.As` it in process and over a link. `isolation.Resubmitting(ctx, Request)` is sent as `hostParams.ResubmitOf`
and set on the served ctx by `ServeHost`; trustisolation binds it to the box and caller (section 0, item 4).

### isolation: the broker on docker, and profile revision v0.51 (2560c3d, b832a2f)

- **Docker measured.** `broker_docker_test.go`: a docker box with `Spec.Broker` reaches its route in none, full and
  (with the nft helper) egress; a box without it, a full box at the broker box's bridge address and the host reach
  no listener. `broker_lima_test.go` is written behind the real-instance switch and waits for the Mac run.
- **Revision v0.51** keeps v0.50's tables and adds one network item, `unbrokered`: any way in or out of the box that
  is not one of its broker routes (Network egress or full, HostPorts, any Rules entry, allow or deny, Uses, Expose). Every profile
  allows it. A layer's `add.network.deny: [unbrokered]` makes the box broker-only: it defaults to network none,
  each of those fields is refused, a Spec with no Broker route is refused, and `net.broker` is required.
- **`net.broker`** is claimed per box as the last step of `forBox`: a route, network none, no other way out, a
  namespace of the box's own, and `net.policy` claimed; it takes `net.policy`'s provenance. Nothing else claims it:
  a declared `net.broker` is dropped where those fail. A docker none box with a domain rule (fenced, on the bridge)
  keeps no `net.policy`. A box claiming `net.broker`, or whose profile denies `unbrokered`, refuses `Box.Dial` and
  `Box.Expose` (and a workspace's) with `ErrDenied`.
- **Hashes.** From v0.51 on a revision's hash covers its item list; v0.50's hashes are unchanged and pinned
  (docs/isolation-profiles-changelog.md). A move from a v0.51 box to a v0.50 box reads an item v0.50 lacks as
  allowed. **A bare profile name now resolves to v0.51.**

### loopdetector: the language-drift guard and `/lang` (c005621; docs/features.md "Language drift")

Opt-in `Config.Languages` (a `LanguagePolicy`: allow/deny as ISO 639-1 codes or script names, deny wins, Latin
rides with any allowed script, `Auto` adds the latest person message's `ScriptsOf`). The `script` kind
(`llm.KindScript`) trips at 0.5 of the last 64 letters off-policy and 24 at least, outside fenced and inline code;
content only unless `ScriptReasoning`, tool arguments never. `SetLanguages` is an atomic swap read per delta, and
`ParseLanguageCommand` parses a harness `/lang` argument (`"+zh -ru"`, `allow ja`, `deny ar`, `auto`, `reset`,
`off`). Same-script pairs (allow en, deny fr) are `ErrIndistinguishable`; unknown names `ErrUnknownLanguage`. In
`agent`, a script cut is notified under `LanguageDriftTag`, names the allowed language without quoting the drift,
and shares `MaxRepetitionRetries`' streak.

### llm: DataPolicy (ZDR), Route / OnRoute, Generation, ServedDigest (860f2d9, 1766528; docs/features.md "Data policy (ZDR) and the route record")

- **`ChatOpts.DataPolicy`** (`DataPolicyNoTrain`, `DataPolicyZDR`; `Client.DataPolicy` a default it only tightens)
  merges `provider.data_collection: "deny"` (and `zdr: true`) on the OpenRouter dialect. Elsewhere it is refused
  (`ErrDataPolicyUnsupported`) unless `Client.AccountZDR`; the openai dialect then sends `store: false`. Non-chat
  requests under the client policy need `AccountZDR`. OpenRouter's refusal is `*DataPolicyError`.
- **`llm.Route`** (provider, requested and body model, `Served`, `ServedDigest`, lane, generation id, every id
  header, fingerprint, policy, status, times) on `Usage.Route` and on every `Client.OnRoute`. A reply outside a
  no-fallback pin is `*RouteMismatchError`.
- **`Client.Generation(ctx, id)`** reads OpenRouter's `GET /api/v1/generation` (provider, upstream id, per-attempt
  `provider_responses`, `Raw` kept): the only evidence a ZDR request was honoured. agentkit never calls it itself.
- **`Route.ServedDigest`** from corrallm's `X-Corrallm-Served-Digest` (`sha256:<16 hex>`, sent exactly when
  `X-Corrallm-Served` is; on a stream the late SSE comment wins). An opaque identifier of what served, not a content
  hash. The audit lookup is corrallm's admin `GET /api/v1/activity/by-request?id=<X-Corrallm-Request-Id>`.

### llm / agent: PartTokens media estimates (d8126a1; docs/features.md section 8)

`llm.PartTokens(part, PartTokenHints{Dialect, Model, Text})` estimates one content part's prompt tokens, never by its
base64's length: images by header pixel size through the provider's formula (Claude per tier, OpenAI tiles or
patches), audio and video by duration, PDF by page objects, text files by their text. The model id picks the family
before the dialect; with neither known an image counts the most of both. `agent`'s estimates (fold decision, LOD,
fold accounting, `Usage.Active`, `OutputBudget`) use it; `agent.MediaEstimator` names the endpoint;
`agent.ImageTokenEstimate` is removed.

### Toolchain (985d60a, cf8e3e4)

`go 1.27.5` in the root and `trust/minisign` go.mod; `trust/minisign` requires `golang.org/x/crypto v0.62.0`. The
root's `go list -m all` is still two lines.

## 3. Breaking and behaviour changes

isolation and trust are new since v0.49.0, so for a tagged consumer only `mcpmgr`, `mcpauth` and `securelink` (from
`main`) break. dun, aw4 and corrallm have been on the `isolation` branch; the items below are relative to its earlier
commits (aw4's 5e8fea8 especially). Each item says what to do. The `dev` changes are in section 0.

### isolation: Spec, Resolve, Acquire

- **Typed errors from a box-agent link arrive as sentinels only** (R4-L15, wireerr.go). A box agent's error frames
  decode to the sentinel their type matches (`*ConflictError` excepted), and their text is box-authored. Typed host
  errors (`ProfileUnmet`, `ProfileRefused`, `RefusedChanges`, `HostPolicy`, `GPUBusy`, `HostUnavailable`,
  `ApprovalDenied`, with a recursive Cause) are rebuilt only from a host peer (`ServeHost`/`RemoteHost`). *Do:*
  match box-link errors with `errors.Is`, not `errors.As`.
- **`UnavailableError` gains `Err`/`Unwrap`**, and an `UnavailableError` with an Err no longer decodes to plain
  text. Command's disk-floor refusal is an `*UnavailableError` wrapping `*AtCapacityError` (it matches both
  sentinels). bwrap's scratch, hosts, resolver, overlay and secrets write failures are `*UnavailableError` now,
  where they used to be bare errors. *Do:* `errors.Is(err, ErrUnavailable)` catches them.
- **`Spec.Broker` is refused under a shared network namespace** (R4-H1): host, landlock, and bwrap or lima with
  network full get `ErrUnavailable` at Resolve and at the pick, with a reason naming why. docker always has its own
  namespace. **The refusal order changed on 2026-12-14** (`brokerAdmit`): a broker the host cannot serve (no
  `LocalHostConfig.Broker`, or an unknown route: `ErrDenied`) is refused BEFORE the pick, so a macOS caller sees the
  policy's reason rather than "bwrap cannot run here". *Do:* give broker boxes network none or egress. Expect
  `ErrDenied` before `ErrUnavailable`.
- **Grant scopes are `box:<instance>/<id>`** (R4-H3). Box ids restart at box-1 in every LocalHost, so a grant scope
  and a trust:// ask name `LocalHost.Instance()`. `BoxIDFrom` returns `<instance>/<box>`, and `WithBoxID` is
  exported (the fleet Manager sets it). trust's Resolver refuses an ask that names no box. *Do:* a host's own
  `HostPolicy.VerifyGrant` must bind proofs to `<instance>/<id>`. Re-issue any stored `box:<id>` grant.
- **A Spec's grant layer is judged at Acquire** with the box's id there, and the Acquire is refused if the layer is
  not honoured ("its grant layer is not honoured here"). It used to be dropped silently. *Do:* only send a grant
  layer you expect this host to verify.
- **A Spec's own `Syscalls` layers that loosen the preset need `Spec.Profile.Reason`** (R4-M4,
  `specLoosenRefused`). Without it they are refused; Explain's fix line says "say why in Spec.Profile.Reason". *Do:*
  set Reason wherever a Spec loosens syscalls.
- **A malformed profile update is refused with its reason** (typed `profileLayerError`, naming layer, entry and
  reason), and `box.profile` is not asked. *Do:* an Authorizer no longer sees label-less `box.profile` asks for
  malformed updates.
- **`box.profile` is asked with direction labels** (`profile.<dim>=tighten|loosen|same`,
  `profile.<dim>.<item>`). The acquirer's own `profile.*` labels are dropped, and each loosened op is asked with
  `Access.Profile`. *Do:* an Authorizer can let a session tighten its own box by reading those labels.
- **New ops reach your Authorizer:** `host.lift`, `box.syscalls-loosen`, `box.raise-limits`,
  `box.secrets-loosen`, `box.setlimits`, `box.move`, `box.move-loosen`, `host.upgrade` (plus `host.taints` and
  `host.clear-taint` since wave 2). *Do:* an Authorizer that switches on Op must decide each; the default allows
  the owner and makes others Sideways.
- **Host lifts are owner-only** (R4-M6). `HostPolicy.Remedy` is asked only after `host.lift` is allowed (Sideways
  for a non-owner). A non-owner files at most `CallerRate` lifts per hour (trustisolation `DefaultLiftCallerRate`),
  a shared lift runs on a detached ctx, and a non-owner never gets the lift's stderr. *Do:* nothing, unless
  non-owners relied on lifts.
- **Limits by direction.** A raise above the box's current limits is `box.raise-limits` (the owner's; Sideways for
  others; asked of a fleet member's Ceiling). A lowering stays `box.setlimits`, which is now gated (`OpSetLimits`).
  `HostPolicy.MaxLimits` is refused at Acquire and SetLimits, owner included. A MemoryMax that would squeeze a
  memory tmpfs's headroom is refused. `Limits.CPUMax` is new (thousandths of a CPU; docker `--cpus`).
  `isolation.DelegatedCgroup(name)` finds a delegated parent. KindHost takes Limits through a cgroup: a host with a
  CgroupParent now puts host-kind boxes in their own cgroup.
- **Disk and media defaults.** bwrap overlay uppers live on disk in the box's scratch, not a RAM tmpfs. Every tmpfs
  is sized (TmpfsMax, default 1 GiB; Command's `$HOME` included), so writing past it is ENOSPC. Docker's `/tmp` moved
  from RAM to the box's disk scratch. Command and Acquire refuse below the disk floor, and a fleet skips a disk-full
  member. Box scratch dirs carry a lock file. A sized bwrap box gets a read-only `/dev` and a sized `/dev/shm`.
  Probes gain `memory.runtime_dir`/`_size`/`linger` and a `limits.cgroup` basis. *Do:* raise TmpfsMax or ScratchMax
  where a box writes big temp files.
- **A link drop without `Spec.Reattach` SIGKILLs the box's jobs** (`job.drop-kill`). With Reattach they run on, and
  a new handle replays them. Since 9653321 that holds through a served fleet Manager too (section 0, item 12).
  *Do:* set Reattach where jobs must survive a reconnect.
- **A box's hostname is its /etc/hosts name** (`--hostname`), and it resolves to loopback.
- **Secrets.** `secretstore.File` strips ONE trailing newline and refuses FIFOs and group- or other-writable dirs.
  NUL is refused in every env and secret entry. One-shot secrets reach bwrap through fd 4, never an argv.
  `SecretRef.Broker` is reserved (`ErrNotImplemented`).
- **Masking widened.** Every string of every Event is masked (by reflection; `OnEvent` gets the masked copy), as
  are jobs' argv, name and reason. Values are also caught trimmed, in CRLF and line by line, base64 at any offset,
  and JSON-escaped. Writes after a stream finished are dropped. *Do:* never read Events as an audit log; they are
  box-authored.

### isolation: Apply, Release, changes

- **An Apply that writes a link or makes a directory re-walks the tree's older links** (N13, applylinks.go). An
  older link the change turns out of the tree or into `.git` is refused, as are this Apply's links on its walk, or
  the older link itself is removed when a made directory turned it. The walk is bounded by
  `ApplyOptions.MaxTreeLinks` (0 = 50000; over it, every link the Apply wrote is refused). Cost: ~21 ms at 3k files
  and 750 links, ~1.5 s for a 20k-link pnpm-like store. *Do:* a host that writes links into the tree between
  applies should expect them walked.
- **`ApplyChangesWith` walks every written link** (Lstat per component, 40 hops) and removes ones that leave the
  tree or enter `.git`. Escaping symlinks and `.git` paths are refused unless `ApplyOptions.Git`. The profile drop
  refuses absolute or climbing names, a non-leading `..`, and a climbing link below another link of the same
  changes.
- **A profiled box's dropped Apply entries reach the caller** (`RefusedOf`, `CleanupReport.Refused`, `OnRefused`).
  An engine with no `OnRefused` now gets a `*RefusedChangesError` where it got nil. *Do:* set `OnRefused`, or
  handle the error.
- **`Release(Apply)` quiesces the box first** (`box.quiesce`). It reads without following or blocking, under
  `ApplyTimeout`; unreadable changes release the box with `CleanupReport.ChangesLost`.
- **`fs.git-ro`** binds a linked worktree's redirect files (`.git`, `commondir`, `gitdir`, `config.worktree`)
  read-only. The claim is dropped when the tree's git cannot be protected, and `Probe.Narrowed` /
  `UnmetError.Narrowed` say why. *Do:* run host git on box-written trees via `isolation.HostGit` /
  `HostGitArgs`, which strip `GIT_CONFIG_GLOBAL`/`SYSTEM` too. Never `--continue` a rebase, am, cherry-pick or
  revert there.

### isolation: moves

- **Every Spec field is classified for a move** (`moveSpecFields`). Broker, Expose, Uses, MCP, ScratchMax,
  TmpfsMax, Orphan and Reattach are judged as loosenings. Every other field is on the allowlist, or any change to it
  counts as a loosening. A reflection test fails for an unclassified field. *Do:* a new Spec field must be
  classified there.
- **A Sideways move acquires B as the caller** (R4-H2), and may not give B a secret, resource, lease, named mount
  or broker route that A lacked. B is still the owner's box.
- **Every copied entry is judged**, and a refused one is carried only if it matches the host's own push record
  (movepristine.go; hashes only since fa10dfc, and carried across a handover). The agent's Changed list is not
  trusted.
- **A failed release of A that already handed lease grants to B discards A.** B is returned with the error and
  carries A's changes (they come back at B's release).
- With `Release.Apply`, A's changes are applied once at A's release, and B's manifests are rebased. B is judged
  inside its Acquire before anything starts. Empty dirs are carried; `$TMPDIR` is not. `MoveReport.Jobs`/`Refused`
  are capped (256/1000) and carry `*Over` counts.

### isolation: seccomp

- **The memfd trampoline.** The agent copies its binary once into a sealed, execute-only memfd and starts every
  trampoline from it, so each is born non-dumpable. That costs **~16.5 MB of shmem per box** for the box's life
  (N16). Where an LSM refuses a memfd exec (Ubuntu's AppArmor bwrap profile), trampolines start from the agent's
  descriptor as before.
- **The `proc.syscalls` basis now names dumpability and Yama.** The claim needs a non-dumpable trampoline or
  `kernel.yama.ptrace_scope` 1 to 3. On a host where AppArmor refuses the memfd AND Yama is 0 (Debian's and
  Fedora's default), filtered boxes do not claim `proc.syscalls` (N15; fails closed). *Do:* set ptrace_scope to 1,
  or allow the memfd exec in the bwrap AppArmor profile.
- Execs start by descriptor. `/run/isolation` (bwrap, lima) and `/.isolation` (docker) are mounts of their own
  with the agent bound read-only. An 'N' from a trampoline is refused where a listener is expected. Stdio MCP
  servers start through the trampoline (their denials appear as `mcp:<name>`). A handover carries the live syscall
  policy and the expiries (`BoxHandover.SysExpiries`). `SyscallEvent.WouldErrno` is new.
- An approver's `Decision.Syscalls` is refused if it loosens an argument rule or switches to observe where the
  ask did not.

### isolation: caches, admission, fleet

- **`NamedMount.SharedRW`** (HostPolicy only) binds a shared mount read-write into every box that names it. Such a
  box never claims `cache.no-poison`. In a profile it is the caches `shared-rw` item (balanced and above refuse it
  without a layer). A shared RW mount without SharedRW is still a config error.
- **Admission slots** (`isolation.Slots`): the dir must be your own 0700, slot files are opened `O_NOFOLLOW`, and a
  full budget is `*AtCapacityError` with RetryAfter, unless `Wait`. Over slots from handovers count (section 0,
  item 18).
- **fleet `Store.SaveMachine` is compare-and-swap** (`Version`, `ErrConflict`), and `LoadMachine` is new. *Do:*
  Store implementers must add both. Taints carry `Via`; lost boxes end unknown without a taint.
- A member refuses Acquires past its Slots (`AtCapacityError` `fleet:slots`), and no Manager retires a machine
  under another Manager's box. Root MCP on a member needs HostAdmin. `host.capacity` and `host.health` show a
  non-owner only its own.
- Manager-resolved secrets are judged by the member's profile at Acquire. Fleet trust:// asks name a box.
- The fleet forwards `host.profile`, `host.move` (same member) and `host.syscalls`, with loosenings decided by the
  fleet's Authorizer (section 0, item 13). Moves between hosts stay `ErrNotImplemented`.

### securelink

- A stream's `Close` gives up after `Session.FlushTimeout` (`ErrFlushTimeout`). A peer's close frame is honoured
  on a stale transport.
- A resumed transport stays unproven until a frame arrives (30 s proof deadline; `ServeProof`/`Proven`). Writes
  have a 30 s deadline. Links cap what they read (64 KiB before hello, MaxFrame after, events 1 MiB).
- **`main` had a different securelink port** (98826b4, "resumable Noise session link from dun") that conflicted
  add/add with this one; resolved in the merge (section 6).

### mcpmgr and mcpauth

- **One MCP sign-in / host-routing model** (isolation's relay and aw4's `MCPConfig.Host`). *Do:*
  `isolation.MCPAuth` (interface) → `mcpmgr.MCPAuth{Headers(ctx, server), Reauth(ctx, server, Challenge)}`
  (struct; for a type with those methods: `mcpmgr.MCPAuth{Headers: a.Headers, Reauth: a.Reauth}`);
  `isolation.Challenge` → `mcpmgr.Challenge`; `isolation.MCPAuthNotice` → `mcpmgr.AuthNotice` (gains `Status`);
  `isolation.ErrHostUnavailable`/`HostUnavailableError` → `mcpmgr.`'s (gains `Server`, "" for a box/exec/link);
  `mcpmgr.ChallengeGate`/`NewChallengeGate` → `AuthGate`/`NewAuthGate`; `HTTPRelayConfig.OnChallenge` takes a
  `Challenge`; aw4's `MCPAuth.Headers(ctx)` / `Reauth(ctx, www)` gain the server name and a `Challenge`. The
  engine path now also publishes `mcp.auth-done` (`MethodMCPAuthDone`, Outcome) after Reauth, and treats a 403
  with `WWW-Authenticate` as a challenge (Status 403) like the relay. New: `mcpmgr.NewStreamConn`,
  `RunReauth`, `AuthNoticeOf`, `NewChallenge`, `isolation.MCPRoute`.

- **The frame cap**: every MCP read stops at `MaxFrameBytes` (`MCPConfig`, `Manager.SetMaxFrameBytes`,
  `HTTPRelayConfig`; default 256 MiB). Over the cap you get `*FrameTooLargeError` / `ErrFrameTooLarge`; stdio
  tears the connection down, and HTTP fails that request only. *Do:* raise the cap for servers that return more.
- **HTTP refuses redirects** (httpsafe.go). Credentials never go to a non-loopback `http://` URL, and errors name a
  server by origin, never by query, userinfo or path. *Do:* point configs at the final https URL.
- **mcpauth discovery** is https only, follows no redirects, always refuses link-local and metadata addresses,
  allows loopback and private only by option (checked at dial), and needs a non-empty resource covering the server.
  `FetchResourceMetadata`/`FetchAuthServerMetadata` take `...Option`. *Do:* pass `mcpauth.AnyResource()` for the
  old resource behaviour, `AllowLoopback()` for plain http to loopback (tests, a local IdP; refused without it),
  `AllowPrivate()` for a LAN IdP. Also `CheckURL`.
- `HTTPStatusError` is typed.

### trust (for anyone who built on an earlier branch commit)

- **Scoped keys replace the Signer / GrantSigner / ProposalSigner roles** (06bd78c). `Keys` is now `X25519()` plus
  `Signing() []SigningKey{Signer, Scope}`. `NewAuthority` refuses an empty list, a non-Ed25519 key, or a duplicate
  key or id. Verifiers take `Pins` (`ParseRunGrant(pins, ...)`, `ParsePermit`/`VerifyPermit`,
  `ParseProfileGrant`, `ParseAdmission`) and answer `ErrNotPinned` / `ErrOutOfScope`. Clients pin
  `TrustKeys{X25519, Keys}` in place of `Ed25519`/`Grant`/`Proposal`. trustisolation's `Options.Pins` (or, since
  77490ce, `Options.Keys`) replaces `TrustKey`. Gone: `GrantSigner`, `ProposalSigner`, `ExternalGrantSigner`,
  `GrantBytes`, `Granted`, `Admit`, `ErrGrantExternal`, `ErrProposalExternal`.
- **Bodies are v2, with a signed `key` field** after `kind`: run grants, permits, profile grants and admissions.
  Parsers refuse anything but `v: 2`, so an old exec refuses a v2 grant and a new exec refuses an old server's v1.
  `testdata/trust-vectors.json` has been regenerated. *Do:* upgrade exec and the server together.
- **`Draft`/`ApproveSigned`** are the one external approval path for runs and proposals (`ErrExternal`,
  `ErrDraftStale`, `ErrNoKey`). On the wire they are `request.draft` and `request.approve_signed` (owner only),
  which replace `run.grant_bytes`, `run.granted` and `proposal.admit`; the wire errors are `external`,
  `draft_stale` and `no_key` (409). Permits and profile grants need a server-held key. A standing Approve is taken
  only when a server-held key covers it.
- **`ProfileGrantBody` is v2 with `Key` and `Host`** (the asking requester's id). `Box` is `<instance>/<id>`.
- **exec-link.json `keys`** (the pin file `trust pubkey --kind ...` prints) replaces `trust_pub`. (The root path is
  exec-link.json since 4750956: section 0, item 5.) A file with only `trust_pub` still loads it as one pin scoped
  `{"allow":[{"kind":"run"}]}` and prints a notice once per host (the marker `legacy-pin-noticed` sits beside
  `/var/lib/trust/used`). A file with both is refused, and so is an empty `keys`. CLI: `--keys`/`TRUST_KEYS`
  replace `--pub`/`TRUST_PUB`; `verify --keys`; `identity` prints scopes.
- **A pre-split vault** (no `GrantSeed`) is given one at open, so its hosts must be re-pinned with `trust pubkey`.
- **Secrets reach a `trust exec` script only as `TRUST_SECRET_<NAME>`** (R4T-C1), for every grant. *Do:* scripts
  export what tools need (`export NPM_TOKEN="$TRUST_SECRET_NPM"`).
- **Reserved secret names** (`ReservedEnvName`, the second wall, applied at the ask, at grant parse and in exec) now
  refuse these families: `LD_*`, `DYLD_*`, `BASH_*`, `LC_*`, `GLIBC_*`, `SUDO_*`, `TRUST_*`, `WEBSIGN_*`, `BUNDLE_*`,
  `BUNDLER_*`, `RUBY_DEBUG_*`, `GIT_*`, `XDG_*`, `NPM_CONFIG_*`, `PIP_*`, `SSL_CERT_*`, every `*_PROXY`. They also
  refuse the interpreters' exact loader names, the tools' names (make, gcc, OpenSSL, Go, less, pagers and editors,
  apt, krb5, kube, AWS, JVM, CA bundles, GNUPGHOME, SSLKEYLOGFILE) and every name exec sets itself. *Do:* rename
  refused secrets (`GIT_TOKEN` -> `GITTOKEN`).
- **The C2 text rules** (R4T-C2): run scripts and args refuse every C0/C1 control except newline and tab, Unicode
  format characters (bidi, zero-width) and line/paragraph separators (`CheckText`). Every other requester field
  (reason, context, token name, sign file, version, comment) refuses Cf. The CLI prints requester text through
  `EscapeText`/`EscapeLine`. *Do:* an embedder showing request text should use the same escapes.
- **`ProductSigners.Check(ctx, who Requester, s SignSpec)`** takes the requester. Errors wrapping
  `ErrInvalid`/`ErrForbidden`/`ErrConflict` pass through to the requester. Any other error becomes a `*Denied` that
  names only the product, with the hook's text sent to the Audit. Also `*KeyRotatedError` (`Is ErrKeyRotated`), and
  `Public` for `Signed`.
- **`Store.CreateIf` must refuse with `ErrNotFound` a request whose `ResubmitOf` it does not hold.** A store that
  does not is repaired after the fact (`OriginalRemoved`). `Store.DeleteMany` (all or none; `ErrConflict` rather
  than orphan a refinement) replaces `Delete`. *Do:* Store implementers (iodesystems/trust) must enforce both, for
  example with an SQL foreign key.
- **`TokenRequester(via, id, name) (Requester, error)`** refuses an empty id, a via outside the `Via*` constants,
  and a name that is not one printable line of at most 128 bytes (`MaxTokenName`). Every entry point checks a
  hand-built token Requester the same way.
- Limits: `Hooks.MaxPendingEnrolls`, `Hooks.MaxGrantTTL` (default 24h), waiting limiters per requester, kind and
  overall (`DefaultMaxWaitingOverall` 64, sign 16, a requester's sign pool 8). 0 means the default and negative
  means none. Enrollments are outside the overall cap.
- **Exit code 7** (`withdrawn`), from `request run --wait` interrupted by SIGINT/SIGTERM (it withdraws the request
  it filed), `status` and `wait`. `revoked` exits 3. *Do:* scripts mapping trust's exit codes add 7.
- **`trust-sign verify` needs `-p KEY.pub` or `-P BASE64`** (it no longer reads `./minisign.pub`) and a prehashed
  signature unless `-allow-legacy`.
- Owner commands never take a link, pin or key from a CWD file or a `TRUST_*` env var. TOTP codes never go in argv.
  Socket and slot dirs must be the user's own 0700. Socket paths of 104 bytes or more are refused (the macOS
  sun_path limit; shorten `$XDG_RUNTIME_DIR` or `$TMPDIR`).

### boxrun

- **`-warm-cache go` is the default**: the host's GOCACHE is bound read-write (SharedRW), so the box loses
  `cache.no-poison`, and GOMODCACHE is shared read-only. `-warm-cache none` keeps GOCACHE in the box's /tmp.
- **GOPROXY passes with any `user:token@` stripped** from its URLs unless named with `-env`. The GO env prefix
  passes exact names only.
- New flags: `-nest` (the command makes boxes of its own: run it unboxed, still under the budget and a cgroup, with
  cpu and io offered), `-host-port N`. go.mod `replace` targets are bound into the box. The slot code now
  lives in `isolation.Slots`.

### darwin fixes (65e7655, 2026-12-14)

- The docker reaper reads a held lock's recorded process portably (`procInfo`: Linux /proc, darwin `kern.proc`)
  and fails safe. A lock is dead only when its process is provably gone (ESRCH, a zombie, or a different start
  time). It used to judge a live peer dead on darwin.
- The broker's policy refusals come before the pick (above). trust refuses over-long socket paths. Tests use short
  socket dirs, and fmtcheck skips when its source tree is absent.

## 4. Security

Four reviews were run on 2026-12-13:

1. The box review and the trust/protocol review, run together (ids `R1-`, `R1P-`).
2. Secret masking, fleet, MCP HTTP and Lima (`R2-`).
3. Seccomp and trust (`R3-`).
4. Isolation (`R4-`), and trust, cmd/trust and product signing (`R4T-`).

`plan/v0.50-findings.md` is the ledger (its name kept; it ships in v0.51.0): **144 rows** (119 findings and 25
not-done items), **119 fixed, 19 accepted, 5 deferred, 1 part-fixed (N3: docker measured, lima written and not
run), 0 needing a decision**. Every fixed row names its commit. The `dev` merges fixed N1, N2, N4, N7, N10, N11,
N22 and N25 (new: the fleet's UpdateSyscalls), and N3's docker half.

The caveats live in `docs/isolation-security.md` "Known gaps / allowances" (plus its "Masking" section) and
`docs/trust.md` "Threat model" → "Known gaps / allowances". The headline accepted ones:

- Seccomp is opt-in, and with it the kernel is still the kernel. Kernel LPE is out of scope.
- `proc.syscalls` rests on a non-dumpable trampoline or Yama 1 to 3. With AppArmor refusing the memfd and Yama 0,
  boxes do not claim it (N15). The memfd costs ~16.5 MB of shmem per box (N16).
- Processes in one box are not isolated from each other.
- Nested user namespaces are allowed below secure, and /sys and the host cgroup tree are visible read-only.
- Unix sockets: NetFull reaches the host's abstract sockets. Pathname sockets bound or renamed after the box's
  start are reachable.
- NetEgress refuses host addresses as read at the box's start. A deny domain rule is resolver-only (DoH or a direct
  IP walks around it). bwrap's `net.policy` is a mechanism check, not a measurement.
- Writable named mounts (and SharedRW) are shared: no `cache.no-poison`.
- Box-authored output (changes, Events, error text on a box link) is untrusted data, not an audit log.
- `objects/` in a box-written `.git` is box-written input to the host's git (a parser surface).
- A `label:` grant applies to any host's box with that label, under a host's own VerifyGrant (N14).
  trustisolation never signs or honours one.
- A box adopted in a keep-boxes handover keeps its admission slot; one that came with none while the budget is
  full is adopted over it, counted, so new acquires wait (N10).
- Fleet members' `probed` claims are self-reported (R1P-L1).
- A move's digest sums content, not mode bits (R4-L17), and a move judges entries without the changeset rule
  (N12).
- Masking is an accident guard only: short values over-mask, and masking is an oracle (N21, R2-L2).
- A server-held key signs whatever its pinned scope allows, with no person (N20). A run key scoped to all runs
  lets the server alone grant root: iodesystems/trust's interim deployment and the vault's `VaultRunScope` (N24).
- The vault tier holds its run key and signing key in one file (N17).
- Claim-once for a proposal is the server's (N19).
- A standing run rule approves any script, and `refuse run_as: root` matches by name (R3-L5). Runs are host-wide
  (R3-L6). On the target, the sudoers line is the gate.
- The 256 MiB MCP cap is per request (R2-L6).
- A ring's stored key list is read back strictly but its signature is not re-checked: it is as trusted as the
  bootstrap pins beside it (root's, on a target). A host idle past `Hooks.RotationWindow` and the history is
  re-pinned by hand (`ErrKeyListGap`).

## 5. Deferred (plan/icebox.md)

Each fails closed (refused, `ErrNotImplemented`, or no claim made).

- ~~**Key rotation by a signed key list**~~: done (section 2).
- ~~**Fleet forwarding of `host.profile` and `host.move`**~~: done (section 2). **Moves between hosts** stay
  deferred: when a consumer moves a fleet workspace to another member.
- ~~**The typed grant denial across a link**~~: done (`*isolation.ApprovalDeniedError`, `isolation.Resubmitting`;
  findings N2).
- **Broker follow-ups** (a lima measurement (docker is measured; the lima test is written and waits for the Mac
  run), per-route rates, routes in HostPolicy): when a consumer runs a route in lima; when an owner asks for routes
  in the policy file. The profile item and `net.broker` are done, as profile revision v0.51.
- **paranoid on Linux, and paranoid's file secrets**: when a Linux VM kind exists or a consumer asks; for files,
  when a consumer needs a secret in a paranoid box.
- **`SecretRef.Broker`**: when a consumer wants a route's credential named by a SecretRef.
- **`trust exec --grant <id>`** (CLI proposal consumer): when a consumer without Go needs admitted proposals.
- **`ExecProposal`** wrapper: when a second consumer repeats the claim/report pattern.
- **A stock product-signing agent** (`trust-sign serve`): when someone wants product signing from the local agent
  without writing an embedder.
- **Check `ReservedEnvName`'s ruby entries against ruby(1)**: when a machine with ruby and its man page is at hand.
- **`trust exec`'s root config back to `/etc/trust/exec.json`**: when iodesystems/trust's exec is deleted.
- **Per-box GPU memory and compute caps (MPS)**: when Carl asks, or a consumer needs two tenants on one card with a
  memory bound.
- Not built for this release (Carl, 2026-12-14), parked: the AWS provider (design §10c), `WorkspaceSpec.Parent`,
  `KindSeatbelt`.

## 6. Release mechanics

1. **`main` is reconciled.** The `isolation` branch was merged into `main` (6c3ec4f; one securelink kept,
   isolation's, with main's `deps_test.go` guard and the mcpmgr host-routing work folded in), and `dev` after it;
   `main` at cf8e3e4 holds everything in these notes.
2. **RCs.** Branch `release/v0.51.0-rc.X` from `main`, tag `v0.51.0-rc.N` on it. `main` fast-forwards to each
   release tag. There is no `v0.50.0` and no `v0.50.0-rc.N` tag.
3. **Root module tag `v0.51.0`** on the approved RC's commit. Check first that `go list -m all` prints 2 lines
   (agentkit and `openai-claude-api-shim v0.7.0`), with `go build ./... && go vet ./... && go test ./...` green on
   Go 1.27.5, plus a darwin `go vet`.
4. **The nested module `trust/minisign`** gets its own tag, `trust/minisign/v0.51.0`. Its go.mod today:

   ```
   module github.com/iodesystems/agentkit/trust/minisign

   go 1.27.5

   require (
   	github.com/iodesystems/agentkit v0.0.0-00010101000000-000000000000
   	golang.org/x/crypto v0.62.0
   )

   require golang.org/x/sys v0.51.0 // indirect

   replace github.com/iodesystems/agentkit => ../..
   ```

   A `replace` in a dependency's go.mod is ignored by the consumer's build, so outside this repo the zero
   pseudo-version would have to resolve and cannot. At release, AFTER the root tag `v0.51.0` exists:
   - change the require to `github.com/iodesystems/agentkit v0.51.0`;
   - delete the `replace` line;
   - run `go mod tidy` in `trust/minisign` (go.sum gains agentkit v0.51.0 and the shim v0.7.0);
   - test from that directory, commit, and tag that commit `trust/minisign/v0.51.0`.

   For in-repo development after that, use an uncommitted `go.work` (`use . ./trust/minisign`), or restore the
   replace on a dev commit after the tag.

   The tag works because trust/minisign imports `agentkit/trust`, `agentkit/securelink` and
   `agentkit/trust/internal/minisig` (internal by path, which crosses the module line), all of which must be in
   v0.51.0.
5. **Dependencies.** trust/minisign requires `golang.org/x/crypto v0.62.0` (blake2b and scrypt) and
   `golang.org/x/sys v0.51.0` (indirect: x/crypto's cpu detection), by Carl's exception of 2026-12-13. Its module
   graph also lists x/net, x/term and x/text through x/crypto's go.mod, but none is built. The root module never
   imports trust/minisign and stays dependency-free: `go list -m all` is 2 lines, and CLAUDE.md invariant 0 carries
   the nested-module sentence.
6. **Release gate:** Carl's sign-off, then an RC, final approval from dun AND aw4, then Carl. Diffs go to both.

## 7. Upgrade checklists

Every consumer: Go 1.27.5 (section 0, item 1).

**dun** (tracks `isolation`)
- Bump to v0.51.0 and drop the `replace` if you can. Pin trust/minisign v0.51.0 only if you sign products.
- Box-link errors: match with `errors.Is`. `*RefusedChangesError` arrives when `OnRefused` is unset.
- Grant scopes and trust:// asks are `box:<instance>/<id>`, and grant layers in a Spec are refused if not
  honoured. A malformed profile update returns its own reason (the "no direction labels" case you reported).
- Set `Spec.Profile.Reason` wherever a Spec loosens syscalls. Read the `profile.<dim>` direction labels in
  your Authorizer, and decide the new ops (`host.lift`, `box.*-loosen`, `box.raise-limits`, `box.move*`,
  `host.upgrade`).
- Broker boxes need network none or egress. Expect `ErrDenied` (no broker or route) before any kind error.
  Broker-only boxes: a layer denying network `unbrokered` (revision v0.51).
- Denials: `trustisolation.Resubmitting` → `isolation.Resubmitting`; `errors.As` an `*isolation.ApprovalDeniedError`
  (typed over a host link now); a resubmit must name a refine denial of the same box and caller.
- `Dial` no longer fails for one stale pin. Move trustisolation to `Options.Keys` to follow rotations.
- Profile stamps: a bare name records `v0.51` and its hash.
- Images: token estimates changed, so folds move; set `agent.MediaEstimator` for your endpoint.
  `agent.ImageTokenEstimate` is gone. `/lang`: `loopdetector.ParseLanguageCommand` + `SetLanguages` if you want it.
- llm: record routes from `OnRoute`, spend from `OnUsage`; handle `*DataPolicyError`.
- mcpmgr/mcpauth (section 0, items 20 to 25): no redirects, https discovery (`AllowLoopback()` for an http test
  server), a non-empty resource (`AnyResource()` for the old behaviour), origin-only error text (match
  `*mcpmgr.HTTPStatusError`), no credentials over plain http, and the 256 MiB frame cap.
- securelink: one port after the `main` merge (vectors shared with dun's tunnel).
- Run host git on box trees via `isolation.HostGit`. Never `--continue` a sequenced operation there.

**aw4** (pins 5e8fea8; re-pin da870ae if you already took the catch-up)
- Everything from wave 3 on is new to you: docker, lima, fleet, resources (`AcquireResource` now takes
  `ResourceAcquireOptions`), GPUs, the disk Medium, profiles, seccomp, trust, the broker and moves.
- fleet Store: implement CAS `SaveMachine` (`Version`, `ErrConflict`) and `LoadMachine`.
- Fleet: upgrade members with the Manager (`box.drop`, `member.authorize`, forwarded `host.profile`/`host.move`/
  `host.syscalls`). Loosenings on fleet boxes now go to `Config.Authorizer`; give the fleet one or only its owner
  loosens. Handover over-slots make new acquires wait.
- Defaults moved: every tmpfs is sized at 1 GiB (ENOSPC past it), docker's /tmp is on disk, overlay uppers are on
  disk, a disk floor applies, and a link drop without `Spec.Reattach` kills jobs (through a served Manager too).
- Limits: raises are `box.raise-limits`. Add `HostPolicy.MaxLimits` and `CPUMax` where you want them, and use
  `DelegatedCgroup`.
- Command's disk-floor refusal matches `ErrUnavailable` (and `ErrAtCapacity`). Use `Probe.Narrowed` /
  `UnmetError.Narrowed` for a dropped `fs.git-ro`.
- `secretstore.File` strips one trailing newline. NUL in env or secrets is refused.
- Denials and resubmission as for dun. Profile stamps: a bare name records `v0.51`.
- mcpmgr/mcpauth as for dun (section 0, items 20 to 25); your `MCPConfig.Host` / `MCPAuth` move to the struct
  form (section 3, mcpmgr).
- Images: the modelgate counts media (plan/icebox.md "aw4 modelgate"): call `llm.PartTokens`; fold timing changes.

**corrallm** (tracks `isolation`)
- GPUs: `Spec.GPUs` and `GPUExclusive`, with no per-box caps (icebox MPS).
- DNS denials reach `Box.Events`, flushed at exec Wait and Release (within 500 ms).
- mcpmgr/mcpauth changes as for dun (section 0, items 20 to 25). The llm capability-pin changes since v0.49 (`SourceProfile`).
- `Route.Served` / `Route.ServedDigest` read your `X-Corrallm-Served` / `X-Corrallm-Served-Digest` headers and the
  late SSE comments (`: x-corrallm-served:`, `: x-corrallm-served-digest:`); keep sending them together.
  `RequestIDs` carries `X-Corrallm-Request-Id` for the `activity/by-request` lookup. `OnRoute` fires for every
  response, failures included.
- If you embed boxrun or Slots: the slot dir must be your own 0700. `-warm-cache go` gives up `cache.no-poison`.

**iodesystems/trust** (embedder)
- Implement `Keys.Signing()` with scoped keys: trust.key and permit.key as server keys, proposal.key as a server
  key with names, and the FROST group key as external `{"allow":[{"kind":"*"},{"kind":"keys"}]}` (docs/trust.md
  "iodesystems/trust's keys, mapped"). Deny `run_as` root on the server run key once the device key exists (N24).
- Sign v2 bodies (`key` after `kind`; the vectors are regenerated). Use `Draft`/`ApproveSigned` for every external
  approval, and serve `KeysInfo.Keys`.
- Store: `CreateIf` refuses a missing `ResubmitOf` (`ErrNotFound`). `DeleteMany` is all or none and refuses to
  orphan a refinement.
- Key rotation: implement `RotationStore` (`KeyLists`, `PutKeyList(s, version, keep)` as one CAS with prune) behind
  `Hooks.Rotation`; adopt the wire (`trust.keylist {pins, after}` → `{lists, more}`, `run.claim` `key_lists`,
  publish version+1 only, `trust.keylist.draft|publish|status`); call `Authority.ReportPins` if you serve your own
  claim. Rotate in two phases; the guard refuses a one-phase swap (the hz lockout).
- Targets: upgrade exec and server together (v1 and v2 refuse each other). agentkit's exec reads
  `/etc/trust/exec-link.json` as root: give each target that file (link `url`, `trust_link`, its own link
  `host_key`, `keys`, the `allow` block copied over); trust's exec keeps exec.json; the used record is shared.
- Scripts: secrets arrive only as `TRUST_SECRET_<NAME>`. Rename secrets the reserved list refuses.
- `ProductSigners.Check` gets the Requester, and only sentinel-wrapping errors reach the requester. `trust-sign
  verify` needs `-p`/`-P`. Handle exit code 7.

## Docs vs code: fix before tagging

- FIXED (b1fc4e8): CLAUDE.md layout calls `secretmask/` a "THIN placeholder ... the real package replaces it whole". It IS the real
  package (519 lines, the 7b0261c merge "dropped the placeholder for the real one").
- FIXED (b1fc4e8): CLAUDE.md's trust mechanic says the signing key signs "only under DomainGrant/DomainPermit/DomainProfile".
  `DomainProposal` is a fourth (docs/trust.md "Signing", and the vault's `DomainSigner`).
- FIXED (b1fc4e8): docs/trust.md "The local agent's defaults" names `VaultData.Seed`. The field is `VaultData.SigningSeed`
  (trust/vault.go).
- FIXED (2026-12-15): README.md lists isolation, securelink, trust, trust/minisign, trustisolation, boxrun,
  cmd/trust and the box agent, and its `go list -m all` shows the shim at v0.7.0 with the nested-module exception.
- FIXED (2026-12-15): plan/plan.md "Current state" is rewritten for v0.51.0; the stale items moved to plan/done.md.
- Merge commit messages that name APIs since replaced: ab5c7d4 (`GrantBytes`, `Granted`) and b336c9a
  (`Keys.ProposalSigner`, `Admit`, `ErrProposalExternal`) were superseded by 5860dfc (scoped keys, `Draft`/`ApproveSigned`). 1a040f1's
  "142 rows: 109 fixed, 20 accepted, 12 deferred, 1 to fix" is older than the ledger, which now reads 144/119/19/5/0
  (plus N3 part-fixed). The `dev` merges' messages say "release-v0.50"; the file is now `plan/release-v0.51.md`.
- 45f5d7b's message says `trust.keylist` answers the newest list and `RunClaim.KeyList`; 77490ce replaced both with
  the chain (`{lists, more}`, `RunClaim.KeyLists`).
- FIXED (b1fc4e8): Design §10c (`isolation-provider-aws`, a nested module) and §11's "Wave 4: I, §10c ... Then the RC" are not
  built, and are in neither the findings ledger nor the icebox. Decide whether v0.50 ships without it, and if so,
  add an icebox entry. `WorkspaceSpec.Parent` (design §12 open item 8, `ErrNotImplemented`) and `KindSeatbelt` (a
  stub) are not in the icebox either.
