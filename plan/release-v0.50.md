# agentkit v0.50.0: release notes (DRAFT, 2026-12-14)

Drafted from `isolation` at b019b18 (274 commits, 93 merges past `main`'s merge base 3b9c484; 445 files,
+152k lines by `git diff --stat main...isolation`). For the consumers: dun, aw4, corrallm, iodesystems/trust.
Whatever you pin, read section 2 for your packages and section 6 for your checklist.

The last tag is v0.49.0. Five `llm` commits after it are in this release too: endpoint profiles applied as
`SourceProfile` capability pins, profile error phrases that extend the input-too-large classifier, the capability
precedence ladder written down and tested pairwise, and the module-wide gofmt guard (`fmtcheck`).

## 1. What v0.50 is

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
  network, filesystem, caches, limits, GPUs, secrets, syscalls). They are revision `v0.50` with frozen hashes, and
  layers come from host, grant, user, project, spec and exec. `ExplainProfile` shows what a Spec would get, and
  `UpdateProfile` changes a live box with direction labels. A Spec with no `Profile` behaves as before.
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
  nested module).
- **Taking it back.** `Revoke` is the owner's and `Withdraw` the requester's. Both are enforced at the claim.

`docs/trust.md` is the reference, and design §21 covers the isolation glue.

**mcpmgr.** A frame cap on every MCP read (256 MiB by default). Redirects are refused, credentials are never sent to
a non-loopback `http://` URL, and errors name a server by its origin only. Typed `HTTPStatusError`. MCP reached and
authenticated on the host that owns it (design §13). mcpauth discovery is hardened (see section 2).

## 2. Breaking and behaviour changes

isolation and trust are new since v0.49.0, so for a tagged consumer only `mcpmgr`, `mcpauth` and `securelink` (from
`main`) break. dun, aw4 and corrallm have been on the `isolation` branch; the items below are relative to its earlier
commits (aw4's 5e8fea8 especially). Each item says what to do.

### isolation: Spec, Resolve, Acquire

- **Typed errors from a box-agent link arrive as sentinels only** (R4-L15, wireerr.go). A box agent's error frames
  decode to the sentinel their type matches (`*ConflictError` excepted), and their text is box-authored. Typed host
  errors (`ProfileUnmet`, `ProfileRefused`, `RefusedChanges`, `HostPolicy`, `GPUBusy`, `HostUnavailable`, with a
  recursive Cause) are rebuilt only from a host peer (`ServeHost`/`RemoteHost`). *Do:* match box-link errors with
  `errors.Is`, not `errors.As`.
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
  a new handle replays them. *Do:* set Reattach where jobs must survive a reconnect.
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
  (movepristine.go). The agent's Changed list is not trusted.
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
  full budget is `*AtCapacityError` with RetryAfter, unless `Wait`.
- **fleet `Store.SaveMachine` is compare-and-swap** (`Version`, `ErrConflict`), and `LoadMachine` is new. *Do:*
  Store implementers must add both. Taints carry `Via`; lost boxes end unknown without a taint.
- A member refuses Acquires past its Slots (`AtCapacityError` `fleet:slots`), and no Manager retires a machine
  under another Manager's box. Root MCP on a member needs HostAdmin. `host.capacity` and `host.health` show a
  non-owner only its own.
- Manager-resolved secrets are judged by the member's profile at Acquire. Fleet trust:// asks name a box.
- Not forwarded by the fleet: `host.profile` and `host.move` answer `ErrNotImplemented` for a fleet box.

### securelink

- A stream's `Close` gives up after `Session.FlushTimeout` (`ErrFlushTimeout`). A peer's close frame is honoured
  on a stale transport.
- A resumed transport stays unproven until a frame arrives (30 s proof deadline; `ServeProof`/`Proven`). Writes
  have a 30 s deadline. Links cap what they read (64 KiB before hello, MaxFrame after, events 1 MiB).
- **`main` has a different securelink port** (98826b4, "resumable Noise session link from dun") that conflicts
  add/add with this one. See section 5.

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
  old resource behaviour.
- `HTTPStatusError` is typed.

### trust (for anyone who built on an earlier branch commit)

- **Scoped keys replace the Signer / GrantSigner / ProposalSigner roles** (06bd78c). `Keys` is now `X25519()` plus
  `Signing() []SigningKey{Signer, Scope}`. `NewAuthority` refuses an empty list, a non-Ed25519 key, or a duplicate
  key or id. Verifiers take `Pins` (`ParseRunGrant(pins, ...)`, `ParsePermit`/`VerifyPermit`,
  `ParseProfileGrant`, `ParseAdmission`) and answer `ErrNotPinned` / `ErrOutOfScope`. Clients pin
  `TrustKeys{X25519, Keys}` in place of `Ed25519`/`Grant`/`Proposal`. trustisolation's `Options.Pins` (required)
  replaces `TrustKey`. Gone: `GrantSigner`, `ProposalSigner`, `ExternalGrantSigner`, `GrantBytes`, `Granted`,
  `Admit`, `ErrGrantExternal`, `ErrProposalExternal`.
- **Bodies are v2, with a signed `key` field** after `kind`: run grants, permits, profile grants and admissions.
  Parsers refuse anything but `v: 2`, so an old exec refuses a v2 grant and a new exec refuses an old server's v1.
  `testdata/trust-vectors.json` has been regenerated. *Do:* upgrade exec and the server together.
- **`Draft`/`ApproveSigned`** are the one external approval path for runs and proposals (`ErrExternal`,
  `ErrDraftStale`, `ErrNoKey`). On the wire they are `request.draft` and `request.approve_signed` (owner only),
  which replace `run.grant_bytes`, `run.granted` and `proposal.admit`; the wire errors are `external`,
  `draft_stale` and `no_key` (409). Permits and profile grants need a server-held key. A standing Approve is taken
  only when a server-held key covers it.
- **`ProfileGrantBody` is v2 with `Key` and `Host`** (the asking requester's id). `Box` is `<instance>/<id>`.
- **exec.json `keys`** (the pin file `trust pubkey --kind ...` prints) replaces `trust_pub`. A file with only
  `trust_pub` still loads it as one pin scoped `{"allow":[{"kind":"run"}]}` and prints a notice once per host (the
  marker `legacy-pin-noticed` sits beside `/var/lib/trust/used`). A file with both is refused, and so is an empty
  `keys`. CLI: `--keys`/`TRUST_KEYS` replace `--pub`/`TRUST_PUB`; `verify --keys`; `identity` prints scopes.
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

## 3. Security

Four reviews were run on 2026-12-13:

1. The box review and the trust/protocol review, run together (ids `R1-`, `R1P-`).
2. Secret masking, fleet, MCP HTTP and Lima (`R2-`).
3. Seccomp and trust (`R3-`).
4. Isolation (`R4-`), and trust, cmd/trust and product signing (`R4T-`).

`plan/v0.50-findings.md` is the ledger: **143 rows** (119 findings and 24 not-done items), **111 fixed, 20
accepted, 12 deferred, 0 needing a decision**. Every fixed row names its commit.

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
- Admission slots belong to a process: a handed-over box runs outside the budget (N10).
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

## 4. Deferred (plan/icebox.md)

Each fails closed (refused, `ErrNotImplemented`, or no claim made).

- **Key rotation by a signed key list** (versioned, monotonic, signed by a key with `keys` permission): scheduled
  by Carl for Tuesday night, 2026-12-15, after v0.50. Until then, rotation is a hand edit of every host's exec.json
  `keys` and every consumer's TrustKeys.
- **Fleet forwarding of `host.profile` and `host.move`, and moves between hosts**: when a consumer updates a
  profile or moves a workspace on a fleet box.
- **The typed grant denial across a link** (`GrantDeniedError`, `Resubmitting`): when a remote caller needs to
  refine and resubmit a denied loosening.
- **Broker follow-ups** (a `network: broker` profile item and `net.broker` guarantee, a docker/lima measurement,
  per-route rates, routes in HostPolicy): at the next profile revision; when a consumer runs a route in docker or
  lima; when an owner asks for routes in the policy file.
- **paranoid on Linux, and paranoid's file secrets**: when a Linux VM kind exists or a consumer asks; for files,
  when a consumer needs a secret in a paranoid box.
- **Stop the expiry timers at release**: when held timers show in a host's memory, or at the next change to either
  file.
- **Carry a move's push record across a handover**: when a consumer moves a pushed tree with a `.git` after an
  upgrade.
- **A client drop through a fleet Manager**: when a consumer serves a Manager through ServeHost and relies on a
  drop killing jobs.
- **`SecretRef.Broker`**: when a consumer wants a route's credential named by a SecretRef.
- **`trust exec --grant <id>`** (CLI proposal consumer): when a consumer without Go needs admitted proposals.
- **`ExecProposal`** wrapper: when a second consumer repeats the claim/report pattern.
- **A stock product-signing agent** (`trust-sign serve`): when someone wants product signing from the local agent
  without writing an embedder.
- **Check `ReservedEnvName`'s ruby entries against ruby(1)**: when a machine with ruby and its man page is at hand.
- **Per-box GPU memory and compute caps (MPS)**: when Carl asks, or a consumer needs two tenants on one card with a
  memory bound.

## 5. Release mechanics

1. **Reconcile `main` first.** `main` has 8 commits that are not on `isolation`: mcpmgr host-routed MCP servers
   (684f579..8d6b704), a securelink port from dun (98826b4, af9231b) and a gofmt fix. `git merge-tree main
   isolation` reports conflicts in `securelink/{noise,resume,session,transport,securelink_test,review_test}.go`
   (add/add: two separate ports), `mcpmgr/manager.go` and `docs/features.md`. Pick one securelink (isolation's has
   the review fixes, the proof deadline, the Identity interface and ws.go, and trust and isolation build on it),
   then fold in main's `deps_test.go` guard and the mcpmgr host-routing work.
2. **Root module tag `v0.50.0`** on the merged `main`. Check first that `go list -m all` prints 2 lines (agentkit
   and `openai-claude-api-shim v0.7.0`; true on isolation today), with `go build ./... && go vet ./... && go test
   ./...` green, plus a darwin `go vet`.
3. **The nested module `trust/minisign`** gets its own tag, `trust/minisign/v0.50.0`. Its go.mod today:

   ```
   module github.com/iodesystems/agentkit/trust/minisign
   go 1.26.2
   require github.com/iodesystems/agentkit v0.0.0-00010101000000-000000000000
   require (
   	golang.org/x/crypto v0.61.0
   	golang.org/x/sys v0.51.0 // indirect
   )
   replace github.com/iodesystems/agentkit => ../..
   ```

   A `replace` in a dependency's go.mod is ignored by the consumer's build, so outside this repo the zero
   pseudo-version would have to resolve and cannot. At release, AFTER the root tag `v0.50.0` exists:
   - change the require to `github.com/iodesystems/agentkit v0.50.0`;
   - delete the `replace` line;
   - run `go mod tidy` in `trust/minisign` (go.sum gains agentkit v0.50.0 and the shim v0.7.0);
   - test from that directory, commit, and tag that commit `trust/minisign/v0.50.0`.

   For in-repo development after that, use an uncommitted `go.work` (`use . ./trust/minisign`), or restore the
   replace on a dev commit after the tag.

   The tag works because trust/minisign imports `agentkit/trust`, `agentkit/securelink` and
   `agentkit/trust/internal/minisig` (internal by path, which crosses the module line), all of which must be in
   v0.50.0.
4. **Dependencies.** trust/minisign requires `golang.org/x/crypto v0.61.0` (blake2b and scrypt) and
   `golang.org/x/sys v0.51.0` (indirect: x/crypto's cpu detection), by Carl's exception of 2026-12-13. Its module
   graph also lists x/net, x/term and x/text through x/crypto's go.mod, but none is built. The root module never
   imports trust/minisign and stays dependency-free: `go list -m all` is 2 lines, and CLAUDE.md invariant 0 carries
   the nested-module sentence.
5. **Release gate:** Carl's sign-off, then an RC, final approval from dun AND
   aw4, then Carl. Diffs go to both.

## 6. Upgrade checklists

**dun** (tracks `isolation`)
- Bump to v0.50.0 and drop the `replace` if you can. Pin trust/minisign v0.50.0 only if you sign products.
- Box-link errors: match with `errors.Is`. `*RefusedChangesError` arrives when `OnRefused` is unset.
- Grant scopes and trust:// asks are `box:<instance>/<id>`, and grant layers in a Spec are refused if not
  honoured. A malformed profile update returns its own reason (the "no direction labels" case you reported).
- Set `Spec.Profile.Reason` wherever a Spec loosens syscalls. Read the `profile.<dim>` direction labels in
  your Authorizer, and decide the new ops (`host.lift`, `box.*-loosen`, `box.raise-limits`, `box.move*`,
  `host.upgrade`).
- Broker boxes need network none or egress. Expect `ErrDenied` (no broker or route) before any kind error.
- mcpmgr/mcpauth: no redirects, https discovery, a non-empty resource (`AnyResource()` for the old behaviour), and
  the 256 MiB frame cap.
- securelink: settle which port dun's tunnel uses after the `main` merge (vectors are shared).
- Run host git on box trees via `isolation.HostGit`. Never `--continue` a sequenced operation there.

**aw4** (pins 5e8fea8; re-pin da870ae if you already took the catch-up)
- Everything from wave 3 on is new to you: docker, lima, fleet, resources (`AcquireResource` now takes
  `ResourceAcquireOptions`), GPUs, the disk Medium, profiles, seccomp, trust, the broker and moves.
- fleet Store: implement CAS `SaveMachine` (`Version`, `ErrConflict`) and `LoadMachine`.
- Defaults moved: every tmpfs is sized at 1 GiB (ENOSPC past it), docker's /tmp is on disk, overlay uppers are on
  disk, a disk floor applies, and a link drop without `Spec.Reattach` kills jobs.
- Limits: raises are `box.raise-limits`. Add `HostPolicy.MaxLimits` and `CPUMax` where you want them, and use
  `DelegatedCgroup`.
- Command's disk-floor refusal matches `ErrUnavailable` (and `ErrAtCapacity`). Use `Probe.Narrowed` /
  `UnmetError.Narrowed` for a dropped `fs.git-ro`.
- `secretstore.File` strips one trailing newline. NUL in env or secrets is refused.

**corrallm** (tracks `isolation`)
- GPUs: `Spec.GPUs` and `GPUExclusive`, with no per-box caps (icebox MPS).
- DNS denials reach `Box.Events`, flushed at exec Wait and Release (within 500 ms).
- mcpmgr changes as for dun. The llm capability-pin changes since v0.49 (`SourceProfile`).
- If you embed boxrun or Slots: the slot dir must be your own 0700. `-warm-cache go` gives up `cache.no-poison`.

**iodesystems/trust** (embedder)
- Implement `Keys.Signing()` with scoped keys: trust.key and permit.key as server keys, proposal.key as a server
  key with names, and the FROST group key as external `{"allow":[{"kind":"*"}]}` (docs/trust.md "iodesystems/trust's
  keys, mapped"). Deny `run_as` root on the server run key once the device key exists (N24).
- Sign v2 bodies (`key` after `kind`; the vectors are regenerated). Use `Draft`/`ApproveSigned` for every external
  approval, and serve `KeysInfo.Keys`.
- Store: `CreateIf` refuses a missing `ResubmitOf` (`ErrNotFound`). `DeleteMany` is all or none and refuses to
  orphan a refinement.
- Targets: upgrade exec and server together (v1 and v2 refuse each other). Then move exec.json from `trust_pub` to
  `keys` (the legacy pin is runs-only and prints its notice once per host).
- Scripts: secrets arrive only as `TRUST_SECRET_<NAME>`. Rename secrets the reserved list refuses.
- `ProductSigners.Check` gets the Requester, and only sentinel-wrapping errors reach the requester. `trust-sign
  verify` needs `-p`/`-P`. Handle exit code 7.
- Key rotation by a signed key list follows on 2026-12-15.

## Docs vs code: fix before tagging

- FIXED (b1fc4e8): CLAUDE.md layout calls `secretmask/` a "THIN placeholder ... the real package replaces it whole". It IS the real
  package (519 lines, the 7b0261c merge "dropped the placeholder for the real one").
- FIXED (b1fc4e8): CLAUDE.md's trust mechanic says the signing key signs "only under DomainGrant/DomainPermit/DomainProfile".
  `DomainProposal` is a fourth (docs/trust.md "Signing", and the vault's `DomainSigner`).
- FIXED (b1fc4e8): docs/trust.md "The local agent's defaults" names `VaultData.Seed`. The field is `VaultData.SigningSeed`
  (trust/vault.go).
- FIXED (2026-12-15): README.md lists isolation, securelink, trust, trust/minisign, trustisolation, boxrun,
  cmd/trust and the box agent, and its `go list -m all` shows the shim at v0.7.0 with the nested-module exception.
- FIXED (2026-12-15): plan/plan.md "Current state" is rewritten for v0.50; the stale items moved to plan/done.md.
- Merge commit messages that name APIs since replaced: ab5c7d4 (`GrantBytes`, `Granted`) and b336c9a
  (`Keys.ProposalSigner`, `Admit`, `ErrProposalExternal`) were superseded by 5860dfc (scoped keys, `Draft`/`ApproveSigned`). 1a040f1's
  "142 rows: 109 fixed, 20 accepted, 12 deferred, 1 to fix" is older than the ledger, which now reads 143/111/20/12/0.
- FIXED (b1fc4e8): Design §10c (`isolation-provider-aws`, a nested module) and §11's "Wave 4: I, §10c ... Then the RC" are not
  built, and are in neither the findings ledger nor the icebox. Decide whether v0.50 ships without it, and if so,
  add an icebox entry. `WorkspaceSpec.Parent` (design §12 open item 8, `ErrNotImplemented`) and `KindSeatbelt` (a
  stub) are not in the icebox either.
