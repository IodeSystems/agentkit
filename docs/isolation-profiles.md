# Isolation profiles

A box can name one of five isolation profiles: `open`, `loose`, `balanced`, `secure` or `paranoid`. A profile is
a graded setting of every dimension of the box:

- the kinds that may run it;
- its network, file system and caches;
- its system-call filter and its limits;
- which provenance of a guarantee counts;
- its GPUs and its secrets.

Each stronger profile denies everything a weaker one denies, dimension by dimension. Layers adjust a profile per
box, and every decision can be explained as data. The design is §20 of plan/isolation-v0.50-design.md, and the
revisions are listed in docs/isolation-profiles-changelog.md. A bare name means this release's revision, `v0.51`;
`balanced@v0.50` names the first one.

A Spec that names no profile behaves exactly as it did before profiles existed.

```go
spec := isolation.Spec{
	Tree:   dir,
	Limits: isolation.Limits{MemoryMax: 4 << 30, Pids: 512, CPUWeight: 100},
	Profile: &isolation.ProfileSpec{
		Name:   "balanced",         // or "balanced@v0.50": pinned to a revision
		Layers: layersFromConfig,   // user, project and grant layers
		Reason: "the recipe serves its model on the LAN", // the Spec's own loosening, if any
	},
	Network: isolation.NetFull, // past balanced's ceiling: allowed because Reason says why
}
box, res, err := host.Acquire(ctx, spec)
// res.Profile and the BoxInfo's Profile carry "balanced", "v0.50", the hash and each dimension's setting.
```

## The table (revisions v0.50 and v0.51)

v0.51 has v0.50's tables. It adds one network item, `unbrokered`, which every profile allows and a layer may deny
("The broker-only network", below).

| Dimension | open | loose | balanced | secure | paranoid |
|---|---|---|---|---|---|
| kinds | any, the host kind included | any box kind, never host | bwrap, docker-rootless, lima | as balanced | lima; bwrap only by an addition |
| network (default) | egress | egress | egress | none | none |
| network denies | nothing | full | full, host-ports | + egress | + domain-rules |
| filesystem | as asked | host data hidden | + fs.git-ro | + no writable mount outside the tree | + no writable tree (`Spec.Tree`): writes come back through Apply |
| caches | shared read-write | shared read-write | no read-write host cache bind | + no writable named mount | none |
| syscalls | open | loose | balanced | secure | paranoid |
| limits | none required | the host's defaults | memory_max, pids, cpu_weight required | + memory_high and a scratch bound | + memory_max ≤ 8 GiB, pids ≤ 1024, limits.cgroup measured |
| accept | probed, declared, attested | as open | probed only | probed only | probed, by the host that runs the box |
| GPUs | allowed, with profiling | as open | allowed; profiling denied | allowed; profiling only by the host owner | denied |
| secrets | env or files | env or files | env or files | files only | none |

These rules bind every profiled box, `open` included, and no layer can loosen them:

- no `.git` entry, `.git` deletion or link out of the tree (or into a `.git`) reaches the host through a Release's
  Apply, whatever the engine's `ApplyOptions` say;
- no call from a non-native syscall ABI;
- no secret value in an exec's argv.

Explain reports each of these as "never allowed", with no patch.

## The broker-only network

Since v0.51, network has an item `unbrokered`: a way in or out of the box that is not one of its egress broker routes
(docs/isolation-broker.md). These Spec fields ask for it:

- `Network` egress or full (an explicit one, or the profile's default);
- `HostPorts`;
- any `Rules` entry, allow or deny (an address, a name, a box or an endpoint; egress or ingress). A deny rule counts
  too: none has nothing for it to refine, and a deny domain rule moves a docker box off `--network none` onto the
  default bridge (fenced: an nft table with an output chain only), where another container on the bridge connects to
  a listener inside it;
- `Uses` and `Expose`.

No profile denies it, so the box is opt-in. A layer of any source opts in with an `Add` (no table names the item,
so an `Override` is refused as the wrong part). A deny is a tightening, so it needs no reason:

```json
{"source": "user", "add": {"network": {"deny": ["unbrokered"]}}}
```

With `unbrokered` denied:

- The box's default network is `none`, whatever the profile's default is.
- Each Spec field above is refused (`*ProfileRefusedError`), naming the field. `Spec.Profile.Reason` cannot pass
  it, because a layer's deny stands.
- A Spec with no `Broker` route is refused too: `<layer> denies network unbrokered: the box's broker routes are its
  only network, and Spec.Broker names none`. The record's `Fix` says to name the routes.
- The box requires `net.broker`. A kind that cannot claim it for this box is unmet (`*ProfileUnmetError`,
  dimension network), never a quiet downgrade.
- `Box.Expose` and `Box.Dial` (`net.expose`, `net.dial`), and a workspace's, are refused with `ErrDenied`. They are a
  way out of the box (a listener in it, ferried to the caller) and a way in (a connection into its namespace), and no
  `Spec.Rules` entry decides either: only the link's gate (the Authorizer) does, which decides who may call, not what
  the box's network is. The profile is judged at the call. The same refusal holds for any box that claims
  `net.broker`. The broker's own listener is the host's and does not go through this check.

What a broker-only box can still reach that is not a broker route: a pathname unix socket. A socket is reached through
the file system, which no network namespace covers (`NetNone`'s doc in network.go). bwrap hides `/run`, `/tmp`, `$HOME`
and the host's listed sockets, but a socket inside a `Mount`, an `Overlay` or the `Tree`, or one bound after the box
started, stays reachable to a process that can `connect()` to it, under the socket's own mode. A mounted socket is a
way out: do not mount one into a broker-only box (a docker socket, an ssh agent, a database's). `unbrokered` does not
look at mounts.

`net.broker` is claimed per box at the pick when all of these hold:

- the Spec has a route and none of the fields above (no `Rules` entry of either action);
- the kind gives the box a network namespace of its own (bwrap, docker or lima under none; never host or landlock);
- the kind claims `net.policy` for this box, because `net.policy` enforces the none. docker claims it for a none box
  only on `--network none`: a none box with a domain rule is fenced on the bridge, and keeps no `net.policy` from the
  `net.none` measurement.

It takes `net.policy`'s provenance and names `net.policy`'s basis in its own (bwrap's is a mechanism check, docker's
is measured per mode). Only these conditions claim it: a `net.broker` an operator declares for the host
(`LocalHostConfig.Declared`) is dropped for a box where they fail, a full-network box included.

A v0.50 profile does not have the item. A layer naming it under `balanced@v0.50` is refused, and the error names
v0.51. A move from a broker-only box to a box that is not broker-only, a v0.50 box included, is a network loosening,
asked as `OpMoveLoosen`. Network is fixed at Acquire, so a live `UpdateProfile` that denies `unbrokered` is labelled
`profile.network=tighten` and `profile.network.unbrokered=tighten`, and it is then refused as a change to a fixed
dimension. To get a broker-only box, acquire a new one.

## Layers

A layer is a reason plus `Override` and `Add` entries. Each entry allows or denies items of a dimension, and the
syscalls dimension uses the filter's own `SyscallSet`. The entry types are classified against the **profile**:

- An `Override` changes what the profile decided with an entry.
- An `Add` decides what the profile left to its default.

An entry in the wrong part is refused, and so is an allow of something the profile already allows. A deny of
something the profile already denies is a **pin**: it holds against any other layer's allow.

For syscalls, the part is decided against the profile's **preset** alone, never against the box's other layers or
its updates. Use `Override` for a call the preset names (balanced's `bpf`) and `Add` for one it leaves to its
default (every call under `open`, which names none). So a deny of `getppid` under `open` is an `Add`, even when
another layer has decided `getppid`. An `Override` deny never loosens anything. A deny of a call the preset already
denies the same way is a pin, as for every other item: it takes back a grant's or another layer's allow of that
call. The wrong part is refused, and the error names the preset's decision and the right part
(`override.syscalls` or `add.syscalls`).

| Source | Who | Rules |
|---|---|---|
| `host` | `HostPolicy.Profiles[name]` | The ceiling: its denials hold against every other source. It may also loosen the profile, its locks included. |
| `grant` | A trust approval, in `Spec.Profile.Layers` or an update | Honoured only when `HostPolicy.VerifyGrant` accepts it, the box is in its `Scope`, the grant is before `Expires`, and `Diff` equals the layer's `DiffHash()`. A box scope is `box:<instance>/<id>` (`ProfileOptions.Instance`, `LocalHost.Instance()`): box ids restart in every host instance. A grant layer in a Spec is judged at Acquire with the id the box gets there; one not honoured then refuses the Acquire. |
| `user` | The person's config | Trusted. |
| `project` | A file in the repository, loaded with `isolation.ProjectLayer(name, data)` | **Untrusted.** A layer's source is the host's word, never the file's: `ProjectLayer` forces `project` whatever the file's own `"source"` says (and refuses a grant in it). A host that decodes a repository file straight into a `ProfileLayer` lets it claim `user`; Explain notes, for any `user` layer, that its source is the host's word. Its loosening is ignored, and reported as ignored with its content hash, unless the host trusts that hash: it is in `HostPolicy.TrustedProjects` (`ProfileLayer.Hash()`), or `HostPolicy.TrustProject(ctx, ProjectTrustAsk{Hash, Root, Name})` returns true. The callback is asked at each resolution, so a trust granted after the host started applies at the next Acquire; it only adds to the list, never removes a listed hash. `Hash` is the one the host computed and `Root` the box's `Spec.Tree` as the host resolved it (symlinks resolved): key trust on (Root, Hash), since a hash alone also trusts a byte-identical copy in a hostile repo. `Name` is the caller's label, never a key. Its tightening always applies. |
| `spec` | Automatic | When a Spec field (`Network`, `GPUProfiling`, a `SecretRef`'s `Env`, a weaker `Syscalls`, `observe`, a `Spec.Syscalls` layer that allows a call or rule the profile's filter denies, a secret a fleet manager resolved for the Acquire) asks for something the profile denies, this layer allows it if `Spec.Profile.Reason` is set. Otherwise the Spec is refused. |
| `exec` | `ExecSpec.Profile` | Tightens only, and only syscalls and secrets. |

The rules do not depend on layer order:

1. A deny from any source stands.
2. An allow loosens only something the profile itself denies. If any layer denies an item, the item stays denied,
   and the allow is reported as ignored, naming the layer that denies it.
3. A reason is required only for a loosening.
4. Secure locks GPU profiling, so only the host layer can loosen it there.

## Refused, unmet, explained

- **Refused.** If the Spec asks for something the profile denies and no layer allows it, the result is
  `*ProfileRefusedError`, which wraps `ErrDenied`. A missing required cap names the field, for example
  `Spec.Limits.MemoryMax`.
- **Unmet.** If this host cannot meet the profile, the result is `*ProfileUnmetError`, which matches
  `ErrUnavailable`:
  - `Dimension` names what is missing: `kinds` (no allowed kind is available; `Missing` holds their install tokens,
    such as `bin:limactl`), `syscalls` (no allowed kind takes a filter), or the dimension of a required guarantee
    (`filesystem` for fs.git-ro, `limits` for limits.cgroup).
  - The host never falls back to a weaker kind.
- **Over a link.** Both errors cross a `ServeHost`/`RemoteHost` link with their type and every field (stamp,
  dimension, item, reason, missing tokens, records, and a typed cause in `Err`), so `errors.As` and `errors.Is` give
  a remote caller the same answers as an in-process one. So do `*UnavailableError` (with its `Err`),
  `*UnmetError`, `*AtCapacityError`, `*RefusedChangesError`, `*HostPolicyError`, `*ProfileFloorError`,
  `*ProfileRefError`, `*GPUBusyError`,
  `*mcpmgr.HostUnavailableError`, `*ConflictError`, `*BootstrapError` and `*ApprovalDeniedError` (an Authorizer's
  refine-and-resubmit, found under an implementor's type such as trustisolation's `GrantDeniedError`;
  `Resubmitting(ctx, Request)` crosses back as the call's `resubmit_of`). Only a host peer's: on a box agent's link (a
  `Connect`ed scope) an error frame is box-authored, its text included, so a typed error from it decodes as the
  one sentinel its type matches (`*ProfileRefusedError` as `ErrDenied`), never as the type; `*ConflictError` (the
  box's own file changed under an Edit) is the one exception.
- **Explained.** `ExplainProfile(spec, opts, asks...)` runs without a host. `LocalHost.ExplainBox(ctx, id, asks...)`
  explains a live box. The result is one `ProfileRecord` per decision or refusal:
  - the dimension, the item and the verdict;
  - the deciding layer, its source, its kind and its reason;
  - what the profile had decided (`Was`, `WasBy`) and, for an ignored entry, why (`Ignored`);
  - the Spec field that asked (`Field`);
  - the smallest project-file patch that would allow the item (`Patch`), and whether that patch loosens
    (`PatchLoosens`);
  - a fix that is not a loosening (`Fix`);
  - who may loosen the item (`Loosen`) and the live owner op (`Op`);
  - one stable sentence, for example `balanced denies bpf (preset); loosening needs the owner`.

  `JSON()` is for validators and `Text()` is for people. Records are sorted and capped at 256, and each field is
  capped at 200 bytes. The output names a named mount, never the host path behind it.

  To check that a config does not loosen past what its owner allows, a validator can fail on any record with
  `Verdict == "refused"`, or any record whose `Source` the validator does not accept with `PatchLoosens` set.

## A live box

- **Each exec:**
  - Its secrets are checked against the box's secrets dimension.
  - An exec whose argv contains one of its own secret values (6 bytes or longer) is refused.
  - A grant that has expired since the box started is dropped: its syscall loosening is undone before the exec
    runs (if its timer has not already done so at the expiry).
- **SetLimits** keeps paranoid's tight bounds. A grant that let a SetLimits raise past them is undone at its
  expiry: the limits are lowered back to the bounds then, as the owner (`box.setlimits`, in the
  `box.grant-expired` event's Denied when it cannot be).
- **Release** drops `.git` entries, links out of the tree or into a `.git`, and `.git` deletions before your Apply
  sees them, whatever your `ApplyOptions` say. It has no tree to walk, so links are judged on their text, and
  strictly: an entry with an absolute or climbing name, a link target whose `..` does not lead it (`a/../x`), and a
  symlink that climbs below a directory that is a link of the same changes are dropped too. `ApplyChangesWith`
  then walks every link it wrote on the tree itself, one component at a time with Lstat, following links in the
  tree (up to 40), and removes the ones that resolve out of the tree, into a `.git`, through an absolute link, or
  climb past a missing name (`s -> .` and `bin/app -> ../s/../x` are each in the tree as text). The dropped entries are not lost silently: they come with each tree's
  changes (`RefusedOf(reader)`), so an Apply that calls `ApplyChangesWith` reports them to its `OnRefused`, or
  returns them as a `*RefusedChangesError` (which keeps the box, as any Apply error does). They are also listed in
  `CleanupReport.Refused`, each with its tree. A remote caller gets exactly the same, over the link.
- **`UpdateProfile(ctx, box, ProfileUpdate{Layers})`** appends layers to the box's profile:
  - A change to a dimension that is fixed at Acquire (kinds, network, filesystem, caches, accept or GPUs) is
    refused, naming the dimension. A running box cannot change those, so acquire a new box instead.
  - A syscalls change goes through `UpdateSyscalls`: a loosening is `OpSyscallsLoosen`, and the new filter is
    measured.
  - Loosening limits is `OpRaiseLimits`, and loosening secrets is `OpSecretsLoosen`.
  - The host owner's own call passes. Anyone else's call is Sideways to the Authorizer, asked with the update
    (`Access.Profile`), which is where a trust grant can approve it (isolation/trustisolation, docs/trust.md). An
    Allow may answer with other layers (`Decision.Layers`: a narrowed approval as grant layers); the host takes them
    only when they allow nothing the update did not ask (an item, a call, or an argument rule on one) and every
    grant among them is honoured. Such an answer is not every op's: each op the (answered) update still loosens is
    asked in turn, of the answer.
  - A tightening needs only the box.
  - An update changes layers only. It never changes the profile's name or revision.
  - **On a fleet box** (`fleet.Manager.UpdateProfile`, or `host.profile` to a served Manager) the update is
    forwarded to the member that holds the box, and the member's host judges it as above: the direction, the
    fixed dimensions and the profile's refusals are the member's (`*ProfileRefusedError` comes back typed). The
    asks that need the direction (`box.profile` with its labels, and each loosening's op) go to the member's
    Ceiling and then back to the Manager, which decides them with the fleet's Authorizer as the caller (a
    caller sideways to the box is asked `box.sideways` at the Manager first). With no fleet Authorizer, only
    the fleet's owner loosens. A member host with its own Authorizer (not `fleet.ManagerDecides`) decides them
    itself. `MoveWorkspace` on a fleet box works the same way, on the box's member only, and so does
    `UpdateSyscalls` (`host.syscalls`): its loosening is `box.syscalls-loosen` at the fleet's Authorizer. A
    fleet approver's `*isolation.ApprovalDeniedError` reaches the caller typed.

### Which way an update moves the box

The Authorizer is asked `box.profile` after the new profile is resolved, so the Access says which way each
dimension moves. `TargetLabels` has the box's labels, plus:

| Label | Value |
|---|---|
| `profile.<dim>` | `tighten`, `loosen` or `same`, for every dimension (kinds, network, filesystem, caches, syscalls, limits, accept, gpus, secrets) |
| `profile.<dim>.<item>` | `tighten` or `loosen`, for each item that changes. For syscalls the item is the call's name, and covers its argument rules too. |

A dimension is `loosen` when any of its items loosens. An errno change between two denials is a `tighten`. The
direction is each layer's, not only the net result's: in limits, secrets and syscalls, an item a new layer allows
that the box's profile denied is `loosen` even when another layer's deny hides it (when that deny goes, a grant's
pin expiring, the allow decides), and its op is asked. The box's own labels under `profile.` are dropped first, so
whoever acquired the box cannot answer the question in advance.

An update that is malformed in itself is refused with its own error, and `box.profile` is not asked: no layers, or
a layer refused for what it says (an entry in the wrong part, an allow that changes nothing, an unknown item, a
loosening with no reason, in any dimension). The error names the layer, the entry and the reason, for example
`isolation: box box-1: isolation: profile user[0]: syscalls bpf: ... balanced's preset decides it (deny EPERM), so it
goes in override.syscalls, not add.syscalls`. Asked first, the Authorizer would see no direction labels, and a Policy that
refuses on that would hide the reason. Any other failure before the direction is known asks `box.profile` first, with
the box's labels and none under `profile.`.

A caller sideways to the box is asked `box.sideways` first, before anything is resolved, as before. The per-dimension
ops (`OpSyscallsLoosen`, `OpRaiseLimits`, `OpSecretsLoosen`) are still asked after `box.profile`, so allowing
`box.profile` alone never allows a loosening. Each of those asks carries the same direction labels, with the
update in `Access.Profile`. `OpSyscallsLoosen` is asked even when the box's filter already allows
the call, because later resolutions start from the profile.

For example, this rule lets a session tighten its own box and nothing else:

```go
func authorize(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
	if a.Op == "box.profile" && !a.Sideways {
		for k, v := range a.TargetLabels {
			if strings.HasPrefix(k, "profile.") && v == "loosen" {
				return isolation.Decision{Verdict: isolation.Deny, Reason: "a session tightens its own box only"}, nil
			}
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	// ... the host's other rules
}
```

An update reconciles the box's filter with the profile, call by call. If the host owner denied a call directly
(`UpdateSyscalls`) that the profile allows, the update allows it again. That is asked as `OpSyscallsLoosen`, even
though the labels say `tighten` (they describe the profile's change, not the filter's).

## Stamps, comparisons and the host's minimum

**A stamp** (`ProfileStamp`: name, revision, hash) names a profile exactly. `Ref()` is `balanced@v0.51`;
`ParseProfileRef` and `LookupProfile` read it back (a bare name is this release's revision). The hash is 16 hex
digits of sha256 over the canonical JSON of the revision's content: its tables, the syscall preset of the same
name, and from v0.51 the revision's item vocabulary. `VerifyStamp(s)` looks the stamp's name up at its revision
here and compares the hash, so a stamp saved by another release, or edited by hand, is refused rather than read as
its name alone. Each refusal is typed:

| Error | Matches | When |
|---|---|---|
| `*ProfileRefError` | `ErrUnknownProfile` | the name is not a profile |
| `*ProfileRefError` | `ErrUnknownProfileRevision` | this release has no such revision (a stamp with no revision is one) |
| `*ProfileHashError` | `ErrProfileHashMismatch` | the hash is not that revision's here (`Want` is) |

**`CompareProfiles(a, b)`** says, per dimension, whether `b` loosens, tightens or keeps `a`
(`ProfileComparison.Dimensions[i].Direction`: `DirectionLoosen`, `DirectionTighten`, `DirectionSame`, with the
items in `Loosened` and `Tightened`), and whether `b` loosens at all (`Loosens`). It reads the profiles' content,
not the ladder: every item's verdict over both revisions' vocabularies (an item a revision lacks is allowed there),
the composed filters call by call (`default` for the calls neither names: paranoid's allowlist), and paranoid's
tight bounds. So `balanced@v0.50` to `balanced@v0.51` is `same` on every dimension, although the hashes differ. It
is symmetric: what `b` loosens past `a` is exactly what `a` tightens past `b`. An errno change between two
denials is neither. It is the same per-item judgement an update's direction labels use.

The zero `ProfileStamp` is **no profile**, and it is the loosest. That is what a Spec with no profile resolves to:
the Spec's own fields, judged by no table. It is not a host default, because there is none. (`HostPolicy.Floor`,
`MaxLimits` and the Filter bind every box, profiled or not, so they are no difference between the two.) So no
profile allows every item, as open does, and is also free of the never-negotiable rules that bind every profiled
box, open's included: the Apply rules (filesystem), the non-native ABI block, which means it needs no filter and
can run on host, landlock and seatbelt (syscalls), and the argv rule (secrets). Moving to it loosens every
dimension the old profile denies something in, plus filesystem, syscalls and secrets by those rules (from
balanced and stronger: every dimension; from open: those three). Moving from it loosens nothing. Any other stamp
is verified first, and a refusal above is its error, a partly set stamp (a name with no revision, a hash alone)
included.

**`HostPolicy.MinimumProfiles`** are the host's floors: refs (`"balanced"`, or `"balanced@v0.50"` to pin a
revision), checked and resolved at `NewLocalHost` (a bad entry names its index). A box must be at least as tight
as every entry: two minimums need not be ordered (a system's and a host's may each loosen the other on some
dimension), so the list is not reduced to one. Every box is compared with each on content, its whole resolution
counted (host, grant, user, project and spec layers, its filter's preset and mode). A box looser than any entry on
any item is refused with `*ProfileFloorError` (`ErrDenied`). Its `Breaches` name each minimum broken, in the list's
order, with the dimensions and items (`Minimums()`, `LoosenedDimensions()` across them):

- at `Acquire` and `Resolve`, so also a `MoveWorkspace` into a looser box (the old box runs on) and a fleet
  member's boxes. A Spec that names no profile is the loosest (above) and breaks every minimum;
- at `UpdateProfile`, on the new resolution and again on an approver's answer (`Decision.Layers`), after
  `box.profile` and before any loosening op is asked, so nobody is asked to approve what the floor refuses. The
  host owner's own update included: the minimum is the host's, not the box owner's, and no approval, grant or
  owner op lifts it. A fleet's forwarded update is judged on the member, so the member's minimums bind it;
- at `UpdateSyscalls`: a loosening that allows a call a minimum denies (beyond what the box's profile already
  runs), or observe, is refused, on the policy as asked and on the policy it would store.

A loosening that stays at or above every minimum is decided as before (a secure box can loosen its secrets to env
under a `balanced` minimum). A host layer (`HostPolicy.Profiles`) that loosens a profile below a minimum makes
every box of that profile refused: the owner's two rules contradict each other, and the refusal says so. An empty
list is no floor.

## Safe readings

Some table cells were ambiguous for a driver. For each, the stricter reading was taken:

- **paranoid on a host without lima** (every Linux host). lima is the only VM kind, so paranoid is unavailable there,
  naming kinds and lima's install tokens. It does not fall back to bwrap or docker. A layer that adds
  `kinds: bwrap` makes it available. With no Kind given, paranoid orders the allowed kinds VM first.
- **paranoid's secrets: "files, removed after first read".** The box agent does not yet remove a secret file after
  its first read. So paranoid denies file secrets as well as env secrets. An override that allows files gets files
  that last for the box's life, and Explain says so.
- **open's "any incl. host" vs the never-negotiable ABI block.** The block is a filter, and host, landlock and
  seatbelt have no box agent to install one. A profiled box always has a filter, so on those kinds the profile is
  unavailable, naming syscalls.
- **loose vs balanced network** ("egress" vs "egress or allowlist"). Both allow egress and allowlists. balanced
  also denies `HostPorts`, because the host's loopback services belong to the host.
- **paranoid's "allowlist only"** means an address allowlist. Domain allow rules are denied: they filter names, and
  every name that shares an address is admitted with it.
- **secure's "no profiling"** is a lock: only the host owner's layer can loosen it. balanced's "by override" is an
  ordinary override.
- **paranoid's "tight, measured"** means memory_max ≤ 8 GiB and pids ≤ 1024 (a layer can raise these), plus
  limits.cgroup Probed on the host that runs the box.
- **"probed, this host only"** holds because the profile is resolved at the host agent that starts the box,
  against that host's own probes. A fleet member resolves the profile itself.
- **secure's "no writable shared mounts outside the tree"** is enforced in two dimensions. Filesystem denies any
  writable mount outside the tree, and caches denies a writable named mount, so a writable named cache needs both
  allowed.
- **"no read-write host cache bind"** (balanced) covers both spellings of one: a raw `Spec.Mounts` entry that is,
  holds or is held by an owner's cache, and a named mount the host owner marked `SharedRW` (the host's directory
  itself, read-write in every box, e.g. the user's warm `~/.cache/go-build`). Both are the caches item `shared-rw`:
  open and loose allow it, balanced and stronger refuse it unless a layer allows it (`override.caches.allow:
  [shared-rw]`). A `SharedRW` mount is also a writable mount outside the tree, so under secure it needs the
  filesystem item allowed too. A box with one never claims `cache.no-poison`.
- **"Outside the tree"** (secure) is judged on the mount's host side (`Src`, symlinks resolved), wherever its `Dst`
  puts it: a writable mount of the tree's parent, or of a host directory placed under the tree, is refused; one of a
  directory inside the tree is not. (Before secreview-4 it was judged as "the tree is under the mount", which let a
  writable `$HOME` through.)
- **A fleet manager's resolved secrets** (its `At: manager` refs, sent as values) are judged by the member's
  profile at Acquire as the Spec's own `SecretRefs` are: paranoid refuses them.
- **"read-only tree, writes via apply"** means `Spec.Tree` (bound read-write) is denied. Push the tree into the box
  instead; its changes come back through Release's Apply, under the never-negotiable rules.
- **`Spec.Cgroup`** (a cgroup owned by someone else) cannot meet a required cap, so it is refused under balanced and
  above. The fix is `CgroupParent` with `Limits`.
- **`loose`'s "defaults"** means the host's defaults (`ScratchMax`, `TmpfsMax`). No cap is filled in for you:
  requiring one names the field and does not imply a value.

## Not built yet

- A move between two fleet members. A fleet box's move goes to the member that holds it, and the new box is
  placed there; a `Spec.Target` naming another member or a pool is refused (`ErrNotImplemented`).
- A grant that reached a box through `UpdateProfile` or the Spec is dropped at its `Expires` (a timer tightens the
  box's filter then, its argument rules included, event `box.grant-expired`), and so is one on a box a keep-boxes
  handover's successor adopted: the successor arms each grant layer's timer again (an overdue one at once). The
  box's next exec is the backstop for either. A box's release stops its timers (boxtimers.go).
