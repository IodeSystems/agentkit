# Isolation: what a box does not promise

`isolation` confines code through **declared guarantees with a stated basis**
(`Provided.Guarantees`, `Provided.Provenance`, `Provided.Basis`), not a claim
of perfect isolation. Each guarantee's definition is in
`isolation/guarantee.go`; how a box's Spec narrows it is in
`isolation/narrow.go`. This page is the list of known gaps and allowances a
caller weighs before running untrusted code (four security reviews,
2026-12-13, measured each). The design doc's §19 is the first review's list;
the later reviews' entries are here and in the design sections they touch
(§18, §20 to §22). `plan/v0.50-findings.md` is the ledger of every finding:
fixed (with its commit), accepted (an entry here or in docs/trust.md), or
deferred (`plan/icebox.md`).

## Known gaps / allowances

- **Seccomp narrows, doesn't close, the kernel surface.** It is opt-in
  (`Spec.Syscalls`, presets open, loose, balanced, secure, paranoid: design
  §18). With no policy, every syscall open to an unprivileged user is open in a
  box. With one:
  - the calls it allows are still the kernel's, bugs included;
  - it cannot read paths or struct arguments (which is why clone3 is ENOSYS
    under a clone rule);
  - without seccomp user-notify, enforce reports no per-call denials;
  - in docker, docker's own profile answers first where both deny, with its
    errno (io_uring is EPERM there, not ENOSYS);
  - if the box agent (the listener) dies, trapped calls fail ENOSYS.

  `proc.syscalls` is claimed only after the box's canary. **Kernel local
  privilege escalation is out of scope**: a kernel bug is a host compromise.

  **What the claim rests on.** The box agent installs every filter: each exec
  starts through its trampoline (the agent's own binary, which installs the
  filter on itself and then execs the command), and the agent answers the
  filter's user notifications. So the claim holds only while the box cannot
  change which binary the trampoline is, nor what the agent hears:
  - the agent opens its own executable (`/proc/self/exe`) at its start, before
    any box process ran, and starts every trampoline and canary from that
    descriptor (`/proc/self/fd/N`), never from a path. A review (secreview-3)
    measured why: a filtered exec renamed `/run/isolation` aside, planted a
    script at the agent's path, and every later exec ran unfiltered under
    preset secure, with the claim kept;
  - the agent's directory is a mount of its own and the agent a read-only bind
    on it (bwrap and lima: `/run/isolation`; docker: `/.isolation`, a
    read-only tmpfs, since a docker box is uid 0 on a writable root): neither
    can be renamed, removed or replaced from the box. bwrap's `/run/isolation`
    stays writable for the agent's secrets, facts and memory dirs;
  - the box cannot reach the agent's descriptors or attach to it: the agent is
    non-dumpable;
  - the box cannot attach to a trampoline before its filter is installed. A
    process is dumpable again after an execve, and the trampoline runs
    unfiltered from its execve to the install: a box process that attached then
    (ptrace, process_vm_writev, a write to `/proc/<pid>/mem`, `pidfd_getfd` of
    the listener before it is handed over) could skip the install, or answer
    the trapped calls itself, while the box kept the claim (secreview-4 M8).
    The agent copies its executable once, at the first filtered exec, into a
    sealed execute-only memfd (mode 0111) and starts every trampoline from it:
    a process exec'd from a file it may not read is born non-dumpable (the
    kernel's `fs.suid_dumpable`, 0 or 2; at 1 it stays dumpable). The agent
    execs the copy once first: an LSM may refuse to exec a memfd (Ubuntu's
    AppArmor profile for bwrap does, measured on Ubuntu with kernel 7.0: it
    has no path), and then trampolines start from the agent's own descriptor
    as before, born dumpable. Each trampoline reports what it was born as. The claim then rests on one of:
    the trampoline born non-dumpable, or Yama's `ptrace_scope` 1 to 3 (a box
    process is never the trampoline's ancestor). With neither (an agent with
    CAP_DAC_OVERRIDE reads the copy, `suid_dumpable` 1, the memfd refused, and
    Yama 0 or absent) the box does not claim `proc.syscalls`, whatever the
    policy says of ptrace: a `/proc/<pid>/mem` write is open and write, which no
    filter can deny. The basis says which holds. On a host whose AppArmor
    refuses the memfd (Ubuntu's stock bwrap profile), the claim rests on Yama
    alone: a host with `kernel.yama.ptrace_scope` 0 (Debian's and Fedora's
    default) runs filtered boxes that do not claim `proc.syscalls`. Setting
    it to 1, or an AppArmor profile for bwrap that allows the memfd exec,
    gives the claim back. The copy costs the box the agent binary's size in
    memory (shmem, about 16.5 MB for the stock `box-agent`), for the box's
    life. A box process with CAP_SYS_PTRACE passes every one of these
    checks; no box process holds it;
  - a trampoline that answers with no listener for a filter that traps to one
    is refused (the exec is killed, never run unfiltered);
  - in bwrap and lima the claim needs the canary's calls SEEN by the listener
    (every argument rule's, and at least one denied call's). Only docker may
    claim on a denial ahead of the policy (docker's own profile answers first
    there) together with the filter count. A bwrap box under a filter of its
    host's (bwrap in a container), or on a kernel without user notification
    (before 5.0), does not claim `proc.syscalls`.
- **Processes in one box are not isolated from each other.** Every exec, job
  and workspace of a box runs as the same uid in the same namespaces: one can
  signal, ptrace (where the policy allows it), read the `/proc` and the files of
  another, and change what another reads. A workspace is a working directory
  and its grants, not a wall. Each exec's filter is its own (an exec's
  `ExecSpec.Syscalls` tighten only it), but a looser exec in the same box can
  act on behalf of a tighter one. Put code that must not reach other code in
  another box.
- **Every process the box agent starts is filtered** under the box's policy:
  execs, background jobs and their descendants, workspace execs, and the box's
  stdio MCP servers (the review found these started around the trampoline:
  unfiltered in a box claiming `proc.syscalls`; their denials are recorded
  under the exec id `mcp:<name>`). What runs beside the box, not in it, is
  not: the DNS resolver (outside the box's mount namespace), lima's guest
  helper, and the canary's own unfiltered baseline (the agent's binary, its
  calls fixed).
- **A live policy change** (`UpdateSyscalls`) is one at a time per box, and a
  handover carries the box's live policy, not its Spec's: before, an owner's
  tightening was dropped by the holder's next update in the successor. A box
  handed over without one (an older predecessor) refuses updates. A failed
  first update of a box with no filter leaves the update's policy in place
  (the tighter state) rather than turning the filter off.
- **An approval's `Decision.Until` takes back every loosening it made**
  (secreview-4 H5, H6): a call allowed by name, an argument rule (secure's
  `unshare(CLONE_NEWUSER)` deny overridden), and a switch from enforce to
  observe. Before, the expiry compared base verdicts by name only, so a rule or
  a mode approved for an hour held for the box's life. At its time those calls
  get their verdicts and rules from before the approval back, and the mode is
  enforce again, as the box's owner, under the box's syscall lock; a later
  update's own tightening stays. The end is the box's record, not only a timer:
  every exec applies a due one first (and is refused if it cannot be applied),
  and a keep-boxes handover carries each (`BoxHandover.SysExpiries`); the
  successor sets its timers again, an overdue one at once. A predecessor that
  carried no expiries, whose live policy is looser than the Spec's, may have
  dropped one: the box is adopted with its policy unknown and refuses updates.
  A grant layer's expiry timer is set again by the successor too. A box's
  release stops both kinds of timer (boxtimers.go).
- **An approver's answer** (`Decision.Syscalls`) is refused when it allows a
  call the ask did not, by name OR by an argument rule, or switches to observe
  where the ask kept enforce (secreview-4 H7: it was compared by name only, so
  an answer could add `unshare(CLONE_NEWUSER)`). trustisolation's own check of
  a signed approval (`checkApproved`) takes each asked dimension once (a
  repeated `mode#0` stood in for a dropped exact deny), reads every index
  strictly (`#+1`, `#01` refused), and a grant is not taken before its
  `not_before` (beyond one minute of clock skew).
- **Nested user namespaces are allowed** (bwrap) unless the policy is secure
  or paranoid: the code may make its own user, network and mount namespaces,
  which is the whole unprivileged kernel surface.
- **/sys and the host cgroup tree are visible read-only** (`--ro-bind / /`).
- **Unix sockets.**
  - Abstract (`@/tmp/.X11-unix/X0`, D-Bus): per network namespace. NetNone and
    NetEgress boxes have their own; a **NetFull box reaches the host's**, so
    NetFull does not claim `fs.hide-host-data`.
  - Pathname: /run, /tmp, $HOME and the other hidden directories are empty in
    a box; every host socket outside them that `/proc/net/unix` lists at the
    box's **start** is covered with /dev/null. Still reachable: a socket bound
    after the start, one renamed after its bind (`/proc/net/unix` lists it
    under its old path), one bound in another network namespace, one bound by
    a relative path, one inside a Mount, Overlay or the Tree you gave the box.
    NetNone with no socket-holding Mounts is the tightest setting; only a
    kernel pathname-connect rule (no kernel here has one) would close it.
- **What a box reads about itself, under /run, it can replace.** The box's
  `resolv.conf` and `hosts` are read-only binds, but when they live under
  `/run` (systemd-resolved's stub), the box can rename the directory that
  holds them and write its own (the trick review 3 used on the trampoline,
  which is why `/run/isolation` is a mount of its own). They only steer the
  box's own lookups (which resolver it asks, what its hostname resolves to).
  No guarantee rests on them: the egress chain and the box's resolver decide
  what a lookup or a connection reaches, whatever the file says.
- **NetEgress reaches the internet.** Refused: the private and special ranges
  (RFC 1918, CGNAT, link-local, ULA, multicast, reserved, benchmarking, NAT64)
  and every address of the host's interfaces with its on-link prefix, **as read
  at the box's start** (an address the host gains later is reachable from a box
  already running). A VPN's routed public subnet is reachable as the host
  reaches it. Without NAT64, a v6-only host has no v4 internet in a box.
- **A lima box (macOS) is refused the Mac's addresses as the Mac read them at
  the box's start**, sent to the guest with the box (the guest cannot read
  them: its traffic leaves through the Mac's sockets, so a service the Mac
  binds on `[::]` answers it at every Mac address). Before this, only the
  static ranges stood between a box and the Mac's global v6 and public v4.
  Measured on a Mac whose every address is in a static range: the guest
  reached a `[::]` listener at each, no box did; a Mac with a global address
  was not available to measure the before.
- **bwrap's `net.policy` is a mechanism check**, not a measured refusal: pasta
  and nft are present, and each box's table load fails its start closed. Its
  Basis says so. docker's `net.policy` and `net.domains` are measured.
- **A deny domain rule** blocks a name at the box's resolver only: DNS over
  HTTPS, a direct IP or a resolver on another port walk around it. An
  allowlist (NetNone plus allow rules) is what confines.
- **NetFull reaches everything the host does**, its loopback services and
  abstract sockets included.
- **Writable named mounts are shared** by the owner's boxes (and a label's), so
  they never keep `cache.no-poison` as probed: one box can plant what the next
  reads (a go-build entry). A `Verified` statement keeps it as declared only.
- **Secrets**: never on an argv (a one-shot's reach bwrap through fd 4 of a
  0600 file removed before bwrap runs); in the command they are its
  environment, readable by its own uid. What masking covers, and does not,
  is under "Masking" below.
- **Box-authored output**: what Apply and Release hand back (the tree's
  changes) is written by the box; apply it as untrusted data. **Box.Events** is
  driven by the box: a feed, not an audit log. **Error text on a box link** is
  box-authored too: a box agent's error frames decode as sentinels only (a
  typed error it sends is the sentinel its type matches, a `*ConflictError`
  excepted), and their message is whatever the box wrote. Typed host errors
  are decoded only from a host peer (`ServeHost`/`RemoteHost`).
- **Links in a box's changes** (secreview-4, N13). `ApplyChangesWith` judges
  each link's text, then walks it on the tree as written, one component at a
  time (Lstat, links in the tree followed, 40 at most), and removes the ones
  that resolve out of the tree or into a `.git`: a chain (`s -> .`,
  `bin/app -> ../s/../victim`) is each in the tree as text and leaves it as a
  path. It walks the links ALREADY in the tree too, whenever the apply wrote
  a link or made a directory where there was none (the only changes that can
  turn a walk): `l -> e/../x` landed while `e` was an empty directory, and a
  later apply, from another box perhaps, that makes `e -> .` has its `e`
  removed and refused, since `l` would now reach the tree's parent. An older
  link turned only by a directory the apply made (one where an older link
  was deleted) is removed itself, and reported under its own path. An older
  link the apply's changes do not touch is left as it is, whatever it points
  at (a host's `vendor -> /opt/x`, its own link into `.git`). The re-walk is
  bounded by `ApplyOptions.MaxTreeLinks` (0 = 50000 links, `.git`
  directories skipped unless `Git`): over it every link the apply wrote is
  refused, and a directory it made is not checked against the older links.
  It costs one listing of the tree per such apply, about the Changes scan's
  order: ~21 ms at 3000 files and 750 links, ~1.5 s with a 20000-link,
  60000-directory pnpm-like store (2026-12-13, applylinks.go). A profiled
  box's drop has no tree, so it is stricter on text: no absolute or climbing
  entry name, `..` only leading a target, no climbing link below another
  link of the same changes. An Apply that is not `ApplyChangesWith` gets
  only the profile's text rules (or none, unprofiled), and a host that
  writes links into the tree itself, between applies, should know that the
  next apply walks them as the tree's.
- **Grants and trust asks bind a host instance** (secreview-4). Box ids
  restart at box-1 in every LocalHost instance, so a grant's scope and a
  trust:// ask name `<instance>/<id>` (`LocalHost.Instance()`, carried by a
  handover), and the signed grant names the host that asked
  (`ProfileGrantBody.Host`). A grant layer in a Spec is judged at Acquire with
  the box's id there, and refused if not honoured. A label-scoped grant
  (`label:k=v`) names no host: trustisolation never signs one, and its
  `VerifyGrant` refuses one (the proof must name `box:<instance>/<id>`), but
  a host's own `HostPolicy.VerifyGrant` that honours label grants honours one
  on any host's box with that label. Such a verifier should bind its proof to
  a host, as `ProfileGrantBody.Host` does, or refuse the `label:` scope.
- **Host lifts are the owner's** (secreview-4): `HostPolicy.Remedy` is asked
  only after `host.lift` is allowed (Sideways for a non-owner), one non-owner
  caller files at most `CallerRate` per hour, and a failed run's output is the
  owner's to read.
- **The host's git on a box-written tree** (`fs.git-ro`, `isolation/gitro.go`).
  A box cannot write the tree's git config, hooks, refs or the files that
  redirect git, but the work tree, the index and a linked worktree's gitdir
  are its output, and the host's git reads them. Run git there as
  `isolation.HostGit(ctx, dir, args...)`, or with `isolation.HostGitArgs()`
  before the subcommand: no submodule or nested-repository recursion (git
  would run inside it with the box's config), no `core.fsmonitor`, no hooks
  (a husky tree's are box-written), no `ext::` transport. A driver the
  owner's config defines and the box's `.gitattributes` selects still runs.
  `objects/` is the box's to write (git writes objects there), so
  `objects/info/alternates` and the packs are box-written input to the host's
  git: they redirect what git reads, and are a parser surface, never a
  command. No setting removes it (git must write objects there): what git
  finds in them is the box's output, like the commits it made.
  **Never `git rebase --continue` or `git am --continue`** (nor cherry-pick or
  revert `--continue`) on a box-written tree, including a rebase the HOST
  started: `rebase-merge/`, `rebase-apply/` and `sequencer/` are in the
  gitdir the box writes, and `--continue` runs the todo as it finds it, `exec`
  lines included. Drop the state (`--quit`) and restart the operation from the
  base and commits the host holds.
- **A dropped `fs.git-ro` says why** (`Probe.Narrowed`, and
  `UnmetError.Narrowed` in the refusal of a Require): the config file and key
  (husky's `core.hooksPath=.husky`), or the Mount, that broke it. The config
  reader errs toward dropping: `~user/` and `%(prefix)/` paths are judged
  box-written, and `includeIf` is followed whatever its condition.
- **Budgets** (ScratchMax, cache budgets) count a box's bytes whatever mode,
  name or mtime it gives them; `MinAge` still keeps an entry the box keeps
  touching.
- **Admission slots across a keep-boxes handover** (`isolation.Slots`, design
  §6a): a slot is an flock, which belongs to the open file, and the box's slot
  descriptor is dup'd across the exec with its links, so the successor holds
  the same lock with no gap (`BoxHandover.Slot`). Every carried descriptor is
  close-on-exec from the first step of the adoption, so no child the
  successor forks inherits a slot's lock. A box that came with no slot
  (a predecessor without Admission, or another Dir or N) takes one in the
  successor; when the budget is full it is adopted anyway, on an over slot
  (`<Dir>/over-<i>`, event `box.admission-over`), and counted: every acquire
  needs one more free slot than there are over slots held, so new acquires
  wait until the whole use is under N. The budget can be exceeded only by
  such an adoption, never by a new acquire.
- **Fleet members' `probed` claims are self-reported**: measured by the
  member's own agent, on the member. The manager has the member's word (and an
  Attestor's, where enrollment has one), not a measurement of its own.
- **Fleet Managers sharing a member** (a handover's overlap) see each other's
  boxes only through the member: its Slots are enforced AT the member (an
  Acquire past them is refused, and the Manager places the box elsewhere), and
  no Manager destroys, recreates or terminates a machine, or places a destroy
  box on it, while another Manager's box runs there; that retirement waits for
  the member to say its drain holds no box. A machine whose retirement waits
  takes no box meanwhile.
- **A taint the Store refused** is held by the Manager that took it (it places
  nothing on the machine, whatever reloads) and its save is retried; until a
  save lands, another Manager on the Store, or this one's successor, does not
  see it. A failed Static recreate taints the machine (`Via`
  `recreate-failed`) and keeps its tenants; a Manager that dies mid-recreate
  leaves that taint, for a person to clear.
- **The egress broker** (`Spec.Broker`, docs/isolation-broker.md) keeps a
  credential out of the box, but the box can still use the route for
  anything its methods and paths allow. Masking its answers catches an
  echoed credential, not intent.

  A permit binds the method and path only, never the query or the body.
  Paths are matched as bytes, so case is significant. A keep-boxes handover
  keeps a box's broker (its binding made again in the successor).

  The broker's listener is the box's own only where its network namespace
  is: a bwrap or lima box with network full shares the host's (the guest's),
  so `Spec.Broker` is refused for it at Resolve (`ErrUnavailable`, the reason
  naming it), as for host and landlock. Before (security review 4), any
  process on the host and any other NetFull box called that box's routes
  with its credential, recorded as the box's. docker always has a namespace
  of its own.

  Headers the box sends with "_" in the name are dropped (an upstream's
  CGI/WSGI/Rack layer reads `X_Forwarded_For` as `X-Forwarded-For`), and a
  path that decodes to a control character (`%00`), or to bytes that are not
  UTF-8 (an overlong form), is refused. An upstream that routes on other
  headers than those dropped (docs/isolation-broker.md lists them) should
  not be given a route.

  No profile denies `Spec.Broker`, so a paranoid box can be given a route:
  the host's route table and its Authorizer's `box.acquire` decide which
  boxes get which routes. Since profile revision v0.51 a layer can make a
  box broker-only (network `unbrokered` denied: its routes are its only
  network, and `net.broker` is required; docs/isolation-profiles.md "The
  broker-only network"). Under it every `Spec.Rules` entry is refused, a
  deny one included (a deny domain rule put a docker box on the bridge,
  reachable from the other containers there), and so are `Box.Expose` and
  `Box.Dial`, which no rule decides. `net.broker` is claimed only where its
  conditions hold, never from a declaration, and a fenced docker none box
  keeps no `net.policy` from the `--network none` measurement. What it does
  not cover: a pathname unix socket in a mount, an overlay or the tree is
  file system, not network, and stays a way out. And lima
  boxes take the broker by the same path as bwrap and docker, but its test
  (`broker_lima_test.go`) has not been run on a real instance yet; docker
  is measured (docs/isolation-broker.md's kind table).
- **A host's minimum profiles** (`HostPolicy.MinimumProfiles`,
  docs/isolation-profiles.md "Stamps, comparisons and the host's minimum").
  Every box's whole resolution (every layer, the Spec's own reasons, its
  filter's preset and mode) is compared with every minimum's tables on
  content, at Acquire and Resolve (so a move's new box and a fleet member's
  boxes), at UpdateProfile (the asked layers and an approver's answer) and
  at UpdateSyscalls (the policy asked and the policy stored). Looser on any
  item is `*ProfileFloorError` (`ErrDenied`), whoever asks or approves: the
  host owner's own update, a trust grant and a fleet approver's Allow
  included, and the loosening's op is not asked. What it does not cover: a
  box handed over to a successor host is adopted with the profile it has, not
  judged against the successor's minimums; and a Spec with no profile is
  refused outright (it is the loosest) rather than given a minimum.
- **Moving a workspace** (`MoveWorkspace`, design §22). B's Acquire is the
  caller's: a mover who is not the box's owner is asked every op of it
  (acquire, secrets, resources) Sideways, and may not give B a secret,
  resource, lease, named mount or broker route A did not have. B is still
  the owner's box. Through a fleet Manager the same holds for manager-resolved
  secrets, which the member never sees as refs: the Manager records a box's
  manager refs and refuses a Sideways mover's ref the old box did not carry
  (an adopted box's are unknown, so such a mover carries none), and asks the
  rest Sideways as the owner's. What A's box wrote into a `.git`, and its escaping links,
  are never carried; an entry the rules refuse goes to B only when it is
  byte for byte what the host pushed (the host's own record, never the box
  agent's word). A keep-boxes handover carries that record
  (`BoxHandover.Pristine`: hashes only, 64 bytes an entry, at most 131072 per
  box); past the cap, or a carry that does not parse, the successor's move
  refuses what it lacks (never launders it). `MoveReport.Jobs` and `Refused` are
  box-authored (capped at 256 and 1000). A moved entry is judged by the
  never-allowed rules one entry at a time, without the changeset rule a
  profiled Apply has (a climbing link below another link of the same
  changes): B's unpack writes nothing through a linked parent, and every
  entry reaches the host only through B's release's Apply, which judges it
  again (and `ApplyChangesWith` walks it on the tree, with the links already
  there). The digest that proves a copy landed whole sums each entry's type,
  name and content, not its mode bits. Through a fleet Manager, a move (and a
  profile update) is forwarded to the member that holds the box and judged
  there; its loosenings are asked of the fleet's Authorizer, as the caller,
  relayed from the member while the call is in flight (a member host with an
  Authorizer of its own, not `fleet.ManagerDecides`, decides them itself). A
  relayed ask is answered only if the kind of call in flight can produce its op
  (a host.syscalls relays a syscalls loosening, never a move's), and carries
  the call's own `resubmit_of` from the Manager's record, never the member's
  word. The
  new box stays on that member: a move between members is not built, and a
  `Spec.Target` elsewhere is refused (`ErrNotImplemented`).

## Masking

**What it is for: accidental spillage, not intentional exfiltration.** A
process that holds a secret can always encode it in a form no masker knows.
The controls for intent are which secrets a box gets at all (deliver a value
only to the box that needs it) and trust's consent. Masking catches the
mistakes: a token a build prints in a debug line, a `.env` one exec wrote and
another cat'd, a file secret's trailing newline, a PEM printed on a pty, an
argv in a job list, a refused DNS name that quotes a value. The algorithm is
`agentkit/secretmask`, one copy shared by isolation and trust.

**What is covered.** Each box has one masker, its record's. Every value
delivered in the box joins it for the box's life: the box's own Secrets and
SecretFiles, a workspace grant's, a resource's, each exec's Secrets and
SecretFiles (resolved SecretRefs included). It is applied, with the WHOLE
set as it stands at each write, to:

- every exec's stdout and stderr, in the box and in its workspaces (so a job's
  ring, its Job replay and a stray's ring), before anything is written or
  kept;
- `JobInfo.Argv`, `Name` and exit reason, in Jobs and every event carrying
  one (a stray's argv, read from /proc, holds its exec's expanded values; the
  host's `job.drop-kill` to OnEvent is the box's masked copy);
- every string field of every event in the box's record, at any depth (by
  reflection: a field added later is masked without anyone remembering to);
  `box.record` returns that masked copy and it is what the host hands
  OnEvent for a resolver's `net.dns-deny`. When the box cannot answer (it is
  ending), the refused name is withheld from OnEvent rather than sent in
  clear.

The forms caught, per value:

- the value; the value less trailing whitespace (`$(cat f)` drops a file
  secret's newline); the value less whitespace at both ends (a pasted value's
  leading space or newline);
- for a multi-line value: its CRLF form (a pty's ONLCR), its LF form, and each
  line of 8 bytes or more, trimmed (a key printed a line at a time);
- for each whole-value form of 8 bytes or more (not the lines):
  - its base64, standard and URL alphabets, padded or not, and
    `echo "$S" | base64`'s prefix;
  - its base64 at any offset in a larger blob (for each 3-byte alignment the
    groups that hold the value's bytes alone): `curl -v -u user:$TOKEN`'s
    `Authorization: Basic` line whatever the user's length, a value inside a
    k8s Secret's or a dockerconfigjson's base64. At most two bytes at each end
    of the value show, encoded with their neighbours' bits;
  - its JSON string escaping less the quotes, when it differs
    (encoding/json's, with and without HTML escaping, and with `/` as `\/`):
    a PEM in a service-account key file;
  - its URL-escaped forms (query and path escaping).

The per-line forms over-mask: a delivered key's line such as
`-----BEGIN RSA PRIVATE KEY-----` is masked wherever it appears, in any key
or document. Harmless (the line is not secret), and the price of catching a
key's body lines printed one at a time.

A value split across writes is caught (a carry-over is held back while it
could start a form). On a pty that carry is written anyway after 50ms with no
more output, so a prompt that ends in what could start a value (a `$ ` when a
value starts so) shows while the shell waits for input; a value printed with a
pause of 50ms or more inside it (typed at an echoing prompt) then goes out in
two parts, neither caught. Pipes keep the carry until the next write or the
exit. Once an exec's output has finished (its carry-over flushed), later
writes from a straggler are dropped, so a value cannot be completed after the
flush. `secretstore.File` delivers a file less ONE trailing newline, as
`op read --no-newline` does.

`ExecSpec.NoMask` leaves out of that exec's own streams only the values it
alone brought; the record and listings are masked regardless.

**What is not, and the allowances:**

- **Encodings it does not know:** hex, shell escaping, a JSON writer's
  other escapes (`\u002d` for every byte, `\uXXXX` for non-ASCII), gzip or
  any compression, rot13, a reversed or re-cased value, a value cut in two by
  the process itself, base64 wrapped across lines (`base64` wraps at 76
  columns: a value over 57 bytes), the base64 of an encoding (base64 of a
  JSON-escaped value), and the one or two bytes at each end of a value inside
  base64 (`echo "$S" | base64`'s last group, a blob's alignment).
- **Not retroactive:** output written before a value was delivered is not
  rescanned (a value delivered while a job runs is masked from then on).
- **Short values over-mask.** A value under 8 bytes is masked raw only, and
  every occurrence of it in ordinary output becomes `***` (a 4-character
  password masks that word everywhere in the box). A whitespace-only value
  is not masked at all (it would replace every space or newline). Lines of a
  multi-line value under 8 bytes are not forms of their own (a JSON file's
  `}`), so a short line printed alone is not caught.
- **Masking is an oracle.** A `***` in the output says the text there was a
  delivered value. Where the output's producer does not hold the secret
  (an exec that echoes input from outside the box, a server returning a
  guess), anyone who can choose that input can confirm a guess of a whole
  value, of a multi-line value's line, or of a value less two bytes at
  either end (the base64 forms). Masking every exec with the box's whole
  set (above) makes every exec in the box such a producer for every value
  in it. It confirms guesses; it does not leak a value's bytes.
- **Two secrets that overlap** in the output are masked as their union, one
  `***`: no part of either shows. Two that are adjacent, or a secret next to
  text that happens to start another's form, are masked as two runs; the
  boundary between them is visible.
- **fs and tree.changes are not masked.** A value a process writes to a
  file comes back in clear through `fs.*` reads and the tree's changes
  (Apply, Release): treat both as holding whatever the box held. Only the
  SecretDir is refused to fs.*.
- **A one-shot Command does not mask** (no box agent): its output is the
  caller's pipe, as it was before isolation.
- **A one-shot's secrets file:** the `--args` file of a bwrap one-shot's
  ExecSpec.Secrets is 0600 in a 0700 scratch, removed by the box's first
  shell before bwrap runs, and by the one-shot at a failed Start, at
  Bootstrap and at Release. A crash of the host process between preparing
  the box and that shell's removal leaves it in the dead box's scratch until
  the scratch reaper removes the directory (pasta closes every inherited fd
  above 2, so a pipe or memfd cannot carry it). NUL is refused in every env
  and secret entry: the file is NUL-separated, and a NUL once added bwrap
  arguments.

## Changing a running box's limits

`Box.SetLimits` is decided by **direction**. Lowering any field is
`box.setlimits` (OpSetLimits); raising any field above the box's current
limits (a request that raises one and lowers another included) is
`box.raise-limits` (OpRaiseLimits): the owner's own call passes, anyone
else's is Sideways (refused with no Authorizer), and a fleet member's Ceiling
is asked it. The Access names the direction itself: for each changed field,
`TargetLabels` has `limits.<field>` = `raise`|`lower`, `limits.<field>.from`
and `limits.<field>.to` (`max` = unlimited), so a policy can deny raises to a
session without parsing `Target`; a box's own labels under `limits.` are
dropped from that Access. Refused whoever asks: a value above the host's
`HostPolicy.MaxLimits` (an Acquire asking more, or leaving a ceilinged field
unlimited, too), and a `MemoryMax` under which the box's memory tmpfs no
longer has its headroom (`size <= MemoryMax - max(256 MiB, MemoryMax/10)`:
the ENOSPC-not-OOM claim in `limits.cgroup`'s Basis). No call removes a limit
(0 leaves a field as it is). Each attempt is a `box.setlimits` host event
with the per-field from/to.

## A box's own hostname

Every box resolves its own hostname to 127.0.0.1 and ::1 only (an
`/etc/hosts` of its own; docker: `--add-host`), whatever its rules, so tools
that look themselves up (Java's `InetAddress.getLocalHost`, MPI,
`hostname -f`) work in every network mode. It never resolves to the host's
addresses. A tool that asks DNS directly gets the rules' answer.
