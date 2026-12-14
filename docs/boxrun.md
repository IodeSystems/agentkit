# boxrun: heavy commands in a box, under a machine-wide budget

On a shared dev machine every agent session (agentkit's own fix agents,
aw4, dun) runs `go test ./...` at full parallelism, all at once. On 24 cores
that put the load at 110, and every run was slower than it would have been
had they taken turns. `boxrun` makes them take turns, and runs each one in
an agentkit isolation box: dogfooding the layer dun and aw4 build on.

```
go install github.com/iodesystems/agentkit/cmd/boxrun@latest   # or go build ./cmd/boxrun

boxrun -- go test ./...
boxrun -cpus 8 -mem 16G -- go test -race ./isolation/...
boxrun -net egress -- go mod download
boxrun -host-port 5433 -- go test ./store/...   # reach a host postgres at 127.0.0.1:5433
boxrun -nest -- go test ./isolation/...     # a command that makes boxes of its own
boxrun -status
```

Agents and sessions: put `boxrun --` in front of any command that would
use the whole machine (tests, builds, linters). Nothing else changes: the
output streams as it would, and boxrun exits with the command's code.

## What it does

1. **Takes a slot.** There are N slots per machine (default `nproc/4`;
   `BOXRUN_SLOTS` or `-slots`), one `flock` each on
   `$XDG_RUNTIME_DIR/boxrun/slot-<i>`. Every boxrun of the user, in any
   session, shares them. With all taken it prints once
   `boxrun: waiting for a slot (k running)` and waits. A slot frees when its
   holder exits, however it exits: the kernel drops the lock (SIGKILL, OOM
   and a closed terminal included). Processes that pass a different N use
   slots 0..N-1 of the same files. The budget is isolation's
   (`isolation.Slots`, the same files and rules: a host can put its own
   `LocalHost` under it with `LocalHostConfig.Admission`); boxrun holds its
   slot for the whole run, `-host` and `-nest` included.
2. **Makes a cgroup.** `boxrun-<pid>`, beside its own cgroup (else in the
   user manager's `app.slice`), with `cpu.max` = `-cpus` (default 4) and
   `cpu.weight` = `-weight` (default 50, half the kernel's default). The
   weight is work-conserving: on an idle machine a box gets every CPU up
   to its cap; under contention it yields to interactive sessions. The
   box's own cgroup inside it gets `memory.max` (`-mem`, default 8G) and
   `pids.max` (`-pids`, default 4096: threads count).
   With no delegated cgroup v2 it says so and runs without limits; the
   slot still applies.
3. **Runs the command in a bwrap box** (`isolation.LocalHost`,
   `KindBwrap`): the current directory (or `-tree`) is the writable tree,
   GOROOT is bound read-only, GOMODCACHE is a shared read-only named mount,
   and GOCACHE (with `-warm-cache go`, the default) is the host's own
   directory, read-write, as a `SharedRW` named mount (see "The warm
   cache"), `/tmp` is the box's own, `$HOME` is empty but
   for those binds. `-ro`/`-rw` add binds. The main module's local
   `replace` targets (`=> ../sibling`, `=> /abs/path`, read from `go env
   GOMOD` with `go mod edit -json`) are bound read-only at their own
   paths, since a sibling checkout under `$HOME` is otherwise hidden; `-v`
   names each one. A target that is not there fails the run (125) with
   its path before the box starts; one inside the tree is already the
   tree's. go.work files are not read: bind a workspace outside the tree
   with `-ro`. The network is `-net none` by
   default (a loopback of its own: httptest works, the internet does not),
   which is enough for tests with a warm module cache; `GOPROXY=off` is set
   so a missing module fails by name. `-net egress` reaches the internet but
   not the LAN or the host's loopback; `-net full` is the host's network.
   `-host-port N` (repeat it) lets the box reach the host's loopback TCP
   port N at `127.0.0.1:N` (`Spec.HostPorts`), so a DB test reaches a host
   postgres on 5433 without `-net full`'s every host port and the LAN. It
   implies `-net egress` (the forwarding is egress networking's), so the box
   also reaches the internet; with `-net none` asked outright, or with
   `-net full` (which reaches every port already), it is a usage error.
4. **Fits Go to the slot.** `GOMAXPROCS=-cpus` in the box (Go reads CPU
   affinity, not `cpu.max`, and would otherwise run 24 threads into a
   4-CPU quota), and `go test` / `go build` get `-p=-cpus` unless the
   command line or `GOFLAGS` already has `-p`.

The environment is an allowlist (PATH, HOME, USER, locale, TERM, CC/CXX,
every `GO*` and `CGO_*`), not the caller's whole environment: a session's
API keys stay out. `-env NAME` passes another variable.

Exit codes: the command's (128+signal when a signal ended it); 125 when
boxrun could not run it (no box here, the box never started it, a missing
replace target, a command that makes its own boxes without -nest); 2 for a
usage error. SIGINT/SIGTERM: the command gets SIGTERM, then SIGKILL after
3 s, and the box is released either way.

## The warm cache (-warm-cache)

`-warm-cache go` (the default) binds the host's GOCACHE into the box
read-write: a compile in the box lands where the host and every later box
read it, so `boxrun -- go test ./...` is as warm as `go test ./...`.
`-warm-cache none` points GOCACHE at the box's own `/tmp`: every run starts
cold and nothing it builds reaches the host's cache.

The two Go caches are not alike:

- **GOMODCACHE is safe to share, read-only.** It is content-addressed, each
  module is checked against go.sum (and the checksum database) when it is
  first downloaded, and it is never edited in place. A read-only bind cannot
  change what another build reads, and the box keeps `cache.no-poison`.
  It is read-only in the box with either setting (so `go mod download`
  fills it only under `-host`).
- **GOCACHE is the poisonable one.** The build cache has no content
  verification: entries are keyed by a hash of their inputs, and whatever a
  box writes under a key is what every later build with that key links, the
  host's builds included. A shared read-write GOCACHE is a path from one
  box's code into the host's binaries. boxrun runs your own code, which you
  would otherwise run unboxed against the same cache, so the default trades
  that for speed; the box says so by not claiming `cache.no-poison` (`-v`
  prints it). Use `-warm-cache none` for code you do not trust.

The mechanism is isolation's `NamedMount.SharedRW`: an opt-in only the host
owner's `HostPolicy.Mounts` can make (boxrun is the owner of its in-process
host), never a Spec path. Under an isolation profile it is the caches item
`shared-rw`: open and loose allow it, balanced and stronger refuse it unless
a layer allows it.

## No bwrap

`-host` runs the command unboxed: same slot, same `cpu.max`/`cpu.weight`,
and `memory.max`/`pids.max` on a leaf the child is cloned into. Without
`-host` a machine that cannot make a bwrap box (no bwrap, user namespaces
refused) fails with 125 and says to use `-host`; it never falls back by
itself.

## Commands that make boxes (-nest)

agentkit's isolation tests, corrallm's sandbox tests and dun's box tests
start bwrap or docker boxes of their own. In a boxrun box they fail with
`bwrap cannot make a user namespace here`. `-nest` runs such a command
unboxed, like `-host` (the slot, `cpu.max`/`cpu.weight` and the
`memory.max`/`pids.max` leaf all apply), and passes it the environment
its runtime needs besides the allowlist: `XDG_RUNTIME_DIR`,
`XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`,
`DBUS_SESSION_BUS_ADDRESS`, `DOCKER_HOST`, `DOCKER_CONTEXT`,
`DOCKER_CONFIG`, `LIMA_HOME` and every `ISOLATION_*`. boxrun is about
fairness between sessions, not containment; the command's own boxes are
its walls.

Without `-nest` (or `-host`) boxrun spots such a command two ways and
exits 125 with `boxrun: this command makes its own boxes: use boxrun
-nest`:

- up front, for `go test`: a tested package that depends on
  `github.com/iodesystems/agentkit/isolation` in its test build (`go list
  -deps -test`, about 0.5 s; the package patterns are the arguments that
  are not flags or flag values, and `-C`/`-tags`/`-mod`/`-modfile` are
  passed on). It is a safe-side guess: a package that imports isolation
  only for its types is refused too. A `go list` that fails is no answer
  and the run goes ahead;
- after the run, for any command: it failed and its output said
  `cannot make a user namespace`. A command that succeeded keeps its
  code whatever it printed.

Why unboxed and not a nested box: on Ubuntu 24.04
(`kernel.apparmor_restrict_unprivileged_userns=1`) bwrap runs under the
`bwrap` AppArmor profile, which puts every process it starts on the
`unpriv_bwrap` stack, and that profile has `audit deny capability`. A
nested bwrap can still unshare a user namespace but is denied
CAP_SYS_ADMIN in it (`apparmor="DENIED" operation="capable"
profile="unpriv_bwrap" comm="bwrap" capname="sys_admin"`), so it can
mount nothing. No argument of the outer bwrap lifts a profile on its
descendants.

## Cost

About 0.5 s per run at load 150 (bwrap + pasta start, `go env`, release).
`boxrun -- go test -count=1 ./llm/...` took 16.5 s wall at load 106.

## What isolation lacked (the dogfooding findings)

- `Limits` has `cpu.weight` but no `cpu.max`, and puts the weight on the
  box's own cgroup, a leaf with no siblings under its parent, where a
  weight does nothing. boxrun writes both on a cgroup of its own between
  the delegated parent and the box.
- No helper finds or makes a delegated `CgroupParent`: every host
  re-derives it from `/proc/self/cgroup` (isolation's tests and docker.go
  each have their own).
- `KindHost` refuses `Limits` and cgroups, so `-host` cannot go through
  isolation at all and is a plain `os/exec` with `CgroupFD`.
- A named mount cannot be the user's existing build cache, shared and
  writable: shared RW is refused, and an owner-scoped one is a fresh
  subdirectory (a cold cache). DONE: `NamedMount.SharedRW`; boxrun's
  GOCACHE is one (`-warm-cache`).
- There is no nesting knob. `Spec` cannot ask for a box whose processes
  may make boxes of their own, and the bwrap probe does not say whether
  a box's processes could (on an AppArmor-restricted host none can, from
  any bwrap argv: see -nest). The honest shape is a probe `Detail` for
  "nested boxes refused here" plus a docker or lima route for a box that
  must nest. boxrun's `-nest` is unboxed until then.
- There is no machine-wide admission across processes: a `LocalHost` is
  one process's, and `Health`'s pressure numbers are advice. The slot
  budget is boxrun's own. DONE: `isolation.Slots` and
  `LocalHostConfig.Admission` / `CommandOptions.Admission`; boxrun uses
  `isolation.Slots`.
