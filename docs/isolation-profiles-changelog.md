# Isolation profile revisions

Every revision of the five isolation profiles (design §20, docs/isolation-profiles.md), oldest first. A revision is
frozen once released: `secure@v0.50` means the same tables in every later release, and its content hash below never
changes (`TestProfileRevisionHashesAreStable`). A change to any profile's tables, or to the syscall preset of the same
name, is a NEW revision, listed here with what it changed and its hashes (`TestTheChangelogListsEveryRevisionAndHash`
checks that every revision and hash is here). A bare name (`balanced`) means this release's revision.

## v0.50

The first revision (Carl approved the table, 2026-12-13).

| profile | hash | what it is |
|---|---|---|
| open | `161c02670d175e5f` | everything a Spec asks for, the host kind included; only the never-negotiable rules bind |
| loose | `5adb995c674c7a1a` | any box kind but host; the internet, never the host's network (full); host data hidden |
| balanced | `f1c8099baa0f6c30` | bwrap, docker or lima; egress or an allowlist, no host ports; fs.git-ro; no read-write host cache; memory_max, pids and cpu_weight required; probed guarantees only; GPU profiling only by an override |
| secure | `8377f00fd77f27a6` | + no network unless an allowlist; no writable mount outside the tree; no writable named mount; memory_high and a scratch bound required; GPU profiling locked to the host owner; secrets as files only |
| paranoid | `0e909a54a30f1883` | lima (bwrap only by an addition); an address allowlist only (no domain rules); a read-only tree (writes through Apply); no caches; memory_max <= 8 GiB, pids <= 1024, limits.cgroup measured; no GPU; no secret |

## v0.51

The tables are v0.50's, unchanged. The vocabulary gains one item: network `unbrokered`, a way in or out of the box
that is not one of its egress broker routes (Network egress or full, a host port, any network rule, allow or deny, a use of an
endpoint, an exposed one). Every profile's network default allows it, so a v0.51 box whose layers do not name it is
the same box as under v0.50. A layer that denies it (`add.network.deny: [unbrokered]`, a tightening) makes the box
broker-only: its default network is none, `Spec.Broker` must name a route, and `net.broker` is required
(docs/isolation-profiles.md "The broker-only network").

From this revision on a revision's hash covers its vocabulary (each dimension's items) as well as its tables and
syscall presets, so adding an item is a change of hash. v0.50's hash was cut before that and is unchanged. A v0.50
profile does not have `unbrokered`: a layer naming it there is refused, naming v0.51.

A bare name (`balanced`) now means v0.51. The decisions are v0.50's, but the stamp differs, so a box acquired by a
bare name records `v0.51` and the hash below.

| profile | hash | what changed |
|---|---|---|
| open | `55e53db930859be1` | network `unbrokered` exists, allowed |
| loose | `f7796602d3763831` | as open |
| balanced | `a6751b977114b712` | as open |
| secure | `c5cfa5d7bc3a408d` | as open |
| paranoid | `48caf9300f3fd27c` | as open |
