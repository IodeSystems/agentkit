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
