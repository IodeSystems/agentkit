# Isolation: what a box does not promise

`isolation` confines code through **declared guarantees with a stated basis**
(`Provided.Guarantees`, `Provided.Provenance`, `Provided.Basis`), not a claim
of perfect isolation. Each guarantee's definition is in
`isolation/guarantee.go`; how a box's Spec narrows it is in
`isolation/narrow.go`. This page is the list of known gaps and allowances a
caller weighs before running untrusted code (a security review, 2026-12-13,
measured each). The design doc's §19 is the same list.

## Known gaps / allowances

- **No seccomp.** Every syscall open to an unprivileged user is open in a box.
  **Kernel local privilege escalation is out of scope**: a kernel bug is a host
  compromise.
- **Nested user namespaces are allowed** (bwrap): the code may make its own
  user, network and mount namespaces: the whole unprivileged kernel surface.
- **/sys and the host cgroup tree are visible read-only** (`--ro-bind / /`).
- **Unix sockets.**
  - Abstract (`@/tmp/.X11-unix/X0`, D-Bus): per network namespace. NetNone and
    NetEgress boxes have their own; a **NetFull box reaches the host's**, so
    NetFull does not claim `fs.hide-host-data`.
  - Pathname: /run, /tmp, $HOME and the other hidden directories are empty in
    a box; every host socket outside them that `/proc/net/unix` lists at the
    box's **start** is covered with /dev/null. Still reachable: a socket bound
    after the start, one bound in another network namespace, one bound by a
    relative path, one inside a Mount, Overlay or the Tree you gave the box.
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
  environment, readable by its own uid.
- **Box-authored output**: what Apply and Release hand back (the tree's
  changes) is written by the box; apply it as untrusted data. **Box.Events** is
  driven by the box: a feed, not an audit log.
- **Budgets** (ScratchMax, cache budgets) count a box's bytes whatever mode,
  name or mtime it gives them; `MinAge` still keeps an entry the box keeps
  touching.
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

## A box's own hostname

Every box resolves its own hostname to 127.0.0.1 and ::1 only (an
`/etc/hosts` of its own; docker: `--add-host`), whatever its rules, so tools
that look themselves up (Java's `InetAddress.getLocalHost`, MPI,
`hostname -f`) work in every network mode. It never resolves to the host's
addresses. A tool that asks DNS directly gets the rules' answer.
