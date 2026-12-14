# Isolation on a Mac: lima

On macOS there is no bwrap: a box needs a Linux kernel. `isolation.KindLima`
gets one from a lima VM the **owner** runs, and puts each box in a bwrap box
inside it. The walls are the guest's bwrap (user, pid and mount namespaces,
pasta + nft egress, cgroups); the VM only puts the box on Linux.

agentkit **adopts** an instance; it never makes one. The VM, its image, its
mounts and its provisioning are the owner's, and this page is the template.
The driver only reads the instance (`limactl list --json <instance>`), runs
commands in it (`limactl shell`), and, with `Manage`, starts it when it is
Stopped. It never creates, edits, stops or deletes an instance.

There are two shapes. This page documents both; agentkit drives only the
first.

1. **KindLima**: a host agent on the Mac (a `LocalHost` with `Lima` set) runs
   one box per Acquire, through `limactl shell`.
2. **A host agent in the guest** (aw4): `box-agent serve` as a guest systemd
   user unit, reached from elsewhere over ssh. The Mac runs nothing of
   agentkit's.

## The instance

A template, `agentkit.yaml`. Pin the image (location AND digest), keep
`virtiofs`, and mount only what boxes need:

```yaml
vmType: vz
arch: aarch64           # the Mac's own: an emulated guest is refused
cpus: 4
memory: 8GiB
disk: 40GiB
images:
- location: https://cloud-images.ubuntu.com/releases/resolute/release-20260927/ubuntu-26.04-server-cloudimg-arm64.img
  arch: aarch64
  digest: sha256:63a93bd5a8d76e33b15ceb5daa3657bd79be804748051ab178e643b0f5da22e7
mountType: virtiofs
mounts:
# Where the box-agent binary lives (read-only is enough).
- location: /Users/you/agentkit/bin
  writable: false
# Every Tree and every Mount a box is given must be under a WRITABLE mount,
# at the same path. Read-only mounts carry nothing.
- location: /Users/you/work
  writable: true
containerd:
  system: false
  user: false           # lima would otherwise download nerdctl
provision:
- mode: system
  script: |
    #!/bin/bash
    set -eux -o pipefail
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends bubblewrap passt nftables
    # bwrap and pasta make unprivileged user namespaces, which Ubuntu's
    # AppArmor refuses by default. Either allow them (below), or give bwrap
    # and pasta AppArmor profiles that permit userns (see bwrap's hint).
    echo kernel.apparmor_restrict_unprivileged_userns=0 > /etc/sysctl.d/60-agentkit-userns.conf
    sysctl --system
```

The guest's box-agent is `cmd/box-agent` built for linux at the guest's arch,
static:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o ~/agentkit/bin/box-agent ./cmd/box-agent
```

Then:

```sh
limactl create --name agentkit --tty=false agentkit.yaml
limactl start agentkit
limactl shell --workdir / agentkit -- sudo install -m 0755 /Users/you/agentkit/bin/box-agent /usr/local/bin/box-agent
limactl shell --workdir / agentkit -- /usr/local/bin/box-agent probe
```

(`LimaConfig.AgentPath` may also be the mounted path itself,
`/Users/you/agentkit/bin/box-agent`: a read-only virtiofs mount runs it.)

`box-agent probe` prints the guest's bwrap probe as JSON: it is what
KindLima's guarantees are. `"available": true` with `net.policy` and
`limits.cgroup` in `guarantees` is a fully provisioned guest. The template
above was run on Ubuntu 26.04 (lima 2.2.1, vz, Apple silicon) with the sysctl
route; the AppArmor-profile route is the one bwrap's own hint recommends on a
Linux host, and is not what was measured here.

## KindLima: the Mac's host agent

```go
h, err := isolation.NewLocalHost(isolation.LocalHostConfig{
	AgentPath: "/usr/local/bin/box-agent", // the Mac's own (darwin) box-agent: the root box, other kinds
	Lima: isolation.LimaConfig{
		Instance:  "agentkit",
		AgentPath: "/usr/local/bin/box-agent", // IN THE GUEST: linux, the guest's arch
		Manage:    false,                       // true: start the instance when it is Stopped
	},
})
b, _, err := h.Acquire(ctx, isolation.Spec{Kind: isolation.KindLima, Tree: "/Users/you/work/repo", Network: isolation.NetEgress})
```

- **Probe**: `limactl list --json <instance>`, then `box-agent probe` in the
  guest. A Stopped instance is unavailable with Reason
  `instance <x> is Stopped` and `Detail["vm.state"]`; with `Manage` the probe
  starts it first (`limactl start --timeout 10m0s <x>`) and leaves it running.
  The guarantees are the guest bwrap's, Probed; `Version` is
  `lima <v> / bwrap <v>`; a box's `Provided.Arch` is the guest's.
- **Mounts**: the Tree, every `Mount.Src` and every `Overlay.Lower` must be
  under a writable virtiofs mount of the instance at the same path, else
  `the tree <p> is not under a writable mount of <instance>` (`the mount`,
  `the overlay lower` for the others). Paths are compared as written: a Mac
  symlink (`/tmp` is `/private/tmp`) is not followed, since the guest
  resolves the path, not the Mac.
- **Hidden**: every mount point of the instance is hidden in each box (a
  tmpfs), and the Tree and Mounts are bound back over them. Lima mounts the
  owner's home by default; without this a box would read all of it. So is
  every share the GUEST has mounted that `limactl list` does not report
  (virtiofs, 9p, sshfs, iso9660 in the guest's mountinfo: a provision
  script's mount), read by the guest's `box-agent run`. cloud-init's seed,
  `/mnt/lima-cidata`, is root-only in the guest and under `/mnt`, which every
  box sees empty.
- **Refused**: `HostPorts` (a box's loopback is the guest's), `Image`
  (docker's).
- **The Mac's own addresses**: a guest's connections leave through the Mac's
  sockets (lima's user network is the Mac's hostagent dialing for the
  guest), so a service the Mac binds on `[::]` or `0.0.0.0` answers the
  guest at EVERY address of the Mac, not only at `host.lima.internal`. The
  guest's bwrap reads only the VM's interfaces. So the Mac reads its own (every
  interface's addresses and on-link prefixes: its global v6, a public or
  corporate v4, the LAN's global v6 prefix) at each box's start and sends
  them with the box; the guest's table refuses them after the static ranges.
  The Mac's loopback (`host.lima.internal`, a private address) and its
  private-range addresses were refused before by the static ranges; the
  global and public ones were not (security review, 2026-12-13). As on Linux,
  an address the Mac gains after a box's start is not refused for that box.
  The test that pins it is `TestALimaBoxOnARealInstance` (isolation/lima_test.go),
  on a Mac with `ISOLATION_LIMA_INSTANCE=<inst>` and `ISOLATION_LIMA_AGENT=<guest
  box-agent path>`: it listens on the Mac's 127.0.0.1, requires the GUEST to
  reach it at host.lima.internal first (so a refusal is the box's, not a dead
  path), then requires a NetNone and a NetEgress box to be refused. Run it
  against an instance before an agent on macOS drives it: the Mac's loopback
  is where a relay or a package proxy lives. `TestALimaBoxDoesNotReachTheMacsOwnAddresses`
  (isolation/limah7_test.go, same variables) listens on the Mac's `[::]` and
  requires a NetEgress box to be refused at every Mac address the guest
  reaches it at; `ISOLATION_LIMA_EXTRA_SHARE=<guest path>` also requires a
  share the guest mounted outside lima's config to be empty in the box.
- **Cgroups**: `CgroupParent` and `Cgroup` name the GUEST's cgroup tree.
  `SetLimits` is refused after start, and `Usage` is not measured: the cgroup
  is the guest's.
- **Release**: the guest's `box-agent run` ends the box when its stdin closes
  (the link), releases it with the bwrap driver's checks and sends the
  CleanupReport back; a dirty one taints the Mac's host as any driver's does.
  A helper that ends without a report (the VM gone, the ssh killed) gives a
  report whose checks are all `NotChecked`: neither clean nor dirty.

Every command is an exact argv on limactl's absolute path (PATH, then
`/opt/homebrew/bin`, `/usr/local/bin`), `--tty=false`, a timeout, and an
environment of HOME, USER, a fixed `PATH=/usr/bin:/bin:/usr/sbin:/sbin`
(limactl runs ssh from it) and `LIMA_HOME` when the host agent has it set.

Missing tokens: `bin:limactl` (install lima), `service:lima` (no instance
adopted, or it is not Running), `service:lima-guest` (the guest's box-agent
did not probe, or its bwrap is not available: `Detail["guest.missing"]` has
the guest's own tokens).

## A host agent in the guest (aw4)

The long-lived shape: the guest runs `box-agent serve <socket>`, a LocalHost
whose boxes are bwrap boxes in the guest, as a systemd user unit. A remote
daemon reaches it with

```sh
ssh mac limactl shell --workdir / agentkit -- /usr/local/bin/box-agent dial /run/user/<uid>/agentkit/box-agent.sock
```

as the link of an `isolation.RemoteHost` (`HostAgentServe`/`HostAgentDial`).
(the guest user's uid is the Mac user's). The unit,
`~/.config/systemd/user/agentkit-box-agent.service` in the guest:

```ini
[Unit]
Description=agentkit isolation host agent

[Service]
RuntimeDirectory=agentkit
RuntimeDirectoryMode=0700
ExecStart=/usr/local/bin/box-agent serve %t/agentkit/box-agent.sock
# SIGTERM releases every box before it exits.
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now agentkit-box-agent
sudo loginctl enable-linger "$USER"   # run without a login session
```

Identity is the socket peer's uid; boxes end when the unit stops. In this
shape the Mac runs no agentkit code and KindLima is not used: the guest is
the host.
