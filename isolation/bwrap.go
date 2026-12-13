package isolation

// The bwrap + pasta kind: aw4's local sandbox (aw4/internal/sandbox) as
// mechanism, its policy (which tool dirs, which proxies, which env) left to
// the caller's Spec.
//
// One box is pasta (a network namespace: egress, no route to the host's
// loopback or its own addresses except Spec.HostPorts, DNS answered by pasta
// at dnsAddr) around bwrap (user, pid and mount namespaces; a new session;
// dies with its parent), around the command:
//
//   - / read-only; /dev and /proc the box's own;
//   - /home, /run, /tmp, /mnt, /media, /srv, /var/tmp and $HOME emptied
//     (tmpfs), plus Spec.Hide; /tmp is the box's own scratch, on disk,
//     holding BoxHome (/tmp/home, BaseEnv's HOME) and its .cache;
//   - resolv.conf rebound (it is often a link into /run, which is hidden):
//     pasta's DNS address for egress, the host's real file for full;
//   - Spec.Mounts, then Spec.Overlays (a read-only lower, a tmpfs upper of
//     the box's own: overlayfs makes two mounts sharing an upper undefined,
//     and a box per command runs many at once), then the tree read-write,
//     then its git protections (gitBinds);
//   - the environment cleared, then Spec.Env, ExecSpec.Env, ExecSpec.Secrets
//     (those through a file bwrap reads on fd 4, never on an argv:
//     secretArgsFile).
//
// Inbound forwarding is OFF in both directions (-t none -u none): pasta's
// default "auto" would publish every port a box listens on to the host's
// interfaces, the LAN included. Box to host goes through Box.Dial.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// dnsAddr is where pasta answers DNS inside an egress box, forwarding to the
// host's resolver.
const dnsAddr = "169.254.53.53"

// hiddenDirs are the top-level directories every bwrap box sees empty, when
// the host has them.
var hiddenDirs = []string{"/home", "/run", "/tmp", "/mnt", "/media", "/srv", "/var/tmp"}

type bwrapDriver struct{}

func init() { Register(bwrapDriver{}) }

func (bwrapDriver) Kind() Kind { return KindBwrap }

// Probe: bwrap on PATH and able to make a user namespace (Ubuntu 24.04's
// AppArmor refuses one by default); pasta and /dev/net/tun for net.policy;
// cgroup v2 for limits.cgroup.
func (d bwrapDriver) Probe() Probe { return d.probe(true) }

// Reprobe is the probe at box start: the same checks but the throwaway
// user namespace, which the box's own start makes (and fails closed on).
func (d bwrapDriver) Reprobe() Probe { return d.probe(false) }

func (bwrapDriver) probe(userns bool) Probe {
	p := Probe{Kind: KindBwrap, Implemented: true, StartCost: 100 * time.Millisecond}
	if runtime.GOOS != "linux" {
		p.Reason = "bwrap is Linux's"
		return p
	}
	path, err := exec.LookPath("bwrap")
	if err != nil {
		p.Reason = "bwrap (bubblewrap) is not installed"
		p.Missing = []string{"bin:bwrap"}
		return p
	}
	if v, err := bwrapVersion(path); err == nil {
		p.Version = v
	}
	if !userns {
		// checked by the box's own start
	} else if out, err := exec.Command(path, "--unshare-user", "--ro-bind", "/", "/", "true").CombinedOutput(); err != nil {
		p.Reason = "bwrap cannot make a user namespace here: " + strings.TrimSpace(string(out))
		p.Missing = []string{"kernel:userns"}
		if b, _ := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); strings.TrimSpace(string(b)) == "1" {
			p.Reason += " (AppArmor restricts unprivileged user namespaces)"
			p.Missing = append(p.Missing, "sysctl:kernel.apparmor_restrict_unprivileged_userns")
		}
		return p
	}
	p.Available = true
	p.Guarantees = []Guarantee{GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GEnvClean, GLinuxSame}
	// net.policy needs pasta (the netns, no route to the host's loopback,
	// no published listeners) AND nft: pasta carries the box's connections
	// out through host sockets, so without the netns firewall (egressRules)
	// the LAN (the router, a VPN's subnet) is reachable. Without nft egress
	// still runs, and a policy that requires net.policy fails closed.
	_, perr := exec.LookPath("pasta")
	_, terr := os.Stat("/dev/net/tun")
	if perr != nil {
		p.Missing = append(p.Missing, "bin:pasta")
	}
	if terr != nil {
		p.Missing = append(p.Missing, "dev:/dev/net/tun")
	}
	switch {
	case perr != nil || terr != nil:
		p.Detail = map[string]string{"net.policy": "needs pasta (passt) and /dev/net/tun"}
	case findNft() == "":
		p.Missing = append(p.Missing, "bin:nft")
		p.Detail = map[string]string{"net.policy": "needs nft (nftables): without it egress leaves the LAN reachable"}
	default:
		p.Guarantees = append(p.Guarantees, GNetPolicy)
		p.Basis = map[Guarantee]string{GNetPolicy: bwrapNetPolicyBasis}
	}
	// Claimed per box, only where a cgroup is placed (forSpec).
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		p.Guarantees = append(p.Guarantees, GLimitsCgroup)
		if p.Basis == nil {
			p.Basis = map[Guarantee]string{}
		}
		p.Basis[GLimitsCgroup] = memoryLimitBasis
	} else {
		p.Missing = append(p.Missing, "kernel:cgroup2")
	}
	// The host's GPUs (gpu.go): facts always, dev.gpu claims when the
	// driver is whole; a box claims them only after its own check.
	hostGPUs.probeGPUs(&p, false)
	// The runtime dir a memory named mount lives in: its size and linger
	// (medium.go).
	memoryProbeFacts(&p)
	// Every claim above is checked here, now: most by a measurement (the
	// user namespace above), net.policy and limits.cgroup by the presence
	// of their mechanism, which each box's start then relies on and fails
	// closed without; their Basis says so.
	p.Provenance = probedAll(p.Guarantees)
	return p
}

// bwrapNetPolicyBasis is what stands behind bwrap's net.policy: a check of
// the mechanism, NOT a measured refusal (docker's probe connects to a
// host listener through a real table; dnsprobe.go measures net.domains).
// The table's content is this package's (egressChain, netRejects), not
// read back from the netns.
const bwrapNetPolicyBasis = "mechanism checked, not measured by a connect: pasta, /dev/net/tun and nft are present here; " +
	"each egress box loads its nft table (egress.nft) into its own netns before bwrap runs, and a failed load fails the box's start; " +
	"the table refuses the private and special ranges and the host's own addresses and on-link prefixes as read at the box's start"

// recheck: a kept probe's net.policy rests on nft, which a box's start
// does not require (without it egress runs, LAN open): an egress box looks
// it up again. Everything else the probe claims, the start finds again or
// fails on.
func (bwrapDriver) recheck(spec Spec, p Probe) bool {
	if netOf(spec) == NetEgress && slices.Contains(p.Guarantees, GNetPolicy) {
		return findNft() != ""
	}
	return true
}

// hostFacts is what a box's argv depends on from the host: read per box, so
// a test can set them.
type hostFacts struct {
	bwrap, pasta string
	// agent, for Start, is the box agent's binary, bound at agentInBox.
	agent string
	// nft is the netns firewall; "" leaves egress with the LAN open (and
	// the probe then does not claim net.policy).
	nft string
	// nets is what the table refuses beyond the static ranges: the host's
	// addresses and on-link prefixes, read at the box's start (hostnets.go).
	nets     hostNets
	home     string
	uid, gid int
	// resolv is where /etc/resolv.conf really is.
	resolv string
	hidden []string
	// hosts is where /etc/hosts really is ("" when the host has none): the
	// box's own (hostsfile.go) is bound there.
	hosts string
	// sockets are the host's pathname unix sockets at the box's start,
	// covered unless a hidden directory holds them (hostsockets.go).
	sockets []string
	// tmpfsSize is each tmpfs's --size (0: unsized: no --size here, or
	// TmpfsMax negative).
	tmpfsSize int64
	// scratchMem, when positive, makes /tmp a tmpfs of that hard size
	// (Spec.ScratchMedium memory, medium.go) instead of the disk scratch.
	scratchMem int64
	// dnsConf, when set, makes a box with domain rules: pasta whatever the
	// preset, and the box resolver (the agent's dns mode, with this config
	// file) between the table's load and bwrap (dnsguard.go).
	dnsConf string
	// mapLoopback is pasta's --map-host-loopback: a NON-private address
	// that is the host's loopback, for the net.domains measurement and the
	// tests (a listener the box can reach that no private-range reject
	// stands in front of). "" in every real box.
	mapLoopback string
}

func readHostFacts(net Network) (hostFacts, error) {
	gap := func(r string) error { return &UnavailableError{Kind: KindBwrap, Reason: r} }
	h := hostFacts{uid: os.Getuid(), gid: os.Getgid()}
	var err error
	if h.bwrap, err = exec.LookPath("bwrap"); err != nil {
		return h, gap("bwrap (bubblewrap) is not installed")
	}
	if net == NetEgress {
		if h.pasta, err = exec.LookPath("pasta"); err != nil {
			return h, gap("pasta (passt) is not installed; egress-only networking needs it")
		}
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			return h, gap("pasta needs /dev/net/tun")
		}
		h.nft = findNft()
		h.nets = readHostNets()
	}
	if h.home, err = os.UserHomeDir(); err != nil {
		return h, gap("no home directory to hide: " + err.Error())
	}
	if h.resolv, err = filepath.EvalSymlinks("/etc/resolv.conf"); err != nil {
		h.resolv = "/etc/resolv.conf"
	}
	for _, d := range hiddenDirs {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			h.hidden = append(h.hidden, d)
		}
	}
	h.sockets = readHostSockets()
	if p, err := filepath.EvalSymlinks("/etc/hosts"); err == nil {
		h.hosts = p
	}
	return h, nil
}

// egressRules is the box netns's firewall for NetEgress with no allow
// rules and no host addresses (prototyped in aw4, 2026-12-12): loopback
// (pasta's -T forwards) and pasta's DNS address, port 53 only, pass; the
// reject ranges (netRejects, hostnets.go) are refused, v4 and v6; the
// rest (the internet) passes. Measured: the router and the office VPN
// hosts refused, 1.1.1.1:443 open, a forwarded 127.0.0.1 port open. A
// rules FILE: nft's one-line form of this did not parse. A real box's
// table also refuses the host's own addresses and on-link prefixes, read
// at its start (egressTable(allow, readHostNets())).
var egressRules = egressTable(nil, nil)

// egressTable is the firewall with the spec's allow rules (nftAllow) ahead
// of the reject ranges and the host's nets: they are the only way through.
func egressTable(allow []string, host hostNets) string {
	return egressTableWith([]string{"ip daddr " + dnsAddr + " meta l4proto { tcp, udp } th dport 53 accept"}, allow, host)
}

// egressTableWith is the table with pass (the box's resolver: pasta's DNS
// address here, the container's nameservers for docker) after loopback and
// before the allow rules. One table, two drivers: the reject ranges are
// written once.
func egressTableWith(pass, allow []string, host hostNets) string {
	var b strings.Builder
	b.WriteString("table inet box {\n\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n")
	for _, l := range egressChain(pass, allow, host) {
		b.WriteString("\t\t" + l + "\n")
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// egressChain is the chain's rules in order: what a read-back compares
// against (docker.go).
func egressChain(pass, allow []string, host hostNets) []string {
	out := append([]string{`oif "lo" accept`}, pass...)
	out = append(out, allow...)
	return append(out, netRejects(host)...)
}

// nftAllow turns a spec's Rules into nft accept lines. bwrap enforces ONE
// form: egress, allow, an IP or CIDR, optional ports and proto (aw4's
// AW4_SANDBOX_ALLOW_NET: a LAN database, a dev server). Every other form
// (deny, ingress, a domain, "lan", "loopback", box:, endpoint:) is refused,
// never run unenforced: a rule the box does not keep is worse than none,
// because the caller believes it.
func nftAllow(rules []Rule) ([]string, error) {
	var out []string
	for _, r := range rules {
		if r.Dir != "egress" || r.Action != "allow" {
			return nil, fmt.Errorf("only egress allow rules are enforced, not %s %s", r.Dir, r.Action)
		}
		if len(r.QTypes) > 0 {
			return nil, fmt.Errorf("rule %s: QTypes are a domain rule's", r.To)
		}
		var ipn *net.IPNet
		if _, n, err := net.ParseCIDR(r.To); err == nil {
			ipn = n
		} else if ip := net.ParseIP(r.To); ip != nil {
			bits := 128
			if ip.To4() != nil {
				ip, bits = ip.To4(), 32
			}
			ipn = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		} else {
			return nil, fmt.Errorf("rule destination %q is not an IP or CIDR (domains, lan, loopback, box: and endpoint: are not enforced by bwrap)", r.To)
		}
		fam := "ip6"
		if ipn.IP.To4() != nil {
			fam = "ip"
		}
		ports, err := portMatch(r)
		if err != nil {
			return nil, err
		}
		line := fam + " daddr " + ipn.String() + ports
		out = append(out, line+" accept")
	}
	return out, nil
}

// findNft is nft on PATH, or where distros install it (sbin is often not
// on a user's PATH).
func findNft() string {
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// newScratch is a box's own directory on the host: its /tmp, its
// overlay uppers, resolv.conf and the egress firewall rules, under root
// (scratch.go: on disk, with its lock held for the box's life).
func newScratch(root, table string) (string, *os.File, error) {
	dir, lock, err := makeScratch(root)
	if err != nil {
		return "", nil, err
	}
	fail := func(err error) (string, *os.File, error) {
		lock.Close()
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	// The box's /tmp, with BaseEnv's HOME and its cache dir made here, on
	// the host's disk: a bwrap --dir would do the same, but only for a box
	// whose /tmp no Mount replaces, and a failed one is a bootstrap failure.
	if err := os.MkdirAll(filepath.Join(dir, "tmp", strings.TrimPrefix(boxCache, "/tmp/")), 0o700); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "egress.nft"), []byte(table), 0o600); err != nil {
		return fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resolv.conf"), []byte("nameserver "+dnsAddr+"\n"), 0o600); err != nil {
		return fail(err)
	}
	return dir, lock, nil
}

func (d bwrapDriver) Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error) {
	b, err := d.prepare(spec, ex, "")
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, b.argv[0], b.argv[1:]...)
	b.setup(cmd)
	// The host owns the Wait, so whether the leader is reaped is asked of
	// os.Process at each kill (hostWaitedLeader): a Cancel or Kill before
	// the reap signals the group, one after it does not (group.go).
	cmd.Cancel = func() error { return b.kill(cmd) } // the whole box, not pasta alone
	one := &OneShot{Cmd: cmd, Kill: func() error { return b.kill(cmd) }}
	// The secrets file (secretArgsFile) is removed by the box's first
	// shell before bwrap runs; on every path where that shell did not get
	// there (Start failed, the shell died first) it goes here, at once,
	// not at Release.
	dropSecrets := func() { _ = os.Remove(filepath.Join(b.scratch, secretArgsFile)) }
	one.unstarted = dropSecrets
	var bootOnce sync.Once
	var bootErr error
	one.Bootstrap = func() error {
		if cmd.ProcessState == nil {
			return errors.New("isolation: Bootstrap is read after the command has exited")
		}
		dropSecrets()
		bootOnce.Do(func() { bootErr = bootstrapOf(cmd.ProcessState, b.status()) })
		return bootErr
	}
	one.Release = func() (Usage, CleanupReport, error) {
		dropSecrets()
		if cmd.ProcessState != nil {
			_ = one.Bootstrap() // read the status before the scratch goes
		}
		// After the host's Wait the leader's pid may be another's: the
		// release signals and matches the group only as group.go allows.
		if cmd.Process != nil {
			b.marks.setLeader(hostWaitedLeader(cmd.Process))
		}
		return b.release(cmd.Process != nil)
	}
	return one, nil
}

// agentInBox is where a box agent's binary is bound: /run is a tmpfs in
// every box (hiddenDirs), so the mount point is the box's own.
const agentInBox = "/run/isolation/agent"

// prepared is a box made ready to run: its argv, scratch and cgroup, and
// what its release checks (reap.go).
type prepared struct {
	argv    []string
	scratch string
	cg      *boxCgroup
	marks   *boxMarks
	// lock is the scratch's lock, held until it is removed (scratch.go).
	lock *os.File
	// events is the box resolver's event FIFO ("" without domain rules),
	// evf the host's end of it, held open read-write from before the box
	// starts (so the resolver's open never waits, and a read never sees
	// EOF while the box lives); closed at release.
	events string
	evf    *os.File
	ev     netEvents
	// control is the resolver's control FIFO, ctlf the host's end (flush
	// requests: netEvents.control), opened and closed with evf.
	control string
	ctlf    *os.File

	killOnce sync.Once
	killed   int

	once sync.Once
	use  Usage
	rep  CleanupReport
	rerr error
}

func (b *prepared) status() string { return filepath.Join(b.scratch, "status") }

// setup is the host-side process: pasta and bwrap need nothing from the
// environment (the command's is set by --clearenv and --setenv), and it
// starts inside the box's cgroup and in a process group of its own.
//
// The group is what a kill must reach. The process this package starts is
// pasta (egress) or the outer bwrap; killing it alone (CommandContext's
// default) left the outer bwrap, pasta's child, reparented to init and
// running, with the command inside it (measured: a canceled one-shot's
// sleep outlived its test). The outer bwrap stays in this group; the inner
// one (--new-session) follows it by --die-with-parent, and its pid
// namespace takes the rest. With a cgroup, cgroup.kill reaches all of it
// anyway.
func (b *prepared) setup(cmd *exec.Cmd) {
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if b.cg != nil {
		intoCgroup(cmd.SysProcAttr, b.cg.fd)
	}
}

// kill ends the whole box: its process group, and its cgroup when the box
// owns it. A borrowed cgroup (Spec.Cgroup) is never cgroup.kill'ed: it
// holds the caller's own processes, and the kill would take them too; the
// box's pid namespace takes what the group kill misses. A OneShot's
// leader is named here on first use (its Process exists only once the host
// started it); a Start's was named at its start.
//
// The first kill counts what it is about to end (CleanupReport.Killed) and
// learns the box's namespaces while there is still a process to read them
// from.
func (b *prepared) kill(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	b.marks.setLeader(hostWaitedLeader(cmd.Process))
	return b.end()
}

// end signals the box: its group, while the group's id is provably still
// the box's (boxMarks.signal, group.go: never once the leader is reaped
// and no recorded member holds the id), and its own cgroup.
func (b *prepared) end() error {
	b.killOnce.Do(func() {
		b.marks.learn()
		b.killed = len(b.marks.members())
	})
	err := b.marks.signal(syscall.SIGKILL)
	if b.cg != nil && !b.cg.adopted {
		err = b.cg.kill()
	}
	return err
}

// release ends what is left of the box (end: a one-shot released while
// its command still runs is killed, not left), removes its cgroup (when it
// owns it) and scratch, then checks (reap.go): is anything of the box still
// running, is anything it made still on disk. Once: a second call returns the first's
// report and error. The error wraps ErrDirty only when a check ran and
// failed; ErrCgroupUnused (a replaced SysProcAttr) is an error, never dirt.
func (b *prepared) release(started bool) (Usage, CleanupReport, error) {
	b.once.Do(func() {
		var errs []error
		owned := b.cg != nil && !b.cg.adopted
		if started {
			_ = b.end()
		}
		b.marks.learn() // what is still alive names its namespaces
		if b.cg != nil {
			var err error
			if b.use, err = b.cg.release(started); err != nil {
				errs = append(errs, err)
			}
		}
		left := b.marks.settle()
		if b.evf != nil {
			_ = b.evf.Close()
		}
		if b.ctlf != nil {
			_ = b.ctlf.Close()
		}
		scratchBytes := dirBytes(b.scratch)
		if err := removeScratch(b.scratch); err != nil {
			errs = append(errs, err)
		}
		if b.lock != nil {
			b.lock.Close()
		}
		r := CleanupReport{Killed: b.killed, Reaped: len(left) == 0, ScratchBytes: scratchBytes}
		if _, err := os.Lstat(b.scratch); errors.Is(err, os.ErrNotExist) {
			r.ScratchRemoved = true
		} else {
			r.PathsLeft = append(r.PathsLeft, b.scratch)
		}
		if owned {
			if _, err := os.Lstat(b.cg.dir); errors.Is(err, os.ErrNotExist) {
				r.CgroupRemoved = true
			} else {
				r.PathsLeft = append(r.PathsLeft, b.cg.dir)
			}
		}
		for _, pid := range left {
			r.ProcessesLeft = append(r.ProcessesLeft, leftProcess(pid))
		}
		r.ListenersLeft = b.marks.listenersLeft(left)
		r = r.counted()
		b.marks.close()
		for _, e := range errs {
			r.Errors = append(r.Errors, e.Error())
		}
		// A box with no cgroup, or a borrowed one, has none to remove:
		// CgroupRemoved stays false and does not decide Clean.
		r.Clean = !r.Dirty() && r.Reaped && r.ScratchRemoved && (!owned || r.CgroupRemoved)
		b.rerr = errors.Join(errs...)
		if r.Dirty() {
			b.rerr = errors.Join(dirtyError(r), b.rerr)
		}
		b.rep = r
	})
	return b.use, b.rep, b.rerr
}

// prepare validates spec, makes the scratch and cgroup, and builds the
// argv; agent, when set, is bound into the box at agentInBox.
func (d bwrapDriver) prepare(spec Spec, ex ExecSpec, agent string) (*prepared, error) {
	return d.prepareWith(spec, ex, agent, bwrapNetOpts{})
}

// bwrapNetOpts are a box's network knobs no Spec has: the net.domains
// measurement's and the tests'. The zero value is every real box.
type bwrapNetOpts struct {
	// upstream is the box resolver's upstream, ip:port ("" = pasta's DNS
	// forward, dnsAddr:53).
	upstream string
	// mapLoopback is hostFacts.mapLoopback.
	mapLoopback string
}

// prepareWith is prepare with o. A box with domain rules (dnsrules.go)
// needs the agent (the resolver is its dns mode: the one-shot Command path
// has none and refuses them), pasta and nft whatever its preset.
func (d bwrapDriver) prepareWith(spec Spec, ex ExecSpec, agent string, o bwrapNetOpts) (*prepared, error) {
	spec.Network = netOf(spec)
	if err := validate(spec, ex); err != nil {
		return nil, err
	}
	no := func(why string) error { return &UnavailableError{Kind: KindBwrap, Reason: why} }
	ipRules, domRules := splitRules(spec.Rules)
	allow, err := nftAllow(ipRules)
	if err != nil {
		return nil, no(err.Error())
	}
	dp, err := planDomains(domRules, ipRules, spec.Network)
	if err != nil {
		return nil, no(err.Error())
	}
	if dp == nil && len(allow) > 0 && spec.Network != NetEgress {
		return nil, no("network rules apply to the egress preset only (none has no route; full has no firewall)")
	}
	if dp != nil && agent == "" {
		return nil, no("domain rules need the box agent (its resolver): Start or Acquire a box; the one-shot Command path has none")
	}
	factsNet := spec.Network
	if dp != nil {
		factsNet = NetEgress // pasta and nft, whatever the preset
	}
	h, err := readHostFacts(factsNet)
	if err != nil {
		return nil, err
	}
	if (len(allow) > 0 || dp != nil) && h.nft == "" {
		return nil, no("network rules need nft to enforce them, and nft is not installed")
	}
	if h.scratchMem, err = bwrapScratchMem(spec); err != nil {
		return nil, err
	}
	h.agent = agent
	h.mapLoopback = o.mapLoopback
	table := egressTable(allow, h.nets)
	upstream := o.upstream
	if upstream == "" {
		upstream = dnsAddr + ":53"
	}
	if dp != nil {
		table = domainTable([]string{upstream}, allow, dp, h.nets)
	}
	scratch, lock, err := newScratch(scratchRootOf(spec), table)
	if err != nil {
		return nil, fmt.Errorf("isolation: box scratch: %w", err)
	}
	b := &prepared{scratch: scratch, lock: lock, marks: newBoxMarks()}
	unlock := func() { lock.Close() }
	if h.hosts != "" {
		name, _ := os.Hostname() // bwrap's --unshare-uts keeps it
		if err := writeBoxHosts(filepath.Join(scratch, "hosts"), name); err != nil {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, fmt.Errorf("isolation: box hosts file: %w", err)
		}
	}
	if dp != nil {
		if b.events, b.control, err = writeGuardScratch(scratch, dp, upstream, h.nft); err != nil {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, fmt.Errorf("isolation: box resolver: %w", err)
		}
		h.dnsConf = filepath.Join(scratch, "dns.json")
	}
	switch {
	case spec.Cgroup != "":
		if spec.CgroupParent != "" || !spec.Limits.IsZero() {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, &UnavailableError{Kind: KindBwrap, Reason: "Cgroup places the box in a cgroup the caller owns: it takes no CgroupParent, and no Limits (set them on that cgroup)"}
		}
		if b.cg, err = adoptCgroup(KindBwrap, spec.Cgroup); err != nil {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, err
		}
	case spec.CgroupParent != "" || !spec.Limits.IsZero():
		if spec.CgroupParent == "" {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, &UnavailableError{Kind: KindBwrap, Reason: "limits were asked and no cgroup parent was given to apply them under"}
		}
		if b.cg, err = newCgroup(KindBwrap, spec.CgroupParent, spec.Limits); err != nil {
			_ = os.RemoveAll(scratch)
			unlock()
			return nil, err
		}
	}
	b.marks.cg = b.cg
	// Each overlay's upper and work dir, on the scratch's disk (scratch.go:
	// never an unsized tmpfs in RAM).
	for i := range spec.Overlays {
		for _, sub := range []string{"upper", "work"} {
			if err == nil {
				err = os.MkdirAll(filepath.Join(scratch, "ovl", strconv.Itoa(i), sub), 0o700)
			}
		}
	}
	if err != nil {
		_, _, _ = b.release(false)
		return nil, err
	}
	h.tmpfsSize = 0
	if bwrapHasSize() {
		h.tmpfsSize = tmpfsSize(spec)
	}
	if spec.gpu, err = planOf(spec); err != nil {
		_, _, _ = b.release(false)
		return nil, err
	}
	if b.argv, err = bwrapArgv(h, spec, ex, scratch); err != nil {
		_, _, _ = b.release(false)
		return nil, err
	}
	if len(ex.Secrets) > 0 {
		// 0600 in the 0700 scratch, opened then removed by the box's first
		// shell before bwrap runs (secretArgsFile).
		if err := os.WriteFile(filepath.Join(scratch, secretArgsFile), secretArgs(ex.Secrets), 0o600); err != nil {
			_, _, _ = b.release(false)
			return nil, fmt.Errorf("isolation: box secrets: %w", err)
		}
	}
	return b, nil
}

// secretArgsFile is where a one-shot's ExecSpec.Secrets wait for bwrap, in
// the box's scratch: NUL-separated "--setenv K V" triples that bwrap reads
// with --args from fd 4. Never on any argv: an argv is world-readable in
// /proc/<pid>/cmdline for the whole run (security review, 2026-12-13: a
// secret on bwrap's --setenv was there for every process on the host to
// read). The box's first shell opens it as fd 4 and REMOVES it before it
// execs bwrap (or pasta's nft load), so it is on disk from prepare to the
// box's start, 0600 in a 0700 directory: what reads it there can read the
// box's /proc/<pid>/environ too. Where the shell never got to its rm (Run's
// Start failed, the shell died first), the one-shot removes it at once:
// at the failed Start, at Bootstrap (read after the exit), and at Release.
// The window left is a CRASH of the host process between prepare and the
// shell's rm (milliseconds; a OneShot made and never run holds it until
// Release): the file then stays in the dead box's scratch until the
// scratch reaper (scratch.go) removes the directory. A pipe or memfd would
// close it, but pasta closes every inherited fd above 2, so nothing but a
// path reaches the shell. bwrap closes fd 4 once read: the command does
// not inherit it. Once the command runs
// the values are in its environment (owner-only, like any env), not on
// disk and not on an argv. The box agent's path (Start) never had them on
// one: they cross its link.
const secretArgsFile = "secrets.args"

// secretArgs is the --args content for secrets (KEY=VALUE each, checked by
// bwrapArgv).
func secretArgs(secrets []string) []byte {
	var b []byte
	for _, kv := range secrets {
		k, v, _ := strings.Cut(kv, "=")
		for _, f := range []string{"--setenv", k, v} {
			b = append(append(b, f...), 0)
		}
	}
	return b
}

// Start runs the box agent inside the box. The link is the agent's stdin
// and stdout: pasta closes every inherited fd above 2, so stdio is the one
// channel that reaches the agent, and it is a pipe: nothing in the box can
// dial it, and the agent (PR_SET_DUMPABLE 0, ServeBoxAgent) keeps box
// processes out of its /proc fds. The box's lifetime is the link's: when
// the host agent closes it or dies, the agent reads EOF and exits, bwrap's
// pid 1 goes with it, and the pid namespace takes every process the box
// ran (a setsid escapee included). Kill does the same at once (cgroup.kill
// with a cgroup, else the box's top process, which bwrap --die-with-parent
// follows). The process is NOT bound to ctx: a box outlives the call that
// started it.
func (d bwrapDriver) Start(ctx context.Context, spec Spec, agentPath string) (*Started, error) {
	return d.startWith(ctx, spec, agentPath, bwrapNetOpts{})
}

func (d bwrapDriver) startWith(ctx context.Context, spec Spec, agentPath string, o bwrapNetOpts) (*Started, error) {
	if agentPath == "" || !filepath.IsAbs(agentPath) {
		return nil, fmt.Errorf("isolation: the box agent path %q is not absolute", agentPath)
	}
	b, err := d.prepareWith(spec, ExecSpec{Argv: boxAgentArgv(agentInBox)}, agentPath, o)
	if err != nil {
		return nil, err
	}
	if b.events != "" {
		if b.evf, err = os.OpenFile(b.events, os.O_RDWR, 0); err != nil {
			_, _, _ = b.release(false)
			return nil, fmt.Errorf("isolation: the box resolver's events: %w", err)
		}
		if b.ctlf, err = os.OpenFile(b.control, os.O_RDWR, 0); err != nil {
			_, _, _ = b.release(false)
			return nil, fmt.Errorf("isolation: the box resolver's control: %w", err)
		}
		b.ev.control(b.ctlf)
		go b.ev.read(b.evf)
	}
	cmd := exec.Command(b.argv[0], b.argv[1:]...)
	b.setup(cmd)
	inR, inW, err := os.Pipe()
	if err != nil {
		_, _, _ = b.release(false)
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		_, _, _ = b.release(false)
		return nil, err
	}
	stderr := &tailBuf{max: 8 << 10}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, stderr
	if err := cmd.Start(); err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		_, _, _ = b.release(false)
		return nil, &BootstrapError{Kind: KindBwrap, Exit: ExitBootstrap, Reason: err.Error()}
	}
	inR.Close()
	outW.Close()
	// This package owns the Wait: the leader is marked gone before it is
	// reaped (leader.reap), so no group signal can follow the reap.
	lead := ownedLeader(cmd.Process.Pid)
	b.marks.setLeader(lead)
	waited := make(chan struct{})
	var werr error
	go func() { werr = lead.reap(nil, cmd.Wait); close(waited) }()
	pv := provided(probeOf(KindBwrap))
	st := &Started{
		// The agent's first bytes mean the box's command runs: its
		// namespaces are learned then, so a box that later ends on its
		// own still has them named for the release check.
		Link:       &pipeLink{r: outR, w: inW, first: func() { go b.marks.learn() }},
		Provided:   pv,
		scratchDir: b.scratch,
		Wait:       func() error { <-waited; return werr },
		Kill:       func() error { return b.end() },
		Usage: func() (Usage, error) {
			if b.cg == nil {
				return Usage{}, nil
			}
			return b.cg.sample(), nil
		},
		Pids: b.marks.members,
		SetLimits: func(l Limits) error {
			if b.cg == nil {
				return &UnavailableError{Kind: KindBwrap, Reason: "the box has no cgroup to set limits on"}
			}
			return b.cg.set(l)
		},
		Release: func() (CleanupReport, error) {
			_, r, err := b.release(true)
			return r, err
		},
	}
	st.Stderr = stderr.String
	if b.evf != nil {
		st.OnNetEvent, st.NetFlush = b.ev.set, b.ev.flush
	}
	st.Bootstrap = func() error {
		<-waited
		return bootstrapOf(cmd.ProcessState, b.status())
	}
	return st, nil
}

// pipeLink is a box agent's stdio as one link. first, when set, runs once
// at the first bytes read.
type pipeLink struct {
	r     *os.File
	w     *os.File
	once  sync.Once
	first func()
	read  sync.Once
}

func (l *pipeLink) Read(b []byte) (int, error) {
	n, err := l.r.Read(b)
	if n > 0 && l.first != nil {
		l.read.Do(l.first)
	}
	return n, err
}
func (l *pipeLink) Write(b []byte) (int, error) { return l.w.Write(b) }
func (l *pipeLink) Close() error {
	l.once.Do(func() { l.w.Close(); l.r.Close() })
	return nil
}

// tailBuf keeps the last max bytes written (a box's stderr, for an error).
type tailBuf struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.b = append(t.b, p...)
	if over := len(t.b) - t.max; over > 0 {
		t.b = append([]byte(nil), t.b[over:]...)
	}
	t.mu.Unlock()
	return len(p), nil
}

func (t *tailBuf) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

// bootstrapOf says whether a one-shot box ran its command: nil when it did,
// a *BootstrapError when the process exited on its own (not killed) and
// bwrap never reported the command's exit. A box killed by the caller (a
// cancel, a timeout's group kill) is the caller's ending, not a bootstrap
// failure.
func bootstrapOf(ps *os.ProcessState, statusPath string) error {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return nil
	}
	b, _ := os.ReadFile(statusPath)
	if strings.Contains(string(b), `"exit-code"`) {
		return nil
	}
	reason := "pasta or bwrap failed before the command ran (no user namespace, a mount, the working directory, or the command not found in the box); their stderr says which"
	if !strings.Contains(string(b), `"child-pid"`) {
		reason = "the box was never set up (pasta, or bwrap's user namespace, failed); their stderr says why"
	}
	return &BootstrapError{Kind: KindBwrap, Exit: ps.ExitCode(), Reason: reason}
}

var bwrapVersions sync.Map // path → version

// bwrapVersion is `bwrap --version`, once per binary path.
func bwrapVersion(path string) (string, error) {
	if v, ok := bwrapVersions.Load(path); ok {
		return v.(string), nil
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "bubblewrap"))
	bwrapVersions.Store(path, v)
	return v, nil
}

func netOf(spec Spec) Network {
	if spec.Network == "" {
		return NetEgress
	}
	return spec.Network
}

// validate refuses a spec that would not mean what it says. Every refusal is
// before anything runs.
func validate(spec Spec, ex ExecSpec) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: %s", fmt.Sprintf(format, a...))
	}
	if len(ex.Argv) == 0 || ex.Argv[0] == "" {
		return bad("no command")
	}
	switch spec.Network {
	case NetEgress, NetNone, NetFull:
	default:
		return bad("network %q is not none, egress or full", spec.Network)
	}
	if len(spec.HostPorts) > 0 && spec.Network != NetEgress {
		return bad("host ports are forwarded only with egress networking (network %s)", spec.Network)
	}
	for _, p := range spec.HostPorts {
		if p <= 0 || p > 65535 {
			return bad("%d is not a port", p)
		}
	}
	mustDir := func(what, p string) error {
		if !filepath.IsAbs(p) {
			return bad("%s %q is not an absolute path", what, p)
		}
		if _, err := os.Stat(p); err != nil {
			return bad("%s: %v", what, err)
		}
		return nil
	}
	if spec.Tree != "" {
		if err := mustDir("tree", spec.Tree); err != nil {
			return err
		}
	}
	for _, m := range spec.Mounts {
		if err := mustDir("mount", m.Src); err != nil {
			return err
		}
		if m.Dst != "" && !filepath.IsAbs(m.Dst) {
			return bad("mount destination %q is not absolute", m.Dst)
		}
	}
	for _, o := range spec.Overlays {
		if err := mustDir("overlay lower", o.Lower); err != nil {
			return err
		}
		if !filepath.IsAbs(o.Dst) {
			return bad("overlay destination %q is not absolute", o.Dst)
		}
	}
	for _, d := range spec.Hide {
		if !filepath.IsAbs(d) {
			return bad("hidden path %q is not absolute", d)
		}
	}
	if ex.Dir != "" && !filepath.IsAbs(ex.Dir) {
		return bad("exec dir %q is not absolute", ex.Dir)
	}
	return nil
}

// bwrapArgv is the whole argv: pasta (egress only), bwrap, the command.
func bwrapArgv(h hostFacts, spec Spec, ex ExecSpec, scratch string) ([]string, error) {
	var a []string
	pastaNet := spec.Network == NetEgress || h.dnsConf != ""
	if pastaNet {
		ports := "none"
		if len(spec.HostPorts) > 0 {
			s := make([]string, len(spec.HostPorts))
			for i, n := range spec.HostPorts {
				s[i] = strconv.Itoa(n)
			}
			ports = strings.Join(s, ",")
		}
		gw := []string{"--no-map-gw"}
		if h.mapLoopback != "" {
			// In place of the gateway (pasta's default), and only it: a
			// --no-map-gw beside it maps nothing.
			gw = []string{"--map-host-loopback", h.mapLoopback}
		}
		a = append(a, h.pasta, "--config-net")
		a = append(a, gw...)
		a = append(a, "--quiet",
			"-t", "none", "-u", "none",
			"-T", ports, "-U", "none",
			"--dns-forward", dnsAddr,
			"--")
	}
	// The status file: bwrap reports {"exit-code": N} only once the command
	// itself ran and exited, so its absence after a normal exit is a box
	// that never started the command (OneShot.Bootstrap). pasta closes
	// inherited fds above 2, so a one-line shell opens fd 3 for bwrap,
	// then execs it: no extra process remains.
	//
	// For egress with nft, the same shell first loads egressRules into the
	// box's netns: it runs as root of pasta's user namespace, which owns
	// the netns. bwrap's own user namespace is a CHILD of that one, so
	// nothing in the box holds CAP_NET_ADMIN over the netns and the box
	// cannot flush the table. A load that fails exits 125 before bwrap
	// runs: no status, a bootstrap failure, the command never ran unfenced.
	status := filepath.Join(scratch, "status")
	secrets := len(ex.Secrets) > 0
	if secrets && h.dnsConf != "" {
		return nil, errors.New("isolation: a box with domain rules takes no ExecSpec.Secrets (its execs get theirs over the agent's link)")
	}
	switch {
	case secrets:
		// fd 4 is the secrets file (secretArgsFile), opened and removed
		// here, read by bwrap's --args 4 below.
		script := `exec 3>"$1" 4<"$2" || exit 125; rm -f -- "$2"; shift 2; `
		args := []string{"sh", status, filepath.Join(scratch, secretArgsFile)}
		if pastaNet && h.nft != "" {
			script += `"$1" -f "$2" || exit 125; shift 2; `
			args = append(args, h.nft, filepath.Join(scratch, "egress.nft"))
		}
		a = append(a, "/bin/sh", "-c", script+`exec "$@"`)
		a = append(a, args...)
	case pastaNet && h.nft != "":
		a = append(a, "/bin/sh", "-c", `exec 3>"$1"; "$2" -f "$3" || exit 125; shift 3; exec "$@"`,
			"sh", status, h.nft, filepath.Join(scratch, "egress.nft"))
	default:
		a = append(a, "/bin/sh", "-c", `exec 3>"$1"; shift; exec "$@"`, "sh", status)
	}
	// With domain rules the resolver runs next, still root of pasta's user
	// namespace (CAP_NET_ADMIN over the netns: it writes the sets), and
	// starts bwrap as its child once it serves: the box's first query has
	// an answer. It exits 125 before bwrap if it cannot serve.
	if h.dnsConf != "" {
		a = append(a, h.agent, "dns", h.dnsConf, "--")
	}
	a = append(a, h.bwrap,
		"--json-status-fd", "3",
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
		"--uid", strconv.Itoa(h.uid), "--gid", strconv.Itoa(h.gid),
		"--die-with-parent", "--new-session",
		"--ro-bind", "/", "/",
		"--dev", "/dev", "--proc", "/proc")
	tmpfs := func(d string) {
		if h.tmpfsSize > 0 {
			a = append(a, "--size", strconv.FormatInt(h.tmpfsSize, 10))
		}
		a = append(a, "--tmpfs", d)
	}
	// bwrap's --dev is a tmpfs bwrap takes no --size for ("--size must be
	// followed by --tmpfs", 0.11), writable by the box and unsized: half
	// the host's RAM, /dev/shm (a plain directory in it) included. So a
	// sized box gets /dev/shm as a tmpfs of its own at the box's tmpfs
	// size, and /dev itself remounted read-only after the last bind into
	// it (devRO, below): its few nodes and symlinks are bwrap's, and
	// nothing the box writes can grow it. The GPU nodes are --dev-binds
	// ON it, made before the remount and not changed by it; a device
	// node's writes are the device's, not the file system's (/dev/null
	// takes them, /dev/pts is its own devpts). Unsized (TmpfsMax
	// negative, or a bwrap without --size), the argv is as before.
	devRO := h.tmpfsSize > 0
	if devRO {
		tmpfs("/dev/shm")
	}
	// The GPU card list's tmpfs is the box's to write too: sized like
	// every other (design §15), its binds as they are.
	for g := bwrapGPUArgs(spec.gpu); len(g) > 0; g = g[1:] {
		if g[0] == "--tmpfs" && len(g) > 1 {
			tmpfs(g[1])
			g = g[1:]
			continue
		}
		a = append(a, g[0])
	}
	if spec.Network == NetNone && h.dnsConf == "" {
		a = append(a, "--unshare-net")
	}
	for _, d := range h.hidden {
		tmpfs(d)
	}
	tmpfs(h.home)
	for _, d := range spec.Hide {
		tmpfs(d)
	}
	// The host's pathname sockets the tmpfs above did not hide, before the
	// caller's own binds (hostsockets.go).
	a = append(a, socketCovers(h.sockets, append(append(slices.Clone(h.hidden), h.home, "/dev", "/proc"), spec.Hide...))...)
	if within(h.resolv, "/run") || within(h.resolv, "/tmp") {
		a = append(a, "--dir", filepath.Dir(h.resolv))
	}
	switch {
	case pastaNet:
		a = append(a, "--ro-bind", filepath.Join(scratch, "resolv.conf"), h.resolv)
	case spec.Network == NetFull:
		a = append(a, "--ro-bind", h.resolv, h.resolv)
	}
	// The box's own hostname on loopback, every mode (hostsfile.go).
	if h.hosts != "" {
		if within(h.hosts, "/run") || within(h.hosts, "/tmp") {
			a = append(a, "--dir", filepath.Dir(h.hosts))
		}
		a = append(a, "--ro-bind", filepath.Join(scratch, "hosts"), h.hosts)
	}
	if h.scratchMem > 0 {
		a = append(a, "--size", strconv.FormatInt(h.scratchMem, 10), "--tmpfs", "/tmp")
	} else {
		a = append(a, "--bind", filepath.Join(scratch, "tmp"), "/tmp")
	}
	if h.agent != "" {
		a = append(a, "--ro-bind", h.agent, agentInBox)
	}
	a = append(a, orderedBindsIn(spec, scratch)...)
	if devRO {
		a = append(a, "--remount-ro", "/dev")
	}
	a = append(a, "--clearenv")
	env := append(append([]string(nil), spec.Env...), ex.Env...)
	for i, kv := range env {
		if err := checkNUL("env", i, kv); err != nil {
			return nil, err
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("isolation: env entry %q is not KEY=VALUE", redactKV(kv))
		}
		a = append(a, "--setenv", k, v)
	}
	// ExecSpec.Secrets last (a later --setenv wins, so a secret overrides
	// an env entry of its key, as before), from fd 4: never on this argv.
	// The fd's content is NUL-separated (secretArgs): a NUL in a key or
	// value would end the field and start bwrap arguments of the caller's.
	if err := checkEnv("secret", ex.Secrets); err != nil {
		return nil, err
	}
	if secrets {
		a = append(a, "--args", "4")
	}
	dir := ex.Dir
	if dir == "" {
		dir = spec.Tree
	}
	if dir == "" {
		dir = "/"
	}
	a = append(a, "--chdir", dir, "--")
	return append(a, ex.Argv...), nil
}

// redactKV keeps an env entry's key for an error, never its value.
func redactKV(kv string) string {
	if len(kv) > 16 {
		return kv[:16] + "..."
	}
	return kv
}

// orderedBinds is every bind of the box's own (its Tree, the Tree's git
// binds, Mounts, Overlays) by destination depth, parents first, keeping
// their order within one depth. bwrap applies binds in argv order, and a
// later bind over a path hides what an earlier one put there: in any other
// order a read-only Mount inside the Tree came out read-write under the
// Tree's bind (aw4), and a read-only Mount CONTAINING the Tree hid its
// writable bind (dun's go.mod replace siblings). The scratch /tmp is bound
// before these, so a Mount on /tmp replaces it (aw4 keeps a shared /tmp).
func orderedBinds(spec Spec) []string { return orderedBindsIn(spec, "") }

// orderedBindsIn is orderedBinds with each overlay's upper on disk in
// scratch (<scratch>/ovl/<i>/upper, prepare made it); "" keeps bwrap's
// --tmp-overlay (a tmpfs upper).
func orderedBindsIn(spec Spec, scratch string) []string {
	type bind struct {
		dst  string
		args []string
	}
	var bs []bind
	for _, m := range spec.Mounts {
		dst := m.Dst
		if dst == "" {
			dst = m.Src
		}
		flag := "--ro-bind"
		if m.RW {
			flag = "--bind"
		}
		bs = append(bs, bind{dst, []string{flag, m.Src, dst}})
	}
	for i, o := range spec.Overlays {
		if scratch == "" {
			bs = append(bs, bind{o.Dst, []string{"--overlay-src", o.Lower, "--tmp-overlay", o.Dst}})
			continue
		}
		ovl := filepath.Join(scratch, "ovl", strconv.Itoa(i))
		bs = append(bs, bind{o.Dst, []string{"--overlay-src", o.Lower, "--overlay", filepath.Join(ovl, "upper"), filepath.Join(ovl, "work"), o.Dst}})
	}
	if spec.Tree != "" {
		bs = append(bs, bind{spec.Tree, []string{"--bind", spec.Tree, spec.Tree}})
		g := gitBinds(spec.Tree)
		for i := 0; i+2 < len(g); i += 3 {
			bs = append(bs, bind{g[i+2], g[i : i+3]})
		}
	}
	depth := func(p string) int { return strings.Count(filepath.Clean(p), string(filepath.Separator)) }
	sort.SliceStable(bs, func(i, j int) bool { return depth(bs[i].dst) < depth(bs[j].dst) })
	var a []string
	for _, b := range bs {
		a = append(a, b.args...)
	}
	return a
}

// gitBinds keeps what in a tree's git runs code, or moves work, unwritable:
// the common directory (hooks, config, refs) is mounted read-only. What a
// build legitimately writes stays writable: the object store (content
// addressed data; a build that runs git add writes a blob) and a worktree's
// own gitdir (its index and HEAD). Ported from aw4's sandbox.gitBinds.
//
// A .git directory (a project worked in place) is read-only but for its
// objects: its index is renamed into place in .git itself, so a command that
// writes the index there fails.
func gitBinds(tree string) []string {
	dotgit := filepath.Join(tree, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil {
		return nil
	}
	if fi.IsDir() {
		return append([]string{"--ro-bind", dotgit, dotgit}, writableIfDir(filepath.Join(dotgit, "objects"))...)
	}
	gitdir, common, ok := linkedWorktree(tree)
	if !ok {
		return nil
	}
	out := []string{"--ro-bind", common, common}
	out = append(out, writableIfDir(filepath.Join(common, "objects"))...)
	return append(out, writableIfDir(gitdir)...)
}

// linkedWorktree reads a worktree's ".git" file, which the PREVIOUS box
// could write: it names the directories this box gets read-write, so taken
// at its word it is a way to bind any host path (gitdir: /home/user). It is
// believed only when git's own records outside the tree agree: the gitdir
// is <common>/worktrees/<name>, holds a "gitdir" file pointing back at this
// tree's .git, and common is a repository (HEAD, objects). A box can write
// none of those (they are outside its tree, and the common dir is bound
// read-only), so it cannot forge the agreement. Anything else gets no git
// binds: git inside the box then fails on the worktree, which is the safe
// failure.
func linkedWorktree(tree string) (gitdir, common string, ok bool) {
	dotgit := filepath.Join(tree, ".git")
	fi, err := os.Lstat(dotgit)
	if err != nil || !fi.Mode().IsRegular() {
		return "", "", false
	}
	b, err := os.ReadFile(dotgit)
	if err != nil {
		return "", "", false
	}
	gitdir, found := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !found {
		return "", "", false
	}
	gitdir = strings.TrimSpace(gitdir)
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(tree, gitdir)
	}
	if gitdir, err = filepath.EvalSymlinks(gitdir); err != nil {
		return "", "", false
	}
	rtree, err := filepath.EvalSymlinks(tree)
	if err != nil {
		return "", "", false
	}
	if within(gitdir, rtree) {
		return "", "", false // inside the tree: writable already, nothing to bind
	}
	back, err := os.ReadFile(filepath.Join(gitdir, "gitdir"))
	if err != nil {
		return "", "", false
	}
	backPath := strings.TrimSpace(string(back))
	if !filepath.IsAbs(backPath) {
		backPath = filepath.Join(gitdir, backPath)
	}
	if rb, err := filepath.EvalSymlinks(backPath); err != nil || rb != filepath.Join(rtree, ".git") {
		return "", "", false
	}
	common = gitdir
	if c, err := os.ReadFile(filepath.Join(gitdir, "commondir")); err == nil {
		common = strings.TrimSpace(string(c))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitdir, common)
		}
	}
	if common, err = filepath.EvalSymlinks(common); err != nil {
		return "", "", false
	}
	if filepath.Dir(gitdir) != filepath.Join(common, "worktrees") {
		return "", "", false
	}
	for _, need := range []string{"HEAD", "objects"} {
		if _, err := os.Stat(filepath.Join(common, need)); err != nil {
			return "", "", false
		}
	}
	return gitdir, common, true
}

func writableIfDir(d string) []string {
	if fi, err := os.Stat(d); err == nil && fi.IsDir() {
		return []string{"--bind", d, d}
	}
	return nil
}

func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}
