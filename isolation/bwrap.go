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
//     (tmpfs), plus Spec.Hide; /tmp is the box's own scratch;
//   - resolv.conf rebound (it is often a link into /run, which is hidden):
//     pasta's DNS address for egress, the host's real file for full;
//   - Spec.Mounts, then Spec.Overlays (a read-only lower, a tmpfs upper of
//     the box's own: overlayfs makes two mounts sharing an upper undefined,
//     and a box per command runs many at once), then the tree read-write,
//     then its git protections (gitBinds);
//   - the environment cleared, then Spec.Env, ExecSpec.Env, ExecSpec.Secrets.
//
// Inbound forwarding is OFF in both directions (-t none -u none): pasta's
// default "auto" would publish every port a box listens on to the host's
// interfaces, the LAN included. Box to host goes through Box.Dial.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	p := Probe{Kind: KindBwrap, StartCost: 100 * time.Millisecond}
	path, err := exec.LookPath("bwrap")
	if err != nil {
		p.Reason = "bwrap (bubblewrap) is not installed"
		return p
	}
	if v, err := bwrapVersion(path); err == nil {
		p.Version = v
	}
	if !userns {
		// checked by the box's own start
	} else if out, err := exec.Command(path, "--unshare-user", "--ro-bind", "/", "/", "true").CombinedOutput(); err != nil {
		p.Reason = "bwrap cannot make a user namespace here: " + strings.TrimSpace(string(out))
		if b, _ := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); strings.TrimSpace(string(b)) == "1" {
			p.Reason += " (AppArmor restricts unprivileged user namespaces)"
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
	switch {
	case perr != nil || terr != nil:
		p.Detail = map[string]string{"net.policy": "needs pasta (passt) and /dev/net/tun"}
	case findNft() == "":
		p.Detail = map[string]string{"net.policy": "needs nft (nftables): without it egress leaves the LAN reachable"}
	default:
		p.Guarantees = append(p.Guarantees, GNetPolicy)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		p.Guarantees = append(p.Guarantees, GLimitsCgroup)
	}
	return p
}

// hostFacts is what a box's argv depends on from the host: read per box, so
// a test can set them.
type hostFacts struct {
	bwrap, pasta string
	// nft is the netns firewall; "" leaves egress with the LAN open (and
	// the probe then does not claim net.policy).
	nft      string
	home     string
	uid, gid int
	// resolv is where /etc/resolv.conf really is.
	resolv string
	hidden []string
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
	return h, nil
}

// egressRules is the box netns's firewall for NetEgress (prototyped in aw4,
// 2026-12-12): loopback (pasta's -T forwards) and pasta's DNS address pass;
// private, CGNAT and link-local destinations are refused, v4 and v6; the
// rest (the internet) passes. Measured: the router and the office VPN
// hosts refused, 1.1.1.1:443 open, a forwarded 127.0.0.1 port open. A
// rules FILE: nft's one-line form of this did not parse.
const egressRules = `table inet box {
	chain out {
		type filter hook output priority 0; policy accept;
		oif "lo" accept
		ip daddr ` + dnsAddr + ` accept
		ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } reject
		ip6 daddr { fc00::/7, fe80::/10 } reject
	}
}
`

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

// scratch is a box's own directory on the host: its /tmp, resolv.conf and
// the egress firewall rules.
// It lives in the user's cache dir, not /tmp, which a box per command would
// otherwise fill with the very directory it hides.
func newScratch() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	base = filepath.Join(base, "agentkit-isolation")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(base, "box-")
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(filepath.Join(dir, "tmp"), 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "egress.nft"), []byte(egressRules), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "resolv.conf"), []byte("nameserver "+dnsAddr+"\n"), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func (d bwrapDriver) Command(ctx context.Context, spec Spec, ex ExecSpec) (*OneShot, error) {
	spec.Network = netOf(spec)
	if err := validate(spec, ex); err != nil {
		return nil, err
	}
	if len(spec.Rules) > 0 {
		// Rules are enforced by nftables in the box's netns (model step 2).
		// Until then a rule is refused, never run unenforced.
		return nil, &UnavailableError{Kind: KindBwrap, Reason: "network rules are not enforced by bwrap yet; only the none, egress and full presets"}
	}
	h, err := readHostFacts(spec.Network)
	if err != nil {
		return nil, err
	}
	scratch, err := newScratch()
	if err != nil {
		return nil, fmt.Errorf("isolation: box scratch: %w", err)
	}
	var cg *boxCgroup
	if spec.CgroupParent != "" || !spec.Limits.IsZero() {
		if spec.CgroupParent == "" {
			_ = os.RemoveAll(scratch)
			return nil, &UnavailableError{Kind: KindBwrap, Reason: "limits were asked and no cgroup parent was given to apply them under"}
		}
		if cg, err = newCgroup(KindBwrap, spec.CgroupParent, spec.Limits); err != nil {
			_ = os.RemoveAll(scratch)
			return nil, err
		}
	}
	args, err := bwrapArgv(h, spec, ex, scratch)
	if err != nil {
		if cg != nil {
			_, _ = cg.release(false)
		}
		_ = os.RemoveAll(scratch)
		return nil, err
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = "/"
	// pasta and bwrap need nothing from the environment; the command's is
	// set by --clearenv and --setenv.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	if cg != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cg.fd}
	}
	var (
		once sync.Once
		use  Usage
		rerr error
	)
	release := func() (Usage, error) {
		once.Do(func() {
			if cg != nil {
				use, rerr = cg.release(cmd.Process != nil)
			}
			if err := os.RemoveAll(scratch); err != nil {
				rerr = errors.Join(rerr, err)
			}
		})
		return use, rerr
	}
	one := &OneShot{Cmd: cmd}
	var bootOnce sync.Once
	var bootErr error
	one.Bootstrap = func() error {
		if cmd.ProcessState == nil {
			return errors.New("isolation: Bootstrap is read after the command has exited")
		}
		bootOnce.Do(func() { bootErr = bootstrapOf(cmd.ProcessState, filepath.Join(scratch, "status")) })
		return bootErr
	}
	one.Release = func() (Usage, error) {
		if cmd.ProcessState != nil {
			_ = one.Bootstrap() // read the status before the scratch goes
		}
		return release()
	}
	return one, nil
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

func (d bwrapDriver) Start(ctx context.Context, spec Spec, agentPath string) (*Started, error) {
	return nil, fmt.Errorf("isolation: the agent-backed bwrap box: %w (use Command for one-shot)", ErrNotImplemented)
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
	switch spec.Network {
	case NetEgress:
		ports := "none"
		if len(spec.HostPorts) > 0 {
			s := make([]string, len(spec.HostPorts))
			for i, n := range spec.HostPorts {
				s[i] = strconv.Itoa(n)
			}
			ports = strings.Join(s, ",")
		}
		a = append(a, h.pasta,
			"--config-net", "--no-map-gw", "--quiet",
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
	if spec.Network == NetEgress && h.nft != "" {
		a = append(a, "/bin/sh", "-c", `exec 3>"$1"; "$2" -f "$3" || exit 125; shift 3; exec "$@"`,
			"sh", status, h.nft, filepath.Join(scratch, "egress.nft"))
	} else {
		a = append(a, "/bin/sh", "-c", `exec 3>"$1"; shift; exec "$@"`, "sh", status)
	}
	a = append(a, h.bwrap,
		"--json-status-fd", "3",
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
		"--uid", strconv.Itoa(h.uid), "--gid", strconv.Itoa(h.gid),
		"--die-with-parent", "--new-session",
		"--ro-bind", "/", "/",
		"--dev", "/dev", "--proc", "/proc")
	if spec.Network == NetNone {
		a = append(a, "--unshare-net")
	}
	for _, d := range h.hidden {
		a = append(a, "--tmpfs", d)
	}
	a = append(a, "--tmpfs", h.home)
	for _, d := range spec.Hide {
		a = append(a, "--tmpfs", d)
	}
	if within(h.resolv, "/run") || within(h.resolv, "/tmp") {
		a = append(a, "--dir", filepath.Dir(h.resolv))
	}
	switch spec.Network {
	case NetEgress:
		a = append(a, "--ro-bind", filepath.Join(scratch, "resolv.conf"), h.resolv)
	case NetFull:
		a = append(a, "--ro-bind", h.resolv, h.resolv)
	}
	a = append(a, "--bind", filepath.Join(scratch, "tmp"), "/tmp")
	for _, m := range spec.Mounts {
		dst := m.Dst
		if dst == "" {
			dst = m.Src
		}
		flag := "--ro-bind"
		if m.RW {
			flag = "--bind"
		}
		a = append(a, flag, m.Src, dst)
	}
	for _, o := range spec.Overlays {
		a = append(a, "--overlay-src", o.Lower, "--tmp-overlay", o.Dst)
	}
	if spec.Tree != "" {
		a = append(a, "--bind", spec.Tree, spec.Tree)
		a = append(a, gitBinds(spec.Tree)...)
	}
	a = append(a, "--clearenv")
	env := append(append(append([]string(nil), spec.Env...), ex.Env...), ex.Secrets...)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("isolation: env entry %q is not KEY=VALUE", redactKV(kv))
		}
		a = append(a, "--setenv", k, v)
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
