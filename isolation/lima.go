package isolation

// The lima kind (design §5): on a macOS host, one box is one bwrap box
// inside a Linux VM the host's OWNER runs. The driver ADOPTS an existing
// lima instance read-only: it never creates, edits, stops or deletes one.
// LimaConfig.Manage lets it start an instance it finds Stopped, and nothing
// more. The VM, its provisioning (bwrap, passt, nft, AppArmor userns, the
// guest's linux box-agent) and its mounts are the owner's, a template in
// docs/isolation-lima.md: agentkit documents that deployment and does not
// drive it.
//
// Every command is an exact argv on limactl's absolute path, no shell, a
// timeout, and an environment of HOME, USER, a fixed system PATH (limactl
// runs ssh from it) and the owner's LIMA_HOME when it is set: nothing else
// of the host agent's environment reaches the guest.
//
// The walls are the guest's bwrap, not the VM: the VM only puts the box on
// Linux. So the guarantees are exactly what the guest's own bwrap probe
// measured (`box-agent probe`, run in the guest at each probe), Probed,
// with Version "lima <v> / bwrap <v>" and the guest's Arch. An instance
// whose arch is not the host's is refused: it would be emulated.
//
// What a box sees of the host is what lima mounts into the guest, so:
//
//   - The Tree, every Mount's source and every Overlay's lower must be
//     under a WRITABLE virtiofs mount of the instance at the SAME path (a
//     host path means the same in the guest, as it does for a bwrap box on
//     Linux). Anything else is refused before anything runs: "the tree <p>
//     is not under a writable mount of <inst>" (dun). The paths are
//     compared as written (filepath.Clean), never through the host's
//     symlinks: the guest resolves them, not the Mac.
//   - Every mount point of the instance is hidden in each box (Spec.Hide):
//     lima mounts the owner's home by default, and the inner bwrap hides
//     /home, not /Users, so without this the owner's whole home would be
//     readable in the box and fs.hide-host-data a lie. The Tree and Mounts
//     are bound back over the hidden mount points.
//   - HostPorts are refused: the box's loopback is the guest's, and nothing
//     of the host's loopback reaches it.
//   - The MAC's own addresses are refused too, not only the guest's. A
//     guest's connection leaves through the Mac's sockets (lima's user
//     network is the Mac's hostagent dialing for it), so a box reached a
//     service the Mac binds on [::] or 0.0.0.0 at any of the Mac's
//     addresses the static ranges do not cover: its global v6, a public or
//     corporate v4, and on-link peers of the LAN's global v6 prefix
//     (security review, 2026-12-13, H7). The guest's bwrap reads only the
//     guest's interfaces, so the Mac reads its own (limaHostNets,
//     sys_darwin.go: the same reading hostnets.go makes on Linux) at each
//     box's start and sends them in the request; the guest adds them to
//     the box's table as rejects, after its own. As on Linux, an address
//     the Mac gains after the start is not refused for a box already
//     running.
//   - Every share the GUEST has mounted is hidden too, reported by
//     limactl or not (/mnt/lima-cidata, cloud-init's seed, is root-only
//     and under the hidden /mnt anyway; a mount a provision script made is
//     not): the guest helper reads its mountinfo (limaguest.go).
//
// One box: `limactl shell --workdir / <inst> -- <AgentPath> run`. The guest
// helper (`box-agent run`, LimaGuestRun) reads the guest Spec from stdin,
// runs the bwrap driver's Start in the guest, and joins the inner agent's
// link to its stdio, framed on the way out (limaframe below) so that the
// start result and, after the box, its CleanupReport come back on the same
// stream. Closing the helper's stdin ends the box: the helper kills it,
// releases it, reports, and exits, and limactl exits with it, so the
// Driver contract ("the box ends when the link closes") holds. A helper
// that does not exit within limaKillGrace has its limactl (and ssh) killed;
// the inner bwrap runs --die-with-parent, so the box dies with the helper.
//
// Release: the guest helper's report is the box's report, and a dirty one
// taints the host as any driver's does. A helper that ended without one
// (killed, the VM gone) gives a report whose checks are all NotChecked:
// neither clean nor dirty (cleanup.go), never guessed.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	// limaCmdTimeout bounds limactl's own commands (list, --version).
	limaCmdTimeout = 60 * time.Second
	// limaProbeTimeout bounds the guest's probe: an ssh connection and a
	// throwaway bwrap.
	limaProbeTimeout = 2 * time.Minute
	// limaBootTimeout bounds `limactl start` of a Stopped instance
	// (Manage only): a VM boot.
	limaBootTimeout = 10 * time.Minute
	// limaStartTimeout bounds a box's start: the guest helper's first
	// frame, after its bwrap Start.
	limaStartTimeout = 2 * time.Minute
	// limaKillGrace is how long a helper whose stdin closed has to end
	// its box, release it and report, before its limactl is killed.
	limaKillGrace = 30 * time.Second
)

// limaPath is the PATH limactl runs with: the system's, where macOS keeps
// ssh. The host agent's own PATH never decides which ssh carries a box.
const limaPath = "/usr/bin:/bin:/usr/sbin:/sbin"

var (
	// limaInstanceName is lima's own instance name rule.
	limaInstanceName = regexp.MustCompile(`^[A-Za-z0-9]+([._-][A-Za-z0-9]+)*$`)
	// limaSafePath is what the guest agent path may hold: limactl shell
	// passes the command through the guest's shell, quoted, and a path
	// with nothing to quote cannot be read two ways.
	limaSafePath = regexp.MustCompile(`^/[A-Za-z0-9._+/-]*$`)
)

// The registered lima driver is the process's: no instance, so
// unavailable. A LocalHost uses its own, configured by
// LocalHostConfig.Lima (hostRules.drivers).
func init() { Register(newLimaDriver(LimaConfig{})) }

type limaDriver struct {
	cfg LimaConfig
	// macNets reads the Mac's addresses for a box's rejects (nil:
	// limaHostNets): a test's Mac.
	macNets func() hostNets
	// bin is limactl ("" = found on PATH or where brew puts it), env what
	// is added to its environment, and goos the host's OS ("" =
	// runtime.GOOS): a test's fake binary, its scenario, and "darwin".
	bin  string
	env  []string
	goos string

	pmu    sync.Mutex
	cached *Probe
}

func newLimaDriver(cfg LimaConfig) *limaDriver { return &limaDriver{cfg: cfg} }

func (*limaDriver) Kind() Kind { return KindLima }

// boxScratch: a lima box's /tmp is its inner bwrap box's own.
func (*limaDriver) boxScratch() string { return "/tmp" }

// boxFacts (resourcehost.go's boxFacter, on the isolation branch): a lima
// box is a bwrap box in the guest, whose /run is a tmpfs of its own, so its
// ResourcesDir is the box's, as bwrap's is.
func (*limaDriver) boxFacts() bool { return true }

func (d *limaDriver) hostOS() string {
	if d.goos != "" {
		return d.goos
	}
	return runtime.GOOS
}

// checkLimaConfig refuses a LimaConfig that would not mean what it says,
// at NewLocalHost. An AgentPath or Manage with no Instance would be
// ignored, so it is an error, not a no-op.
func checkLimaConfig(c LimaConfig) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: LocalHostConfig.Lima.%s", fmt.Sprintf(format, a...))
	}
	if c.Instance == "" {
		if c.AgentPath != "" || c.Manage {
			return bad("Instance is not set: AgentPath and Manage need the instance they apply to")
		}
		return nil
	}
	if !limaInstanceName.MatchString(c.Instance) {
		return bad("Instance %q is not a lima instance name", c.Instance)
	}
	switch {
	case c.AgentPath == "":
		return bad("AgentPath is not set: the guest's linux box-agent (docs/isolation-lima.md)")
	case !filepath.IsAbs(c.AgentPath) || filepath.Clean(c.AgentPath) != c.AgentPath:
		return bad("AgentPath %q is not a clean absolute path (in the guest)", c.AgentPath)
	case !limaSafePath.MatchString(c.AgentPath):
		return bad("AgentPath %q: only letters, digits and ._+-/ (it crosses the guest's shell)", c.AgentPath)
	}
	return nil
}

// ---- the CLI ----------------------------------------------------------

type limaCLI struct {
	bin string
	env []string
}

// limaError is a limactl command that failed: its subcommand and stderr.
type limaError struct {
	Cmd string
	Msg string
	Err error
}

func (e *limaError) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("limactl %s: %v", e.Cmd, e.Err)
	}
	return fmt.Sprintf("limactl %s: %s", e.Cmd, e.Msg)
}

func (e *limaError) Unwrap() error { return e.Err }

// argv is the exact command for args: never an interactive one.
func (c limaCLI) argv(args ...string) []string {
	return append([]string{c.bin, "--tty=false"}, args...)
}

// run runs one limactl command to its end within timeout.
func (c limaCLI) run(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	a := c.argv(args...)
	cmd := exec.CommandContext(ctx, a[0], a[1:]...)
	cmd.Env = slices.Clone(c.env)
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// The group, not the leader: limactl runs ssh, which would hold the
	// pipes open past a timeout.
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var out bytes.Buffer
	errb := &tailBuf{max: 4 << 10}
	cmd.Stdout, cmd.Stderr = &out, errb
	if err := cmd.Run(); err != nil {
		msg := limaMsg(errb.String())
		if ctx.Err() == context.DeadlineExceeded {
			msg = strings.TrimSpace(fmt.Sprintf("timed out after %s %s", timeout, msg))
		}
		return out.Bytes(), &limaError{Cmd: args[0], Msg: msg, Err: err}
	}
	return out.Bytes(), nil
}

// limaMsg is limactl's stderr as a reason: its logrus lines' msg="..."
// fields when it wrote some, else the text.
func limaMsg(s string) string {
	var msgs []string
	for _, line := range strings.Split(s, "\n") {
		if _, m, ok := strings.Cut(line, ` msg="`); ok {
			if i := strings.LastIndex(m, `"`); i >= 0 {
				m = m[:i]
			}
			msgs = append(msgs, strings.ReplaceAll(m, `\"`, `"`))
		}
	}
	if len(msgs) > 0 {
		return strings.Join(msgs, "; ")
	}
	return strings.TrimSpace(s)
}

// cli resolves limactl: PATH, then where Homebrew installs it (a launchd
// agent's PATH has neither /opt/homebrew/bin nor /usr/local/bin).
func (d *limaDriver) cli() (limaCLI, error) {
	bin := d.bin
	if bin == "" {
		if p, err := exec.LookPath("limactl"); err == nil {
			bin = p
		} else {
			for _, p := range []string{"/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"} {
				if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
					bin = p
					break
				}
			}
		}
		if bin == "" {
			return limaCLI{}, errors.New("limactl is not installed")
		}
	}
	if !filepath.IsAbs(bin) {
		abs, err := filepath.Abs(bin)
		if err != nil {
			return limaCLI{}, fmt.Errorf("limactl %q has no absolute path", bin)
		}
		bin = abs
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		home = "/"
	}
	env := []string{"HOME=" + home, "PATH=" + limaPath}
	if u := os.Getenv("USER"); u != "" {
		env = append(env, "USER="+u)
	}
	if lh := os.Getenv("LIMA_HOME"); lh != "" && filepath.IsAbs(lh) {
		env = append(env, "LIMA_HOME="+lh) // where the owner's instances are
	}
	return limaCLI{bin: bin, env: append(env, d.env...)}, nil
}

// version is limactl's own version ("limactl version 2.2.1" → "2.2.1").
func (c limaCLI) version(ctx context.Context) string {
	out, err := c.run(ctx, limaCmdTimeout, "--version")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// limaInstance is the part of `limactl list --json <inst>` the driver
// reads.
type limaInstance struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	VMType   string `json:"vmType"`
	Arch     string `json:"arch"`
	Config   struct {
		MountType *string `json:"mountType"`
		Mounts    []struct {
			Location   string  `json:"location"`
			MountPoint *string `json:"mountPoint"`
			Writable   *bool   `json:"writable"`
		} `json:"mounts"`
	} `json:"config"`
}

// list is the one instance, by name: the driver never lists (or reads)
// another.
func (c limaCLI) list(ctx context.Context, name string) (limaInstance, error) {
	out, err := c.run(ctx, limaCmdTimeout, "list", "--json", name)
	if err != nil {
		var le *limaError
		if errors.As(err, &le) && strings.Contains(le.Msg, "No instance matching") {
			return limaInstance{}, fmt.Errorf("there is no lima instance %s", name)
		}
		return limaInstance{}, err
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var in limaInstance
		if json.Unmarshal(sc.Bytes(), &in) == nil && in.Name == name {
			return in, nil
		}
	}
	return limaInstance{}, fmt.Errorf("there is no lima instance %s", name)
}

// limaFacts is what a box's start depends on from the instance.
type limaFacts struct {
	inst limaInstance
	// writable is each writable virtiofs mount seen at the same path in
	// the guest: what a Tree or Mount must be under.
	writable []string
	// points is every mount point in the guest: hidden in each box.
	points []string
	// why is set when writable is empty for a reason other than none
	// being configured (another mount type).
	why string
}

// facts reads the instance's mounts. A location's "~" is the host's home
// (lima's own reading); a mount point that is not then absolute is the
// guest's business and qualifies for nothing.
func limaFactsOf(in limaInstance) limaFacts {
	f := limaFacts{inst: in}
	home, _ := os.UserHomeDir()
	expand := func(p string) string {
		if p == "~" {
			return home
		}
		if rest, ok := strings.CutPrefix(p, "~/"); ok && home != "" {
			return filepath.Join(home, rest)
		}
		return p
	}
	mt := ""
	if in.Config.MountType != nil {
		mt = *in.Config.MountType
	}
	for _, m := range in.Config.Mounts {
		loc := expand(m.Location)
		pt := loc
		if m.MountPoint != nil && *m.MountPoint != "" {
			pt = expand(*m.MountPoint)
		}
		if !filepath.IsAbs(pt) {
			continue
		}
		pt = filepath.Clean(pt)
		if pt != "/" && !slices.Contains(f.points, pt) {
			f.points = append(f.points, pt)
		}
		if mt != "virtiofs" || m.Writable == nil || !*m.Writable || !filepath.IsAbs(loc) || filepath.Clean(loc) != pt || pt == "/" {
			continue
		}
		f.writable = append(f.writable, pt)
	}
	if mt != "virtiofs" {
		f.why = fmt.Sprintf("the instance's mountType is %q, not virtiofs", mt)
	}
	return f
}

// running is the instance, Running: started first when it is Stopped and
// Manage allows it (the one thing Manage allows). Otherwise its state is
// the reason it is not.
func (d *limaDriver) running(ctx context.Context, cli limaCLI) (limaInstance, error) {
	in, err := cli.list(ctx, d.cfg.Instance)
	if err != nil {
		return in, err
	}
	if in.Status == "Stopped" && d.cfg.Manage {
		if _, err := cli.run(ctx, limaBootTimeout, "start", "--timeout", limaBootTimeout.String(), d.cfg.Instance); err != nil {
			return in, fmt.Errorf("instance %s is Stopped, and starting it (Manage) failed: %w", d.cfg.Instance, err)
		}
		if in, err = cli.list(ctx, d.cfg.Instance); err != nil {
			return in, err
		}
	}
	if in.Status != "Running" {
		return in, &limaStateError{Instance: d.cfg.Instance, State: in.Status}
	}
	return in, nil
}

// limaStateError is an instance that is not Running.
type limaStateError struct{ Instance, State string }

func (e *limaStateError) Error() string { return fmt.Sprintf("instance %s is %s", e.Instance, e.State) }

// limaGuestProbe is `box-agent probe`'s output: the guest's bwrap probe,
// and the guest's own arch and OS.
type limaGuestProbe struct {
	Probe Probe  `json:"probe"`
	Arch  string `json:"arch"`
	OS    string `json:"os"`
}

// guestProbe runs the guest's box-agent probe.
func (c limaCLI) guestProbe(ctx context.Context, inst, agent string) (limaGuestProbe, error) {
	out, err := c.run(ctx, limaProbeTimeout, "shell", "--workdir", "/", inst, "--", agent, "probe")
	if err != nil {
		return limaGuestProbe{}, err
	}
	var gp limaGuestProbe
	if err := json.Unmarshal(bytes.TrimSpace(out), &gp); err != nil {
		return limaGuestProbe{}, fmt.Errorf("%s probe wrote no probe: %v", agent, err)
	}
	return gp, nil
}

// ---- the probe --------------------------------------------------------

// Probe: limactl, the instance Running, its arch the host's, its mounts,
// then the guest's own bwrap probe. It never leaves anything running of
// its own; with Manage, a Stopped instance it finds is started (the VM is
// the owner's, and Manage is the owner saying so) and left running.
func (d *limaDriver) Probe() Probe {
	p := d.probe()
	d.pmu.Lock()
	d.cached = &p
	d.pmu.Unlock()
	return p
}

// Reprobe is the probe at box start: the same, since every fact (the
// instance's state, its mounts, the guest's bwrap) can change while a
// host agent lives, and none is costly to ask again.
func (d *limaDriver) Reprobe() Probe { return d.probe() }

func (d *limaDriver) cachedProbe() Probe {
	d.pmu.Lock()
	c := d.cached
	d.pmu.Unlock()
	if c != nil {
		return *c
	}
	return d.Probe()
}

func (d *limaDriver) clearProbe() {
	d.pmu.Lock()
	d.cached = nil
	d.pmu.Unlock()
}

func (d *limaDriver) probe() Probe {
	p := Probe{Kind: KindLima, Implemented: true, StartCost: 2 * time.Second}
	if d.hostOS() != "darwin" {
		p.Reason = "lima is macOS's here: a Linux host runs bwrap itself"
		return p
	}
	if d.cfg.Instance == "" {
		p.Reason = "no lima instance is adopted (LocalHostConfig.Lima.Instance)"
		p.Missing = []string{"service:lima"}
		return p
	}
	cli, err := d.cli()
	if err != nil {
		p.Reason, p.Missing = err.Error(), []string{"bin:limactl"}
		return p
	}
	ctx := context.Background()
	lv := cli.version(ctx)
	p.Detail = map[string]string{"instance": d.cfg.Instance, "lima.version": lv}
	in, err := d.running(ctx, cli)
	if in.Status != "" {
		p.Detail["vm.state"] = in.Status
		p.Detail["vm.type"] = in.VMType
		p.Detail["arch"] = goArch(in.Arch)
	}
	if err != nil {
		p.Reason, p.Missing = err.Error(), []string{"service:lima"}
		return p
	}
	if a := goArch(in.Arch); a != runtime.GOARCH {
		p.Reason = fmt.Sprintf("instance %s is %s, not the host's %s: it would be emulated", d.cfg.Instance, a, runtime.GOARCH)
		return p
	}
	f := limaFactsOf(in)
	mt := ""
	if in.Config.MountType != nil {
		mt = *in.Config.MountType
	}
	p.Detail["mount.type"] = mt
	w, _ := json.Marshal(f.writable)
	pts, _ := json.Marshal(f.points)
	p.Detail["mounts.writable"], p.Detail["mounts"] = string(w), string(pts)
	if f.why != "" {
		p.Detail["mounts.why"] = f.why
	}
	gp, err := cli.guestProbe(ctx, d.cfg.Instance, d.cfg.AgentPath)
	if err != nil {
		p.Reason = fmt.Sprintf("the guest's box-agent (%s) did not probe: %v", d.cfg.AgentPath, err)
		p.Missing = []string{"service:lima-guest"}
		return p
	}
	for k, v := range gp.Probe.Detail {
		p.Detail["guest."+k] = v
	}
	if gp.OS != "linux" || gp.Probe.Kind != KindBwrap {
		p.Reason = fmt.Sprintf("the guest's box-agent is not a linux bwrap prober (%s, %s)", gp.OS, gp.Probe.Kind)
		p.Missing = []string{"service:lima-guest"}
		return p
	}
	if gp.Arch != runtime.GOARCH {
		p.Reason = fmt.Sprintf("the guest's box-agent runs as %s, not the host's %s", gp.Arch, runtime.GOARCH)
		return p
	}
	if !gp.Probe.Available {
		// The guest's own tokens name guest installs: kept as a fact, not
		// as Missing, which a host maps to ITS install words.
		p.Reason = fmt.Sprintf("in instance %s: %s", d.cfg.Instance, gp.Probe.Reason)
		p.Missing = []string{"service:lima-guest"}
		if len(gp.Probe.Missing) > 0 {
			p.Detail["guest.missing"] = strings.Join(gp.Probe.Missing, " ")
		}
		return p
	}
	if len(gp.Probe.Missing) > 0 {
		p.Detail["guest.missing"] = strings.Join(gp.Probe.Missing, " ")
	}
	p.Available = true
	p.Version = "lima " + lv + " / bwrap " + gp.Probe.Version
	// The inner bwrap's walls, each as the guest measured it: a guarantee
	// the guest gave no provenance stays without one (not met).
	p.Guarantees = slices.Clone(gp.Probe.Guarantees)
	p.Provenance = maps.Clone(gp.Probe.Provenance)
	p.Basis = maps.Clone(gp.Probe.Basis)
	p.Detail["arch"] = gp.Arch
	if s := gp.Probe.Detail["seccomp"]; s != "" {
		p.Detail["seccomp"] = s // the guest kernel's (sysRule)
	}
	return p
}

// ---- per box ----------------------------------------------------------

// narrowBox: a Spec the instance's mounts cannot carry, or one asking for
// what a lima box cannot do, makes the kind unavailable for it, naming
// why.
func (d *limaDriver) narrowBox(p Probe, spec Spec) Probe {
	if !p.Available {
		return p
	}
	var writable []string
	_ = json.Unmarshal([]byte(p.Detail["mounts.writable"]), &writable)
	if err := limaRefuse(spec, d.cfg.Instance, writable); err != nil {
		p.Available = false
		p.Reason = err.(*UnavailableError).Reason
	}
	return p
}

// limaRefuse is the first Spec field a lima box cannot honor, as an
// *UnavailableError: refused, never dropped.
func limaRefuse(spec Spec, inst string, writable []string) error {
	no := func(format string, a ...any) error {
		return &UnavailableError{Kind: KindLima, Reason: fmt.Sprintf(format, a...)}
	}
	if spec.Image != "" {
		return no("Spec.Image is docker's: a lima box has no image")
	}
	if len(spec.HostPorts) > 0 {
		return no("Spec.HostPorts: a lima box's loopback is the guest's; nothing of the host's loopback reaches it")
	}
	under := func(p string) bool {
		if !filepath.IsAbs(p) {
			return false
		}
		p = filepath.Clean(p)
		for _, w := range writable {
			if within(p, w) {
				return true
			}
		}
		return false
	}
	if spec.Tree != "" && !under(spec.Tree) {
		return no("the tree %s is not under a writable mount of %s", spec.Tree, inst)
	}
	for _, m := range spec.Mounts {
		if !under(m.Src) {
			return no("the mount %s is not under a writable mount of %s", m.Src, inst)
		}
	}
	for _, o := range spec.Overlays {
		if !under(o.Lower) {
			return no("the overlay lower %s is not under a writable mount of %s", o.Lower, inst)
		}
	}
	return nil
}

// guestSpec is the Spec the guest's bwrap starts: spec, as a bwrap box,
// with every mount point of the instance hidden (the Tree and Mounts are
// bound back over them: bwrap binds after it hides).
func guestSpec(spec Spec, f limaFacts) Spec {
	g := spec
	g.Kind = KindBwrap
	g.Hide = slices.Clone(spec.Hide)
	for _, pt := range f.points {
		if !slices.Contains(g.Hide, pt) {
			g.Hide = append(g.Hide, pt)
		}
	}
	return g
}

// ---- the guest stream -------------------------------------------------

// The helper's stdin is a request frame (4-byte big-endian length, then
// limaRunRequest's JSON), then the link's bytes to the inner agent, raw;
// EOF ends the box. Its stdout is limaMagic, then frames: a type byte, a
// 4-byte big-endian length, the payload. The first frame is always
// limaFrameStart; then data; the last, after the box, limaFrameEnd.
const (
	limaMagic       = "agentkit-lima/1\n"
	limaFrameStart  = 'S'
	limaFrameData   = 'D'
	limaFrameEnd    = 'E'
	limaFrameMax    = 16 << 20
	limaDataMax     = 32 << 10
	limaHeaderBytes = 5
)

// limaRunRequest is what the host sends the helper first. HostRejects are
// the Mac's addresses and on-link prefixes (CIDR): the guest's box refuses
// them as it refuses its own (Spec.extraNets).
type limaRunRequest struct {
	Spec        Spec     `json:"spec"`
	HostRejects []string `json:"host_rejects,omitempty"`
}

// hostNets is the Mac's nets for a box's rejects.
func (d *limaDriver) hostNets() hostNets {
	if d.macNets != nil {
		return d.macNets()
	}
	return limaHostNets()
}

// limaRequest is the request for one box: the guest Spec and the Mac's
// nets.
func (d *limaDriver) limaRequest(spec Spec, f limaFacts) limaRunRequest {
	req := limaRunRequest{Spec: guestSpec(spec, f)}
	for _, p := range d.hostNets() {
		req.HostRejects = append(req.HostRejects, p.String())
	}
	return req
}

// limaStart is the helper's first frame: its bwrap Start's outcome.
type limaStart struct {
	Error    string   `json:"error,omitempty"`
	Provided Provided `json:"provided"`
	Arch     string   `json:"arch"`
	Hostname string   `json:"hostname"`
}

// limaEnd is the helper's last frame: the box's release, as the guest's
// bwrap driver checked it.
type limaEnd struct {
	Report    CleanupReport   `json:"report"`
	Error     string          `json:"error,omitempty"`
	Bootstrap *BootstrapError `json:"bootstrap,omitempty"`
	Stderr    string          `json:"stderr,omitempty"`
}

// limaFrames writes frames, one at a time.
type limaFrames struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *limaFrames) frame(t byte, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var h [limaHeaderBytes]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(payload)))
	if _, err := f.w.Write(append(h[:], payload...)); err != nil {
		return err
	}
	return nil
}

func (f *limaFrames) json(t byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return f.frame(t, b)
}

// readLimaFrame reads one frame; io.EOF only at a frame boundary.
func readLimaFrame(r io.Reader) (byte, []byte, error) {
	var h [limaHeaderBytes]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, errors.New("the guest stream ended inside a frame header")
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > limaFrameMax {
		return 0, nil, fmt.Errorf("a guest frame of %d bytes (more than %d)", n, limaFrameMax)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, errors.New("the guest stream ended inside a frame")
	}
	return h[0], b, nil
}

// ---- a box ------------------------------------------------------------

// limaBox is one box: the limactl shell carrying its helper.
type limaBox struct {
	// pid is limactl's (its group's: Setpgid), reaped through lead so a
	// keep-boxes handover (handover_lima.go) can hold it for its
	// successor. stdin is the helper's (the link's write end), outR its
	// stream, dr/dw the pipe the demux writes the link's bytes into (dr
	// is the link's read end), errR limactl's stderr into stderr: all
	// pipes this package holds, so a handover passes them on.
	pid    int
	lead   *leader
	stdin  *os.File
	outR   *os.File
	dr, dw *os.File
	errR   *os.File
	stderr *tailBuf
	dx     limaDemux

	// grace is limaKillGrace when the box started.
	grace    time.Duration
	inOnce   sync.Once
	killOnce sync.Once
	exited   chan struct{} // limactl was waited
	werr     error
	demuxed  chan struct{} // the stream ended
	started  chan limaStart
	gotStart bool

	mu     sync.Mutex
	end    *limaEnd
	demerr error
}

// closeStdin ends the box: the helper reads EOF.
func (b *limaBox) closeStdin() { b.inOnce.Do(func() { _ = b.stdin.Close() }) }

// killGroup kills limactl and its ssh (Setpgid: one group). The group,
// not only limactl: an ssh that outlived it would hold the stream open,
// and Wait with it. A group outlives its leader while a member lives, and
// its id is not reused while it does; once the stream is drained and
// limactl waited, nothing of it is left to kill.
func (b *limaBox) killGroup() {
	if b.ended() {
		return
	}
	_ = syscall.Kill(-b.pid, syscall.SIGKILL)
}

// ended is limactl waited and its stream drained.
func (b *limaBox) ended() bool {
	select {
	case <-b.exited:
	default:
		return false
	}
	select {
	case <-b.demuxed:
		return true
	default:
		return false
	}
}

// kill closes the helper's stdin, and kills limactl's group if the box
// has not ended within limaKillGrace. It does not block: Wait does.
func (b *limaBox) kill() error {
	b.closeStdin()
	b.killOnce.Do(func() {
		go func() {
			t := time.NewTimer(b.grace)
			defer t.Stop()
			done := make(chan struct{})
			go func() { _ = b.wait(); close(done) }()
			select {
			case <-done:
			case <-t.C:
				b.killGroup()
			}
		}()
	})
	return nil
}

// limaDemux is the demux's position in the stream: the bytes read and
// not yet a frame (raw), the data frame's bytes not yet written to the
// link (out), whether the magic was read. It owns its buffers, with no
// reader ahead of it, so a stop at a deadline (a handover) keeps exactly
// what the successor's demux goes on from.
type limaDemux struct {
	limaPos

	stopping atomic.Bool
	stopped  chan struct{} // closed as the demux returns, stopped or ended
	halted   bool          // it returned at a deadline while stopping
}

// limaPos is the demux's position, as a handover carries it.
type limaPos struct {
	Raw   []byte `json:"raw,omitempty"`
	Out   []byte `json:"out,omitempty"`
	Magic bool   `json:"magic,omitempty"`
}

// demux reads the helper's stream: the start frame to started, data to
// the link, the end frame kept. A write to a link the host has closed is
// dropped and the stream still drained, so the end frame is read. It goes
// on from b.dx (a handover's position).
func (b *limaBox) demux() {
	stopped := b.dx.stopped
	halted := false
	defer func() {
		b.dx.halted = halted
		if !halted {
			close(b.demuxed)
		}
		close(stopped)
	}()
	fail := func(err error) {
		b.mu.Lock()
		b.demerr = err
		b.mu.Unlock()
		_ = b.dw.Close()
		_, _ = io.Copy(io.Discard, b.outR)
	}
	halt := func(err error) bool {
		if b.dx.stopping.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
			halted = true
			return true
		}
		return false
	}
	buf := make([]byte, 64<<10)
	for {
		for len(b.dx.Out) > 0 {
			n, err := b.dw.Write(b.dx.Out)
			b.dx.Out = b.dx.Out[n:]
			if err != nil {
				if halt(err) {
					return
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					continue // a handover undone (thaw): write on
				}
				b.dx.Out = nil // the host closed the link: dropped
			}
		}
		if !b.dx.Magic {
			if len(b.dx.Raw) >= len(limaMagic) {
				if string(b.dx.Raw[:len(limaMagic)]) != limaMagic {
					fail(fmt.Errorf("the guest helper did not start its stream (read %q)", b.dx.Raw[:len(limaMagic)]))
					return
				}
				b.dx.Raw, b.dx.Magic = b.dx.Raw[len(limaMagic):], true
				continue
			}
		} else if len(b.dx.Raw) >= limaHeaderBytes {
			n := binary.BigEndian.Uint32(b.dx.Raw[1:limaHeaderBytes])
			if n > limaFrameMax {
				fail(fmt.Errorf("a guest frame of %d bytes (more than %d)", n, limaFrameMax))
				return
			}
			if len(b.dx.Raw) >= limaHeaderBytes+int(n) {
				t := b.dx.Raw[0]
				payload := slices.Clone(b.dx.Raw[limaHeaderBytes : limaHeaderBytes+int(n)])
				b.dx.Raw = b.dx.Raw[limaHeaderBytes+int(n):]
				if err := b.frame(t, payload); err != nil {
					fail(err)
					return
				}
				continue
			}
		}
		k, err := b.outR.Read(buf)
		b.dx.Raw = append(b.dx.Raw, buf[:k]...)
		switch {
		case err == nil:
			continue
		case errors.Is(err, os.ErrDeadlineExceeded):
			if halt(err) {
				return
			}
			continue // a handover undone (thaw): read on
		case k > 0:
			continue // the bytes first: the next Read says the error again
		case err != io.EOF:
			fail(err)
			return
		}
		switch {
		case !b.dx.Magic:
			b.mu.Lock()
			b.demerr = fmt.Errorf("the guest helper did not start its stream (read %q)", b.dx.Raw)
			b.mu.Unlock()
		case len(b.dx.Raw) > 0 && len(b.dx.Raw) < limaHeaderBytes:
			b.mu.Lock()
			b.demerr = errors.New("the guest stream ended inside a frame header")
			b.mu.Unlock()
		case len(b.dx.Raw) > 0:
			b.mu.Lock()
			b.demerr = errors.New("the guest stream ended inside a frame")
			b.mu.Unlock()
		}
		_ = b.dw.Close()
		return
	}
}

// startDemux runs the demux, from b.dx.
func (b *limaBox) startDemux() {
	b.dx.stopped = make(chan struct{})
	go b.demux()
}

// frame is one whole frame of the stream.
func (b *limaBox) frame(t byte, payload []byte) error {
	switch t {
	case limaFrameStart:
		var s limaStart
		if err := json.Unmarshal(payload, &s); err != nil {
			s.Error = "the guest's start frame: " + err.Error()
		}
		if !b.gotStart {
			b.gotStart = true
			b.started <- s
		}
	case limaFrameData:
		b.dx.Out = payload
	case limaFrameEnd:
		var e limaEnd
		if err := json.Unmarshal(payload, &e); err != nil {
			e = limaEnd{Report: notChecked(""), Error: "the guest's end frame: " + err.Error()}
		}
		b.mu.Lock()
		b.end = &e
		b.mu.Unlock()
	default:
		return fmt.Errorf("a guest frame of type %q", t)
	}
	return nil
}

// wait is the box ended: limactl waited, the stream drained.
func (b *limaBox) wait() error {
	<-b.exited
	<-b.demuxed
	return b.werr
}

// release is the guest's report: the helper's end frame, or, when it sent
// none, a report that checked nothing (and says why).
func (b *limaBox) release() (CleanupReport, error) {
	_ = b.wait()
	b.mu.Lock()
	end, derr := b.end, b.demerr
	b.mu.Unlock()
	if end == nil {
		why := "the guest helper ended without a cleanup report"
		if b.werr != nil {
			why += " (" + b.werr.Error() + ")"
		}
		if derr != nil {
			why += ": " + derr.Error()
		}
		if s := strings.TrimSpace(b.stderr.String()); s != "" {
			why += "; stderr: " + s
		}
		rep := notChecked("")
		rep.Errors = []string{why}
		return rep, errors.New("isolation: lima: " + why)
	}
	rep := end.Report.counted()
	if rep.Dirty() {
		// The guest's error crossed as text: the host's is ErrDirty again,
		// for a caller's errors.Is (the report keeps the guest's errors).
		return rep, dirtyError(rep)
	}
	if end.Error != "" {
		return rep, errors.New("isolation: lima guest: " + end.Error)
	}
	return rep, nil
}

// stderrTail is limactl's stderr, then the guest box's own.
func (b *limaBox) stderrTail() string {
	s := strings.TrimSpace(b.stderr.String())
	b.mu.Lock()
	end := b.end
	b.mu.Unlock()
	if end != nil && end.Stderr != "" {
		if s != "" {
			s += "\n"
		}
		s += "guest: " + strings.TrimSpace(end.Stderr)
	}
	return s
}

// ---- the Driver -------------------------------------------------------

// Command: the one-shot path is bwrap's own, on Linux. A lima box is
// acquired (Host.Acquire), so its release can check what it left.
func (d *limaDriver) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, &UnavailableError{Kind: KindLima, Reason: "a lima box is acquired (Host.Acquire); the one-shot Command path is bwrap's"}
}

// Start runs one bwrap box in the instance, through the guest helper. The
// host's agentPath is not used: the box agent is the guest's
// (LimaConfig.AgentPath, linux), which is also the helper.
func (d *limaDriver) Start(ctx context.Context, spec Spec, _ string) (*Started, error) {
	unavailable := func(format string, a ...any) error {
		return &UnavailableError{Kind: KindLima, Reason: fmt.Sprintf(format, a...)}
	}
	if d.hostOS() != "darwin" {
		return nil, unavailable("lima is macOS's here: a Linux host runs bwrap itself")
	}
	if d.cfg.Instance == "" {
		return nil, unavailable("no lima instance is adopted (LocalHostConfig.Lima.Instance)")
	}
	if err := checkLimaConfig(d.cfg); err != nil {
		return nil, err
	}
	cli, err := d.cli()
	if err != nil {
		return nil, unavailable("%v", err)
	}
	in, err := d.running(ctx, cli)
	if err != nil {
		return nil, unavailable("%v", err)
	}
	f := limaFactsOf(in)
	if err := limaRefuse(spec, d.cfg.Instance, f.writable); err != nil {
		return nil, err
	}
	req, err := json.Marshal(d.limaRequest(spec, f))
	if err != nil {
		return nil, err
	}
	if len(req) > limaFrameMax {
		return nil, fmt.Errorf("isolation: the box's spec is %d bytes (more than %d)", len(req), limaFrameMax)
	}

	a := cli.argv("shell", "--workdir", "/", d.cfg.Instance, "--", d.cfg.AgentPath, "run")
	cmd := exec.Command(a[0], a[1:]...) // not ctx's: the box outlives the call
	cmd.Env = slices.Clone(cli.env)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Every pipe is one this package holds (a handover passes each on):
	// the helper's stdin and stream, limactl's stderr, and the link's
	// read side, which the demux writes.
	var all []*os.File
	pipe := func() (r, w *os.File) {
		if err == nil {
			if r, w, err = os.Pipe(); err == nil {
				all = append(all, r, w)
			}
		}
		return r, w
	}
	inR, inW := pipe()
	outR, outW := pipe()
	errR, errW := pipe()
	dr, dw := pipe()
	if err != nil {
		for _, f := range all {
			f.Close()
		}
		return nil, err
	}
	b := &limaBox{stdin: inW, outR: outR, dr: dr, dw: dw, errR: errR, stderr: &tailBuf{max: 8 << 10}, grace: limaKillGrace,
		exited: make(chan struct{}), demuxed: make(chan struct{}), started: make(chan limaStart, 1)}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	if err := cmd.Start(); err != nil {
		for _, f := range all {
			f.Close()
		}
		return nil, &BootstrapError{Kind: KindLima, Exit: ExitBootstrap, Reason: err.Error()}
	}
	inR.Close()
	outW.Close()
	errW.Close()
	b.pid = cmd.Process.Pid
	b.lead = ownedLeader(b.pid)
	go func() { _, _ = io.Copy(b.stderr, errR) }()
	go func() { b.werr = b.lead.reap(nil, cmd.Wait); close(b.exited) }()
	b.startDemux()
	// The request, then nothing until the host's link writes: the helper
	// reads exactly the frame before it starts the box.
	go func() {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(req)))
		if _, err := b.stdin.Write(append(h[:], req...)); err != nil {
			b.closeStdin()
		}
	}()
	fail := func(reason string) (*Started, error) {
		b.closeStdin()
		b.killGroup()
		_ = b.wait()
		_ = dr.Close()
		return nil, &BootstrapError{Kind: KindLima, Exit: ExitBootstrap, Reason: reason}
	}
	t := time.NewTimer(limaStartTimeout)
	defer t.Stop()
	var st limaStart
	select {
	case st = <-b.started:
	case <-b.demuxed:
		select {
		case st = <-b.started:
		default:
			_ = b.wait()
			b.mu.Lock()
			derr := b.demerr
			b.mu.Unlock()
			why := "the guest helper ended before it started the box"
			if derr != nil {
				why += ": " + derr.Error()
			}
			return fail(why + "; stderr: " + strings.TrimSpace(b.stderr.String()))
		}
	case <-t.C:
		return fail(fmt.Sprintf("the guest helper did not start the box within %s; stderr: %s", limaStartTimeout, strings.TrimSpace(b.stderr.String())))
	}
	if st.Error != "" {
		return fail("in instance " + d.cfg.Instance + ": " + st.Error)
	}
	// The host stamps the pick's own (provided(fresh)); this is the same
	// narrowing, for a caller of the driver alone. The arch is the guest's.
	pv := provided(forBox(d, d.cachedProbe(), spec, &hostRules{}))
	pv.Arch = st.Arch
	return b.startedAs(pv, st.Hostname), nil
}

// startedAs is the box's Started (Start, and resumeLimaBox).
func (b *limaBox) startedAs(pv Provided, hostname string) *Started {
	st := &Started{
		Link:     &pipeLink{r: b.dr, w: b.stdin},
		Provided: pv,
		Wait:     b.wait,
		Kill:     b.kill,
		Usage: func() (Usage, error) {
			// The box's cgroup is the guest's: not read across the VM.
			return Usage{NotMeasured: []string{"cpu", "memory", "memory.peak"}}, nil
		},
		SetLimits: func(Limits) error {
			return &UnavailableError{Kind: KindLima, Reason: "a lima box's limits are set at Acquire: its cgroup is the guest's"}
		},
		Release: b.release,
		Stderr:  b.stderrTail,
		// The guest's hostname: the box's, and not the host's.
		Hostname: hostname,
		Bootstrap: func() error {
			_ = b.wait()
			b.mu.Lock()
			end := b.end
			b.mu.Unlock()
			if end != nil && end.Bootstrap != nil {
				be := *end.Bootstrap
				return &be
			}
			return nil
		},
	}
	st.handover = func() (*driverHandover, error) { return b.handover(hostname) }
	return st
}
