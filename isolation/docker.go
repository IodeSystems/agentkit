package isolation

// The rootless docker kind (design §4, aw4's spec). A box is a container of
// an image pinned by digest, run by the user's OWN daemon: rootless docker
// maps the container's root to the host user, so a box that breaks out of
// its container is the user, never root. A rootful socket (or docker-group
// access to one) is refused outright: every container of that daemon is
// root on the host, and no flag here changes that.
//
// The driver speaks the `docker` CLI (no SDK: the module has no third-party
// dependency). Every command is an exact argv on the CLI's absolute path,
// no shell, a timeout (dockerCmdTimeout), and an environment of HOME
// alone: the socket is named with --host on every call, so neither
// DOCKER_HOST nor a context in the user's environment can redirect a box
// to another daemon. Every image is run with --pull never: nothing is
// pulled at Acquire, the host's owner provisions images.
//
// One box, in start order:
//
//  1. NetEgress only: a holder container (the NetHelper image, `sleep`) on
//     the default bridge owns the box's network namespace and its hostname.
//  2. NetEgress only: the NetHelper loads egressTable (bwrap.go's rules,
//     the container's resolvers in place of pasta's DNS address) into that
//     namespace with NET_ADMIN, and a second run READS IT BACK (nft list
//     table inet box) and compares it rule by rule. A failure or a mismatch
//     stops the start: the agent never runs unfenced. The box itself has
//     every capability dropped, so nothing in it can flush the table.
//  3. The box: `docker create` (its errors are a refusal before anything
//     ran), then `docker start -a -i`, whose stdio is the link to the box
//     agent, bound read-only at /.isolation/box-agent. The container is
//     created -i --rm: when the link closes, or the process holding it
//     dies, the agent reads EOF, the container ends and docker removes it.
//
// What a box sees of the host: the Tree, read-write at its own path (its
// git protected as bwrap protects it: gitBinds, the same binds), the
// Spec's Mounts (named mounts and workspace leases arrive as Mounts), and
// nothing else: no other host path is bound, nothing is published (no -p),
// the log driver is none (the link is the container's stdout, and a log
// would keep every byte of it, box.init's secrets included).
//
// Guarantees, each PROBED, and each only for what was measured here:
// docker info's own report that the daemon is rootless and has the cgroup
// controllers for limits.cgroup; for net.policy, a REAL connect: the probe
// listens on a private address of the host, has a box reach it with no
// table, then refuses it with the table (and from a --network none box).
// A configured NetHelper alone claims nothing. Per box (narrowBox): an
// Image is required, net.policy stays only for a network mode the probe
// measured, and what docker cannot do is refused (Overlays, HostPorts,
// Spec.Cgroup, Limits.MemoryHigh), never quietly dropped.
//
// Release kills the box and its holder, removes them, and checks
// (CleanupReport): no container labeled as the box's is left (a sidecar
// nobody removed is dirt), no volume it had, no process in its pid
// namespace (held open from the box's first process, as bwrap's are), and
// its cgroup is gone. Dirty taints the host.
//
// Liveness across host agents (the reaper): each host instance holds an
// flock on <state dir>/instance-<id>.lock for its life (the file records
// pid and start time), and labels every container it runs with its id and
// that path. Before its first box an instance removes the containers of
// instances that are DEAD: the lock can be taken, or its recorded pid now
// has another start time. "Not mine" is never enough, so two host agents
// side by side during a handover never kill each other's boxes.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// dockerAgentInBox is where the box agent is bound in every container.
	dockerAgentInBox = "/.isolation/box-agent"
	// dockerAgentDir is its directory: a read-only tmpfs (dockerBinds).
	dockerAgentDir = "/.isolation"

	// The labels on every container this driver runs: the instance that
	// ran it, the box it belongs to, the instance's lock file (the
	// reaper's liveness check reads exactly that file), and its role.
	dockerLabelHost = "agentkit.isolation.host"
	dockerLabelBox  = "agentkit.isolation.box"
	dockerLabelLock = "agentkit.isolation.lock"
	dockerLabelRole = "agentkit.isolation.role"

	// dockerMeasured is a probe's Detail for a network mode whose refusal
	// was measured (net.egress, net.none): narrowBox keeps net.policy only
	// for it.
	dockerMeasured = "refused (measured)"

	// dockerHolderSleep is the holder's sleep: as long as sleep(1) takes.
	dockerHolderSleep = "2147483647"
)

var (
	// dockerCmdTimeout bounds every docker command but the box's own
	// attach (which is the box: Kill and Release end it).
	dockerCmdTimeout = 60 * time.Second
	// dockerStartTimeout bounds a box's container reaching running.
	dockerStartTimeout = 60 * time.Second
	// dockerDialTimeout bounds each of the probe's connects.
	dockerDialTimeout = 3 * time.Second
)

// The registered docker driver is the process's: the zero DockerConfig
// (the user's rootless socket, no NetHelper). A LocalHost uses its own,
// configured by LocalHostConfig.Docker (hostRules.drivers).
func init() { Register(newDockerDriver(DockerConfig{}, "")) }

type dockerDriver struct {
	cfg DockerConfig
	// hostAgent is LocalHostConfig.AgentPath: the agent when cfg names
	// none, for the probe's measurement (a Start is handed its own).
	hostAgent string
	// bin is the docker CLI ("" = docker on PATH) and env what is added to
	// its environment: a test's fake binary and its scenario.
	bin string
	env []string
	// stateDir holds the instance lock ("" = dockerStateDir()).
	stateDir string
	// pruneScope, when set (tests), is one more label every object a
	// prune lists must carry (dockerprune.go).
	pruneScope string
	// holderNet and dnsUpstream are the tests' and the net.domains
	// measurement's: the holder's docker network ("" = bridge) and the box
	// resolver's upstream ("" = the container's resolvers).
	holderNet   string
	dnsUpstream string

	pmu    sync.Mutex
	cached *Probe
	netf   *dockerNet // the last measurement: a Reprobe reuses it

	imu  sync.Mutex
	inst *dockerInstance
	seq  atomic.Int64
}

func newDockerDriver(cfg DockerConfig, hostAgent string) *dockerDriver {
	return &dockerDriver{cfg: cfg, hostAgent: hostAgent}
}

func (*dockerDriver) Kind() Kind { return KindDocker }

// boxScratch: a docker box's /tmp is a tmpfs of its own container.
func (*dockerDriver) boxScratch() string { return "/tmp" }

func (d *dockerDriver) agentPath(start string) string {
	if d.cfg.AgentPath != "" {
		return d.cfg.AgentPath
	}
	if start != "" {
		return start
	}
	return d.hostAgent
}

// imageDigest is the one pin a box's image may have: sha256, 64 hex.
var (
	imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageName   = regexp.MustCompile(`^[a-z0-9]+([._/:-][a-z0-9]+)*$`)
)

// checkImageRef refuses an image that is not "name@sha256:<digest>": a tag
// names whatever the registry says today, and a box records the root
// filesystem that ran. A name that carries a tag beside the digest
// ("alpine:3@sha256:...") is refused too: docker ignores the tag when a
// digest is given, and the ref would read as a tag pin.
func checkImageRef(ref string) error {
	name, digest, ok := strings.Cut(ref, "@")
	if !ok || strings.Contains(digest, "@") {
		return fmt.Errorf("image %q is not pinned: name@sha256:<digest> only (a tag is refused)", ref)
	}
	if !imageDigest.MatchString(digest) {
		return fmt.Errorf("image %q: the digest is not sha256:<64 hex>", ref)
	}
	last := name[strings.LastIndexByte(name, '/')+1:]
	if !imageName.MatchString(name) || strings.Contains(last, ":") {
		return fmt.Errorf("image %q: %q is not an image name with no tag", ref, name)
	}
	return nil
}

// checkDockerConfig refuses a DockerConfig that would not mean what it
// says, at NewLocalHost.
func checkDockerConfig(c DockerConfig) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: LocalHostConfig.Docker.%s", fmt.Sprintf(format, a...))
	}
	if c.Host != "" {
		if p, ok := strings.CutPrefix(c.Host, "unix://"); !ok || !filepath.IsAbs(p) {
			return bad("Host %q is not unix://<absolute path> (the rootless socket)", c.Host)
		}
	}
	if c.AgentPath != "" && !filepath.IsAbs(c.AgentPath) {
		return bad("AgentPath %q is not absolute", c.AgentPath)
	}
	if c.NetHelper != "" {
		if err := checkImageRef(c.NetHelper); err != nil {
			return bad("NetHelper: %v", err)
		}
	}
	return nil
}

// dockerStateDir is where instance locks live: $XDG_STATE_HOME, else
// ~/.local/state, under agentkit-isolation.
func dockerStateDir() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" || !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			home = os.TempDir()
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "agentkit-isolation")
}

// ---- the CLI ----------------------------------------------------------

// dockerCLI is one daemon's CLI: the binary's absolute path, the socket,
// and the environment every command runs with.
type dockerCLI struct {
	bin  string
	host string // unix:///...
	sock string
	env  []string
}

// dockerError is a docker command that failed: its subcommand and stderr.
type dockerError struct {
	Cmd string
	Msg string
	Err error
}

func (e *dockerError) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("docker %s: %v", e.Cmd, e.Err)
	}
	return fmt.Sprintf("docker %s: %s", e.Cmd, e.Msg)
}

func (e *dockerError) Unwrap() error { return e.Err }

// noSuch reports whether err is docker saying the object is not there.
func noSuch(err error) bool {
	var de *dockerError
	if !errors.As(err, &de) {
		return false
	}
	m := strings.ToLower(de.Msg)
	return strings.Contains(m, "no such container") || strings.Contains(m, "no such object") ||
		strings.Contains(m, "no such volume") || strings.Contains(m, "not found")
}

// argv is the exact command for args.
func (c dockerCLI) argv(args ...string) []string {
	return append([]string{c.bin, "--host", c.host}, args...)
}

// run runs one docker command to its end, bounded by dockerCmdTimeout.
func (c dockerCLI) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerCmdTimeout)
	defer cancel()
	a := c.argv(args...)
	cmd := exec.CommandContext(ctx, a[0], a[1:]...)
	cmd.Env = slices.Clone(c.env)
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	errb := &tailBuf{max: 4 << 10}
	cmd.Stdout, cmd.Stderr = &out, errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if ctx.Err() == context.DeadlineExceeded {
			msg = strings.TrimSpace(fmt.Sprintf("timed out after %s %s", dockerCmdTimeout, msg))
		}
		return out.Bytes(), &dockerError{Cmd: args[0], Msg: msg, Err: err}
	}
	return out.Bytes(), nil
}

// cli resolves the binary and the socket; missing is the probe token for
// what is not there.
func (d *dockerDriver) cli() (dockerCLI, string, error) {
	bin := d.bin
	if bin == "" {
		p, err := exec.LookPath("docker")
		if err != nil {
			return dockerCLI{}, "bin:docker", errors.New("the docker CLI is not installed")
		}
		bin = p
	}
	if !filepath.IsAbs(bin) {
		abs, err := filepath.Abs(bin)
		if err != nil {
			return dockerCLI{}, "bin:docker", fmt.Errorf("the docker CLI %q has no absolute path", bin)
		}
		bin = abs
	}
	sock := ""
	if d.cfg.Host != "" {
		sock = strings.TrimPrefix(d.cfg.Host, "unix://")
	} else {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir == "" || !filepath.IsAbs(dir) {
			dir = "/run/user/" + strconv.Itoa(os.Getuid())
		}
		sock = filepath.Join(dir, "docker.sock")
	}
	if err := ownSocket(sock); err != nil {
		return dockerCLI{}, "service:dockerd-rootless", err
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		home = "/"
	}
	env := append([]string{"HOME=" + home}, d.env...)
	return dockerCLI{bin: bin, host: "unix://" + sock, sock: sock, env: env}, "", nil
}

// ownSocket refuses a socket that is not the user's own: a rootful
// daemon's (root's, or the docker group's) runs every container as root.
func ownSocket(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("no rootless docker socket at %s (dockerd-rootless is not running)", path)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("the docker socket %s is not this user's own: a rootful daemon is refused (its containers run as root)", path)
	}
	return nil
}

// dockerInfo is the part of `docker info` the probe reads.
type dockerInfo struct {
	ServerVersion   string
	SecurityOptions []string
	CgroupVersion   string
	CgroupDriver    string
	Architecture    string
	OSType          string
	MemoryLimit     bool
	PidsLimit       bool
	CPUShares       bool
}

func (c dockerCLI) info(ctx context.Context) (dockerInfo, error) {
	out, err := c.run(ctx, nil, "info", "--format", "{{json .}}")
	if err != nil {
		return dockerInfo{}, err
	}
	var in dockerInfo
	if err := json.Unmarshal(bytes.TrimSpace(out), &in); err != nil {
		return dockerInfo{}, fmt.Errorf("docker info: %v", err)
	}
	return in, nil
}

// goArch is a docker architecture name as GOARCH spells it.
func goArch(a string) string {
	switch a {
	case "x86_64":
		return "amd64"
	case "aarch64":
		return "arm64"
	}
	return a
}

// ---- the probe --------------------------------------------------------

// Probe: the rootless daemon, its cgroup support, and (with a NetHelper)
// the egress measurement. It never leaves a container running.
func (d *dockerDriver) Probe() Probe {
	p := d.probe(true)
	d.pmu.Lock()
	d.cached = &p
	d.pmu.Unlock()
	return p
}

// Reprobe is the probe at box start: the daemon asked again, the egress
// measurement reused (the box's own start reads its table back, and fails
// closed on it).
func (d *dockerDriver) Reprobe() Probe { return d.probe(false) }

// cachedProbe is this driver's probe, run once until clearProbe.
func (d *dockerDriver) cachedProbe() Probe {
	d.pmu.Lock()
	c := d.cached
	d.pmu.Unlock()
	if c != nil {
		return *c
	}
	return d.Probe()
}

func (d *dockerDriver) clearProbe() {
	d.pmu.Lock()
	d.cached, d.netf = nil, nil
	d.pmu.Unlock()
}

func (d *dockerDriver) probe(measure bool) Probe {
	p := Probe{Kind: KindDocker, Implemented: true, StartCost: 1500 * time.Millisecond}
	if runtime.GOOS != "linux" {
		p.Reason = "rootless docker is Linux's (Docker Desktop on macOS is a VM of its own)"
		return p
	}
	cli, miss, err := d.cli()
	if err != nil {
		p.Reason, p.Missing = err.Error(), []string{miss}
		return p
	}
	ctx := context.Background()
	info, err := cli.info(ctx)
	if err != nil {
		p.Reason, p.Missing = "the docker daemon did not answer: "+err.Error(), []string{"service:dockerd-rootless"}
		return p
	}
	if !slices.Contains(info.SecurityOptions, "name=rootless") {
		p.Reason = fmt.Sprintf("the docker daemon at %s is not rootless: its containers run as root on the host", cli.sock)
		p.Missing = []string{"service:dockerd-rootless"}
		return p
	}
	p.Available = true
	p.Version = info.ServerVersion
	p.Detail = map[string]string{"socket": cli.sock, "arch": goArch(info.Architecture),
		"cgroup": "v" + info.CgroupVersion + " " + info.CgroupDriver}
	// What a container is, by construction, given the argv this driver
	// writes: its image and the Spec's binds as its whole filesystem, its
	// own pid namespace, --init and removal as its reaping, the Spec's
	// environment alone (boxEnv), a pinned image as its userland.
	p.Guarantees = []Guarantee{GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GEnvClean, GLinuxSame}
	if info.CgroupVersion == "2" && info.MemoryLimit && info.PidsLimit && info.CPUShares {
		p.Guarantees = append(p.Guarantees, GLimitsCgroup)
		p.Basis = map[Guarantee]string{GLimitsCgroup: memoryLimitBasis}
	} else {
		p.Missing = append(p.Missing, "service:cgroup-delegation")
		p.Detail["limits.cgroup"] = "the daemon reports no cgroup v2 memory, pids and cpu controllers (cpu, memory and pids must be delegated to the user)"
	}
	nf := d.netFacts(ctx, cli, measure)
	if nf.missing != "" {
		p.Missing = append(p.Missing, nf.missing)
	}
	for k, v := range nf.detail() {
		p.Detail[k] = v
	}
	if nf.egress || nf.none {
		p.Guarantees = append(p.Guarantees, GNetPolicy)
	}
	hostGPUs.probeGPUs(&p, true) // gpu.go
	p.Provenance = probedAll(p.Guarantees)
	why := nf.domainsWhy
	if why == "" {
		why = "not measured (it needs the egress measurement first)"
	}
	return claimDomains(p, &domainMeasure{ok: nf.domains, why: why})
}

// dockerNet is what the probe measured of the network walls.
type dockerNet struct {
	egress, none bool
	// domains is net.domains measured (measureDomains), domainsWhy why not.
	domains    bool
	domainsWhy string
	target     string // the host address the connects aimed at
	why        string // why net.policy is not claimed (in full or part)
	missing    string
}

func (n dockerNet) detail() map[string]string {
	m := map[string]string{}
	set := func(k string, ok bool) {
		if ok {
			m[k] = dockerMeasured
		} else {
			m[k] = "not measured"
		}
	}
	set("net.egress", n.egress)
	set("net.none", n.none)
	if n.target != "" {
		m["net.target"] = n.target
	}
	if n.why != "" {
		m["net.policy"] = n.why
	}
	return m
}

// netFacts is the measurement, reused unless measure (or none was made).
func (d *dockerDriver) netFacts(ctx context.Context, cli dockerCLI, measure bool) dockerNet {
	if d.cfg.NetHelper == "" {
		return dockerNet{missing: "image:nft-helper",
			why: "DockerConfig.NetHelper is not set: net.policy is not claimed, NetEgress is refused; NetNone and NetFull run"}
	}
	if _, err := cli.run(ctx, nil, "image", "inspect", "--format", "{{.Id}}", d.cfg.NetHelper); err != nil {
		return dockerNet{missing: "image:nft-helper", why: "the NetHelper image " + d.cfg.NetHelper + " is not provisioned here"}
	}
	d.pmu.Lock()
	prev := d.netf
	d.pmu.Unlock()
	if prev != nil && !measure {
		return *prev
	}
	nf := d.measure(ctx, cli)
	d.pmu.Lock()
	d.netf = &nf
	d.pmu.Unlock()
	return nf
}

// hostPrivateAddr is a private IPv4 address of this host: what a box on
// the bridge reaches through rootlesskit unless the table refuses it (the
// LAN address, a VPN's), so the one a refusal is measured against.
func hostPrivateAddr() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip := n.IP.To4(); ip != nil && ip.IsPrivate() {
					return ip.String()
				}
			}
		}
	}
	return ""
}

// measure is the real connect: a listener on a private address of the
// host; a box on the bridge with no table must reach it (else nothing is
// measured: the refusal would not be the table's), then must not once the
// egress table is loaded and read back; and a --network none box must not
// reach it either. Only an accepted connection from the host's own
// address counts as reached: a LAN stranger's does not.
func (d *dockerDriver) measure(ctx context.Context, cli dockerCLI) dockerNet {
	agent := d.agentPath("")
	if agent == "" {
		return dockerNet{why: "no box agent to measure with (LocalHostConfig.AgentPath or DockerConfig.AgentPath)"}
	}
	addr := hostPrivateAddr()
	if addr == "" {
		return dockerNet{why: "this host has no private IPv4 address to measure a refusal against"}
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		return dockerNet{why: "cannot listen on " + addr + ": " + err.Error()}
	}
	defer ln.Close()
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if h, _, _ := net.SplitHostPort(c.RemoteAddr().String()); h == addr {
				hits.Add(1)
			}
			c.Close()
		}
	}()
	target := ln.Addr().String()
	nf := dockerNet{target: target}
	inst, err := d.ready(ctx, cli)
	if err != nil {
		nf.why = err.Error()
		return nf
	}
	// reach is whether the box behind sc reaches the listener now: a
	// connect, then the listener's accept (bounded by the same timeout).
	reach := func(sc *RemoteScope) bool {
		before := hits.Load()
		dctx, cancel := context.WithTimeout(ctx, dockerDialTimeout)
		defer cancel()
		if c, err := sc.Dial(dctx, "tcp", target); err == nil {
			_ = c.Close()
			for hits.Load() == before && dctx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
			}
		}
		return hits.Load() > before
	}
	probeSpec := func(n Network) Spec { return Spec{Kind: KindDocker, Image: d.cfg.NetHelper, Network: n} }

	// none: no route at all.
	if b, err := d.startBox(ctx, cli, inst, probeSpec(NetNone), agent, "probe", false, false); err != nil {
		nf.why = "the none box did not start: " + err.Error()
	} else {
		if sc, err := Connect(ctx, b.link); err != nil {
			nf.why = "the none box did not answer: " + err.Error()
		} else {
			nf.none = !reach(sc)
			_ = sc.Close()
		}
		_, _ = b.release()
	}

	// egress: reached without the table, refused with it.
	b, err := d.startBox(ctx, cli, inst, probeSpec(NetEgress), agent, "probe", true, false)
	if err != nil {
		nf.why = "the egress box did not start: " + err.Error()
		return nf
	}
	defer b.release()
	sc, err := Connect(ctx, b.link)
	if err != nil {
		nf.why = "the egress box did not answer: " + err.Error()
		return nf
	}
	defer sc.Close()
	if !reach(sc) {
		nf.why = fmt.Sprintf("a box with no table did not reach %s either: a refusal there would not be the table's", target)
		return nf
	}
	if err := b.loadEgress(ctx, nil); err != nil {
		nf.why = "the egress table: " + err.Error()
		return nf
	}
	nf.egress = !reach(sc)
	if !nf.egress {
		nf.why = fmt.Sprintf("the egress table did not refuse %s", target)
		return nf
	}
	if err := d.measureDomains(ctx, cli, inst, agent, addr); err != nil {
		nf.domainsWhy = err.Error()
	} else {
		nf.domains = true
	}
	return nf
}

// measureDomains is net.domains measured on a real box (dnsprobe.go): a
// NetNone box allowing dnsProbeName on port 9, its resolver's upstream a
// probeUpstream on the host's private address (reachable from the bridge
// only by the resolver's marked socket). dnsProbeAddr is not reachable
// from a container, so the connect is not tried; the allow set is read
// back instead: the address is in it after the answer, and was refused
// before.
func (d *dockerDriver) measureDomains(ctx context.Context, cli dockerCLI, inst *dockerInstance, agent, hostAddr string) error {
	up, err := newProbeUpstream(hostAddr)
	if err != nil {
		return err
	}
	defer up.Close()
	spec := Spec{Kind: KindDocker, Image: d.cfg.NetHelper, Network: NetNone,
		Rules: []Rule{{Dir: "egress", Action: "allow", To: dnsProbeName, Ports: []PortRange{{From: 9}}, Proto: "tcp"}}}
	b, err := d.startBoxWith(ctx, cli, inst, spec, agent, "probe", true, true, net.JoinHostPort(hostAddr, strconv.Itoa(up.port)))
	if err != nil {
		return fmt.Errorf("the measuring box did not start: %w", err)
	}
	defer b.release()
	sc, err := Connect(ctx, b.link)
	if err != nil {
		return fmt.Errorf("the measuring box did not answer: %w", err)
	}
	defer sc.Close()
	if err := measureDomainBox(ctx, sc, dnsProbeAddr+":9", false, nil); err != nil {
		return err
	}
	out, err := b.nft(ctx, nil, "list", "set", "inet", "box", "d4_0")
	if err != nil {
		return fmt.Errorf("read the allow set back: %w", err)
	}
	if !strings.Contains(string(out), dnsProbeAddr) {
		return errors.New("the allowed name's address is not in the allow set after its answer")
	}
	before, err := b.setHits(ctx, "d4_0")
	if err != nil {
		return err
	}
	if before != 0 {
		return errors.New("a connect passed the allow set before its name resolved")
	}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if c, err := sc.Dial(dctx, "tcp", dnsProbeAddr+":9"); err == nil {
		c.Close()
	}
	cancel()
	if after, err := b.setHits(ctx, "d4_0"); err != nil {
		return err
	} else if after == 0 {
		return errors.New("a connect to the allowed name's address did not pass the allow set")
	}
	return nil
}

// setHits is the packet counter of the chain's accept through set.
func (b *dockerBox) setHits(ctx context.Context, set string) (int, error) {
	out, err := b.nft(ctx, nil, "list", "chain", "inet", "box", "out")
	if err != nil {
		return 0, fmt.Errorf("read the chain back: %w", err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if !strings.Contains(l, "@"+set+" ") {
			continue
		}
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "packets" {
				return strconv.Atoi(f[i+1])
			}
		}
	}
	return 0, fmt.Errorf("no counter on the %s accept", set)
}

// ---- per box ----------------------------------------------------------

// imageRule is p for a box with spec as far as images go: Spec.Image is
// docker's alone (a bwrap box has no image to run), and a docker box has
// no root filesystem without one.
func imageRule(p Probe, spec Spec) Probe {
	switch {
	case !p.Available:
	case spec.Image != "" && p.Kind != KindDocker:
		p.Available = false
		p.Reason = fmt.Sprintf("Spec.Image is docker's: a %s box has no image", p.Kind)
	case spec.Image == "" && p.Kind == KindDocker:
		p.Available = false
		p.Reason = "a docker box needs Spec.Image (name@sha256:<digest>)"
	}
	return p
}

// narrowBox: what docker cannot do for this spec makes it unavailable for
// it (the reason names the field), and net.policy stays only for the
// network mode the probe measured: --network none for a none box with no
// domain rule, the egress holder for egress. A fenced none box (domain
// rules) is neither, and gets no net.policy.
func (d *dockerDriver) narrowBox(p Probe, spec Spec) Probe {
	if !p.Available {
		return p
	}
	if err := dockerRefuse(spec, d.cfg); err != nil {
		p.Available = false
		p.Reason = err.Error()
		var ue *UnavailableError
		if errors.As(err, &ue) {
			p.Reason = ue.Reason
		}
		return p
	}
	key := map[Network]string{NetEgress: "net.egress", NetNone: "net.none"}[netOf(spec)]
	if netOf(spec) == NetNone && hasDomainRules(spec) {
		// A none box with a domain rule (allow or deny) is FENCED (Create's
		// fenced): the default bridge and an nft table with an output chain
		// only, so the other containers on the bridge reach its listeners.
		// That is not the --network none the net.none measurement is of, and
		// it never inherits net.none's claim (security review 5, M1).
		key = ""
	}
	if key == "" || p.Detail[key] != dockerMeasured {
		if slices.Contains(p.Guarantees, GNetPolicy) {
			p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return g == GNetPolicy })
			prov := make(map[Guarantee]Provenance, len(p.Provenance))
			for g, v := range p.Provenance {
				if g != GNetPolicy {
					prov[g] = v
				}
			}
			p.Provenance = prov
		}
	}
	return narrowDomains(p, spec)
}

// dockerRefuse is the first Spec field a docker box cannot honor. Each is
// refused, never dropped: a wall the caller asked for and did not get is
// worse than a refusal, because the caller believes it.
func dockerRefuse(spec Spec, cfg DockerConfig) error {
	no := func(format string, a ...any) error {
		return &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf(format, a...)}
	}
	if spec.Image == "" {
		return no("a docker box needs Spec.Image (name@sha256:<digest>)")
	}
	if err := checkImageRef(spec.Image); err != nil {
		return no("%v", err)
	}
	switch {
	case len(spec.Overlays) > 0:
		return no("Spec.Overlays: a container with every capability dropped cannot mount an overlay (use a read-only mount)")
	case len(spec.HostPorts) > 0:
		return no("Spec.HostPorts: nothing of the host's loopback reaches a docker box (allow the host's address with a Rule instead)")
	case spec.Cgroup != "":
		return no("Spec.Cgroup: docker places each container in a cgroup of its own (use Limits, or CgroupParent: a systemd slice under the user's manager)")
	case spec.Limits.MemoryHigh != 0:
		return no("Limits.MemoryHigh: docker has no flag for memory.high (--memory-reservation is memory.low on cgroup v2, a different limit)")
	case spec.Limits.CPUWeight < 0 || spec.Limits.CPUWeight > 10000:
		return no("Limits.CPUWeight %d is not 1..10000", spec.Limits.CPUWeight)
	}
	if spec.Limits.CPUMax != 0 {
		if _, err := cpuMaxValue(spec.Limits.CPUMax); err != nil {
			return no("%v", err)
		}
	}
	n := netOf(spec)
	switch n {
	case NetEgress:
		if cfg.NetHelper == "" {
			return no("NetEgress needs DockerConfig.NetHelper (the nft image that loads the egress table): without it the LAN and the host's own addresses are reachable; use NetNone or NetFull, or configure one")
		}
	case NetNone, NetFull:
	default:
		return no("network %q is not none, egress or full", spec.Network)
	}
	ipRules, domRules := splitRules(spec.Rules)
	if _, err := nftAllow(ipRules); err != nil {
		return no("%v", err)
	}
	dp, err := planDomains(domRules, ipRules, n)
	if err != nil {
		return no("%v", err)
	}
	switch {
	case dp != nil && cfg.NetHelper == "":
		return no("domain rules need DockerConfig.NetHelper (the nft image: it loads the table and runs the box's resolver)")
	case dp == nil && len(spec.Rules) > 0 && n != NetEgress:
		return no("network rules apply to the egress preset only (none has no route; full has no firewall)")
	}
	if spec.CgroupParent != "" {
		if _, err := dockerSlice(spec.CgroupParent); err != nil {
			return no("%v", err)
		}
	}
	paths := append([]string{spec.Tree}, spec.Hide...)
	for _, m := range spec.Mounts {
		paths = append(paths, m.Src, m.Dst)
	}
	for _, p := range paths {
		if strings.ContainsAny(p, ",\"\n:") {
			return no("path %q: docker's --mount and --tmpfs cannot carry a comma, quote, colon or newline", p)
		}
	}
	return nil
}

// dockerSlice maps a CgroupParent directory to the systemd slice docker's
// --cgroup-parent takes (the systemd cgroup driver, the one rootless docker
// can limit under): the directory must be a slice under the user's manager
// at the path systemd gives that slice's name ("a-b.slice" lives in
// a.slice/a-b.slice). Anything else is refused: a container placed
// elsewhere than asked would be counted by another parent's memory.peak.
func dockerSlice(dir string) (string, error) {
	base := userManagerCgroup() + "/" // DelegatedCgroup's parents are here
	rel, ok := strings.CutPrefix(filepath.Clean(dir), base)
	if !ok || rel == "" {
		return "", fmt.Errorf("CgroupParent %s is not under the user's systemd manager (%s): docker's --cgroup-parent takes a slice there", dir, base)
	}
	parts := strings.Split(rel, "/")
	last := parts[len(parts)-1]
	name, ok := strings.CutSuffix(last, ".slice")
	if !ok || name == "" {
		return "", fmt.Errorf("CgroupParent %s is not a systemd slice", dir)
	}
	words := strings.Split(name, "-")
	if len(words) != len(parts) {
		return "", fmt.Errorf("CgroupParent %s is not where systemd puts the slice %s", dir, last)
	}
	for i := range parts {
		if parts[i] != strings.Join(words[:i+1], "-")+".slice" {
			return "", fmt.Errorf("CgroupParent %s is not where systemd puts the slice %s", dir, last)
		}
	}
	return last, nil
}

// runcWeight is runc's (1.3+) cpu.weight for a --cpu-shares value: the
// map that keeps 1024 at the kernel default of 100.
func runcWeight(shares int64) int64 {
	switch {
	case shares <= 2:
		return 1
	case shares >= 262144:
		return 10000
	}
	l := math.Log2(float64(shares))
	return int64(math.Ceil(math.Pow(10, (l*l+125*l)/612.0-7.0/34.0)))
}

// sharesFor is the smallest --cpu-shares whose cpu.weight reaches w. The
// start reads cpu.weight back: a runtime that maps shares differently
// fails the start, never runs the box with another weight.
func sharesFor(w int64) int64 {
	lo, hi := int64(2), int64(262144)
	for lo < hi {
		m := (lo + hi) / 2
		if runcWeight(m) >= w {
			hi = m
		} else {
			lo = m + 1
		}
	}
	return lo
}

// dockerLimitArgs are Limits as docker's cgroup flags. MemoryMax is also
// the swap limit (--memory-swap = --memory: no swap), as memory.max is a
// hard limit on bwrap's cgroup.
func dockerLimitArgs(l Limits) []string {
	var a []string
	if l.MemoryMax > 0 {
		v := strconv.FormatInt(l.MemoryMax, 10)
		a = append(a, "--memory", v, "--memory-swap", v)
	}
	if l.Pids > 0 {
		a = append(a, "--pids-limit", strconv.FormatInt(l.Pids, 10))
	}
	if l.CPUWeight > 0 {
		a = append(a, "--cpu-shares", strconv.FormatInt(sharesFor(l.CPUWeight), 10))
	}
	if l.CPUMax > 0 {
		// --cpus is CPUs as a decimal; docker writes cpu.max with its
		// 100 ms period, the same value cpuMaxValue gives (checkLimits
		// reads it back).
		a = append(a, "--cpus", strconv.FormatFloat(float64(l.CPUMax)/1000, 'f', -1, 64))
	}
	return a
}

// dockerBinds is the box's binds as --mount flags: the agent first, then
// orderedBinds (bwrap's: the Tree, its git binds, Mounts, by depth), then
// Hide as tmpfs over them. It is every host path the box sees.
func dockerBinds(spec Spec, agent string) []string {
	// The agent's directory is a read-only tmpfs of its own and the agent a
	// read-only bind in it. The box is uid 0 on a writable root: with the
	// file's bind alone it renamed /.isolation aside (no capability needed
	// on a directory it owns) and planted a binary at the agent's path
	// (secreview-3 C1). A mount point cannot be renamed (EBUSY), and the
	// box has no CAP_SYS_ADMIN to unmount either.
	a := []string{"--mount", "type=tmpfs,dst=" + dockerAgentDir + ",readonly",
		"--mount", "type=bind,src=" + agent + ",dst=" + dockerAgentInBox + ",readonly"}
	ob := orderedBinds(spec)
	for i := 0; i+2 < len(ob); i += 3 {
		m := "type=bind,src=" + ob[i+1] + ",dst=" + ob[i+2]
		if ob[i] != "--bind" {
			m += ",readonly"
		}
		a = append(a, "--mount", m)
	}
	for _, h := range spec.Hide {
		a = append(a, "--tmpfs", h+":rw,nosuid,nodev"+tmpfsOpt(tmpfsSize(spec)))
	}
	return a
}

// tmpfsOpt is a docker --tmpfs size option, "" for unsized.
func tmpfsOpt(n int64) string {
	if n <= 0 {
		return ""
	}
	return ",size=" + strconv.FormatInt(n, 10)
}

// dockerScratchSize is a docker box's /tmp size: its scratch, so
// ScratchMax, else the tmpfs size (scratch.go).
func dockerScratchSize(spec Spec) int64 {
	if spec.ScratchMax > 0 {
		return spec.ScratchMax
	}
	return tmpfsSize(spec)
}

// dockerCreateArgs is the box container's `docker create` argv after the
// CLI's own flags. holder, when set, is the container whose network
// namespace (and hostname) the box joins; else the box has its own.
func dockerCreateArgs(spec Spec, name, holder, agent string, labels []string) ([]string, error) {
	a := []string{"create", "-i", "--rm", "--init", "--pull", "never", "--name", name}
	switch {
	case holder != "":
		a = append(a, "--network", "container:"+holder)
	case netOf(spec) == NetNone:
		a = append(a, "--network", "none", "--hostname", name)
		a = append(a, dockerSelfHosts(name)...)
	default:
		a = append(a, "--network", "bridge", "--hostname", name)
		a = append(a, dockerSelfHosts(name)...)
	}
	a = append(a, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-driver", "none", "--user", "0:0")
	a = append(a, labels...)
	if spec.hostTmp != "" {
		// A disk scratch (medium.go): the host's <ScratchDir>/box-*/tmp.
		a = append(a, "--mount", "type=bind,src="+spec.hostTmp+",dst=/tmp")
	} else {
		a = append(a, "--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777"+tmpfsOpt(dockerScratchSize(spec)))
	}
	a = append(a, "--tmpfs", "/run/isolation:rw,nosuid,nodev,mode=0755"+tmpfsOpt(tmpfsSize(spec)))
	a = append(a, dockerLimitArgs(spec.Limits)...)
	if spec.CgroupParent != "" {
		slice, err := dockerSlice(spec.CgroupParent)
		if err != nil {
			return nil, err
		}
		a = append(a, "--cgroup-parent", slice)
	}
	a = append(a, dockerBinds(spec, agent)...)
	a = append(a, dockerGPUArgs(spec.gpu)...)
	keys := []string{}
	for i, kv := range spec.Env {
		// A NUL would end the argument in execve: refused, not cut.
		if err := checkNUL("env", i, kv); err != nil {
			return nil, err
		}
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("isolation: env entry %q is not KEY=VALUE", redactKV(kv))
		}
		a = append(a, "--env", kv)
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	kj, _ := json.Marshal(keys)
	a = append(a, "--env", boxEnvKeys+"="+string(kj))
	dir := spec.Tree
	if dir == "" {
		dir = "/"
	}
	return append(a, "--workdir", dir, "--entrypoint", dockerAgentInBox, spec.Image, boxAgentArg), nil
}

// ---- the instance, and the reaper -------------------------------------

// dockerInstance is this host's identity to the daemon: its id (on every
// container's label) and its held lock.
type dockerInstance struct {
	id   string
	lock string
	f    *os.File
	reap sync.Once
}

// labels are the instance's labels for a container of box in role.
func (in *dockerInstance) labels(box, role string) []string {
	return []string{"--label", dockerLabelHost + "=" + in.id, "--label", dockerLabelBox + "=" + box,
		"--label", dockerLabelLock + "=" + in.lock, "--label", dockerLabelRole + "=" + role}
}

// instance is the held lock, taken on first use: a host that never runs a
// docker box writes no state.
func (d *dockerDriver) instance() (*dockerInstance, error) {
	d.imu.Lock()
	defer d.imu.Unlock()
	if d.inst != nil {
		return d.inst, nil
	}
	dir := d.stateDir
	if dir == "" {
		dir = dockerStateDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("isolation: docker state dir: %w", err)
	}
	var rb [8]byte
	_, _ = rand.Read(rb[:])
	id := hex.EncodeToString(rb[:])
	path := filepath.Join(dir, "instance-"+id+".lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("isolation: docker instance lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("isolation: docker instance lock: %w", err)
	}
	// The start time is procInfo's (sys_linux.go: /proc's clock ticks;
	// sys_darwin.go: kern.proc's p_starttime in µs), the same reading
	// instanceDead compares it with on this machine. 0: not had, and the
	// check then trusts the pid alone.
	start := uint64(0)
	if e, ok := procInfo(os.Getpid()); ok {
		start = e.start
	}
	fmt.Fprintf(f, "%d %d\n", os.Getpid(), start)
	d.inst = &dockerInstance{id: id, lock: path, f: f}
	return d.inst, nil
}

// ready is the instance with the dead instances' containers reaped, once.
func (d *dockerDriver) ready(ctx context.Context, cli dockerCLI) (*dockerInstance, error) {
	in, err := d.instance()
	if err != nil {
		return nil, err
	}
	in.reap.Do(func() { _, _ = d.reapDead(ctx, cli, in) })
	return in, nil
}

// close lets the instance go: its lock file is removed, then unlocked. A
// LocalHost closes it after its boxes are released.
func (d *dockerDriver) close() {
	d.imu.Lock()
	defer d.imu.Unlock()
	if d.inst == nil {
		return
	}
	_ = os.Remove(d.inst.lock)
	_ = d.inst.f.Close()
	d.inst = nil
}

// instanceDead reports whether the instance id, whose lock is at lock, is
// dead by real liveness, and how to let its lock go after the reap. A lock
// path that is not an instance lock named for id is never judged: nothing
// is killed on a guess.
func instanceDead(id, lock string) (bool, func()) {
	if !filepath.IsAbs(lock) || filepath.Base(lock) != "instance-"+id+".lock" {
		return false, nil
	}
	f, err := os.OpenFile(lock, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return true, func() {} // it closed (or its state is gone): the lock is free
	}
	if err != nil {
		return false, nil
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		return true, func() { _ = os.Remove(lock); f.Close() }
	}
	// Held. Dead only if the recorded process is not the one alive at its
	// pid. Two holders outlive their instance: an fd its process left to a
	// child, and a PEER'S REAPER, which holds the lock it won while it
	// removes the containers (every Driver on a daemon reaps every dead
	// instance on it, so two hosts starting together race for the same
	// one). Held is therefore not alive: only the recorded process is,
	// and only a recorded process PROVABLY gone makes a held lock dead.
	b := make([]byte, 64)
	n, _ := f.ReadAt(b, 0)
	f.Close()
	var pid int
	var start uint64
	if _, err := fmt.Sscanf(string(b[:n]), "%d %d", &pid, &start); err != nil || pid <= 0 {
		return false, nil
	}
	if !recordedGone(pid, start) {
		return false, nil
	}
	// The name goes too: with an outliving fd no one else ever would (its
	// holder is not a reaper), and every later reaper would judge the same
	// dead instance again. A peer reaper removes it anyway; a second remove
	// is a no-op. The holder's fd keeps its inode.
	return true, func() { _ = os.Remove(lock) }
}

// recordedGone reports whether the process an instance lock recorded (pid,
// and its start time when not 0) is PROVABLY gone. It fails safe: a
// held lock is a live host's unless this says otherwise, because a wrong
// "gone" kills a live peer's containers and a wrong "alive" only leaves a
// dead one's for the next reaper.
//
// Gone is kill(pid, 0) answering ESRCH (no process at the pid, on every
// OS), or a process at the pid that procInfo reads as a zombie (it exited:
// its fds, the lock's among them, are closed) or with a start time other
// than the recorded one (the pid was reused). A process procInfo cannot
// read (a layout this build does not know, a /proc without stat) is
// alive: the pid exists and nothing proves it is another process.
func recordedGone(pid int, start uint64) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	e, ok := procInfo(pid)
	if !ok {
		return false
	}
	return e.zombie || (start != 0 && e.start != start)
}

// reapDead removes every container of an instance that is dead (kill,
// then remove: rm -f), and returns their ids. A live peer's containers are
// never touched, whatever their age.
func (d *dockerDriver) reapDead(ctx context.Context, cli dockerCLI, self *dockerInstance) ([]string, error) {
	out, err := cli.run(ctx, nil, "ps", "-a", "--no-trunc", "--filter", "label="+dockerLabelHost,
		"--format", `{{.ID}}	{{.Label "`+dockerLabelHost+`"}}	{{.Label "`+dockerLabelLock+`"}}`)
	if err != nil {
		return nil, err
	}
	type inst struct{ id, lock string }
	byInst := map[inst][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 3 || f[1] == "" || f[1] == self.id {
			continue
		}
		k := inst{f[1], f[2]}
		byInst[k] = append(byInst[k], f[0])
	}
	var reaped []string
	var errs []error
	for k, ids := range byInst {
		dead, let := instanceDead(k.id, k.lock)
		if !dead {
			continue
		}
		if err := cli.removeContainers(ctx, removeWait, true, ids...); err != nil {
			errs = append(errs, err)
		} else {
			reaped = append(reaped, ids...)
		}
		let()
	}
	sort.Strings(reaped)
	return reaped, errors.Join(errs...)
}

// ---- a box ------------------------------------------------------------

// dockerBox is one box's containers and what its release checks.
type dockerBox struct {
	cli    dockerCLI
	inst   *dockerInstance
	name   string
	holder string // "" without one (NetNone, NetFull)
	// guard is the box resolver's sidecar ("" without domain rules), its
	// attach, and the events it reports on stdout.
	guard string
	ev    netEvents
	// guardProc is the resolver's CLI (docker run -i), guardWait its
	// wait; guardOut its stdout (the events), guardIn its stdin (flush
	// requests), guardErr its stderr into guardTail: pipes this package
	// holds, so a keep-boxes handover (handover_docker.go) passes them on.
	guardProc *os.Process
	guardWait func() error
	guardOut  *os.File
	guardIn   *os.File
	guardErr  *os.File
	guardTail *tailBuf
	// agent is the box agent's host path (the resolver is its dns mode);
	// dnsUpstream overrides the resolver's upstream (the measurement's).
	agent       string
	dnsUpstream string
	helper      string
	spec        Spec
	marks       *boxMarks

	link *pipeLink
	// attach is the box's docker start -a -i CLI, errR its stderr (a pipe
	// this package holds, read into stderr).
	attach *os.Process
	lead   *leader
	errR   *os.File
	waited chan struct{}
	werr   error
	stderr *tailBuf

	mu      sync.Mutex
	running bool   // the container ran (its pid was learned)
	cgroup  string // its cgroup directory, once learned
	volumes []string
	// scratch is the box's disk scratch on the host ("" for a memory
	// one), its lock held until release removes it (scratch.go).
	scratch     string
	scratchLock *os.File

	killOnce sync.Once
	killed   int
	once     sync.Once
	rep      CleanupReport
	rerr     error
}

// onNetEvent is Started.OnNetEvent: set only with a resolver.
func (b *dockerBox) onNetEvent() func(func(Event)) {
	if b.guard == "" {
		return nil
	}
	return b.ev.set
}

// onNetFlush is Started.NetFlush: set only with a resolver.
func (b *dockerBox) onNetFlush() func() {
	if b.guard == "" {
		return nil
	}
	return b.ev.flush
}

// names is the containers this box started, the box first.
func (b *dockerBox) names() []string {
	n := []string{b.name}
	if b.guard != "" {
		n = append(n, b.guard)
	}
	if b.holder != "" {
		n = append(n, b.holder)
	}
	return n
}

// common is the hardening every container of the box gets.
func (b *dockerBox) common(role string) []string {
	return append([]string{"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--log-driver", "none"},
		b.inst.labels(b.name, role)...)
}

// startHolder starts the holder: the box's netns and hostname, on the
// default bridge (rootlesskit's network).
func (b *dockerBox) startHolder(ctx context.Context, network string) error {
	if network == "" {
		network = "bridge"
	}
	args := append([]string{"run", "-d", "--rm", "--pull", "never", "--name", b.holder, "--hostname", b.name, "--network", network},
		dockerSelfHosts(b.name)...) // the box's own name on loopback (hostsfile.go)
	args = append(args, b.common("holder")...)
	args = append(args, "--entrypoint", "sleep", b.helper, dockerHolderSleep)
	_, err := b.cli.run(ctx, nil, args...)
	return err
}

// resolvers is the nameservers the holder's containers use, from the
// resolv.conf docker wrote for it: the only private addresses the table
// lets through (port 53 only).
func (b *dockerBox) resolvers(ctx context.Context) ([]string, error) {
	out, err := b.cli.run(ctx, nil, "inspect", "--format", "{{.ResolvConfPath}}", b.holder)
	if err != nil {
		return nil, err
	}
	path := strings.TrimSpace(string(out))
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("docker gave no resolv.conf for %s", b.holder)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the box's resolv.conf: %w", err)
	}
	var ns []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if ip := net.ParseIP(f[1]); ip != nil && !ip.IsLoopback() {
				ns = append(ns, ip.String())
			}
		}
	}
	return ns, nil
}

// dnsAccept is the table's pass lines for the resolvers: DNS only.
func dnsAccept(ns []string) []string {
	var out []string
	for _, s := range ns {
		fam := "ip"
		if net.ParseIP(s).To4() == nil {
			fam = "ip6"
		}
		out = append(out, fam+" daddr "+s+" meta l4proto { tcp, udp } th dport 53 accept")
	}
	return out
}

// loadEgress loads the egress table into the holder's netns, then reads
// it back and compares: what the box runs behind is what was written.
func (b *dockerBox) loadEgress(ctx context.Context, rules []Rule) error {
	ipRules, domRules := splitRules(rules)
	allow, err := nftAllow(ipRules)
	if err != nil {
		return err
	}
	dp, err := planDomains(domRules, ipRules, netOf(b.spec))
	if err != nil {
		return err
	}
	// The host's and rootlesskit's own addresses and on-link prefixes
	// (hostnets.go): rootlesskit carries the box's connects out through
	// host sockets, as pasta does for bwrap. Read now, at the box's start.
	nets := mergeNets(readHostNets(), dockerdNets(b.cli.sock))
	var ns []string
	if dp == nil || b.dnsUpstream == "" {
		if ns, err = b.resolvers(ctx); err != nil {
			return err
		}
	}
	if dp != nil {
		// The box's resolver forwards to the container's resolvers (or the
		// measurement's); the box itself reaches none of them.
		ups := []string{b.dnsUpstream}
		if b.dnsUpstream == "" {
			ups = nil
			for _, s := range ns {
				ups = append(ups, net.JoinHostPort(s, "53"))
			}
		}
		if len(ups) == 0 {
			return errors.New("the box's network has no resolver for its own to forward to")
		}
		if _, err := b.nft(ctx, []byte(domainTable(ups, allow, dp, nets)), "-f", "-"); err != nil {
			return fmt.Errorf("load the egress table: %w", err)
		}
		out, err := b.nft(ctx, nil, "list", "table", "inet", "box")
		if err != nil {
			return fmt.Errorf("read the egress table back: %w", err)
		}
		if err := compareDomainTable(string(out), dp.sets, domainChain(ups, allow, dp, nets)); err != nil {
			return err
		}
		return b.startGuard(ctx, guardConfig(dp, ups[0], "nft", ""), ups)
	}
	pass := dnsAccept(ns)
	if _, err := b.nft(ctx, []byte(egressTableWith(pass, allow, nets)), "-f", "-"); err != nil {
		return fmt.Errorf("load the egress table: %w", err)
	}
	out, err := b.nft(ctx, nil, "list", "table", "inet", "box")
	if err != nil {
		return fmt.Errorf("read the egress table back: %w", err)
	}
	return compareEgress(string(out), egressChain(pass, allow, nets))
}

// nft runs the NetHelper's nft in the holder's netns with NET_ADMIN.
func (b *dockerBox) nft(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	a := append([]string{"run", "-i", "--rm", "--pull", "never", "--network", "container:" + b.holder,
		"--cap-add", "NET_ADMIN", "--user", "0:0"}, b.common("loader")...)
	a = append(a, "--entrypoint", "nft", b.helper)
	return b.cli.run(ctx, stdin, append(a, args...)...)
}

// startGuard runs the box's resolver (dnsguard.go): a sidecar of the
// NetHelper image in the holder's netns, with NET_ADMIN (it writes the
// sets) and NET_BIND_SERVICE (port 53) only, the agent binary bound in as
// its entrypoint, its config on argv. Its stdout is a "ready" line once
// it serves, then the denial events. The box starts only after ready.
func (b *dockerBox) startGuard(ctx context.Context, cfg dnsGuardConfig, ups []string) error {
	cfg.Upstreams = ups
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	b.guard = b.name + "-dns"
	args := []string{"run", "-i", "--rm", "--pull", "never", "--name", b.guard, "--network", "container:" + b.holder,
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges",
		"--log-driver", "none", "--user", "0:0"}
	args = append(args, b.inst.labels(b.name, "dns")...)
	args = append(args, "--mount", "type=bind,src="+b.agent+",dst="+dockerAgentInBox+",readonly",
		"--entrypoint", dockerAgentInBox, b.helper, "dns", string(raw))
	a := b.cli.argv(args...)
	cmd := exec.Command(a[0], a[1:]...) // not ctx's: it lives with the box
	cmd.Env = slices.Clone(b.cli.env)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var ends []*os.File // the child's ends, closed once it started
	pipe := func() (r, w *os.File) {
		if err == nil {
			r, w, err = os.Pipe()
		}
		return r, w
	}
	outR, outW := pipe()
	inR, inW := pipe()
	errR, errW := pipe()
	ends = append(ends, outW, inR, errW)
	if err != nil {
		for _, f := range []*os.File{outR, outW, inR, inW, errR, errW} {
			if f != nil {
				f.Close()
			}
		}
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{outR, outW, inR, inW, errR, errW} {
			f.Close()
		}
		return err
	}
	for _, f := range ends {
		f.Close()
	}
	b.guardTail = &tailBuf{max: 4 << 10}
	go func() { _, _ = io.Copy(b.guardTail, errR) }()
	b.guardProc, b.guardWait = cmd.Process, cmd.Wait
	b.guardOut, b.guardIn, b.guardErr = outR, inW, errR
	b.ev.control(inW)
	ready := make(chan error, 1)
	go func() {
		// The first line a byte at a time: the reader after it owns
		// every byte from there (a handover carries its position).
		line, err := readLineUnbuffered(outR, 256)
		if err != nil || strings.TrimSpace(line) != "ready" {
			ready <- fmt.Errorf("the box's resolver did not start: %s", strings.TrimSpace(line+" "+b.guardTail.String()))
			return
		}
		ready <- nil
		b.ev.read(outR)
	}()
	select {
	case err := <-ready:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(dockerStartTimeout):
		return fmt.Errorf("the box's resolver was not ready after %s", dockerStartTimeout)
	}
}

// readLineUnbuffered reads up to a newline (or max bytes) one byte at a
// time, so nothing after it is read.
func readLineUnbuffered(r io.Reader, max int) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for len(b) < max {
		n, err := r.Read(one)
		if n == 1 {
			b = append(b, one[0])
			if one[0] == '\n' {
				return string(b), nil
			}
		}
		if err != nil {
			return string(b), err
		}
	}
	return string(b), errors.New("an over-long line")
}

// guardResolv is the resolv.conf every box with domain rules gets, bound
// read-only over /etc/resolv.conf: the box's own resolver, nothing else.
// One file for every box (its content never varies), in the state dir.
func (b *dockerBox) guardResolv() (string, error) {
	p := filepath.Join(filepath.Dir(b.inst.lock), "resolv-dns.conf")
	want := "nameserver " + dnsGuardIP + "\n"
	if raw, err := os.ReadFile(p); err == nil && string(raw) == want {
		return p, nil
	}
	tmp := p + ".tmp" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

// compareDomainTable is compareEgress for a table with sets: each set
// written is listed once with its type and the timeout flag, and nothing
// else is; the chain compares as compareEgress does.
func compareDomainTable(listing string, sets []string, want []string) error {
	var rest []string
	found := map[string]bool{}
	lines := strings.Split(listing, "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		name, ok := strings.CutPrefix(l, "set ")
		if !ok {
			rest = append(rest, lines[i])
			continue
		}
		name = strings.TrimSuffix(name, " {")
		typ, timeout := "", false
		for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "}"; i++ {
			f := strings.TrimSpace(strings.SplitN(lines[i], "#", 2)[0])
			if t, ok := strings.CutPrefix(f, "type "); ok {
				typ = t
			}
			if f == "flags timeout" {
				timeout = true
			}
		}
		wantTyp := "ipv4_addr"
		if strings.HasPrefix(name, "d6_") {
			wantTyp = "ipv6_addr"
		}
		if !slices.Contains(sets, name) || found[name] || typ != wantTyp || !timeout {
			return fmt.Errorf("the egress table read back is not the one loaded: set %s (type %q, timeout %v)", name, typ, timeout)
		}
		found[name] = true
	}
	if len(found) != len(sets) {
		return fmt.Errorf("the egress table read back is not the one loaded: %d sets, %d written", len(found), len(sets))
	}
	return compareEgress(strings.Join(rest, "\n"), want)
}

var (
	nftSet  = regexp.MustCompile(`\{ ([^{}]*) \}`)
	nftMask = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)/32\b|([0-9a-f:]*:[0-9a-f:]*)/128\b`)
	// nftCounter is a counter as listed, its numbers dropped.
	nftCounter = regexp.MustCompile(`counter packets \d+ bytes \d+`)
)

// normNft is a rule as nft lists it, from either side: one space between
// words, a host mask (/32, /128) dropped, set elements sorted, a set of
// one written as its element. nft lists a rule that way whatever way it
// was written.
func normNft(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = nftCounter.ReplaceAllString(s, "counter")
	s = nftMask.ReplaceAllString(s, "$1$2")
	return nftSet.ReplaceAllStringFunc(s, func(m string) string {
		els := strings.Split(nftSet.FindStringSubmatch(m)[1], ", ")
		sort.Strings(els)
		if len(els) == 1 {
			return els[0]
		}
		return "{ " + strings.Join(els, ", ") + " }"
	})
}

// compareEgress checks nft's listing of table inet box against the chain
// written: one table, one chain, hooked on output with policy accept, and
// exactly the rules in order (a reject listed with its default "with ..."
// is the reject written).
func compareEgress(listing string, want []string) error {
	var lines []string
	for _, l := range strings.Split(listing, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	mismatch := func(why string) error {
		return fmt.Errorf("the egress table read back is not the one loaded: %s", why)
	}
	chains, tables := 0, 0
	for _, l := range lines {
		if strings.HasPrefix(l, "chain ") {
			chains++
		}
		if strings.HasPrefix(l, "table ") {
			tables++
		}
	}
	if tables != 1 || chains != 1 || len(lines) < 4 || lines[0] != "table inet box {" || lines[1] != "chain out {" {
		return mismatch("not one table inet box with one chain out")
	}
	hook := lines[2]
	if !strings.Contains(hook, "hook output") || !strings.Contains(hook, "policy accept;") {
		return mismatch("the chain is not hooked on output: " + hook)
	}
	var got []string
	for _, l := range lines[3:] {
		if l == "}" {
			break
		}
		got = append(got, l)
	}
	if len(got) != len(want) {
		return mismatch(fmt.Sprintf("%d rules, %d written", len(got), len(want)))
	}
	for i := range want {
		g, w := normNft(got[i]), normNft(want[i])
		if g != w && !strings.HasPrefix(g, w+" with ") {
			return mismatch(fmt.Sprintf("rule %d is %q, %q written", i+1, got[i], want[i]))
		}
	}
	return nil
}

// startBox starts spec's box with the agent at agent: the holder first
// when holder, its table when table (the probe asks for a holder without
// one: it measures before loading it), then the box's container, running,
// with its namespaces held and its limits read back.
func (d *dockerDriver) startBox(ctx context.Context, cli dockerCLI, inst *dockerInstance, spec Spec, agent, role string, holder, table bool) (*dockerBox, error) {
	return d.startBoxWith(ctx, cli, inst, spec, agent, role, holder, table, d.dnsUpstream)
}

// startBoxWith is startBox with the box resolver's upstream ("" = the
// container's resolvers).
func (d *dockerDriver) startBoxWith(ctx context.Context, cli dockerCLI, inst *dockerInstance, spec Spec, agent, role string, holder, table bool, upstream string) (*dockerBox, error) {
	n := d.seq.Add(1)
	name := "agentkit-" + inst.id + "-" + role + strconv.FormatInt(n, 10)
	b := &dockerBox{cli: cli, inst: inst, name: name, helper: d.cfg.NetHelper, spec: spec, marks: newBoxMarks(),
		waited: make(chan struct{}), stderr: &tailBuf{max: 8 << 10}, agent: agent, dnsUpstream: upstream}
	fail := func(err error) (*dockerBox, error) {
		_, _ = b.release()
		return nil, err
	}
	if holder {
		b.holder = name + "-net"
		if err := b.startHolder(ctx, d.holderNet); err != nil {
			return fail(&BootstrapError{Kind: KindDocker, Exit: ExitBootstrap, Reason: "the box's network holder: " + err.Error()})
		}
	}
	if table {
		if err := b.loadEgress(ctx, spec.Rules); err != nil {
			return fail(&BootstrapError{Kind: KindDocker, Exit: ExitBootstrap, Reason: err.Error()})
		}
	}
	if b.guard != "" {
		// Over the resolv.conf the holder's network gave: the box's own
		// resolver alone (a user mount there replaces docker's).
		resolv, err := b.guardResolv()
		if err != nil {
			return fail(err)
		}
		spec.Mounts = append(slices.Clone(spec.Mounts), Mount{Src: resolv, Dst: "/etc/resolv.conf"})
	}
	args, err := dockerCreateArgs(spec, name, b.holder, agent, b.inst.labels(name, role))
	if err != nil {
		return fail(err)
	}
	if _, err := cli.run(ctx, nil, args...); err != nil {
		return fail(&BootstrapError{Kind: KindDocker, Exit: ExitBootstrap, Reason: err.Error()})
	}
	a := cli.argv("start", "-a", "-i", name)
	cmd := exec.Command(a[0], a[1:]...) // not ctx's: the box outlives the call
	cmd.Env = slices.Clone(cli.env)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	inR, inW, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return fail(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return fail(err)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	if err := cmd.Start(); err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		errR.Close()
		errW.Close()
		return fail(&BootstrapError{Kind: KindDocker, Exit: ExitBootstrap, Reason: err.Error()})
	}
	inR.Close()
	outW.Close()
	errW.Close()
	b.attach, b.errR = cmd.Process, errR
	go func() { _, _ = io.Copy(b.stderr, errR) }()
	b.link = &pipeLink{r: outR, w: inW}
	// Reaped through a leader (group.go), so a handover can hold the
	// zombie for its successor: the attach's pid is never another's
	// while a successor waits on it.
	b.lead = ownedLeader(cmd.Process.Pid)
	go func() { b.werr = b.lead.reap(nil, cmd.Wait); close(b.waited) }()
	if err := b.awaitRunning(ctx); err != nil {
		return fail(err)
	}
	if err := b.checkLimits(spec.Limits); err != nil {
		return fail(err)
	}
	return b, nil
}

// dockerState is the part of `docker inspect` a box reads.
type dockerState struct {
	State struct {
		Pid     int
		Running bool
		Status  string
	}
	Mounts []struct {
		Type string
		Name string
	}
}

func (b *dockerBox) inspect(ctx context.Context, name string) (dockerState, error) {
	out, err := b.cli.run(ctx, nil, "inspect", "--type", "container", "--format", "{{json .}}", name)
	if err != nil {
		return dockerState{}, err
	}
	var st dockerState
	if err := json.Unmarshal(bytes.TrimSpace(out), &st); err != nil {
		return dockerState{}, fmt.Errorf("docker inspect %s: %v", name, err)
	}
	return st, nil
}

// awaitRunning waits for the container to run (its pid), or for the
// attach to end first (the agent failed to start: stderr says why), within
// dockerStartTimeout. Running, its namespaces are held (pid, net) and its
// cgroup and volumes recorded: what the release checks.
func (b *dockerBox) awaitRunning(ctx context.Context) error {
	deadline := time.Now().Add(dockerStartTimeout)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		st, err := b.inspect(ctx, b.name)
		if err == nil && st.State.Running && st.State.Pid > 0 {
			b.learn(st)
			return nil
		}
		select {
		case <-b.waited:
			return &BootstrapError{Kind: KindDocker, Exit: ExitBootstrap,
				Reason: "the box's container ended before it ran: " + strings.TrimSpace(b.stderr.String())}
		case <-tick.C:
		}
		if time.Now().After(deadline) {
			return &BootstrapError{Kind: KindDocker, Exit: ExitBootstrap,
				Reason: fmt.Sprintf("the box's container was not running after %s", dockerStartTimeout)}
		}
	}
}

// learn holds the box's namespaces from its first process (docker-init:
// pid 1 of the box's pid namespace), and records its cgroup and volumes.
// Only pid and net: every rootless container shares rootlesskit's user
// namespace, so a user namespace is never the box's.
func (b *dockerBox) learn(st dockerState) {
	pid := st.State.Pid
	b.marks.mu.Lock()
	b.marks.mark("pid", pid)
	b.marks.mark("net", pid)
	b.marks.mu.Unlock()
	cg := ""
	if raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if p, ok := strings.CutPrefix(line, "0::"); ok && p != "" {
				cg = filepath.Join("/sys/fs/cgroup", p)
			}
		}
	}
	b.mu.Lock()
	b.running = true
	b.cgroup = cg
	for _, m := range st.Mounts {
		if m.Type == "volume" && m.Name != "" {
			b.volumes = append(b.volumes, m.Name)
		}
	}
	b.mu.Unlock()
}

// checkLimits reads the container's cgroup back: the box runs with the
// limits asked, or does not run.
func (b *dockerBox) checkLimits(l Limits) error {
	if l.IsZero() {
		return nil
	}
	b.mu.Lock()
	cg := b.cgroup
	b.mu.Unlock()
	gap := func(format string, a ...any) error {
		return &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf(format, a...)}
	}
	if cg == "" {
		return gap("the box's cgroup could not be read, so its limits cannot be checked")
	}
	page := int64(os.Getpagesize())
	check := func(file string, want int64) error {
		if want == 0 {
			return nil
		}
		if file == "memory.max" {
			want -= want % page // the kernel keeps it in whole pages
		}
		if got := readInt(filepath.Join(cg, file)); got != want {
			return gap("%s is %d, %d asked (the runtime did not apply the limit)", file, got, want)
		}
		return nil
	}
	var cpuMax error
	if l.CPUMax != 0 {
		want, _ := cpuMaxValue(l.CPUMax) // checked before the start
		b, _ := os.ReadFile(filepath.Join(cg, "cpu.max"))
		if got := strings.TrimSpace(string(b)); got != want {
			cpuMax = gap("cpu.max is %q, %q asked (the runtime did not apply the limit)", got, want)
		}
	}
	return errors.Join(check("memory.max", l.MemoryMax), check("pids.max", l.Pids), check("cpu.weight", l.CPUWeight), cpuMax)
}

// setLimits changes a running box's limits (docker update), then reads
// them back.
func (b *dockerBox) setLimits(l Limits) error {
	if l.MemoryHigh != 0 {
		return &UnavailableError{Kind: KindDocker, Reason: "Limits.MemoryHigh: docker has no flag for memory.high"}
	}
	if l.CPUWeight < 0 || l.CPUWeight > 10000 {
		return &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf("Limits.CPUWeight %d is not 1..10000", l.CPUWeight)}
	}
	if l.CPUMax != 0 {
		if _, err := cpuMaxValue(l.CPUMax); err != nil {
			return &UnavailableError{Kind: KindDocker, Reason: err.Error()}
		}
	}
	a := dockerLimitArgs(l)
	if len(a) == 0 {
		return nil
	}
	if _, err := b.cli.run(context.Background(), nil, append(append([]string{"update"}, a...), b.name)...); err != nil {
		return err
	}
	return b.checkLimits(l)
}

// usage is the container's cgroup, sampled: cpu, memory.peak and current.
// A cgroup that cannot be read is docker stats' memory, and the rest not
// measured.
func (b *dockerBox) usage() Usage {
	b.mu.Lock()
	cg := b.cgroup
	b.mu.Unlock()
	if cg != "" {
		if _, err := os.Stat(cg); err == nil {
			return (&boxCgroup{dir: cg, fd: -1, adopted: true}).sample()
		}
	}
	u := Usage{NotMeasured: []string{"cpu", "memory.peak"}}
	out, err := b.cli.run(context.Background(), nil, "stats", "--no-stream", "--format", "{{.MemUsage}}", b.name)
	if err != nil {
		u.NotMeasured = append(u.NotMeasured, "memory")
		return u
	}
	cur, _, _ := strings.Cut(strings.TrimSpace(string(out)), "/")
	u.MemoryCurrent = parseDockerSize(strings.TrimSpace(cur))
	return u
}

// parseDockerSize reads docker stats' sizes ("504KiB", "1.2GiB"); 0 when
// it cannot.
func parseDockerSize(s string) int64 {
	units := []struct {
		suf string
		mul float64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40}, {"kB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"B", 1}}
	for _, u := range units {
		if v, ok := strings.CutSuffix(s, u.suf); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return 0
			}
			return int64(f * u.mul)
		}
	}
	return 0
}

// kill ends the box now: its containers killed (the attach ends with
// them). The first kill counts what it ends.
func (b *dockerBox) kill() error {
	b.killOnce.Do(func() { b.killed = len(b.marks.members()) })
	var errs []error
	for _, n := range b.names() {
		if _, err := b.cli.run(context.Background(), nil, "kill", n); err != nil && !noSuch(err) && !notRunning(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// notRunning reports whether err is docker refusing to kill a container
// that has already stopped.
func notRunning(err error) bool {
	var de *dockerError
	return errors.As(err, &de) && strings.Contains(strings.ToLower(de.Msg), "is not running")
}

// release ends the box, removes the containers it started, and checks
// what is left (once; later calls get the first report).
func (b *dockerBox) release() (CleanupReport, error) {
	b.once.Do(func() {
		ctx := context.Background()
		var errs []error
		if err := b.kill(); err != nil {
			errs = append(errs, err)
		}
		if b.link != nil {
			b.link.Close()
		}
		if b.attach != nil {
			select {
			case <-b.waited:
			case <-time.After(10 * time.Second):
				_ = b.attach.Kill()
				<-b.waited
			}
		}
		if b.guardProc != nil {
			// The sidecar was killed above; its attach ends with it.
			gw := make(chan struct{})
			go func() { _ = b.guardWait(); close(gw) }()
			select {
			case <-gw:
			case <-time.After(10 * time.Second):
				_ = b.guardProc.Kill()
				<-gw
			}
			for _, f := range []*os.File{b.guardOut, b.guardIn, b.guardErr} {
				_ = f.Close()
			}
		}
		for _, n := range b.names() {
			// An in-progress removal (the --rm, or a peer's reaper) is
			// left to awaitGone below, which waits for every name.
			if _, err := b.cli.run(ctx, nil, "rm", "-f", n); err != nil && !noSuch(err) && !removalInProgress(err) {
				errs = append(errs, err)
			}
		}
		r := CleanupReport{Killed: b.killed}
		// A --rm removal in flight finishes on its own: wait it out.
		gone := b.awaitGone(ctx)
		r.ResourcesLeft = append(r.ResourcesLeft, b.containersLeft(ctx)...)
		b.mu.Lock()
		running, cg, vols := b.running, b.cgroup, slices.Clone(b.volumes)
		b.mu.Unlock()
		for _, v := range vols {
			if _, err := b.cli.run(ctx, nil, "volume", "inspect", v); err == nil {
				r.ResourcesLeft = append(r.ResourcesLeft, "volume:"+v)
			}
		}
		if out, err := b.cli.run(ctx, nil, "volume", "ls", "-q", "--filter", "label="+dockerLabelBox+"="+b.name); err == nil {
			for _, v := range strings.Fields(string(out)) {
				if !slices.Contains(vols, v) {
					r.ResourcesLeft = append(r.ResourcesLeft, "volume:"+v)
				}
			}
		} else {
			errs = append(errs, err)
		}
		left := b.marks.settle()
		for _, pid := range left {
			r.ProcessesLeft = append(r.ProcessesLeft, leftProcess(pid))
		}
		r.ListenersLeft = b.marks.listenersLeft(left)
		b.marks.close()
		r.Reaped = len(left) == 0 && gone
		// The box's scratch is its container's (the writable layer, its
		// tmpfs), gone with it, and a disk scratch's host dir, removed
		// once the container is.
		r.ScratchRemoved = gone
		if b.scratch != "" && gone {
			r.ScratchBytes = dirBytes(b.scratch)
			if err := removeScratch(b.scratch); err != nil {
				errs = append(errs, err)
			}
			if _, err := os.Lstat(b.scratch); !errors.Is(err, os.ErrNotExist) {
				r.ScratchRemoved = false
				r.PathsLeft = append(r.PathsLeft, b.scratch)
			}
			b.scratchLock.Close()
		}
		owned := running
		if running {
			if cg == "" {
				r.NotChecked = append(r.NotChecked, CheckCgroup)
				owned = false
			} else if _, err := os.Lstat(cg); errors.Is(err, os.ErrNotExist) {
				r.CgroupRemoved = true
			} else {
				r.PathsLeft = append(r.PathsLeft, cg)
			}
		}
		r = r.counted()
		for _, e := range errs {
			r.Errors = append(r.Errors, e.Error())
		}
		r.Clean = !r.Dirty() && len(r.NotChecked) == 0 && r.Reaped && r.ScratchRemoved && (!owned || r.CgroupRemoved)
		b.rerr = errors.Join(errs...)
		if r.Dirty() {
			b.rerr = errors.Join(dirtyError(r), b.rerr)
		}
		b.rep = r
	})
	return b.rep, b.rerr
}

// awaitGone waits, within emptyWait, for the box's own containers to be
// gone from the daemon.
func (b *dockerBox) awaitGone(ctx context.Context) bool {
	deadline := time.Now().Add(emptyWait)
	for {
		gone := true
		for _, n := range b.names() {
			if _, err := b.inspect(ctx, n); !noSuch(err) {
				gone = false
			}
		}
		if gone || time.Now().After(deadline) {
			return gone
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// containersLeft is every container still labeled as this box's: its own
// that would not go, and any other (a sidecar nobody removed).
func (b *dockerBox) containersLeft(ctx context.Context) []string {
	out, err := b.cli.run(ctx, nil, "ps", "-a", "-q", "--no-trunc", "--filter", "label="+dockerLabelBox+"="+b.name)
	if err != nil {
		return []string{"containers: " + err.Error()}
	}
	var left []string
	for _, id := range strings.Fields(string(out)) {
		left = append(left, "container:"+id)
	}
	return left
}

// ---- the Driver -------------------------------------------------------

// Command: the one-shot path is bwrap's (no box agent). A docker box is
// acquired (Host.Acquire), so its release can check what it left.
func (d *dockerDriver) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, &UnavailableError{Kind: KindDocker, Reason: "a docker box is acquired (Host.Acquire); the one-shot Command path is bwrap's"}
}

// Start runs the box agent in a container of spec.Image (design §4).
func (d *dockerDriver) Start(ctx context.Context, spec Spec, agentPath string) (*Started, error) {
	if err := dockerRefuse(spec, d.cfg); err != nil {
		return nil, err
	}
	spec.Network = netOf(spec)
	if err := validate(spec, ExecSpec{Argv: []string{dockerAgentInBox}}); err != nil {
		return nil, err
	}
	agent := d.agentPath(agentPath)
	if !filepath.IsAbs(agent) {
		return nil, fmt.Errorf("isolation: the box agent path %q is not absolute", agent)
	}
	if fi, err := os.Stat(agent); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("isolation: the box agent %s is not a file", agent)
	}
	if strings.ContainsAny(agent, ",\"\n:") {
		return nil, &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf("the box agent path %q cannot be a --mount source (a comma, quote, colon or newline)", agent)}
	}
	cli, _, err := d.cli()
	if err != nil {
		return nil, &UnavailableError{Kind: KindDocker, Reason: err.Error()}
	}
	// The image is provisioned, linux, and the host's arch: no emulation.
	out, err := cli.run(ctx, nil, "image", "inspect", "--format", "{{.Os}} {{.Architecture}}", spec.Image)
	if err != nil {
		return nil, &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf("image %s is not provisioned here (nothing is pulled at Acquire): %v", spec.Image, err)}
	}
	if f := strings.Fields(string(out)); len(f) != 2 || f[0] != "linux" || goArch(f[1]) != runtime.GOARCH {
		return nil, &UnavailableError{Kind: KindDocker, Reason: fmt.Sprintf("image %s is %s, not linux/%s (no emulation)", spec.Image, strings.TrimSpace(string(out)), runtime.GOARCH)}
	}
	inst, err := d.ready(ctx, cli)
	if err != nil {
		return nil, err
	}
	// The box's GPUs: the host's plan with the driver's userspace, which
	// must all be found (the box would have nodes and no library to use
	// them with).
	if spec.gpu, err = planOf(spec); err != nil {
		return nil, err
	}
	if spec.gpu != nil {
		gp := *spec.gpu
		var miss []string
		if gp.libs, miss = gpuUserspace(gp.smi); len(miss) > 0 {
			return nil, &UnavailableError{Kind: KindDocker, Reason: "Spec.GPUs: the host's NVIDIA userspace is not all found (" + strings.Join(miss, ", ") + "): a docker box binds the host's libcuda, libnvidia-ml and nvidia-smi"}
		}
		spec.gpu = &gp
	}
	// The box's scratch (medium.go): memory is its container's sized
	// tmpfs; disk (the default) a host scratch dir bound at /tmp, like
	// bwrap's: on disk, measured against ScratchMax, reaped by its lock.
	var scratch string
	var lock *os.File
	if mediumOf(spec.ScratchMedium) == MediumDisk {
		if scratch, lock, err = dockerScratch(spec); err != nil {
			return nil, err
		}
		spec.hostTmp = filepath.Join(scratch, "tmp")
	}
	// A holder and its table: egress, or any preset with domain rules.
	fenced := spec.Network == NetEgress || hasDomainRules(spec)
	b, err := d.startBox(ctx, cli, inst, spec, agent, "box", fenced, fenced)
	if err != nil {
		if scratch != "" {
			_ = removeScratch(scratch)
			lock.Close()
		}
		return nil, err
	}
	b.scratch, b.scratchLock = scratch, lock
	// The host stamps the pick's own (provided(fresh)); this is the same
	// narrowing, for a caller of the driver alone.
	pv := provided(forBox(d, d.cachedProbe(), spec, &hostRules{}))
	pv.Image = spec.Image
	return b.started(pv), nil
}
