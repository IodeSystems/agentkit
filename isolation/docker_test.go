package isolation

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The docker tests run for real against the user's rootless daemon, and
// skip when there is none. The base image is pulled by digest once, only
// when it is not here already, and kept (a cache, not the tests' own).
// Everything else they make is removed: the agent image and the nft
// helper image (committed from the base, so no network and no build
// cache), and every container (each test checks its host instance left
// none). The box agent is the test binary itself (TestMain), never a
// binary built for the run.

// testDockerBase is the base image: alpine, pinned.
const testDockerBase = "alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"

// fakeDockerEnv makes the test binary the docker CLI (TestMain), its value
// the scenario.
const fakeDockerEnv = "ISOLATION_FAKE_DOCKER"

type dockerEnv struct {
	cli   dockerCLI
	agent string // the box agent: the test binary (TestMain)
	// base is the image the boxes run: testDockerBase when the agent is
	// static, else that plus the agent's loader and libraries (agentImage).
	base   string
	helper string // the nft helper, pinned; "" when this host's nft cannot be bundled
	why    string // the skip
	noNft  string // why helper is ""
}

var (
	dockerEnvOnce  sync.Once
	dockerEnvV     *dockerEnv
	dockerCleanups []func()
)

// dockerTestCleanup runs after every test (TestMain): what setupDocker made.
func dockerTestCleanup() {
	for i := len(dockerCleanups) - 1; i >= 0; i-- {
		dockerCleanups[i]()
	}
}

func needDocker(t *testing.T) *dockerEnv {
	t.Helper()
	if testing.Short() {
		t.Skip("docker tests are not short")
	}
	dockerEnvOnce.Do(func() { dockerEnvV = setupDocker() })
	if dockerEnvV.why != "" {
		t.Skip(dockerEnvV.why)
	}
	return dockerEnvV
}

func needNftHelper(t *testing.T) *dockerEnv {
	t.Helper()
	env := needDocker(t)
	if env.helper == "" {
		t.Skip("no nft helper image: " + env.noNft)
	}
	return env
}

func setupDocker() *dockerEnv {
	if runtime.GOOS != "linux" {
		return &dockerEnv{why: "rootless docker is Linux's"}
	}
	d := newDockerDriver(DockerConfig{}, "")
	if p := d.probe(false); !p.Available {
		return &dockerEnv{why: "no rootless docker here: " + p.Reason}
	}
	cli, _, err := d.cli()
	if err != nil {
		return &dockerEnv{why: err.Error()}
	}
	ctx := context.Background()
	if _, err := cli.run(ctx, nil, "image", "inspect", "--format", "{{.Id}}", testDockerBase); err != nil {
		// The one network use: the base, by digest, once.
		if _, err := cli.run(ctx, nil, "pull", testDockerBase); err != nil {
			return &dockerEnv{why: "cannot pull " + testDockerBase + ": " + err.Error()}
		}
	}
	dir, err := os.MkdirTemp("", "agentkit-docker-test-")
	if err != nil {
		return &dockerEnv{why: err.Error()}
	}
	dockerCleanups = append(dockerCleanups, func() { os.RemoveAll(dir) })
	agent, err := os.Executable()
	if err != nil {
		return &dockerEnv{why: err.Error()}
	}
	env := &dockerEnv{cli: cli, agent: agent}
	base, why := agentImage(cli, dir, agent)
	if why != "" {
		return &dockerEnv{why: "the test binary cannot be the box agent in " + testDockerBase + ": " + why}
	}
	env.base = base
	env.helper, env.noNft = commitNftHelper(cli, dir, base)
	return env
}

// agentImage is the image the docker tests' boxes run, the test binary
// (os.Executable, TestMain) as their agent. A static binary (CGO_ENABLED=0
// go test) runs in alpine as it is: testDockerBase. One `go test` linked
// with cgo (its default where a C compiler is) names glibc's loader, which
// musl's alpine has not, so this commits the base plus this host's loader
// and the libraries ldd names, each at its own path: the binary then runs
// unchanged. It is the agent's runtime only (no glibc tools are added); a
// host whose ldd names no absolute loader is a skip, not a build.
func agentImage(cli dockerCLI, dir, agent string) (ref, why string) {
	ef, err := elf.Open(agent)
	if err != nil {
		return "", err.Error()
	}
	dynamic := slices.ContainsFunc(ef.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
	ef.Close()
	if !dynamic {
		return testDockerBase, ""
	}
	out, err := exec.Command("ldd", agent).Output()
	if err != nil {
		return "", "ldd " + agent + ": " + err.Error()
	}
	root := filepath.Join(dir, "agentroot")
	n := 0
	for _, f := range strings.Fields(string(out)) {
		if !filepath.IsAbs(f) {
			continue
		}
		b, err := os.ReadFile(f) // through its symlinks: the file itself, at the name the binary asks for
		if err != nil {
			return "", err.Error()
		}
		dst := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err.Error()
		}
		if err := os.WriteFile(dst, b, 0o755); err != nil {
			return "", err.Error()
		}
		n++
	}
	if n == 0 {
		return "", "ldd names no library of a dynamic binary"
	}
	return commitImage(cli, "agent", testDockerBase, map[string]string{root + "/.": "/"})
}

// commitImage commits from plus files (host path → container path, docker
// cp's syntax) as agentkit-isolation-test-<what>:<pid>, removed when the
// run ends, and returns it by digest (the driver takes no tag).
func commitImage(cli dockerCLI, what, from string, files map[string]string) (ref, why string) {
	ctx := context.Background()
	c, err := cli.run(ctx, nil, "create", "--label", "agentkit.isolation.test="+what, "--entrypoint", "true", from)
	if err != nil {
		return "", err.Error()
	}
	id := strings.TrimSpace(string(c))
	defer cli.run(ctx, nil, "rm", "-f", id)
	srcs := slices.Sorted(maps.Keys(files))
	for _, src := range srcs {
		if _, err := cli.run(ctx, nil, "cp", src, id+":"+files[src]); err != nil {
			return "", err.Error()
		}
	}
	repo := "agentkit-isolation-test-" + what
	sweepDeadTestImages(ctx, cli, repo)
	tag := repo + ":" + strconv.Itoa(os.Getpid())
	img, err := cli.run(ctx, nil, "commit", id, tag)
	if err != nil {
		return "", err.Error()
	}
	dockerCleanups = append(dockerCleanups, func() { _, _ = cli.run(context.Background(), nil, "rmi", tag) })
	ref = repo + "@" + strings.TrimSpace(string(img))
	if _, err := cli.run(ctx, nil, "image", "inspect", "--format", "{{.Id}}", ref); err != nil {
		return "", "the committed image has no digest ref: " + err.Error()
	}
	return ref, ""
}

// commitNftHelper makes the nft helper image from base (agentImage: the
// box agent runs in it, as the resolver) and this host's nft with its
// libraries and loader (a wrapper runs it through the loader, so it works
// on musl): a container, docker cp, docker commit.
func commitNftHelper(cli dockerCLI, dir, base string) (ref, why string) {
	nft := findNft()
	if nft == "" {
		return "", "nft is not installed here"
	}
	out, err := exec.Command("ldd", nft).Output()
	if err != nil {
		return "", "ldd " + nft + ": " + err.Error()
	}
	stage := filepath.Join(dir, "nft", "nftlib")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return "", err.Error()
	}
	files := []string{nft}
	loader := ""
	for _, f := range strings.Fields(string(out)) {
		if filepath.IsAbs(f) {
			files = append(files, f)
			if strings.HasPrefix(filepath.Base(f), "ld-linux") {
				loader = filepath.Base(f)
			}
		}
	}
	if loader == "" {
		return "", "no dynamic loader in ldd's output"
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err.Error()
		}
		if err := os.WriteFile(filepath.Join(stage, filepath.Base(f)), b, 0o755); err != nil {
			return "", err.Error()
		}
	}
	wrapper := filepath.Join(dir, "nft", "nft")
	script := "#!/bin/sh\nexec /nftlib/" + loader + " --library-path /nftlib /nftlib/" + filepath.Base(nft) + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		return "", err.Error()
	}
	return commitImage(cli, "nft", base, map[string]string{stage: "/nftlib", wrapper: "/usr/sbin/nft"})
}

// sweepDeadTestImages removes repo's images (commitImage's) of test
// binaries that are gone. Each is tagged with its binary's pid and removed
// by dockerCleanups when that binary exits normally, so a binary that was
// killed (a timeout, a stopped run) leaves its image behind; the repo is
// this test's alone, and only a pid that is no longer alive is swept. A
// pid reused by an unrelated process only delays the sweep. rmi without
// -f: an image something still uses stays.
func sweepDeadTestImages(ctx context.Context, cli dockerCLI, repo string) {
	out, err := cli.run(ctx, nil, "images", "--format", "{{.Repository}}:{{.Tag}}", repo)
	if err != nil {
		return
	}
	for _, ref := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(strings.TrimPrefix(ref, repo+":"))
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			_, _ = cli.run(ctx, nil, "rmi", ref)
		}
	}
}

// dockerHost is a LocalHost whose docker boxes use env's agent (and its
// nft helper when helper), its instance lock in the test's own dir. Its
// Close is checked: no container of its instance is left.
func dockerHost(t *testing.T, env *dockerEnv, helper bool, mod func(*LocalHostConfig)) *LocalHost {
	t.Helper()
	cfg := LocalHostConfig{AgentPath: env.agent, Docker: DockerConfig{AgentPath: env.agent}}
	if helper {
		cfg.Docker.NetHelper = env.helper
	}
	if mod != nil {
		mod(&cfg)
	}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.docker.stateDir = t.TempDir()
	t.Cleanup(func() {
		h.docker.imu.Lock()
		in := h.docker.inst
		h.docker.imu.Unlock()
		_ = h.Close()
		if in == nil {
			return
		}
		out, err := env.cli.run(context.Background(), nil, "ps", "-a", "-q", "--filter", "label="+dockerLabelHost+"="+in.id)
		if err != nil || len(bytes.TrimSpace(out)) > 0 {
			t.Errorf("the host left containers: %q %v", out, err)
			_, _ = env.cli.run(context.Background(), nil, append([]string{"rm", "-f"}, strings.Fields(string(out))...)...)
		}
	})
	return h
}

// dockerSpec is a box of the agent image (agentImage) with a PATH (the
// environment is the Spec's alone: the image's PATH does not reach the
// box). Only after needDocker: the image is the run's.
func dockerSpec(n Network) Spec {
	return Spec{Kind: KindDocker, Image: dockerEnvV.base, Network: n, Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}}
}

func acquireDocker(t *testing.T, h *LocalHost, spec Spec) Box {
	t.Helper()
	b, _, err := h.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true}) })
	return b
}

// sh runs script in b and returns its output (stdout and stderr) and code.
func sh(t *testing.T, b Box, script string) (string, int) {
	t.Helper()
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), st.Code
}

// hostListener listens on a private address of this host and reports
// each connection accepted from the host's own address (what a box on the
// bridge arrives from).
func privateListener(t *testing.T) (string, chan struct{}) {
	t.Helper()
	addr := hostPrivateAddr()
	if addr == "" {
		t.Skip("this host has no private IPv4 address")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	hits := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if h, _, _ := net.SplitHostPort(c.RemoteAddr().String()); h == addr {
				hits <- struct{}{}
			}
			c.Close()
		}
	}()
	return ln.Addr().String(), hits
}

// reached is whether b, from inside, connects to target: a Dial in the
// box's netns, and the listener's accept within the timeout.
func reached(t *testing.T, b Box, target string, hits chan struct{}) bool {
	t.Helper()
	for len(hits) > 0 {
		<-hits
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := b.Dial(ctx, "tcp", target)
	if err != nil {
		return false
	}
	c.Close()
	select {
	case <-hits:
		return true
	case <-ctx.Done():
		return false
	}
}

// ---- no daemon needed --------------------------------------------------

func TestTheImageDigestPinIsEnforced(t *testing.T) {
	for _, ref := range []string{
		"alpine", "alpine:3.20", "alpine:latest",
		"alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc", // a tag beside the pin
		"alpine@sha256:6944", "alpine@sha512:" + strings.Repeat("a", 64), "@sha256:" + strings.Repeat("a", 64),
		"Alpine@sha256:" + strings.Repeat("a", 64), "alpine@sha256:" + strings.Repeat("a", 64) + "@x",
	} {
		if err := checkImageRef(ref); err == nil {
			t.Errorf("%q passed as pinned", ref)
		}
		h, _ := NewLocalHost(LocalHostConfig{AgentPath: "/bin/true"})
		if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindDocker, Image: ref, Network: NetNone}); err == nil {
			t.Errorf("Acquire took %q", ref)
		}
		h.Close()
	}
	for _, ref := range []string{testDockerBase, "localhost:5000/team/img@sha256:" + strings.Repeat("0", 64)} {
		if err := checkImageRef(ref); err != nil {
			t.Errorf("%q refused: %v", ref, err)
		}
	}
	// Spec.Image is docker's: a bwrap box with one is refused, not run on
	// the host's root filesystem.
	_, err := Command(t.Context(), Spec{Kind: KindBwrap, Image: testDockerBase}, ExecSpec{Argv: []string{"true"}})
	var ue *UnavailableError
	// Off Linux bwrap is unavailable before the Image is looked at: still
	// refused, for the earlier reason.
	if !errors.As(err, &ue) || (runtime.GOOS == "linux" && !strings.Contains(ue.Reason, "Spec.Image is docker's")) {
		t.Errorf("bwrap with an Image: %v", err)
	}
	if err := checkDockerConfig(DockerConfig{NetHelper: "nft:latest"}); err == nil {
		t.Error("a NetHelper by tag was taken")
	}
}

// The argv is every host path a box sees: the agent, the Tree, its git
// binds and the Spec's Mounts, nothing else.
func TestTheDockerArgvBindsOnlyWhatTheSpecNames(t *testing.T) {
	tree := t.TempDir()
	os.MkdirAll(filepath.Join(tree, ".git", "objects"), 0o755)
	ro, rw := t.TempDir(), t.TempDir()
	spec := Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone, Tree: tree, Hide: []string{filepath.Join(tree, "secret")},
		Mounts: []Mount{{Src: ro}, {Src: rw, Dst: "/data", RW: true}}, Env: []string{"A=1", "B=2", "A=3"},
		Limits: Limits{MemoryMax: 64 << 20, Pids: 50, CPUWeight: 100}}
	args, err := dockerCreateArgs(spec, "box-x", "", "/opt/agent", []string{"--label", "k=v"})
	if err != nil {
		t.Fatal(err)
	}
	var mounts, tmpfs, envs []string
	for i := 0; i+1 < len(args); i++ {
		switch args[i] {
		case "--mount":
			mounts = append(mounts, args[i+1])
		case "--tmpfs":
			tmpfs = append(tmpfs, args[i+1])
		case "--env":
			envs = append(envs, args[i+1])
		case "-v", "--volume", "--volumes-from", "-p", "--publish", "-P", "--privileged", "--cap-add", "--device":
			t.Errorf("the box argv carries %s %s", args[i], args[i+1])
		}
	}
	want := []string{
		"type=tmpfs,dst=" + dockerAgentDir + ",readonly",
		"type=bind,src=/opt/agent,dst=" + dockerAgentInBox + ",readonly",
		"type=bind,src=" + ro + ",dst=" + ro + ",readonly",
		"type=bind,src=" + rw + ",dst=/data",
		"type=bind,src=" + tree + ",dst=" + tree,
		"type=bind,src=" + filepath.Join(tree, ".git") + ",dst=" + filepath.Join(tree, ".git") + ",readonly",
		"type=bind,src=" + filepath.Join(tree, ".git", "objects") + ",dst=" + filepath.Join(tree, ".git", "objects"),
	}
	slices.Sort(mounts)
	slices.Sort(want)
	if !slices.Equal(mounts, want) {
		t.Errorf("binds\n got %q\nwant %q", mounts, want)
	}
	// Every tmpfs is sized (scratch.go): a Hide's at the default 1 GiB.
	if !slices.Contains(tmpfs, filepath.Join(tree, "secret")+":rw,nosuid,nodev,size=1073741824") {
		t.Errorf("Hide is not a tmpfs over the bind: %q", tmpfs)
	}
	if !slices.Equal(envs, []string{"A=1", "B=2", "A=3", boxEnvKeys + `=["A","B"]`}) {
		t.Errorf("env %q", envs)
	}
	for _, f := range []string{"--cap-drop ALL", "--security-opt no-new-privileges", "--log-driver none", "--pull never",
		"--network none", "--hostname box-x", "--memory 67108864", "--memory-swap 67108864", "--pids-limit 50", "--cpu-shares " + strconv.FormatInt(sharesFor(100), 10),
		"--entrypoint " + dockerAgentInBox + " " + testDockerBase + " box"} {
		if !strings.Contains(" "+strings.Join(args, " ")+" ", " "+f+" ") {
			t.Errorf("the argv lacks %q: %q", f, args)
		}
	}
}

func TestADockerBoxRefusesWhatItCannotEnforce(t *testing.T) {
	base := Spec{Kind: KindDocker, Image: testDockerBase, Network: NetNone}
	cases := map[string]func(*Spec){
		"no image":    func(s *Spec) { s.Image = "" },
		"overlay":     func(s *Spec) { s.Overlays = []Overlay{{Lower: "/usr", Dst: "/x"}} },
		"host ports":  func(s *Spec) { s.Network, s.HostPorts = NetEgress, []int{5432} },
		"cgroup":      func(s *Spec) { s.Cgroup = "/sys/fs/cgroup/x" },
		"memory.high": func(s *Spec) { s.Limits.MemoryHigh = 1 << 30 },
		"egress":      func(s *Spec) { s.Network = NetEgress }, // no NetHelper
		"default net": func(s *Spec) { s.Network = "" },        // egress
		"rules none":  func(s *Spec) { s.Rules = []Rule{{Dir: "egress", Action: "allow", To: "10.0.0.1"}} },
		"comma":       func(s *Spec) { s.Mounts = []Mount{{Src: "/a,b"}} },
		"bad parent":  func(s *Spec) { s.CgroupParent = "/sys/fs/cgroup/elsewhere" },
		"domain rules": func(s *Spec) {
			s.Network, s.Rules = NetEgress, []Rule{{Dir: "egress", Action: "allow", To: "github.com"}}
		},
	}
	for name, mod := range cases {
		s := base
		mod(&s)
		var ue *UnavailableError
		if err := dockerRefuse(s, DockerConfig{}); !errors.As(err, &ue) {
			t.Errorf("%s: %v, want an *UnavailableError", name, err)
		}
	}
	if err := dockerRefuse(base, DockerConfig{}); err != nil {
		t.Errorf("a none box: %v", err)
	}
}

func TestACgroupParentIsASystemdSliceUnderTheUsersManager(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	mgr := "/sys/fs/cgroup/user.slice/user-" + uid + ".slice/user@" + uid + ".service/"
	for dir, want := range map[string]string{
		mgr + "agentkit.slice":                                          "agentkit.slice",
		mgr + "agentkit.slice/agentkit-boxes.slice":                     "agentkit-boxes.slice",
		mgr + "app.slice/app-x.slice/app-x-y.slice":                     "app-x-y.slice",
		mgr + "agentkit.slice/other-boxes.slice":                        "",
		mgr + "agentkit.slice/isolation-1":                              "",
		"/sys/fs/cgroup/user.slice/user-0.slice/user@0.service/x.slice": "",
		mgr: "",
	} {
		got, err := dockerSlice(dir)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("%s: %q %v, want %q", dir, got, err, want)
		}
	}
}

func TestEveryCPUWeightMapsToSharesThatGiveIt(t *testing.T) {
	if runcWeight(1024) != 100 {
		t.Errorf("the default: shares 1024 → weight %d", runcWeight(1024))
	}
	for w := int64(1); w <= 10000; w++ {
		if got := runcWeight(sharesFor(w)); got != w {
			t.Fatalf("weight %d: shares %d give %d", w, sharesFor(w), got)
		}
	}
}

// What nft lists back is the table written, whatever way nft spells it;
// anything else is a mismatch, and a start fails on it.
func TestTheEgressReadBackCatchesAnyDifference(t *testing.T) {
	pass := dnsAccept([]string{"10.0.2.3"})
	allow, err := nftAllow([]Rule{{Dir: "egress", Action: "allow", To: "10.1.2.3", Ports: []PortRange{{From: 5432}}, Proto: "tcp"},
		{Dir: "egress", Action: "allow", To: "fd00::1", Proto: "udp"}})
	if err != nil {
		t.Fatal(err)
	}
	host := netsOfAddrs([]net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.9"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("198.51.100.7"), Mask: net.CIDRMask(32, 32)}})
	want := egressChain(pass, allow, host)
	// nft 1.1.6's listing of exactly that table.
	listed := `table inet box {
	chain out {
		type filter hook output priority filter; policy accept;
		oif "lo" accept
		ip daddr 10.0.2.3 meta l4proto { tcp, udp } th dport 53 accept
		ip daddr 10.1.2.3 tcp dport 5432 accept
		ip6 daddr fd00::1 meta l4proto udp accept
		ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } reject with icmp port-unreachable
		ip6 daddr { 64:ff9b::/96, 64:ff9b:1::/48, fc00::/7, fe80::/10, ff00::/8 } reject with icmpv6 port-unreachable
		ip daddr 198.51.100.7 reject with icmp port-unreachable
		ip daddr 203.0.113.0/24 reject with icmp port-unreachable
	}
}
`
	if err := compareEgress(listed, want); err != nil {
		t.Fatalf("the faithful listing: %v", err)
	}
	for name, bad := range map[string]string{
		"a range missing":   strings.Replace(listed, "100.64.0.0/10, ", "", 1),
		"accept for reject": strings.Replace(listed, "224.0.0.0/3 } reject", "224.0.0.0/3 } accept", 1),
		"a rule more":       strings.Replace(listed, "\t\toif \"lo\" accept\n", "\t\toif \"lo\" accept\n\t\tip daddr 192.168.1.1 accept\n", 1),
		"a rule less":       strings.Replace(listed, "\t\tip6 daddr fd00::1 meta l4proto udp accept\n", "", 1),
		"a host net less":   strings.Replace(listed, "\t\tip daddr 203.0.113.0/24 reject with icmp port-unreachable\n", "", 1),
		"policy drop":       strings.Replace(listed, "policy accept", "policy drop", 1),
		"another chain":     strings.Replace(listed, "\t}\n}", "\t}\n\tchain in {\n\t\ttype filter hook input priority 0; policy accept;\n\t}\n}", 1),
		"another hook":      strings.Replace(listed, "hook output", "hook prerouting", 1),
		"empty":             "",
	} {
		if err := compareEgress(bad, want); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

// fakeDocker is the docker CLI for a scenario: "rootful" is a daemon that
// is not rootless, "rootless" one that is. It logs its argv.
func fakeDocker(scenario string, args []string) int {
	if log := os.Getenv(fakeDockerEnv + "_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			json.NewEncoder(f).Encode(append([]string{os.Args[0]}, args...))
			f.Close()
		}
	}
	if len(args) < 3 || args[0] != "--host" {
		fmt.Fprintln(os.Stderr, "fake docker: no --host")
		return 2
	}
	switch args[2] {
	case "rm":
		// "in-progress": another remover has it (the daemon's answer to a
		// second rm); "stuck": the same, and it never goes; "refused":
		// a removal the daemon will not do.
		switch scenario {
		case "in-progress", "stuck":
			fmt.Fprintf(os.Stderr, "Error response from daemon: removal of container %s is already in progress\n", args[len(args)-1])
			return 1
		case "refused":
			fmt.Fprintf(os.Stderr, "Error response from daemon: cannot remove container %q: device or resource busy\n", args[len(args)-1])
			return 1
		}
	case "inspect":
		// After the other remover finished: no such container.
		if scenario == "in-progress" {
			fmt.Fprintf(os.Stderr, "Error: No such container: %s\n", args[len(args)-1])
			return 1
		}
		if scenario == "stuck" {
			fmt.Println(args[len(args)-1])
			return 0
		}
	case "info":
		opts := []string{"name=seccomp,profile=builtin"}
		if scenario == "rootless" {
			opts = append(opts, "name=rootless")
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"ServerVersion": "0.0-fake", "SecurityOptions": opts,
			"CgroupVersion": "2", "CgroupDriver": "systemd", "Architecture": "x86_64", "OSType": "linux",
			"MemoryLimit": true, "PidsLimit": true, "CPUShares": true})
		return 0
	}
	fmt.Fprintf(os.Stderr, "fake docker: %s is not faked\n", args[2])
	return 1
}

func TestADockerBoxRefusesATagAndARootfulSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("rootless docker is Linux's")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	log := filepath.Join(dir, "argv")
	fake := func(scenario, host string) *dockerDriver {
		d := newDockerDriver(DockerConfig{Host: host}, "")
		d.bin, d.env = os.Args[0], []string{fakeDockerEnv + "=" + scenario, fakeDockerEnv + "_LOG=" + log}
		return d
	}
	if p := fake("rootful", "unix://"+sock).Probe(); p.Available || !slices.Equal(p.Missing, []string{"service:dockerd-rootless"}) || !strings.Contains(p.Reason, "not rootless") {
		t.Errorf("a rootful daemon: %+v", p)
	}
	p := fake("rootless", "unix://"+sock).Probe()
	if !p.Available || p.Version != "0.0-fake" || slices.Contains(p.Guarantees, GNetPolicy) || !slices.Contains(p.Missing, "image:nft-helper") {
		t.Errorf("a rootless daemon with no NetHelper: %+v", p)
	}
	for g, pv := range p.Provenance {
		if pv != Probed {
			t.Errorf("%s is %s", g, pv)
		}
	}
	// Every command: the CLI's absolute path, the socket named, no shell.
	raw, _ := os.ReadFile(log)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var argv []string
		if json.Unmarshal([]byte(line), &argv) != nil || len(argv) < 4 || !filepath.IsAbs(argv[0]) || argv[1] != "--host" || argv[2] != "unix://"+sock {
			t.Errorf("argv %s", line)
		}
	}
	// A socket that is not the user's own (root's) is refused before the
	// daemon is asked anything.
	if fi, err := os.Stat("/var/run/docker.sock"); err == nil && fi.Mode()&os.ModeSocket != 0 {
		os.Remove(log)
		if p := fake("rootless", "unix:///var/run/docker.sock").Probe(); p.Available || !slices.Contains(p.Missing, "service:dockerd-rootless") {
			t.Errorf("the rootful socket: %+v", p)
		}
		if _, err := os.Stat(log); err == nil {
			t.Error("the rootful socket's daemon was asked")
		}
	}
	// And a tag never reaches a driver.
	h, _ := NewLocalHost(LocalHostConfig{AgentPath: "/bin/true"})
	defer h.Close()
	if _, _, err := h.Acquire(t.Context(), Spec{Kind: KindDocker, Image: "alpine:3.20", Network: NetNone}); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Errorf("a tag: %v", err)
	}
}

// ---- with docker -------------------------------------------------------

func TestADockerBoxRunsExecAndMovesFiles(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	tree := t.TempDir()
	os.WriteFile(filepath.Join(tree, "in.txt"), []byte("from the host\n"), 0o644)
	spec := dockerSpec(NetNone)
	spec.Tree = tree
	spec.Env = append(spec.Env, "FOO=bar")
	b := acquireDocker(t, h, spec)
	info, _ := b.Info(t.Context())
	if info.Provided.Kind != KindDocker || info.Provided.Image != env.base || info.Hostname == "" {
		t.Errorf("info: %+v", info)
	}
	out, code := sh(t, b, `echo "foo=$FOO"; id -u; pwd; hostname; cat in.txt; env | cut -d= -f1 | sort | tr '\n' ' '`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, w := range []string{"foo=bar\n", "\n0\n", tree + "\n", info.Hostname + "\n", "from the host\n"} {
		if !strings.Contains("\n"+out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	// env.clean: the image's ENV and docker's HOSTNAME and HOME do not
	// reach the box; only the Spec's (and sh's own PWD, SHLVL).
	keys := strings.Fields(out[strings.LastIndex(out, "\n")+1:])
	for _, k := range keys {
		if !slices.Contains([]string{"PATH", "FOO", "PWD", "SHLVL", "OLDPWD"}, k) {
			t.Errorf("the box's environment has %s: %v", k, keys)
		}
	}
	// Files both ways, through the box's FS.
	if err := b.WriteFile(t.Context(), filepath.Join(tree, "out.txt"), []byte("from the box"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(tree, "out.txt")); string(got) != "from the box" {
		t.Errorf("the host reads %q", got)
	}
	payload := bytes.Repeat([]byte("0123456789"), 100000)
	sum, err := b.Put(t.Context(), "/tmp/blob", bytes.NewReader(payload), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if got, err := b.Get(t.Context(), "/tmp/blob", &back); err != nil || got != sum || !bytes.Equal(back.Bytes(), payload) {
		t.Errorf("get: %+v %v (%d bytes, put %+v)", got, err, back.Len(), sum)
	}
	if _, err := os.Stat("/tmp/blob"); err == nil {
		t.Error("the box's /tmp is the host's")
	}
}

// Nothing of the host but what the Spec names: a sibling of the tree, the
// home directory and the docker socket are not there.
func TestADockerBoxSeesNoHostPathTheSpecDidNotName(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	parent := t.TempDir()
	tree, sibling := filepath.Join(parent, "tree"), filepath.Join(parent, "sibling")
	os.MkdirAll(tree, 0o755)
	os.MkdirAll(sibling, 0o755)
	os.WriteFile(filepath.Join(sibling, "s"), []byte("x"), 0o644)
	home, _ := os.UserHomeDir()
	spec := dockerSpec(NetNone)
	spec.Tree = tree
	b := acquireDocker(t, h, spec)
	for _, p := range []string{filepath.Join(sibling, "s"), home, env.cli.sock, env.agent} {
		if out, code := sh(t, b, "ls -d '"+p+"'"); code == 0 {
			t.Errorf("the box sees %s: %s", p, out)
		}
	}
	if out, code := sh(t, b, "ls -d '"+tree+"' "+dockerAgentInBox); code != 0 {
		t.Errorf("the tree and agent: %s", out)
	}
}

func TestADockerBoxCannotReachAPrivateAddressOrTheGateway(t *testing.T) {
	env := needNftHelper(t)
	h := dockerHost(t, env, true, nil)
	target, hits := privateListener(t)
	ip, port, _ := net.SplitHostPort(target)
	full := acquireDocker(t, h, dockerSpec(NetFull))
	if !reached(t, full, target, hits) {
		t.Skipf("a full box does not reach %s either: nothing to refuse here", target)
	}
	eg := acquireDocker(t, h, dockerSpec(NetEgress))
	if reached(t, eg, target, hits) {
		t.Errorf("an egress box reached the host's private address %s", target)
	}
	for _, gw := range []string{"10.0.2.2:80", "10.0.2.2:" + port} {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		if c, err := eg.Dial(ctx, "tcp", gw); err == nil {
			c.Close()
			t.Errorf("an egress box connected to the gateway %s", gw)
		}
		cancel()
	}
	// A process in the box, not only the agent: refused at connect.
	if out, code := sh(t, eg, "nc -w 2 "+ip+" "+port+" </dev/null"); code == 0 {
		t.Errorf("nc in the box connected to %s: %s", target, out)
	}
	// The resolver still answers (DNS is the one private address let
	// through, port 53 only).
	if out, _ := sh(t, eg, "cat /etc/resolv.conf"); !strings.Contains(out, "nameserver") {
		t.Errorf("resolv.conf: %s", out)
	}
	// A Rule is the way through, and only for what it names.
	pn, _ := strconv.Atoi(port)
	spec := dockerSpec(NetEgress)
	spec.Rules = []Rule{{Dir: "egress", Action: "allow", To: ip, Ports: []PortRange{{From: pn}}, Proto: "tcp"}}
	allowed := acquireDocker(t, h, spec)
	if !reached(t, allowed, target, hits) {
		t.Errorf("the rule allowing %s did not let the box through", target)
	}
	other, otherHits := privateListener(t)
	if reached(t, allowed, other, otherHits) {
		t.Errorf("the rule for %s let %s through", target, other)
	}
}

func TestDockerGuaranteesSayHowTheyAreKnown(t *testing.T) {
	env := needDocker(t)
	plain := dockerHost(t, env, false, nil).docker.cachedProbe()
	if !plain.Available || slices.Contains(plain.Guarantees, GNetPolicy) || !slices.Contains(plain.Missing, "image:nft-helper") ||
		plain.Detail["net.egress"] == dockerMeasured {
		t.Errorf("no NetHelper claims no net.policy: %+v", plain)
	}
	for _, g := range plain.Guarantees {
		if plain.Provenance[g] != Probed {
			t.Errorf("%s: provenance %q", g, plain.Provenance[g])
		}
	}
	if env.helper == "" {
		t.Skip("no nft helper: " + env.noNft)
	}
	h := dockerHost(t, env, true, nil)
	p := h.docker.cachedProbe()
	if p.Detail["net.egress"] != dockerMeasured || p.Detail["net.none"] != dockerMeasured || p.Provenance[GNetPolicy] != Probed {
		t.Fatalf("with a NetHelper, the measured refusal claims net.policy: %+v", p)
	}
	// Per box: net.policy for the modes measured, never for full; limits
	// only with limits.
	for net, want := range map[Network]bool{NetEgress: true, NetNone: true, NetFull: false} {
		b := acquireDocker(t, h, dockerSpec(net))
		info, _ := b.Info(t.Context())
		if got := slices.Contains(info.Provided.Guarantees, GNetPolicy); got != want {
			t.Errorf("%s box: net.policy %v, want %v (%v)", net, got, want, info.Provided.Guarantees)
		}
		if slices.Contains(info.Provided.Guarantees, GLimitsCgroup) {
			t.Errorf("%s box with no limits claims limits.cgroup", net)
		}
		for _, g := range info.Provided.Guarantees {
			if info.Provided.Provenance[g] != Probed {
				t.Errorf("%s box: %s is %q", net, g, info.Provided.Provenance[g])
			}
		}
		_, _ = h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	}
	// A Require the box's own Spec gives away fails closed.
	spec := dockerSpec(NetFull)
	spec.Policy = &Policy{Require: []Guarantee{GNetPolicy}}
	if _, _, err := h.Acquire(t.Context(), spec); err == nil {
		t.Error("a full box met Require net.policy")
	}
}

func TestDockerLimitsAreTheContainersCgroup(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	spec := dockerSpec(NetNone)
	spec.Limits = Limits{MemoryMax: 64 << 20, Pids: 64, CPUWeight: 50, CPUMax: 500}
	b := acquireDocker(t, h, spec)
	out, code := sh(t, b, "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.weight /sys/fs/cgroup/cpu.max")
	if f := strings.Fields(out); code != 0 || len(f) < 5 || f[0] != strconv.Itoa(64<<20) || f[1] != "64" || f[2] != "50" || f[3]+" "+f[4] != "50000 100000" {
		t.Errorf("the box's cgroup: %q (exit %d)", out, code)
	}
	info, _ := b.Info(t.Context())
	if !slices.Contains(info.Provided.Guarantees, GLimitsCgroup) {
		t.Errorf("a box with limits does not claim limits.cgroup: %v", info.Provided.Guarantees)
	}
	if err := b.SetLimits(t.Context(), Limits{Pids: 99, CPUWeight: 300, CPUMax: 1500}); err != nil {
		t.Fatal(err)
	}
	if out, _ := sh(t, b, "cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.weight /sys/fs/cgroup/cpu.max"); strings.Join(strings.Fields(out), " ") != "99 300 150000 100000" {
		t.Errorf("after SetLimits: %q", out)
	}
	if err := b.SetLimits(t.Context(), Limits{MemoryHigh: 1 << 20}); err == nil {
		t.Error("MemoryHigh was taken")
	}
	// Usage is the container's cgroup: it ran, so it used cpu and memory.
	if info, _ = b.Info(t.Context()); info.Usage.CPUMS == 0 || info.Usage.MemoryPeak == 0 || slices.Contains(info.Usage.NotMeasured, "memory") {
		t.Errorf("usage: %+v", info.Usage)
	}
}

func TestADockerBoxReleasesClean(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	b := acquireDocker(t, h, dockerSpec(NetNone))
	info, _ := b.Info(t.Context())
	// A process that leaves its group: the pid namespace still takes it.
	sh(t, b, "setsid sleep 300 >/dev/null 2>&1 & echo started")
	h.mu.Lock()
	lb := h.boxes[b.ID()]
	h.mu.Unlock()
	db := dockerBoxOf(t, lb)
	rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if err != nil || !rep.Clean || !rep.Reaped || !rep.ScratchRemoved || !rep.CgroupRemoved || len(rep.NotChecked) > 0 {
		t.Fatalf("release: %+v %v", rep, err)
	}
	if _, err := os.Stat(db.cgroup); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the container's cgroup %s is still there", db.cgroup)
	}
	for _, n := range []string{info.Hostname} {
		if _, err := env.cli.run(context.Background(), nil, "inspect", n); !noSuch(err) {
			t.Errorf("container %s is still there: %v", n, err)
		}
	}
	if ts, _ := h.Taints(t.Context()); len(ts) > 0 {
		t.Errorf("a clean release tainted the host: %+v", ts)
	}
}

// dockerBoxOf is the driver's box behind a LocalHost box (its Release).
func dockerBoxOf(t *testing.T, lb *localBox) *dockerBox {
	t.Helper()
	if lb == nil {
		t.Fatal("no such box")
	}
	h := lb.h
	h.docker.imu.Lock()
	in := h.docker.inst
	h.docker.imu.Unlock()
	out, err := h.docker.cliMust(t).run(context.Background(), nil, "inspect", "--format", "{{.State.Pid}}", lb.hostname)
	if err != nil || in == nil {
		t.Fatalf("inspect %s: %v", lb.hostname, err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	raw, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	b := &dockerBox{name: lb.hostname}
	for _, line := range strings.Split(string(raw), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok && p != "" {
			b.cgroup = filepath.Join("/sys/fs/cgroup", p)
		}
	}
	return b
}

func (d *dockerDriver) cliMust(t *testing.T) dockerCLI {
	t.Helper()
	c, _, err := d.cli()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A container labeled as the box's that the release did not start, and so
// does not remove (a sidecar nobody removed), is dirt: the report says so,
// the release is ErrDirty, the host is tainted.
func TestALeftoverContainerMakesTheDockerReleaseDirtyAndTaints(t *testing.T) {
	env := needDocker(t)
	h := dockerHost(t, env, false, nil)
	b := acquireDocker(t, h, dockerSpec(NetNone))
	info, _ := b.Info(t.Context())
	h.docker.imu.Lock()
	in := h.docker.inst
	h.docker.imu.Unlock()
	out, err := env.cli.run(t.Context(), nil, append(append([]string{"run", "-d", "--pull", "never", "--log-driver", "none"},
		in.labels(info.Hostname, "sidecar")...), "--entrypoint", "sleep", testDockerBase, "300")...)
	if err != nil {
		t.Fatal(err)
	}
	side := strings.TrimSpace(string(out))
	defer env.cli.run(context.Background(), nil, "rm", "-f", side)
	rep, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrDirty) || rep.Clean || !slices.Contains(rep.ResourcesLeft, "container:"+side) {
		t.Fatalf("release with a sidecar left: %+v %v", rep, err)
	}
	ts, _ := h.Taints(t.Context())
	if len(ts) != 1 || ts[0].Box != b.ID() {
		t.Fatalf("taints %+v", ts)
	}
	if _, _, err := h.Acquire(t.Context(), dockerSpec(NetNone)); !errors.Is(err, ErrDirty) {
		t.Errorf("a tainted host took a box: %v", err)
	}
}

// The Lookup gate asks about a ref by the BOX's hostname: the box agent
// takes its container's name as its loopback, so a gate that read the
// host's name would let the box dial it ungated.
func TestTheGateUsesTheDockerBoxsOwnHostname(t *testing.T) {
	env := needDocker(t)
	var mu sync.Mutex
	var dials []string
	h := dockerHost(t, env, false, func(c *LocalHostConfig) {
		c.Authorizer = func(ctx context.Context, a Access) (Decision, error) {
			if a.Op == "net.dial" {
				mu.Lock()
				dials = append(dials, a.Target)
				mu.Unlock()
				return Decision{Verdict: Deny, Reason: "no dials"}, nil
			}
			return Decision{Verdict: Allow}, nil
		}
	})
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	b, _, err := rh.Acquire(t.Context(), dockerSpec(NetNone))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(context.Background(), b.ID(), ReleaseOptions{Discard: true})
	info, _ := b.Info(t.Context())
	if hn, _ := os.Hostname(); info.Hostname == "" || strings.EqualFold(info.Hostname, hn) {
		t.Fatalf("the box's hostname %q is not its own", info.Hostname)
	}
	got, err := b.Lookup(t.Context(), []string{"http://" + info.Hostname + ":8123/", info.Hostname + ":8124"}, LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, g := range got {
		if g.Reason != "denied" {
			t.Errorf("ref %d: %+v, want denied by the gate", i, g)
		}
	}
	if !slices.Contains(dials, "tcp:127.0.0.1:8123") || !slices.Contains(dials, "tcp:127.0.0.1:8124") {
		t.Errorf("the gate was asked %q", dials)
	}
}

// ---- the reaper --------------------------------------------------------

// sleeper runs a container labeled as instance id's (its lock at lock).
func sleeper(t *testing.T, env *dockerEnv, id, lock string) string {
	t.Helper()
	out, err := env.cli.run(t.Context(), nil, "run", "-d", "--pull", "never", "--log-driver", "none",
		"--label", dockerLabelHost+"="+id, "--label", dockerLabelBox+"=agentkit-"+id+"-box1",
		"--label", dockerLabelLock+"="+lock, "--label", dockerLabelRole+"=box",
		"--entrypoint", "sleep", testDockerBase, "300")
	if err != nil {
		t.Fatal(err)
	}
	c := strings.TrimSpace(string(out))
	t.Cleanup(func() { _, _ = env.cli.run(context.Background(), nil, "rm", "-f", c) })
	return c
}

// markDead rewrites in's lock to record a process that cannot exist: a pid
// above PID_MAX_LIMIT (2^22), so no reuse can bring it back.
func markDead(t *testing.T, in *dockerInstance) {
	t.Helper()
	if err := in.f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := in.f.WriteAt([]byte(deadPidLine), 0); err != nil {
		t.Fatal(err)
	}
}

const deadPidLine = "4194305 1\n"

func containerExists(env *dockerEnv, c string) bool {
	_, err := env.cli.run(context.Background(), nil, "inspect", c)
	return err == nil
}

func TestTheReaperRemovesADeadHostsContainers(t *testing.T) {
	env := needDocker(t)
	dir := t.TempDir()
	// Dead two ways: its lock file is free (the process that held it is
	// gone), and its lock file is gone.
	dead := newDockerDriver(DockerConfig{}, "")
	dead.stateDir = dir
	in, err := dead.instance()
	if err != nil {
		t.Fatal(err)
	}
	a := sleeper(t, env, in.id, in.lock)
	// The holder died: its flock went with its fd, and so did its process.
	// Both halves matter. The test binary is still alive at the pid the lock
	// records, and every other Driver on this daemon (a concurrent go test,
	// another agent's) reaps every dead instance it sees: one that won this
	// lock holds it while it removes the containers, and a dead host whose
	// recorded process still lives is, to this reaper, a live one.
	markDead(t, in)
	in.f.Close()
	b := sleeper(t, env, "0123456789abcdef", filepath.Join(dir, "instance-0123456789abcdef.lock"))
	// Never judged: a lock path that is not that instance's lock.
	odd := sleeper(t, env, "fedcba9876543210", filepath.Join(dir, "somebody-else.lock"))
	me := newDockerDriver(DockerConfig{}, "")
	me.stateDir = dir
	self, err := me.instance()
	if err != nil {
		t.Fatal(err)
	}
	defer me.close()
	reaped, err := me.reapDead(t.Context(), env.cli, self)
	if err != nil {
		t.Fatal(err)
	}
	if containerExists(env, a) || containerExists(env, b) {
		t.Errorf("a dead instance's container survived (reaped %q)", reaped)
	}
	if !containerExists(env, odd) {
		t.Error("a container whose lock path is not its instance's was reaped")
	}
	if _, err := os.Stat(in.lock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the dead instance's lock file is still there: %v", err)
	}
}

// holdLock opens lock and takes its flock, as a peer's reaper that won it
// does (or an fd the dead host left to a child), and lets it go at cleanup.
func holdLock(t *testing.T, lock string) {
	t.Helper()
	f, err := os.OpenFile(lock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

// A dead host's lock held by another fd (a peer reaper mid-reap, measured
// as the cause of this reaper missing a dead host on a shared daemon) is
// judged by its recorded process, and its name is let go: otherwise no one
// removes it when the holder is not a reaper.
func TestAReaperTakesADeadHostWhoseLockAPeerHolds(t *testing.T) {
	d := newDockerDriver(DockerConfig{}, "")
	d.stateDir = t.TempDir()
	in, err := d.instance()
	if err != nil {
		t.Fatal(err)
	}
	markDead(t, in)
	in.f.Close()
	holdLock(t, in.lock)
	dead, let := instanceDead(in.id, in.lock)
	if !dead {
		t.Fatal("a dead host whose lock a peer holds was judged alive")
	}
	let()
	if _, err := os.Stat(in.lock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the dead instance's lock file is still there: %v", err)
	}
}

// The other half: held, and the recorded process is the one alive at its
// pid, is a live host whatever else holds the lock.
func TestAReaperSparesAHostWhoseRecordedProcessLives(t *testing.T) {
	d := newDockerDriver(DockerConfig{}, "")
	d.stateDir = t.TempDir()
	in, err := d.instance()
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if dead, _ := instanceDead(in.id, in.lock); dead {
		t.Fatal("a live host (its lock held, its process alive) was judged dead")
	}
	if _, err := os.Stat(in.lock); err != nil {
		t.Errorf("a live host's lock file went: %v", err)
	}
}

// A held lock whose recorded pid is alive but started at another time is a
// reused pid: the host is dead. Judged by procInfo's start time on each OS
// (/proc on Linux, kern.proc on macOS), so it must be had on both: the
// lock records a non-zero start, and this process reads back as alive.
func TestAReaperTakesAHeldLockWhosePidWasReused(t *testing.T) {
	d := newDockerDriver(DockerConfig{}, "")
	d.stateDir = t.TempDir()
	in, err := d.instance()
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	me, ok := procInfo(os.Getpid())
	if !ok || me.start == 0 {
		t.Fatalf("this process's start time is not had here: %+v %v", me, ok)
	}
	if recordedGone(os.Getpid(), me.start) {
		t.Fatal("this process, at its own start time, was judged gone")
	}
	if !recordedGone(os.Getpid(), me.start+1) {
		t.Fatal("a pid alive at another start time was judged the recorded process")
	}
	if !recordedGone(4194305, 1) {
		t.Fatal("a pid no process holds was judged alive")
	}
	if err := in.f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := in.f.WriteAt([]byte(fmt.Sprintf("%d %d\n", os.Getpid(), me.start+1)), 0); err != nil {
		t.Fatal(err)
	}
	if dead, _ := instanceDead(in.id, in.lock); !dead {
		t.Fatal("a held lock whose pid was reused was judged alive")
	}
}

func TestTheReaperSparesALiveHandoverPeer(t *testing.T) {
	env := needDocker(t)
	dir := t.TempDir()
	peer := newDockerDriver(DockerConfig{}, "")
	peer.stateDir = dir
	pin, err := peer.instance()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.close()
	c := sleeper(t, env, pin.id, pin.lock)
	me := newDockerDriver(DockerConfig{}, "")
	me.stateDir = dir
	self, err := me.instance()
	if err != nil {
		t.Fatal(err)
	}
	defer me.close()
	if _, err := me.reapDead(t.Context(), env.cli, self); err != nil {
		t.Fatal(err)
	}
	if !containerExists(env, c) {
		t.Fatal("a live peer's container was reaped")
	}
	// Its own boxes are never its reaper's either.
	mine := sleeper(t, env, self.id, self.lock)
	if _, err := me.reapDead(t.Context(), env.cli, self); err != nil || !containerExists(env, mine) {
		t.Errorf("the reaper took its own instance's container: %v", err)
	}
}

// The image's ENV (and docker's HOSTNAME, HOME) never reach the box's
// execs: the agent keeps the keys the driver named, and refuses to serve
// when it cannot tell which those are.
func TestTheBoxAgentKeepsOnlyTheSpecsEnvironment(t *testing.T) {
	env := []string{"PATH=/image/bin", "HOSTNAME=c1", "HOME=/root", "FOO=bar", boxEnvKeys + `=["FOO","PATH"]`}
	got, err := boxEnv(env)
	if err != nil || !slices.Equal(got, []string{"PATH=/image/bin", "FOO=bar"}) {
		t.Errorf("got %q %v", got, err)
	}
	if got, _ := boxEnv([]string{"A=1"}); !slices.Equal(got, []string{"A=1"}) {
		t.Errorf("no keys named: %q", got)
	}
	if got, _ := boxEnv([]string{"A=1", boxEnvKeys + "=[]"}); len(got) != 0 {
		t.Errorf("an empty Spec env: %q", got)
	}
	if _, err := boxEnv([]string{"A=1", boxEnvKeys + "=A"}); err == nil {
		t.Error("keys that are not JSON were taken")
	}
}

// Each docker Missing token comes with the step that fixes it.
func TestADockerHintNamesTheStepForEachMissingToken(t *testing.T) {
	for tok, want := range map[string]string{
		"bin:docker":                "sudo apt-get install -y docker.io",
		"service:dockerd-rootless":  "dockerd-rootless-setuptool.sh install",
		"service:cgroup-delegation": "Delegate=cpu cpuset io memory pids",
		"image:nft-helper":          "Docker.NetHelper",
	} {
		if !ValidMissing(tok) {
			t.Errorf("%s is not a token", tok)
		}
		p := Probe{Kind: KindDocker, Implemented: true, Missing: []string{tok}}
		hs := hintsFor(KindBwrap, []Guarantee{GNetPolicy}, []Probe{p}, Distro{ID: "ubuntu", Like: []string{"debian"}, Version: "26.04"}, InstallSteps)
		if len(hs) != 1 || !strings.Contains(strings.Join(append(hs[0].Install, hs[0].Notes...), "\n"), want) {
			t.Errorf("%s: %+v", tok, hs)
		}
	}
}
