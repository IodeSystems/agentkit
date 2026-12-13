package isolation

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests are the acceptance test for aw4's swap: aw4/internal/sandbox's
// properties (home hidden, host ports refused, git read-only, the tree
// writable, the env clean, the module overlay throwaway), proved against the
// real bwrap and pasta. They skip where either is missing or user namespaces
// are refused.

func needBwrap(t *testing.T, net Network) {
	t.Helper()
	if _, err := readHostFacts(net); err != nil {
		t.Skipf("no bwrap box here: %v", err)
	}
	if out, err := exec.Command("bwrap", "--unshare-user", "--ro-bind", "/", "/", "true").CombinedOutput(); err != nil {
		t.Skipf("bwrap cannot make a user namespace here: %v %s", err, out)
	}
}

// box runs script under bash in a one-shot box and returns stdout, stderr
// and the exit code.
func box(t *testing.T, spec Spec, script string, env ...string) (string, string, int) {
	t.Helper()
	ex := ExecSpec{Argv: []string{"bash", "-c", script}, Env: append([]string{"PATH=" + os.Getenv("PATH")}, env...)}
	one, err := Command(context.Background(), spec, ex)
	if err != nil {
		t.Fatal(err)
	}
	cmd, release := one.Cmd, one.Release
	defer release()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run: %v\n%s", err, errb.String())
		}
		code = ee.ExitCode()
	}
	if _, _, err := release(); err != nil {
		t.Errorf("release: %v", err)
	}
	return out.String(), errb.String(), code
}

func gitTree(t *testing.T) string {
	t.Helper()
	tree := t.TempDir()
	for _, d := range []string{".git/hooks", ".git/objects/ab", ".git/refs/heads"} {
		if err := os.MkdirAll(filepath.Join(tree, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(tree, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	return tree
}

func TestABoxWritesItsTreeAndNotItsGitOrHome(t *testing.T) {
	needBwrap(t, NetEgress)
	tree := gitTree(t)
	home, _ := os.UserHomeDir()
	resolv, _ := filepath.EvalSymlinks("/etc/resolv.conf")
	out, errb, code := box(t, Spec{Kind: KindBwrap, Tree: tree}, `
		echo ok > built && echo tree-writable
		touch .git/hooks/pre-commit 2>/dev/null && echo GIT-HOOK-WRITABLE
		touch .git/refs/heads/main 2>/dev/null && echo GIT-REF-WRITABLE
		touch .git/config 2>/dev/null && echo GIT-CONFIG-WRITABLE
		touch .git/objects/ab/cd && echo objects-writable
		[ -z "$(ls -A "$HOME_SEEN" 2>/dev/null)" ] && echo home-empty
		[ -z "$(find /run -type f ! -path "$RESOLV")" ] && echo run-empty
		[ -z "$SSH_AUTH_SOCK$DBUS_SESSION_BUS_ADDRESS$XDG_RUNTIME_DIR$HOME" ] && echo env-clean
		echo "uid=$(id -u)"
		touch /usr/x 2>/dev/null && echo ROOT-WRITABLE
		true`, "HOME_SEEN="+home, "RESOLV="+resolv)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errb)
	}
	for _, want := range []string{"tree-writable", "objects-writable", "home-empty", "run-empty", "env-clean", "uid=" + strconv.Itoa(os.Getuid())} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s%s", want, out, errb)
		}
	}
	for _, bad := range []string{"GIT-HOOK-WRITABLE", "GIT-REF-WRITABLE", "GIT-CONFIG-WRITABLE", "ROOT-WRITABLE"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s:\n%s", bad, out)
		}
	}
	if b, err := os.ReadFile(filepath.Join(tree, "built")); err != nil || string(b) != "ok\n" {
		t.Errorf("the tree's write did not reach the host: %q %v", b, err)
	}
}

// A linked worktree (.git is a file naming a gitdir in another repository's
// common dir): the common dir comes back read-only, its objects and the
// worktree's own gitdir writable.
func TestAWorktreeGitdirIsWritableAndItsCommonDirIsNot(t *testing.T) {
	needBwrap(t, NetEgress)
	main := gitTree(t)
	gitdir := filepath.Join(main, ".git", "worktrees", "w")
	if err := os.MkdirAll(gitdir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(gitdir, "commondir"), []byte("../..\n"), 0o644)
	tree := t.TempDir()
	os.WriteFile(filepath.Join(tree, ".git"), []byte("gitdir: "+gitdir+"\n"), 0o644)
	os.WriteFile(filepath.Join(gitdir, "gitdir"), []byte(filepath.Join(tree, ".git")+"\n"), 0o644)
	out, errb, _ := box(t, Spec{Kind: KindBwrap, Tree: tree, Hide: []string{main}}, `
		touch `+gitdir+`/index && echo gitdir-writable
		touch `+main+`/.git/objects/ab/x && echo objects-writable
		touch `+main+`/.git/hooks/post-checkout 2>/dev/null && echo HOOK-WRITABLE
		true`)
	if !strings.Contains(out, "gitdir-writable") || !strings.Contains(out, "objects-writable") {
		t.Errorf("want the gitdir and objects writable:\n%s%s", out, errb)
	}
	if strings.Contains(out, "HOOK-WRITABLE") {
		t.Errorf("the common dir's hooks were writable:\n%s", out)
	}
}

// A box can write its tree's .git file, and the next box's binds are read
// from it: "gitdir: $HOME" must not become a read-write bind of the home
// directory. Only a gitdir git's own records vouch for is bound.
func TestAGitFileTheBoxWroteCannotBindAHostDirectory(t *testing.T) {
	victim := t.TempDir() // stands in for $HOME
	os.WriteFile(filepath.Join(victim, ".bashrc"), []byte("host\n"), 0o644)
	os.MkdirAll(filepath.Join(victim, "worktrees", "w"), 0o755)
	os.Mkdir(filepath.Join(victim, "objects"), 0o755)
	os.WriteFile(filepath.Join(victim, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	tree := t.TempDir()
	for _, gitdir := range []string{victim, filepath.Join(victim, "worktrees", "w"), "../" + filepath.Base(victim)} {
		os.WriteFile(filepath.Join(tree, ".git"), []byte("gitdir: "+gitdir+"\n"), 0o644)
		if a := gitBinds(tree); !onlyItsGitFile(tree, a) {
			t.Errorf("gitdir %s: binds %v", gitdir, a)
		}
	}
	// No back-link to this tree: a real worktree of another checkout.
	other := t.TempDir()
	os.WriteFile(filepath.Join(victim, "worktrees", "w", "gitdir"), []byte(filepath.Join(other, ".git")+"\n"), 0o644)
	os.WriteFile(filepath.Join(victim, "worktrees", "w", "commondir"), []byte("../..\n"), 0o644)
	os.WriteFile(filepath.Join(tree, ".git"), []byte("gitdir: "+filepath.Join(victim, "worktrees", "w")+"\n"), 0o644)
	if a := gitBinds(tree); !onlyItsGitFile(tree, a) {
		t.Errorf("another tree's worktree: binds %v", a)
	}
	// With the back-link it is this tree's worktree: bound.
	os.WriteFile(filepath.Join(victim, "worktrees", "w", "gitdir"), []byte(filepath.Join(tree, ".git")+"\n"), 0o644)
	if a := gitBinds(tree); onlyItsGitFile(tree, a) {
		t.Error("a vouched-for worktree got no binds")
	}
	// A symlinked .git is not a worktree file.
	os.Remove(filepath.Join(tree, ".git"))
	os.Symlink(filepath.Join(victim, "HEAD"), filepath.Join(tree, ".git"))
	if a := gitBinds(tree); len(a) != 0 {
		t.Errorf("symlinked .git: binds %v", a)
	}
}

// net.policy promises the LAN and the host's own addresses are denied. A
// probe that reports it must mean it: if an egress box reaches a listener
// on one of this host's LAN addresses, the guarantee must not be claimed.
// lanGateway is the default gateway and a tcp port the HOST reaches on
// it: a LAN destination a box must not reach. It skips when there is none.
func lanGateway(t *testing.T) (net.IP, string) {
	t.Helper()
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		t.Skip("no /proc/net/route")
	}
	var gw net.IP
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "00000000" {
			if ip, _, ok := parseProcAddr(f[2]+":0000", false); ok {
				gw = ip
			}
			break
		}
	}
	if gw == nil {
		t.Skip("no default gateway")
	}
	for _, p := range []string{"53", "80", "443", "22"} {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(gw.String(), p), time.Second); err == nil {
			c.Close()
			return gw, p
		}
	}
	t.Skip("the gateway answers none of 53, 80, 443, 22")
	return nil, ""
}

func TestEgressDoesNotClaimNetPolicyWhileTheLANIsReachable(t *testing.T) {
	needBwrap(t, NetEgress)
	gw, port := lanGateway(t)
	out, _, _ := box(t, Spec{Kind: KindBwrap}, `(exec 3<>/dev/tcp/`+gw.String()+`/`+port+`) 2>/dev/null && echo reached || echo refused`)
	reached := strings.TrimSpace(out) == "reached"
	claimed := slices.Contains((bwrapDriver{}).Probe().Guarantees, GNetPolicy)
	if reached && claimed {
		t.Errorf("an egress box reached the LAN gateway %s:%s, and the probe claims net.policy", gw, port)
	}
	t.Logf("gateway %s:%s reached: %v, net.policy claimed: %v", gw, port, reached, claimed)
}

// The firewall is loaded by root of pasta's user namespace; bwrap's is a
// child of it, so the box holds no CAP_NET_ADMIN over the netns and cannot
// flush the table. After its try, the LAN is still refused.
func TestABoxCannotFlushItsFirewall(t *testing.T) {
	needBwrap(t, NetEgress)
	nft := findNft()
	if nft == "" {
		t.Skip("no nft")
	}
	gw, port := lanGateway(t)
	out, _, _ := box(t, Spec{Kind: KindBwrap}, nft+` flush ruleset 2>/dev/null && echo FLUSHED; (exec 3<>/dev/tcp/`+gw.String()+`/`+port+`) 2>/dev/null && echo LAN-REACHED; echo end`)
	if strings.Contains(out, "FLUSHED") || strings.Contains(out, "LAN-REACHED") {
		t.Errorf("the box changed or passed its firewall:\n%s", out)
	}
}

// A firewall that does not load must not leave the command running
// unfenced: the shell exits 125 before bwrap, and that is a bootstrap
// failure, not the command's.
func TestAFirewallThatFailsToLoadIsABootstrapFailure(t *testing.T) {
	needBwrap(t, NetEgress)
	h, err := readHostFacts(NetEgress)
	if err != nil {
		t.Skip(err)
	}
	h.nft = "/bin/false" // a load that fails
	scratch, lock, err := newScratch(t.TempDir(), egressRules)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	marker := filepath.Join(t.TempDir(), "ran")
	argv, err := bwrapArgv(h, Spec{Kind: KindBwrap, Network: NetEgress, Mounts: []Mount{{Src: filepath.Dir(marker), RW: true}}}, ExecSpec{Argv: []string{"touch", marker}}, scratch)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	_ = cmd.Run()
	if _, err := os.Stat(marker); err == nil {
		t.Error("the command ran although the firewall did not load")
	}
	if err := bootstrapOf(cmd.ProcessState, filepath.Join(scratch, "status")); !errors.Is(err, ErrBootstrap) {
		t.Errorf("got %v", err)
	}
}

func TestEgressArgvLoadsTheFirewallBeforeBwrap(t *testing.T) {
	a, err := bwrapArgv(hostFacts{pasta: "pasta", bwrap: "bwrap", nft: "/usr/sbin/nft", home: "/home/u", resolv: "/etc/resolv.conf"},
		Spec{Kind: KindBwrap, Network: NetEgress}, ExecSpec{Argv: []string{"true"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	i, j := slices.Index(a, "/usr/sbin/nft"), slices.Index(a, "bwrap")
	if i < 0 || j < i || !slices.Contains(a, "/s/egress.nft") {
		t.Errorf("%v", a)
	}
	for _, r := range []string{"192.168.0.0/16", "10.0.0.0/8", "fc00::/7", dnsAddr} {
		if !strings.Contains(egressRules, r) {
			t.Errorf("rules lack %s", r)
		}
	}
}

func TestABoxTmpIsItsOwnAndEmpty(t *testing.T) {
	needBwrap(t, NetEgress)
	f, err := os.CreateTemp("/tmp", "isolation-host-")
	if err != nil {
		t.Skip("no host /tmp")
	}
	f.Close()
	defer os.Remove(f.Name())
	out, _, _ := box(t, Spec{Kind: KindBwrap}, `[ -e `+f.Name()+` ] && echo HOST-TMP-SEEN; touch /tmp/mine && echo tmp-writable; true`)
	if strings.Contains(out, "HOST-TMP-SEEN") || !strings.Contains(out, "tmp-writable") {
		t.Errorf("want an empty, writable /tmp of the box's own:\n%s", out)
	}
}

// Egress boxes reach no host loopback port except those forwarded; a none
// box reaches nothing.
func TestHostLoopbackIsRefusedExceptForwardedPorts(t *testing.T) {
	needBwrap(t, NetEgress)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello\n"))
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	probe := `exec 3<>/dev/tcp/127.0.0.1/` + strconv.Itoa(port) + ` && head -1 <&3 || echo refused`
	for _, c := range []struct {
		name string
		spec Spec
		want string
	}{
		{"egress, not forwarded", Spec{Kind: KindBwrap}, "refused"},
		{"egress, forwarded", Spec{Kind: KindBwrap, HostPorts: []int{port}}, "hello"},
		{"none", Spec{Kind: KindBwrap, Network: NetNone}, "refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, errb, _ := box(t, c.spec, probe)
			if strings.TrimSpace(out) != c.want {
				t.Errorf("got %q, want %q\n%s", out, c.want, errb)
			}
		})
	}
}

func TestMountsAreReadOnlyUnlessRWAndAMissingOneRunsNothing(t *testing.T) {
	needBwrap(t, NetEgress)
	ro, rw := t.TempDir(), t.TempDir()
	out, errb, _ := box(t, Spec{Kind: KindBwrap, Mounts: []Mount{{Src: ro}, {Src: rw, RW: true}}},
		`touch `+ro+`/x 2>/dev/null && echo RO-WRITABLE; touch `+rw+`/x && echo rw-writable; true`)
	if strings.Contains(out, "RO-WRITABLE") || !strings.Contains(out, "rw-writable") {
		t.Errorf("mounts:\n%s%s", out, errb)
	}
	_, err := Command(context.Background(), Spec{Kind: KindBwrap, Mounts: []Mount{{Src: filepath.Join(ro, "missing")}}}, ExecSpec{Argv: []string{"true"}})
	if err == nil {
		t.Error("a missing mount started a box")
	}
}

// dun's worktrees reach a go.mod `replace ../x` through a symlink beside the
// tree; the symlink resolves inside the box when its target is mounted.
func TestASymlinkInTheTreeResolvesToAMount(t *testing.T) {
	needBwrap(t, NetEgress)
	tree, dep := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dep, "go.mod"), []byte("module dep\n"), 0o644)
	if err := os.Symlink(dep, filepath.Join(tree, "dep")); err != nil {
		t.Fatal(err)
	}
	out, errb, _ := box(t, Spec{Kind: KindBwrap, Tree: tree, Hide: []string{filepath.Dir(dep)}, Mounts: []Mount{{Src: dep}}}, `cat dep/go.mod`)
	if strings.TrimSpace(out) != "module dep" {
		t.Errorf("got %q\n%s", out, errb)
	}
}

// The module cache's shape: the lower is seen, a write lands in the box's
// own upper, never in the lower, and is gone with the box.
func TestAnOverlayWriteNeverReachesItsLower(t *testing.T) {
	needBwrap(t, NetEgress)
	lower := t.TempDir()
	os.WriteFile(filepath.Join(lower, "cached"), []byte("v1\n"), 0o644)
	dst := filepath.Join(t.TempDir(), "gomod")
	os.Mkdir(dst, 0o755)
	spec := Spec{Kind: KindBwrap, Overlays: []Overlay{{Lower: lower, Dst: dst}}}
	out, errb, _ := box(t, spec, `cat `+dst+`/cached; echo new > `+dst+`/fetched && echo written`)
	if !strings.Contains(out, "v1") || !strings.Contains(out, "written") {
		t.Fatalf("overlay:\n%s%s", out, errb)
	}
	if _, err := os.Stat(filepath.Join(lower, "fetched")); err == nil {
		t.Error("the write reached the lower")
	}
	out, _, _ = box(t, spec, `[ -e `+dst+`/fetched ] && echo LEAKED; true`)
	if strings.Contains(out, "LEAKED") {
		t.Error("one box saw another's upper")
	}
}

func TestTheEnvIsExactlyTheSpecsThenTheExecsThenSecrets(t *testing.T) {
	needBwrap(t, NetEgress)
	t.Setenv("ISOLATION_HOST_ONLY", "leak")
	ex := ExecSpec{Argv: []string{"env"}, Env: []string{"B=exec", "A=exec"}, Secrets: []string{"TOKEN=s3"}}
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, Env: []string{"A=spec", "PATH=/usr/bin:/bin"}}, ex)
	if err != nil {
		t.Fatal(err)
	}
	cmd, release := one.Cmd, one.Release
	defer release()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		k, v, _ := strings.Cut(l, "=")
		got[k] = v
	}
	if got["A"] != "exec" || got["B"] != "exec" || got["TOKEN"] != "s3" || got["ISOLATION_HOST_ONLY"] != "" {
		t.Errorf("env: %v", got)
	}
}

func TestPortsAndNetworkThatDisagreeAreRefusedBeforeAnythingRuns(t *testing.T) {
	for _, s := range []Spec{
		{Network: NetNone, HostPorts: []int{5433}},
		{HostPorts: []int{0}},
		{Network: "lan"},
		{Tree: "relative"},
	} {
		if _, err := Command(context.Background(), s, ExecSpec{Argv: []string{"true"}}); err == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
}

func TestLimitsWithNoCgroupParentFailClosed(t *testing.T) {
	needBwrap(t, NetEgress)
	_, err := Command(context.Background(), Spec{Kind: KindBwrap, Limits: Limits{MemoryMax: 1 << 30}}, ExecSpec{Argv: []string{"true"}})
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v, want *UnavailableError", err)
	}
}

func TestTheStubKindsFailClosed(t *testing.T) {
	for _, k := range []Kind{KindLima, "nope"} {
		_, err := Command(context.Background(), Spec{Kind: k}, ExecSpec{Argv: []string{"true"}})
		var ue *UnavailableError
		if !errors.As(err, &ue) {
			t.Errorf("%s: got %v, want *UnavailableError", k, err)
		}
	}
}

// cgroupParent is a delegated cgroup with no processes, made beside this
// test process's own, or a skip.
func cgroupParent(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip("no /proc/self/cgroup")
	}
	rel, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "0::")
	if !ok {
		t.Skip("not cgroup v2")
	}
	dir, err := os.MkdirTemp(filepath.Dir(filepath.Join("/sys/fs/cgroup", rel)), "isolation-test-")
	if err != nil {
		t.Skipf("no delegated cgroup to make a parent in: %v", err)
	}
	t.Cleanup(func() {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if e.IsDir() {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
		os.Remove(dir)
	})
	return dir
}

func TestABoxRunsInItsOwnCgroupUnderTheParentAndReleaseRemovesIt(t *testing.T) {
	needBwrap(t, NetEgress)
	parent := cgroupParent(t)
	spec := Spec{Kind: KindBwrap, CgroupParent: parent, Limits: Limits{MemoryMax: 512 << 20, Pids: 256}}
	// A leftover that left its process group: release's cgroup.kill ends it.
	ex := ExecSpec{Argv: []string{"bash", "-c", `cat /proc/self/cgroup; setsid sleep 600 </dev/null >/dev/null 2>&1 & head -c 8000000 /dev/zero | tail -c 1`}, Env: []string{"PATH=" + os.Getenv("PATH")}}
	one, err := Command(context.Background(), spec, ex)
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	cmd, release := one.Cmd, one.Release
	defer release()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), filepath.Base(parent)+"/isolation-") {
		t.Errorf("the box did not run in a child of the parent: %s", out)
	}
	entries, _ := os.ReadDir(parent)
	var child string
	for _, e := range entries {
		if e.IsDir() {
			child = filepath.Join(parent, e.Name())
		}
	}
	if got := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(child, "memory.max"))))); got != strconv.Itoa(512<<20) {
		t.Errorf("memory.max = %s", got)
	}
	u, _, err := release()
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if u.MemoryPeak == 0 {
		t.Errorf("no peak: %+v", u)
	}
	if _, err := os.Stat(child); err == nil {
		t.Error("release left the box's cgroup")
	}
	if _, _, err := release(); err != nil {
		t.Errorf("a second release: %v", err)
	}
}

// aw4's proc.Run replaces SysProcAttr; release says so instead of reading
// zero usage.
func TestAReplacedSysProcAttrIsReportedNotReadAsZeroUsage(t *testing.T) {
	needBwrap(t, NetEgress)
	parent := cgroupParent(t)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, CgroupParent: parent}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	cmd, release := one.Cmd, one.Release
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := release(); !errors.Is(err, ErrCgroupUnused) {
		t.Errorf("got %v, want ErrCgroupUnused", err)
	}
}

func TestReleaseIsSafeWhenTheCommandNeverStarted(t *testing.T) {
	needBwrap(t, NetEgress)
	parent := cgroupParent(t)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, CgroupParent: parent}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		var ue *UnavailableError
		if errors.As(err, &ue) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	if _, _, err := one.Release(); err != nil {
		t.Errorf("release: %v", err)
	}
	entries, _ := os.ReadDir(parent)
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("left %s", e.Name())
		}
	}
}

// The start time aw4 measures today is ~0.1 s for a box with egress.
func TestStartTime(t *testing.T) {
	needBwrap(t, NetEgress)
	for _, n := range []Network{NetEgress, NetNone} {
		const runs = 10
		var total time.Duration
		for range runs {
			t0 := time.Now()
			box(t, Spec{Kind: KindBwrap, Network: n, Tree: t.TempDir()}, "true")
			total += time.Since(t0)
		}
		t.Logf("%s: mean %v over %d boxes", n, total/runs, runs)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// pasta's default (-t auto) publishes every port a box listens on to the
// host's interfaces, the LAN included. A box's listener must not be reachable
// from outside it.
func TestABoxListenerIsNotPublishedOnTheHost(t *testing.T) {
	needBwrap(t, NetEgress)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 for the in-box listener")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a free port to reuse inside
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	script := `import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("0.0.0.0",` + strconv.Itoa(port) + `)); s.listen(); print("ready",flush=True); sys.stdin.read()`
	one, err := Command(context.Background(), Spec{Kind: KindBwrap}, ExecSpec{Argv: []string{"python3", "-c", script}, Env: []string{"PATH=" + os.Getenv("PATH")}})
	if err != nil {
		t.Fatal(err)
	}
	cmd, release := one.Cmd, one.Release
	defer release()
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	buf := make([]byte, 6)
	if _, err := stdout.Read(buf); err != nil || string(buf[:5]) != "ready" {
		t.Fatalf("the box's listener did not start: %q %v", buf, err)
	}
	var ips []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
			ips = append(ips, ipn.IP.String())
		}
	}
	// pasta's auto mode scans for listeners about once a second, so a
	// published port appears only after a scan: keep dialing past two.
	// This is a bounded wait for something that must NOT happen; there is
	// no event to wait on instead.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(2500 * time.Millisecond)
	for {
		for _, ip := range ips {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 200*time.Millisecond)
			if err == nil {
				c.Close()
				t.Fatalf("the box's port %d is reachable from the host at %s", port, ip)
			}
		}
		select {
		case <-deadline:
			return
		case <-tick.C:
		}
	}
}

func TestPastaPublishesNothingInbound(t *testing.T) {
	a, err := bwrapArgv(hostFacts{pasta: "pasta", bwrap: "bwrap", home: "/home/u", resolv: "/etc/resolv.conf"},
		Spec{Kind: KindBwrap, Network: NetEgress, HostPorts: []int{5433}}, ExecSpec{Argv: []string{"true"}}, "/s")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, " ")
	for _, want := range []string{"-t none", "-u none", "-T 5433", "-U none", "--no-map-gw"} {
		if !strings.Contains(s, want) {
			t.Errorf("pasta argv lacks %q: %s", want, s)
		}
	}
}

// A box that fails to start (here: a working directory missing in the box)
// is distinguishable after Run from the command failing, with no stderr
// parsing: aw4 must read it as the sandbox unavailable, not a failed check.
func TestAFailedBoxStartIsABootstrapErrorNotTheCommandFailing(t *testing.T) {
	needBwrap(t, NetEgress)
	for _, c := range []struct {
		name      string
		ex        ExecSpec
		bootstrap bool
	}{
		{"the command exits 1", ExecSpec{Argv: []string{"sh", "-c", "exit 1"}}, false},
		{"the command exits 0", ExecSpec{Argv: []string{"true"}}, false},
		{"no such cwd in the box", ExecSpec{Argv: []string{"true"}, Dir: "/nonexistent-isolation-dir"}, true},
		{"no such command in the box", ExecSpec{Argv: []string{"/nonexistent-isolation-bin"}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			one, err := Command(t.Context(), Spec{Kind: KindBwrap}, c.ex)
			if err != nil {
				t.Fatal(err)
			}
			defer one.Release()
			_ = one.Cmd.Run()
			err = one.Bootstrap()
			if got := errors.Is(err, ErrBootstrap); got != c.bootstrap {
				t.Errorf("Bootstrap() = %v, want bootstrap failure %v (exit %d)", err, c.bootstrap, one.Cmd.ProcessState.ExitCode())
			}
		})
	}
}

// A box the caller kills (ctx cancel) ended by the caller's hand, not by a
// failed start.
func TestACanceledBoxIsNotABootstrapFailure(t *testing.T) {
	needBwrap(t, NetEgress)
	ctx, cancel := context.WithCancel(t.Context())
	one, err := Command(ctx, Spec{Kind: KindBwrap}, ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Env: []string{"PATH=" + os.Getenv("PATH")}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	out, _ := one.Cmd.StdoutPipe()
	if err := one.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	out.Read(buf)
	cancel()
	_ = one.Cmd.Wait()
	if err := one.Bootstrap(); err != nil {
		t.Errorf("a canceled box read as %v", err)
	}
}

// A canceled one-shot ends ALL of its box: the outer bwrap (pasta's child)
// and the command, not only the process this package started.
func TestACanceledOneShotLeavesNoProcessOfItsBox(t *testing.T) {
	needBwrap(t, NetEgress)
	m := marker(t)
	for _, n := range []Network{NetEgress, NetNone} {
		ctx, cancel := context.WithCancel(t.Context())
		one, err := Command(ctx, Spec{Kind: KindBwrap, Network: n}, ExecSpec{Argv: []string{"sh", "-c", "echo up; sleep 600; : " + m}, Env: []string{"PATH=/usr/bin:/bin"}})
		if err != nil {
			t.Fatal(err)
		}
		out, _ := one.Cmd.StdoutPipe()
		if err := one.Cmd.Start(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 3)
		out.Read(buf)
		cancel()
		_ = one.Cmd.Wait()
		one.Release()
		tick := time.NewTicker(10 * time.Millisecond)
		for deadline := time.Now().Add(5 * time.Second); hostHasProcess(m); <-tick.C {
			if time.Now().After(deadline) {
				t.Errorf("%s: the box's command outlived the cancel", n)
				break
			}
		}
		tick.Stop()
	}
}

// aw4 found its box reaching THIS host's other addresses (a VPN's
// 10.100.0.4, docker's 172.17.0.1), where services bound to 0.0.0.0
// answered: its own daemon API among them. And pasta maps the box's
// gateway address to the host's loopback by default. With net.policy
// claimed, a listener on 0.0.0.0 must be unreachable from an egress box at
// every one of the host's non-loopback addresses and at the gateway.
func TestAnEgressBoxCannotReachTheHostsOwnAddresses(t *testing.T) {
	needBwrap(t, NetEgress)
	if !slices.Contains((bwrapDriver{}).Probe().Guarantees, GNetPolicy) {
		t.Skip("net.policy is not claimed here (no nft)")
	}
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	var targets []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			targets = append(targets, n.IP.String())
		}
	}
	if gw := defaultGateway(); gw != nil {
		targets = append(targets, gw.String())
	}
	if len(targets) == 0 {
		t.Skip("no non-loopback address")
	}
	// The host reaches each one: the test would prove nothing otherwise.
	var script strings.Builder
	for _, ip := range targets {
		script.WriteString(`(exec 3<>/dev/tcp/` + ip + `/` + port + `) 2>/dev/null && echo "reached ` + ip + `"; `)
	}
	script.WriteString("echo done")
	out, _, _ := box(t, Spec{Kind: KindBwrap}, script.String())
	if strings.Contains(out, "reached") {
		t.Errorf("an egress box reached the host's own listener:\n%s", out)
	}
	if !strings.Contains(out, "done") {
		t.Fatalf("the probe did not run: %q", out)
	}
	t.Logf("refused at %v", targets)
}

func defaultGateway() net.IP {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "00000000" {
			if ip, _, ok := parseProcAddr(f[2]+":0000", false); ok {
				return ip
			}
		}
	}
	return nil
}
