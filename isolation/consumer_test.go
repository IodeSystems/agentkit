package isolation

// Cases aw4 and dun hit moving onto isolation (2026-12-13), each the
// failure it guards.

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// hostListener is a listener on 0.0.0.0 and a private address of this host
// a box would otherwise be refused at (a VPN's, docker's), or a skip.
func hostListener(t *testing.T) (ip, port string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	// Not the default-route interface's address: pasta keeps the host's own
	// primary address inside the box's netns, so dialing it never leaves
	// (measured: 192.168.1.76 unreachable even with the rejects removed; the
	// VPN's 10.100.0.4 and docker's 172.17.0.1 reachable).
	defIf := ""
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, l := range strings.Split(string(b), "\n")[1:] {
			if f := strings.Fields(l); len(f) > 1 && f[1] == "00000000" {
				defIf = f[0]
				break
			}
		}
	}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Name == defIf || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
				return n.IP.String(), port
			}
		}
	}
	t.Skip("no private address of this host is off the default route")
	return "", ""
}

func needNetPolicy(t *testing.T) {
	t.Helper()
	needBwrap(t, NetEgress)
	if !slices.Contains((bwrapDriver{}).Probe().Guarantees, GNetPolicy) {
		t.Skip("net.policy is not claimed here (no nft)")
	}
}

func dial(ip, port string) string {
	return `(exec 3<>/dev/tcp/` + ip + `/` + port + `) 2>/dev/null && echo reached || echo refused`
}

// aw4's AW4_SANDBOX_ALLOW_NET: an allow rule opens exactly its address and
// port through the private-range reject, and nothing else.
func TestAnEgressAllowRuleOpensOnlyItsAddressAndPort(t *testing.T) {
	needNetPolicy(t)
	ip, port := hostListener(t)
	p, _ := strconv.Atoi(port)
	allow := Spec{Kind: KindBwrap, Rules: []Rule{{Dir: "egress", Action: "allow", To: ip + "/32", Ports: []PortRange{{From: p}}, Proto: "tcp"}}}
	if out, _, _ := box(t, allow, dial(ip, port)); strings.TrimSpace(out) != "reached" {
		t.Errorf("the allowed address:port was refused: %q", out)
	}
	if out, _, _ := box(t, Spec{Kind: KindBwrap}, dial(ip, port)); strings.TrimSpace(out) != "refused" {
		t.Errorf("without the rule the box reached %s:%s: %q", ip, port, out)
	}
	other := allow
	other.Rules = []Rule{{Dir: "egress", Action: "allow", To: ip, Ports: []PortRange{{From: p + 1}}, Proto: "tcp"}}
	if out, _, _ := box(t, other, dial(ip, port)); strings.TrimSpace(out) != "refused" {
		t.Errorf("a rule for another port opened this one: %q", out)
	}
}

// A rule bwrap does not keep is refused, never run unenforced: the caller
// would believe it.
func TestRulesBwrapCannotEnforceAreRefused(t *testing.T) {
	for _, r := range []Rule{
		{Dir: "egress", Action: "deny", To: "10.0.0.0/8"},
		{Dir: "ingress", Action: "allow", To: "10.0.0.1"},
		{Dir: "egress", Action: "allow", To: "github.com"},
		{Dir: "egress", Action: "allow", To: "lan"},
		{Dir: "egress", Action: "allow", To: "endpoint:pg"},
		{Dir: "egress", Action: "allow", To: "10.0.0.1", Proto: "sctp"},
		{Dir: "egress", Action: "allow", To: "10.0.0.1", Ports: []PortRange{{From: 70000}}},
	} {
		if _, err := nftAllow([]Rule{r}); err == nil {
			t.Errorf("%+v was accepted", r)
		}
	}
	_, err := (bwrapDriver{}).prepare(Spec{Kind: KindBwrap, Network: NetNone,
		Rules: []Rule{{Dir: "egress", Action: "allow", To: "10.0.0.1"}}}, ExecSpec{Argv: []string{"true"}}, "")
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Errorf("a rule under the none preset: %v", err)
	}
}

func TestAllowRulesBecomeNftLinesAheadOfTheReject(t *testing.T) {
	lines, err := nftAllow([]Rule{
		{Dir: "egress", Action: "allow", To: "192.168.1.50", Ports: []PortRange{{From: 5432}}, Proto: "tcp"},
		{Dir: "egress", Action: "allow", To: "10.1.0.0/16", Ports: []PortRange{{From: 8000, To: 8010}, {From: 9000}}},
		{Dir: "egress", Action: "allow", To: "fd00::1", Proto: "udp"},
		{Dir: "egress", Action: "allow", To: "172.17.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip daddr 192.168.1.50/32 tcp dport { 5432 } accept",
		"ip daddr 10.1.0.0/16 meta l4proto { tcp, udp } th dport { 8000-8010, 9000 } accept",
		"ip6 daddr fd00::1/128 meta l4proto udp accept",
		"ip daddr 172.17.0.1/32 accept",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s", strings.Join(lines, "\n"))
	}
	table := egressTable(lines, nil)
	if strings.Index(table, want[0]) > strings.Index(table, "reject") {
		t.Error("an allow line comes after the reject")
	}
}

// aw4: a read-only Mount inside the Tree came out read-write under the
// Tree's later bind.
func TestAReadOnlyMountInsideTheTreeStaysReadOnly(t *testing.T) {
	needBwrap(t, NetNone)
	tree := t.TempDir()
	sub := filepath.Join(tree, "vendor")
	os.Mkdir(sub, 0o755)
	spec := Spec{Kind: KindBwrap, Network: NetNone, Tree: tree, Mounts: []Mount{{Src: sub}}}
	out, _, _ := box(t, spec, `touch `+tree+`/ok && echo tree-rw; touch `+sub+`/x 2>/dev/null && echo SUB-WRITABLE || echo sub-ro`)
	if !strings.Contains(out, "tree-rw") || !strings.Contains(out, "sub-ro") {
		t.Errorf("%q", out)
	}
}

// dun: a read-only Mount of a parent (go.mod replace siblings) CONTAINS the
// session's Tree (repo/.dun/worktrees/x); the Tree must stay writable.
func TestTheTreeStaysWritableInsideAReadOnlyMountThatContainsIt(t *testing.T) {
	needBwrap(t, NetNone)
	root := t.TempDir()
	tree := filepath.Join(root, "repo", ".dun", "worktrees", "x")
	os.MkdirAll(tree, 0o755)
	spec := Spec{Kind: KindBwrap, Network: NetNone, Tree: tree, Mounts: []Mount{{Src: root}}}
	out, _, _ := box(t, spec, `touch `+tree+`/ok && echo tree-rw; touch `+root+`/x 2>/dev/null && echo ROOT-WRITABLE || echo root-ro`)
	if !strings.Contains(out, "tree-rw") || !strings.Contains(out, "root-ro") {
		t.Errorf("%q", out)
	}
}

// aw4 keeps a shared /tmp by mounting its own over the box's scratch /tmp.
func TestAMountOnTmpReplacesTheBoxsScratchTmp(t *testing.T) {
	needBwrap(t, NetNone)
	shared := t.TempDir()
	spec := Spec{Kind: KindBwrap, Network: NetNone, Mounts: []Mount{{Src: shared, Dst: "/tmp", RW: true}}}
	box(t, spec, `echo hi > /tmp/marker`)
	if b, err := os.ReadFile(filepath.Join(shared, "marker")); err != nil || string(b) != "hi\n" {
		t.Errorf("the box's /tmp was not the mount: %q %v", b, err)
	}
}

// A .git file naming a gitdir whose records do not point back (forged by an
// earlier box) gets no binds but the file's own, read-only: nothing outside
// the tree is opened.
func TestAForgedDotGitFileGetsNoBinds(t *testing.T) {
	victim := t.TempDir() // a real-looking repository elsewhere
	for _, d := range []string{"objects", "worktrees/x"} {
		os.MkdirAll(filepath.Join(victim, d), 0o755)
	}
	os.WriteFile(filepath.Join(victim, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	os.WriteFile(filepath.Join(victim, "worktrees", "x", "commondir"), []byte("../..\n"), 0o644)
	tree := t.TempDir()
	os.WriteFile(filepath.Join(tree, ".git"), []byte("gitdir: "+filepath.Join(victim, "worktrees", "x")+"\n"), 0o644)
	if b := gitBinds(tree); !onlyItsGitFile(tree, b) {
		t.Errorf("a forged .git file got binds: %v", b)
	}
}

// populatedCgroup is a delegated cgroup that holds a process (aw4's session
// cgroup), or a skip.
func populatedCgroup(t *testing.T) string {
	t.Helper()
	dir := cgroupParent(t)
	// DelegatedCgroup enabled controllers for its children; a cgroup that
	// does may hold no process. aw4's session cgroup has none enabled.
	for _, c := range []string{"cpu", "memory", "pids"} {
		_ = os.WriteFile(filepath.Join(dir, "cgroup.subtree_control"), []byte("-"+c), 0)
	}
	sleeper := exec.Command("sleep", "600")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sleeper.Process.Kill(); sleeper.Wait() })
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(sleeper.Process.Pid)), 0); err != nil {
		t.Skipf("cannot move a process into a test cgroup: %v", err)
	}
	return dir
}

// aw4: a CgroupParent that holds processes refused the +memory write, and
// nothing ran. With no Limits nothing is enabled.
func TestACgroupParentThatHoldsProcessesWorksWithNoLimits(t *testing.T) {
	needBwrap(t, NetNone)
	parent := populatedCgroup(t)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone, CgroupParent: parent}, ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatalf("a populated parent was refused: %v", err)
	}
	if err := one.Cmd.Run(); err != nil {
		t.Fatal(err)
	}
	u, _, err := one.Release()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(u.NotMeasured, "memory") {
		t.Errorf("no memory controller, yet memory reads as measured: %+v", u)
	}
}

// aw4's placement: the box runs IN the caller's cgroup, which Release
// leaves in place.
func TestABoxPlacedInTheCallersCgroupRunsThereAndItIsKept(t *testing.T) {
	needBwrap(t, NetNone)
	cg := populatedCgroup(t)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone, Cgroup: cg},
		ExecSpec{Argv: []string{"cat", "/proc/self/cgroup"}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := one.Cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.TrimSpace(string(out)), filepath.Base(cg)) {
		t.Errorf("the box ran in %s, not %s", out, cg)
	}
	if _, _, err := one.Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cg); err != nil {
		t.Error("Release removed the caller's cgroup")
	}
	if _, err := Command(context.Background(), Spec{Kind: KindBwrap, Cgroup: cg, Limits: Limits{Pids: 10}}, ExecSpec{Argv: []string{"true"}}); err == nil {
		t.Error("Limits on the caller's cgroup were accepted")
	}
}

// aw4's proc.Run installs its own Cancel: OneShot.Kill is the box's.
func TestOneShotKillEndsTheWholeBox(t *testing.T) {
	needBwrap(t, NetNone)
	one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"sleep", "600"}})
	if err != nil {
		t.Fatal(err)
	}
	defer one.Release()
	if err := one.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := one.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := one.Cmd.Wait(); err == nil {
		t.Error("the box survived Kill")
	}
}

// aw4: a Policy naming only bwrap probed every driver; dun's doctor still
// sees the whole matrix.
func TestResolvingABwrapOnlyPolicyProbesOnlyBwrap(t *testing.T) {
	got := probesFor(Policy{Providers: []Kind{KindBwrap}})
	if len(got) != 1 || got[0].Kind != KindBwrap {
		t.Errorf("%+v", got)
	}
	if all := Probes(); len(all) < 3 {
		t.Errorf("Probes() no longer lists every driver: %d", len(all))
	}
}
