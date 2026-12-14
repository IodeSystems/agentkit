package isolation

// Regression tests for the 2026-12-13 security review's network, socket
// and secrets findings (hostnets.go, hostsockets.go, hostsfile.go,
// bwrap.go's secretArgsFile, narrow.go).

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// ---- H1: the host's own addresses --------------------------------------

func ipn(s string) *net.IPNet {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

// Every interface's address and on-link prefix lands in the chain; the
// box's own loopback, what a static range holds and what another prefix
// holds do not; a prefix too wide to be a LAN keeps only its address.
func TestTheEgressChainRefusesEveryHostAddressAndOnLinkPrefix(t *testing.T) {
	h := netsOfAddrs([]net.Addr{
		ipn("127.0.0.1/8"), ipn("::1/128"), // loopback: the box's own
		ipn("192.168.1.76/24"),                        // inside a static range
		ipn("203.0.113.9/24"), ipn("203.0.113.10/24"), // a dummy's, one prefix
		ipn("198.51.100.200/32"), // a non-127 address on lo
		ipn("2001:db8:1::5/64"), ipn("2001:db8:1::77/64"),
		ipn("2001:db8:9::9/128"),
		ipn("100.200.0.1/4"), // wider than /8: the address alone
		ipn("2a00::1/16"),    // wider than /32: the address alone
	})
	want := []string{"100.200.0.1/32", "198.51.100.200/32", "2001:db8:1::/64", "2001:db8:9::9/128", "203.0.113.0/24", "2a00::1/128"}
	var got []string
	for _, p := range h {
		got = append(got, p.String())
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("host nets %q, want %q", got, want)
	}
	chain := egressChain(nil, nil, h)
	for _, l := range []string{"ip daddr 203.0.113.0/24 reject", "ip6 daddr 2001:db8:1::/64 reject", "ip daddr 198.51.100.200/32 reject"} {
		if !slices.Contains(chain, l) {
			t.Errorf("the chain lacks %q:\n%s", l, strings.Join(chain, "\n"))
		}
	}
	for _, r := range []string{"224.0.0.0/3", "198.18.0.0/15", "64:ff9b::/96", "ff00::/8"} {
		if !strings.Contains(strings.Join(chain, "\n"), r) {
			t.Errorf("the chain lacks %s", r)
		}
	}
	if !slices.Contains(netRejects(nil), "ip daddr { "+rejectV4+" } reject") {
		t.Error("the static v4 set moved")
	}
	// The resolver's pass is port 53 only.
	if !strings.Contains(egressRules, "ip daddr 169.254.53.53 meta l4proto { tcp, udp } th dport 53 accept") || strings.Contains(egressRules, "ip daddr 169.254.53.53 accept") {
		t.Errorf("pasta's DNS address passes more than port 53:\n%s", egressRules)
	}
}

// A real bwrap box's table holds this host's addresses (read at start).
func TestABwrapBoxTableHoldsTheHostsAddresses(t *testing.T) {
	needBwrap(t, NetEgress)
	if findNft() == "" {
		t.Skip("no nft")
	}
	nets := readHostNets()
	if len(nets) == 0 {
		t.Skip("this host has no address outside the static ranges")
	}
	b, err := bwrapDriver{}.prepare(Spec{Kind: KindBwrap, Network: NetEgress}, ExecSpec{Argv: []string{"true"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.release(false)
	table, err := os.ReadFile(filepath.Join(b.scratch, "egress.nft"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nets {
		if !strings.Contains(string(table), " daddr "+p.String()+" reject") {
			t.Errorf("the box's table lacks the host's %s:\n%s", p, table)
		}
	}
}

func TestRootlesskitNamespaceAddressesAreRead(t *testing.T) {
	dir := t.TempDir()
	fib := `Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.0.2.0/24 2 0 2
        +-- 10.0.2.0/28 2 0 2
           |-- 10.0.2.0
              /24 link UNICAST
           |-- 10.0.2.100
              /32 host LOCAL
     |-- 203.0.113.0
        /24 link UNICAST
     |-- 203.0.113.1
        /32 host LOCAL
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
`
	inet6 := "20010db8000900000000000000000001 03 40 00 80  docker0\n00000000000000000000000000000001 01 80 10 80       lo\n"
	os.WriteFile(filepath.Join(dir, "fib_trie"), []byte(fib), 0o600)
	os.WriteFile(filepath.Join(dir, "if_inet6"), []byte(inet6), 0o600)
	var got []string
	for _, p := range procNetNets(dir) {
		got = append(got, p.String())
	}
	if want := []string{"203.0.113.0/24", "2001:db8:9::/64"}; !slices.Equal(got, want) {
		t.Errorf("rootlesskit nets %q, want %q", got, want)
	}
}

func TestNAT64AnswersNeverEnterAnAllowSet(t *testing.T) {
	for _, a := range []string{"64:ff9b::c0a8:101", "64:ff9b:1::a00:1", "198.18.0.1", "198.19.255.1"} {
		if !rebindBlocked(netip.MustParseAddr(a), nil) {
			t.Errorf("%s may enter an allow set", a)
		}
	}
	if rebindBlocked(netip.MustParseAddr("198.20.0.1"), nil) {
		t.Error("198.20.0.1 is not benchmarking space")
	}
}

// fakeHostEnv marks the test binary re-run inside a pasta namespace of its
// own (the "fake host"), where it may add addresses; fakeBoxEnv, re-run
// once more in a network namespace of the fake host's that pasta serves
// (the box's), with the table file and the targets to dial.
const fakeHostEnv, fakeBoxEnv = "ISOLATION_TEST_FAKE_HOST", "ISOLATION_TEST_FAKE_BOX"

// The review's PoC, as a test: an address on another interface (v4 and
// v6) and a non-127 address on lo were reached from an egress box through
// pasta's host sockets. The test makes a host of its own (a pasta
// namespace, root there: it adds a dummy interface and addresses), then a
// box network inside it the way bwrap's is made (a network namespace,
// pasta with the box's flags, the table egressTable writes with the fake
// host's readHostNets loaded as root of it), and dials each address from
// inside. bwrap itself is not nested (an unprivileged user namespace
// inside pasta's is refused here): it adds no network of its own. An
// allow rule for one address is the positive control (the rejects sit
// after the allow rules), so a refusal is the table's, not a broken path.
func TestABoxReachesNoHostAddressOnAnyInterface(t *testing.T) {
	if spec := os.Getenv(fakeBoxEnv); spec != "" {
		fakeBox(t, spec)
		return
	}
	if os.Getenv(fakeHostEnv) == "" {
		needBwrap(t, NetEgress)
		pasta, _ := exec.LookPath("pasta")
		unshare, _ := exec.LookPath("unshare")
		if findNft() == "" || findIP() == "" || pasta == "" || unshare == "" {
			t.Skip("needs nft, ip, unshare and pasta")
		}
		// Through a shell: pasta's AppArmor profile runs a shell
		// unconfined, and refuses to exec an arbitrary binary itself.
		cmd := exec.Command(pasta, "--config-net", "--quiet", "-t", "none", "-u", "none", "-T", "none", "-U", "none", "--",
			"/bin/sh", "-c", `exec "$@"`, "sh", os.Args[0], "-test.run", "^TestABoxReachesNoHostAddressOnAnyInterface$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), fakeHostEnv+"=1")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), "SKIP-FAKE-HOST:") {
			t.Skipf("the fake host could not be set up: %s", out)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS") {
			t.Fatalf("in the fake host: %v\n%s", err, out)
		}
		return
	}
	skip := func(f string, a ...any) {
		fmt.Printf("SKIP-FAKE-HOST: "+f+"\n", a...)
		t.Skip("fake host")
	}
	ip := findIP()
	for _, c := range [][]string{
		{"link", "add", "d0", "type", "dummy"}, {"link", "set", "d0", "up"},
		{"addr", "add", "203.0.113.9/24", "dev", "d0"},
		{"-6", "addr", "add", "2001:db8:9::9/64", "dev", "d0", "nodad"},
		{"addr", "add", "198.51.100.200/32", "dev", "lo"},
	} {
		if out, err := exec.Command(ip, c...).CombinedOutput(); err != nil {
			skip("ip %v: %v %s", c, err, out)
		}
	}
	var lns []string
	for _, a := range []string{"203.0.113.9", "2001:db8:9::9", "198.51.100.200"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(a, "0"))
		if err != nil {
			skip("listen %s: %v", a, err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("HOST\n"))
				c.Close()
			}
		}()
		lns = append(lns, ln.Addr().String())
	}
	nets := readHostNets()
	allow, _ := nftAllow([]Rule{{Dir: "egress", Action: "allow", To: "203.0.113.9"}})
	for _, tc := range []struct {
		name  string
		table string
		want  string // per target: R reached, - refused
	}{
		{"egress", egressTable(nil, nets), "---"},
		{"allow rule", egressTable(allow, nets), "R--"},
	} {
		dir := t.TempDir()
		table := filepath.Join(dir, "egress.nft")
		os.WriteFile(table, []byte(tc.table), 0o600)
		box := exec.Command("unshare", "-n", "/bin/sh", "-c", `exec "$@"`, "sh", os.Args[0], "-test.run", "^TestABoxReachesNoHostAddressOnAnyInterface$", "-test.v", "-test.count=1")
		box.Env = append(os.Environ(), fakeBoxEnv+"="+findNft()+"|"+table+"|"+strings.Join(lns, ","))
		go_, _ := box.StdinPipe()
		var out strings.Builder
		box.Stdout, box.Stderr = &out, &out
		if err := box.Start(); err != nil {
			skip("unshare -n: %v", err)
		}
		// pasta with the box's own flags (bwrapArgv), joined to the box's
		// netns: it returns once the namespace is configured.
		pid := filepath.Join(dir, "pasta.pid")
		if o, err := exec.Command("pasta", "--config-net", "--no-map-gw", "--quiet", "-t", "none", "-u", "none", "-T", "none", "-U", "none",
			"--dns-forward", dnsAddr, "-P", pid, "--netns", fmt.Sprintf("/proc/%d/ns/net", box.Process.Pid)).CombinedOutput(); err != nil {
			go_.Close()
			box.Wait()
			skip("pasta --netns: %v %s", err, o)
		}
		go_.Write([]byte("go\n"))
		go_.Close()
		err := box.Wait()
		if b, e := os.ReadFile(pid); e == nil {
			if n, e := strconv.Atoi(strings.TrimSpace(string(b))); e == nil {
				if p, e := os.FindProcess(n); e == nil {
					p.Kill()
				}
			}
		}
		got := ""
		for _, l := range strings.Split(out.String(), "\n") {
			if r, ok := strings.CutPrefix(l, "DIALS: "); ok {
				got = r
			}
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: dials %q, want %q (targets %v; err %v)\n%s", tc.name, got, tc.want, lns, err, out.String())
		}
	}
}

// fakeBox is the box side: wait for pasta (a line on stdin), load the
// table as root of the netns, dial each target.
func fakeBox(t *testing.T, spec string) {
	f := strings.Split(spec, "|")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	if out, err := exec.Command(f[0], "-f", f[1]).CombinedOutput(); err != nil {
		t.Fatalf("nft: %v %s", err, out)
	}
	res := ""
	for _, a := range strings.Split(f[2], ",") {
		c, err := net.DialTimeout("tcp", a, dockerDialTimeout)
		r := "-"
		if err == nil {
			line, _ := bufio.NewReader(c).ReadString('\n')
			if line == "HOST\n" {
				r = "R"
			}
			c.Close()
		}
		res += r
	}
	fmt.Println("DIALS: " + res)
}

func findIP() string {
	for _, p := range []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// startTestBox starts a bwrap box (the test binary as its agent) and
// connects to it, released at cleanup.
func startTestBox(t *testing.T, spec Spec) *RemoteScope {
	t.Helper()
	st, err := bwrapDriver{}.Start(t.Context(), spec, agentPath(t))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := Connect(t.Context(), st.Link)
	if err != nil {
		st.Kill()
		st.Wait()
		st.Release()
		t.Fatalf("%v\n%s", err, st.Stderr())
	}
	t.Cleanup(func() { sc.Close(); st.Kill(); st.Wait(); st.Release() })
	return sc
}

// ---- M4: bwrap's net.policy is not called measured ----------------------

func TestBwrapNetPolicyNamesItsBasisAsAMechanismCheck(t *testing.T) {
	p := bwrapDriver{}.Reprobe()
	if !slices.Contains(p.Guarantees, GNetPolicy) {
		t.Skip("net.policy is not claimed here")
	}
	if b := p.Basis[GNetPolicy]; !strings.Contains(b, "not measured") {
		t.Errorf("net.policy is claimed with no honest basis: %q", b)
	}
}

// ---- M2: NetFull and abstract sockets ----------------------------------

func TestANetFullBoxDoesNotClaimHideHostData(t *testing.T) {
	p := forSpec(bwrapHere, Spec{Kind: KindBwrap, Network: NetFull})
	if slices.Contains(p.Guarantees, GFSHideHostData) {
		t.Error("a NetFull box (the host's abstract unix sockets) claims fs.hide-host-data")
	}
	if p := forSpec(bwrapHere, Spec{Kind: KindBwrap, Network: NetNone}); !slices.Contains(p.Guarantees, GFSHideHostData) {
		t.Error("a NetNone box lost fs.hide-host-data")
	}
}

// ---- M3: the host's pathname sockets -----------------------------------

func TestProcNetUnixPathsAreParsed(t *testing.T) {
	for line, want := range map[string]string{
		"0000000000000000: 00000002 00000000 00010000 0001 01 22222 /var/snap/x/common/a b.sock\n": "/var/snap/x/common/a b.sock",
		"0000000000000000: 00000002 00000000 00010000 0001 01 22223 @/tmp/.X11-unix/X0\n":          "",
		"0000000000000000: 00000002 00000000 00010000 0001 01 22224 rel.sock\n":                    "",
		"0000000000000000: 00000003 00000000 00000000 0001 03 22225\n":                             "",
	} {
		got, ok := unixSocketPath(line)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", line, got, ok)
		}
	}
	a := socketCovers([]string{"/run/a.sock", "/var/snap/x/common/b.sock", "/home/u/c.sock"}, []string{"/run", "/home/u"})
	if want := []string{"--ro-bind", "/dev/null", "/var/snap/x/common/b.sock"}; !slices.Equal(a, want) {
		t.Errorf("covers %q", a)
	}
}

// nonHiddenSocketDir is a directory this uid can write that no bwrap box
// hides, or "".
func nonHiddenSocketDir(t *testing.T) string {
	for _, d := range []string{"/var/crash", "/var/metrics"} {
		if dir, err := os.MkdirTemp(d, "isolation-sock-"); err == nil {
			t.Cleanup(func() { os.RemoveAll(dir) })
			return dir
		}
	}
	return ""
}

// The review's PoC: a NetNone box connected to a host daemon's socket
// outside the hidden directories.
func TestANoneBoxCannotConnectToAHostPathnameSocket(t *testing.T) {
	needBwrap(t, NetNone)
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 to connect from inside the box")
	}
	dir := nonHiddenSocketDir(t)
	if dir == "" {
		t.Skip("no writable directory outside the hidden ones to bind a socket in")
	}
	path := filepath.Join(dir, "host.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HOST\n"))
			c.Close()
		}
	}()
	script := `import socket,sys
s=socket.socket(socket.AF_UNIX)
try:
  s.connect(sys.argv[1]); print("REACHED", s.recv(16))
except Exception as e: print("refused", e)`
	for _, n := range []Network{NetNone, NetEgress} {
		one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: n}, ExecSpec{Argv: []string{py, "-c", script, path}, Env: []string{"PATH=/usr/bin:/bin"}})
		if err != nil {
			t.Fatal(err)
		}
		out, err := one.Cmd.CombinedOutput()
		one.Release()
		if err != nil || !strings.Contains(string(out), "refused") {
			t.Errorf("%s box: %v %s", n, err, out)
		}
	}
}

// ---- H2: a writable named mount is shared ------------------------------

// The review's PoC: a RW go-build cache with a budget, scoped by label,
// outside the owner's own cache paths, kept cache.no-poison PROBED.
func TestAWritableNamedMountOutsideTheOwnersCachesDropsNoPoison(t *testing.T) {
	src := t.TempDir()
	for name, m := range map[string]NamedMount{
		"budgeted": {Src: src, Dst: "/cache/go-build", RW: true, Scope: ScopeLabelPrefix + "project", Cache: &CacheBudget{Kind: CacheGoBuild, MaxBytes: 1 << 30}},
		"plain":    {Src: src, Dst: "/data", RW: true, Scope: ScopeOwner},
	} {
		pol := HostPolicy{Mounts: map[string]NamedMount{name: m}}
		spec, verified, err := resolveNamed(pol, "owner-1", Spec{Named: []string{name}, Labels: map[string]string{"project": "p"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if p := narrow(bwrapHere, spec, verified); slices.Contains(p.Guarantees, GCacheNoPoison) {
			t.Errorf("%s: a writable named mount, shared by the owner's boxes, kept cache.no-poison (%q)", name, p.Provenance[GCacheNoPoison])
		}
		// Verified keeps it, declared.
		m.Verified = "go.sum + sumdb"
		pol.Mounts[name] = m
		spec, verified, _ = resolveNamed(pol, "owner-1", Spec{Named: []string{name}, Labels: map[string]string{"project": "p"}}, false)
		if p := narrow(bwrapHere, spec, verified); p.Provenance[GCacheNoPoison] != Declared {
			t.Errorf("%s verified: %q", name, p.Provenance[GCacheNoPoison])
		}
	}
	// A read-only named mount keeps it probed.
	pol := HostPolicy{Mounts: map[string]NamedMount{"ro": {Src: src, Scope: ScopeShared}}}
	spec, verified, _ := resolveNamed(pol, "owner-1", Spec{Named: []string{"ro"}}, false)
	if p := narrow(bwrapHere, spec, verified); p.Provenance[GCacheNoPoison] != Probed {
		t.Errorf("a read-only named mount lost cache.no-poison: %q", p.Provenance[GCacheNoPoison])
	}
}

// ---- M5: secrets never on an argv --------------------------------------

func TestOneShotSecretsAreOnNoArgv(t *testing.T) {
	h := hostFacts{pasta: "pasta", bwrap: "bwrap", nft: "/usr/sbin/nft", home: "/home/u", resolv: "/etc/resolv.conf"}
	for _, n := range []Network{NetEgress, NetNone} {
		a, err := bwrapArgv(h, Spec{Kind: KindBwrap, Network: n}, ExecSpec{Argv: []string{"true"}, Secrets: []string{"TOKEN=s3cr3t-value"}}, "/s")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(a, "\x00"), "s3cr3t-value") {
			t.Errorf("%s: the secret is on the argv: %q", n, a)
		}
		if i := slices.Index(a, "--args"); i < 0 || a[i+1] != "4" || !slices.Contains(a, "/s/"+secretArgsFile) {
			t.Errorf("%s: no --args 4 from the secrets file: %q", n, a)
		}
	}
	if got := string(secretArgs([]string{"A=b=c"})); got != "--setenv\x00A\x00b=c\x00" {
		t.Errorf("args %q", got)
	}
	if _, err := bwrapArgv(h, Spec{Kind: KindBwrap}, ExecSpec{Argv: []string{"true"}, Secrets: []string{"no-equals-s3cr3t"}}, "/s"); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("a bad secret: %v", err)
	}
}

// The review's PoC: a one-shot's secret was in bwrap's /proc/<pid>/cmdline
// for the whole run. Every process on the host is scanned while the box
// runs (its command blocks on stdin), after the box printed the value it
// got (so every process of its start exists).
func TestNoProcessOfABoxStartHasTheSecretOnItsCmdline(t *testing.T) {
	for _, n := range []Network{NetNone, NetEgress} {
		t.Run(string(n), func(t *testing.T) {
			needBwrap(t, n)
			secret := "isolation-secret-" + strconv.Itoa(os.Getpid()) + "-" + string(n)
			one, err := Command(context.Background(), Spec{Kind: KindBwrap, Network: n},
				ExecSpec{Argv: []string{"/bin/sh", "-c", `printf '%s\n' "$TOKEN"; read x || true`}, Env: []string{"PATH=/usr/bin:/bin"}, Secrets: []string{"TOKEN=" + secret}})
			if err != nil {
				t.Fatal(err)
			}
			defer one.Release()
			stdin, _ := one.Cmd.StdinPipe()
			stdout, _ := one.Cmd.StdoutPipe()
			if err := one.Cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, _ := bufio.NewReader(stdout).ReadString('\n')
			if line != secret+"\n" {
				t.Fatalf("the box got %q, not its secret", line)
			}
			procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
			for _, p := range procs {
				if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), secret) {
					t.Errorf("%s holds the secret: %q", p, b)
				}
			}
			matches, _ := filepath.Glob(filepath.Join(defaultScratchRoot(), "*", secretArgsFile))
			for _, m := range matches {
				t.Errorf("the secrets file is still on disk while the box runs: %s", m)
			}
			stdin.Close()
			_, _ = io.Copy(io.Discard, stdout)
			if err := one.Cmd.Wait(); err != nil {
				t.Errorf("wait: %v", err)
			}
		})
	}
}

// ---- the box's own hostname ---------------------------------------------

func TestTheBoxHostsFileNamesItselfOnLoopbackOnly(t *testing.T) {
	host := "127.0.0.1 localhost\n127.0.1.1 myhost.lan myhost\n192.168.1.7 myhost nas\n# comment\n::1 ip6-localhost\n"
	got := string(boxHosts([]byte(host), selfNames("myhost.lan")))
	if strings.Contains(got, "192.168.1.7 myhost") || strings.Contains(got, "127.0.1.1") {
		t.Errorf("the host's own lines for its name stayed:\n%s", got)
	}
	for _, want := range []string{"127.0.0.1 localhost\n", "192.168.1.7\tnas\n", "127.0.0.1\tmyhost.lan myhost\n", "::1\tmyhost.lan myhost\n", "# comment\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	a, err := dockerCreateArgs(Spec{Kind: KindDocker, Image: "img", Network: NetNone}, "box1", "", "/agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a, "box1:127.0.0.1") || !slices.Contains(a, "box1:::1") {
		t.Errorf("a docker box's name is not on loopback: %q", a)
	}
}

// For each mode the box's own hostname resolves to loopback and nothing
// else, a domain allowlist draws no denial for it, and still refuses
// another name.
func TestABoxResolvesItsOwnHostnameToLoopbackInEveryMode(t *testing.T) {
	needBwrap(t, NetNone)
	if _, err := exec.LookPath("getent"); err != nil {
		t.Skip("no getent")
	}
	name, _ := os.Hostname()
	// The name the box ITSELF reads (its UTS name), not the host's: pasta
	// renames the netns it spawns "pasta-<host>", and a box that inherited
	// that had a hosts file naming "<host>" only, so its own name missed.
	check := func(t *testing.T, sc *RemoteScope) {
		var out syncBuf
		p, err := sc.Exec(t.Context(), ExecSpec{Argv: []string{"/bin/sh", "-c", `n=$(cat /proc/sys/kernel/hostname); echo "$n"; exec getent ahosts "$n"`}, Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		st, _ := p.Wait()
		own, rest, _ := strings.Cut(out.String(), "\n")
		if own != name {
			t.Errorf("the box is named %q, not the host's %q that its hosts file names", own, name)
		}
		if st.Code != 0 {
			t.Fatalf("getent ahosts %s (the box's own name): %+v", own, st)
		}
		for _, l := range strings.Split(strings.TrimSpace(rest), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] != "127.0.0.1" && f[0] != "::1" {
				t.Errorf("the box's own name resolved to %s", f[0])
			}
		}
	}
	for _, n := range []Network{NetNone, NetEgress} {
		t.Run(string(n), func(t *testing.T) {
			needBwrap(t, n)
			check(t, startTestBox(t, Spec{Kind: KindBwrap, Network: n, Env: []string{"PATH=/usr/bin:/bin"}}))
		})
	}
	t.Run("allowlist", func(t *testing.T) {
		needDomainBwrap(t)
		up := newFakeUpstream(t, "127.0.0.1")
		b := startDomainBox(t, Spec{Network: NetNone, Rules: []Rule{allowRule("allowed.test", 443)}}, up)
		check(t, b.sc)
		var out syncBuf
		p, err := b.sc.Exec(t.Context(), ExecSpec{Argv: []string{"getent", "ahosts", "other.test"}, Stdout: &out})
		if err != nil {
			t.Fatal(err)
		}
		if st, _ := p.Wait(); st.Code == 0 {
			t.Errorf("a rule-less name resolved: %q", out.String())
		}
		b.st.NetFlush()
		evs := b.events()
		for _, e := range evs {
			if e.DNS != nil && strings.EqualFold(strings.TrimSuffix(e.DNS.Name, "."), name) {
				t.Errorf("the box's own name drew a denial: %+v", e.DNS)
			}
		}
		if !slices.ContainsFunc(evs, func(e Event) bool { return e.DNS != nil && e.DNS.Name == "other.test" }) {
			t.Errorf("no denial for other.test: %+v", evs)
		}
	})
}
