package isolation

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// macAddrsToTry is every address of the Mac's interfaces a box could aim
// at: loopback and link-local left out (the box's own, and unroutable).
func macAddrsToTry(t *testing.T) []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, a := range as {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(ipn.IP)
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsValid() {
			continue
		}
		out = append(out, ip)
	}
	return out
}

// TestALimaBoxDoesNotReachTheMacsOwnAddresses is H7 on a real Mac (the
// instance, agent and mount of TestALimaBoxOnARealInstance): a listener on
// the Mac's [::], every Mac address the GUEST reaches it at (so a refusal
// is the box's, not a dead path), and a NetEgress box refused at each. An
// address no static range holds (a global v6, a public v4) is the case
// the fix is for; the log says which addresses were.
func TestALimaBoxDoesNotReachTheMacsOwnAddresses(t *testing.T) {
	inst, agent, mount := os.Getenv("ISOLATION_LIMA_INSTANCE"), os.Getenv("ISOLATION_LIMA_AGENT"), os.Getenv("ISOLATION_LIMA_MOUNT")
	if runtime.GOOS != "darwin" || inst == "" || agent == "" || mount == "" {
		t.Skip("set ISOLATION_LIMA_INSTANCE, _AGENT and _MOUNT on a Mac to run against a real instance")
	}
	h, err := NewLocalHost(LocalHostConfig{AgentPath: testBin(t), Lima: LimaConfig{Instance: inst, AgentPath: agent}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ln, err := net.Listen("tcp", "[::]:0")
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
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	probe := func(addr netip.Addr) string {
		return `timeout 5 bash -c 'exec 3<>/dev/tcp/` + addr.String() + `/` + port + `' 2>/dev/null && echo reached || echo refused`
	}
	tree := filepath.Join(mount, "h7tree")
	os.RemoveAll(tree)
	os.MkdirAll(tree, 0o755)
	defer os.RemoveAll(tree)
	b, _, err := h.Acquire(t.Context(), Spec{Kind: KindLima, Tree: tree, Network: NetEgress, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	measured := 0
	for _, a := range macAddrsToTry(t) {
		static := false
		for _, p := range staticRejects {
			if p.Contains(a) {
				static = true
			}
		}
		out, _ := exec.Command("limactl", "shell", "--workdir", "/", inst, "--", "bash", "-c", probe(a)).CombinedOutput()
		guest := strings.TrimSpace(string(out))
		if guest != "reached" {
			t.Logf("%s (static range: %v): the guest does not reach it (%q): nothing measured", a, static, guest)
			continue
		}
		measured++
		got, _ := sh(t, b, probe(a))
		t.Logf("%s (static range: %v): guest reached, box %s", a, static, strings.TrimSpace(got))
		if strings.TrimSpace(got) != "refused" {
			t.Errorf("a NetEgress box reaches the Mac's [::] listener at %s", a)
		}
	}
	if measured == 0 {
		t.Error("the guest reached the Mac at none of its addresses: nothing measured")
	}
	// The guest's shares limactl does not report: not in the box.
	// cloud-init's seed is under /mnt, which every box sees empty;
	// ISOLATION_LIMA_EXTRA_SHARE names one the owner mounted elsewhere
	// in the guest (a provision script's: the test's is a bind mount of a
	// virtiofs share), which must be empty in the box too.
	if out, _ := sh(t, b, `ls -A /mnt`); strings.TrimSpace(out) != "" {
		t.Errorf("the box sees /mnt: %q", out)
	}
	if extra := os.Getenv("ISOLATION_LIMA_EXTRA_SHARE"); extra != "" {
		out, _ := exec.Command("limactl", "shell", "--workdir", "/", inst, "--", "ls", "-A", extra).CombinedOutput()
		if strings.TrimSpace(string(out)) == "" {
			t.Errorf("the guest's %s is empty: nothing measured", extra)
		}
		if got, _ := sh(t, b, `ls -A `+extra+` 2>/dev/null`); strings.TrimSpace(got) != "" {
			t.Errorf("the box sees the guest's unreported share %s: %q", extra, got)
		}
	}
}
