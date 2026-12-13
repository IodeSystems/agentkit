package isolation

// The reject half of every egress chain (bwrap's egress.nft, docker's
// table, the domain-rule chain): what NetEgress denies besides loopback.
//
// pasta (bwrap) and rootlesskit (docker) carry a box's connections out
// through sockets of the HOST, so a destination is reached as the host
// reaches it. Refusing the private ranges was not the claim network.go
// makes ("deny the host's loopback and its own addresses, and the LAN"):
// measured (security review, 2026-12-13), a box reached the host's
// services on an address of another interface (a dummy, a VPN's tun, a
// bridge with a public range), on a non-127 address of lo, on its global
// v6 addresses, and on-link v6 peers of the LAN with global addresses. So
// the chain refuses, after the private ranges:
//
//   - every address of every host interface, v4 and v6, up or down
//     (net.Interfaces, this process's view: the host agent runs in the
//     host's network namespace), and each one's ON-LINK prefix (the LAN,
//     whatever its range). pasta copies the template interface's addresses
//     into the box, so a box's connect to one of THOSE is local to the box
//     (oif lo, accepted first) and never reaches the host either way;
//   - for docker, the same of the rootlesskit network namespace the
//     daemon runs in (its bridge and tap addresses), read from
//     /proc/<dockerd>/net when the daemon's pid file is beside its socket;
//   - multicast and reserved v4 (224.0.0.0/4, 240.0.0.0/4: written as
//     224.0.0.0/3, the form nft lists them in), this-network 0.0.0.0/8,
//     benchmarking 198.18.0.0/15; v6 multicast ff00::/8 and NAT64
//     (64:ff9b::/96, 64:ff9b:1::/48), which a NAT64 gateway turns into ANY
//     v4 address, the LAN's included. The cost: a v6-only host whose v4
//     internet is only through NAT64 has no v4 internet in a box.
//
// The limits (documented, not fixed):
//
//   - The host's addresses are read at box START. An address the host
//     gains later (a VPN coming up, a DHCP renumber, a new docker network
//     outside the private ranges) is not refused for a box already
//     running; the next box refuses it.
//   - An on-link prefix wider than /8 (v4) or /32 (v6) is not taken as a
//     LAN (it would refuse a large part of the internet): only the
//     interface's own address is refused for it.
//   - A host route that is not on-link (a VPN's routed subnet behind a
//     /32 tun address) is a LAN only when it is a private range: its
//     public routed subnets are reachable as the host reaches them.
//
// Each host prefix is a rule of its own, not a set element: nft merges
// adjacent elements of an anonymous set when it lists them (224/4 +
// 240/4 is listed 224/3), and docker reads its table back and compares
// it, rule by rule.

import (
	"bufio"
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// rejectV4 and rejectV6 are the static private and special ranges, as
// written in the chain (one set each).
const (
	rejectV4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 0.0.0.0/8, 198.18.0.0/15, 224.0.0.0/3"
	rejectV6 = "fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96, 64:ff9b:1::/48"
)

// staticRejects is rejectV4 and rejectV6, parsed.
var staticRejects = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(rejectV4+", "+rejectV6, ", ") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// hostNets is what a box's chain refuses beyond the static ranges: the
// host's addresses and on-link prefixes, sorted, none inside another or
// inside a static range.
type hostNets []netip.Prefix

// netRejects is the chain's reject lines: the static sets, then one rule
// per host prefix.
func netRejects(h hostNets) []string {
	out := []string{"ip daddr { " + rejectV4 + " } reject", "ip6 daddr { " + rejectV6 + " } reject"}
	for _, p := range h {
		fam := "ip"
		if p.Addr().Is6() {
			fam = "ip6"
		}
		out = append(out, fam+" daddr "+p.String()+" reject")
	}
	return out
}

// minPrefixBits is the widest on-link prefix taken as a LAN, per family.
const minPrefixV4, minPrefixV6 = 8, 32

// addNet adds an interface address and its on-link prefix to ps.
func addNet(ps []netip.Prefix, ip netip.Addr, bits int) []netip.Prefix {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
		return ps // 127/8 and ::1 are the box's own loopback
	}
	ps = append(ps, netip.PrefixFrom(ip, ip.BitLen()))
	minBits := minPrefixV4
	if ip.Is6() {
		minBits = minPrefixV6
	}
	if bits >= minBits && bits < ip.BitLen() {
		ps = append(ps, netip.PrefixFrom(ip, bits).Masked())
	}
	return ps
}

// canonNets is ps without a prefix another (or a static range) holds,
// sorted: two CIDR prefixes either nest or do not meet, so this is the
// minimal list that refuses the same addresses.
func canonNets(ps []netip.Prefix) hostNets {
	covered := func(p netip.Prefix, by []netip.Prefix) bool {
		for _, q := range by {
			if q != p && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	ps = slices.Compact(ps)
	var out hostNets
	for _, p := range ps {
		if !covered(p, staticRejects) && !covered(p, ps) {
			out = append(out, p)
		}
	}
	return out
}

// netsOfAddrs is hostNets from interface addresses (net.Interface.Addrs).
func netsOfAddrs(as []net.Addr) hostNets {
	var ps []netip.Prefix
	for _, a := range as {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ones, _ := ipn.Mask.Size()
		if ip.Is4In6() && ones >= 96 {
			ones -= 96
		}
		ps = addNet(ps, ip, ones)
	}
	return canonNets(ps)
}

// readHostNets is this host's addresses and on-link prefixes, every
// interface, up or down.
func readHostNets() hostNets {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var as []net.Addr
	for _, ifc := range ifs {
		a, _ := ifc.Addrs()
		as = append(as, a...)
	}
	return netsOfAddrs(as)
}

// mergeNets is a and b as one canonical list.
func mergeNets(a, b hostNets) hostNets {
	return canonNets(append(slices.Clone([]netip.Prefix(a)), b...))
}

// procNetNets is the addresses and on-link prefixes of the network
// namespace /proc/<pid>/net shows (rootlesskit's, for docker): v4 from
// fib_trie (a "/32 host LOCAL" leaf is an address, a "/N link UNICAST"
// leaf an on-link prefix), v6 from if_inet6 (address, prefix length).
func procNetNets(netDir string) hostNets {
	var ps []netip.Prefix
	if b, err := os.ReadFile(filepath.Join(netDir, "fib_trie")); err == nil {
		ps = append(ps, parseFibTrie(b)...)
	}
	if b, err := os.ReadFile(filepath.Join(netDir, "if_inet6")); err == nil {
		ps = append(ps, parseIfInet6(b)...)
	}
	return canonNets(ps)
}

func parseFibTrie(b []byte) []netip.Prefix {
	var ps []netip.Prefix
	var last netip.Addr
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		switch {
		case len(f) >= 2 && f[0] == "|--":
			last, _ = netip.ParseAddr(f[1])
		case len(f) >= 3 && strings.HasPrefix(f[0], "/") && last.IsValid():
			bits, err := strconv.Atoi(f[0][1:])
			if err != nil || bits < 0 || bits > 32 {
				continue
			}
			switch {
			case f[1] == "host" && f[2] == "LOCAL":
				ps = addNet(ps, last, 32)
			case f[1] == "link" && f[2] == "UNICAST":
				if p := netip.PrefixFrom(last, bits); bits >= minPrefixV4 && !last.IsLoopback() {
					ps = append(ps, p.Masked())
				}
			}
		}
	}
	return ps
}

func parseIfInet6(b []byte) []netip.Prefix {
	var ps []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || len(f[0]) != 32 {
			continue
		}
		var raw [16]byte
		ok := true
		for i := range 16 {
			v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			raw[i] = byte(v)
		}
		bits, err := strconv.ParseUint(f[2], 16, 8)
		if !ok || err != nil || bits > 128 {
			continue
		}
		ps = addNet(ps, netip.AddrFrom16(raw), int(bits))
	}
	return ps
}

// dockerdNets is the rootlesskit namespace's nets for the daemon whose
// socket is sock: its pid file (dockerd-rootless writes docker.pid beside
// docker.sock in $XDG_RUNTIME_DIR), checked to name a dockerd of this
// uid, its /proc/<pid>/net read. nil when any step fails: the box then
// refuses the host's and the static ranges only (rootlesskit's own
// addresses are private by default: 10.0.2.0/24, docker0's 172.17/16).
func dockerdNets(sock string) hostNets {
	if sock == "" {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(sock), "docker.pid"))
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return nil
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	if comm, err := os.ReadFile(filepath.Join(proc, "comm")); err != nil || strings.TrimSpace(string(comm)) != "dockerd" {
		return nil
	}
	if fi, err := os.Stat(proc); err != nil || !ownedByMe(fi) {
		return nil
	}
	return procNetNets(filepath.Join(proc, "net"))
}

// ownedByMe reports whether fi's owner is this process's uid.
func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
