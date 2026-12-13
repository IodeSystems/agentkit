package isolation

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// macAddrs is a Mac on a network with a global v6 /64, a public v4 and a
// LAN v4 (what H7 measured a box reaching: the review's Mac had a
// listener on [::]).
func macAddrs() []net.Addr {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			panic(err)
		}
		n.IP = ip
		return n
	}
	return []net.Addr{
		cidr("127.0.0.1/8"), cidr("::1/128"), cidr("fe80::1/64"),
		cidr("2001:db8:1:2::5/64"),       // the Mac's global v6, on the LAN's prefix
		cidr("2001:db8:1:2:aaaa::77/64"), // a temporary (privacy) address
		cidr("203.0.113.7/24"),           // a public or corporate v4
		cidr("192.168.0.144/24"),         // a LAN v4: the static ranges hold it already
	}
}

// The Mac's own addresses are not the guest's: the guest's bwrap reads
// only the VM's interfaces, and a box's connection leaves through the
// Mac's sockets, so a box reached a service the Mac binds on [::] at its
// global v6, its public v4, and the LAN's global v6 peers (H7). The host
// reads them and sends them with the box's request.
func TestALimaBoxsRequestCarriesTheMacsOwnAddresses(t *testing.T) {
	d := newLimaDriver(LimaConfig{Instance: "x", AgentPath: "/a"})
	d.macNets = func() hostNets { return netsOfAddrs(macAddrs()) }
	req := d.limaRequest(Spec{Kind: KindLima, Network: NetEgress}, limaFacts{})
	for _, want := range []string{"2001:db8:1:2::/64", "203.0.113.0/24"} {
		if !slices.Contains(req.HostRejects, want) {
			t.Errorf("the request lacks the Mac's %s: %v", want, req.HostRejects)
		}
	}
	for _, p := range req.HostRejects {
		if strings.HasPrefix(p, "127.") || p == "::1/128" || strings.HasPrefix(p, "192.168.") || strings.HasPrefix(p, "fe80:") {
			t.Errorf("%s is the box's own loopback or a static range: %v", p, req.HostRejects)
		}
	}
	// On the wire and back, in the guest: the box's Spec refuses them.
	b, _ := json.Marshal(req)
	var got limaRunRequest
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	spec, err := guestRunSpec(got, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2001:db8:1:2::/64", "203.0.113.0/24"} {
		if !slices.Contains(spec.extraNets, netip.MustParsePrefix(want)) {
			t.Errorf("the guest's spec lacks %s: %v", want, spec.extraNets)
		}
	}
}

// The rejects reach the guest only from the host's request: a Spec's JSON
// cannot carry them (an engine cannot narrow them), a reject that does not
// parse fails the start rather than run a box without it.
func TestTheGuestRefusesABadHostRejectAndIgnoresOneInTheSpec(t *testing.T) {
	var req limaRunRequest
	if err := json.Unmarshal([]byte(`{"spec":{"kind":"bwrap","extraNets":["0.0.0.0/0"],"extra_nets":["0.0.0.0/0"]}}`), &req); err != nil {
		t.Fatal(err)
	}
	spec, err := guestRunSpec(req, nil)
	if err != nil || len(spec.extraNets) != 0 {
		t.Errorf("a Spec's JSON set rejects: %v %v", spec.extraNets, err)
	}
	req.HostRejects = []string{"203.0.113.0/24", "not-a-prefix"}
	if _, err := guestRunSpec(req, nil); err == nil || !strings.Contains(err.Error(), "not-a-prefix") {
		t.Errorf("a bad host reject: %v", err)
	}
}

// The guest box's table refuses the Mac's addresses beside the guest's
// own: the request's rejects are rules of the table the box loads.
func TestAGuestBoxsTableRefusesTheMacsAddresses(t *testing.T) {
	needBwrap(t, NetEgress)
	if findNft() == "" {
		t.Skip("no nft")
	}
	mac := netsOfAddrs(macAddrs())
	b, err := bwrapDriver{}.prepare(Spec{Kind: KindBwrap, Network: NetEgress, extraNets: mac}, ExecSpec{Argv: []string{"true"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.release(false)
	table, err := os.ReadFile(filepath.Join(b.scratch, "egress.nft"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range mac {
		if !strings.Contains(string(table), " daddr "+p.String()+" reject") {
			t.Errorf("the box's table lacks the Mac's %s:\n%s", p, table)
		}
	}
}

// A share the guest mounted that limactl does not report (cloud-init's
// seed, a provision script's mount) is hidden in the box like the ones it
// does; the kernel's trees and / are not shares.
func TestTheGuestHidesEveryShareInItsMountinfo(t *testing.T) {
	// A lima 2.2.1 vz guest's (abridged), plus a provisioned 9p share
	// with a space in its path.
	mi := []byte(`24 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
25 24 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw
30 24 0:25 / /proc rw,nosuid,nodev,noexec shared:12 - proc proc rw
70 24 254:13 / /boot rw,relatime shared:30 - ext4 /dev/vda13 rw
71 70 254:15 / /boot/efi rw,relatime shared:31 - vfat /dev/vda15 rw
90 24 0:40 / /Users/aw4/agentkit-test/mcplima rw,relatime shared:40 - virtiofs lima-355908f5f3ec2574 rw
91 90 0:41 / /Users/aw4/agentkit-test/mcplima/mnt rw,relatime shared:41 - virtiofs lima-3367a85a7c7c0183 rw
92 24 11:0 / /mnt/lima-cidata ro,relatime shared:42 - iso9660 /dev/vdb ro
93 24 0:50 / /data/owner\040share rw,relatime shared:43 - 9p data rw
94 24 0:51 / / rw - virtiofs root rw
`)
	got := guestShareMounts(mi)
	want := []string{"/Users/aw4/agentkit-test/mcplima", "/Users/aw4/agentkit-test/mcplima/mnt", "/mnt/lima-cidata", "/data/owner share"}
	if !slices.Equal(got, want) {
		t.Errorf("shares:\n got %q\nwant %q", got, want)
	}
	// /mnt is hidden whole in every box: a hide of the seed under it
	// would only make an empty directory naming it.
	spec, err := guestRunSpec(limaRunRequest{Spec: Spec{Kind: KindBwrap, Hide: []string{"/Users/aw4/agentkit-test/mcplima"}}}, mi)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(spec.Hide, []string{"/Users/aw4/agentkit-test/mcplima", "/Users/aw4/agentkit-test/mcplima/mnt", "/data/owner share"}) {
		t.Errorf("hidden: %q", spec.Hide)
	}
}
