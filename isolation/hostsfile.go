package isolation

// A box resolves its own hostname, to loopback only.
//
// A bwrap box is named the host's hostname, set by bwrap's --hostname
// (bwrapArgv), and a docker box has the name its driver gave it
// (--hostname, the holder's when there is one). The bwrap name is SET, not
// inherited: --unshare-uts copies its parent's name, and under pasta
// (NetEgress, or any box with domain rules) that parent is pasta's own
// namespace, which pasta names "pasta-<host>". Inherited, the box was
// "pasta-<host>" while this file named "<host>", so the box's own name
// went to DNS after all. One value (hostFacts.hostname) feeds both the
// --hostname and this file. lima's guest runs the bwrap driver, so the
// same holds there, with the guest's hostname. Tools look their own name
// up and treat a failure as fatal (Java's InetAddress.getLocalHost, MPI,
// `hostname -f`): measured (corrallm, a boxed GPU build) as a
// net.dns-deny of the host's name from a domain-allowlist box, and in a
// NetNone box the name has no resolver at all. So every box gets an
// /etc/hosts that names its own hostname as 127.0.0.1 and ::1:
//
//   - bwrap (every network mode, and lima's guest, which runs bwrap): a
//     copy of the host's /etc/hosts with the box's hostname (and its first
//     label) taken off every line, then "127.0.0.1 <names>" and
//     "::1 <names>", bound read-only over /etc/hosts. Taken out because a
//     host's file may name itself by its LAN address (192.168.1.7 myhost):
//     the box must never learn the host's addresses through its own name
//     (H1's class; the chain refuses them anyway). glibc's "files" source
//     answers it before any DNS query, so the box's resolver never sees it
//     and draws no denial.
//   - docker: --add-host <name>:127.0.0.1 and <name>:::1 on the container
//     that owns the network namespace (the holder when there is one: a
//     container on another's network takes no --add-host). On the bridge,
//     docker's own line naming the box by ITS OWN bridge address stays
//     beside them: the box's address, never the host's.
//
// It names the box itself, not a destination: it opens no egress, and an
// allowlist's rules decide every other name as before. A tool that skips
// /etc/hosts and asks DNS directly (dig) gets the rules' answer.

import (
	"bufio"
	"bytes"
	"os"
	"slices"
	"strings"
)

// selfNames is hostname and its first label, once each.
func selfNames(hostname string) []string {
	if hostname == "" {
		return nil
	}
	out := []string{hostname}
	if i := strings.IndexByte(hostname, '.'); i > 0 {
		out = append(out, hostname[:i])
	}
	return out
}

// boxHosts is the box's /etc/hosts: host (the host's file's content) with
// names taken off every line (a line left with no name goes), then names
// on loopback.
func boxHosts(host []byte, names []string) []byte {
	var b bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(host))
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(fields) < 2 {
			b.WriteString(line + "\n") // a comment, a blank line
			continue
		}
		kept := slices.DeleteFunc(slices.Clone(fields[1:]), func(f string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, f) })
		})
		switch {
		case len(kept) == len(fields)-1:
			b.WriteString(line + "\n")
		case len(kept) > 0:
			// The line's other names stay on its address (127.0.0.1
			// localhost myhost keeps localhost).
			b.WriteString(fields[0] + "\t" + strings.Join(kept, " ") + "\n")
		}
	}
	if len(names) > 0 {
		b.WriteString("# the box's own name: loopback only (isolation)\n")
		b.WriteString("127.0.0.1\t" + strings.Join(names, " ") + "\n")
		b.WriteString("::1\t" + strings.Join(names, " ") + "\n")
	}
	return b.Bytes()
}

// writeBoxHosts writes the box's hosts file at path from the host's
// /etc/hosts (empty when it has none) for hostname.
func writeBoxHosts(path, hostname string, broker bool) error {
	host, _ := os.ReadFile("/etc/hosts")
	b := boxHosts(host, selfNames(hostname))
	if broker {
		// The egress broker listens on the box's own 127.0.0.1 (broker.go).
		b = append(b, "127.0.0.1\t"+BrokerHostname+"\n"...)
	}
	return os.WriteFile(path, b, 0o600)
}

// dockerSelfHosts is the --add-host flags naming a docker box's hostname
// on loopback.
func dockerSelfHosts(name string) []string {
	return []string{"--add-host", name + ":127.0.0.1", "--add-host", name + ":::1"}
}
