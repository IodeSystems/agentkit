package isolation

// The host's pathname unix sockets, covered in every bwrap box.
//
// A network namespace does not cover a pathname unix socket: connect() to
// one is a file-system lookup, and a read-only bind of / leaves connect()
// working (it needs write permission on the socket inode, not on its file
// system). Measured (security review, 2026-12-13): a NetNone box reached
// a root daemon's 0666 varlink socket at /var/snap/hwctl/common/, and so
// any host daemon with a socket outside the hidden directories (/run,
// /tmp, $HOME, ...). Landlock (ABI 6, kernel 6.12) scopes ABSTRACT sockets
// only; nothing in it refuses a pathname connect, and this kernel's
// headers (7.0) have no such access right either.
//
// So at a box's start the bound pathname sockets of the host's network
// namespace are read from /proc/net/unix, and every one that is still a
// socket outside the hidden directories, $HOME and Spec.Hide is covered
// with /dev/null (--ro-bind /dev/null <path>): a connect() there finds a
// character device and is refused. It is placed before the caller's
// Mounts, Overlays and Tree: a socket inside a directory the caller names
// is the caller's to give (a resource's socket dir, a dev server's).
//
// The limits (documented, not fixed; network.go NetNone says them):
//   - read at START: a socket bound after the box started is reachable;
//   - /proc/net/unix lists the sockets of THIS network namespace: one
//     bound by a process in another (a container's, into a shared
//     directory) is not listed;
//   - a socket bound by a RELATIVE path is listed by that path and cannot
//     be placed: it is skipped;
//   - a socket removed between the read and bwrap's start fails the box's
//     start (bwrap cannot make the mount point on a read-only /): a
//     bootstrap failure, never a box without the cover.

import (
	"bufio"
	"os"
	"slices"
	"strings"
)

// procNetUnix is where the host's bound unix sockets are listed; a test
// points it elsewhere.
var procNetUnix = "/proc/net/unix"

// readHostSockets is every absolute pathname socket /proc/net/unix lists
// that is a socket now, sorted, once each.
func readHostSockets() []string {
	f, err := os.Open(procNetUnix)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	br := bufio.NewReaderSize(f, 64<<10)
	first := true
	for {
		line, err := br.ReadString('\n')
		if p, ok := unixSocketPath(line); ok && !first {
			out = append(out, real(p)) // bound through /var/run is in /run
		}
		first = false
		if err != nil {
			break
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return slices.DeleteFunc(out, func(p string) bool {
		fi, err := os.Lstat(p)
		return err != nil || fi.Mode()&os.ModeSocket == 0
	})
}

// unixSocketPath is the Path column of one /proc/net/unix line (the
// eighth, the rest of the line: a path may hold spaces), when it is an
// absolute path (not abstract, "@...", and not relative).
func unixSocketPath(line string) (string, bool) {
	line = strings.TrimRight(line, "\n")
	rest := line
	for range 7 {
		rest = strings.TrimLeft(rest, " ")
		i := strings.IndexByte(rest, ' ')
		if i < 0 {
			return "", false
		}
		rest = rest[i:]
	}
	p := strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	return p, true
}

// socketCovers is the argv that covers each of socks not under one of
// skip (directories the box already sees empty): --ro-bind /dev/null.
func socketCovers(socks, skip []string) []string {
	var a []string
	for _, s := range socks {
		hidden := false
		for _, d := range skip {
			if d != "" && (s == d || within(s, d)) {
				hidden = true
				break
			}
		}
		if !hidden {
			a = append(a, "--ro-bind", "/dev/null", s)
		}
	}
	return a
}
