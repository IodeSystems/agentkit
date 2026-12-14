package isolation

// Lookup: is a path or URL found in a message available in THIS scope?
// dun-acp scans an agent's messages for file paths and URLs and makes the
// ones that resolve clickable; the gateway then proxies them (Get, Dial).
// With isolation the path or URL lives in the session's box, whose
// filesystem and loopback need not be the host's (Lima, docker, a remote
// host), so the question goes to the box, in the box's own namespace.
//
// It is cheap by design: a stat per path (after the fs policy), the
// listener table for URLs, no content read and no connection opened unless
// asked (HTTPProbe), or unless the listener table cannot be read here
// (macOS): then a connect, closed at once, answers instead (Found.Probed).
// It is batched: one call, one round trip, for a whole message. The library
// does not parse prose: the caller extracts candidates; Lookup normalizes
// the forms a message spells them in.
//
// A denied path says "denied" whether or not it exists: the policy is asked
// BEFORE anything is stat'ed, and a denied answer carries nothing the
// resolution learned (no path, no size), so Lookup never leaks existence
// outside what the scope may see.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FoundKind is what a Lookup ref turned out to be; "" is not available.
type FoundKind string

const (
	FoundFile FoundKind = "file"
	FoundDir  FoundKind = "dir"
	FoundHTTP FoundKind = "http"
	FoundTCP  FoundKind = "tcp"
)

// MaxLookupRefs bounds one Lookup batch (one message's candidates).
const MaxLookupRefs = 256

// LookupOptions configures a Lookup.
type LookupOptions struct {
	// Dir resolves relative paths; empty is the scope's working directory.
	Dir string `json:"dir,omitempty"`
	// HTTPProbe sends a HEAD to each http ref found listening, through the
	// scope's Dial (gated as net.dial), bounded per ref and per batch.
	HTTPProbe bool `json:"http_probe,omitempty"`
	// Within, when set, are absolute roots in the box's namespace: a path
	// ref outside every one is answered Kind "" Reason "denied", decided
	// from the path alone (after ~, Dir, file:// and cleaning), before the
	// fs policy and before anything is stat'ed. A path inside a root has
	// its symlinks followed one component at a time, and each link's
	// target is checked against the roots (also as resolved: macOS /tmp is
	// /private/tmp) BEFORE anything at the target is looked at, so a link
	// out of the tree is denied whether or not its target exists. A root
	// is matched as spelled AND as resolved (/tmp/x covers /private/tmp/x
	// on macOS); a path is resolved only once it is inside a root, so a
	// path spelled through a link outside every root (/tmp/y against the
	// root /private/tmp) is denied: pass both spellings (BoxInfo.Tree and
	// TreeResolved) to cover both. Empty: the box's whole view.
	Within []string `json:"within,omitempty"`
}

// Found is one ref's answer, in the scope's own namespace.
type Found struct {
	Ref  string    `json:"ref"`
	Kind FoundKind `json:"kind"`
	// Path is the resolved absolute path (files and dirs); Line the
	// ":line" the ref carried, kept apart (0: none).
	Path    string      `json:"path,omitempty"`
	Line    int         `json:"line,omitempty"`
	Size    int64       `json:"size,omitempty"`
	Mode    fs.FileMode `json:"mode,omitempty"`
	ModTime time.Time   `json:"mod_time,omitzero"`
	// Addr is the listening address (http, tcp), Proto its protocol.
	Addr  string `json:"addr,omitempty"`
	Proto string `json:"proto,omitempty"`
	// Probed: the answer came from a connect (or a HEAD), not the
	// listener table.
	Probed bool `json:"probed,omitempty"`
	// Reason says why Kind is "": "denied", "not found", "not listening",
	// "not a local address", "no http response", "unparsed".
	Reason string `json:"reason,omitempty"`
}

// Bounds of the network probes: per ref, and for the whole batch.
var (
	lookupHEADTimeout    = 2 * time.Second
	lookupConnectTimeout = 500 * time.Millisecond
	lookupBatchTimeout   = 5 * time.Second
)

// lookupRef is a ref parsed: a path (with its line) or a local address.
type lookupRef struct {
	path string
	line int
	// net refs
	network bool
	http    bool
	host    string // as spelled
	port    int
	reqPath string // the URL's path, for a HEAD
	reason  string // parse failure
}

// parseLookupRef normalizes the forms a message spells a ref in. dir and
// home resolve relative paths and "~".
func parseLookupRef(ref, dir, home string) lookupRef {
	return parseLookupRefAs(ref, dir, home, "")
}

// parseLookupRefAs is parseLookupRef for a scope whose hostname is
// hostname ("" = this process's): a bare name:N is an address when the
// name is the SCOPE's, which a server of a box with a name of its own
// (docker) must not read off its own machine.
func parseLookupRefAs(ref, dir, home, hostname string) lookupRef {
	s := strings.TrimSpace(ref)
	switch {
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return lookupRef{reason: "unparsed"}
		}
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil {
				return lookupRef{reason: "unparsed"}
			}
		}
		rp := u.EscapedPath()
		if rp == "" {
			rp = "/"
		}
		if u.RawQuery != "" {
			rp += "?" + u.RawQuery
		}
		return lookupRef{network: true, http: true, host: u.Hostname(), port: port, reqPath: rp}
	case strings.HasPrefix(s, "file://"):
		u, err := url.Parse(s)
		if err != nil {
			return lookupRef{reason: "unparsed"}
		}
		s = u.Path
	}
	// A bare host:port is an address only when the host is one: an IP, or
	// a name for this scope's loopback (localhost, the hostname). Any other
	// name:N ("main.go:3") is a path with its line, relative to dir (dun):
	// a message names files far more often than remote hosts, and a remote
	// host would be "not a local address" anyway. Found.Kind says which way
	// it was read (file or dir; tcp or http).
	if h, p, err := net.SplitHostPort(s); err == nil && !strings.ContainsRune(h, '/') && h != "" &&
		(net.ParseIP(h) != nil || localHostAs(h, hostname)) {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			return lookupRef{network: true, host: h, port: n}
		}
	}
	if s == "" {
		return lookupRef{reason: "unparsed"}
	}
	// path[:line[:col]]: the numbers after the last colons, when they are
	// numbers. The column is dropped.
	line := 0
	if i := strings.LastIndexByte(s, ':'); i > 0 {
		if n, err := strconv.Atoi(s[i+1:]); err == nil {
			s, line = s[:i], n
			if j := strings.LastIndexByte(s, ':'); j > 0 {
				if m, err := strconv.Atoi(s[j+1:]); err == nil {
					s, line = s[:j], m
				}
			}
		}
	}
	switch {
	case s == "~" || strings.HasPrefix(s, "~/"):
		if home == "" {
			return lookupRef{reason: "unparsed"}
		}
		s = filepath.Join(home, strings.TrimPrefix(s, "~"))
	case !filepath.IsAbs(s):
		if dir == "" {
			return lookupRef{reason: "unparsed"}
		}
		s = filepath.Join(dir, s)
	}
	return lookupRef{path: filepath.Clean(s), line: line}
}

// localHost reports whether host names this scope's loopback.
func localHost(host string) bool { return localHostAs(host, "") }

// localHostAs is localHost for a scope named hostname; "" is this
// process's own name (os.Hostname), right for a scope in this process's
// UTS namespace and for a box that shares the host's name (bwrap).
func localHostAs(host, hostname string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0", "::":
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	return hostname != "" && strings.EqualFold(host, hostname)
}

// listenersOf is what LocalScope.Listeners reads; a test replaces it to
// stand in for a host with no listener table (macOS).
var listenersOf = localListeners

// Lookup resolves refs in this scope's view (lookup.go).
func (s *LocalScope) Lookup(ctx context.Context, refs []string, opts LookupOptions) ([]Found, error) {
	if len(refs) > MaxLookupRefs {
		return nil, fmt.Errorf("isolation: lookup: %d refs, at most %d", len(refs), MaxLookupRefs)
	}
	dir := opts.Dir
	if dir == "" {
		dir = s.exec.dir
	}
	home := ""
	for _, kv := range s.exec.env {
		if v, ok := strings.CutPrefix(kv, "HOME="); ok {
			home = v
		}
	}
	if home == "" {
		home = os.Getenv("HOME")
	}
	out := make([]Found, len(refs))
	var nets []int
	parsed := make([]lookupRef, len(refs))
	for i, r := range refs {
		out[i].Ref = r
		p := parseLookupRef(r, dir, home)
		parsed[i] = p
		switch {
		case p.reason != "":
			out[i].Reason = p.reason
		case p.network:
			if !localHost(p.host) {
				out[i].Reason = "not a local address"
				continue
			}
			nets = append(nets, i)
		default:
			s.lookupPath(&out[i], p, opts.Within)
		}
	}
	if len(nets) == 0 {
		return out, nil
	}
	bctx, cancel := context.WithTimeout(ctx, lookupBatchTimeout)
	defer cancel()
	ls, lerr := listenersOf(bctx, s.ownerOf)
	if lerr != nil && !errors.Is(lerr, ErrNotImplemented) {
		return nil, lerr
	}
	var wg sync.WaitGroup
	for _, i := range nets {
		p := parsed[i]
		f := &out[i]
		f.Kind = FoundTCP
		if p.http {
			f.Kind = FoundHTTP
		}
		if lerr == nil {
			l, ok := listening(ls, p.port, candidates(p.host))
			if !ok {
				f.Kind, f.Reason = "", "not listening"
				continue
			}
			f.Addr, f.Proto = l.Addr, l.Proto // host:port already
			if !(p.http && opts.HTTPProbe) {
				continue
			}
		}
		// No listener table here (lerr), or a HEAD was asked: through Dial.
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probe(bctx, f, p, p.http && opts.HTTPProbe)
		}()
	}
	wg.Wait()
	return out, nil
}

// lookupPath answers a path ref. The policy is asked about the path as
// named BEFORE anything is stat'ed, then about the resolved path (check: a
// symlink inside the tree must not carry the lookup out of it), then stat.
func (s *LocalScope) lookupPath(f *Found, p lookupRef, within []string) {
	if len(within) > 0 {
		roots := make([]string, 0, 2*len(within))
		for _, r := range within {
			if filepath.IsAbs(r) {
				roots = append(roots, filepath.Clean(r))
			}
		}
		// Each root as resolved too, before the path is looked at: this
		// touches the roots, never the path.
		for _, r := range slices.Clone(roots) {
			if rr, err := filepath.EvalSymlinks(r); err == nil && rr != r {
				roots = append(roots, rr)
			}
		}
		if !underAny(p.path, roots) {
			f.Reason = "denied" // from the path alone: nothing of it touched
			return
		}
		if !resolvesWithin(p.path, roots) {
			f.Reason = "denied"
			return
		}
	}
	if s.allow != nil {
		if err := s.allow(p.path, false); err != nil {
			f.Reason = "denied"
			return
		}
	}
	path, err := s.check(p.path, false, true)
	if err != nil {
		// Denied, or the resolution failed: the same answer either way,
		// carrying nothing the resolution learned.
		f.Reason = "denied"
		return
	}
	fi, err := lookupStat(path)
	if err != nil {
		f.Reason = "not found"
		return
	}
	f.Path, f.Line, f.Size, f.Mode, f.ModTime = path, p.line, fi.Size(), fi.Mode(), fi.ModTime()
	f.Kind = FoundFile
	if fi.IsDir() {
		f.Kind, f.Size = FoundDir, 0
	}
}

// The fs calls a path lookup makes, as variables so a test can count them
// (a path outside Within must cost none).
var (
	lookupStat     = os.Stat
	lookupLstat    = os.Lstat
	lookupReadlink = os.Readlink
)

// underAny reports whether p is, or is lexically under, one of roots.
func underAny(p string, roots []string) bool {
	for _, r := range roots {
		rel, err := filepath.Rel(r, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// resolvesWithin follows p's symlinks one component at a time and reports
// whether every step stays under roots. A link's target, joined with what
// is left of p, is checked BEFORE it is looked at: a link out of the roots
// is refused without learning whether its target exists. A component that
// does not exist ends the walk: the rest is taken as spelled.
func resolvesWithin(p string, roots []string) bool {
	rest := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	for hops := 0; len(rest) > 0; {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		fi, err := lookupLstat(next)
		if err != nil {
			return underAny(filepath.Join(append([]string{next}, rest...)...), roots)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return false
		}
		tgt, err := lookupReadlink(next)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(tgt) {
			tgt = filepath.Join(cur, tgt)
		}
		full := filepath.Clean(filepath.Join(append([]string{tgt}, rest...)...))
		if !underAny(full, roots) {
			return false
		}
		cur, rest = "/", strings.Split(strings.TrimPrefix(full, "/"), "/")
	}
	return underAny(cur, roots)
}

// listening is the TCP listener on port reachable on loopback.
// candidates are the loopback addresses a ref's host means, in the order
// tried. localhost and this host's name mean BOTH families: Node 17+
// resolves localhost to ::1 first, so a dev server (Vite on a Mac) often
// listens on ::1 only. A literal address means itself: [::1] only v6,
// 127.0.0.1 only v4.
func candidates(host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		switch {
		case ip.Equal(net.IPv4zero):
			return []net.IP{net.IPv4(127, 0, 0, 1)}
		case ip.Equal(net.IPv6unspecified):
			return []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		}
		return []net.IP{ip}
	}
	return []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
}

// listening is the TCP listener on port that accepts a connection to one
// of want: the same address, or the unspecified address of its family ("::"
// also takes v4 on a dual-stack socket). The first candidate that matches
// wins.
func listening(ls []Listener, port int, want []net.IP) (Listener, bool) {
	for _, w := range want {
		for _, l := range ls {
			if l.Port != port || l.Proto != "tcp" {
				continue
			}
			h, _, err := net.SplitHostPort(l.Addr)
			if err != nil {
				h = l.Addr
			}
			ip := net.ParseIP(h)
			switch {
			case ip == nil:
			case ip.Equal(w):
				return l, true
			case ip.Equal(net.IPv4zero) && w.To4() != nil:
				return l, true
			case ip.Equal(net.IPv6unspecified):
				return l, true
			}
		}
	}
	return Listener{}, false
}

// probe answers a net ref by connecting through the scope's Dial: a
// connect closed at once, or, with head, a HEAD whose status line is read.
func (s *LocalScope) probe(ctx context.Context, f *Found, p lookupRef, head bool) {
	d := lookupConnectTimeout
	if head {
		d = lookupHEADTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	f.Probed = true
	var c Conn
	var addr string
	if f.Addr != "" {
		// Listed: the HEAD goes to the address that was listed, unless it
		// is an unspecified one (then the candidates).
		if h, _, err := net.SplitHostPort(f.Addr); err == nil && !net.ParseIP(h).IsUnspecified() {
			addr = f.Addr
			c, _ = s.Dial(pctx, "tcp", addr)
		}
	}
	for _, ip := range candidates(p.host) {
		if c != nil {
			break
		}
		addr = net.JoinHostPort(ip.String(), strconv.Itoa(p.port))
		c, _ = s.Dial(pctx, "tcp", addr)
	}
	if c == nil {
		f.Kind, f.Reason, f.Addr, f.Proto = "", "not listening", "", ""
		return
	}
	defer c.Close()
	f.Addr, f.Proto = addr, "tcp" // the address that answered
	if !head {
		return
	}
	// The conn may not take deadlines (a stream over a link): close it when
	// the probe's time is up, which ends the read.
	stop := context.AfterFunc(pctx, func() { _ = c.Close() })
	defer stop()
	fmt.Fprintf(c, "HEAD %s HTTP/1.0\r\nHost: %s\r\n\r\n", p.reqPath, net.JoinHostPort(p.host, strconv.Itoa(p.port)))
	// One status line, bounded: the server answering is the scope's, and a
	// line with no newline would otherwise be read for as long as it ran.
	line, err := bufio.NewReader(io.LimitReader(c, 1024)).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/") {
		f.Kind, f.Reason = "", "no http response"
	}
}

// lookup serves scope.lookup (gated once as such already). Each network
// ref may end in a connect inside the scope (HTTPProbe, or no listener
// table there), and that connect is a net.dial: gated HERE, per distinct
// address, before the batch goes on, because the scope behind this server
// may be a box agent's, whose own dials this server never sees. A denied
// address is answered "denied" and never reaches the scope. It is gated
// whether or not a connect then happens (the serving side cannot know).
// Every candidate address of a ref (localhost: 127.0.0.1 AND ::1) is
// gated, and one denied denies the ref: the scope would try them all.
func (s *server) lookup(ctx context.Context, p *Peer, in lookupParams) ([]Found, error) {
	out := make([]Found, len(in.Refs))
	verdict := map[string]error{}
	var pass []string
	var at []int
	for i, r := range in.Refs {
		// The box's own name, not this process's: a docker box answers to
		// its container's hostname (ServeConfig.Hostname).
		lr := parseLookupRefAs(r, "/", "/", s.cfg.Hostname)
		if lr.network && localHostAs(lr.host, s.cfg.Hostname) {
			denied := false
			for _, ip := range candidates(lr.host) {
				addr := "tcp:" + net.JoinHostPort(ip.String(), strconv.Itoa(lr.port))
				err, seen := verdict[addr]
				if !seen {
					err = s.gate(ctx, p, "net.dial", addr, nil)
					verdict[addr] = err
				}
				denied = denied || err != nil
			}
			if denied {
				out[i] = Found{Ref: r, Reason: "denied"}
				continue
			}
		}
		pass = append(pass, r)
		at = append(at, i)
	}
	if len(pass) == 0 {
		return out, nil
	}
	got, err := s.cfg.Scope.Lookup(ctx, pass, in.Opts)
	if err != nil {
		return nil, err
	}
	if len(got) != len(pass) {
		return nil, fmt.Errorf("isolation: lookup: %d answers for %d refs", len(got), len(pass))
	}
	for j, i := range at {
		out[i] = got[j]
	}
	return out, nil
}
