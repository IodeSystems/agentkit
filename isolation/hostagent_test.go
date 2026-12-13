package isolation

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

// sockDir is a short directory for sockets: a unix socket path is at most
// 103 bytes on macOS, and its TMPDIR alone is about 50.
func sockDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "ak-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// startAgent runs ha.Serve on path until the test ends.
func startAgent(t *testing.T, ha *HostAgent, path string) chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ha.Serve(ctx, path) }()
	waitServing(t, path, done)
	t.Cleanup(func() { cancel(); ha.Close() })
	return done
}

func newAgent(t *testing.T, cfg HostAgentConfig) *HostAgent {
	t.Helper()
	cfg.Host.AgentPath = agentPath(t)
	ha, err := NewHostAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ha
}

// dun: a second agent removed the first's live socket and silently took
// over. A live socket is refused, untouched; a stale one is replaced;
// anything that is not a socket is an error.
func TestServeRefusesALiveSocketAndReplacesAStaleOne(t *testing.T) {
	path := filepath.Join(sockDir(t), "run", "host.sock")
	first := newAgent(t, HostAgentConfig{})
	startAgent(t, first, path)

	second := newAgent(t, HostAgentConfig{})
	defer second.Close()
	// Bounded: an agent that wrongly takes the socket over serves until its
	// ctx ends, and returns nil then.
	bctx, bcancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer bcancel()
	if err := second.Serve(bctx, path); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second agent on a live socket: %v, want ErrBusy", err)
	}
	if c, err := net.Dial("unix", path); err != nil {
		t.Fatalf("the first agent's socket was taken away: %v", err)
	} else {
		c.Close()
	}

	// A stale socket: bound, then the listener gone without unlinking.
	stale := filepath.Join(filepath.Dir(path), "stale.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	third := newAgent(t, HostAgentConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- third.Serve(ctx, stale) }()
	t.Cleanup(func() { cancel(); third.Close() })
	// The stale file is already there, so wait for it to ANSWER.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		c, err := net.Dial("unix", stale)
		if err == nil {
			c.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("a stale socket was not replaced: %v", err)
		case <-t.Context().Done():
			t.Fatal("a stale socket was not replaced")
		case <-tick.C:
		}
	}

	file := filepath.Join(filepath.Dir(path), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fourth := newAgent(t, HostAgentConfig{})
	defer fourth.Close()
	if err := fourth.Serve(t.Context(), file); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("a regular file at the path: %v, want a not-a-socket error", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("the file was removed: %v", err)
	}
}

// Another uid that can write the socket's directory can swap the socket:
// Serve makes the directory 0700 itself, and refuses a group- or
// world-writable one.
func TestTheSocketDirIsMade0700(t *testing.T) {
	dir := filepath.Join(sockDir(t), "made", "run")
	ha := newAgent(t, HostAgentConfig{})
	startAgent(t, ha, filepath.Join(dir, "host.sock"))
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Errorf("the socket's dir is %v, want 0700", fi.Mode().Perm())
	}
	if fi, err := os.Stat(filepath.Join(dir, "host.sock")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket is %v %v, want 0600", fi.Mode().Perm(), err)
	}

	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	other := newAgent(t, HostAgentConfig{})
	defer other.Close()
	if err := other.Serve(t.Context(), filepath.Join(open, "host.sock")); !errors.Is(err, ErrDenied) {
		t.Errorf("a world-writable socket dir: %v, want ErrDenied", err)
	}
}

// dun: a signal must end the boxes, not leave them to their orphan timers
// (Orphan -1 here: they would live forever).
func TestCloseReleasesEveryBox(t *testing.T) {
	needBwrap(t, NetEgress)
	evs := newHostEvents()
	ha := newAgent(t, HostAgentConfig{Host: LocalHostConfig{OnEvent: evs.add}})
	done := startAgent(t, ha, filepath.Join(sockDir(t), "run", "host.sock"))
	spec := boxSpec
	spec.Orphan = -1
	b, _, err := ha.Host().Acquire(WithIdentity(t.Context(), Identity{ID: "carl", Owner: true}), spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := ha.Close(); err != nil {
		t.Fatal(err)
	}
	evs.waitFor(t, "box.release", b.ID())
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve ended with %v after Close", err)
		}
	case <-t.Context().Done():
		t.Fatal("Serve did not end on Close")
	}
	if ls, _ := ha.Host().List(t.Context(), ListOptions{}); len(ls) != 0 {
		t.Errorf("boxes outlived Close: %+v", ls)
	}
}

// dun string-matched "unix:" to tell links apart: Kind is typed, per
// transport.
func TestEachTransportSetsItsKind(t *testing.T) {
	a, b, err := unixPair(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()
	if id, err := UnixPeerIdentity(a); err != nil || id.Kind != UnixPeer {
		t.Errorf("UnixPeerIdentity: %+v %v", id, err)
	}
	kp, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if id := SecureIdentity(securelink.Accepted{Static: kp.Public}, nil); id.Kind != SecureKey {
		t.Errorf("SecureIdentity: %+v", id)
	}

	var log accessLog
	h, _ := newTestHost(t, LocalHostConfig{Authorizer: log.authorize})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{As: "s1"})
	if b, err := rh.Root(t.Context()); err == nil {
		b.Close() // the log allows it: the Access is what is checked
	}
	acc, ok := log.find(OpRootExec)
	if !ok {
		t.Fatal("the authorizer was not asked")
	}
	if acc.Who.Kind != SessionOf || acc.Who.ID != "session:s1" || acc.Link.Kind != UnixPeer {
		t.Errorf("a session on the owner's link: Who %+v Link %+v", acc.Who, acc.Link)
	}
}

// An in-process call has no transport: its Link is the zero Identity, not
// a copy of Who (dun matched a copy as if it were a link).
func TestAnInProcessCallHasAZeroLink(t *testing.T) {
	var log accessLog
	log.deny = func(Access) bool { return true }
	h, err := NewLocalHost(LocalHostConfig{Authorizer: log.authorize})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.Root(WithIdentity(t.Context(), Identity{ID: "session:x", Kind: SessionOf})); err == nil {
		t.Fatal("the deny was not enforced")
	}
	acc, ok := log.find(OpRootExec)
	if !ok {
		t.Fatal("the authorizer was not asked")
	}
	if acc.Link != (Identity{}) || acc.Link.Kind != InProcess {
		t.Errorf("an in-process call's Link is %+v, want the zero Identity", acc.Link)
	}
	if acc.Who.ID != "session:x" {
		t.Errorf("Who %+v", acc.Who)
	}
}

// Every Missing token any driver can produce follows the grammar, so a
// host's table keyed on tokens sees every one. The real probes cover this
// machine; the source scan covers every other environment's branches.
func TestEveryMissingTokenIsWellFormed(t *testing.T) {
	for _, p := range Probes() {
		for _, tok := range p.Missing {
			if !ValidMissing(tok) {
				t.Errorf("%s probe: %q is not a Missing token", p.Kind, tok)
			}
		}
	}
	for _, s := range InstallSteps {
		if s.Missing != "" && !ValidMissing(s.Missing) {
			t.Errorf("install row %s/%s keyed on %q, not a token", s.Kind, s.When, s.Missing)
		}
	}
	files, _ := filepath.Glob("*.go")
	if len(files) == 0 {
		t.Log("no sources beside the test binary (a cross-built copy): the source scan is skipped")
	}
	looks := regexp.MustCompile(`^(bin|dev|sysctl|kernel|service|image):`)
	fset := token.NewFileSet()
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(nd ast.Node) bool {
			lit, ok := nd.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil || !looks.MatchString(s) || strings.ContainsAny(s, " \n") {
				return true
			}
			n++
			if !ValidMissing(s) {
				t.Errorf("%s: %q looks like a token and is not one", fset.Position(lit.Pos()), s)
			}
			return true
		})
	}
	if len(files) > 0 && n < 8 {
		t.Errorf("found only %d token literals: the scan is not looking at the probes", n)
	}
	for _, bad := range []string{"bwrap", "nft", "/dev/net/tun", "userns", "bin:", "kernel:landlock>=x", "bin:a b"} {
		if ValidMissing(bad) {
			t.Errorf("%q passes as a token", bad)
		}
	}
}

// A row keyed on a token is install advice for THAT gap: a host with bwrap
// missing gets the bwrap install, not the nft one, and a host missing nft
// gets the nft one.
func TestAnInstallRowKeyedOnATokenAttachesOnlyWhenItIsMissing(t *testing.T) {
	pol := Policy{Require: []Guarantee{GFSWriteScoped}, Prefer: []Guarantee{GFSHideHostData}}
	fedora := Distro{ID: "fedora"}
	hint := func(missing ...string) Hint {
		t.Helper()
		bw := Probe{Kind: KindBwrap, Implemented: true, Reason: "test", Missing: missing}
		r, err := Resolve(pol, []Probe{landlockHere, bw}, fedora)
		if err != nil || len(r.Hints) != 1 {
			t.Fatalf("%+v %v", r, err)
		}
		return r.Hints[0]
	}
	if h := hint("bin:bwrap"); slices.Contains(h.Install, "sudo dnf install nftables") || !slices.Contains(h.Install, "sudo dnf install bubblewrap passt") {
		t.Errorf("bwrap missing: %v", h.Install)
	}
	if h := hint("bin:nft"); !slices.Contains(h.Install, "sudo dnf install nftables") {
		t.Errorf("nft missing: %v", h.Install)
	}
}

// Reprobe starts throwaway processes on the host: the owner's link only.
func TestReprobeOverTheWireIsTheOwnersOnly(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{})
	l := serveHostLink(t, h)
	owner := remoteHost(t, l, RemoteHostOptions{})
	ps, err := owner.Reprobe(t.Context())
	if err != nil || len(ps) == 0 {
		t.Fatalf("the owner's reprobe: %v %v", ps, err)
	}
	evs.waitFor(t, "host.reprobe", "")
	session := remoteHost(t, l, RemoteHostOptions{As: "s1"})
	if _, err := session.Reprobe(t.Context()); !errors.Is(err, ErrDenied) {
		t.Errorf("a session's reprobe: %v, want ErrDenied", err)
	}
	l.mu.Lock() // the accept loop reads it
	l.as = func(Identity) Identity { return Identity{ID: "unix:9999", Kind: UnixPeer} }
	l.mu.Unlock()
	other := remoteHost(t, l, RemoteHostOptions{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := other.Reprobe(ctx); !errors.Is(err, ErrDenied) {
		t.Errorf("another uid's reprobe: %v, want ErrDenied", err)
	}
}

// bind's EINVAL for a long path says nothing: Serve names the length.
func TestATooLongSocketPathIsRefusedByLength(t *testing.T) {
	path := filepath.Join(sockDir(t), strings.Repeat("d", maxSocketPath), "s.sock")
	ha := newAgent(t, HostAgentConfig{})
	defer ha.Close()
	if err := ha.Serve(t.Context(), path); err == nil || !strings.Contains(err.Error(), "bytes, at most") {
		t.Errorf("a %d-byte socket path: %v", len(path), err)
	}
}
