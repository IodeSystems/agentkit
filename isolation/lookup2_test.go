package isolation

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dun: "main.go:3" in a message is a file and its line, not host main.go
// port 3. A bare name:N is an address only when the name is one (an IP,
// localhost, the hostname); Kind says which way it was read.
func TestABareNameColonNIsAPathUnlessTheNameIsAnAddress(t *testing.T) {
	s, dir := lookupScope(t, nil)
	os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "pkg", "x.go"), []byte("package pkg\n"), 0o644)
	// A real dev server's port: 5173 when free, else any.
	ln, err := net.Listen("tcp", "127.0.0.1:5173")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	host, err := os.Hostname()
	if err != nil || net.ParseIP(host) != nil {
		t.Skip("no hostname")
	}
	refs := []string{"main.go:3", "pkg/x.go:10:2", "localhost:" + port, host + ":" + port, "nope.go:3", "10.0.0.9:22"}
	got, err := s.Lookup(t.Context(), refs, LookupOptions{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if g := got[0]; g.Kind != FoundFile || g.Line != 3 || g.Path != filepath.Join(dir, "main.go") {
		t.Errorf("main.go:3: %+v", g)
	}
	if g := got[1]; g.Kind != FoundFile || g.Line != 10 || g.Path != filepath.Join(dir, "pkg", "x.go") {
		t.Errorf("pkg/x.go:10:2: %+v", g)
	}
	if g := got[2]; g.Kind != FoundTCP {
		t.Errorf("localhost:%s: %+v, want a listener", port, g)
	}
	if g := got[3]; g.Kind != FoundTCP {
		t.Errorf("%s:%s (the hostname): %+v, want a listener", host, port, g)
	}
	if g := got[4]; g.Kind != "" || g.Reason != "not found" {
		t.Errorf("a missing file:N is a missing file: %+v", g)
	}
	if g := got[5]; g.Kind != "" || g.Reason != "not a local address" {
		t.Errorf("an IP is still an address: %+v", g)
	}
}

// dun: a root spelled through a link (/tmp/x on macOS) must cover the path
// as the box resolves it (/private/tmp/x/...). Here the link is the test's
// own, so Linux checks it too; TestWithinCoversTheTmpLink is macOS's.
func TestWithinCoversAPathUnderTheRootAsResolved(t *testing.T) {
	s, dir := lookupScope(t, nil)
	real := filepath.Join(dir, "real")
	os.MkdirAll(real, 0o755)
	os.WriteFile(filepath.Join(real, "f.go"), []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := s.Lookup(t.Context(), []string{filepath.Join(real, "f.go"), filepath.Join(link, "f.go")}, LookupOptions{Within: []string{link}})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		if g.Kind != FoundFile {
			t.Errorf("%s under the root %s: %+v", g.Ref, link, g)
		}
	}
}

func TestWithinCoversTheTmpLink(t *testing.T) {
	s, _ := lookupScope(t, nil)
	d, err := os.MkdirTemp("/tmp", "ak-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o644)
	rd, _ := filepath.EvalSymlinks(d) // /private/tmp/ak-… on macOS
	got, err := s.Lookup(t.Context(), []string{filepath.Join(rd, "f")}, LookupOptions{Within: []string{d}})
	if err != nil || got[0].Kind != FoundFile {
		t.Fatalf("%s within %s: %+v %v", filepath.Join(rd, "f"), d, got, err)
	}
}

// dun: the box's tree as the box spells it, so its output's paths can be
// matched without guessing at links.
func TestBoxInfoNamesTheTreeAsTheBoxResolvesIt(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	dir := resolvedTemp(t)
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(tree, 0o755)
	link := filepath.Join(dir, "via")
	if err := os.Symlink(tree, link); err != nil {
		t.Fatal(err)
	}
	b := acquire(t, h, Spec{Tree: link})
	info, err := b.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// What the box itself says (bwrap binds the tree at its spelled path,
	// so there the link is a directory; on macOS /tmp resolves).
	want := strings.TrimSpace(runIn(t, b, "cd '"+link+"' && pwd -P"))
	if info.TreeResolved == "" || info.TreeResolved != want {
		t.Errorf("TreeResolved %q, the box resolves the tree as %q", info.TreeResolved, want)
	}
}

// Listen is the ready point: a dial right after it connects, with no wait,
// and Serve without it is an error, not a hang.
func TestListenIsTheReadyPoint(t *testing.T) {
	ha := newAgent(t, HostAgentConfig{})
	if err := ha.Serve(t.Context()); err == nil {
		t.Fatal("Serve before Listen")
	}
	path := filepath.Join(sockDir(t), "run", "host.sock")
	if err := ha.Listen(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ha.Serve(ctx) }()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("a dial right after Listen: %v", err)
	}
	c.Close()
	if err := ha.Listen(path); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("a second Listen on the same agent: %v", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve ended with %v", err)
	}
	ha.Close()
}
