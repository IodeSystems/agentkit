package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/minisign"
)

// A release job files its sign request and exits; a person approves in
// their own time; a later run fetches the signature. A fetch never
// waits: "still waiting" is its own exit code, and so are a denial and
// an expiry. The trust's clock is the test's (no sleep).
func TestNoWaitFilesAndExitsAndFetchSaysWaitingDeniedExpiredOrWritesTheSignature(t *testing.T) {
	d := t.TempDir()
	sd, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sd)
	dun, _ := minisign.GenerateKey(nil)
	ps, _ := minisign.NewProducts(minisign.Product{Name: "dun", Key: dun})
	pubPath := filepath.Join(d, "dun.pub")
	os.WriteFile(pubPath, dun.Public().File(), 0o644)
	me, _ := securelink.GenerateKeypair()
	keyPath := filepath.Join(d, "client.key")
	os.WriteFile(keyPath, []byte(hex.EncodeToString(me.Private)+"\n"), 0o600)
	x, _ := securelink.GenerateKeypair()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	later := func(by time.Duration) { mu.Lock(); now = now.Add(by); mu.Unlock() }
	notes := make(approver, 8)
	a, err := trust.NewAuthority(trust.Hooks{Keys: keys{x: x, s: s}, Hosts: trust.NewMemHosts(trust.HostRecord{Name: "ci", Pub: me.PublicKey()}),
		Store: trust.NewMemStore(), Policy: noPolicy{}, Approver: notes, Secrets: nothing{}, Runner: nothing{}, Audit: nothing{}, Signers: ps, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(sd, "t.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	srv := &trust.Server{Static: x, Authority: func() (*trust.Authority, error) { return a, nil }}
	go func() { srv.ServeListener(ctx, ln, nil); close(done) }()
	defer func() { cancel(); <-done }()
	link := []string{"--url", "unix://" + sock, "--trust-link", hex.EncodeToString(x.Public), "--client-key", keyPath}

	file := filepath.Join(d, "dun-linux-amd64")
	os.WriteFile(file, []byte("the binary"), 0o755)
	file2 := func(n int) string {
		p := filepath.Join(d, "dun-"+strings.Repeat("x", n))
		os.WriteFile(p, []byte(strings.Repeat("y", n)), 0o755)
		return p
	}
	fileNoWait := func(f string, extra ...string) string {
		t.Helper()
		code, out, e := cli(t, "", append(append([]string{"request", "--product", "dun", "-m", f, "--no-wait"}, link...), extra...)...)
		if code != 0 || !strings.Contains(e, "--fetch") {
			t.Fatalf("--no-wait: %d %s", code, e)
		}
		<-notes
		return strings.TrimSpace(out)
	}
	fetch := func(id, f string) (int, string) {
		code, _, e := cli(t, "", append([]string{"request", "--fetch", id, "-m", f, "-p", pubPath}, link...)...)
		return code, e
	}

	// Filed with a wait of its own; fetched while it waits: 5, no file.
	id := fileNoWait(file, "--expires-in", "3d")
	r, err := a.Get(t.Context(), id)
	if err != nil || r.Expires.Sub(r.Created) != 72*time.Hour {
		t.Fatalf("asked 3d, waits %v (%v)", r.Expires.Sub(r.Created), err)
	}
	if code, e := fetch(id, file); code != exitWaiting || !strings.Contains(e, "still waits") {
		t.Fatalf("a fetch while it waits: %d %s", code, e)
	}
	if _, err := os.Stat(file + ".minisig"); err == nil {
		t.Fatal("a waiting fetch wrote a signature file")
	}
	// Approved two days later: the fetch writes it, and it verifies.
	later(48 * time.Hour)
	if err := a.Decide(t.Context(), id, trust.Decision{Verdict: trust.Approve}); err != nil {
		t.Fatal(err)
	}
	if code, e := fetch(id, file); code != 0 {
		t.Fatalf("a fetch after the approval: %d %s", code, e)
	}
	sig, _ := os.ReadFile(file + ".minisig")
	if _, err := minisign.Verify(dun.Public(), []byte("the binary"), sig); err != nil {
		t.Fatal(err)
	}

	// Denied: 3. Expired (past the default 7 days): 4.
	f2 := file2(2)
	den := fileNoWait(f2)
	a.Decide(t.Context(), den, trust.Decision{Verdict: trust.Deny})
	if code, _ := fetch(den, f2); code != exitDenied {
		t.Fatalf("a denied fetch: %d", code)
	}
	f3 := file2(3)
	exp := fileNoWait(f3)
	later(7*24*time.Hour + time.Second)
	if code, _ := fetch(exp, f3); code != exitExpired {
		t.Fatalf("an expired fetch: %d", code)
	}

	// Past the cap: refused, nothing filed.
	if code, _, e := cli(t, "", append([]string{"request", "--product", "dun", "-m", file2(4), "--no-wait", "--expires-in", "31d"}, link...)...); code != exitError || !strings.Contains(e, "at most") {
		t.Fatalf("31 days: %d %s", code, e)
	}
	if code, _, e := cli(t, "", append([]string{"request", "--fetch", id, "--no-wait", "-m", file}, link...)...); code != exitError || !strings.Contains(e, "one of") {
		t.Fatalf("--fetch with --no-wait: %d %s", code, e)
	}
	select {
	case r := <-notes:
		t.Fatalf("a refused ask reached a person: %s", r.ID)
	default:
	}
}
