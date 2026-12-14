package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/minisign"
)

func cli(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(t.Context(), append([]string{"trust-sign"}, args...), strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestKeygenSignVerifyAndHashMatchTheReferenceToolsShape(t *testing.T) {
	d := t.TempDir()
	pub, sec, file := filepath.Join(d, "k.pub"), filepath.Join(d, "k.key"), filepath.Join(d, "f.bin")
	os.WriteFile(file, []byte("release"), 0o644)
	if code, _, e := cli(t, "", "keygen", "-W", "-p", pub, "-s", sec); code != 0 {
		t.Fatal(e)
	}
	if code, _, _ := cli(t, "", "keygen", "-W", "-p", pub, "-s", sec); code != exitError {
		t.Error("keygen overwrote a key without -f")
	}
	if fi, _ := os.Stat(sec); fi.Mode().Perm() != 0o600 {
		t.Errorf("secret key mode %v", fi.Mode())
	}
	if code, _, e := cli(t, "", "sign", "-s", sec, "-m", file, "-t", "dun v1"); code != 0 {
		t.Fatal(e)
	}
	code, out, e := cli(t, "", "verify", "-p", pub, "-m", file, "-H")
	if code != 0 || !strings.Contains(out, "Trusted comment: dun v1") {
		t.Fatal(code, out, e)
	}
	os.WriteFile(file, []byte("releasE"), 0o644)
	if code, _, _ := cli(t, "", "verify", "-p", pub, "-m", file); code != exitError {
		t.Error("a changed file verified")
	}
	if code, _, e := cli(t, "", "sign", "-l", "-s", sec, "-m", file); code != 0 {
		t.Fatal(e)
	}
	if code, _, _ := cli(t, "", "verify", "-p", pub, "-m", file); code != 0 {
		t.Error("a legacy signature did not verify")
	}
	if code, _, _ := cli(t, "", "verify", "-H", "-p", pub, "-m", file); code != exitError {
		t.Error("-H took a legacy signature")
	}
	_, out, _ = cli(t, "", "hash", "-m", file)
	p := minisign.Prehash([]byte("releasE"))
	if strings.TrimSpace(out) != hex.EncodeToString(p[:]) {
		t.Errorf("hash %s", out)
	}
}

func TestAnEncryptedKeyNeedsItsPassword(t *testing.T) {
	d := t.TempDir()
	pub, sec, file := filepath.Join(d, "k.pub"), filepath.Join(d, "k.key"), filepath.Join(d, "f")
	os.WriteFile(file, []byte("x"), 0o644)
	cheap := []string{"-ops", "1048576", "-mem", "16777216"}
	if code, _, _ := cli(t, "pw\npx\n", append([]string{"keygen", "-p", pub, "-s", sec}, cheap...)...); code != exitError {
		t.Fatal("two different passwords made a key")
	}
	if code, _, e := cli(t, "pw\npw\n", append([]string{"keygen", "-p", pub, "-s", sec}, cheap...)...); code != 0 {
		t.Fatal(e)
	}
	if code, _, e := cli(t, "nope\n", "sign", "-s", sec, "-m", file); code != exitError || !strings.Contains(e, "wrong password") {
		t.Fatal(code, e)
	}
	if code, _, e := cli(t, "pw\n", "sign", "-s", sec, "-m", file); code != 0 {
		t.Fatal(e)
	}
	if code, _, _ := cli(t, "", "verify", "-p", pub, "-m", file); code != 0 {
		t.Fatal("did not verify")
	}
}

type keys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
}

func (k keys) X25519() securelink.Identity { return k.x }
func (k keys) Signer() crypto.Signer       { return k.s }

type noPolicy struct{}

func (noPolicy) Standing(context.Context, trust.Request) (trust.Decision, bool) {
	return trust.Decision{}, false
}
func (noPolicy) Askable(context.Context, trust.Request) error   { return nil }
func (noPolicy) NeedsFresh(context.Context, trust.Request) bool { return false }

type approver chan trust.Request

func (a approver) Notify(_ context.Context, r trust.Request) error { a <- r; return nil }

type nothing struct{}

func (nothing) Get(context.Context, string, trust.Requester, string) (map[string]string, time.Time, error) {
	return nil, time.Time{}, errors.New("none")
}
func (nothing) Submit(context.Context, trust.Request) (string, error) { return "", nil }
func (nothing) Record(context.Context, trust.Event) error             { return nil }

func TestRequestHashesHereAsksTrustAndWritesTheApprovedSignature(t *testing.T) {
	d := t.TempDir()
	sd, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sd)
	// The product key, held by the trust; its public half, by the requester.
	dun, _ := minisign.GenerateKey(nil)
	ps, _ := minisign.NewProducts(minisign.Product{Name: "dun", Key: dun})
	pubPath := filepath.Join(d, "dun.pub")
	os.WriteFile(pubPath, dun.Public().File(), 0o644)
	// The requester's link key.
	me, _ := securelink.GenerateKeypair()
	keyPath := filepath.Join(d, "client.key")
	os.WriteFile(keyPath, []byte(hex.EncodeToString(me.Private)+"\n"), 0o600)
	x, _ := securelink.GenerateKeypair()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	notes := make(approver, 4)
	a, err := trust.NewAuthority(trust.Hooks{Keys: keys{x, s}, Hosts: trust.NewMemHosts(trust.HostRecord{Name: "ci", Pub: me.PublicKey()}),
		Store: trust.NewMemStore(), Policy: noPolicy{}, Approver: notes, Secrets: nothing{}, Runner: nothing{}, Audit: nothing{}, Signers: ps})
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

	file := filepath.Join(d, "dun-linux-amd64")
	os.WriteFile(file, []byte("the binary"), 0o755)
	request := func(verdict trust.Verdict) (int, string) {
		type res struct {
			code int
			e    string
		}
		ch := make(chan res, 1)
		go func() {
			code, _, e := cli(t, "", "request", "--product", "dun", "--version", "v0.50.0", "-m", file, "-p", pubPath,
				"--url", "unix://"+sock, "--trust-link", hex.EncodeToString(x.Public), "--client-key", keyPath, "--timeout", "30s")
			ch <- res{code, e}
		}()
		var r trust.Request
		select {
		case r = <-notes:
		case <-time.After(10 * time.Second):
			t.Fatal("no person was asked")
		}
		p := minisign.Prehash([]byte("the binary"))
		if r.Sign.Prehash != hex.EncodeToString(p[:]) || r.Sign.Comment != "dun v0.50.0 dun-linux-amd64" || r.Sign.File != "dun-linux-amd64" {
			t.Errorf("the person is shown %+v", r.Sign)
		}
		if err := a.Decide(t.Context(), r.ID, trust.Decision{Verdict: verdict}); err != nil {
			t.Fatal(err)
		}
		got := <-ch
		return got.code, got.e
	}
	if code, e := request(trust.Approve); code != 0 {
		t.Fatal(code, e)
	}
	sig, err := os.ReadFile(file + ".minisig")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := minisign.Verify(dun.Public(), []byte("the binary"), sig); err != nil || s.TrustedComment != "dun v0.50.0 dun-linux-amd64" {
		t.Fatal(err)
	}
	os.Remove(file + ".minisig")
	if code, _ := request(trust.Deny); code != exitDenied {
		t.Errorf("a denied request exits %d", code)
	}
	if _, err := os.Stat(file + ".minisig"); err == nil {
		t.Error("a denied request wrote a signature file")
	}
}
