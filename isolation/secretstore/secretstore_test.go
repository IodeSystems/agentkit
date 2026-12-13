package secretstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// fakeOpEnv makes the test binary the 1Password CLI: no binary is built,
// and the argv it was given is checked.
const fakeOpEnv = "SECRETSTORE_FAKE_OP"

func TestMain(m *testing.M) {
	if want := os.Getenv(fakeOpEnv); want != "" {
		os.Exit(fakeOp(want))
	}
	os.Exit(m.Run())
}

// fakeOp answers `op read --no-newline [--account a] -- op://v/i/f` with
// the value the test put in the environment, and fails anything else as
// op would, on stderr.
func fakeOp(value string) int {
	args := os.Args[1:]
	if len(args) < 4 || args[0] != "read" || args[1] != "--no-newline" || args[len(args)-2] != "--" {
		fmt.Fprintln(os.Stderr, "[ERROR] unexpected argv:", args)
		return 2
	}
	if acct := os.Getenv("SECRETSTORE_FAKE_ACCOUNT"); acct != "" && (len(args) != 6 || args[2] != "--account" || args[3] != acct) {
		fmt.Fprintln(os.Stderr, "[ERROR] wrong account:", args)
		return 2
	}
	if ref := args[len(args)-1]; ref != "op://Dev/github/token" {
		fmt.Fprintf(os.Stderr, "[ERROR] %q isn't an item\n", ref)
		return 1
	}
	fmt.Print(value)
	return 0
}

func gen(t *testing.T) string {
	b := make([]byte, 12)
	rand.Read(b)
	return "gen-" + hex.EncodeToString(b)
}

func TestEnvResolvesASetVariableAndRefusesAnUnsetOne(t *testing.T) {
	v := gen(t)
	t.Setenv("SECRETSTORE_TEST_TOKEN", v)
	m, err := Env().Resolve(t.Context(), "env:SECRETSTORE_TEST_TOKEN")
	if err != nil || len(m) != 1 || m["SECRETSTORE_TEST_TOKEN"] != v {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := Env().Resolve(t.Context(), "env:SECRETSTORE_NO_SUCH"); err == nil {
		t.Error("an unset variable resolved: it would be delivered as an empty secret")
	}
	for _, bad := range []string{"SECRETSTORE_TEST_TOKEN", "env:", "file:/x"} {
		if _, err := Env().Resolve(t.Context(), bad); err == nil {
			t.Errorf("%q resolved", bad)
		}
	}
}

func TestFileReadsInsideItsDirAndNeverOutOfIt(t *testing.T) {
	dir, out := secretsDir(t), t.TempDir()
	v := gen(t)
	os.WriteFile(filepath.Join(dir, "token"), []byte(v+"\n"), 0o600)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "sub", "pw"), []byte(v), 0o600)
	os.WriteFile(filepath.Join(out, "theirs"), []byte("not yours"), 0o600)
	os.Symlink(filepath.Join(out, "theirs"), filepath.Join(dir, "link"))
	r := File(dir)
	for ref, want := range map[string]string{"file:token": v, "file:sub/pw": v, "file:" + filepath.Join(dir, "token"): v} {
		m, err := r.Resolve(t.Context(), ref)
		if err != nil || len(m) != 1 {
			t.Errorf("%s: %v %v", ref, m, err)
			continue
		}
		for _, got := range m {
			if got != want {
				t.Errorf("%s: %q, want the file's bytes less one trailing newline", ref, got)
			}
		}
	}
	for _, ref := range []string{"file:../" + filepath.Base(out) + "/theirs", "file:" + filepath.Join(out, "theirs"), "file:link", "file:sub", "file:nope", "env:X"} {
		m, err := r.Resolve(t.Context(), ref)
		if err == nil {
			t.Errorf("%s resolved: %v", ref, m)
		} else if strings.Contains(err.Error(), "not yours") || strings.Contains(err.Error(), v) {
			t.Errorf("%s: an error carries a value: %v", ref, err)
		}
	}
}

func opOnPath(t *testing.T, value string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old := opBinary
	opBinary = exe
	t.Cleanup(func() { opBinary = old })
	t.Setenv(fakeOpEnv, value)
}

func TestOnePasswordReadsThroughOpWithNoShellAndNoAddedNewline(t *testing.T) {
	v := gen(t)
	opOnPath(t, v)
	t.Setenv("SECRETSTORE_FAKE_ACCOUNT", "me.1password.com")
	m, err := OnePassword("me.1password.com").Resolve(t.Context(), "op://Dev/github/token")
	if err != nil || len(m) != 1 || m["token"] != v {
		t.Fatalf("%v %v", m, err)
	}
	t.Setenv("SECRETSTORE_FAKE_ACCOUNT", "")
	if _, err := OnePassword("").Resolve(t.Context(), "op://Dev/github/token"); err != nil {
		t.Errorf("the default account: %v", err)
	}
}

func TestOnePasswordFailsNamingTheRefAndNeverAValue(t *testing.T) {
	v := gen(t)
	opOnPath(t, v)
	_, err := OnePassword("").Resolve(t.Context(), "op://Dev/gitlab/token")
	if err == nil || !strings.Contains(err.Error(), "op://Dev/gitlab/token") || !strings.Contains(err.Error(), "isn't an item") || strings.Contains(err.Error(), v) {
		t.Errorf("got %v", err)
	}
	// Not an op:// ref, or one shaped like a flag: refused before op runs.
	t.Setenv(fakeOpEnv, "") // a run would now be a real `op`, or fail
	for _, bad := range []string{"env:X", "op://", "op://vault", "op://-x/y/z"} {
		if _, err := OnePassword("").Resolve(t.Context(), bad); err == nil || strings.Contains(err.Error(), "op read:") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestEachResolverSatisfiesTheIsolationInterface(t *testing.T) {
	var _ []isolation.SecretResolver = []isolation.SecretResolver{Env(), File(t.TempDir()), OnePassword("")}
	if _, err := File("").Resolve(t.Context(), "file:x"); err == nil || errors.Is(err, isolation.ErrNotImplemented) {
		t.Errorf("a File with no dir: %v", err)
	}
}

// A file secret written with `echo tok > f` was delivered as "tok\n": the
// token a command sent was wrong, and $(cat f) printed a form no masker
// had. One newline goes, as op read --no-newline; a second is the value's.
func TestFileTrimsExactlyOneTrailingNewline(t *testing.T) {
	dir := secretsDir(t)
	v := gen(t)
	for name, body := range map[string]string{"lf": v + "\n", "crlf": v + "\r\n", "two": v + "\n\n", "none": v} {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	for name, want := range map[string]string{"lf": v, "crlf": v, "two": v + "\n", "none": v} {
		m, err := File(dir).Resolve(t.Context(), "file:"+name)
		if err != nil || m[name] != want {
			t.Errorf("%s: %q %v, want %q", name, m[name], err, want)
		}
	}
}

// A FIFO in the secrets dir hung the resolver in open(2) until a writer
// came: a host agent's Resolve never returned.
func TestFileRefusesAFIFOWithoutHanging(t *testing.T) {
	dir := secretsDir(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := File(dir).Resolve(t.Context(), "file:pipe")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO resolved")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Resolve hung on a FIFO")
	}
}

func TestFileRefusesASecretsDirOthersCanWrite(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "token"), []byte(gen(t)), 0o600)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := File(dir).Resolve(t.Context(), "file:token"); err == nil {
			t.Errorf("dir %v: resolved", mode)
		}
	}
}

func TestFileHonoursACanceledContext(t *testing.T) {
	dir := secretsDir(t)
	os.WriteFile(filepath.Join(dir, "token"), []byte(gen(t)), 0o600)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := File(dir).Resolve(ctx, "file:token"); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

// secretsDir is a temp dir as a secrets dir must be: 0700 (a test's umask
// may leave t.TempDir group-writable, which File refuses).
func secretsDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}
