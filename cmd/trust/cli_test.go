package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// cliFlags is iodesystems/trust's cli.go, command by command (at 5a8fc51):
// every flag it has, this has.
var cliFlags = map[string][]string{
	"serve":       {"config"},
	"enroll":      {"env", "product", "name", "url", "wait"},
	"sign":        {"env", "product", "comment", "o", "name", "socket", "timeout", "requester", "context-host", "link", "resubmit-of"},
	"request run": {"env", "socket", "json", "host", "as", "script", "arg", "secret", "reason", "wait", "timeout", "requester", "context-host", "link", "resubmit-of"},
	"status":      {"env", "socket", "json"},
	"wait":        {"env", "socket", "json", "timeout", "approved"},
	"exec":        {"config", "json", "init"},
	"pubkey":      {"config", "url", "env"},
}

func find(cmds []*command, path []string) *command {
	for _, c := range cmds {
		if c.name == path[0] {
			if len(path) == 1 {
				return c
			}
			return find(c.sub, path[1:])
		}
	}
	return nil
}

func TestEveryCommandAndFlagOfTrustsCLIIsHere(t *testing.T) {
	for path, flags := range cliFlags {
		c := find(commands(), strings.Fields(path))
		if c == nil || c.flags == nil {
			t.Errorf("no command %q", path)
			continue
		}
		fs := flag.NewFlagSet(path, flag.ContinueOnError)
		c.flags(&app{}, fs)
		for _, f := range flags {
			if fs.Lookup(f) == nil {
				t.Errorf("%s: no --%s", path, f)
			}
		}
	}
}

func TestTheExitCodesAreTrusts(t *testing.T) {
	if []int{exitOK, exitFailed, exitError, exitRejected, exitExpired, exitWaiting, exitResubmit}[6] != 6 ||
		exitOK != 0 || exitFailed != 1 || exitError != 2 || exitRejected != 3 || exitExpired != 4 || exitWaiting != 5 {
		t.Fatal("exit codes moved")
	}
	for st, want := range map[trust.State]int{trust.StateOK: 0, trust.StateFailed: 1, trust.StateError: 2, trust.StateRejected: 3,
		trust.StateResubmit: 6, trust.StateExpired: 4, trust.StatePending: 5, trust.StateApproved: 5, trust.StateRunning: 5} {
		if got := stateExit(st, false); got != want {
			t.Errorf("%s: %d, want %d", st, got, want)
		}
	}
	if stateExit(trust.StateApproved, true) != 0 {
		t.Error("wait --approved: approved is 0")
	}
	var out, errb bytes.Buffer
	if code := runCLI([]string{"trust", "status"}, strings.NewReader(""), &out, &errb); code != exitError {
		t.Errorf("status with no ID: %d", code)
	}
	if code := runCLI([]string{"trust", "request", "run", "--nope"}, strings.NewReader(""), &out, &errb); code != exitError {
		t.Errorf("an unknown flag: %d", code)
	}
	if code := runCLI([]string{"trust", "nosuch"}, strings.NewReader(""), &out, &errb); code != exitError {
		t.Errorf("an unknown command: %d", code)
	}
	if code := runCLI([]string{"trust", "sign", "-comment", "x", "f"}, strings.NewReader(""), &out, &errb); code != 1 {
		t.Errorf("sign (in trust-sign, not here) exits 1 as trust's sign did on an error: %d", code)
	}
}

func TestFlagsTakeOneDashOrTwoAndInterleaveWithArguments(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	var host string
	var args listFlag
	var j bool
	fs.StringVar(&host, "host", "", "")
	fs.Var(&args, "arg", "")
	fs.BoolVar(&j, "json", false, "")
	pos, err := parseArgs(fs, []string{"ID", "-host", "h1", "--arg", "a", "MORE", "--json", "-arg=b", "--", "--host", "-x"})
	if err != nil || host != "h1" || !j || !slices.Equal(args, listFlag{"a", "b"}) || !slices.Equal(pos, []string{"ID", "MORE", "--host", "-x"}) {
		t.Fatal(pos, host, args, j, err)
	}
}

func FuzzParseArgs(f *testing.F) {
	for _, seed := range []string{"ID --host h --as u", "-host=h ID -- -x", "--json ID --arg a --arg b", "--", "-", "--host", "ID --nope"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		args := strings.Fields(s)
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		var l listFlag
		fs.String("host", "", "")
		fs.Var(&l, "arg", "")
		fs.Bool("json", false, "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			return
		}
		for _, p := range pos {
			if !slices.Contains(args, p) {
				t.Fatalf("argument %q was not in %q", p, args)
			}
		}
		if len(pos)+len(l) > len(args) {
			t.Fatalf("more out than in: %q %q", pos, l)
		}
	})
}

// ── the whole flow through the CLI, on a real local agent ──

type cliWorld struct {
	sock, dir string
	ag        *trust.Agent
}

func newCLIWorld(t *testing.T, setup ...func(*trust.Agent, *trust.Vault)) *cliWorld {
	t.Helper()
	dir := tdir(t)
	xdg := sockDir(t) // short: the socket's path is under macOS's 104 bytes
	w := &cliWorld{dir: dir, sock: filepath.Join(xdg, "trust", "agent.sock")}
	v, err := trust.CreateVault(filepath.Join(dir, "vault"), []byte("correct horse"), 1000, true)
	if err != nil {
		t.Fatal(err)
	}
	// No codes by default here: these tests are about the CLI's other
	// paths, and the world's vault has no TOTP seed. The fresh-code tests
	// put the default policy back (Policy nil) and enroll a seed.
	w.ag = &trust.Agent{VaultPath: filepath.Join(dir, "vault"), Policy: &trust.PolicyFile{Fresh: trust.FreshPolicy{NoCode: trust.FreshClasses}}}
	for _, f := range setup {
		f(w.ag, v)
	}
	v.Close()
	ln, err := w.ag.Listen(w.sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.ag.Serve(ctx, ln, time.Hour); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	// The socket is found where the CLI looks by default: no TRUST_*
	// variable is read (link.go).
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	return w
}

// keyPath is where the client named key keeps its key: its own config
// directory, ~/.config/trust/client.key.
func (w *cliWorld) keyPath(key string) string {
	return filepath.Join(w.dir, "cfg-"+key, "trust", "client.key")
}

// as runs the CLI as the client whose key is named key.
func (w *cliWorld) as(t *testing.T, key, stdin string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(w.dir, "cfg-"+key))
	var out, errb bytes.Buffer
	a := &app{name: "trust", stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb, ctx: t.Context()}
	code := a.run(args)
	return code, out.String(), errb.String()
}

func TestTheCLIUnlocksEnrollsAsksDecidesAndExecRunsTheGrantOnce(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	w := newCLIWorld(t)
	if code, _, e := w.as(t, "owner.key", "correct horse\n\n", "unlock"); code != 0 {
		t.Fatal(code, e)
	}
	if code, _, e := w.as(t, "owner.key", "npm-s3cr3t-token-77\n", "secret", "set", "NPM"); code != 0 {
		t.Fatal(code, e)
	}
	// The target enrolls with its host key; the owner approves.
	hostKey := w.keyPath("target.key")
	code, _, e := w.as(t, "target.key", "", "enroll", "--name", "target")
	if code != 0 {
		t.Fatal(code, e)
	}
	_, out, _ := w.as(t, "owner.key", "", "pending", "--json")
	var pend []trust.View
	json.Unmarshal([]byte(out), &pend)
	if len(pend) != 1 || pend[0].Kind != trust.KindEnroll {
		t.Fatalf("%s", out)
	}
	if code, _, e := w.as(t, "owner.key", "", "decide", pend[0].ID, "approve"); code != 0 {
		t.Fatal(code, e)
	}
	// The requester asks for a run (flags after the first argument-free
	// position, one dash and two).
	me, _ := user.Current()
	script := filepath.Join(w.dir, "s.sh")
	os.WriteFile(script, []byte("echo \"hello $1\"; echo \"npm=$TRUST_SECRET_NPM\"\n"), 0o644)
	code, out, e = w.as(t, "owner.key", "", "request", "run", "-host", "target", "--as", me.Username, "--script", script, "--arg", "world", "--secret", "NPM")
	if code != 0 {
		t.Fatal(code, e)
	}
	id := strings.TrimSpace(out)
	if code, _, _ := w.as(t, "owner.key", "", "status", id); code != exitWaiting {
		t.Fatalf("pending status: %d", code)
	}
	if code, _, e := w.as(t, "owner.key", "", "decide", id, "approve"); code != 0 {
		t.Fatal(code, e)
	}
	// The target's exec, configured as root's would be (owned by us here),
	// with the keys `trust pubkey` prints: the vault's run key, scoped to
	// runs (the default scopes, end to end).
	_, pub, _ := w.as(t, "owner.key", "", "pubkey")
	pins, err := trust.ParsePins([]byte(pub))
	if err != nil || len(pins) != 1 || pins[0].Scope.String() != `{"allow":[{"kind":"run"}]}` {
		t.Fatalf("pubkey printed %q: %v", pub, err)
	}
	if _, all, _ := w.as(t, "owner.key", "", "pubkey", "--kind", "all"); strings.Count(all, `"pub"`) != 2 {
		t.Fatalf("pubkey --kind all: %s", all)
	}
	sockPub, _ := os.ReadFile(w.sock + ".pub")
	hk, _ := os.ReadFile(hostKey)
	os.WriteFile(filepath.Join(w.dir, "host.key"), []byte(hostKeyHeader+string(hk)), 0o600)
	cfg := trust.ExecConfig{URL: "unix://" + w.sock, TrustLink: strings.TrimSpace(string(sockPub)), Keys: &pins, Used: filepath.Join(w.dir, "lib", "used"),
		Names: []string{"target"}, HostKey: filepath.Join(w.dir, "host.key"), Timeout: "1m"}
	cb, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(w.dir, "exec.json")
	os.WriteFile(cfgPath, cb, 0o644)
	code, out, e = w.as(t, "x.key", "", "exec", "--config", cfgPath, id)
	if code != 0 || out != "hello world\nnpm=***\n" {
		t.Fatalf("exec: %d %q %s", code, out, e)
	}
	code, out, _ = w.as(t, "owner.key", "", "status", "--json", id)
	var v trust.View
	json.Unmarshal([]byte(out), &v)
	if code != 0 || v.State != trust.StateOK || v.Result.Stdout != "hello world\nnpm=***\n" {
		t.Fatalf("status after the run: %d %s", code, out)
	}
	if code, _, e := w.as(t, "x.key", "", "exec", "--config", cfgPath, id); code != exitError {
		t.Fatalf("a second exec of one grant: %d %s", code, e)
	}
	// identity prints each key with its scope; the fingerprint is the
	// link key's.
	_, out, _ = w.as(t, "owner.key", "", "identity")
	if !strings.Contains(out, `key ed25519:`) || !strings.Contains(out, ` {"allow":[{"kind":"run"}]}`+"\n") ||
		!strings.Contains(out, ` {"allow":[{"kind":"permit"},{"kind":"profile"},{"kind":"proposal"}]}`+"\n") || !strings.Contains(out, "fingerprint ") {
		t.Fatal(out)
	}
}

// decide reads the code and the fingerprint from stdin (never argv)
// when the default policy needs them, refuses a code without the
// fingerprint, and never fills the fingerprint in itself; totp enroll
// asks for the passphrase and the CURRENT seed's code the same way.
func TestDecideReadsTheCodeAndFingerprintFromStdinAndTOTPReenrollThePassphrase(t *testing.T) {
	seed := trust.NewTOTPSeed()
	w := newCLIWorld(t, func(ag *trust.Agent, v *trust.Vault) {
		v.Update(func(d *trust.VaultData) error { d.TOTP = &trust.TOTPState{Seed: seed}; return nil })
		ag.Policy = nil // the default: a code and the fingerprint
	})
	now := time.Now()
	if code, _, e := w.as(t, "owner.key", "correct horse\n"+trust.TOTPCode(seed, now.Add(-trust.TOTPStep))+"\n", "unlock"); code != 0 {
		t.Fatal(code, e)
	}
	script := filepath.Join(w.dir, "s.sh")
	os.WriteFile(script, []byte("true\n"), 0o644)
	_, out, _ := w.as(t, "owner.key", "", "request", "run", "--host", "target", "--as", "nobody", "--script", script)
	id := strings.TrimSpace(out)
	if code, _, e := w.as(t, "owner.key", "", "decide", id, "approve"); code == 0 || !strings.Contains(e, "reading") {
		t.Fatalf("approve with no code on stdin: %d %s", code, e)
	}
	_, out, _ = w.as(t, "owner.key", "", "pending")
	fp := strings.TrimPrefix(strings.Fields(out)[0], "[")
	fp = strings.TrimSuffix(fp, "]")
	if len(fp) != trust.FingerprintLen {
		t.Fatalf("pending does not lead with the fingerprint: %q", out)
	}
	// A code alone: refused, and the code is not spent by the refusal.
	c := trust.TOTPCode(seed, now)
	if code, _, e := w.as(t, "owner.key", c+"\n", "decide", id, "approve"); code == 0 || !strings.Contains(e, "fingerprint") {
		t.Fatalf("a code without the fingerprint approved: %d %s", code, e)
	}
	// Another request's fingerprint: refused, and the CLI (not the library's
	// sentinel) says what to paste, naming the one printed above.
	other := "AAAAAA"
	if fp == other {
		other = "BBBBBB"
	}
	if code, _, e := w.as(t, "owner.key", c+" "+other+"\n", "decide", id, "approve"); code == 0 || !strings.Contains(e, "(123456 "+fp+")") {
		t.Fatalf("a wrong fingerprint: %d %s", code, e)
	}
	code, _, e := w.as(t, "owner.key", c[:3]+" "+c[3:]+"  "+strings.ToLower(fp)+"\n", "decide", id, "approve")
	if code != 0 || !strings.Contains(e, "["+fp+"]") {
		t.Fatal("decide with the code and fingerprint pasted on stdin:", code, e)
	}
	code, out, e = w.as(t, "owner.key", "correct horse\n"+trust.TOTPCode(seed, now.Add(trust.TOTPStep))+"\n000000\n", "totp", "enroll")
	if !strings.HasPrefix(out, "otpauth://") {
		t.Fatalf("re-enroll with the current code on stdin: %d %q %s", code, out, e)
	}
}

// decide --narrow sends a well-formed Change (the ask's Kind and Ask,
// restated from the request), and the permit comes back narrowed.
func TestDecideNarrowSendsAWellFormedChangeAndThePermitIsNarrowed(t *testing.T) {
	w := newCLIWorld(t)
	if code, _, e := w.as(t, "owner.key", "correct horse\n\n", "unlock"); code != 0 {
		t.Fatal(code, e)
	}
	k, err := clientKey(w.keyPath("owner.key"))
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := os.ReadFile(w.sock + ".pub")
	var pin trust.TrustKeys
	b, _ := hex.DecodeString(strings.TrimSpace(string(pb)))
	copy(pin.X25519[:], b)
	c, err := trust.Dial(t.Context(), "unix://"+w.sock, k, pin, trust.DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := make(chan trust.Permit, 1)
	errc := make(chan error, 1)
	pending := make(chan string, 1)
	go func() {
		p, err := c.Permit(t.Context(), trust.PermitAsk{Aud: "https://api.example", Method: "GET", Path: "/v1/", TTL: 5 * time.Minute,
			OnPending: func(id, _ string) { pending <- id }})
		got <- p
		errc <- err
	}()
	id := <-pending
	if code, _, e := w.as(t, "owner.key", "", "decide", id, "approve", "--narrow", "permit.path=/v1/repos/"); code != 0 {
		t.Fatal(code, e)
	}
	p := <-got
	if err := <-errc; err != nil || p.Body.Path != "/v1/repos/" {
		t.Fatalf("%+v %v", p.Body, err)
	}
	if code, _, e := w.as(t, "owner.key", "", "decide", id, "approve", "--narrow", "nope=x"); code == 0 || !strings.Contains(e, "no dimension") {
		t.Fatal(code, e)
	}
}

// trust verify --permit works offline: a valid permit verifies, and the
// output says single use is not checked there.
func TestVerifyPermitWorksOfflineAndSaysItCannotCheckSingleUse(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "keys.json")
	os.WriteFile(pubPath, trust.Pins{{Pub: priv.Public().(ed25519.PublicKey), Scope: trust.KindScope(trust.ScopePermit)}}.JSON(), 0o644)
	now := time.Now()
	hdr, err := trust.SignPermit(priv, trust.PermitBody{V: 2, Kind: "permit", ID: "0123456789abcdef", Aud: "https://api.example:443", Method: "GET",
		Path: "/v1/", NotBefore: now.UTC().Format(time.RFC3339), NotAfter: now.Add(time.Minute).UTC().Format(time.RFC3339), Nonce: strings.Repeat("ab", 16)})
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := runCLI([]string{"trust", "verify", "--keys", pubPath, "--permit", hdr, "--aud", "https://api.example", "--path", "/v1/x"}, strings.NewReader(""), &out, &errb)
	if code != 0 || !strings.Contains(out.String(), `"nonce"`) || !strings.Contains(errb.String(), "single use cannot be checked offline") {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
}

func TestServeWarnsThatTheAgentRunsAsTheUserItServesUnlessSilenced(t *testing.T) {
	if w := sameUserWarning(&trust.Agent{}, AgentConfig{}); !strings.Contains(w, "The safe setup") || !strings.Contains(w, "same_user_ok") {
		t.Fatalf("no warning, or one that names neither the setup nor the switch: %q", w)
	}
	if w := sameUserWarning(&trust.Agent{}, AgentConfig{SameUserOK: true}); w != "" {
		t.Fatalf("same_user_ok did not silence it: %q", w)
	}
	if w := sameUserWarning(&trust.Agent{RequesterUIDs: []int{4242}}, AgentConfig{}); w != "" {
		t.Fatalf("a separate-user agent was warned: %q", w)
	}
}

// With the agent as another user (--agent-user, TRUST_AGENT_USER), the CLI
// believes a socket directory only that user owns, and nobody else can
// write: its own directory is not the agent's.
func TestTheCLIRefusesASocketDirectoryTheAgentsUserDoesNotOwn(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root owns the directory either way")
	}
	w := newCLIWorld(t)
	if code, _, e := w.as(t, "owner.key", "", "pending", "--agent-user", "0"); code == 0 || !strings.Contains(e, "not the agent's 0") {
		t.Fatalf("a directory of uid %d believed for an agent of uid 0: %d %s", os.Getuid(), code, e)
	}
	for in, want := range map[string]int{"0": 0, "root": 0, strconv.Itoa(os.Getuid()): os.Getuid()} {
		if got, named, err := agentUID(linkOpts{agentUser: in}, nil); err != nil || got != want || !named {
			t.Errorf("--agent-user %s: %d %v", in, got, err)
		}
	}
	if _, _, err := agentUID(linkOpts{agentUser: "no-such-user-xyz"}, nil); err == nil {
		t.Error("an unknown user name")
	}
	if uid, named, _ := agentUID(linkOpts{}, nil); named || uid != os.Getuid() {
		t.Error("no agent user named: this uid, private directory")
	}
}
