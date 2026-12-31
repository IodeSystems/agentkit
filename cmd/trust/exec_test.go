package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// ── an in-process trust for exec ──

// keys is the vault's shape: a run key, and s for permits, profile
// grants and proposals. g, when set, replaces the run key (an external
// one, say).
type keys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
	g crypto.Signer
}

func (k keys) X25519() securelink.Identity { return k.x }

// run is the run key: g, else one derived from s.
func (k keys) run() crypto.Signer {
	if k.g != nil {
		return k.g
	}
	seed := sha256.Sum256(append([]byte("test grant key\n"), k.s.Seed()...))
	return ed25519.NewKeyFromSeed(seed[:])
}

func (k keys) Signing() []trust.SigningKey {
	return []trust.SigningKey{{Signer: k.run(), Scope: trust.VaultRunScope}, {Signer: k.s, Scope: trust.VaultSigningScope}}
}

func (k keys) runPub() ed25519.PublicKey { return k.run().Public().(ed25519.PublicKey) }

type standing struct{}

func (standing) Standing(context.Context, trust.Request) (trust.Decision, bool) {
	return trust.Decision{Verdict: trust.Approve, By: "test"}, true
}
func (standing) Askable(context.Context, trust.Request) error          { return nil }
func (standing) NeedsFresh(context.Context, trust.Request) bool        { return false }
func (standing) Notify(context.Context, trust.Request) error           { return nil }
func (standing) Submit(context.Context, trust.Request) (string, error) { return "", nil }
func (standing) Record(context.Context, trust.Event) error             { return nil }

type secretMap map[string]string

func (s secretMap) Get(_ context.Context, ref string, _ trust.Requester, _ string) (map[string]string, time.Time, error) {
	v, ok := s[ref]
	if !ok {
		return nil, time.Time{}, errors.New("no such secret")
	}
	return map[string]string{ref: v}, time.Time{}, nil
}

// authClaimer is trust's side, in-process, as host h; with ring, each
// claim and report carries its pin report, as a Client's does.
type authClaimer struct {
	a    *trust.Authority
	h    trust.HostRecord
	ring *trust.KeyRing
}

func (c authClaimer) report(ctx context.Context) {
	if c.ring != nil {
		if err := c.a.ReportPins(ctx, c.h, c.ring.Report(time.Now())); err != nil {
			panic(err)
		}
	}
}

func (c authClaimer) ClaimRun(ctx context.Context, id string) (trust.RunClaim, error) {
	c.report(ctx)
	return c.a.ClaimRun(ctx, c.h, id, trust.ClaimOptions{OpenSealed: true, Exec: execInfo()}) // the exec under test opens boxes and names itself, as the real Client does
}
func (c authClaimer) ReportRun(ctx context.Context, id, token string, res trust.LiftResult) error {
	c.report(ctx)
	return c.a.ReportRun(ctx, c.h, id, token, res)
}

type target struct {
	cfg   trust.ExecConfig
	a     *trust.Authority
	h     trust.HostRecord
	me    *user.User
	ran   int
	mu    sync.Mutex
	claim func(trust.RunClaim) trust.RunClaim // tamper with what trust sent
	x, hk securelink.Keypair                  // trust's link key, the target's host key
	run   func(runSpec) trust.LiftResult
}

func newTarget(t *testing.T, hooks ...func(*trust.Hooks)) *target {
	t.Helper()
	dir := tdir(t)
	x, _ := securelink.GenerateKeypair()
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := securelink.GenerateKeypair()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	tg := &target{me: me, h: trust.HostRecord{Name: "target", Pub: hk.PublicKey()}}
	h := trust.Hooks{Keys: keys{x: x, s: s}, Hosts: trust.NewMemHosts(tg.h), Store: trust.NewMemStore(), Policy: standing{},
		Approver: standing{}, Secrets: secretMap{"TOKEN": "tok-s3cr3t-value-42"}, Runner: standing{}, Audit: standing{}}
	for _, f := range hooks {
		f(&h)
	}
	tg.x, tg.hk = x, hk
	tg.a, err = trust.NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	// The pin is trust's run keys with their scopes (trust pubkey's):
	// never the permit key s, which may sign no run.
	pins := trust.Pins{{Pub: h.Keys.(keys).runPub(), Scope: trust.VaultRunScope}}
	tg.cfg = trust.ExecConfig{URL: "unix:///unused", TrustLink: hex.EncodeToString(x.Public), Keys: &pins,
		Used: filepath.Join(dir, "lib", "used"), Names: []string{"target"}, HostKey: filepath.Join(dir, "host.key"), Timeout: "1m", MaxOutput: 4096}
	os.WriteFile(tg.cfg.HostKey, []byte(hostKeyHeader+hex.EncodeToString(hk.Private)+"\n"), 0o600)
	return tg
}

// useLegacy switches tg's exec.json to the legacy pin: no "keys", a
// trust_pub file holding the run key.
func (tg *target) useLegacy(t *testing.T) {
	t.Helper()
	pub := (*tg.cfg.Keys)[0].Pub
	tg.cfg.Keys = nil
	tg.cfg.TrustPub = filepath.Join(filepath.Dir(tg.cfg.HostKey), "trust.pub")
	if err := os.WriteFile(tg.cfg.TrustPub, []byte(trust.PubText(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (tg *target) deps() execDeps {
	return execDeps{
		dial: func(_ context.Context, _ trust.ExecConfig, _ securelink.Identity, pin trust.TrustKeys) (claimer, error) {
			return tamper{authClaimer{tg.a, tg.h, pin.Ring}, tg.claim}, nil
		},
		lookup: user.Lookup,
		now:    time.Now,
		run: func(sp runSpec) trust.LiftResult {
			tg.mu.Lock()
			tg.ran++
			tg.mu.Unlock()
			if tg.run != nil {
				return tg.run(sp)
			}
			return trust.LiftResult{Stdout: "ran\n"}
		},
	}
}

type tamper struct {
	claimer
	f func(trust.RunClaim) trust.RunClaim
}

func (t tamper) ClaimRun(ctx context.Context, id string) (trust.RunClaim, error) {
	c, err := t.claimer.ClaimRun(ctx, id)
	if err == nil && t.f != nil {
		c = t.f(c)
	}
	return c, err
}

// approved files a run (standing policy approves it) and returns its id.
func (tg *target) approved(t *testing.T, secrets ...string) string {
	t.Helper()
	r, err := tg.a.RequestRun(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}),
		trust.LiftAsk{Host: "target", RunAs: tg.me.Username, Script: "echo hi\n", Args: []string{}, Secrets: secrets})
	if err != nil || r.State != trust.StateApproved {
		t.Fatal(r.State, err)
	}
	return r.ID
}

// ── the tests ──

func TestExecRecordsTheGrantAsUsedBeforeTheScriptStarts(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	tg.run = func(runSpec) trust.LiftResult {
		b, _ := os.ReadFile(tg.cfg.Used)
		if !strings.HasPrefix(string(b), id+" ") {
			t.Errorf("the script started before the use was recorded: %q", b)
		}
		return trust.LiftResult{Stdout: "ok\n"}
	}
	if o := execGrant(tg.cfg, id, tg.deps()); o.State != "ok" || tg.ran != 1 {
		t.Fatalf("%+v", o)
	}
	b, _ := os.ReadFile(tg.cfg.Used)
	if !regexp.MustCompile(`^` + id + ` [0-9a-f]+ \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n$`).Match(b) {
		t.Fatalf("the used line: %q", b)
	}
}

// A claim trust hands out twice (a server bug, a replay of its answer)
// still runs once: the used file is exec's own record.
func TestAReplayedGrantIsRefusedByTheUsedFile(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	var first trust.RunClaim
	tg.claim = func(c trust.RunClaim) trust.RunClaim { first = c; return c }
	if o := execGrant(tg.cfg, id, tg.deps()); o.State != "ok" {
		t.Fatal(o)
	}
	replay := tg.deps()
	replay.dial = func(context.Context, trust.ExecConfig, securelink.Identity, trust.TrustKeys) (claimer, error) {
		return replayed{first}, nil
	}
	if o := execGrant(tg.cfg, id, replay); o.State != "error" || !strings.Contains(o.Error, errUsed.Error()) || tg.ran != 1 {
		t.Fatalf("a replayed grant: %+v (ran %d)", o, tg.ran)
	}
}

type replayed struct{ c trust.RunClaim }

func (r replayed) ClaimRun(context.Context, string) (trust.RunClaim, error) { return r.c, nil }
func (replayed) ReportRun(context.Context, string, string, trust.LiftResult) error {
	return nil
}

// The vault (or any record a user's agent keeps) is not exec's record: a
// grant trust still holds as approved and unclaimed does not run when
// root's used file lists it.
func TestAVaultSayingUnusedDoesNotRunAGrantTheRootUsedFileLists(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	// The agent's view: approved, never claimed.
	if r, _ := tg.a.Status(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}), id); r.State != trust.StateApproved {
		t.Fatal(r.State)
	}
	os.MkdirAll(filepath.Dir(tg.cfg.Used), 0o700)
	os.WriteFile(tg.cfg.Used, []byte(id+" 00 2026-12-13T00:00:00Z\n"), 0o600)
	if o := execGrant(tg.cfg, id, tg.deps()); o.State != "error" || !strings.Contains(o.Error, errUsed.Error()) || tg.ran != 0 {
		t.Fatalf("%+v (ran %d)", o, tg.ran)
	}
}

func TestRecordUseRefusesAnIDOrANonceSeenBefore(t *testing.T) {
	p := filepath.Join(tdir(t), "used")
	now := time.Now()
	if err := recordUse(p, "aaaaaaaaaaaaaaaa", "n1", now); err != nil {
		t.Fatal(err)
	}
	if err := recordUse(p, "aaaaaaaaaaaaaaaa", "n2", now); !errors.Is(err, errUsed) {
		t.Fatalf("the same id, another nonce: %v", err)
	}
	if err := recordUse(p, "bbbbbbbbbbbbbbbb", "n1", now); !errors.Is(err, errUsed) {
		t.Fatalf("another id, the same nonce: %v", err)
	}
	if err := recordUse(p, "bbbbbbbbbbbbbbbb", "n2", now); err != nil {
		t.Fatal(err)
	}
}

func TestAClaimWhoseSecretNamesDifferFromTheGrantsIsRefused(t *testing.T) {
	for name, f := range map[string]func(trust.RunClaim) trust.RunClaim{
		"an added name": func(c trust.RunClaim) trust.RunClaim {
			c.Secrets["LD_PRELOAD"] = "/tmp/evil.so"
			return c
		},
		"a missing name": func(c trust.RunClaim) trust.RunClaim {
			c.Secrets = map[string]string{"OTHER": "x"}
			return c
		},
	} {
		tg := newTarget(t)
		id := tg.approved(t, "TOKEN")
		tg.claim = f
		if o := execGrant(tg.cfg, id, tg.deps()); o.State != "error" || !strings.Contains(o.Error, "exactly the grant's") || tg.ran != 0 {
			t.Errorf("%s: %+v (ran %d)", name, o, tg.ran)
		}
	}
	tg := newTarget(t)
	id := tg.approved(t, "TOKEN")
	var got map[string]string
	tg.run = func(sp runSpec) trust.LiftResult { got = sp.secrets; return trust.LiftResult{} }
	if o := execGrant(tg.cfg, id, tg.deps()); o.State != "ok" || got["TOKEN"] != "tok-s3cr3t-value-42" {
		t.Fatalf("the claim's own secrets: %+v %v", o, got)
	}
}

func TestAsRootOnlyTheDefaultConfigIsRead(t *testing.T) {
	geteuid = func() int { return 0 }
	defer func() { geteuid = os.Geteuid }()
	p := filepath.Join(tdir(t), "exec.json")
	os.WriteFile(p, []byte(`{"url":"unix:///x","trust_link":"0000000000000000000000000000000000000000000000000000000000000000"}`), 0o644)
	if _, err := loadExecConfig(p); err == nil || !strings.Contains(err.Error(), "as root") {
		t.Fatalf("--config as root: %v", err)
	}
	t.Setenv("TRUST_EXEC_CONFIG", p)
	if _, err := loadExecConfig(""); err == nil || strings.Contains(err.Error(), p) {
		t.Fatalf("TRUST_EXEC_CONFIG as root: %v", err)
	}
}

func TestConfigIsReadUnprivilegedAndMustBeOwnedAndNotWritableByOthers(t *testing.T) {
	dir := tdir(t)
	p := filepath.Join(dir, "exec.json")
	os.WriteFile(p, []byte(`{"url":"unix:///x","trust_link":"0000000000000000000000000000000000000000000000000000000000000000","names":["h"]}`), 0o644)
	if c, err := loadExecConfig(p); err != nil || c.URL != "unix:///x" || c.Used != "/var/lib/trust/used" {
		t.Fatal(c, err)
	}
	os.Chmod(p, 0o664)
	if _, err := loadExecConfig(p); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a group-writable config: %v", err)
	}
	os.Chmod(p, 0o644)
	alias := filepath.Join(dir, "alias.json")
	os.Symlink(p, alias)
	if _, err := loadExecConfig(alias); err == nil || !strings.Contains(err.Error(), "a link;") {
		t.Fatalf("a config through a link: %v", err)
	}
	expectedOwner = func() int { return os.Geteuid() + 1 }
	defer func() { expectedOwner = os.Geteuid }()
	if _, err := loadExecConfig(p); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a config of another owner: %v", err)
	}
	if err := owned(dir, false); err == nil {
		t.Fatal("a dir of another owner")
	}
}

func TestTheOwnershipChecksCoverTheKeysTheUsedFileAndSecrets(t *testing.T) {
	tg := newTarget(t)
	tg.useLegacy(t)
	id := tg.approved(t)
	os.Chmod(tg.cfg.TrustPub, 0o666)
	if o := execGrant(tg.cfg, id, tg.deps()); !strings.Contains(o.Error, "writable by others") {
		t.Fatalf("a world-writable trust.pub: %+v", o)
	}
	os.Chmod(tg.cfg.TrustPub, 0o644)
	os.Chmod(tg.cfg.HostKey, 0o640)
	if o := execGrant(tg.cfg, id, tg.deps()); !strings.Contains(o.Error, "0600") {
		t.Fatalf("a group-readable host key: %+v", o)
	}
	os.Chmod(tg.cfg.HostKey, 0o600)
	os.MkdirAll(filepath.Dir(tg.cfg.Used), 0o700)
	os.WriteFile(tg.cfg.Used, nil, 0o600)
	os.Chmod(tg.cfg.Used, 0o666) // explicit: WriteFile's mode is under the umask (022 on macOS)
	if o := execGrant(tg.cfg, id, tg.deps()); !strings.Contains(o.Error, "writable by others") || tg.ran != 0 {
		t.Fatalf("a world-writable used file: %+v", o)
	}
	d := tdir(t)
	os.WriteFile(filepath.Join(d, "TOKEN"), []byte("v\n"), 0o644)
	if _, err := dirSecrets(d)("TOKEN"); err == nil {
		t.Fatal("a secret others can read")
	}
}

func TestExecInitNeverWritesThroughALinkOrOverAKey(t *testing.T) {
	dir := tdir(t)
	cfg := trust.ExecConfig{HostKey: filepath.Join(dir, "host.key"), Names: []string{"h"}}
	victim := filepath.Join(dir, "victim")
	os.Symlink(victim, cfg.HostKey)
	if _, err := initHostKey(cfg); err == nil || !strings.Contains(err.Error(), "a link;") {
		t.Fatalf("init wrote through a link: %v", err)
	}
	if _, err := os.Stat(victim); err == nil {
		t.Fatal("the link's target was created")
	}
	os.Remove(cfg.HostKey)
	if _, err := initHostKey(cfg); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(cfg.HostKey)
	if _, err := initHostKey(cfg); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(cfg.HostKey); string(again) != string(first) {
		t.Fatal("a second init replaced the key")
	}
	// A key that appears between the read and the create is not
	// replaced: the create is O_EXCL.
	os.Remove(cfg.HostKey)
	beforeCreate = func() { os.WriteFile(cfg.HostKey, []byte("planted\n"), 0o600) }
	defer func() { beforeCreate = func() {} }()
	if _, err := initHostKey(cfg); err == nil {
		t.Fatal("init wrote over a key created meanwhile")
	}
	if b, _ := os.ReadFile(cfg.HostKey); string(b) != "planted\n" {
		t.Fatalf("%q", b)
	}
	beforeCreate = func() {}
	os.WriteFile(cfg.HostKey, []byte("garbage\n"), 0o600)
	if _, err := initHostKey(cfg); err == nil {
		t.Fatal("init replaced an unreadable key")
	}
	if fi, _ := os.Stat(cfg.HostKey); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
}

func TestTheScriptGetsArgvACleanEnvNoStdinAndMaskedSecrets(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	me, _ := user.Current()
	t.Setenv("LEAK_ME", "from-the-callers-env")
	sp := runSpec{g: trust.RunGrant{ID: "g1", Args: []string{"a b", "$(id)"}}, u: me, timeout: 30 * time.Second, keep: 4096,
		secrets: map[string]string{"TOKEN": "tok-s3cr3t-value-42"},
		script:  "printf '%s|' \"$1\" \"$2\"; echo\nenv | cut -d= -f1 | sort | tr '\\n' ' '; echo\nif read -r x; then echo READ; else echo NOSTDIN; fi\necho \"t=$TRUST_SECRET_TOKEN u=$TOKEN\"\nexit 3\n"}
	res := runScript(sp)
	lines := strings.Split(res.Stdout, "\n")
	if res.ExitCode != 3 || lines[0] != "a b|$(id)|" {
		t.Fatalf("%+v", res)
	}
	for _, k := range strings.Fields(lines[1]) {
		switch k {
		case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TRUST_GRANT", "TRUST_SECRET_TOKEN", "PWD", "SHLVL", "_":
		default:
			t.Errorf("env has %s", k)
		}
	}
	if lines[2] != "NOSTDIN" || lines[3] != "t=*** u=" || strings.Contains(res.Stdout, "s3cr3t") {
		t.Fatalf("%q", res.Stdout)
	}
}

// tdir is a temp dir as root's would be: not writable by others (a
// umask of 002 makes t.TempDir group-writable, which owned refuses).
func tdir(t *testing.T) string {
	d := t.TempDir()
	os.Chmod(d, 0o755)
	return d
}

// A secret named like one of exec's own variables, or a loader's, never
// reaches the environment, and the fixed values win whichever way the map
// iterates (secreview-3: BASH_ENV ran a file before the approved script;
// PATH shadowed the clean one).
func TestASecretCannotShadowTheCleanEnvOrSetALoaderVariable(t *testing.T) {
	me, _ := user.Current()
	for range 20 { // map order varies: every order must hold
		tok := "TRUST_SECRET_TOKEN"
		env := cleanEnv(me, "g1", map[string]string{"BASH_ENV": "/tmp/hook.sh", "PATH": "/evil", "LD_PRELOAD": "/x.so",
			"HOME": "/evil", "TRUST_GRANT": "forged", "TOKEN": "ok"})
		seen := map[string]string{}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			if _, dup := seen[k]; dup {
				t.Fatalf("%s set twice: %q", k, env)
			}
			seen[k] = v
		}
		if seen["PATH"] == "/evil" || seen["HOME"] == "/evil" || seen["TRUST_GRANT"] != "g1" {
			t.Fatalf("a secret shadowed a fixed variable: %q", env)
		}
		// No secret NAME is ever set (C1): each is TRUST_SECRET_<NAME>.
		for _, k := range []string{"BASH_ENV", "LD_PRELOAD", "TOKEN"} {
			if _, ok := seen[k]; ok {
				t.Fatalf("%s reached the env: %q", k, env)
			}
		}
		if seen["TRUST_SECRET_PATH"] != "/evil" {
			t.Fatalf("a prefixed secret was dropped: %q", env)
		}
		if seen[tok] != "ok" {
			t.Fatalf("an ordinary secret was dropped: %q", env)
		}
	}
	if err := secretNamesOK(map[string]string{"TOKEN": "x", "BASH_ENV": "y"}); err == nil {
		t.Fatal("exec's own check took BASH_ENV")
	}
	if err := secretNamesOK(map[string]string{"TOKEN": "x"}); err != nil {
		t.Fatal(err)
	}
}

// End to end: a run whose secret is named BASH_ENV runs no file before the
// approved script.
func TestBashEnvAsASecretRunsNothingBeforeTheScript(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	dir := t.TempDir()
	hook := filepath.Join(dir, "hook.sh")
	os.WriteFile(hook, []byte("echo HOOK-RAN\n"), 0o644)
	me, _ := user.Current()
	res := runScript(runSpec{g: trust.RunGrant{ID: "0123456789abcdef"}, script: "echo \"approved PATH=$PATH\"", u: me,
		secrets: map[string]string{"BASH_ENV": hook, "PATH": "/tmp/attacker-bin"}, timeout: 10 * time.Second, keep: 65536})
	if strings.Contains(res.Stdout, "HOOK-RAN") || strings.Contains(res.Stdout, "attacker") || !strings.Contains(res.Stdout, "approved PATH=/usr/local/sbin") {
		t.Fatalf("%q", res.Stdout)
	}
}

// The files exec trusts are checked with every directory above them: a
// root 0600 host key in a directory others can write (or one under such
// a directory) is theirs to swap.
func TestExecRefusesItsFilesUnderADirectoryOthersCanWrite(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	base := filepath.Dir(tg.cfg.HostKey)
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o777)
	os.Chmod(open, 0o777)
	inner := filepath.Join(open, "etc")
	os.Mkdir(inner, 0o755)
	key, _ := os.ReadFile(tg.cfg.HostKey)
	for name, p := range map[string]string{"the key's own dir": filepath.Join(open, "host.key"), "a dir above it": filepath.Join(inner, "host.key")} {
		os.WriteFile(p, key, 0o600)
		cfg := tg.cfg
		cfg.HostKey = p
		if o := execGrant(cfg, id, tg.deps()); o.State != "error" || !strings.Contains(o.Error, "writable by others") {
			t.Errorf("%s writable by others: %+v", name, o)
		}
	}
	if err := ownedPath(tg.cfg.HostKey, true); err != nil {
		t.Fatal("the target's own key:", err)
	}
}

// A name trust sends out of band is read from secrets_dir; a server
// cannot use OutOfBand to add a name, or send one both ways.
func TestAnOutOfBandSecretIsReadFromSecretsDirAndOnlyForTheGrantsNames(t *testing.T) {
	g := trust.RunGrant{Secrets: []string{"TOKEN", "NPM"}}
	dir := tdir(t)
	os.WriteFile(filepath.Join(dir, "NPM"), []byte("npm-from-dir\n"), 0o600)
	got, _, err := claimSecrets(g, trust.RunClaim{Secrets: map[string]string{"TOKEN": "t"}, OutOfBand: []string{"NPM"}}, dir, nil)
	if err != nil || got["TOKEN"] != "t" || got["NPM"] != "npm-from-dir" {
		t.Fatal(got, err)
	}
	for name, c := range map[string]trust.RunClaim{
		"an added name": {Secrets: map[string]string{"TOKEN": "t"}, OutOfBand: []string{"NPM", "OTHER"}},
		"both ways":     {Secrets: map[string]string{"TOKEN": "t", "NPM": "x"}, OutOfBand: []string{"NPM"}},
	} {
		if _, _, err := claimSecrets(g, c, dir, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, err := claimSecrets(g, trust.RunClaim{Secrets: map[string]string{"TOKEN": "t"}, OutOfBand: []string{"NPM"}}, "", nil); err == nil {
		t.Fatal("out of band with no secrets_dir")
	}
}

// End to end over /link: an embedder with no SecretStore of its own marks
// every run secret out of band, so the claim that crosses the link carries
// names and no values, and exec reads exactly the grant's names from
// secrets_dir: not a file there the grant does not name, and not a name
// a tampered claim adds.
func TestAnOutOfBandClaimOverTheLinkCarriesNoValuesAndExecReadsOnlyTheGrantsNames(t *testing.T) {
	tg := newTarget(t, func(h *trust.Hooks) {
		h.Secrets = secretMap{} // refuses every ref: nothing may be fetched
		h.RunSecretsOutOfBand = func(context.Context, trust.Request, string) bool { return true }
	})
	srv := &trust.Server{Static: tg.x, Authority: func() (*trust.Authority, error) { return tg.a, nil }}
	ws := httptest.NewServer(srv.HandleWS(securelink.WSOptions{PingEvery: -1}))
	t.Cleanup(ws.Close)
	tg.cfg.URL = "ws://" + strings.TrimPrefix(ws.URL, "http://") + "/link"
	tg.cfg.SecretsDir = tdir(t)
	for n, v := range map[string]string{"TOKEN": "tok-from-dir", "NPM": "npm-from-dir", "EXTRA": "not-granted"} {
		if err := os.WriteFile(filepath.Join(tg.cfg.SecretsDir, n), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var sent []trust.RunClaim
	d := tg.deps()
	d.dial = func(ctx context.Context, cfg trust.ExecConfig, me securelink.Identity, pin trust.TrustKeys) (claimer, error) {
		c, err := trust.Dial(ctx, cfg.URL, me, pin, trust.DialOptions{AllowInsecure: true, WS: securelink.WSOptions{PingEvery: -1}})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { c.Close() })
		return tamper{c, func(c trust.RunClaim) trust.RunClaim {
			sent = append(sent, c)
			if tg.claim != nil {
				c = tg.claim(c)
			}
			return c
		}}, nil
	}
	var got map[string]string
	tg.run = func(sp runSpec) trust.LiftResult { got = sp.secrets; return trust.LiftResult{Stdout: "ok\n"} }

	id := tg.approved(t, "TOKEN", "NPM")
	if o := execGrant(tg.cfg, id, d); o.State != "ok" {
		t.Fatalf("%+v", o)
	}
	if len(sent) != 1 || len(sent[0].Secrets) != 0 || !sent[0].SecretsOutOfBand {
		t.Fatalf("the claim over the link carried values or no out-of-band mark: %+v", sent)
	}
	if len(got) != 2 || got["TOKEN"] != "tok-from-dir" || got["NPM"] != "npm-from-dir" {
		t.Fatalf("the script's secrets: %v", got)
	}

	tg.claim = func(c trust.RunClaim) trust.RunClaim { c.OutOfBand = append(c.OutOfBand, "EXTRA"); return c }
	ran := tg.ran
	id = tg.approved(t, "TOKEN", "NPM")
	if o := execGrant(tg.cfg, id, d); o.State != "error" || !strings.Contains(o.Error, "EXTRA") || tg.ran != ran {
		t.Fatalf("a claim adding EXTRA out of band: %+v (ran %d times)", o, tg.ran-ran)
	}
}

// Revocation is enforced at the claim: exec runs only what a claim hands
// out, so a run revoked after its approval (its grant's signature still
// valid) never runs.
func TestExecRefusesARevokedRunWhoseGrantIsStillValid(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	r, _ := tg.a.Get(t.Context(), id)
	if _, err := trust.ParseRunGrant(tg.a.Pins(), r.GrantCanon, r.GrantSig); err != nil {
		t.Fatal("the grant should still verify:", err)
	}
	if err := tg.a.Revoke(t.Context(), id, "carl"); err != nil {
		t.Fatal(err)
	}
	o := execGrant(tg.cfg, id, tg.deps())
	if tg.ran != 0 || o.State != "error" || !strings.Contains(o.Error, "revoked") {
		t.Fatalf("ran %d: %+v", tg.ran, o)
	}
}
