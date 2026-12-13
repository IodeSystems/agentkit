package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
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

type keys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
}

func (k keys) X25519() securelink.Identity { return k.x }
func (k keys) Signer() crypto.Signer       { return k.s }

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

// authClaimer is trust's side, in-process, as host h.
type authClaimer struct {
	a *trust.Authority
	h trust.HostRecord
}

func (c authClaimer) ClaimRun(ctx context.Context, id string) (trust.RunClaim, error) {
	return c.a.ClaimRun(ctx, c.h, id)
}
func (c authClaimer) ReportRun(ctx context.Context, id, token string, res trust.LiftResult) error {
	return c.a.ReportRun(ctx, c.h, id, token, res)
}

type target struct {
	cfg   ExecConfig
	a     *trust.Authority
	h     trust.HostRecord
	me    *user.User
	ran   int
	mu    sync.Mutex
	claim func(trust.RunClaim) trust.RunClaim // tamper with what trust sent
	run   func(runSpec) trust.LiftResult
}

func newTarget(t *testing.T) *target {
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
	tg.a, err = trust.NewAuthority(trust.Hooks{Keys: keys{x, s}, Hosts: trust.NewMemHosts(tg.h), Store: trust.NewMemStore(), Policy: standing{},
		Approver: standing{}, Secrets: secretMap{"TOKEN": "tok-s3cr3t-value-42"}, Runner: standing{}, Audit: standing{}, SigningPub: s.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	tg.cfg = ExecConfig{URL: "unix:///unused", TrustLink: hex.EncodeToString(x.Public), TrustPub: filepath.Join(dir, "trust.pub"),
		Used: filepath.Join(dir, "lib", "used"), Names: []string{"target"}, HostKey: filepath.Join(dir, "host.key"), Timeout: "1m", MaxOutput: 4096}
	os.WriteFile(tg.cfg.TrustPub, []byte(trust.PubText(s.Public().(ed25519.PublicKey))), 0o644)
	os.WriteFile(tg.cfg.HostKey, []byte(hostKeyHeader+hex.EncodeToString(hk.Private)+"\n"), 0o600)
	return tg
}

func (tg *target) deps() execDeps {
	return execDeps{
		dial: func(context.Context, ExecConfig, securelink.Identity, trust.TrustKeys) (claimer, error) {
			return tamper{authClaimer{tg.a, tg.h}, tg.claim}, nil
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
	replay.dial = func(context.Context, ExecConfig, securelink.Identity, trust.TrustKeys) (claimer, error) {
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
	os.WriteFile(p, []byte(`{"url":"unix:///x","trust_link":"00"}`), 0o644)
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
	os.WriteFile(p, []byte(`{"url":"unix:///x","trust_link":"00","names":["h"]}`), 0o644)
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
	os.WriteFile(tg.cfg.Used, nil, 0o666)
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
	cfg := ExecConfig{HostKey: filepath.Join(dir, "host.key"), Names: []string{"h"}}
	victim := filepath.Join(dir, "victim")
	os.Symlink(victim, cfg.HostKey)
	var out strings.Builder
	if err := initHostKey(cfg, &out); err == nil || !strings.Contains(err.Error(), "a link;") {
		t.Fatalf("init wrote through a link: %v", err)
	}
	if _, err := os.Stat(victim); err == nil {
		t.Fatal("the link's target was created")
	}
	os.Remove(cfg.HostKey)
	if err := initHostKey(cfg, &out); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(cfg.HostKey)
	if err := initHostKey(cfg, &out); err != nil {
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
	if err := initHostKey(cfg, &out); err == nil {
		t.Fatal("init wrote over a key created meanwhile")
	}
	if b, _ := os.ReadFile(cfg.HostKey); string(b) != "planted\n" {
		t.Fatalf("%q", b)
	}
	beforeCreate = func() {}
	os.WriteFile(cfg.HostKey, []byte("garbage\n"), 0o600)
	if err := initHostKey(cfg, &out); err == nil {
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
		script:  "printf '%s|' \"$1\" \"$2\"; echo\nenv | cut -d= -f1 | sort | tr '\\n' ' '; echo\nif read -r x; then echo READ; else echo NOSTDIN; fi\necho \"t=$TOKEN\"\nexit 3\n"}
	res := runScript(sp)
	lines := strings.Split(res.Stdout, "\n")
	if res.ExitCode != 3 || lines[0] != "a b|$(id)|" {
		t.Fatalf("%+v", res)
	}
	for _, k := range strings.Fields(lines[1]) {
		switch k {
		case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TRUST_GRANT", "TOKEN", "PWD", "SHLVL", "_":
		default:
			t.Errorf("env has %s", k)
		}
	}
	if lines[2] != "NOSTDIN" || lines[3] != "t=***" || strings.Contains(res.Stdout, "s3cr3t") {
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
