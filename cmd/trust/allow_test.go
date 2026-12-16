package main

// allow_test.go: exec-link.json's "allow" (iodesystems/trust's host caps,
// ported) and the fixed root path the cut-over needs.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// Each allow field refuses a grant past it, with trust's meaning, and
// permits one within it. The grant is trust's own (GrantTTL, 10m), signed
// by a pinned key whose scope allows it: only the host's allow refuses.
func TestExecAllowRefusesAGrantPastEachFieldAndPermitsOneWithinIt(t *testing.T) {
	me := func(tg *target) string { return tg.me.Username }
	for _, c := range []struct {
		name    string
		allow   func(tg *target) trust.ExecAllow
		secrets []string
		refused string // "" = runs
	}{
		{"run_as not listed", func(tg *target) trust.ExecAllow { return trust.ExecAllow{RunAs: []string{"nobody-else"}} }, nil, "allow.run_as"},
		{"run_as listed", func(tg *target) trust.ExecAllow { return trust.ExecAllow{RunAs: []string{"nobody-else", me(tg)}} }, nil, ""},
		{"a secret not listed", func(*target) trust.ExecAllow { return trust.ExecAllow{Secrets: []string{"OTHER"}} }, []string{"TOKEN"}, "does not allow secret TOKEN"},
		{"the secret listed", func(*target) trust.ExecAllow { return trust.ExecAllow{Secrets: []string{"OTHER", "TOKEN"}} }, []string{"TOKEN"}, ""},
		{"no secret under a secrets list", func(*target) trust.ExecAllow { return trust.ExecAllow{Secrets: []string{"OTHER"}} }, nil, ""},
		{"a life over max_grant_life", func(*target) trust.ExecAllow { return trust.ExecAllow{MaxGrantLife: "9m59s"} }, nil, "allows at most 9m59s"},
		{"a life at max_grant_life", func(*target) trust.ExecAllow { return trust.ExecAllow{MaxGrantLife: trust.GrantTTL.String()} }, nil, ""},
		{"an empty allow", func(*target) trust.ExecAllow { return trust.ExecAllow{} }, []string{"TOKEN"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tg := newTarget(t)
			id := tg.approved(t, c.secrets...)
			tg.cfg.Allow = c.allow(tg)
			if err := tg.cfg.Allow.Validate(); err != nil {
				t.Fatal(err)
			}
			o := execGrant(tg.cfg, id, tg.deps())
			if c.refused == "" {
				if o.State != "ok" || tg.ran != 1 {
					t.Fatalf("within the allow: %+v (ran %d)", o, tg.ran)
				}
				return
			}
			// trust's exit: state error (exit code 2), "refused: ...", nothing run, nothing recorded.
			if o.State != "error" || !strings.HasPrefix(o.Error, "refused: ") || !strings.Contains(o.Error, c.refused) || tg.ran != 0 {
				t.Fatalf("past the allow: %+v (ran %d)", o, tg.ran)
			}
			if stateExit(trust.State(o.State), false) != exitError {
				t.Fatalf("exit %d", stateExit(trust.State(o.State), false))
			}
			if _, err := os.Stat(tg.cfg.Used); !os.IsNotExist(err) {
				t.Fatalf("a refused grant reached the used record: %v", err)
			}
		})
	}
}

// A bad allow fails at load, not at the first grant: a duration that is
// not one (or not positive), a name that is not one, a name twice.
func TestABadAllowFailsAtLoad(t *testing.T) {
	for allow, want := range map[string]string{
		`{"max_grant_life":"forever"}`:          "allow.max_grant_life",
		`{"max_grant_life":"0s"}`:               "allow.max_grant_life",
		`{"max_grant_life":"-5m"}`:              "allow.max_grant_life",
		`{"max_grant_life":"15"}`:               "allow.max_grant_life",
		`{"run_as":["Root"]}`:                   "allow.run_as",
		`{"run_as":["root","deploy","root"]}`:   "listed twice",
		`{"secrets":["lower"]}`:                 "allow.secrets",
		`{"secrets":["LD_PRELOAD"]}`:            "not a reserved one",
		`{"secrets":["A_TOKEN","B","A_TOKEN"]}`: "listed twice",
		`{"secrets":["X"],"bogus":true}`:        "unknown field",
	} {
		p := filepath.Join(tdir(t), "exec-link.json")
		os.WriteFile(p, []byte(`{"url":"unix:///x","trust_link":"0000000000000000000000000000000000000000000000000000000000000000","names":["h"],"allow":`+allow+`}`), 0o644)
		if _, err := loadExecConfig(p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", allow, err, want)
		}
	}
}

// hz's exec.json, as trust's exec reads it, plus the two fields the link
// needs: keys (the pin file trust pubkey prints), allow, timeout and
// max_output all load as written.
func TestHzShapedExecLinkConfigLoads(t *testing.T) {
	tg := newTarget(t)
	pub := base64.StdEncoding.EncodeToString((*tg.cfg.Keys)[0].Pub)
	dir := tdir(t)
	p := filepath.Join(dir, "exec-link.json")
	cfg := fmt.Sprintf(`{
  "url": "wss://trust.example.com/link",
  "trust_link": "%s",
  "names": ["hz", "hz.example.com"],
  "host_key": "/etc/trust/host-link.key",
  "keys": [{"pub": "%s", "scope": {"allow": [{"kind": "run", "run_as": ["root", "deploy"], "max_ttl": "1h"}]}}],
  "allow": {"run_as": ["root", "deploy"], "secrets": ["ZITADEL_ADMIN_PAT", "NPM_TOKEN"], "max_grant_life": "15m"},
  "timeout": "30m",
  "max_output": 32768
}
`, tg.cfg.TrustLink, pub)
	os.WriteFile(p, []byte(cfg), 0o644)
	c, err := loadExecConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.URL != "wss://trust.example.com/link" || c.Timeout != "30m" || c.MaxOutput != 32768 || c.Keys == nil || len(*c.Keys) != 1 ||
		!(*c.Keys)[0].Pub.Equal((*tg.cfg.Keys)[0].Pub) || c.Used != "/var/lib/trust/used" || c.KeyList != "/etc/trust/keylist.json" {
		t.Fatalf("%+v", c)
	}
	if want := (trust.ExecAllow{RunAs: []string{"root", "deploy"}, Secrets: []string{"ZITADEL_ADMIN_PAT", "NPM_TOKEN"}, MaxGrantLife: "15m"}); fmt.Sprint(c.Allow) != fmt.Sprint(want) {
		t.Fatalf("allow %+v", c.Allow)
	}
	// The same block round-trips in trust's JSON shape (omitzero: no allow, no key).
	b, _ := json.Marshal(trust.ExecConfig{})
	if strings.Contains(string(b), "allow") {
		t.Fatalf("an empty allow is written: %s", b)
	}
}

// As root only /etc/trust/exec-link.json is read: not trust's exec.json
// beside it (its url is trust's HTTP base), not a --config, not
// TRUST_EXEC_CONFIG, not another file of that name.
func TestAsRootOnlyExecLinkJSONIsAccepted(t *testing.T) {
	geteuid = func() int { return 0 }
	defer func() { geteuid = os.Geteuid }()
	if defaultExecConfig != "/etc/trust/exec-link.json" {
		t.Fatalf("the root path is %s", defaultExecConfig)
	}
	other := filepath.Join(tdir(t), "exec-link.json")
	os.WriteFile(other, []byte(`{"url":"unix:///x","trust_link":"0000000000000000000000000000000000000000000000000000000000000000","names":["h"]}`), 0o644)
	for _, p := range []string{"/etc/trust/exec.json", other} {
		if _, err := loadExecConfig(p); err == nil || err.Error() != "as root, the config is /etc/trust/exec-link.json only" {
			t.Errorf("%s as root: %v", p, err)
		}
	}
	t.Setenv("TRUST_EXEC_CONFIG", other)
	// The default is the fixed path: whatever is (not) there, the error names
	// it and never the environment's.
	if _, err := loadExecConfig(""); err == nil || !strings.Contains(err.Error(), "/etc/trust/exec-link.json") || strings.Contains(err.Error(), other) {
		t.Fatalf("the default as root: %v", err)
	}
	if _, err := loadExecConfig(defaultExecConfig); err != nil && strings.Contains(err.Error(), "as root") {
		t.Fatalf("the fixed path itself as root: %v", err)
	}
}

// The used record is shared with iodesystems/trust's exec: a line it wrote
// (its format, `%s %s %s\n` of id, nonce, RFC3339 UTC) refuses a grant by
// id or by nonce here, and the line exec adds is in that format after it.
func TestTheUsedRecordSharedWithTrustsExecRefusesBySameIDOrNonce(t *testing.T) {
	trustLine := func(id, nonce string) string { // trust's recordUse, exec.go at 5f904ec
		return fmt.Sprintf("%s %s %s\n", id, nonce, "2026-12-14T09:30:00Z")
	}
	tg := newTarget(t)
	os.MkdirAll(filepath.Dir(tg.cfg.Used), 0o700)
	fixture := trustLine("00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100")
	os.WriteFile(tg.cfg.Used, []byte(fixture), 0o600)

	// A grant runs, its line appended after trust's in the same format.
	a := tg.approved(t)
	var first trust.RunClaim
	tg.claim = func(c trust.RunClaim) trust.RunClaim { first = c; return c }
	if o := execGrant(tg.cfg, a, tg.deps()); o.State != "ok" || tg.ran != 1 {
		t.Fatalf("%+v", o)
	}
	b, _ := os.ReadFile(tg.cfg.Used)
	ga := grantOf(t, first)
	if !regexp.MustCompile(`^` + regexp.QuoteMeta(fixture) + a + ` ` + ga.Nonce + ` \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n$`).Match(b) {
		t.Fatalf("the used file: %q", b)
	}
	// The same claim again: refused by id.
	replay := tg.deps()
	replay.dial = func(context.Context, trust.ExecConfig, securelink.Identity, trust.TrustKeys) (claimer, error) {
		return replayed{first}, nil
	}
	if o := execGrant(tg.cfg, a, replay); o.State != "error" || !strings.Contains(o.Error, errUsed.Error()) || tg.ran != 1 {
		t.Fatalf("the same id again: %+v (ran %d)", o, tg.ran)
	}
	// A new grant whose nonce trust's exec recorded (under another id): refused by nonce.
	n := tg.approved(t)
	tg.claim = func(c trust.RunClaim) trust.RunClaim {
		f, _ := os.OpenFile(tg.cfg.Used, os.O_WRONLY|os.O_APPEND, 0o600)
		f.WriteString(trustLine("0123456789abcdef0123456789abcdef", grantOf(t, c).Nonce))
		f.Close()
		return c
	}
	if o := execGrant(tg.cfg, n, tg.deps()); o.State != "error" || !strings.Contains(o.Error, errUsed.Error()) || tg.ran != 1 {
		t.Fatalf("the same nonce again: %+v (ran %d)", o, tg.ran)
	}
	// And one whose id trust's exec recorded (with another nonce): refused by id.
	i := tg.approved(t)
	tg.claim = func(c trust.RunClaim) trust.RunClaim {
		f, _ := os.OpenFile(tg.cfg.Used, os.O_WRONLY|os.O_APPEND, 0o600)
		f.WriteString(trustLine(i, "abababababababababababababababab"))
		f.Close()
		return c
	}
	if o := execGrant(tg.cfg, i, tg.deps()); o.State != "error" || !strings.Contains(o.Error, errUsed.Error()) || tg.ran != 1 {
		t.Fatalf("the same id from trust's exec: %+v (ran %d)", o, tg.ran)
	}
}

func grantOf(t *testing.T, c trust.RunClaim) trust.RunGrant {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(c.Grant)
	if err != nil {
		t.Fatal(err)
	}
	var g trust.RunGrant
	if err := json.Unmarshal(b, &g); err != nil || g.Nonce == "" {
		t.Fatalf("%v %+v", err, g)
	}
	return g
}
