package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testLink = "0101010101010101010101010101010101010101010101010101010101010101"

// An exec-link.json written for cmd/trust's exec (hz's shape: keys, allow,
// timeout, max_output, host_key) parses field for field, and writing it
// back gives the same JSON (the scope in its normal form, as a pin is
// written): the type moved, its encoding did not.
func TestParseExecConfigReadsAnExistingExecLinkJSONFieldForField(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	file := fmt.Sprintf(`{"url":"wss://trust.example.com/link","trust_link":"%s",`+
		`"keys":[{"pub":"%s","scope":{"allow":[{"kind":"run","run_as":["deploy","root"],"max_ttl":"1h0m0s"}]}}],`+
		`"used":"/var/lib/trust/used","names":["hz","hz.example.com"],"host_key":"/etc/trust/host-link.key",`+
		`"secrets_dir":"/etc/trust/secrets","timeout":"30m","max_output":32768,"key_list":"/etc/trust/kl.json","queue":"/var/lib/trust/queue",`+
		`"allow":{"run_as":["root","deploy"],"secrets":["NPM_TOKEN"],"max_grant_life":"15m"}}`,
		testLink, base64.StdEncoding.EncodeToString(pub))
	c, err := ParseExecConfig([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if c.URL != "wss://trust.example.com/link" || c.TrustLink != testLink || c.Keys == nil || len(*c.Keys) != 1 ||
		c.Used != "/var/lib/trust/used" || c.HostKey != "/etc/trust/host-link.key" || c.SecretsDir != "/etc/trust/secrets" ||
		c.Timeout != "30m" || c.MaxOutput != 32768 || c.KeyList != "/etc/trust/kl.json" || c.Queue != "/var/lib/trust/queue" || len(c.Names) != 2 ||
		c.Allow.MaxGrantLife != "15m" || len(c.Allow.RunAs) != 2 || c.Allow.Secrets[0] != "NPM_TOKEN" {
		t.Fatalf("%+v", c)
	}
	var back, want map[string]any
	b, _ := json.Marshal(c)
	json.Unmarshal(b, &back)
	json.Unmarshal([]byte(file), &want)
	if fmt.Sprint(back) != fmt.Sprint(want) {
		t.Fatalf("round trip:\n%s\n%s", b, file)
	}
	if b, _ := json.Marshal(ExecConfig{}); string(b) != `{"url":"","trust_link":""}` {
		t.Fatalf("an empty config writes %s", b)
	}
}

// A field exec does not know is refused, at any depth exec decodes
// strictly: a typo in a cap is not read as no cap.
func TestParseExecConfigRefusesAnUnknownField(t *testing.T) {
	for _, f := range []string{
		`{"url":"u","trust_link":"` + testLink + `","alow":{}}`,
		`{"url":"u","trust_link":"` + testLink + `","allow":{"run_ass":["root"]}}`,
		`{"url":"u","trust_link":"` + testLink + `","keys":[{"pub":"AAAA","scope":{"allow":[{"kind":"run","sudo":true}]}}]}`,
		`not json`,
	} {
		if _, err := ParseExecConfig([]byte(f)); err == nil {
			t.Errorf("parsed %s", f)
		}
	}
}

// Defaults reads nothing of the machine: the names come from the hostname
// the caller passes (full and short), and with "" stay empty for Validate
// to refuse.
func TestExecConfigDefaultsTakeTheHostnameAndReadNothing(t *testing.T) {
	c := ExecConfig{URL: "u", TrustLink: testLink, MaxOutput: 1 << 30}
	c.Defaults("web1.example.com")
	if c.TrustPub != ExecDefaultTrustPub || c.Used != ExecDefaultUsed || c.HostKey != ExecDefaultHostKey ||
		c.KeyList != "/etc/trust/keylist.json" || c.Timeout != ExecDefaultTimeout || c.MaxOutput != MaxOutput ||
		strings.Join(c.Names, ",") != "web1.example.com,web1" {
		t.Fatalf("%+v", c)
	}
	if err := c.Validate(ExecValidation{}); err != nil {
		t.Fatal(err)
	}
	keys := Pins{}
	k := ExecConfig{URL: "u", TrustLink: testLink, Keys: &keys, HostKey: "/srv/trust/h.key", Names: []string{"given"}}
	k.Defaults("ignored")
	if k.TrustPub != "" || k.KeyList != "/srv/trust/keylist.json" || strings.Join(k.Names, ",") != "given" {
		t.Fatalf("%+v", k)
	}
	n := ExecConfig{URL: "u", TrustLink: testLink}
	n.Defaults("")
	if err := n.Validate(ExecValidation{}); err == nil || !strings.Contains(err.Error(), "names") {
		t.Fatalf("no names: %v", err)
	}
}

// Validate refuses each value exec could not run by, naming the field.
func TestExecConfigValidateNamesTheBadField(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	one := Pins{{Pub: pub, Scope: KindScope(ScopeRun)}}
	empty := Pins{}
	ok := func() ExecConfig {
		c := ExecConfig{URL: "unix:///run/trust.sock", TrustLink: testLink, Keys: &one}
		c.Defaults("h")
		return c
	}
	if err := ok().Validate(ExecValidation{}); err != nil {
		t.Fatal(err)
	}
	for want, f := range map[string]func(*ExecConfig){
		"url":                   func(c *ExecConfig) { c.URL = "" },
		"trust_link: trust's":   func(c *ExecConfig) { c.TrustLink = "" },
		"not a hex X25519":      func(c *ExecConfig) { c.TrustLink = "00" },
		"not a hex X25519 key ": func(c *ExecConfig) { c.TrustLink = strings.Repeat("zz", 32) },
		"both":                  func(c *ExecConfig) { c.TrustPub = "/etc/trust/trust.pub" },
		"is empty":              func(c *ExecConfig) { c.Keys = &empty },
		"timeout":               func(c *ExecConfig) { c.Timeout = "soon" },
		`timeout "0s"`:          func(c *ExecConfig) { c.Timeout = "0s" },
		"names":                 func(c *ExecConfig) { c.Names = []string{"h", ""} },
		"queue":                 func(c *ExecConfig) { c.Queue = "var/lib/trust/queue" },
		"allow.run_as":          func(c *ExecConfig) { c.Allow.RunAs = []string{"Root"} },
		"allow.secrets":         func(c *ExecConfig) { c.Allow.Secrets = []string{"LD_PRELOAD"} },
		"allow.max_grant_life":  func(c *ExecConfig) { c.Allow.MaxGrantLife = "forever" },
	} {
		c := ok()
		f(&c)
		if err := c.Validate(ExecValidation{}); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// A writer validates the file it will write, defaults left out: Validate
// checks a defaulted COPY, changes nothing in c (no field, no shared
// slice), and gives the same answer before Defaults as after it.
func TestExecConfigValidateChangesNothingAndHoldsBeforeAndAfterDefaults(t *testing.T) {
	raw := `{"url":"unix:///run/trust.sock","trust_link":"` + testLink + `","allow":{"run_as":["root"]}}`
	c, err := ParseExecConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(ExecValidation{Hostname: "web1.example.com"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(c); string(b) != raw {
		t.Fatalf("Validate changed the config: %s", b)
	}
	if err := c.Validate(ExecValidation{}); err == nil || !strings.Contains(err.Error(), "names") {
		t.Fatalf("no names and no hostname: %v", err)
	}
	bad := c
	bad.Timeout = "soon"
	d := bad
	d.Defaults("h")
	for _, x := range []ExecConfig{bad, d} {
		if err := x.Validate(ExecValidation{Hostname: "h"}); err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("a bad timeout, defaulted or not: %v", err)
		}
	}
	d = c
	d.Defaults("h")
	if err := d.Validate(ExecValidation{}); err != nil {
		t.Fatalf("after Defaults: %v", err)
	}
}

// RequireQueue refuses a config with no queue (a host driven by --drain);
// without it, no queue is valid (sudo-only), and a relative one is refused
// either way.
func TestExecConfigRequireQueueRefusesAConfigWithNone(t *testing.T) {
	c := ExecConfig{URL: "u", TrustLink: testLink, Names: []string{"h"}}
	if err := c.Validate(ExecValidation{}); err != nil {
		t.Fatalf("sudo-only, no queue: %v", err)
	}
	if err := c.Validate(ExecValidation{RequireQueue: true}); err == nil || !strings.Contains(err.Error(), "queue: none") {
		t.Fatalf("RequireQueue with none: %v", err)
	}
	c.Queue = "/var/lib/dun-acp-trust/queue"
	if err := c.Validate(ExecValidation{RequireQueue: true}); err != nil {
		t.Fatal(err)
	}
	c.Queue = "queue"
	if err := c.Validate(ExecValidation{RequireQueue: true}); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("a relative queue: %v", err)
	}
}

// connect_to changes only where exec dials, so it must not be a name a
// resolver could answer for, nor sit beside a url it does not apply to.
func TestExecConfigConnectToTakesALiteralAddressBesideAWSSURLOnly(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	one := Pins{{Pub: pub, Scope: KindScope(ScopeRun)}}
	cfg := func(url, to string) ExecConfig {
		return ExecConfig{URL: url, ConnectTo: to, TrustLink: testLink, Keys: &one, Names: []string{"h"}}
	}
	const wss = "wss://trust.example.com/link"
	for _, to := range []string{"127.0.0.1:18443", "[::1]:18443", "localhost:18443", ""} {
		if err := cfg(wss, to).Validate(ExecValidation{}); err != nil {
			t.Errorf("%q: %v", to, err)
		}
	}
	for to, want := range map[string]string{
		"trust.example.com:443": "literal IP or localhost",
		"evil.localhost:443":    "literal IP or localhost",
		"127.0.0.1":             "host:port",
		"127.0.0.1:0":           "1..65535",
		"127.0.0.1:65536":       "1..65535",
		"127.0.0.1:https":       "1..65535",
	} {
		if err := cfg(wss, to).Validate(ExecValidation{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want %q, got %v", to, want, err)
		}
	}
	if err := cfg("unix:///run/trust.sock", "127.0.0.1:18443").Validate(ExecValidation{}); err == nil || !strings.Contains(err.Error(), "wss://") {
		t.Errorf("unix url with connect_to: %v", err)
	}
}
