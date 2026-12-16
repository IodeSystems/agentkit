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
	if err := c.Validate(); err != nil {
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
	if err := n.Validate(); err == nil || !strings.Contains(err.Error(), "names") {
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
	if err := ok().Validate(); err != nil {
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
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
