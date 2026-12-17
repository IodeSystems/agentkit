package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// captureStderr points exec's notices at a buffer for the test.
func captureStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	execStderr = &b
	t.Cleanup(func() { execStderr = os.Stderr })
	return &b
}

// A deployed exec.json with only the old trust_pub loads it as ONE key
// scoped to runs, with no other limit: the run grant runs, exec says so
// once, and that pin honours nothing else the key signs.
func TestALegacyTrustPubVerifiesARunGrantSaysSoOnceAndRefusesEveryOtherKind(t *testing.T) {
	tg := newTarget(t)
	tg.useLegacy(t)
	id := tg.approved(t)
	errb := captureStderr(t)
	if o := execGrant(tg.cfg, id, tg.deps()); o.State != "ok" || tg.ran != 1 {
		t.Fatalf("a legacy pin's run: %+v", o)
	}
	if n := strings.Count(errb.String(), "legacy"); n != 1 || !strings.Contains(errb.String(), "trust pubkey") || !strings.Contains(errb.String(), `"keys"`) {
		t.Fatalf("the notice (%d): %q", n, errb.String())
	}
	pins, legacy, err := execPins(tg.cfg)
	if err != nil || !legacy || len(pins) != 1 || pins[0].Scope.String() != `{"allow":[{"kind":"run"}]}` {
		t.Fatalf("%+v %v %v", pins, legacy, err)
	}
	// The same key signing the other kinds: none is honoured by this pin.
	k := tg.a.Hooks().Keys.(keys).run().(ed25519.PrivateKey)
	ph, _ := trust.SignPermit(k, trust.PermitBody{V: 2, Kind: "permit", ID: "0123456789abcdef", Aud: "https://a.example:443", Method: "GET",
		Path: "/", NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T18:01:00Z", Nonce: strings.Repeat("ab", 16)})
	if _, err := trust.ParsePermit(pins, ph); !errors.Is(err, trust.ErrOutOfScope) {
		t.Errorf("a permit under the legacy pin: %v", err)
	}
	pg, _ := trust.SignProfileGrant(k, trust.ProfileGrantBody{V: 2, Kind: "profile", ID: "g", Host: "h", Box: "i/b",
		Changes: []trust.Change{{Dimension: "L0.override.limits.allow", Kind: trust.Exact, Ask: "x", Approved: "x"}}, NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T19:00:00Z"})
	if _, _, err := trust.ParseProfileGrant(pins, pg); !errors.Is(err, trust.ErrOutOfScope) {
		t.Errorf("a profile grant under the legacy pin: %v", err)
	}
	b := trust.ProposalBody{V: 2, Kind: "proposal", Key: trust.KeyID(k.Public().(ed25519.PublicKey)), ID: "0123456789abcdef", Requester: "r", Name: "x",
		ArgsSHA256: trust.SHA256Hex([]byte("{}")), SummarySHA256: trust.SHA256Hex(nil), IssuedAt: "2026-12-13T18:00:00Z", Nonce: strings.Repeat("ab", 16)}
	c := b.Canonical()
	adm := base64.RawURLEncoding.EncodeToString(c) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k, append([]byte(trust.DomainProposal), c...)))
	if _, _, err := trust.ParseAdmission(pins, adm); !errors.Is(err, trust.ErrOutOfScope) {
		t.Errorf("an admission under the legacy pin: %v", err)
	}
}

func TestAnExecConfigWithBothKeysAndTrustPubIsRefused(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	tg.cfg.TrustPub = filepath.Join(t.TempDir(), "trust.pub")
	if o := execGrant(tg.cfg, id, tg.deps()); tg.ran != 0 || !strings.Contains(o.Error, "both") {
		t.Fatalf("%+v", o)
	}
	if err := tg.cfg.Validate(trust.ExecValidation{}); err == nil || !strings.Contains(err.Error(), "both") {
		t.Fatalf("Validate: %v", err)
	}
	empty := trust.Pins{}
	tg.cfg.TrustPub, tg.cfg.Keys = "", &empty
	if o := execGrant(tg.cfg, id, tg.deps()); tg.ran != 0 || !strings.Contains(o.Error, "empty") {
		t.Fatalf("%+v", o)
	}
}

// exec.json's keys parse strictly, in the pin format trust pubkey prints.
func TestExecJSONKeysAreThePinFormatAndAreStrict(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pins := trust.Pins{{Pub: k.Public().(ed25519.PublicKey), Scope: trust.KindScope(trust.ScopeRun)}}
	var c trust.ExecConfig
	if err := json.Unmarshal([]byte(`{"url":"unix:///x","trust_link":"0000000000000000000000000000000000000000000000000000000000000000","keys":`+string(mustJSON(t, pins))+`}`), &c); err != nil || c.Keys == nil || len(*c.Keys) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if err := json.Unmarshal([]byte(`{"keys":[{"pub":"`+base64.StdEncoding.EncodeToString(pins[0].Pub)+`","scope":{"allow":[{"kind":"run","sudo":true}]}}]}`), &c); err == nil {
		t.Fatal("an unknown scope field")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What this host pins decides, not what trust says the key may do: the
// grant is trust's own, signed by its run key (scoped to every run by
// trust), and refused here by a narrower pin.
func TestExecRefusesAGrantOutsideItsPinnedScope(t *testing.T) {
	for name, scope := range map[string]string{
		"a run as a user the pin does not allow": `{"allow":[{"kind":"run","run_as":["nobody-else"]}]}`,
		"a window over the pin's max_ttl":        `{"allow":[{"kind":"run","max_ttl":"1m"}]}`,
		"a host the pin denies":                  `{"allow":[{"kind":"run"}],"deny":[{"kind":"run","hosts":["targ*"]}]}`,
		"a pin for permits only":                 `{"allow":[{"kind":"permit"}]}`,
		"an empty scope":                         `{}`,
	} {
		tg := newTarget(t)
		id := tg.approved(t)
		(*tg.cfg.Keys)[0].Scope = trust.MustParseScope(scope)
		o := execGrant(tg.cfg, id, tg.deps())
		if tg.ran != 0 || o.State != "error" || !strings.Contains(o.Error, "outside the signing key's pinned scope") {
			t.Errorf("%s: ran %d: %+v", name, tg.ran, o)
		}
	}
}

func TestExecRefusesAGrantByAKeyItDoesNotPin(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pins := trust.Pins{{Pub: other.Public().(ed25519.PublicKey), Scope: trust.AllScope()}}
	tg.cfg.Keys = &pins
	o := execGrant(tg.cfg, id, tg.deps())
	if tg.ran != 0 || o.State != "error" || !strings.Contains(o.Error, "not pinned") {
		t.Fatalf("ran %d: %+v", tg.ran, o)
	}
}

// The legacy notice is once per HOST: every run's stderr goes back in its
// result, and the same line in each is noise. The first run says it and
// leaves the marker next to the used record; the next run is silent.
func TestTheLegacyNoticeIsPrintedOncePerHostNotOnEveryRun(t *testing.T) {
	tg := newTarget(t)
	tg.useLegacy(t)
	errb := captureStderr(t)
	if o := execGrant(tg.cfg, tg.approved(t), tg.deps()); o.State != "ok" {
		t.Fatalf("first run: %+v", o)
	}
	if !strings.Contains(errb.String(), "legacy") {
		t.Fatalf("the first legacy run says nothing: %q", errb.String())
	}
	marker := filepath.Join(filepath.Dir(tg.cfg.Used), legacyMarker)
	if fi, err := os.Stat(marker); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the marker: %v %v", fi, err)
	}
	errb.Reset()
	if o := execGrant(tg.cfg, tg.approved(t), tg.deps()); o.State != "ok" || tg.ran != 2 {
		t.Fatalf("second run: %+v", o)
	}
	if errb.Len() != 0 {
		t.Fatalf("the second legacy run repeats the notice: %q", errb.String())
	}
}

// A marker that cannot be written leaves the notice on every run (toward
// telling the admin), and the run is not refused for it. A directory others
// can write is not trusted to hold the marker: one planted there would
// silence the notice.
func TestAnUnwritableMarkerDirStillPrintsTheLegacyNotice(t *testing.T) {
	tg := newTarget(t)
	tg.useLegacy(t)
	errb := captureStderr(t)
	dir := filepath.Dir(tg.cfg.Used)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(tg.cfg.Used, nil, 0o600)
	if os.Geteuid() != 0 { // root writes through a 0500 directory
		os.Chmod(dir, 0o500)
		for range 2 {
			errb.Reset()
			sayLegacyOnce(tg.cfg)
			if !strings.Contains(errb.String(), "legacy") {
				t.Fatalf("a read-only marker dir: %q", errb.String())
			}
		}
		os.Chmod(dir, 0o700)
	}
	// Others can write it, and a marker is there already: still said, and
	// the run is refused by the used record's own check, not by the marker.
	os.Chmod(dir, 0o777)
	os.WriteFile(filepath.Join(dir, legacyMarker), nil, 0o600)
	errb.Reset()
	o := execGrant(tg.cfg, tg.approved(t), tg.deps())
	if !strings.Contains(errb.String(), "legacy") {
		t.Fatalf("a planted marker in a dir others can write silenced it: %q", errb.String())
	}
	if !strings.Contains(o.Error, "writable by others") || tg.ran != 0 {
		t.Fatalf("the run: %+v", o)
	}
	os.Chmod(dir, 0o700)
}

// A config with "keys" never prints the notice, and leaves no marker.
func TestAKeysConfigNeverPrintsTheLegacyNotice(t *testing.T) {
	tg := newTarget(t)
	errb := captureStderr(t)
	for range 2 {
		if o := execGrant(tg.cfg, tg.approved(t), tg.deps()); o.State != "ok" {
			t.Fatalf("%+v", o)
		}
	}
	if strings.Contains(errb.String(), "legacy") {
		t.Fatalf("a keys config: %q", errb.String())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(tg.cfg.Used), legacyMarker)); !os.IsNotExist(err) {
		t.Fatalf("a keys config left a marker: %v", err)
	}
}
