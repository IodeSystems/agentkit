package keypart

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// testdata/trust_js.json is iodesystems/trust's OWN output: its web
// split.mjs and device.mjs, unchanged, run by node from
// testdata/trust_js.gen.mjs with a deterministic getRandomValues (the
// provenance field names trust's commit). A deal (public package, part 1,
// parts 2 and 3 as text), the stateSplit its server would store for it,
// and part 2 sealed in both device modes with fixed secrets.
type trustJS struct {
	KeyID      string            `json:"key_id"`
	Public     json.RawMessage   `json:"public"`
	Part1      string            `json:"part1"`
	Parts      map[string]string `json:"parts"`
	StateSplit json.RawMessage   `json:"state_split"`
	PRFSalt    []byte            `json:"prf_salt"`
	Device     struct {
		Cred      string       `json:"cred"`
		PRF       []byte       `json:"prf"`
		Wrap      []byte       `json:"wrap"`
		DeviceKey []byte       `json:"device_key"`
		Share2    []byte       `json:"share2"`
		PRFRecord DeviceRecord `json:"prf_record"`
		DevRecord DeviceRecord `json:"device_record"`
	} `json:"device"`
}

func loadTrustJS(t *testing.T) (trustJS, Public) {
	t.Helper()
	b, err := os.ReadFile("testdata/trust_js.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx trustJS
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	var pub Public
	if err := json.Unmarshal(fx.Public, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.MinisignID, err = ParseMinisignID(fx.KeyID); err != nil {
		t.Fatal(err)
	}
	return fx, pub
}

// A part saved by trust's page reads here, checks against its package,
// and writes back BYTE FOR BYTE: a password manager's copy moves either
// way.
func TestPartTextIsTrustsByteForByte(t *testing.T) {
	fx, pub := loadTrustJS(t)
	for _, n := range []string{"2", "3"} {
		p, err := ReadPart(strings.NewReader("  " + fx.Parts[n] + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Check(pub); err != nil {
			t.Fatalf("part %s: %v", n, err)
		}
		var out bytes.Buffer
		if err := WritePart(&out, p); err != nil {
			t.Fatal(err)
		}
		if out.String() != fx.Parts[n]+"\n" {
			t.Fatalf("part %s: written\n%s\nnot trust's\n%s", n, out.String(), fx.Parts[n])
		}
	}
}

// Part 3's text checked as if it were part 2 (its share relabelled), or a
// part of another key, fails naming what it is.
func TestPartCheckNamesTheMistake(t *testing.T) {
	fx, pub := loadTrustJS(t)
	p3, _ := ReadPart(strings.NewReader(fx.Parts["3"]))
	p3.n = 2
	if err := p3.Check(pub); err == nil || !strings.Contains(err.Error(), "its share is part 3") {
		t.Fatalf("relabelled part 3: %v", err)
	}
	other, _, _ := dealT(t)
	p2, _ := ReadPart(strings.NewReader(fx.Parts["2"]))
	if err := p2.Check(other); err == nil || !strings.Contains(err.Error(), "not of key") {
		t.Fatalf("another key: %v", err)
	}
}

// Part 2 (or 3) given where part 1 goes is refused BY NAME, and part 1
// itself is accepted.
func TestAcceptHostPartRefusesPart2ByName(t *testing.T) {
	fx, pub := loadTrustJS(t)
	p1, _ := base64.StdEncoding.DecodeString(fx.Part1)
	if _, err := AcceptHostPart(pub, p1); err != nil {
		t.Fatal(err)
	}
	_, err := AcceptHostPart(pub, fx.Device.Share2)
	if !errors.Is(err, ErrPartMisplaced) || !strings.Contains(err.Error(), "part 2 of key "+fx.KeyID) || !strings.Contains(err.Error(), "device") {
		t.Fatalf("part 2 as part 1: %v", err)
	}
	p3, _ := ReadPart(strings.NewReader(fx.Parts["3"]))
	if _, err := AcceptHostPart(pub, p3.share[:]); !errors.Is(err, ErrPartMisplaced) || !strings.Contains(err.Error(), "part 3") {
		t.Fatalf("part 3 as part 1: %v", err)
	}
}

// trust-root's part 1 moves unchanged: the stateSplit iodesystems/trust
// stores imports as an active key, and its part 1 signs with the page's
// part 2 under the original key.
func TestImportTrustSplitSignsWithTrustsPart2(t *testing.T) {
	fx, pub := loadTrustJS(t)
	k, err := ImportTrustSplit(fx.StateSplit, fx.KeyID, "")
	if err != nil {
		t.Fatal(err)
	}
	if !k.Active || k.Mode != ModeGenerate || k.By != "carl" || k.KeyID() != pub.KeyID() || k.Created.IsZero() {
		t.Fatalf("imported: %+v", k)
	}
	p2, _ := ReadPart(strings.NewReader(fx.Parts["2"]))
	msg := append([]byte(trust.DomainGrant), `{"v":2}`...)
	r, err := newHostRound(k.Public, k.Part)
	if err != nil {
		t.Fatal(err)
	}
	mine, share, err := p2.SignRound(k.Public, r.commitment(), msg)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := r.finish(mine, share, msg)
	if err != nil || !ed25519.Verify(pub.Group, msg, sig) {
		t.Fatalf("imported part 1 + trust's part 2: %v", err)
	}
}

// A part is never encoded or printed by accident.
func TestPartsRefuseToBeEncodedAndPrintRedacted(t *testing.T) {
	fx, pub := loadTrustJS(t)
	p2, _ := ReadPart(strings.NewReader(fx.Parts["2"]))
	p1, _ := base64.StdEncoding.DecodeString(fx.Part1)
	h, _ := AcceptHostPart(pub, p1)
	for _, v := range []any{p2, h, struct{ P *Part }{p2}, map[string]*HostPart{"x": h}} {
		if _, err := json.Marshal(v); !errors.Is(err, ErrSecret) {
			t.Fatalf("json.Marshal(%T): %v", v, err)
		}
	}
	shareB64 := base64.StdEncoding.EncodeToString(p2.share[:])
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		for _, v := range []any{p2, h} {
			s := fmt.Sprintf(f, v)
			if !strings.Contains(s, "(secret)") || strings.Contains(s, shareB64) || strings.Contains(s, fmt.Sprintf("%x", p2.share[:4])) {
				t.Fatalf("%s of %T printed %q", f, v, s)
			}
		}
	}
}

// The part text from a reader only: damaged, part 1's, or not a part at
// all are refused without echoing it.
func TestReadPartRefusals(t *testing.T) {
	fx, _ := loadTrustJS(t)
	for name, in := range map[string]string{
		"not a part": "hello",
		"damaged":    fx.Parts["2"][:len(fx.Parts["2"])-3],
		"huge":       PartPrefix + strings.Repeat("A", 5000),
	} {
		if _, err := ReadPart(strings.NewReader(in)); err == nil {
			t.Fatalf("%s: read", name)
		} else if strings.Contains(err.Error(), fx.Parts["2"][20:40]) {
			t.Fatalf("%s: the error echoes the text", name)
		}
	}
	j, _ := json.Marshal(partJSON{V: 1, Key: fx.KeyID, Part: 1, Share: fx.Part1})
	if _, err := ReadPart(strings.NewReader(PartPrefix + base64.RawURLEncoding.EncodeToString(j))); !errors.Is(err, ErrPartMisplaced) {
		t.Fatalf("part 1's text: %v", err)
	}
}

// A part pasted into a free-text field is named; the raw scalar of part
// 2 in base64 is named too; a long token that is no part is trust's
// refusal; a sentence passes.
func TestRefusePartNamesWhichPart(t *testing.T) {
	fx, pub := loadTrustJS(t)
	cases := map[string]string{
		"looks fine to me " + fx.Parts["2"]:                           "part 2 of key " + fx.KeyID,
		"backup: " + fx.Parts["3"] + " ok":                            "part 3 of key " + fx.KeyID,
		"x " + base64.StdEncoding.EncodeToString(fx.Device.Share2):    "part 2 of key " + fx.KeyID,
		"x " + base64.RawURLEncoding.EncodeToString(fx.Device.Share2): "part 2 of key " + fx.KeyID,
		"part one " + fx.Part1:                                        "part 1 of key " + fx.KeyID,
	}
	for in, want := range cases {
		err := RefusePart("reason", in, pub)
		if !errors.Is(err, ErrPartMisplaced) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), fx.Parts["2"][15:40]) {
			t.Fatalf("%q: %v", in[:20], err)
		}
	}
	if err := RefusePart("reason", "token "+strings.Repeat("aB", 30), pub); !errors.Is(err, trust.ErrReasonSecret) {
		t.Fatalf("a long token: %v", err)
	}
	if err := RefusePart("reason", "approved: release v0.53.0, sha 4f2a9c", pub); err != nil {
		t.Fatal(err)
	}
}
