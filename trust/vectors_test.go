package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
)

type vectors struct {
	Key struct {
		Seed string `json:"ed25519_seed_hex"`
		Pub  string `json:"ed25519_public_base64"`
	}
	Grants struct {
		OK           []struct{ Name, Canonical, Signature string } `json:"ok"`
		NotCanonical []struct{ Name, Canonical, Signature string } `json:"not_canonical"`
		NoDomain     string                                        `json:"no_domain_signature"`
	}
	Permits struct {
		OK []struct {
			Canonical, Header string
			Check             struct {
				Aud, Method, Now string
				Allowed          []string `json:"allowed_paths"`
				Refused          []string `json:"refused_paths"`
			}
		}
	}
	Aud struct {
		Accept [][2]string
		Refuse []string
	}
	Paths     struct{ Accept, Refuse []string }
	Narrowing struct {
		Refused []Change `json:"refused"`
		Allowed []Change `json:"allowed"`
	}
	ZeroDH struct {
		Priv   string   `json:"x25519_private_hex"`
		Points []string `json:"low_order_points_hex"`
	} `json:"zero_dh"`
}

func loadVectors(t testing.TB) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/trust-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func vecKey(t testing.TB, v vectors) ed25519.PrivateKey {
	seed, _ := hex.DecodeString(v.Key.Seed)
	k := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)) != v.Key.Pub {
		t.Fatal("the vector key's public half")
	}
	return k
}

// Grants the live trust server's code signed verify here, and signing the
// same grant here gives the same bytes and signature.
func TestGrantsSignedByTrustsOwnCodeVerifyAndReproduce(t *testing.T) {
	v := loadVectors(t)
	k := vecKey(t, v)
	pub := k.Public().(ed25519.PublicKey)
	for _, g := range v.Grants.OK {
		sig, _ := base64.StdEncoding.DecodeString(g.Signature)
		got, err := ParseRunGrant(pinAll(pub), []byte(g.Canonical), sig)
		if err != nil {
			t.Fatalf("%s: %v", g.Name, err)
		}
		canon, sig2, err := SignRunGrant(k, got)
		if err != nil || string(canon) != g.Canonical || !bytes.Equal(sig, sig2) {
			t.Fatalf("%s: re-signing gave other bytes", g.Name)
		}
	}
}

func TestGrantsNotInTheCanonicalEncodingAreRefusedEvenWithAGoodSignature(t *testing.T) {
	v := loadVectors(t)
	pub := vecKey(t, v).Public().(ed25519.PublicKey)
	if len(v.Grants.NotCanonical) < 8 {
		t.Fatal("vectors missing")
	}
	for _, g := range v.Grants.NotCanonical {
		sig, _ := base64.StdEncoding.DecodeString(g.Signature)
		if _, err := ParseRunGrant(pinAll(pub), []byte(g.Canonical), sig); err == nil {
			t.Errorf("%s: accepted %s", g.Name, g.Canonical)
		}
	}
	sig, _ := base64.StdEncoding.DecodeString(v.Grants.NoDomain)
	if _, err := ParseRunGrant(pinAll(pub), []byte(v.Grants.OK[0].Canonical), sig); err == nil {
		t.Error("a signature without the domain was read as a grant's")
	}
}

// trust's TestGrantCanonical, in its expectations, at v2 (the key field).
func TestGrantCanonicalIsStructOrderNoSpacesNoHTMLEscapingListsNeverNull(t *testing.T) {
	g := RunGrant{V: 2, Kind: "run", Key: "ed25519:0011223344556677", ID: "00112233445566778899aabbccddeeff", ScriptSHA256: strings.Repeat("ab", 32),
		Host: "hz", RunAs: "root", Args: []string{"<a&b>", "x\ny"}, NotBefore: "2026-12-13T18:00:00Z",
		NotAfter: "2026-12-13T18:10:00Z", Nonce: strings.Repeat("0f", 16)}
	want := `{"v":2,"kind":"run","key":"ed25519:0011223344556677","id":"00112233445566778899aabbccddeeff","script_sha256":"` + strings.Repeat("ab", 32) +
		`","host":"hz","run_as":"root","args":["<a&b>","x\ny"],"secrets":[],"not_before":"2026-12-13T18:00:00Z","not_after":"2026-12-13T18:10:00Z","nonce":"` +
		strings.Repeat("0f", 16) + `"}`
	if got := string(g.Canonical()); got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

func TestAGrantOfAnotherKindVersionOrNonceIsRefused(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pub := k.Public().(ed25519.PublicKey)
	base := RunGrant{V: 2, Kind: "run", ID: randomHex(16), ScriptSHA256: ScriptSHA256("x"), Host: "box", RunAs: "root",
		NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T18:10:00Z", Nonce: randomHex(16)}
	for name, mod := range map[string]func(*RunGrant){
		"kind": func(g *RunGrant) { g.Kind = "policy" }, "v1": func(g *RunGrant) { g.V = 1 }, "short nonce": func(g *RunGrant) { g.Nonce = "x" },
		"bad host": func(g *RunGrant) { g.Host = "a b" }, "bad user": func(g *RunGrant) { g.RunAs = "Root" },
		"bad time": func(g *RunGrant) { g.NotAfter = "soon" }, "bad secret": func(g *RunGrant) { g.Secrets = []string{"lower"} },
	} {
		g := base
		mod(&g)
		c, s, _ := SignRunGrant(k, g)
		if _, err := ParseRunGrant(pinAll(pub), c, s); err == nil {
			t.Errorf("%s: accepted %s", name, c)
		}
	}
}

func TestPermitVectorsVerifyAndEveryRefusedPathIsRefused(t *testing.T) {
	v := loadVectors(t)
	k := vecKey(t, v)
	pub := k.Public().(ed25519.PublicKey)
	for _, p := range v.Permits.OK {
		b, err := ParsePermit(pinAll(pub), p.Header)
		if err != nil || string(b.Canonical()) != p.Canonical {
			t.Fatalf("%v %s", err, b.Canonical())
		}
		h, _ := SignPermit(k, b)
		if h != p.Header {
			t.Fatal("re-signing gave another header")
		}
		now, _ := time.Parse(time.RFC3339, p.Check.Now)
		for _, path := range p.Check.Allowed {
			seen := func(string, time.Time) bool { return true }
			if _, err := VerifyPermit(pinAll(pub), p.Header, p.Check.Aud, p.Check.Method, path, now, seen); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		for _, path := range p.Check.Refused {
			if _, err := VerifyPermit(pinAll(pub), p.Header, p.Check.Aud, p.Check.Method, path, now, func(string, time.Time) bool { return true }); err == nil {
				t.Errorf("%s: allowed", path)
			}
		}
		once := map[string]bool{}
		seen := func(n string, _ time.Time) bool { f := !once[n]; once[n] = true; return f }
		if _, err := VerifyPermit(pinAll(pub), p.Header, p.Check.Aud, "GET", "/v1/thing/", now, seen); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyPermit(pinAll(pub), p.Header, p.Check.Aud, "GET", "/v1/thing/", now, seen); err == nil {
			t.Error("a replayed nonce")
		}
		for name, c := range map[string]struct {
			aud, method string
			now         time.Time
		}{
			"another aud":    {"https://svc.example:8443", "GET", now},
			"another method": {p.Check.Aud, "POST", now},
			"expired":        {p.Check.Aud, "GET", now.Add(time.Hour)},
			"too early":      {p.Check.Aud, "GET", now.Add(-time.Hour)},
		} {
			if _, err := VerifyPermit(pinAll(pub), p.Header, c.aud, c.method, "/v1/thing/", c.now, func(string, time.Time) bool { return true }); err == nil {
				t.Errorf("%s: allowed", name)
			}
		}
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		if _, err := ParsePermit(pinAll(other.Public().(ed25519.PublicKey)), p.Header); err == nil {
			t.Error("another key's permit")
		}
	}
}

func TestAPermitWhosePathWasNotNormalisedAtIssueIsRefusedAtTheService(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	b := PermitBody{V: 2, Kind: "permit", ID: randomHex(16), Aud: "https://a.b:443", Method: "GET", Path: "/a/../admin/",
		NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T18:05:00Z", Nonce: randomHex(16)}
	h, _ := SignPermit(k, b)
	if _, err := ParsePermit(pinAll(k.Public().(ed25519.PublicKey)), h); err == nil {
		t.Fatal("a signed permit with a .. path")
	}
}

func TestPathAndAudNormalisationVectors(t *testing.T) {
	v := loadVectors(t)
	for _, p := range v.Paths.Accept {
		if got, err := NormalizePath(p); err != nil || got != p {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range v.Paths.Refuse {
		if _, err := NormalizePath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	for _, a := range v.Aud.Accept {
		if got, err := NormalizeAud(a[0]); err != nil || got != a[1] {
			t.Errorf("%q: %q %v", a[0], got, err)
		}
	}
	for _, a := range v.Aud.Refuse {
		if _, err := NormalizeAud(a); err == nil {
			t.Errorf("%q accepted", a)
		}
	}
}

func TestNarrowingVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Narrowing.Refused {
		if err := c.Within(); !errors.Is(err, ErrWidening) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range v.Narrowing.Allowed {
		if err := c.Within(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestZeroDHVectorsAreRefused(t *testing.T) {
	v := loadVectors(t)
	priv, _ := hex.DecodeString(v.ZeroDH.Priv)
	k, err := securelink.KeypairFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range v.ZeroDH.Points {
		b, _ := hex.DecodeString(p)
		var pt [32]byte
		copy(pt[:], b)
		if _, err := k.DH(pt); err == nil {
			t.Errorf("low-order point %s gave a key", p)
		}
	}
}

func FuzzParseRunGrant(f *testing.F) {
	v := loadVectors(f)
	k := vecKey(f, v)
	pub := k.Public().(ed25519.PublicKey)
	for _, g := range append(v.Grants.OK, v.Grants.NotCanonical...) {
		f.Add([]byte(g.Canonical))
	}
	f.Fuzz(func(t *testing.T, canon []byte) {
		// Signed here, so the parser's checks (not the signature) are
		// what is fuzzed: whatever it accepts must be canonical and
		// re-sign to the same bytes.
		sig := ed25519.Sign(k, append([]byte(DomainGrant), canon...))
		g, err := ParseRunGrant(pinAll(pub), canon, sig)
		if err != nil {
			return
		}
		if !bytes.Equal(g.Canonical(), canon) {
			t.Fatalf("accepted non-canonical %q", canon)
		}
		if CheckRunFields("x", g.Host, g.RunAs, g.Args, g.Secrets) != nil {
			t.Fatalf("accepted bad fields %q", canon)
		}
	})
}

func FuzzParsePermit(f *testing.F) {
	v := loadVectors(f)
	k := vecKey(f, v)
	pub := k.Public().(ed25519.PublicKey)
	for _, p := range v.Permits.OK {
		f.Add([]byte(p.Canonical))
		f.Add([]byte(strings.Replace(p.Canonical, "/v1/thing/", "/v1/../x/", 1)))
		f.Add([]byte(strings.Replace(p.Canonical, `"v":1,`, `"v": 1,`, 1)))
	}
	f.Fuzz(func(t *testing.T, canon []byte) {
		sig := ed25519.Sign(k, append([]byte(DomainPermit), canon...))
		h := base64.RawURLEncoding.EncodeToString(canon) + "." + base64.RawURLEncoding.EncodeToString(sig)
		b, err := ParsePermit(pinAll(pub), h)
		if err != nil {
			return
		}
		if !bytes.Equal(b.Canonical(), canon) {
			t.Fatalf("accepted non-canonical %q", canon)
		}
		if _, err := NormalizePath(b.Path); err != nil {
			t.Fatalf("accepted path %q", b.Path)
		}
	})
}
