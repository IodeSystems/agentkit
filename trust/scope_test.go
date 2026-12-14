package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTheScopeParserIsStrictAndItsCanonicalFormIsStable(t *testing.T) {
	for _, bad := range []string{
		`{"allow":[{"kind":"run","colour":"red"}]}`,            // unknown field
		`{"allow":[{"kind":"sign"}]}`,                          // unknown kind
		`{"allow":[{"kind":"run","aud":["https://a.b:443"]}]}`, // another kind's limit
		`{"allow":[{"kind":"*","run_as":["root"]}]}`,           // * takes no limit
		`{"deny":[{"kind":"run","run_as":[]}]}`,                // an empty deny list never hits
		`{"deny":[{"kind":"run","max_ttl":"1m"}]}`,             // max_ttl is an allow limit
		`{"allow":[{"kind":"proposal","max_ttl":"1m"}]}`,       // a proposal has no window
		`{"allow":[{"kind":"run","max_ttl":"-1m"}]}`,           // not positive
		`{"allow":[{"kind":"permit","aud":["https://a.b"]}]}`,  // not normalised
		`{"allow":[{"kind":"permit","paths":["/a/../b"]}]}`,    // not a permit path
		`{"allow":[{"kind":"permit","methods":["get"]}]}`,      // not upper-case
		`{"allow":[{"kind":"run","hosts":["a b"]}]}`,           // a space
		`{"allow":[{"kind":"run"}]} {}`,                        // two objects
		`{"rules":[]}`,                                         // not the language
	} {
		if _, err := ParseScope([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	in := `{"deny":[{"kind":"run","run_as":["root","root"]}],"allow":[{"max_ttl":"600s","kind":"run","hosts":["Web-*","db"],"secrets":[]}]}`
	s, err := ParseScope([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"allow":[{"kind":"run","hosts":["db","web-*"],"secrets":[],"max_ttl":"10m0s"}],"deny":[{"kind":"run","run_as":["root"]}]}`
	if s.String() != want {
		t.Fatalf("\n got %s\nwant %s", s, want)
	}
	again, err := ParseScope(s.Canonical())
	if err != nil || again.String() != want {
		t.Fatalf("the canonical form does not round-trip: %s %v", again, err)
	}
}

// run is a run grant subject for the scope checks below.
func runSubj(runAs, host string, secrets []string, ttl time.Duration) subject {
	g := RunGrant{RunAs: runAs, Host: host, Secrets: secrets, NotBefore: "2026-12-13T18:00:00Z",
		NotAfter: time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC).Add(ttl).Format(time.RFC3339)}
	return g.subject()
}

func TestAnEmptyScopeSignsNothing(t *testing.T) {
	for _, s := range []string{`{}`, `{"allow":[]}`, `{"deny":[{"kind":"*"}]}`} {
		sc := MustParseScope(s)
		for _, o := range []subject{runSubj("carl", "hz", nil, time.Minute), {kind: ScopePermit, aud: "https://a:443", method: "GET", path: "/"},
			{kind: ScopeProfile}, {kind: ScopeProposal, name: "x"}} {
			if err := sc.covers(o); !errors.Is(err, ErrOutOfScope) {
				t.Errorf("%s covers %s: %v", s, o.describe, err)
			}
		}
		if len(sc.kinds()) != 0 {
			t.Errorf("%s signs %v", s, sc.kinds())
		}
	}
}

func TestDenyWinsInsideAScopeAndEverythingButThatIsExpressible(t *testing.T) {
	sc := MustParseScope(`{"allow":[{"kind":"*"}],"deny":[{"kind":"run","run_as":["root"]},{"kind":"profile","dimensions":["*.*.secrets.*","mode"]}]}`)
	if err := sc.covers(runSubj("carl", "hz", []string{"NPM"}, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := sc.covers(runSubj("root", "hz", nil, time.Minute)); !errors.Is(err, ErrOutOfScope) || !strings.Contains(err.Error(), "deny rule 0") {
		t.Fatalf("root: %v", err)
	}
	// An allow rule that names root explicitly does not beat the deny.
	sc.Allow = append(sc.Allow, Rule{Kind: ScopeRun, RunAs: []string{"root"}})
	if err := sc.covers(runSubj("root", "hz", nil, time.Minute)); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("an explicit allow beat a deny: %v", err)
	}
	limits := (ProfileGrantBody{Changes: []Change{{Dimension: "L0.override.limits.allow"}}}).subject()
	secrets := (ProfileGrantBody{Changes: []Change{{Dimension: "L0.override.limits.allow"}, {Dimension: "L1.add.secrets.allow#2"}}}).subject()
	if err := sc.covers(limits); err != nil {
		t.Fatal(err)
	}
	if err := sc.covers(secrets); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("a secrets loosening (chunked) under no-secrets: %v", err)
	}
	// A chunk index is not part of the dimension a literal pattern names.
	lit := MustParseScope(`{"allow":[{"kind":"profile","dimensions":["L*.override.limits.allow"]}]}`)
	if err := lit.covers((ProfileGrantBody{Changes: []Change{{Dimension: "L0.override.limits.allow#3"}}}).subject()); err != nil {
		t.Fatalf("a chunked dimension: %v", err)
	}
	if !sc.MaySign(ScopeRun) || !sc.MaySign(ScopeProfile) {
		t.Fatal("a deny with limits removed a whole kind")
	}
}

func TestAllowRulesCheckEveryLimitAndEverySecret(t *testing.T) {
	sc := MustParseScope(`{"allow":[{"kind":"run","run_as":["deploy"],"hosts":["web-*"],"secrets":["NPM_*"],"max_ttl":"10m"}]}`)
	for name, c := range map[string]struct {
		o  subject
		ok bool
	}{
		"in":                 {runSubj("deploy", "WEB-1", []string{"NPM_TOKEN"}, 10*time.Minute), true},
		"no secrets":         {runSubj("deploy", "web-1", nil, time.Minute), true},
		"another user":       {runSubj("root", "web-1", nil, time.Minute), false},
		"another host":       {runSubj("deploy", "db-1", nil, time.Minute), false},
		"one secret outside": {runSubj("deploy", "web-1", []string{"NPM_TOKEN", "AWS_KEY"}, time.Minute), false},
		"over the ttl":       {runSubj("deploy", "web-1", nil, 11*time.Minute), false},
	} {
		if err := sc.covers(c.o); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	none := MustParseScope(`{"allow":[{"kind":"run","secrets":[]}]}`)
	if none.covers(runSubj("x", "h", nil, time.Minute)) != nil || none.covers(runSubj("x", "h", []string{"A"}, time.Minute)) == nil {
		t.Fatal(`"secrets": [] is not "no secrets"`)
	}
	perm := MustParseScope(`{"allow":[{"kind":"permit","aud":["https://api.example:443"],"methods":["GET"],"paths":["/v1/"]}],"deny":[{"kind":"permit","paths":["/v1/admin/"]}]}`)
	p := func(path string) subject {
		return PermitBody{Aud: "https://api.example:443", Method: "GET", Path: path}.subject()
	}
	if perm.covers(p("/v1/x")) != nil || perm.covers(p("/v1/x/")) != nil {
		t.Fatal("a permit within the paths")
	}
	// A prefix permit for /v1/ would reach /v1/admin/: it overlaps the
	// denied prefix, and deny wins.
	if perm.covers(p("/")) == nil || perm.covers(p("/v1/admin/users")) == nil || perm.covers(p("/v1/admin/")) == nil || perm.covers(p("/v1/")) == nil {
		t.Fatal("a permit outside the paths, or overlapping the denied prefix")
	}
	prop := MustParseScope(`{"allow":[{"kind":"proposal","names":["environments.*"]}]}`)
	if prop.covers(ProposalBody{Name: "environments.apply"}.subject()) != nil || prop.covers(ProposalBody{Name: "users.delete"}.subject()) == nil {
		t.Fatal("proposal names")
	}
}

// keyed is a key and a pin of it with scope s.
func keyed(t *testing.T, s string) (ed25519.PrivateKey, Pins) {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k, Pins{{Pub: k.Public().(ed25519.PublicKey), Scope: MustParseScope(s)}}
}

func testGrant(runAs string, ttl time.Duration) RunGrant {
	from := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	return RunGrant{V: 2, Kind: "run", ID: randomHex(16), ScriptSHA256: ScriptSHA256("x"), Host: "hz", RunAs: runAs,
		NotBefore: from.Format(time.RFC3339), NotAfter: from.Add(ttl).Format(time.RFC3339), Nonce: randomHex(16)}
}

func testPermit(aud string, ttl time.Duration) PermitBody {
	from := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	return PermitBody{V: 2, Kind: "permit", ID: randomHex(16), Aud: aud, Method: "GET", Path: "/v1/x",
		NotBefore: from.Format(time.RFC3339), NotAfter: from.Add(ttl).Format(time.RFC3339), Nonce: randomHex(16)}
}

func testProfile(dims ...string) ProfileGrantBody {
	b := ProfileGrantBody{V: 2, Kind: "profile", ID: "g1", Host: "h1", Box: "inst/box-1", NotBefore: "2026-12-13T18:00:00Z", NotAfter: "2026-12-13T19:00:00Z"}
	for _, d := range dims {
		b.Changes = append(b.Changes, Change{Dimension: d, Kind: Exact, Ask: "x", Approved: "x"})
	}
	return b
}

func TestEachVerifierRefusesAKeySigningOutsideItsPinnedScope(t *testing.T) {
	k, pins := keyed(t, `{"allow":[{"kind":"run","run_as":["deploy"],"max_ttl":"10m"},`+
		`{"kind":"permit","aud":["https://api.example:443"],"max_ttl":"5m"},`+
		`{"kind":"profile"},{"kind":"proposal","names":["environments.*"]}],`+
		`"deny":[{"kind":"profile","dimensions":["*.*.secrets.*"]}]}`)
	run := func(g RunGrant) error { c, s, _ := SignRunGrant(k, g); _, err := ParseRunGrant(pins, c, s); return err }
	permit := func(b PermitBody) error { h, _ := SignPermit(k, b); _, err := ParsePermit(pins, h); return err }
	profile := func(b ProfileGrantBody) error {
		s, _ := SignProfileGrant(k, b)
		_, _, err := ParseProfileGrant(pins, s)
		return err
	}
	for name, err := range map[string]error{
		"a run as a user the pin does not allow": run(testGrant("root", time.Minute)),
		"a run over the pin's max_ttl":           run(testGrant("deploy", 11*time.Minute)),
		"a permit for another audience":          permit(testPermit("https://evil.example:443", time.Minute)),
		"a permit over the pin's max_ttl":        permit(testPermit("https://api.example:443", 6*time.Minute)),
		"a profile loosening of secrets":         profile(testProfile("L0.override.limits.allow", "L0.override.secrets.allow")),
	} {
		if !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"a run in scope":     run(testGrant("deploy", 10*time.Minute)),
		"a permit in scope":  permit(testPermit("https://api.example:443", 5*time.Minute)),
		"a profile in scope": profile(testProfile("L0.override.limits.allow")),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An admission outside the pin's names.
	adm := func(name string) error {
		b := ProposalBody{V: 2, Kind: "proposal", Key: KeyID(k.Public().(ed25519.PublicKey)), ID: randomHex(16), Requester: "r", Name: name,
			ArgsSHA256: SHA256Hex([]byte("{}")), SummarySHA256: SHA256Hex(nil), IssuedAt: "2026-12-13T18:00:00Z", Nonce: randomHex(16)}
		c := b.Canonical()
		sig := ed25519.Sign(k, append([]byte(DomainProposal), c...))
		_, _, err := ParseAdmission(pins, base64.RawURLEncoding.EncodeToString(c)+"."+base64.RawURLEncoding.EncodeToString(sig))
		return err
	}
	if err := adm("users.delete"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("an admission outside the names: %v", err)
	}
	if err := adm("environments.apply"); err != nil {
		t.Errorf("an admission in scope: %v", err)
	}
}

func TestEachVerifierRefusesAKeyThatIsNotPinned(t *testing.T) {
	k, _ := keyed(t, `{"allow":[{"kind":"*"}]}`)
	_, pins := keyed(t, `{"allow":[{"kind":"*"}]}`) // another key, pinned for everything
	c, s, _ := SignRunGrant(k, testGrant("root", time.Minute))
	if _, err := ParseRunGrant(pins, c, s); !errors.Is(err, ErrNotPinned) {
		t.Errorf("run: %v", err)
	}
	h, _ := SignPermit(k, testPermit("https://api.example:443", time.Minute))
	if _, err := ParsePermit(pins, h); !errors.Is(err, ErrNotPinned) {
		t.Errorf("permit: %v", err)
	}
	pg, _ := SignProfileGrant(k, testProfile("L0.override.limits.allow"))
	if _, _, err := ParseProfileGrant(pins, pg); !errors.Is(err, ErrNotPinned) {
		t.Errorf("profile: %v", err)
	}
	if _, err := ParseRunGrant(nil, c, s); !errors.Is(err, ErrNotPinned) {
		t.Errorf("no pins at all: %v", err)
	}
}

// The key field is covered by the signature: a body signed by a narrow
// key, relabelled as a broad pinned key's, does not verify by either.
func TestTheSignedKeyIDIsCoveredByTheSignature(t *testing.T) {
	narrow, np := keyed(t, `{"allow":[{"kind":"run","run_as":["deploy"]}]}`)
	_, bp := keyed(t, `{"allow":[{"kind":"*"}]}`)
	pins := append(np, bp...)
	c, s, _ := SignRunGrant(narrow, testGrant("root", time.Minute))
	if _, err := ParseRunGrant(pins, c, s); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("the narrow key's root run: %v", err)
	}
	relabelled := bytes.Replace(c, []byte(KeyID(np[0].Pub)), []byte(KeyID(bp[0].Pub)), 1)
	if bytes.Equal(relabelled, c) {
		t.Fatal("no key field to relabel")
	}
	if _, err := ParseRunGrant(pins, relabelled, s); err == nil || errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("a relabelled grant: %v", err)
	}
}

// Domains still separate the kinds: a key pinned for everything cannot
// have a permit read as a run grant, or a grant's bytes signed under the
// permit domain read as a grant.
func TestCrossDomainReplayIsStillRefusedUnderAScopeOfEverything(t *testing.T) {
	k, pins := keyed(t, `{"allow":[{"kind":"*"}]}`)
	g := testGrant("root", time.Minute)
	g.Key = KeyID(k.Public().(ed25519.PublicKey))
	canon := g.Canonical()
	asPermit := ed25519.Sign(k, append([]byte(DomainPermit), canon...))
	if _, err := ParseRunGrant(pins, canon, asPermit); err == nil {
		t.Fatal("a grant signed under the permit domain")
	}
	h, _ := SignPermit(k, testPermit("https://api.example:443", time.Minute))
	if _, err := ParsePermit(pins, h); err != nil {
		t.Fatalf("the permit as a permit: %v", err)
	}
	if gc, gs, _ := SignRunGrant(k, g); func() error { _, err := ParseRunGrant(pins, gc, gs); return err }() != nil {
		t.Fatal("the grant as a grant")
	}
	c64, s64, _ := strings.Cut(h, ".")
	pc, _ := base64.RawURLEncoding.DecodeString(c64)
	ps, _ := base64.RawURLEncoding.DecodeString(s64)
	if _, err := ParseRunGrant(pins, pc, ps); err == nil {
		t.Fatal("a permit read as a run grant")
	}
	if _, _, err := ParseProfileGrant(pins, h); err == nil {
		t.Fatal("a permit read as a profile grant")
	}
	if _, _, err := ParseAdmission(pins, h); err == nil {
		t.Fatal("a permit read as an admission")
	}
}

func TestPinsParseStrictlyAndRoundTrip(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	p := Pins{{Pub: k.Public().(ed25519.PublicKey), Scope: KindScope(ScopeRun)}}
	got, err := ParsePins(p.JSON())
	if err != nil || len(got) != 1 || !got[0].Pub.Equal(p[0].Pub) || got[0].Scope.String() != `{"allow":[{"kind":"run"}]}` {
		t.Fatalf("%+v %v", got, err)
	}
	pub := base64.StdEncoding.EncodeToString(p[0].Pub)
	for _, bad := range []string{
		`{"keys":[{"pub":"` + pub + `","scope":{},"extra":1}]}`,
		`{"keys":[{"pub":"` + pub + `"}]}`,
		`{"keys":[{"pub":"AAAA","scope":{}}]}`,
		`{"keys":[{"pub":"` + pub + `","scope":{}},{"pub":"` + pub + `","scope":{}}]}`,
		`{"keys":[{"pub":"` + pub + `","scope":{"allow":[{"kind":"nope"}]}}]}`,
	} {
		if _, err := ParsePins([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// keysWorld is a world whose keys are given: a server-held key and an
// external one, each with a scope.
func keysWorld(t *testing.T, ks ...SigningKey) *world {
	t.Helper()
	w := newWorld(t)
	h := w.a.Hooks()
	h.Keys = StaticKeys(w.keys.x, ks...)
	a, err := NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	return w
}

func TestTrustPicksTheServerKeyWhenItCoversAndTheExternalOneOtherwise(t *testing.T) {
	_, server, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	devPub := dev.Public().(ed25519.PublicKey)
	w := keysWorld(t,
		SigningKey{Signer: ExternalSigner(devPub), Scope: AllScope()}, // listed first: order is not preference
		SigningKey{Signer: server, Scope: MustParseScope(`{"allow":[{"kind":"run"},{"kind":"permit"}],"deny":[{"kind":"run","run_as":["root"]}]}`)})
	ask := func(runAs, script string) Request {
		r, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: runAs, Script: script, Ctx: ctxBox})
		if err != nil {
			t.Fatal(err)
		}
		w.note(t)
		return r
	}
	carl := ask("carl", "echo carl\n")
	if err := w.a.Decide(t.Context(), carl.ID, Decision{Verdict: Approve}); err != nil {
		t.Fatal(err)
	}
	got, _ := w.a.Get(t.Context(), carl.ID)
	g, err := ParseRunGrant(w.a.Pins(), got.GrantCanon, got.GrantSig)
	if err != nil || g.Key != KeyID(server.Public().(ed25519.PublicKey)) {
		t.Fatalf("carl's run: key %s, %v", g.Key, err)
	}
	root := ask("root", "echo root\n")
	if err := w.a.Decide(t.Context(), root.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrExternal) {
		t.Fatalf("root's run under a server key that may not: %v", err)
	}
	dr, err := w.a.Draft(t.Context(), root.ID, Decision{Verdict: Approve})
	if err != nil || dr.Key != KeyID(devPub) || dr.Domain != DomainGrant {
		t.Fatalf("root's draft: %+v %v", dr, err)
	}
	if err := w.a.ApproveSigned(t.Context(), root.ID, Decision{Verdict: Approve}, dr.Canon, ed25519.Sign(dev, append([]byte(DomainGrant), dr.Canon...))); err != nil {
		t.Fatal(err)
	}
	// The external key's signature over a run the SERVER key named is
	// another key's bytes: refused.
	carl2 := ask("carl", "echo again\n")
	dr2, _ := w.a.Draft(t.Context(), carl2.ID, Decision{Verdict: Approve})
	if dr2.Key != KeyID(server.Public().(ed25519.PublicKey)) {
		t.Fatalf("carl's draft names %s", dr2.Key)
	}
	if err := w.a.ApproveSigned(t.Context(), carl2.ID, Decision{Verdict: Approve}, dr2.Canon, ed25519.Sign(dev, append([]byte(DomainGrant), dr2.Canon...))); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("the device signing the server key's draft: %v", err)
	}
}

func TestTheNarrowestCoveringServerKeyIsPicked(t *testing.T) {
	_, broad, _ := ed25519.GenerateKey(rand.Reader)
	_, narrow, _ := ed25519.GenerateKey(rand.Reader)
	w := keysWorld(t, SigningKey{Signer: broad, Scope: AllScope()}, SigningKey{Signer: narrow, Scope: KindScope(ScopeRun)})
	r, _ := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Ctx: ctxBox})
	w.note(t)
	dr, err := w.a.Draft(t.Context(), r.ID, Decision{Verdict: Approve})
	if err != nil || dr.Key != KeyID(narrow.Public().(ed25519.PublicKey)) {
		t.Fatalf("picked %s: %v", dr.Key, err)
	}
}

func TestAStandingApprovalCannotUseAnExternalKey(t *testing.T) {
	_, server, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	w := keysWorld(t,
		SigningKey{Signer: server, Scope: MustParseScope(`{"allow":[{"kind":"run","run_as":["carl"]},{"kind":"permit","paths":["/v1/"]}]}`)},
		SigningKey{Signer: ExternalSigner(dev.Public().(ed25519.PublicKey)), Scope: AllScope()})
	w.pol.standing = func(Request) (Decision, bool) { return Decision{Verdict: Approve, By: "standing"}, true }
	ok, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "carl", Script: "true", Ctx: ctxBox})
	if err != nil || ok.State != StateApproved {
		t.Fatalf("a run the server key covers: %s %v", ok.State, err)
	}
	root, err := w.a.RequestRun(t.Context(), HostRequester(w.h), LiftAsk{Host: "hz", RunAs: "root", Script: "true", Ctx: ctxBox})
	if err != nil || root.State != StatePending {
		t.Fatalf("a run only the external key covers: %s %v", root.State, err)
	}
	w.note(t)
	// A permit only the external key covers waits too; one the server
	// key covers is approved and claimed.
	_, p, err := w.a.AskPermit(t.Context(), HostRequester(w.h), PermitAsk{Aud: "https://api.example", Method: "GET", Path: "/admin/", TTL: time.Minute, Ctx: ctxBox}, "")
	if err != nil || p.ID == "" {
		t.Fatalf("a permit outside the server key: %+v %v", p, err)
	}
	w.note(t)
	pm, p, err := w.a.AskPermit(t.Context(), HostRequester(w.h), PermitAsk{Aud: "https://api.example", Method: "GET", Path: "/v1/x", TTL: time.Minute, Ctx: ctxBox}, "")
	if err != nil || p.ID != "" || pm.Body.Key != KeyID(server.Public().(ed25519.PublicKey)) {
		t.Fatalf("a permit the server key covers: %+v %+v %v", pm, p, err)
	}
}

// A permit is signed at its claim, so only a server-held key can sign it:
// an approval no server key covers is refused at Decide, and a narrowing
// that brings it into scope is taken.
func TestAPermitApprovalNoServerKeyCoversIsErrNoKeyAndStaysPending(t *testing.T) {
	_, server, _ := ed25519.GenerateKey(rand.Reader)
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	w := keysWorld(t,
		SigningKey{Signer: server, Scope: MustParseScope(`{"allow":[{"kind":"permit","paths":["/v1/"]}]}`)},
		SigningKey{Signer: ExternalSigner(dev.Public().(ed25519.PublicKey)), Scope: AllScope()})
	q := PermitAsk{Aud: "https://api.example", Method: "GET", Path: "/", TTL: time.Minute, Ctx: ctxBox}
	_, p, _ := w.a.AskPermit(t.Context(), HostRequester(w.h), q, "")
	w.note(t)
	if err := w.a.Decide(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrNoKey) {
		t.Fatalf("%v", err)
	}
	if got, _ := w.a.Get(t.Context(), p.ID); got.State != StatePending {
		t.Fatal(got.State)
	}
	if _, err := w.a.Draft(t.Context(), p.ID, Decision{Verdict: Approve}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a permit has no external path: %v", err)
	}
	narrow := Decision{Verdict: Approve, Narrowed: []Change{{Dimension: "permit.path", Kind: Prefix, Ask: "/", Approved: "/v1/x"}}}
	if err := w.a.Decide(t.Context(), p.ID, narrow); err != nil {
		t.Fatal(err)
	}
	pm, _, err := w.a.AskPermit(t.Context(), HostRequester(w.h), q, p.ID)
	if err != nil || pm.Body.Path != "/v1/x" {
		t.Fatalf("%+v %v", pm, err)
	}
}

func TestAProposalNoKeyCoversIsRefusedAtTheAsk(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	w := keysWorld(t, SigningKey{Signer: k, Scope: MustParseScope(`{"allow":[{"kind":"proposal","names":["environments.*"]}]}`)})
	q := applyAsk()
	q.Name = "users.delete"
	if _, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q); !errors.Is(err, ErrNoKey) {
		t.Fatalf("%v", err)
	}
	q.Name = "environments.apply"
	r, err := w.a.RequestProposal(t.Context(), HostRequester(w.h), q)
	if err != nil || keyOf(r.Proposal.Canon) != KeyID(k.Public().(ed25519.PublicKey)) {
		t.Fatalf("%v", err)
	}
}
