package keypart_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

const (
	rpID   = "approve.example.com"
	origin = "https://approve.example.com"
)

type clock struct{ t time.Time }

func (c *clock) Now() time.Time                    { return c.t }
func (c *clock) Add(d time.Duration)               { c.t = c.t.Add(d) }
func noAuth(*http.Request) (keypart.Person, error) { return keypart.Person{}, errors.New("no session") }

func newKP(t *testing.T, store *keypart.MemStore, c *clock) *keypart.Keypart {
	t.Helper()
	kp, err := keypart.New(keypart.Config{Store: store,
		RP: keypart.RP{ID: rpID, Origins: []string{origin}}, Auth: noAuth, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func register(t *testing.T, kp *keypart.Keypart, who keypart.Person, a *keyparttest.Authenticator, name string) {
	t.Helper()
	ctx := context.Background()
	b, err := kp.RegisterBegin(ctx, who, keypart.RegisterBeginIn{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := a.Register(b.Options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kp.RegisterFinish(ctx, who, keypart.RegisterFinishIn{Ceremony: b.Ceremony, Credential: cred}); err != nil {
		t.Fatal(err)
	}
}

// New refuses a missing required store or RP, naming the field; Store
// fills every store; a per-store field overrides it; RP is ID and
// Origins, or Check, not both; http only on localhost and *.localhost.
func TestNewNamesAMissingHook(t *testing.T) {
	s := keypart.NewMemStore()
	rp := keypart.RP{ID: rpID, Origins: []string{origin}}
	for field, c := range map[string]keypart.Config{
		"Config.Keys":       {Passkeys: s, Wraps: s, RP: rp},
		"Config.Passkeys":   {Keys: s, Wraps: s, RP: rp},
		"Config.Wraps":      {Keys: s, Passkeys: s, RP: rp},
		"Config.RP.ID":      {Store: s, RP: keypart.RP{Origins: []string{origin}}},
		"Config.RP.Origins": {Store: s, RP: keypart.RP{ID: rpID}},
	} {
		if _, err := keypart.New(c); err == nil || !strings.Contains(err.Error(), field) {
			t.Fatalf("%s missing: %v", field, err)
		}
	}
	for _, o := range []string{"http://approve.example.com", "https://approve.example.com/path", "ftp://x"} {
		if _, err := keypart.New(keypart.Config{Store: s, RP: keypart.RP{ID: rpID, Origins: []string{o}}}); err == nil {
			t.Fatalf("origin %q was accepted", o)
		}
	}
	for _, o := range []string{"http://localhost:8080", "http://box7.localhost:4000", "https://approve.example.com"} {
		if err := keypart.CheckOrigin(o); err != nil {
			t.Fatalf("origin %q: %v", o, err)
		}
	}
	both := keypart.RP{ID: rpID, Check: func(string) (string, error) { return rpID, nil }}
	if _, err := keypart.New(keypart.Config{Store: s, RP: both}); err == nil {
		t.Fatal("RP with both forms was accepted")
	}
	if _, err := keypart.New(keypart.Config{Store: s, RP: rp}); err != nil {
		t.Fatal(err)
	}
	kp, err := keypart.New(keypart.Config{Store: s, RP: rp})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Handler with no Config.Auth did not panic")
		}
	}()
	kp.Handler()
}

// A passkey is added only with the host's leave or an enrollment code
// (once); a verified tap passes; a tap without user verification, for
// another challenge, from another origin, or with a counter gone back
// fails.
func TestPasskeyRegistrationAndTapRefusals(t *testing.T) {
	ctx := context.Background()
	s, c := keypart.NewMemStore(), &clock{time.Unix(1_800_000_000, 0)}
	kp := newKP(t, s, c)
	alice := keypart.Person{Sub: "alice", Name: "Alice"}
	if _, err := kp.RegisterBegin(ctx, alice, keypart.RegisterBeginIn{Name: "phone"}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("no leave, no code: %v", err)
	}
	code, err := kp.NewEnrollCode(ctx, "alice", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a := keyparttest.New(rpID, origin)
	b, err := kp.RegisterBegin(ctx, alice, keypart.RegisterBeginIn{Name: "phone", Code: code})
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := a.Register(b.Options)
	if _, err := kp.RegisterFinish(ctx, alice, keypart.RegisterFinishIn{Ceremony: b.Ceremony, Credential: cred}); err != nil {
		t.Fatal(err)
	}
	if _, err := kp.RegisterBegin(ctx, alice, keypart.RegisterBeginIn{Name: "laptop", Code: code}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("a code used twice: %v", err)
	}

	ch := bytes.Repeat([]byte{7}, 32)
	tap := func(a *keyparttest.Authenticator) error {
		opts, sd, err := kp.BeginAssertionT(ctx, alice, ch)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := a.Assert(opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = kp.FinishAssertionT(ctx, alice, sd, raw)
		return err
	}
	if err := tap(a); err != nil {
		t.Fatalf("a good tap: %v", err)
	}
	a.NoUV = true
	if err := tap(a); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("no user verification: %v", err)
	}
	a.NoUV = false
	a.Tamper = func(string) string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
	if err := tap(a); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("another challenge: %v", err)
	}
	a.Tamper = nil
	a.Origin = "https://evil.example"
	if err := tap(a); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("another origin: %v", err)
	}
	a.Origin = origin
	if err := tap(a); err != nil {
		t.Fatal(err)
	}
	a.Rewind = true
	if err := tap(a); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("a counter gone back: %v", err)
	}
	// Bob's tap with Alice's ceremony: not his passkey.
	bob := keypart.Person{Sub: "bob", Name: "Bob", MayAddPasskey: true}
	register(t, kp, bob, keyparttest.New(rpID, origin), "bob's")
	opts, sd, _ := kp.BeginAssertionT(ctx, alice, ch)
	raw, _ := a.Assert(opts)
	if _, err := kp.FinishAssertionT(ctx, bob, sd, raw); !errors.Is(err, keypart.ErrUnauthorized) {
		t.Fatalf("alice's tap as bob: %v", err)
	}
	if out, _ := kp.ListPasskeys(ctx, alice); len(out.Passkeys) != 1 || out.Passkeys[0].Name != "phone" {
		t.Fatalf("alice's passkeys: %+v", out)
	}
	if _, err := kp.RemovePasskey(ctx, alice, keypart.PasskeyRemoveIn{Name: "phone"}); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("removing without Recent: %v", err)
	}
	alice.Recent = true
	if _, err := kp.RemovePasskey(ctx, alice, keypart.PasskeyRemoveIn{Name: "phone"}); err != nil {
		t.Fatal(err)
	}
}
