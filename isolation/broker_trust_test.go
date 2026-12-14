package isolation_test

// A trust-backed authorizer, as a glue package would write it: the broker's
// generic hook (BrokerRoute.Authorize) asks an in-process trust.Authority
// for a permit for exactly the call the box made, and the upstream checks
// it with trust.VerifyPermit and nothing else. isolation never imports
// trust; this test (an external package) is where the two meet.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

type trustKeys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
}

func (k trustKeys) X25519() securelink.Identity { return k.x }

// run is a run key of its own, derived from s (the vault's shape).
func (k trustKeys) run() crypto.Signer {
	seed := sha256.Sum256(append([]byte("test grant key\n"), k.s.Seed()...))
	return ed25519.NewKeyFromSeed(seed[:])
}

func (k trustKeys) Signing() []trust.SigningKey {
	return []trust.SigningKey{{Signer: k.run(), Scope: trust.VaultRunScope}, {Signer: k.s, Scope: trust.VaultSigningScope}}
}

// standing approves every permit whose box is box-1 and path under /v1/:
// a person's standing policy, so the test needs no person.
type standing struct{}

func (standing) Standing(_ context.Context, r trust.Request) (trust.Decision, bool) {
	if r.Kind == trust.KindPermit && r.Ctx.Box == "box-1" && strings.HasPrefix(r.Path, "/v1/") {
		return trust.Decision{Verdict: trust.Approve, By: "standing"}, true
	}
	return trust.Decision{Verdict: trust.Deny, Reason: "not this one", By: "standing"}, true
}
func (standing) Askable(context.Context, trust.Request) error   { return nil }
func (standing) NeedsFresh(context.Context, trust.Request) bool { return false }

type nopApprover struct{}

func (nopApprover) Notify(context.Context, trust.Request) error { return nil }

type noSecrets struct{}

func (noSecrets) Get(context.Context, string, trust.Requester, string) (map[string]string, time.Time, error) {
	return nil, time.Time{}, errors.New("no secrets here")
}

type nopRunner struct{}

func (nopRunner) Submit(context.Context, trust.Request) (string, error) {
	return "", errors.New("no runs")
}

type memAudit struct {
	mu  sync.Mutex
	evs []trust.Event
}

func (a *memAudit) Record(_ context.Context, e trust.Event) error {
	a.mu.Lock()
	a.evs = append(a.evs, e)
	a.mu.Unlock()
	return nil
}

// permitAuthorizer is the glue: one permit per call, for the call's own
// aud, method and path, on the box's behalf.
func permitAuthorizer(t trust.Trust) func(ctx context.Context, req isolation.BrokerRequest) (http.Header, error) {
	return func(ctx context.Context, req isolation.BrokerRequest) (http.Header, error) {
		p, err := t.Permit(ctx, trust.PermitAsk{Aud: req.Aud, Method: req.Method, Path: req.Path, TTL: time.Minute,
			Ctx: trust.Context{Name: "broker", Box: req.Box, For: req.Owner}})
		if err != nil {
			return nil, err
		}
		return http.Header{isolation.BrokerPermitHeader: {p.Header}}, nil
	}
}

func TestATrustPermitIsMintedPerCallAndTheBoxNeverSeesIt(t *testing.T) {
	x, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := securelink.GenerateKeypair()
	host := trust.HostRecord{Name: "hz", Pub: hostKey.PublicKey()}
	audit := &memAudit{}
	a, err := trust.NewAuthority(trust.Hooks{Keys: trustKeys{x: x, s: sk}, Hosts: trust.NewMemHosts(host), Store: trust.NewMemStore(),
		Policy: standing{}, Approver: nopApprover{}, Secrets: noSecrets{}, Runner: nopRunner{}, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}

	// The service: it pins trust's key and checks every request's permit.
	var mu sync.Mutex
	seen := map[string]bool{}
	var permits []string
	svc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get(isolation.BrokerPermitHeader)
		mu.Lock()
		permits = append(permits, h)
		mu.Unlock()
		_, err := trust.VerifyPermit(a.Pins(), h, "https://"+r.Host, r.Method, r.URL.EscapedPath(), time.Now(),
			func(n string, _ time.Time) bool {
				mu.Lock()
				defer mu.Unlock()
				f := !seen[n]
				seen[n] = true
				return f
			})
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ok, your permit was "+h)
	}))
	defer svc.Close()

	b, err := isolation.NewBroker(isolation.BrokerConfig{Transport: svc.Client().Transport.(*http.Transport),
		Routes: []isolation.BrokerRoute{{Name: "svc", Upstream: svc.URL, Paths: []string{"/v1/", "/admin"}, Permit: true,
			Authorize: permitAuthorizer(a.Host(host))}}})
	if err != nil {
		t.Fatal(err)
	}
	bind, err := b.Attach(isolation.BrokerBox{ID: "box-1", Owner: "carl", Routes: []string{"svc"}})
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	box := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return bind.Dial(ctx) }}}
	get := func(path string) (int, string) {
		resp, err := box.Get("http://" + isolation.BrokerHostname + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// Twice: a permit is single use, so each call needs (and gets) its own.
	for range 2 {
		code, body := get("/svc/v1/things")
		if code != 200 || body != "ok, your permit was ***" {
			t.Fatalf("%d %q", code, body)
		}
	}
	mu.Lock()
	if len(permits) != 2 || permits[0] == permits[1] || permits[0] == "" {
		t.Errorf("permits: %q", permits)
	}
	mu.Unlock()
	// The standing policy refuses /admin: the box's 403, the service never asked.
	if code, body := get("/svc/admin"); code != 403 || !strings.Contains(body, "not authorized") {
		t.Errorf("%d %q", code, body)
	}
	mu.Lock()
	if len(permits) != 2 {
		t.Errorf("a refused permit reached the service: %d", len(permits))
	}
	mu.Unlock()
}
