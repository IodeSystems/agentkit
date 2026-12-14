package trustisolation

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// TestMain lets the test binary be the box agent (isolation's tests do
// the same): no binary is built.
func TestMain(m *testing.M) {
	isolation.MaybeServeBoxAgent()
	os.Exit(m.Run())
}

type keys struct {
	x securelink.Keypair
	s ed25519.PrivateKey
}

func (k keys) X25519() securelink.Identity { return k.x }

// run is a run key of its own, derived from s (the vault's shape).
func (k keys) run() crypto.Signer {
	seed := sha256.Sum256(append([]byte("test grant key\n"), k.s.Seed()...))
	return ed25519.NewKeyFromSeed(seed[:])
}

// pins is what this host pins for profile grants: the signing key, scoped
// as trust scopes it.
func (w *world) pins() trust.Pins {
	return trust.Pins{{Pub: w.key, Scope: trust.VaultSigningScope}}
}

func (k keys) Signing() []trust.SigningKey {
	return []trust.SigningKey{{Signer: k.run(), Scope: trust.VaultRunScope}, {Signer: trust.DomainSigner(k.s), Scope: trust.VaultSigningScope}}
}

// policy asks a person about everything.
type policy struct{}

func (policy) Standing(context.Context, trust.Request) (trust.Decision, bool) {
	return trust.Decision{}, false
}
func (policy) Askable(context.Context, trust.Request) error   { return nil }
func (policy) NeedsFresh(context.Context, trust.Request) bool { return false }

// approver hands every request to the test (the person).
type approver struct{ ch chan trust.Request }

func (a approver) Notify(_ context.Context, r trust.Request) error { a.ch <- r; return nil }

type secrets map[string]map[string]string

func (s secrets) Get(_ context.Context, ref string, _ trust.Requester, _ string) (map[string]string, time.Time, error) {
	return s[ref], time.Now().Add(time.Hour), nil
}

type runner struct{}

func (runner) Submit(context.Context, trust.Request) (string, error) { return "", nil }

type audit struct{}

func (audit) Record(context.Context, trust.Event) error { return nil }

// world is an in-process trust: an Authority, the host's record, and the
// person's inbox.
type world struct {
	a     *trust.Authority
	host  trust.HostRecord
	t     trust.Trust
	notes chan trust.Request
	key   ed25519.PublicKey
}

func newWorld(t *testing.T) *world {
	t.Helper()
	x, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, s, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := securelink.GenerateKeypair()
	w := &world{host: trust.HostRecord{Name: "hz", Pub: hk.PublicKey()}, notes: make(chan trust.Request, 64), key: pub}
	w.a, err = trust.NewAuthority(trust.Hooks{Keys: keys{x: x, s: s}, Hosts: trust.NewMemHosts(w.host), Store: trust.NewMemStore(), Policy: policy{},
		Approver: approver{w.notes}, Secrets: secrets{"GITHUB/token": {"token": "ghp-0123456789"}}, Runner: runner{}, Audit: audit{}})
	if err != nil {
		t.Fatal(err)
	}
	w.t = w.a.Host(w.host)
	return w
}

// note is the next request the person is shown.
func (w *world) note(t *testing.T) trust.Request {
	t.Helper()
	select {
	case r := <-w.notes:
		return r
	case <-time.After(20 * time.Second):
		t.Fatal("the person was never asked")
	}
	return trust.Request{}
}

// decide is the person's answer to the next request.
func (w *world) decide(t *testing.T, d trust.Decision) trust.Request {
	t.Helper()
	r := w.note(t)
	if err := w.a.Decide(t.Context(), r.ID, d); err != nil {
		t.Fatal(err)
	}
	return r
}

// fakeTrust is a Trust whose Lift and Grant the test scripts.
type fakeTrust struct {
	mu     sync.Mutex
	lifts  []trust.LiftAsk
	gate   chan struct{} // Lift waits for it when set
	lift   func(trust.LiftAsk) (trust.LiftResult, error)
	grants func(trust.GrantAsk) (trust.Grant, error)
}

func (f *fakeTrust) Secret(context.Context, trust.SecretAsk) (trust.Secret, error) {
	return trust.Secret{}, trust.ErrForbidden
}
func (f *fakeTrust) Sign(context.Context, trust.SignAsk) (trust.ProductSignature, error) {
	return trust.ProductSignature{}, trust.ErrForbidden
}

func (f *fakeTrust) Permit(context.Context, trust.PermitAsk) (trust.Permit, error) {
	return trust.Permit{}, trust.ErrForbidden
}
func (f *fakeTrust) Lift(ctx context.Context, q trust.LiftAsk) (trust.LiftResult, error) {
	f.mu.Lock()
	f.lifts = append(f.lifts, q)
	gate, fn := f.gate, f.lift
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return trust.LiftResult{}, ctx.Err()
		}
	}
	if fn != nil {
		return fn(q)
	}
	return trust.LiftResult{}, nil
}
func (f *fakeTrust) Grant(_ context.Context, q trust.GrantAsk) (trust.Grant, error) {
	return f.grants(q)
}
func (f *fakeTrust) liftCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lifts)
}

// clock is a test's moving clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
