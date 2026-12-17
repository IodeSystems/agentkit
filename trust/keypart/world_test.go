package keypart_test

import (
	"context"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// world is a host app wired as the docs say: a MemStore, keypart.New,
// trust.NewAuthority with keypart's signing keys, Attach; one person
// (alice) with a passkey and a device holding part 2 of each key.
type world struct {
	t      *testing.T
	ctx    context.Context
	clk    *clock
	store  *keypart.MemStore
	kp     *keypart.Keypart
	a      *trust.Authority
	tstore *trust.MemStore
	host   trust.HostRecord
	keys   []keypart.HostKey
	parts  [][2]*keypart.Part // by key, parts 2 and 3
	alice  keypart.Person
	auth   *keyparttest.Authenticator
}

type nopApprover struct{}

func (nopApprover) Notify(context.Context, trust.Request) error { return nil }

type nopSecrets struct{}

func (nopSecrets) Get(context.Context, string, trust.Requester, string) (map[string]string, time.Time, error) {
	return nil, time.Time{}, trust.ErrNotFound
}

type nopRunner struct{}

func (nopRunner) Submit(context.Context, trust.Request) (string, error) { return "", nil }

type nopAudit struct{}

func (nopAudit) Record(context.Context, trust.Event) error { return nil }

type worldOpt struct {
	keys    int
	ttl     time.Duration
	max     int
	signers func(*keypart.Keypart) trust.ProductSigners
	product string // the first key is this product's release key
}

func newWorld(t *testing.T, o worldOpt) *world {
	t.Helper()
	if o.keys == 0 {
		o.keys = 1
	}
	w := &world{t: t, ctx: context.Background(), clk: &clock{time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}, store: keypart.NewMemStore()}
	for i := range o.keys {
		pub, host, parts, err := keypart.Deal(nil, [8]byte{})
		if err != nil {
			t.Fatal(err)
		}
		k := keypart.HostKey{Public: pub, Part: host, Mode: keypart.ModeDeal, Active: true, Created: w.clk.Now()}
		if i == 0 && o.product != "" {
			k.Product = o.product
		}
		if err := w.store.PutKey(w.ctx, k); err != nil {
			t.Fatal(err)
		}
		w.keys = append(w.keys, k)
		w.parts = append(w.parts, parts)
	}
	kp, err := keypart.New(keypart.Config{Keys: w.store, Passkeys: w.store, Wraps: w.store, Enroll: w.store,
		RP: keypart.RP{ID: rpID, Origins: []string{origin}}, Auth: noAuth, Now: w.clk.Now, TTL: o.ttl, MaxCeremonies: o.max})
	if err != nil {
		t.Fatal(err)
	}
	w.kp = kp
	w.alice = keypart.Person{Sub: "alice", Name: "Alice", Owner: true, MayAddPasskey: true}
	w.auth = keyparttest.New(rpID, origin)
	register(t, kp, w.alice, w.auth, "phone")
	w.attach(o)
	return w
}

// attach builds the Authority from keypart's keys, as a host does at
// start (and again after a split is tested).
func (w *world) attach(o worldOpt) {
	t := w.t
	scope := func(h keypart.HostKey) (trust.Scope, bool) { return keypart.DefaultScope(), true }
	sk, err := w.kp.SigningKeys(w.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	x, err := securelink.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	hk, _ := securelink.GenerateKeypair()
	w.host = trust.HostRecord{Name: "hz", Pub: hk.PublicKey()}
	if w.tstore == nil {
		w.tstore = trust.NewMemStore()
	}
	h := trust.Hooks{Keys: trust.StaticKeys(x, sk...), Hosts: trust.NewMemHosts(w.host), Store: w.tstore,
		Policy: &trust.PolicyFile{RequireTOTP: true}, Approver: nopApprover{}, Secrets: nopSecrets{}, Runner: nopRunner{},
		Audit: nopAudit{}, Clock: w.clk.Now}
	if o.signers != nil {
		h.Signers = o.signers(w.kp)
	}
	a, err := trust.NewAuthority(h)
	if err != nil {
		t.Fatal(err)
	}
	w.a = a
	w.kp.Attach(a)
}

func (w *world) askRun() trust.Request {
	w.t.Helper()
	r, err := w.a.RequestRun(w.ctx, trust.HostRequester(w.host), trust.LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n", Ctx: trust.Context{Name: "deploy", For: "alice"}})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) device(key, part int) *keyparttest.Device {
	return &keyparttest.Device{Auth: w.auth, Part: w.parts[key][part-2]}
}

func (w *world) direct(who keypart.Person) keyparttest.Transport {
	return keyparttest.Direct(w.ctx, w.kp, who)
}

func (w *world) get(id string) trust.Request {
	w.t.Helper()
	r, err := w.a.Get(w.ctx, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}
