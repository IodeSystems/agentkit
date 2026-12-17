package keypart_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
	"github.com/iodesystems/agentkit/trust/keypart"
	"github.com/iodesystems/agentkit/trust/keypart/keyparttest"
)

// An app wires keypart in four moves: New (stores, RP, how to read its
// session), trust.NewAuthority with kp.SigningKeys, Attach, and mount
// kp.Handler. Then a person approves a run with one tap.
func Example() {
	ctx := context.Background()
	store := keypart.NewMemStore() // keypart.NewFileStore(path) on disk
	pub, host, parts, _ := keypart.Deal(nil, [8]byte{})
	store.PutKey(ctx, keypart.HostKey{Public: pub, Part: host, Mode: keypart.ModeDeal, Active: true})

	kp, err := keypart.New(keypart.Config{
		Keys: store, Passkeys: store, Wraps: store, Enroll: store,
		RP: keypart.RP{ID: "approve.example.com", Name: "Approvals", Origins: []string{"https://approve.example.com"}},
		// Your session: here a header, in your app your cookie or token.
		Auth: func(r *http.Request) (keypart.Person, error) {
			if r.Header.Get("X-User") != "alice" {
				return keypart.Person{}, errors.New("no session")
			}
			return keypart.Person{Sub: "alice", Name: "Alice", MayAddPasskey: true}, nil
		},
	})
	if err != nil {
		panic(err)
	}
	signing, _ := kp.SigningKeys(ctx, nil) // nil: keypart.DefaultScope()
	x, _ := securelink.GenerateKeypair()
	box, _ := securelink.GenerateKeypair()
	hz := trust.HostRecord{Name: "hz", Pub: box.PublicKey()}
	a, err := trust.NewAuthority(trust.Hooks{Keys: trust.StaticKeys(x, signing...), Hosts: trust.NewMemHosts(hz),
		Store: trust.NewMemStore(), Policy: &trust.PolicyFile{RequireTOTP: true}, Approver: nopApprover{},
		Secrets: nopSecrets{}, Runner: nopRunner{}, Audit: nopAudit{}})
	if err != nil {
		panic(err)
	}
	kp.Attach(a)

	mux := http.NewServeMux()
	mux.Handle("/keypart/", http.StripPrefix("/keypart", kp.Handler()))
	srv := httptest.NewServer(mux) // yours: behind TLS, at the RP's origin
	defer srv.Close()

	// Alice's browser: a passkey once, then each approval is one tap.
	alice := keypart.Person{Sub: "alice", Name: "Alice", MayAddPasskey: true}
	auth := keyparttest.New("approve.example.com", "https://approve.example.com")
	reg, _ := kp.RegisterBegin(ctx, alice, keypart.RegisterBeginIn{Name: "phone"})
	cred, _ := auth.Register(reg.Options)
	kp.RegisterFinish(ctx, alice, keypart.RegisterFinishIn{Ceremony: reg.Ceremony, Credential: cred})

	run, _ := a.RequestRun(ctx, trust.HostRequester(hz), trust.LiftAsk{Host: "hz", RunAs: "root", Script: "echo hi\n"})
	web := keyparttest.HTTP{Base: srv.URL + "/keypart", Header: http.Header{"X-User": {"alice"}}}
	out, err := web.Begin(keypart.BeginIn{Request: run.ID, Reason: "deploy"})
	if err != nil {
		panic(err)
	}
	device := keyparttest.Device{Auth: auth, Part: parts[0]} // part 2: the person's
	done, err := device.Finish(web, out)
	got, _ := a.Get(ctx, run.ID)
	fmt.Println(done.State, err, got.State, got.Decision.By, got.Decision.Fresh)
	// Output: approved <nil> approved Alice true
}
