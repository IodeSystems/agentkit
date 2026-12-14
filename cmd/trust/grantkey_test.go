package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// extKeys is keys with an external run-grant key: the device holds it.
type extKeys struct {
	keys
	g crypto.Signer
}

func (k extKeys) GrantSigner() crypto.Signer { return k.g }

func TestExecRefusesAGrantSignedByThePermitKey(t *testing.T) {
	tg := newTarget(t)
	id := tg.approved(t)
	tg.claim = func(c trust.RunClaim) trust.RunClaim {
		canon, _ := base64.StdEncoding.DecodeString(c.Grant)
		var g trust.RunGrant
		if err := json.Unmarshal(canon, &g); err != nil {
			t.Fatal(err)
		}
		// The same grant, signed under the grant domain by the server's
		// permit key: what a server that held only that key could make.
		canon, sig, err := trust.SignRunGrant(tg.a.Hooks().Keys.Signer(), g)
		if err != nil {
			t.Fatal(err)
		}
		c.Grant, c.Signature = base64.StdEncoding.EncodeToString(canon), base64.StdEncoding.EncodeToString(sig)
		return c
	}
	o := execGrant(tg.cfg, id, tg.deps())
	if tg.ran != 0 || o.State != "error" || !strings.Contains(o.Error, "signature") {
		t.Fatalf("ran %d: %+v", tg.ran, o)
	}
}

func TestExecRunsTheCanonAnExternalGrantKeySignedAsStored(t *testing.T) {
	_, dev, _ := ed25519.GenerateKey(rand.Reader)
	tg := newTarget(t, func(h *trust.Hooks) {
		k := h.Keys.(keys)
		h.Keys = extKeys{keys: k, g: trust.ExternalGrantSigner(dev.Public().(ed25519.PublicKey))}
	})
	r, err := tg.a.RequestRun(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}),
		trust.LiftAsk{Host: "target", RunAs: tg.me.Username, Script: "echo hi\n", Args: []string{"x"}})
	if err != nil || r.State != trust.StatePending {
		t.Fatal(r.State, err) // the standing approval cannot sign under an external key
	}
	d := trust.Decision{Verdict: trust.Approve, By: "carl"}
	canon, err := tg.a.GrantBytes(t.Context(), r.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := tg.a.Granted(t.Context(), r.ID, d, canon, ed25519.Sign(dev, append([]byte(trust.DomainGrant), canon...))); err != nil {
		t.Fatal(err)
	}
	var got []byte
	tg.claim = func(c trust.RunClaim) trust.RunClaim {
		got, _ = base64.StdEncoding.DecodeString(c.Grant)
		return c
	}
	o := execGrant(tg.cfg, r.ID, tg.deps())
	if o.State != "ok" || tg.ran != 1 || !bytes.Equal(got, canon) {
		t.Fatalf("ran %d: %+v; exec parsed %q, stored %q", tg.ran, o, got, canon)
	}
}

func (k extKeys) ProposalSigner() crypto.Signer { return nil }
