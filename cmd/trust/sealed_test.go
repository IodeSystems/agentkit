package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// sealedMap is secretMap plus boxes (trust.SealedSecretStore): box[name]
// is handed out as is; any other name is not sealed (plaintext Get).
type sealedMap struct {
	secretMap
	box map[string]trust.SealedSecret
}

func (s sealedMap) GetSealed(_ context.Context, name string, _ trust.Requester) (trust.SealedSecret, error) {
	if b, ok := s.box[name]; ok {
		return b, nil
	}
	return trust.SealedSecret{}, trust.ErrSecretNotSealed
}

// sealedTarget is a target whose trust holds NPM sealed to the target's
// host key (version "v7") and TOKEN in plaintext.
func sealedTarget(t *testing.T, value string) (*target, map[string]trust.SealedSecret) {
	t.Helper()
	boxes := map[string]trust.SealedSecret{}
	tg := newTarget(t, func(h *trust.Hooks) { h.Secrets = sealedMap{secretMap{"TOKEN": "tok-s3cr3t-value-42"}, boxes} })
	b, err := trust.SealSecret(tg.hk.PublicKey(), "NPM", "v7", []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	boxes["NPM"] = b
	return tg, boxes
}

// A sealed secret is opened with the host key and set like any other
// (TRUST_SECRET_NPM, masked in the output), and the report names its
// version.
func TestASealedSecretIsOpenedWithTheHostKeySetMaskedAndItsVersionReported(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("no /bin/bash")
	}
	const value = "npm-s3cr3t-sealed-value-77"
	tg, _ := sealedTarget(t, value)
	var got map[string]string
	tg.run = func(sp runSpec) trust.LiftResult {
		got = sp.secrets
		sp.script = "echo \"npm=$TRUST_SECRET_NPM tok=$TRUST_SECRET_TOKEN\"\n"
		return runScript(sp)
	}
	id := tg.approved(t, "NPM", "TOKEN")
	o := execGrant(tg.cfg, id, tg.deps())
	if o.State != "ok" || got["NPM"] != value || got["TOKEN"] != "tok-s3cr3t-value-42" {
		t.Fatalf("%+v %v", o, got)
	}
	if strings.Contains(o.Stdout, "s3cr3t") || o.Stdout != "npm=*** tok=***\n" {
		t.Fatalf("the output was not masked: %q", o.Stdout)
	}
	if len(o.SecretVersions) != 1 || o.SecretVersions["NPM"] != "v7" {
		t.Fatalf("the report's versions: %v", o.SecretVersions)
	}
	r, err := tg.a.Get(t.Context(), id)
	if err != nil || r.Result == nil || r.Result.SecretVersions["NPM"] != "v7" {
		t.Fatalf("trust's record of the versions: %+v %v", r.Result, err)
	}
}

// A box that does not open is a refused claim, reported, before the used
// record is written: the run is not spent on this host.
func TestABoxThatWillNotOpenIsRefusedBeforeTheUsedRecord(t *testing.T) {
	other, _ := securelink.GenerateKeypair()
	for name, f := range map[string]func(trust.RunClaim) trust.RunClaim{
		"sealed to another key": func(c trust.RunClaim) trust.RunClaim {
			b, _ := trust.SealSecret(other.PublicKey(), "NPM", "v7", []byte("x"))
			c.Sealed["NPM"] = b
			return c
		},
		"relabelled version": func(c trust.RunClaim) trust.RunClaim {
			b := c.Sealed["NPM"]
			b.Version = "v8"
			c.Sealed["NPM"] = b
			return c
		},
		"the box of another name": func(c trust.RunClaim) trust.RunClaim {
			c.Sealed["TOKEN"] = c.Sealed["NPM"]
			delete(c.Secrets, "TOKEN")
			return c
		},
	} {
		tg, _ := sealedTarget(t, "npm-value")
		id := tg.approved(t, "NPM", "TOKEN")
		tg.claim = f
		o := execGrant(tg.cfg, id, tg.deps())
		if o.State != "error" || !strings.Contains(o.Error, "refused") || tg.ran != 0 {
			t.Errorf("%s: %+v (ran %d)", name, o, tg.ran)
		}
		if b, _ := os.ReadFile(tg.cfg.Used); len(b) != 0 {
			t.Errorf("%s: the used record was written for a claim that could not run: %q", name, b)
		}
		if r, _ := tg.a.Get(t.Context(), id); r.Result == nil || !strings.Contains(r.Result.Error, "refused") {
			t.Errorf("%s: the refusal was not reported: %+v", name, r.Result)
		}
	}
}

// Secrets, Sealed and OutOfBand are disjoint and together the grant's
// names: a server cannot send a name two ways, or add one as a box.
func TestASealedNameSentTwoWaysOrNotInTheGrantIsRefused(t *testing.T) {
	for name, f := range map[string]func(trust.RunClaim) trust.RunClaim{
		"sealed and plaintext": func(c trust.RunClaim) trust.RunClaim { c.Secrets["NPM"] = "x"; return c },
		"sealed and out of band": func(c trust.RunClaim) trust.RunClaim {
			c.OutOfBand = append(c.OutOfBand, "NPM")
			return c
		},
		"a box the grant does not name": func(c trust.RunClaim) trust.RunClaim {
			c.Sealed["LD_PRELOAD"] = c.Sealed["NPM"]
			return c
		},
	} {
		tg, _ := sealedTarget(t, "npm-value")
		tg.cfg.SecretsDir = tdir(t)
		id := tg.approved(t, "NPM", "TOKEN")
		tg.claim = f
		if o := execGrant(tg.cfg, id, tg.deps()); o.State != "error" || tg.ran != 0 ||
			!(strings.Contains(o.Error, "both") || strings.Contains(o.Error, "exactly the grant's")) {
			t.Errorf("%s: %+v (ran %d)", name, o, tg.ran)
		}
	}
}
