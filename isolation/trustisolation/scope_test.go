package trustisolation

import (
	"errors"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// The host's pin decides which loosenings a key may sign: trust's own key
// (scoped by trust to every profile grant) signs a syscalls loosening, and
// a host whose pin denies that key syscalls and secrets honours it neither
// at the ask nor at a later resolution.
func TestAGrantOutsideTheHostsPinnedScopeIsNotHonoured(t *testing.T) {
	w := newWorld(t)
	in, cfg := applied(t, w, Options{})
	dec, _ := ask(t, w, in, cfg, t.Context(), loosenAccess("box-1", loosen()), trust.Decision{Verdict: trust.Approve})
	if dec.Verdict != isolation.Allow || len(dec.Layers) != 1 {
		t.Fatalf("%+v", dec)
	}
	l := dec.Layers[0]
	if err := in.VerifyGrant(*l.Grant, l); err != nil {
		t.Fatal(err)
	}
	noSyscalls := trust.Pins{{Pub: w.key, Scope: trust.MustParseScope(
		`{"allow":[{"kind":"profile"}],"deny":[{"kind":"profile","dimensions":["*.*.secrets.*","*.*.syscalls.*","mode"]}]}`)}}
	short := trust.Pins{{Pub: w.key, Scope: trust.MustParseScope(`{"allow":[{"kind":"profile","max_ttl":"5m"}]}`)}}
	for name, pins := range map[string]trust.Pins{"no syscalls or secrets": noSyscalls, "a 5m cap on a 1h grant": short} {
		strict, err := New(w.t, Options{Pins: pins})
		if err != nil {
			t.Fatal(err)
		}
		if err := strict.VerifyGrant(*l.Grant, l); !errors.Is(err, trust.ErrOutOfScope) {
			t.Errorf("%s: VerifyGrant: %v", name, err)
		}
	}
	// At the ask, too: the approval is signed, and refused here.
	strict, cfg2 := applied(t, w, Options{Pins: noSyscalls})
	d2, _ := ask(t, w, strict, cfg2, t.Context(), loosenAccess("box-2", loosen()), trust.Decision{Verdict: trust.Approve})
	if d2.Verdict != isolation.Deny || !errors.Is(d2.Err, trust.ErrOutOfScope) {
		t.Fatalf("the ask under a no-syscalls pin: %+v", d2)
	}
}
