package trustisolation

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// askedSyscalls is u as asked, and as approved unchanged.
func askedSyscalls(t *testing.T, u isolation.SyscallUpdate) (asked, approved []trust.Change) {
	t.Helper()
	asked, err := syscallChanges(u)
	if err != nil {
		t.Fatal(err)
	}
	approved = slices.Clone(asked)
	for i := range approved {
		approved[i].Approved = approved[i].Ask
	}
	return asked, approved
}

// secreview-4 T3: checkApproved counted dimensions, not distinct ones, so
// an approval repeating "mode#0" in place of the asked exact deny passed
// it, and the approved update lost the deny the ask kept.
func TestCheckApprovedRefusesARepeatedDimensionStandingInForADroppedOne(t *testing.T) {
	u := isolation.SyscallUpdate{Mode: isolation.SysEnforce, Layers: []isolation.SyscallLayer{{Reason: "build needs acct; and keep ptrace denied"}}}
	u.Layers[0].Add.Allow = []string{"acct"}
	u.Layers[0].Override.Deny = []string{"ptrace"}
	asked, got := askedSyscalls(t, u)
	if err := checkApproved(asked, got); err != nil {
		t.Fatalf("the ask, approved as asked: %v", err)
	}
	mode := got[slices.IndexFunc(got, func(c trust.Change) bool { return c.Dimension == "mode#0" })]
	got[slices.IndexFunc(got, func(c trust.Change) bool { return strings.Contains(c.Dimension, "deny") })] = mode
	if err := checkApproved(asked, got); !errors.Is(err, trust.ErrWidening) {
		t.Fatalf("an approval with mode#0 twice and the deny dropped passed: %v", err)
	}
}

// An index written as "+1" or "01" (strconv.Atoi takes both) named the
// same chunk or layer as "1": two dimensions to trust, one to collect.
func TestCollectRefusesAnIndexInAnotherSpelling(t *testing.T) {
	u := isolation.SyscallUpdate{Layers: []isolation.SyscallLayer{{Reason: "acct", Add: isolation.SyscallSet{Allow: []string{"acct"}}}}}
	_, got := askedSyscalls(t, u)
	if _, err := approvedSyscalls(got); err != nil {
		t.Fatalf("as asked: %v", err)
	}
	for _, spell := range []func(string) string{
		func(d string) string { return strings.Replace(d, "#0", "#+0", 1) },
		func(d string) string { return strings.Replace(d, "#0", "#00", 1) },
		func(d string) string { return strings.Replace(d, "#0", "#-0", 1) },
		func(d string) string { return strings.Replace(d, "S0.", "S+0.", 1) },
		func(d string) string { return strings.Replace(d, "S0.", "S00.", 1) },
	} {
		bad := slices.Clone(got)
		bad[len(bad)-1].Dimension = spell(bad[len(bad)-1].Dimension)
		if _, err := approvedSyscalls(bad); err == nil {
			t.Errorf("collect took %q", bad[len(bad)-1].Dimension)
		}
	}
	for s, want := range map[string]int{"0": 0, "7": 7, "64": 64} {
		if n, ok := strictIndex(s); !ok || n != want {
			t.Errorf("strictIndex(%q) = %d %v", s, n, ok)
		}
	}
}

// A signed grant whose NotBefore is still to come is not valid now:
// ParseProfileGrant checks only that it parses.
func TestAGrantIsNotTakenBeforeItsNotBefore(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	body := func(nb time.Time) trust.ProfileGrantBody {
		return trust.ProfileGrantBody{ID: "g1", NotBefore: nb.Format(time.RFC3339)}
	}
	if err := grantNotYet(body(now.Add(-time.Hour)), now); err != nil {
		t.Errorf("a grant valid since an hour: %v", err)
	}
	if err := grantNotYet(body(now.Add(30*time.Second)), now); err != nil {
		t.Errorf("a grant 30s ahead (inside the skew): %v", err)
	}
	if err := grantNotYet(body(now.Add(time.Hour)), now); err == nil {
		t.Error("a grant valid from an hour on was taken now")
	}
	if err := grantNotYet(trust.ProfileGrantBody{ID: "g1", NotBefore: "soon"}, now); err == nil {
		t.Error("a malformed not_before was taken")
	}
}

// The same through the Authorizer and VerifyGrant: a host whose clock is
// an hour behind trust's is handed a grant valid from trust's now, and
// takes it neither as a decision nor as a layer.
func TestAGrantFromAheadOfThisClockIsRefusedAtTheDecisionAndAtVerify(t *testing.T) {
	w := newWorld(t)
	behind := func() time.Time { return time.Now().Add(-time.Hour) }
	in, cfg := applied(t, w, Options{Ctx: trust.Context{Name: "agentkit host agent on hz"}, Now: behind})
	dec, _ := ask(t, w, in, cfg, t.Context(), loosenAccess("box-1", loosen()), trust.Decision{Verdict: trust.Approve})
	if dec.Verdict != isolation.Deny || !strings.Contains(dec.Reason, "not yet") {
		t.Fatalf("a grant valid from an hour after this host's now was taken: %+v", dec)
	}
	in2, cfg2 := applied(t, w, Options{Ctx: trust.Context{Name: "agentkit host agent on hz"}})
	dec, _ = ask(t, w, in2, cfg2, t.Context(), loosenAccess("box-1", loosen()), trust.Decision{Verdict: trust.Approve})
	if dec.Verdict != isolation.Allow || len(dec.Layers) == 0 {
		t.Fatalf("the grant at this host's own time: %+v", dec)
	}
	if err := in2.VerifyGrant(*dec.Layers[0].Grant, dec.Layers[0]); err != nil {
		t.Fatalf("its own grant: %v", err)
	}
	in3, _ := applied(t, w, Options{Ctx: trust.Context{Name: "agentkit host agent on hz"}, Now: behind})
	if err := in3.VerifyGrant(*dec.Layers[0].Grant, dec.Layers[0]); err == nil || !strings.Contains(err.Error(), "not yet") {
		t.Fatalf("VerifyGrant took a grant valid from an hour after its now: %v", err)
	}
}
