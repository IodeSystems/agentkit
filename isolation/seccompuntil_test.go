package isolation

// secreview-4 H5-H7, without a box: what an approval's Until records,
// what syscallDelta does with a mode, what an approver's answer may be,
// and how a successor adopts a policy whose expiries were not carried.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mustResolve(t *testing.T, p SyscallPolicy) *sysResolved {
	t.Helper()
	r, _, err := p.resolve()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var allowUnshareNewUser = SyscallRule{Name: "unshare", Arg: 0, MaskSet: cloneNewUser, Flag: "CLONE_NEWUSER", Action: SysAllow}

// H5: the expiry compared base verdicts by name only, so an approval that
// loosened an ARGUMENT RULE (secure's unshare(CLONE_NEWUSER) deny) or
// switched enforce to observe set no timer at all: approved for an hour,
// it held for the box's life.
func TestSyscallUntilRecordsARuleLooseningAndASwitchToObserve(t *testing.T) {
	secure := SyscallPolicy{Preset: SysPresetSecure}
	before := mustResolve(t, secure)
	until := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	rule := secure
	rule.Layers = []SyscallLayer{{Reason: "podman", Override: SyscallSet{Rules: []SyscallRule{allowUnshareNewUser}}}}
	e, ok := sysExpiryOf(until, before, rule)
	if !ok || len(e.Names) != 1 || e.Names[0] != "unshare" || e.Mode {
		t.Fatalf("an approved CLONE_NEWUSER rule records %+v %v; want unshare", e, ok)
	}
	observe := secure
	observe.Mode = SysObserve
	e, ok = sysExpiryOf(until, before, observe)
	if !ok || !e.Mode || len(e.Names) != 0 {
		t.Fatalf("an approved switch to observe records %+v %v; want the mode", e, ok)
	}
	// And the timer: armSyscallsUntil arms one for each.
	clk := newFakeClock()
	h := &LocalHost{clk: clk}
	b := &localBox{h: h, id: "b1"}
	b.sys.Store(newHostSys(secure))
	b.armSyscallsUntil(until, before, observe)
	b.armSyscallsUntil(until, before, rule)
	if n := len(clk.timers); n != 2 {
		t.Fatalf("%d timers for an observe and a rule approval, want 2", n)
	}
	if hs := b.sys.Load(); len(hs.expiries) != 2 {
		t.Fatalf("the box records %d approval ends, want 2", len(hs.expiries))
	}
	// A tightening sets none.
	tight := secure
	tight.Layers = []SyscallLayer{{Reason: "no uname", Add: SyscallSet{Deny: []string{"uname"}}}}
	if _, ok := sysExpiryOf(until, before, tight); ok {
		t.Fatal("a tightening recorded an approval end")
	}
}

// H5: syscallDelta compared names and rules, never the mode, so neither
// a profile's reconcile nor an expiry could take a box from observe back
// to enforce.
func TestSyscallDeltaMovesTheModeBackToEnforce(t *testing.T) {
	secure := SyscallPolicy{Preset: SysPresetSecure}
	observe := secure
	observe.Mode = SysObserve
	for _, tightenOnly := range []bool{false, true} {
		u, err := syscallDelta(observe, mustResolve(t, secure), tightenOnly)
		if err != nil || u.Mode != SysEnforce || len(u.Layers) != 0 {
			t.Errorf("tightenOnly %v: observe toward enforce: %+v %v", tightenOnly, u, err)
		}
	}
	// Tighten only never switches to observe; the full reconcile does.
	if u, _ := syscallDelta(secure, mustResolve(t, observe), true); !u.empty() {
		t.Errorf("a tighten-only delta switched to observe: %+v", u)
	}
	if u, _ := syscallDelta(secure, mustResolve(t, observe), false); u.Mode != SysObserve {
		t.Errorf("the reconcile toward an observe profile: %+v", u)
	}
}

// H7: syscallsWithin compared base verdicts by name only: an approver's
// answer that also allowed unshare(CLONE_NEWUSER), or switched to
// observe, passed as "within" an ask that did neither.
func TestSyscallApproverAnswerIsRefusedForARuleOrAModeTheAskDidNotMake(t *testing.T) {
	cur := SyscallPolicy{Preset: SysPresetSecure}
	ask := SyscallUpdate{Layers: []SyscallLayer{{Reason: "need io_uring", Override: SyscallSet{Allow: []string{"io_uring_setup"}}}}}
	asked, _, err := ask.apply(&cur)
	if err != nil {
		t.Fatal(err)
	}
	answer := func(u SyscallUpdate) SyscallPolicy {
		t.Helper()
		p, _, err := u.apply(&cur)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	wideRule := answer(SyscallUpdate{Layers: []SyscallLayer{{Reason: "approver", Override: SyscallSet{Allow: []string{"io_uring_setup"}, Rules: []SyscallRule{allowUnshareNewUser}}}}})
	if err := syscallsWithin(asked, wideRule); err == nil || !strings.Contains(err.Error(), "unshare") {
		t.Errorf("an answer allowing unshare(CLONE_NEWUSER) passed: %v", err)
	}
	wideMode := answer(SyscallUpdate{Mode: SysObserve, Layers: ask.Layers})
	if err := syscallsWithin(asked, wideMode); err == nil || !strings.Contains(err.Error(), "observe") {
		t.Errorf("an answer switching to observe passed: %v", err)
	}
	if err := syscallsWithin(asked, answer(ask)); err != nil {
		t.Errorf("the ask itself: %v", err)
	}
	if err := syscallsWithin(asked, cur); err != nil {
		t.Errorf("an answer narrower than the ask (nothing): %v", err)
	}
	// An ask for observe may be answered with it.
	obs := SyscallUpdate{Mode: SysObserve}
	askedObs, _, _ := obs.apply(&cur)
	if err := syscallsWithin(askedObs, askedObs); err != nil {
		t.Errorf("an observe asked and answered: %v", err)
	}
}

// H6: a predecessor that carried no expiries (it did not know the field)
// may have dropped an approval's Until; a live policy looser than the
// Spec's from one is adopted unknown (no update is made on it), and the
// expiries a new one carries come through.
func TestSyscallAdoptedLooserPolicyWithoutCarriedExpiriesIsUnknown(t *testing.T) {
	spec := Spec{Kind: KindBwrap, Syscalls: &SyscallPolicy{Preset: SysPresetSecure}}
	loose := SyscallPolicy{Preset: SysPresetSecure, Layers: []SyscallLayer{{Reason: "approved", Override: SyscallSet{Allow: []string{"io_uring_setup"}}}}}
	tight := SyscallPolicy{Preset: SysPresetSecure, Layers: []SyscallLayer{{Reason: "owner", Add: SyscallSet{Deny: []string{"uname"}}}}}
	observe := SyscallPolicy{Preset: SysPresetSecure, Mode: SysObserve}
	h := &LocalHost{clk: newFakeClock()}
	adopt := func(bh BoxHandover) *hostSys {
		b := &localBox{h: h, id: "b1", spec: spec}
		bh.Spec = spec
		raw, err := json.Marshal(bh)
		if err != nil {
			t.Fatal(err)
		}
		var back BoxHandover
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		adoptSys(b, back)
		return b.sys.Load()
	}
	for _, c := range []struct {
		name    string
		bh      BoxHandover
		unknown bool
	}{
		{"looser, no expiries carried", BoxHandover{Syscalls: &loose}, true},
		{"observe, no expiries carried", BoxHandover{Syscalls: &observe}, true},
		{"tighter, no expiries carried", BoxHandover{Syscalls: &tight}, false},
		{"looser, expiries carried (none)", BoxHandover{Syscalls: &loose, SysExpiriesCarried: true}, false},
	} {
		if hs := adopt(c.bh); hs.unknown != c.unknown {
			t.Errorf("%s: unknown %v, want %v", c.name, hs.unknown, c.unknown)
		}
	}
	until := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	e, _ := sysExpiryOf(until, mustResolve(t, *spec.Syscalls), loose)
	hs := adopt(BoxHandover{Syscalls: &loose, SysExpiries: []sysExpiry{e}, SysExpiriesCarried: true})
	if len(hs.expiries) != 1 || !hs.expiries[0].Until.Equal(until) || hs.expiries[0].Names[0] != "io_uring_setup" || hs.expiries[0].Before.Preset != SysPresetSecure {
		t.Fatalf("the carried approval end did not come through: %+v", hs.expiries)
	}
}
