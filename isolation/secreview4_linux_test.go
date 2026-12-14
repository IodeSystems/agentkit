//go:build linux

package isolation

import (
	"testing"
	"time"
)

// A grant that let a SetLimits raise a paranoid box past its tight bounds
// is undone at its expiry: the limits are lowered back to the bounds then,
// not left raised until something else touches them.
func TestAnExpiredGrantsRaisedLimitsAreLoweredAtExpiry(t *testing.T) {
	needSeccomp(t)
	bwrapOK := layer(SourceHost, "this host runs paranoid boxes in bwrap", ProfileSet{}, ProfileSet{Kinds: ProfileItems{Allow: []string{string(KindBwrap)}}})
	h, _ := newTestHost(t, LocalHostConfig{CgroupParent: cgroupParent(t), Policy: HostPolicy{
		Profiles:    map[string][]ProfileLayer{ProfileParanoid: {bwrapOK}},
		VerifyGrant: func(ProfileGrant, ProfileLayer) error { return nil }}})
	clk := newFakeClock()
	h.clk = clk
	b := acquire(t, h, Spec{Limits: capped, ScratchMax: 1 << 30, Profile: &ProfileSpec{Name: ProfileParanoid}})
	g := layer(SourceGrant, "approved by carl: a big build", ProfileSet{Limits: ProfileItems{Allow: []string{itemLimOverTight}}}, ProfileSet{})
	g.Grant = &ProfileGrant{ID: "g-1", Scope: "box:" + h.Instance() + "/" + b.ID(), Expires: clk.Now().Add(time.Hour), Diff: g.DiffHash()}
	owner := WithIdentity(t.Context(), Identity{ID: "carl", Owner: true})
	if err := h.UpdateProfile(owner, b.ID(), ProfileUpdate{Layers: []ProfileLayer{g}}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetLimits(owner, Limits{MemoryMax: 9 << 30, Pids: 2048}); err != nil {
		t.Fatalf("a raise under the grant: %v", err)
	}
	lb := h.box(b.ID())
	if l := lb.curLimits(); l.MemoryMax != 9<<30 || l.Pids != 2048 {
		t.Fatalf("raised to %+v", l)
	}
	clk.advance(2 * time.Hour)
	if l := lb.curLimits(); l.MemoryMax != 8<<30 || l.Pids != 1024 {
		t.Fatalf("after the grant expired the limits are %+v, want the paranoid bounds", l)
	}
}
