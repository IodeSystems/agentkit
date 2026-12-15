package isolation

// What a keep-boxes handover carries beyond the box itself: the host's
// record of what it pushed (movepristine.go) and the box's admission slot
// (slots.go). The successor is in this process (adoptHere).

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// After a handover the host's record of a pushed tree's .git was gone, so
// the successor's move refused the pushed .git entries it would have
// carried. The record rides the handover: the move carries them, and still
// refuses one the box changed.
func TestAMoveAfterAHandoverCarriesThePushedGitEntries(t *testing.T) {
	needBwrap(t, NetNone)
	cfg := LocalHostConfig{AgentPath: agentPath(t), Orphan: time.Hour, ScratchDir: t.TempDir()}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	spec := Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}, Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}}
	a, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	pushed := map[string]string{".git/config": "[core]\n", ".git/HEAD": "ref: refs/heads/main\n", "src.go": "package x\n"}
	if err := w.PushTree(t.Context(), "", tarOf(t, pushed, map[string]string{".git/link": "config"})); err != nil {
		t.Fatal(err)
	}
	runIn(t, w, "echo '[core] fsmonitor=evil' > .git/config")
	id := a.ID()
	ho := handOver(t, h, l)
	if len(ho.Boxes) != 1 || len(ho.Boxes[0].Pristine) != 3*pristinePair {
		t.Fatalf("the handover carries %d bytes of push record, want 3 entries (config, HEAD, link)", len(ho.Boxes[0].Pristine))
	}
	cfg.ScratchDir = t.TempDir()
	h2 := adoptHere(t, h, ho, cfg)
	rh2 := remoteHost(t, serveHostLink(t, h2), RemoteHostOptions{As: "session-a"})
	spec.Workspace = nil
	b, rep, err := rh2.MoveWorkspace(t.Context(), WorkspaceRef{Box: id, Workspace: "w"}, spec, MoveOptions{Release: ReleaseOptions{Discard: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer rh2.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	var refused []string
	for _, r := range rep.Refused {
		refused = append(refused, r.Path)
	}
	if !slices.Equal(refused, []string{".git/config"}) {
		t.Errorf("refused %v, want only the .git/config the box changed", refused)
	}
	if out := runIn(t, mustWS(t, b, "w"), "cat .git/HEAD src.go; readlink .git/link"); out != "ref: refs/heads/main\npackage x\nconfig\n" {
		t.Errorf("in the new box: %q", out)
	}
}

// A carried record that is not whole pairs, or over the cap, is dropped
// whole: nothing of a record this build did not write is trusted.
func TestACarriedPushRecordThatDoesNotParseIsDroppedWhole(t *testing.T) {
	b := &localBox{pristine: map[pristineKey]pristineEntry{
		pristineKeyOf("/w", ".git/HEAD"): pristineDigest('0', false, "x"),
		pristineKeyOf("/w", "l"):         pristineDigest('2', false, "HEAD"),
	}}
	carry := b.carryPristineLocked()
	if m := adoptPristine(carry); len(m) != 2 || m[pristineKeyOf("/w", "l")] != pristineDigest('2', false, "HEAD") {
		t.Fatalf("the round trip: %v", m)
	}
	if m := adoptPristine(carry[:len(carry)-1]); m != nil {
		t.Fatalf("a torn record was adopted: %v", m)
	}
	if m := adoptPristine(make([]byte, (pristineCarryMax+1)*pristinePair)); m != nil {
		t.Fatal("a record over the cap was adopted")
	}
}

// slotsHeld is how many of s's slots a fresh description sees held: what
// a second process sees.
func slotsHeld(t *testing.T, s Slots) int {
	t.Helper()
	hs, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	return len(hs)
}

// A box handed over ran outside the admission budget: its slot was the
// old process's description, dropped at the exec. The slot's descriptor
// rides the handover (an flock is the open file's, so the dup keeps it
// held across the exec): a second process sees the budget used until the
// box's release in the successor.
func TestAnAdoptedBoxHoldsItsAdmissionSlotInTheSuccessor(t *testing.T) {
	slots := Slots{Dir: t.TempDir() + "/slots", N: 1}
	cfg := LocalHostConfig{AgentPath: agentPath(t), Orphan: time.Hour, ScratchDir: t.TempDir(), Admission: &Admission{Slots: slots}}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	a, _, err := rh.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	id := a.ID()
	old := h.box(id).slot
	ho := handOver(t, h, l)
	if ho.Boxes[0].Slot == nil {
		t.Fatal("the handover carries no slot")
	}
	cfg.ScratchDir = t.TempDir()
	h2 := adoptHere(t, h, ho, cfg)
	// The exec closes the predecessor's descriptor (close-on-exec).
	_ = old.Release()
	if n := slotsHeld(t, slots); n != 1 {
		t.Fatalf("after the handover a second process sees %d slots held, want 1", n)
	}
	if _, err := slots.TryAcquire(SlotHolder{}); !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("an acquire with the adopted box's slot held: %v, want ErrAtCapacity", err)
	}
	if hs, _ := slots.Status(); len(hs) != 1 || hs[0].Box != id || hs[0].Over || hs[0].Slot != 0 {
		t.Errorf("the slots held: %+v, want slot 0 for box %s (the one it held, not an over slot)", hs, id)
	}
	rh2 := remoteHost(t, serveHostLink(t, h2), RemoteHostOptions{As: "session-a"})
	if _, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	s, err := slots.TryAcquire(SlotHolder{})
	if err != nil {
		t.Fatalf("after the release in the successor: %v", err)
	}
	s.Release()
}

// A box adopted where no slot came with it (a predecessor without
// Admission) and the budget is full is adopted anyway, over the budget,
// and counted: while it lives a new acquire waits even once a slot frees,
// and after its release one is taken.
func TestABoxAdoptedOverAFullBudgetIsCountedSoNewAcquiresWait(t *testing.T) {
	slots := Slots{Dir: t.TempDir() + "/slots", N: 1}
	cfg := LocalHostConfig{AgentPath: agentPath(t), Orphan: time.Hour, ScratchDir: t.TempDir()}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	a, _, err := rh.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	id := a.ID()
	other, err := slots.TryAcquire(SlotHolder{})
	if err != nil {
		t.Fatal(err)
	}
	ho := handOver(t, h, l)
	evs := newHostEvents()
	cfg.ScratchDir, cfg.Admission, cfg.OnEvent = t.TempDir(), &Admission{Slots: slots}, evs.add
	h2 := adoptHere(t, h, ho, cfg)
	if h2.box(id) == nil {
		t.Fatal("the box was not adopted over a full budget")
	}
	if !evs.has("box.admission-over", id) {
		t.Error("no box.admission-over event")
	}
	other.Release()
	if n := slotsHeld(t, slots); n != 1 {
		t.Fatalf("a second process sees %d held, want the adopted box's 1", n)
	}
	if _, err := slots.TryAcquire(SlotHolder{}); !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("an acquire with the box over the budget: %v, want ErrAtCapacity", err)
	}
	rh2 := remoteHost(t, serveHostLink(t, h2), RemoteHostOptions{As: "session-a"})
	if _, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	s, err := slots.TryAcquire(SlotHolder{})
	if err != nil {
		t.Fatalf("after the over-budget box's release: %v", err)
	}
	s.Release()
}
