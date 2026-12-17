package keypart_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust/keypart"
)

// hostShare is part 1's 32 bytes, as a device sends it in SplitIn.
func hostShare(h *keypart.HostPart) []byte { return h.Secret() }

// A split dealt on the device: the host refuses part 2 or 3 in the
// part-1 slot by name, stores the right one pending (it signs nothing),
// and the proof ceremony makes it active; a failed proof leaves it
// pending and a new Split tries again; an active key cannot be split
// over; only the owner splits.
func TestSplitRefusesTheWrongPartAndTheProofActivates(t *testing.T) {
	w := newWorld(t, worldOpt{})
	pub, host, parts, err := keypart.Deal(nil, [8]byte{})
	if err != nil {
		t.Fatal(err)
	}
	share2 := keypart.ShareT(parts[0])
	in := keypart.SplitIn{Mode: keypart.ModeGenerate, Public: pub, Part1: share2}
	if _, err := w.kp.Split(w.ctx, w.alice, in); !errors.Is(err, keypart.ErrPartMisplaced) || !strings.Contains(err.Error(), "part 2 of key "+pub.MinisignIDString()) || !strings.Contains(err.Error(), "device") {
		t.Fatalf("part 2 in the part-1 slot: %v", err)
	}
	share3 := keypart.ShareT(parts[1])
	in.Part1 = share3
	if _, err := w.kp.Split(w.ctx, w.alice, in); !errors.Is(err, keypart.ErrPartMisplaced) || !strings.Contains(err.Error(), "part 3") {
		t.Fatalf("part 3 in the part-1 slot: %v", err)
	}
	in.Part1 = hostShare(host)
	if _, err := w.kp.Split(w.ctx, keypart.Person{Sub: "bob"}, in); !errors.Is(err, keypart.ErrForbidden) {
		t.Fatalf("not the owner: %v", err)
	}
	out, err := w.kp.Split(w.ctx, w.alice, in)
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != keypart.KindProof || !strings.HasPrefix(string(out.Message), keypart.ProofPrefix+out.Ceremony) {
		t.Fatalf("the proof: %+v", out)
	}
	if !pending(t, w, pub) {
		t.Fatal("not pending before its proof")
	}
	// A proof with another key's part fails: still pending.
	dev := w.device(0, 2)
	if _, err := dev.Finish(w.direct(w.alice), out); err == nil {
		t.Fatal("another key's part proved the split")
	}
	if !pending(t, w, pub) {
		t.Fatal("a failed proof changed the key")
	}
	out, _ = w.kp.Split(w.ctx, w.alice, in)
	ro, err := (&deviceT{w, parts[0]}).finish(out)
	if err != nil || ro.State != keypart.StateTested || ro.Key == nil || !ro.Key.Active || ro.Key.Mode != keypart.ModeGenerate || ro.Key.By != "Alice" {
		t.Fatalf("the proof: %v %+v", err, ro)
	}
	if pending(t, w, pub) {
		t.Fatal("still pending after its proof")
	}
	if _, err := w.kp.Split(w.ctx, w.alice, in); !errors.Is(err, keypart.ErrConflict) {
		t.Fatalf("splitting an active key again: %v", err)
	}
	// Active, after the host rebuilds its Authority: it approves a run.
	w.attach(worldOpt{})
	r := w.askRun()
	b, err := w.kp.Begin(w.ctx, w.alice, keypart.BeginIn{Request: r.ID, Key: pub.KeyID()})
	if err != nil {
		t.Fatal(err)
	}
	if ro, err := (&deviceT{w, parts[1]}).finish(b); err != nil || ro.State != keypart.StateApproved {
		t.Fatalf("the new key approving with its backup part: %v", err)
	}
}

type deviceT struct {
	w    *world
	part *keypart.Part
}

func (d *deviceT) finish(out keypart.BeginOut) (keypart.RoundOut, error) {
	dev := d.w.device(0, 2)
	dev.Part = d.part
	return dev.Finish(d.w.direct(d.w.alice), out)
}

func pending(t *testing.T, w *world, pub keypart.Public) bool {
	t.Helper()
	ks, _ := w.kp.ListKeys(w.ctx)
	for _, k := range ks.Keys {
		if k.KeyID == pub.KeyID() {
			return !k.Active
		}
	}
	t.Fatal("the key is not listed")
	return false
}
