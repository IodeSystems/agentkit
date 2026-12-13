package fleet

import (
	"context"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// gpuHost is a member host with two (fake) cards in its Capacity, whose
// Acquire starts the box without them (no test host has a card): the
// Manager's placement is what these tests read.
type gpuHost struct{ isolation.Host }

func (h gpuHost) Capacity(ctx context.Context) (isolation.Capacity, error) {
	c, err := h.Host.Capacity(ctx)
	c.GPUs = []isolation.GPUState{{GPU: isolation.GPU{UUID: "GPU-a"}}, {GPU: isolation.GPU{UUID: "GPU-b", Index: 1}}}
	return c, err
}

func (h gpuHost) Acquire(ctx context.Context, spec isolation.Spec) (isolation.Box, isolation.Resolution, error) {
	spec.GPUs, spec.GPUExclusive = nil, false
	return h.Host.Acquire(ctx, spec)
}

// noGPUHost is a member host with no card, whatever the test machine has.
type noGPUHost struct{ isolation.Host }

func (h noGPUHost) Capacity(ctx context.Context) (isolation.Capacity, error) {
	c, err := h.Host.Capacity(ctx)
	c.GPUs = nil
	return c, err
}

func gpuSpec(target string, exclusive bool, gpus ...string) isolation.Spec {
	s := wipeSpec(target)
	s.GPUs, s.GPUExclusive = gpus, exclusive
	return s
}

// (ii) Placement counts each member's cards: a GPU box goes only to a
// member whose Capacity has the card (a member with none, or without that
// UUID, is refused for good), and GPUExclusive holds between this
// Manager's boxes: an exclusive box keeps the card from every other box
// until it ends, and a shared one keeps it from an exclusive one.
func TestGPUPlacementCountsEachMembersCards(t *testing.T) {
	f, att := staticFixture(t, nil)
	f.enroll(att, "g-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 4, served: func(h isolation.Host) isolation.Host { return gpuHost{h} }})
	f.enroll(att, "c-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 4, served: func(h isolation.Host) isolation.Host { return noGPUHost{h} }})
	ctx := t.Context()
	if _, _, err := f.m.Acquire(ctx, gpuSpec("member:c-1", false, isolation.GPUAll)); err == nil || !strings.Contains(err.Error(), "member c-1 has no GPU") {
		t.Errorf("a GPU box on a member with no card: %v", err)
	}
	if _, _, err := f.m.Acquire(ctx, gpuSpec("member:g-1", false, "GPU-zz")); err == nil || !strings.Contains(err.Error(), "member g-1 has no GPU GPU-zz") {
		t.Errorf("a GPU box naming a card the member lacks: %v", err)
	}
	ex, _, err := f.m.Acquire(ctx, gpuSpec("", true, "GPU-a"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ex.ID(), "g-1/") {
		t.Fatalf("the GPU box went to %s", ex.ID())
	}
	if _, _, err := f.m.Acquire(ctx, gpuSpec("", true, "GPU-a")); err == nil || !strings.Contains(err.Error(), "GPU GPU-a is held by "+ex.ID()) {
		t.Errorf("a second exclusive box on a held card: %v", err)
	}
	if _, _, err := f.m.Acquire(ctx, gpuSpec("", false, "GPU-a")); err == nil || !strings.Contains(err.Error(), "held exclusively by "+ex.ID()) {
		t.Errorf("a shared box on an exclusively held card: %v", err)
	}
	other, _, err := f.m.Acquire(ctx, gpuSpec("", true, "GPU-b")) // the other card is free
	if err != nil {
		t.Fatalf("the other card: %v", err)
	}
	other.Close()
	if _, err := f.m.Release(ctx, other.ID(), isolation.ReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	ex.Close()
	if _, err := f.m.Release(ctx, ex.ID(), isolation.ReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	sh, _, err := f.m.Acquire(ctx, gpuSpec("", false, "GPU-a"))
	if err != nil {
		t.Fatalf("the card after its exclusive box ended: %v", err)
	}
	defer sh.Close()
	if _, _, err := f.m.Acquire(ctx, gpuSpec("", true, isolation.GPUAll)); err == nil || !strings.Contains(err.Error(), "is held by "+sh.ID()) {
		t.Errorf("an exclusive all-cards box beside a shared one: %v", err)
	}
	sh2, _, err := f.m.Acquire(ctx, gpuSpec("", false, "GPU-a")) // shared beside shared
	if err != nil {
		t.Fatalf("a second shared box: %v", err)
	}
	sh2.Close()
}

// (ii) §8's GPU reuse rule: GPU memory is not scrubbed between boxes, so
// after alice's GPU box another owner's box is not placed on that machine,
// even after a recreate resets its tenants (a recreated container runs on
// the same card), unless the pool declares a scrub (Pool.GPUScrub).
func TestAfterAGPUBoxAnotherOwnersBoxNeedsAScrub(t *testing.T) {
	for _, scrub := range []bool{false, true} {
		t.Run(map[bool]string{false: "no scrub", true: "scrub"}[scrub], func(t *testing.T) {
			att := &keyed{}
			var f *fixture
			f = newFixture(t, []Pool{{Name: "compose", Attestor: att, GPUScrub: scrub,
				Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) })}}, nil)
			f.enroll(att, "c-1", memberOpt{pool: "compose", fake: isolation.KindLandlock, served: func(h isolation.Host) isolation.Host { return gpuHost{h} }})
			alice, bob := as(t.Context(), "alice"), as(t.Context(), "bob")
			spec := gpuSpec("member:c-1", false, isolation.GPUAll)
			spec.After = isolation.AfterDestroy // the static machine is recreated after it
			_, from := f.ev.last()
			b, _, err := f.m.Acquire(alice, spec)
			if err != nil {
				t.Fatal(err)
			}
			b.Close()
			if _, err := f.m.Release(alice, b.ID(), isolation.ReleaseOptions{Discard: true}); err != nil {
				t.Fatal(err)
			}
			f.ev.waitFor(t, from, "member.recreate", "c-1")
			f.ev.waitFor(t, from, "member.enroll", "c-1")
			if rec := f.store.get("c-1"); len(rec.Tenants) != 0 || len(rec.GPUTenants) != 1 || rec.GPUTenants[0].Owner != "alice" {
				t.Fatalf("after the recreate: tenants %v, GPU tenants %v (want none, alice)", rec.Tenants, rec.GPUTenants)
			}
			nb, _, err := f.m.Acquire(bob, wipeSpec("member:c-1"))
			if scrub {
				if err != nil {
					t.Fatalf("bob's box on a pool that scrubs: %v", err)
				}
				nb.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), "ran another owner's GPU box") {
				t.Fatalf("bob's box after alice's GPU box: %v", err)
			}
			ab, _, err := f.m.Acquire(alice, wipeSpec("member:c-1"))
			if err != nil {
				t.Fatalf("alice's own box: %v", err)
			}
			ab.Close()
		})
	}
}
