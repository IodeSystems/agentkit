package mcpmgr

import (
	"context"
	"errors"
	"testing"
)

// The episode marker is a chain: a refresh nested laptop → desk → laptop is a
// re-entry of the laptop's gate (it would wait on the slot the outer laptop
// episode holds), while desk inside laptop is an ordinary episode of its own.
// A single per-ctx marker (the innermost gate only) loses the outer one and
// deadlocks the third call.
func TestANestedRefreshIsAReEntryOfEveryGateOnItsChain(t *testing.T) {
	laptop, desk := NewAuthGate(), NewAuthGate()
	var deskRan, innerLaptop error
	err := laptop.refresh(context.Background(), laptop.generation(), func(ctx context.Context) error {
		deskRan = desk.refresh(ctx, desk.generation(), func(ctx context.Context) error {
			innerLaptop = laptop.refresh(ctx, laptop.generation(), func(context.Context) error {
				t.Error("the laptop's refresh ran inside its own episode")
				return nil
			})
			return nil
		})
		return nil
	})
	if err != nil || deskRan != nil {
		t.Errorf("outer laptop %v, desk %v: both are ordinary episodes", err, deskRan)
	}
	if !errors.Is(innerLaptop, errReentered) {
		t.Errorf("laptop inside desk inside laptop: %v, want errReentered", innerLaptop)
	}
	if laptop.generation() != 1 || desk.generation() != 1 {
		t.Errorf("generations %d and %d, want one episode each", laptop.generation(), desk.generation())
	}
}

// A caller that gave up (its ctx done, its refresh failed) is not an outcome:
// the generation does not move, so the next caller runs the refresh itself
// rather than inheriting a cancellation. A refusal with a live ctx IS one,
// handed to the request sent before it.
func TestAGateRecordsARefusalButNotACallerThatGaveUp(t *testing.T) {
	g := NewAuthGate()
	ctx, cancel := context.WithCancel(context.Background())
	sent := g.generation()
	if err := g.refresh(ctx, sent, func(ctx context.Context) error { cancel(); return ctx.Err() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a refresh whose caller gave up: %v", err)
	}
	if g.generation() != sent {
		t.Error("a caller that gave up moved the generation: its cancel would be handed to the others")
	}
	refused := errors.New("refused")
	if err := g.refresh(context.Background(), sent, func(context.Context) error { return refused }); err != refused {
		t.Fatalf("refresh: %v", err)
	}
	ran := false
	if err := g.refresh(context.Background(), sent, func(context.Context) error { ran = true; return nil }); err != refused || ran {
		t.Errorf("a request sent before the refusal got %v (ran %v), want the refusal and no second run", err, ran)
	}
}
