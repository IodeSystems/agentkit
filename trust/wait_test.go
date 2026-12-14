package trust

import (
	"context"
	"errors"
	"runtime"
	"testing"
)

// A Wait on an id that does not exist (or is not the asker's) holds no
// entry, and a Wait that ends releases its own: the waiter map stays
// bounded whatever ids a requester makes up (secreview-3 low).
func TestWaitOnMadeUpIdsLeavesNoWatcherBehind(t *testing.T) {
	w := newWorld(t)
	who := HostRequester(w.h)
	for i := range 1000 {
		if _, err := w.a.Wait(t.Context(), who, randomHex(16), StatePending, 1); !errors.Is(err, ErrNotFound) {
			t.Fatal(i, err)
		}
	}
	if n := w.a.watched(); n != 0 {
		t.Fatalf("%d watchers for ids that do not exist", n)
	}
	_, p, err := w.a.AskSecret(t.Context(), who, SecretAsk{Ref: "GITHUB/token", Ctx: ctxBox}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.Wait(t.Context(), HostRequester(w.h2), p.ID, StatePending, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal("another requester's request:", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := w.a.Wait(ctx, who, p.ID, StatePending, 0); done <- err }()
	for w.a.watched() != 1 {
		runtime.Gosched()
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if n := w.a.watched(); n != 0 {
		t.Fatalf("a finished Wait left %d watchers", n)
	}
}

// Only an existing request is watched: with the waiter map full, a Wait
// on a made-up id is "not found", never "too many" (and takes no slot).
func TestAWaitOnAMadeUpIdIsNotFoundEvenWhenTheWaiterMapIsFull(t *testing.T) {
	w := newWorld(t)
	var releases []func()
	for range MaxWatched {
		_, rel, err := w.a.watch(randomHex(16))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	if _, err := w.a.Wait(t.Context(), HostRequester(w.h), randomHex(16), StatePending, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a made-up id with the map full: %v", err)
	}
	for _, r := range releases {
		r()
	}
	if n := w.a.watched(); n != 0 {
		t.Fatal(n)
	}
}
