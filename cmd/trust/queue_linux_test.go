//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The inotify watch wakes for an entry made in the directory (the event is
// queued before Wait, so nothing here waits on time), ends on ctx, and
// fails once the directory is gone.
func TestInotifyEventsWakeOnAnEntryEndOnCtxAndFailWhenTheDirGoes(t *testing.T) {
	q := newQueue(t)
	w, err := newInotify(q)
	if err != nil {
		t.Skip("no inotify here:", err)
	}
	defer w.Close()
	put(t, q, "0123456789abcdef", "")
	if err := w.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a done ctx: %v", err)
	}
	// Cancelled while blocked in Read: the deadline ends it.
	ctx, cancel = context.WithCancel(t.Context())
	res := make(chan error, 1)
	go func() { res <- w.Wait(ctx) }()
	cancel()
	if err := <-res; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled mid-wait: %v", err)
	}
	os.Remove(filepath.Join(q, "0123456789abcdef"))
	os.Chmod(q, 0o700)
	if err := os.Remove(q); err != nil {
		t.Fatal(err)
	}
	for {
		if err := w.Wait(t.Context()); err != nil {
			break // the delete event: the watch is gone
		}
		// earlier events (the remove of the entry) wake it first
	}
}
