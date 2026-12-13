package isolation

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

// limitBox is a Box owned by "alice" that records the limits set on it.
type limitBox struct {
	Box
	mu  sync.Mutex
	got []Limits
}

func (b *limitBox) ID() string { return "box-a" }
func (b *limitBox) Info(context.Context) (BoxInfo, error) {
	return BoxInfo{ID: "box-a", Owner: "alice"}, nil
}
func (b *limitBox) SetLimits(_ context.Context, l Limits) error {
	b.mu.Lock()
	b.got = append(b.got, l)
	b.mu.Unlock()
	return nil
}
func (b *limitBox) Close() error { return nil }

// openHost opens its one box for anyone: what a Sideways open grant leaves.
type openHost struct {
	Host
	b *limitBox
}

func (h openHost) Open(context.Context, string) (Box, error) { return h.b, nil }

// box.setlimits went straight to the box with no gate: a link granted only
// open on another owner's box could set its memory to a few pages and OOM
// it. It is now OpSetLimits, Sideways for a non-owner (and with no
// Authorizer, refused); the owner's still passes.
func TestALinkThatMayOnlyOpenAnothersBoxCannotSetItsLimits(t *testing.T) {
	lb := &limitBox{}
	h := openHost{b: lb}
	ob, err := servedOver(t, h, otherLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.SetLimits(t.Context(), Limits{MemoryMax: 4096}); !errors.Is(err, ErrDenied) {
		t.Errorf("another link's SetLimits: %v, want ErrDenied", err)
	}
	own, err := servedOver(t, h, ownerLink, ServeHostConfig{}).Open(t.Context(), "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := own.SetLimits(t.Context(), Limits{MemoryMax: 1 << 30}); err != nil {
		t.Errorf("the owner's SetLimits: %v", err)
	}
	lb.mu.Lock()
	defer lb.mu.Unlock()
	if len(lb.got) != 1 || lb.got[0].MemoryMax != 1<<30 {
		t.Errorf("limits set %+v, want the owner's only", lb.got)
	}
}

// resBox records the link and via its resource calls are decided with.
type resBox struct {
	limitBox
	mu        sync.Mutex
	link, via Identity
}

func (b *resBox) AcquireResource(ctx context.Context, name string, _ ResourceAcquireOptions) (ResourceFacts, error) {
	b.mu.Lock()
	b.link, b.via = LinkFrom(ctx), ViaFrom(ctx)
	b.mu.Unlock()
	return ResourceFacts{}, nil
}

type resOpenHost struct {
	Host
	b *resBox
}

func (h resOpenHost) Open(context.Context, string) (Box, error) { return h.b, nil }

// box.resource-* named the serving link (a fleet manager's) as the caller's
// Link, where every other call on a forwarded handle names the caller's
// own link with the manager's as Via: a grant keyed on the caller's link
// was asked about the manager's instead. They name the opener's now.
func TestAResourceCallOnAForwardedHandleNamesTheCallersLink(t *testing.T) {
	rb := &resBox{}
	mgr := Identity{ID: "key:manager", Owner: true, Kind: SecureKey}
	rh, err := NewRemoteHost(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
		host, client := net.Pipe()
		ServeHost(host, mgr, resOpenHost{b: rb}, ServeHostConfig{Forwarded: true})
		return client, nil
	}, RemoteHostOptions{NoRedial: true, Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	callerLink := Identity{ID: "key:alice-device", Kind: SecureKey}
	ctx := withLink(WithIdentity(t.Context(), Identity{ID: "alice"}), callerLink)
	b, err := rh.Open(ctx, "box-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcquireResource(ctx, "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.link.ID != callerLink.ID || rb.via.ID != mgr.ID {
		t.Errorf("decided with link %q via %q, want link %q via %q", rb.link.ID, rb.via.ID, callerLink.ID, mgr.ID)
	}
}
