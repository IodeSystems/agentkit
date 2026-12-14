package trust

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fallback struct{}

func (fallback) Resolve(context.Context, string) (map[string]string, error) {
	return map[string]string{"v": "env"}, nil
}

func TestTheResolverAsksTrustForTrustRefsOnlyAndWaitsForThePerson(t *testing.T) {
	w := newWorld(t)
	r := &Resolver{Trust: w.a.Host(w.h), Ctx: ctxBox}
	go func() {
		n := <-w.notes
		w.a.Decide(context.Background(), n.ID, Decision{Verdict: Approve})
	}()
	got, err := r.Resolve(t.Context(), "trust://GITHUB/token")
	if err != nil || got["token"] != w.sec["GITHUB"]["token"] || len(got) != 1 {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"op://x/y", "trust://", "trust://GITHUB/", "trust://GITHUB/a/b", "trust://bad name"} {
		if _, err := r.Resolve(t.Context(), bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	r.Fallback = fallback{}
	if got, err := r.Resolve(t.Context(), "env:X"); err != nil || got["v"] != "env" {
		t.Fatal(got, err)
	}
}

type boxKey struct{}

// One Resolver serves every box of a host: the box comes from each
// Resolve's ctx (isolation.BoxIDFrom), so box A's ask and box B's for the
// same ref are two requests a person sees apart, never one merged
// approval (secreview-3 M3).
func TestTheResolverNamesTheBoxFromTheCtxSoTwoBoxesAsksNeverMerge(t *testing.T) {
	w := newWorld(t)
	r := &Resolver{Trust: w.a.Host(w.h), Ctx: ctxBox, BoxOf: func(ctx context.Context) string { s, _ := ctx.Value(boxKey{}).(string); return s }}
	errs := make(chan error, 2)
	resolve := func(box string) {
		_, err := r.Resolve(context.WithValue(t.Context(), boxKey{}, box), "trust://GITHUB/token")
		errs <- err
	}
	go resolve("box-a")
	n1 := <-w.notes
	go resolve("box-b")
	var n2 Request
	select {
	case n2 = <-w.notes:
	case <-time.After(10 * time.Second):
		t.Fatal("box B's ask was merged into box A's: no second request")
	}
	if n1.ID == n2.ID || n1.Ctx.Box != "box-a" || n2.Ctx.Box != "box-b" {
		t.Fatalf("%s %q, %s %q", n1.ID, n1.Ctx.Box, n2.ID, n2.Ctx.Box)
	}
	for _, id := range []string{n1.ID, n2.ID} {
		if err := w.a.Decide(t.Context(), id, Decision{Verdict: Approve}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// With BoxOf set, a Resolve it names no box for is refused: asked as
// Ctx.Box it would merge with every other unnamed ask for the ref (the
// fleet manager's path did, secreview-4 M7).
func TestTheResolverRefusesAnAskBoxOfNamesNoBoxFor(t *testing.T) {
	w := newWorld(t)
	r := &Resolver{Trust: w.a.Host(w.h), Ctx: ctxBox, BoxOf: func(ctx context.Context) string { s, _ := ctx.Value(boxKey{}).(string); return s }}
	if _, err := r.Resolve(t.Context(), "trust://GITHUB/token"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "names no box") {
		t.Fatalf("an ask naming no box: %v", err)
	}
	select {
	case n := <-w.notes:
		t.Fatalf("the person was asked: %+v", n)
	default:
	}
}
