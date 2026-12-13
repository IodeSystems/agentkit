package trust

import (
	"context"
	"errors"
	"testing"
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
