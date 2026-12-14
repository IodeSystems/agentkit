package isolation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWithNoAuthorizerSidewaysIsDeniedAndSameOwnerPasses(t *testing.T) {
	ctx := t.Context()
	if err := authorize(ctx, nil, nil, Access{Op: OpEndpointUse, Target: "hz/sess-42/db", Sideways: true}); !errors.Is(err, ErrDenied) {
		t.Errorf("sideways: %v", err)
	}
	if err := authorize(ctx, nil, nil, Access{Op: "fs.read", Target: "/w/a"}); err != nil {
		t.Errorf("same owner: %v", err)
	}
}

func TestAPendingDecisionWaitsForTheAnswerOrItsWait(t *testing.T) {
	var ds Decisions
	az := func(ctx context.Context, a Access) (Decision, error) {
		return Decision{Verdict: Pending, ID: "d1"}, nil
	}
	done := make(chan error, 1)
	go func() { done <- authorize(t.Context(), az, &ds, Access{Op: OpEndpointFork, Sideways: true}) }()
	ds.Decide("d1", Decision{Verdict: Allow})
	if err := <-done; err != nil {
		t.Errorf("allowed: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	az2 := func(ctx context.Context, a Access) (Decision, error) {
		return Decision{Verdict: Pending, ID: "d2"}, nil
	}
	if err := authorize(ctx, az2, &ds, Access{Op: OpEndpointFork}); !errors.Is(err, ErrDenied) {
		t.Errorf("unanswered: %v", err)
	}
}

func TestADenyCarriesItsReason(t *testing.T) {
	az := func(ctx context.Context, a Access) (Decision, error) {
		return Decision{Verdict: Deny, Reason: "prod is MCP only"}, nil
	}
	err := authorize(t.Context(), az, nil, Access{Op: OpEndpointFerry, Target: "db/prod"})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "prod is MCP only") {
		t.Errorf("%v", err)
	}
}
