package resourcetest

import (
	"context"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// Suite is the hooks a provider gives the suite beyond its params.
type Suite struct {
	// Params are the caller params every acquire passes.
	Params map[string]string
	// Load puts load on an acquired resource, so a metric marked measured
	// must move. nil skips that check, said in the log.
	Load func(ctx context.Context, h isolation.ResourceHandle, facts isolation.ResourceFacts) error
	// Snapshot is the provider's view of its shared service (role and
	// database lists, say), compared before and after the Hostile pass.
	// nil: the Hostile pass still runs every verb, and says it could not
	// check what changed.
	Snapshot func(ctx context.Context) ([]byte, error)
	// Reach reports whether facts (box A's) can connect to other (box
	// B's resource): the Hostile pass's isolation check.
	Reach func(ctx context.Context, facts, other isolation.ResourceFacts) (bool, error)
}

// Run is the suite over p with params and no hooks.
func Run(t *testing.T, p isolation.ResourceProvider, params map[string]string) {
	t.Helper()
	RunSuite(t, p, Suite{Params: params})
}

// RunSuite is the suite over p with s's hooks. Not built yet (design §4b):
// it fails the test.
func RunSuite(t *testing.T, p isolation.ResourceProvider, s Suite) {
	t.Helper()
	t.Fatalf("resourcetest: the conformance suite is not built yet (design §4b): %v", isolation.ErrNotImplemented)
}
