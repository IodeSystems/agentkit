package fleet

import (
	"context"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// host.list hid another owner's boxes ("another's labels are not its to
// read") while host.capacity's Held returned every box the Manager placed,
// with its owner, labels and redacted spec. Held now answers as host.list.
func TestCapacityHeldShowsACallerOnlyItsOwnBoxesAsListDoes(t *testing.T) {
	att := &keyed{}
	az := func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		if a.Sideways {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "no"}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}},
		func(c *Config) { c.Authorizer = az })
	f.enroll(att, "c-1", memberOpt{pool: "c"})
	alice := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	bob := serveManager(t, f, isolation.Identity{ID: "bob", Kind: isolation.SecureKey})
	spec := hostSpec(map[string]string{"customer": "acme-secret-project"})
	spec.Reuse = isolation.ReuseOwner
	b, _, err := alice.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := bob.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, bi := range c.Held {
		t.Errorf("bob's Capacity holds alice's box %s (labels %v)", bi.ID, bi.Spec.Labels)
	}
	c, err = alice.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Held) != 1 || c.Held[0].ID != b.ID() {
		t.Fatalf("alice's Capacity Held %+v, want her box %s", c.Held, b.ID())
	}
}
