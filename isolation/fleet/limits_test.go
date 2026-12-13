package fleet

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// A raise of a member's box's limits reached the member's Ceiling as
// OpSetLimits, the op a Ceiling lets a manager tighten boxes with: it let
// the manager loosen them too. The Ceiling is asked a raise as
// OpRaiseLimits, with the direction labels, and may refuse it while a
// lowering still passes it.
func TestAMembersCeilingIsAskedARaiseOfLimitsAsItsOwnOp(t *testing.T) {
	f, att := staticFixture(t, nil)
	var mu sync.Mutex
	var seen []isolation.Access
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, ceiling: func(_ context.Context, a isolation.Access) error {
		if a.Op != isolation.OpRaiseLimits && a.Op != isolation.OpSetLimits {
			return nil
		}
		mu.Lock()
		seen = append(seen, a)
		mu.Unlock()
		if a.Op == isolation.OpRaiseLimits {
			return errors.New("no raises here")
		}
		return nil
	}})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// cpu.weight above the kernel's 100: a raise.
	if err := b.SetLimits(t.Context(), isolation.Limits{CPUWeight: 200}); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "no raises here") {
		t.Fatalf("a raise past the member's Ceiling: %v", err)
	}
	// A lowering passes the Ceiling (the fake member's driver has no
	// cgroup, so it fails after, not as a refusal).
	if err := b.SetLimits(t.Context(), isolation.Limits{Pids: 50}); err != nil && strings.Contains(err.Error(), "no raises here") {
		t.Fatalf("a lowering was refused as a raise: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0].Op != isolation.OpRaiseLimits || seen[1].Op != isolation.OpSetLimits {
		t.Fatalf("the Ceiling was asked %+v, want a raise then a set", seen)
	}
	if l := seen[0].TargetLabels; l["limits.cpu_weight"] != "raise" || l["limits.cpu_weight.from"] != "100" || l["limits.cpu_weight.to"] != "200" {
		t.Errorf("the raise's labels: %v", l)
	}
	if l := seen[1].TargetLabels; l["limits.pids"] != "lower" || l["limits.pids.from"] != "max" || l["limits.pids.to"] != "50" {
		t.Errorf("the lowering's labels: %v", l)
	}
}
