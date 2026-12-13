package fleet

import (
	"errors"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// Until §10b is built nothing enrolls: a stub that admitted a member would
// be trust on first use.
func TestUnbuiltFleetEnrollsNothingAndPlacesNothing(t *testing.T) {
	if _, err := New(t.Context(), Config{}); !errors.Is(err, isolation.ErrNotImplemented) {
		t.Errorf("New: %v", err)
	}
	a := Paired(func([]byte) (string, bool) { return "m", true })
	if _, err := a.Verify(t.Context(), []byte("k"), isolation.MemberHello{Pool: "p"}); err == nil {
		t.Error("Paired verified a member")
	}
	if err := Static(nil).SetDesired(t.Context(), 1); err == nil {
		t.Error("Static took a desired count")
	}
	var m Manager
	if _, _, err := m.Acquire(t.Context(), isolation.Spec{}); !errors.Is(err, isolation.ErrNotImplemented) {
		t.Errorf("Acquire: %v", err)
	}
}
