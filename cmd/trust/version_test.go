package main

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

func TestExecNamesItsVersionAndArchOnEveryClaim(t *testing.T) {
	o := execDialOptions(trust.ExecConfig{URL: "wss://trust.example/link"})
	if o.Exec != (trust.ExecInfo{Version: trust.ExecVersion, Arch: runtime.GOARCH}) || o.Exec.Version == "" {
		t.Fatalf("exec's dial options name %+v", o.Exec)
	}
}

func TestAnUnsupportedExecIsToldPlainlyAndRunsNothing(t *testing.T) {
	var saw trust.ExecInfo
	tg := newTarget(t, func(h *trust.Hooks) {
		h.ClaimPolicy = func(_ context.Context, host trust.HostRecord, exec trust.ExecInfo, _ trust.Request) error {
			saw = exec
			return fmt.Errorf("update trust exec on %s to v9", host.Name)
		}
	})
	id := tg.approved(t)
	o := execGrant(tg.cfg, id, tg.deps())
	if o.State != "error" || !strings.Contains(o.Error, "trust does not accept this trust exec") ||
		!strings.Contains(o.Error, "update trust exec on target to v9") || !strings.Contains(o.Error, "still claimable") {
		t.Fatalf("%+v", o)
	}
	if tg.ran != 0 {
		t.Fatal("an unsupported exec ran the script")
	}
	if saw != execInfo() {
		t.Fatalf("the policy saw %+v, not this exec", saw)
	}
	// Nothing spent: the run is still approved for an exec trust accepts.
	if v, err := tg.a.Status(t.Context(), trust.HostRequester(trust.HostRecord{Name: "laptop", Pub: [32]byte{9}}), id); err != nil || v.State != trust.StateApproved {
		t.Fatalf("%v %v", v.State, err)
	}
}
