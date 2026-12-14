package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// `trust pending` shows a proposal's action, its args and its summary,
// and `trust status` its result, every requester-written byte escaped
// (the View holds them escaped; the printers escape again, harmlessly).
func TestPendingAndStatusShowAProposalEscaped(t *testing.T) {
	hidden := "\r\x1b[2K"
	v := trust.View{ID: "p1", Kind: trust.KindProposal, From: "host: deployer", State: trust.StatePending,
		Proposal: &trust.ProposalView{Name: "environments.apply" + hidden, Args: "{\n  \"version\": \"1.4.2" + hidden + "\"\n}",
			ArgsSHA256: strings.Repeat("a", 64), Summary: "Apply 1.4.2.\nRollback" + hidden}}
	var b bytes.Buffer
	printPending(&b, v)
	out := b.String()
	if strings.ContainsAny(out, "\r\x1b") {
		t.Fatalf("a control character reached the terminal:\n%q", out)
	}
	for _, want := range []string{"proposal environments.apply‹U+000D›", "args sha256 " + strings.Repeat("a", 64), "    {\n      \"version\": \"1.4.2‹U+000D›",
		"  summary:\n    Apply 1.4.2.\n    Rollback‹U+000D›"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	var o, e bytes.Buffer
	a := &app{name: "trust", stdout: &o, stderr: &e}
	v.State = trust.StateFailed
	v.Proposal.Result = &trust.ProposalResult{Output: "step 1" + hidden, Error: "migration 7" + hidden}
	v.Result = &trust.LiftResult{ExitCode: 1, Stdout: "step 1" + hidden, Error: "migration 7" + hidden}
	_ = a.report(v, false, false)
	if s := o.String() + e.String(); strings.ContainsAny(s, "\r\x1b") || !strings.Contains(s, "step 1‹U+000D›") || !strings.Contains(s, "migration 7‹U+000D›") ||
		!strings.Contains(s, "proposal p1 (environments.apply‹U+000D›‹U+001B›[2K): failed") {
		t.Fatalf("status:\n%q", s)
	}
	o.Reset()
	e.Reset()
	v.State, v.Result, v.Proposal.Result = trust.StateRunning, nil, nil
	_ = a.report(v, false, false)
	if !strings.Contains(e.String(), "claimed, no result yet") {
		t.Fatalf("%q", e.String())
	}
}
