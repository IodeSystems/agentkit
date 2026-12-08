package agent

import (
	"context"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// outputbudget_test.go — the three F41 output-budget promises, as one composed
// test plus the absence branch.
//
// A test that cannot fail is worse than no test, so the named
// TestOutputBudgetPerEndpoint asserts BOTH the positive (a declared endpoint
// gets max_tokens = window - prompt - reserve) and the absence case (an endpoint
// the table does not declare adds no max_tokens), through the same helper
// instance and the same Session round that actually goes on the wire.

// The Session consults the table per round: the request that actually goes to
// the runner carries max_tokens equal to the serving endpoint's window minus the
// round's estimated prompt minus that model's output reserve. The reserve comes
// from the per-model declaration, not a constant in the caller.
func TestOutputBudgetPerEndpoint(t *testing.T) {
	// One helper instance, two endpoints with different windows and reserves.
	// This is the whole point: the bound is per endpoint, not a shared constant.
	b := NewOutputBudget()
	b.Declare("big", 100_000, 2_000) // window 100k, 2k margin
	b.Declare("small", 8_000, 1_000) // window 8k, 1k margin

	// A Session that routes each round's endpoint through ModelKey, so one Session
	// serves both endpoints. estimateTokens of the one user message is known.
	store := &memStore{}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{reply(), reply()}}

	const prompt = "x"
	// promptTok is read from the messages the runner actually saw on the wire, so
	// the expectation tracks whatever the Session built (system prompt, roles,
	// media) rather than a hand-count that can drift from estimateTokens.
	promptTok := func(msgs []llm.Message) int {
		est := CharsByThree{}
		n := 0
		for _, m := range msgs {
			n += messageTokens(est, m)
		}
		return n
	}

	// Round 1 served by "big".
	cur := "big"
	s1 := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 3,
		OutputBudget: b, ModelKey: func() string { return cur }}
	store.entries = append(store.entries,
		Entry{ID: NewID(), Kind: KindUser, Content: prompt, CreatedAt: 1})
	if _, err := s1.Turn(context.Background()); err != nil {
		t.Fatalf("turn big: %v", err)
	}

	// Round 2 served by "small", same Session instance, same helper.
	cur = "small"
	store.entries = append(store.entries,
		Entry{ID: NewID(), Kind: KindUser, Content: prompt, CreatedAt: 2})
	if _, err := s1.Turn(context.Background()); err != nil {
		t.Fatalf("turn small: %v", err)
	}

	if len(runner.opts) != 2 || len(runner.seen) != 2 {
		t.Fatalf("recorded %d rounds, want 2", len(runner.opts))
	}

	wantBig := 100_000 - promptTok(runner.seen[0]) - 2_000
	wantSmall := 8_000 - promptTok(runner.seen[1]) - 1_000

	if got := runner.opts[0].MaxTokens; got != wantBig {
		t.Errorf("big endpoint max_tokens = %d, want %d (window 100000 - prompt %d - reserve 2000)",
			got, wantBig, promptTok(runner.seen[0]))
	}
	if got := runner.opts[1].MaxTokens; got != wantSmall {
		t.Errorf("small endpoint max_tokens = %d, want %d (window 8000 - prompt %d - reserve 1000)",
			got, wantSmall, promptTok(runner.seen[1]))
	}
	if runner.opts[0].MaxTokens == runner.opts[1].MaxTokens {
		t.Errorf("both endpoints got max_tokens %d: the bound is a shared constant, not per endpoint",
			runner.opts[0].MaxTokens)
	}
}

// A caller that declares no output budget is untouched: no max_tokens is added,
// and a length-cut reply or a prompt-too-large refusal passes through as the
// model produced it — the helper is a no-op, not a gate.
func TestOutputBudgetAbsenceAddsNothing(t *testing.T) {
	store := &memStore{}
	// The first round's reply is a length cut: the endpoint ran out mid-answer and
	// the finish reason says so. With no budget declared, nothing inspects it.
	cut := []llm.StreamChunk{{Content: "an answer that stops mid-word"}, {FinishReason: "length"}}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{cut, reply()}}

	// Case 1: no OutputBudget set at all (nil).
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 3}
	store.entries = append(store.entries,
		Entry{ID: NewID(), Kind: KindUser, Content: "go", CreatedAt: 1})
	if _, err := s.Turn(context.Background()); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if got := runner.opts[0].MaxTokens; got != 0 {
		t.Errorf("nil budget added max_tokens %d; want 0 (no budget declared)", got)
	}
	// The length-cut reply is delivered exactly as the model produced it: not
	// folded, not retried, not dropped. The caller reads the same text back.
	entries, err := s.Store.Context(context.Background(), "s")
	if err != nil {
		t.Fatalf("Context: %v", err)
	}
	var found string
	for _, e := range entries {
		if e.Kind == KindAssistant {
			found = e.Content
		}
	}
	if want := "an answer that stops mid-word"; found != want {
		t.Errorf("assistant entry = %q, want the cut reply delivered unchanged: %q", found, want)
	}

	// Case 2: a budget table exists but does not declare this endpoint's key.
	b := NewOutputBudget()
	b.Declare("other", 50_000, 1_000) // not the key the round resolves to
	cur := ""                         // ModelKey returns "" — not declared
	runner2 := &scriptRunner{turns: [][]llm.StreamChunk{reply()}}
	s2 := &Session{SessionID: "s2", Store: &memStore{}, Runner: runner2, MaxTurns: 3,
		OutputBudget: b, ModelKey: func() string { return cur }}
	store2 := &memStore{}
	s2.Store = store2
	store2.entries = append(store2.entries,
		Entry{ID: NewID(), Kind: KindUser, Content: "go", CreatedAt: 1})
	if _, err := s2.Turn(context.Background()); err != nil {
		t.Fatalf("turn undeclared: %v", err)
	}
	if got := runner2.opts[0].MaxTokens; got != 0 {
		t.Errorf("undeclared endpoint added max_tokens %d; want 0", got)
	}
}

// The default-percentage reserve branch: an endpoint that declares a window
// but NO explicit reserve takes a percentage of ITS OWN window, not the
// active-context figure Budget() returns. Before the fix, reserveFor returned
// Budget(window, pct) = window*(100-pct)/100 — for the default 12% that held
// back 88% of the window, so avail was <= 0 for any prompt over 12% of the
// window and Budget returned (0,false): the feature silently did nothing on
// the documented "declare windows, let the reserve follow one policy figure"
// path. These assertions fail against that defect (avail would come back 7000
// and 12000 instead of 83000 and 7000, or no cap at all for larger prompts).
func TestOutputBudgetDefaultReservePct(t *testing.T) {
	// Package default percentage (DefaultOutputReservePct = 12), window 100k:
	// prompt 5k -> cap = 100k - 5k - 12k = 83k, and a cap IS applied.
	b := NewOutputBudget()
	b.Declare("m", 100_000, 0) // reserve 0 -> default percentage
	if n, ok := b.Budget("m", 5_000); !ok || n != 100_000-5_000-12_000 {
		t.Errorf("Budget(m,5000) = %d,%v want %d,true (window 100000 - prompt 5000 - 12%% reserve 12000)",
			n, ok, 100_000-5_000-12_000)
	}

	// SetReservePct: one policy figure, applied per endpoint's own window.
	b2 := NewOutputBudget()
	b2.SetReservePct(20)
	b2.Declare("s", 10_000, 0) // no explicit reserve -> 20% of 10k = 2k
	if n, ok := b2.Budget("s", 1_000); !ok || n != 10_000-1_000-2_000 {
		t.Errorf("Budget(s,1000) = %d,%v want %d,true (window 10000 - prompt 1000 - 20%% reserve 2000)",
			n, ok, 10_000-1_000-2_000)
	}

	// A prompt that fills window-minus-reserve still gets no cap, not a
	// degenerate one: the default reserve is 12%, so prompt 90k on 100k is
	// over the line.
	if _, ok := b.Budget("m", 90_000); ok {
		t.Error("prompt 90000 on a 100000 window with 12% reserve should add no cap")
	}
}

// A host cap on ChatOpts wins over the computed budget: the Session must not
// overwrite an explicit cap.
func TestOutputBudgetHostCapWins(t *testing.T) {
	b := NewOutputBudget()
	b.Declare("", 100_000, 2_000)

	store := &memStore{}
	store.entries = append(store.entries,
		Entry{ID: NewID(), Kind: KindUser, Content: "go", CreatedAt: 1})
	runner := &scriptRunner{turns: [][]llm.StreamChunk{reply()}}
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 3,
		OutputBudget: b, ChatOpts: &llm.ChatOpts{MaxTokens: 64}}
	if _, err := s.Turn(context.Background()); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if got := runner.opts[0].MaxTokens; got != 64 {
		t.Errorf("max_tokens = %d, want the host's 64 (explicit cap wins over computed)", got)
	}
}

// Budget() itself: the per-model reserve is taken off the window, and a prompt
// that already fills the window leaves nothing to answer with (no cap, ok=false)
// rather than a degenerate zero-or-negative bound.
func TestOutputBudgetReserveAndFullWindow(t *testing.T) {
	b := NewOutputBudget()
	b.Declare("m", 10_000, 1_500)

	// Explicit reserve.
	if n, ok := b.Budget("m", 4_000); !ok || n != 10_000-4_000-1_500 {
		t.Errorf("Budget(m,4000) = %d,%v want %d,true", n, ok, 10_000-4_000-1_500)
	}
	// Prompt fills the window: no cap.
	if _, ok := b.Budget("m", 9_000); ok {
		t.Error("prompt larger than window-minus-reserve should add no cap, got one")
	}
	// Undeclared endpoint: no cap.
	if _, ok := b.Budget("nope", 0); ok {
		t.Error("undeclared endpoint should add no cap")
	}
	// Zero value table: never adds a cap.
	var empty OutputBudget
	if _, ok := empty.Budget("m", 0); ok {
		t.Error("zero-value table should add no cap")
	}
}
