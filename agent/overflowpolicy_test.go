package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// TestOverflowPolicy is the composition test for the declared overflow policy:
// a round that ends finish_reason=length with a length-cut reply, and a policy
// the caller declared. (a) Fold: the context is folded and the round re-runs.
// (b) RetryBrief: a brief-answer nudge note is appended and the round retries
// exactly once; a second consecutive cut exhausts the policy — the Turn ends on
// the overflow state, the cut text is NOT delivered as the reply and the round
// does NOT fall through to the idle path. (c) Absent: no policy declared, the
// cut reply is delivered as the model produced it, no fold, no nudge.
func TestOverflowPolicy(t *testing.T) {
	ctx := context.Background()

	seed := func(n int) *memStore {
		m := &memStore{}
		for i := 0; i < n; i++ {
			m.entries = append(m.entries, Entry{
				ID: fmt.Sprintf("u%d", i), Kind: KindUser,
				Content: fmt.Sprintf("old user %d", i), CreatedAt: int64(2*i + 1),
			})
		}
		return m
	}
	countTag := func(m *memStore, tag string) int {
		n := 0
		for _, e := range m.entries {
			if e.Kind == KindNotification && e.Tag == tag {
				n++
			}
		}
		return n
	}
	hasMarker := func(m *memStore) *Entry {
		for i := range m.entries {
			if m.entries[i].Kind == KindCompaction {
				return &m.entries[i]
			}
		}
		return nil
	}
	policyFires := func(context.Context, Overflow) OverflowDecision {
		panic("OnOverflow fired although an overflow policy is declared")
	}
	idleFires := func(context.Context, int, int) string {
		panic("the cut round fell through to the idle path")
	}

	t.Run("fold", func(t *testing.T) {
		store := seed(4)
		runner := &scriptRunner{turns: [][]llm.StreamChunk{
			cutTurn("Here is the plan: first we"),
			{{Content: "short plan: do X."}},
		}}
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OverflowPolicy: &OverflowPolicy{Fold: true},
			OnOverflow:     policyFires}
		res, err := s.Turn(ctx)
		if err != nil {
			t.Fatalf("Turn: %v", err)
		}
		if res.Reply != "short plan: do X." {
			t.Fatalf("reply = %q, want the re-run's reply, not the cut text", res.Reply)
		}
		if runner.i != 2 {
			t.Fatalf("rounds run = %d, want 2: the folded context must re-run the round", runner.i)
		}
		if len(res.Compactions) != 1 {
			t.Fatalf("compactions = %+v, want the fold reported through the compaction sink", res.Compactions)
		}
		marker := hasMarker(store)
		if marker == nil {
			t.Fatal("no compaction marker: the fold did not happen")
		}
		if !strings.Contains(marker.Content, "[overflow:") {
			t.Fatalf("marker = %q, want it to name the overflow fold", marker.Content)
		}
		for _, id := range []string{"u0", "u1"} {
			for _, e := range store.entries {
				if e.ID == id {
					t.Fatalf("entry %s survived the fold", id)
				}
			}
		}
	})

	t.Run("retry-once-with-a-nudge", func(t *testing.T) {
		store := seed(2)
		runner := &scriptRunner{turns: [][]llm.StreamChunk{
			cutTurn("Here is the plan: first we"),
			{{Content: "brief: do X."}},
		}}
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OverflowPolicy: &OverflowPolicy{RetryBrief: true},
			OnOverflow:     policyFires,
			OnIdle:         func(context.Context, int, int) string { return "" }}
		res, err := s.Turn(ctx)
		if err != nil {
			t.Fatalf("Turn: %v", err)
		}
		if res.Reply != "brief: do X." {
			t.Fatalf("reply = %q, want the retried round's reply", res.Reply)
		}
		if runner.i != 2 {
			t.Fatalf("rounds run = %d, want 2: the nudge must retry the round", runner.i)
		}
		if n := countTag(store, OverflowTag); n != 1 {
			t.Fatalf("overflow notes = %d, want exactly 1", n)
		}
		var note string
		for _, e := range store.entries {
			if e.Kind == KindNotification && e.Tag == OverflowTag {
				note = e.Content
			}
		}
		if note != DefaultOverflowNudge {
			t.Fatalf("note = %q, want the default brief-answer nudge", note)
		}
		if marker := hasMarker(store); marker != nil {
			t.Fatalf("a fold happened (%q) under a RetryBrief-only policy", marker.Content)
		}
	})

	t.Run("retry-exactly-once-then-spent", func(t *testing.T) {
		store := seed(2)
		runner := &scriptRunner{turns: [][]llm.StreamChunk{
			cutTurn("first cut"),
			cutTurn("second cut"),
			{{Content: "never reached"}},
		}}
		var ended []TurnEnd
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OverflowPolicy: &OverflowPolicy{RetryBrief: true},
			OnOverflow:     policyFires,
			OnIdle:         idleFires,
			OnTurnEnd:      func(te TurnEnd) { ended = append(ended, te) }}
		res, err := s.Turn(ctx)
		if err == nil {
			t.Fatal("Turn ended without error, want the policy spent")
		}
		if !strings.Contains(err.Error(), "overflow policy is spent") {
			t.Fatalf("err = %v, want the policy-spent error", err)
		}
		if len(ended) != 1 || ended[0].Reason != TurnOverflow {
			t.Fatalf("turn ended as %+v, want TurnOverflow", ended)
		}
		if res.Reply != "" {
			t.Fatalf("reply = %q, want the cut text withheld once the policy is spent", res.Reply)
		}
		if n := countTag(store, OverflowTag); n != 1 {
			t.Fatalf("overflow notes = %d, want the nudge exactly once", n)
		}
	})

	t.Run("fold-only-spent-when-nothing-to-fold", func(t *testing.T) {
		// One entry at fold time: the older half is empty, the declared fold
		// finds nothing to fold, and no other branch is declared — the policy
		// is spent on the first cut rather than ending on the cut text.
		store := &memStore{}
		runner := &scriptRunner{turns: [][]llm.StreamChunk{cutTurn("cut with nothing to fold")}}
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OverflowPolicy: &OverflowPolicy{Fold: true},
			OnOverflow:     policyFires,
			OnIdle:         idleFires}
		res, err := s.Turn(ctx)
		if err == nil {
			t.Fatal("Turn ended without error, want the policy spent")
		}
		if !strings.Contains(err.Error(), "overflow policy is spent") {
			t.Fatalf("err = %v, want the policy-spent error", err)
		}
		if res.Reply != "" {
			t.Fatalf("reply = %q, want the cut text withheld", res.Reply)
		}
		if marker := hasMarker(store); marker != nil {
			t.Fatalf("a marker was written (%q) although the fold found nothing to fold", marker.Content)
		}
	})

	t.Run("fold-falls-through-to-nudge", func(t *testing.T) {
		// Fold declared and nothing to fold: the policy falls through to the
		// brief-answer nudge instead of ending the Turn.
		store := &memStore{}
		runner := &scriptRunner{turns: [][]llm.StreamChunk{
			cutTurn("cut"),
			{{Content: "brief answer"}},
		}}
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OverflowPolicy: &OverflowPolicy{Fold: true, RetryBrief: true},
			OnOverflow:     policyFires,
			OnIdle:         func(context.Context, int, int) string { return "" }}
		res, err := s.Turn(ctx)
		if err != nil {
			t.Fatalf("Turn: %v", err)
		}
		if res.Reply != "brief answer" {
			t.Fatalf("reply = %q, want the retried round's reply", res.Reply)
		}
		if n := countTag(store, OverflowTag); n != 1 {
			t.Fatalf("overflow notes = %d, want the nudge once", n)
		}
		if marker := hasMarker(store); marker != nil {
			t.Fatalf("a marker was written (%q) although the fold found nothing to fold", marker.Content)
		}
	})

	t.Run("absent-policy-keeps-current-behaviour", func(t *testing.T) {
		store := seed(2)
		runner := &scriptRunner{turns: [][]llm.StreamChunk{cutTurn("half a sentence")}}
		s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5,
			OnIdle: func(context.Context, int, int) string { return "" }}
		res, err := s.Turn(ctx)
		if err != nil {
			t.Fatalf("Turn: %v", err)
		}
		if res.Reply != "half a sentence" {
			t.Fatalf("reply = %q, want the cut reply delivered as the model produced it", res.Reply)
		}
		if runner.i != 1 {
			t.Fatalf("rounds run = %d, want 1: no policy, no retry", runner.i)
		}
		if n := countTag(store, OverflowTag); n != 0 {
			t.Fatalf("overflow notes = %d, want none without a policy", n)
		}
		if marker := hasMarker(store); marker != nil {
			t.Fatalf("a fold happened (%q) without a policy", marker.Content)
		}
	})
}
