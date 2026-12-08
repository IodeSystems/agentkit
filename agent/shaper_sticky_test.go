package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// stickySession plays a tool-heavy session of n rounds against sh: each round
// is an assistant line, a read call, and a result of 4k-16k characters (well
// over LODTruncateAboveChars). After each round it builds, and returns every
// build's messages and the LOD boundary each build recorded.
func stickySession(t *testing.T, sh *Shaper, st *memStore, n int, seed int64) ([][]llm.Message, []int) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	add := func(e Entry) {
		e.ID = fmt.Sprintf("e%03d", len(st.entries))
		e.CreatedAt = int64(len(st.entries) + 1)
		st.entries = append(st.entries, e)
	}
	add(Entry{Kind: KindUser, Content: "review every file, one at a time"})
	var builds [][]llm.Message
	var bounds []int
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("c%02d", i)
		add(Entry{Kind: KindAssistant, Content: fmt.Sprintf("reading file %d", i)})
		add(Entry{Kind: KindToolCall, ToolCallID: id, ToolName: "read", Content: fmt.Sprintf(`{"path":"f%02d.go"}`, i)})
		var b strings.Builder
		fmt.Fprintf(&b, "f%02d.go\n", i)
		for b.Len() < 4000+rng.Intn(12000) {
			fmt.Fprintf(&b, "%d\tline %d of file %d %s\n", b.Len(), rng.Int(), i, strings.Repeat("x", rng.Intn(60)))
		}
		add(Entry{Kind: KindToolResult, ToolCallID: id, ToolName: "read", Content: b.String()})
		msgs, err := sh.Build(context.Background(), "s", "system")
		if err != nil {
			t.Fatal(err)
		}
		builds = append(builds, msgs)
		bounds = append(bounds, sh.heldBoundary("s", st.entries))
	}
	return builds, bounds
}

// isPrefix: every message of prev is in cur, byte for byte as sent.
func isPrefix(prev, cur []llm.Message) bool {
	if len(cur) < len(prev) {
		return false
	}
	for i := range prev {
		a, _ := json.Marshal(prev[i])
		b, _ := json.Marshal(cur[i])
		if string(a) != string(b) {
			return false
		}
	}
	return true
}

func stickyShaper(pct int) (*memStore, *Shaper) {
	st := &memStore{}
	return st, &Shaper{Store: st, Estimate: Default(), Policy: ShaperPolicy{
		BudgetTokens:         28_000, // target 18k with the default 10k headroom: ~7 rounds of results
		PreserveLastMessages: 6, PreserveLastToolCalls: 4,
		LODTruncateAboveChars: 1000, LODHysteresisPct: pct,
	}}
}

/*
The LOD boundary is sticky (LODHysteresisPct): once the session is over
target, a build stubs what the last one stubbed and sends everything after it
verbatim, so its messages are the last build's plus the new round. The
boundary moves only when the held render is over target, and then to the
low-water mark, so of 40 rounds with 4k-16k results only the rounds at a move
rewrite what was sent. Stubbing the least that fits (the stateless boundary)
rewrote one already-sent result on nearly every round at pressure: a prompt
cache keyed on the prefix missed from there every round (dun on basalt,
2026-12-08: main rounds reused 9k of 14-20k, or only the 2k root).
*/
func TestStickyLODBuildsExtendEachOther(t *testing.T) {
	const rounds = 40
	st, sh := stickyShaper(0)
	builds, bounds := stickySession(t, sh, st, rounds, 1)
	_, target := sh.limits(context.Background())

	stubbedAny, ext, moves := false, 0, 0
	for i, msgs := range builds {
		if n := sh.tokens(msgs); n > target {
			t.Fatalf("round %d: %d tokens, over the %d target", i, n, target)
		}
		for _, m := range msgs {
			stubbedAny = stubbedAny || stubbed(m)
		}
		if i == 0 {
			continue
		}
		moved := bounds[i] != bounds[i-1]
		if moved {
			moves++
		}
		if isPrefix(builds[i-1], msgs) {
			ext++
		} else if !moved {
			t.Fatalf("round %d rewrote an already-sent message without a boundary move (boundary %d)", i, bounds[i])
		}
	}
	if !stubbedAny {
		t.Fatal("nothing was stubbed: the session never reaches the pressure this tests")
	}
	if moves == 0 || moves > 7 {
		t.Errorf("%d boundary moves in %d rounds, want 1-7", moves, rounds)
	}
	if ext < 32 {
		t.Errorf("%d of %d builds extend the previous one, want at least 32", ext, rounds-1)
	}
	t.Logf("sticky: %d of %d builds extend the previous one; %d boundary moves", ext, rounds-1, moves)

	// The stateless boundary, for contrast: the same session rewrites far more.
	st, sh = stickyShaper(-1)
	old, _ := stickySession(t, sh, st, rounds, 1)
	oldExt := 0
	for i := 1; i < len(old); i++ {
		if isPrefix(old[i-1], old[i]) {
			oldExt++
		}
	}
	t.Logf("stateless: %d of %d builds extend the previous one", oldExt, rounds-1)
	if oldExt >= ext {
		t.Errorf("stateless boundary extended %d builds, sticky %d: the test does not show the difference", oldExt, ext)
	}
}

// A fold resets the held boundary: the head of the history is new, so the
// record no longer matches, and the first build after it stubs only what the
// folded context needs.
func TestStickyLODResetsAtAFold(t *testing.T) {
	st, sh := stickyShaper(0)
	_, bounds := stickySession(t, sh, st, 40, 2)
	if bounds[len(bounds)-1] == 0 {
		t.Fatal("no boundary held: the session never reaches the pressure this tests")
	}
	sh.Runner = &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}, {{Content: "SUMMARY"}}, {{Content: "SUMMARY"}}}}
	sh.SummaryTokens = func(int, int, int) int { return 100 }
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	entries, _ := st.Context(context.Background(), "s")
	sortEntries(entries)
	if b := sh.heldBoundary("s", entries); b != 0 {
		t.Fatalf("after a fold the held boundary is %d, want 0", b)
	}
	msgs, err := sh.Build(context.Background(), "s", "system")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if stubbed(m) {
			t.Fatalf("the build after the fold stubbed %.60q; the folded context is under target", m.Content)
		}
	}
}

// A new process has no record: the first build stubs to the low-water mark
// afresh, and builds after it extend it again. One cache miss.
func TestStickyLODAfterRestartCostsOneMove(t *testing.T) {
	st, sh := stickyShaper(0)
	stickySession(t, sh, st, 30, 3)
	restarted := &Shaper{Store: st, Estimate: Default(), Policy: sh.Policy}
	builds, bounds := stickySession(t, restarted, st, 6, 4)
	if bounds[0] == 0 {
		t.Fatal("the first build after the restart held no boundary")
	}
	for i := 1; i < len(builds); i++ {
		if bounds[i] == bounds[i-1] && !isPrefix(builds[i-1], builds[i]) {
			t.Fatalf("round %d after the restart rewrote without a move", i)
		}
	}
}

// NoFold: over target after LOD the build returns its render, never folds.
func TestNoFoldNeverFolds(t *testing.T) {
	for _, pct := range []int{0, -1} {
		st, sh := stickyShaper(pct)
		stickySession(t, sh, st, 10, 5)
		r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
		sh.Runner = r
		sh.Policy.NoFold = true
		sh.Policy.BudgetTokens = 12_000 // target 2k: nothing but a fold could fit
		if _, err := sh.Build(context.Background(), "s", "system"); err != nil {
			t.Fatal(err)
		}
		if len(r.msgs) != 0 || markerCount(st) != 0 {
			t.Fatalf("pct %d: NoFold folded (%d requests)", pct, len(r.msgs))
		}
	}
}

// The prefix fold replays the sticky render: the last build sent old results
// verbatim past the held boundary (not in the newest round, and the stateless
// boundary would have stubbed them), and the fold's history is those bytes.
func TestPrefixFoldMatchesStickyRequest(t *testing.T) {
	st, sh := stickyShaper(0)
	builds, bounds := stickySession(t, sh, st, 40, 6)
	last := builds[len(builds)-1]
	entries, _ := st.Context(context.Background(), "s")
	sortEntries(entries)
	olderEnd := len(entries) - classifyPristineCount(entries, 6, 4)
	held := bounds[len(bounds)-1]
	if held == 0 || held >= olderEnd {
		t.Fatalf("held boundary %d, tail edge %d: the scenario needs verbatim entries between them", held, olderEnd)
	}
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh.Runner = r
	sh.SummaryTokens = func(int, int, int) int { return 100 }
	sh.SessionPrefix = SessionPrefix{System: "system", Tools: prefixTools()}
	sh.Policy.BudgetTokens = 1_000_000
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) != 1 {
		t.Fatalf("want one prefix request, got %d", len(r.msgs))
	}
	history := r.msgs[0][:len(r.msgs[0])-1]
	n := min(len(history)-1, len(last))
	if n < 10 {
		t.Fatalf("fold history %d messages: too short to check", len(history))
	}
	for i := range n {
		hj, _ := json.Marshal(history[i])
		sj, _ := json.Marshal(last[i])
		if string(hj) != string(sj) {
			t.Fatalf("message %d differs:\n fold    %.200s\n session %.200s", i, hj, sj)
		}
	}
}
