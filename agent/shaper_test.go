package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// ── classifier ──────────────────────────────────────────────────────

func TestClassifyPristineCount(t *testing.T) {
	cases := []struct {
		name     string
		kinds    []EntryKind
		maxMsgs  int
		maxTools int
		want     int
	}{
		{"empty", nil, 5, 5, 0},
		{
			"all messages under budget",
			[]EntryKind{KindUser, KindAssistant, KindUser, KindAssistant},
			5, 5, 4,
		},
		{
			"messages over budget — stop at budget edge",
			[]EntryKind{
				KindUser, KindAssistant,
				KindUser, KindAssistant,
				KindUser, KindAssistant,
			},
			3, 0, 3,
		},
		{
			"mixed messages + tools — both budgets respected",
			[]EntryKind{KindToolCall, KindAssistant, KindToolResult, KindUser},
			2, 1, 3,
		},
		{
			"compaction markers always pass through",
			[]EntryKind{KindCompaction, KindUser},
			1, 0, 2,
		},
		{
			"return short-circuits on first over-budget walking back",
			[]EntryKind{KindNotification, KindUser, KindAssistant},
			1, 0, 1,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			entries := make([]Entry, len(c.kinds))
			for i, k := range c.kinds {
				entries[i] = Entry{ID: NewID(), Kind: k}
			}
			got := classifyPristineCount(entries, c.maxMsgs, c.maxTools)
			if got != c.want {
				t.Errorf("classifyPristineCount(%v, msgs=%d, tools=%d) = %d, want %d",
					c.kinds, c.maxMsgs, c.maxTools, got, c.want)
			}
		})
	}
}

// ── LOD stub format ─────────────────────────────────────────────────

// TestLodStub_BackPointsToEvent — the stub must embed the source entry id so
// a future read-truncated-field tool call can recover the original payload.
// This is the "toolcall lifting" mechanism.
func TestLodStub_BackPointsToEvent(t *testing.T) {
	e := Entry{
		ID:      "abc-123",
		Kind:    KindToolResult,
		Content: strings.Repeat("x", 10_000),
	}
	stub := lodStub(e, 4000, LODHead, "", "")

	if !strings.Contains(stub, "event_id=abc-123") {
		t.Errorf("stub missing event_id back-pointer: %q", stub)
	}
	if !strings.Contains(stub, "len=10000") {
		t.Errorf("stub missing original length: %q", stub)
	}
	if len(stub) >= len(e.Content) {
		t.Errorf("stub did not shrink content: %d >= %d", len(stub), len(e.Content))
	}
	if !strings.Contains(stub, "…") {
		t.Errorf("stub missing ellipsis sentinel: %q", stub)
	}
}

// ── manual Compact ──────────────────────────────────────────────────

// markerCount counts KindCompaction entries currently in the store.
func markerCount(s *memStore) int {
	n := 0
	for _, e := range s.entries {
		if e.Kind == KindCompaction {
			n++
		}
	}
	return n
}

func newCompactShaper(store *memStore) *Shaper {
	return &Shaper{
		Store:  store,
		Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}, {{Content: "SUMMARY2"}}}},
		Policy: ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1, LODTruncateAboveChars: 40},
	}
}

// Compact folds a built-up history regardless of budget: older entries are
// subsumed into a KindCompaction marker even though the (huge) budget is nowhere
// near saturated.
func TestCompact_FoldsHistory(t *testing.T) {
	store := &memStore{}
	kinds := []EntryKind{KindUser, KindAssistant, KindToolCall, KindToolResult, KindAssistant}
	for i, k := range kinds {
		store.entries = append(store.entries, Entry{
			ID: string(rune('a' + i)), Kind: k, Content: "event content here", CreatedAt: int64(i + 1),
		})
	}
	// pristine tail = last user/assistant msg only (PreserveLastMessages:1) → the
	// trailing KindAssistant. Everything before is foldable.
	store.entries = append(store.entries, Entry{ID: "z", Kind: KindUser, Content: "recap?", CreatedAt: 100})

	sh := newCompactShaper(store)
	info, did, err := sh.Compact(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	if !did {
		t.Fatal("expected didCompact=true")
	}
	if info.SubsumedCount <= 0 {
		t.Errorf("SubsumedCount = %d; want > 0", info.SubsumedCount)
	}
	if info.Summary != "SUMMARY" {
		t.Errorf("Summary = %q; want SUMMARY", info.Summary)
	}
	if markerCount(store) != 1 {
		t.Fatalf("marker count = %d; want 1", markerCount(store))
	}
	// The folded (pre-pristine) rows must be gone from the store, replaced by
	// the marker.
	for _, e := range store.entries {
		if e.ID == "a" || e.ID == "b" {
			t.Errorf("subsumed entry %s still present after compact", e.ID)
		}
	}
}

// Compact on a session that is nothing but pristine tail returns (zero, false,
// nil) and writes no marker.
func TestCompact_PristineOnly(t *testing.T) {
	store := &memStore{}
	// PreserveLastMessages large enough that everything is pristine.
	store.entries = append(store.entries,
		Entry{ID: "a", Kind: KindUser, Content: "hi", CreatedAt: 1},
		Entry{ID: "b", Kind: KindAssistant, Content: "hello", CreatedAt: 2},
	)
	sh := &Shaper{
		Store:  store,
		Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}},
		Policy: ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 10},
	}
	info, did, err := sh.Compact(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	if did {
		t.Errorf("expected didCompact=false, got true")
	}
	if info != (CompactionInfo{}) {
		t.Errorf("expected zero CompactionInfo, got %+v", info)
	}
	if markerCount(store) != 0 {
		t.Errorf("marker written on pristine-only session: %d", markerCount(store))
	}
}

// Compacting twice does not re-summarize the existing marker: the second call
// folds only whatever new non-marker rows remain in the older region, and never
// re-subsumes the marker itself.
func TestCompact_TwiceDoesNotRefoldMarker(t *testing.T) {
	store := &memStore{}
	kinds := []EntryKind{KindUser, KindAssistant, KindUser, KindAssistant}
	for i, k := range kinds {
		store.entries = append(store.entries, Entry{
			ID: string(rune('a' + i)), Kind: k, Content: "content", CreatedAt: int64(i + 1),
		})
	}
	store.entries = append(store.entries, Entry{ID: "z", Kind: KindUser, Content: "recap?", CreatedAt: 100})

	sh := newCompactShaper(store)
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("first compact: did=%v err=%v", did, err)
	}
	if markerCount(store) != 1 {
		t.Fatalf("after first compact marker count = %d; want 1", markerCount(store))
	}

	// Second call: only the marker + pristine tail remain in the older region;
	// the marker must NOT be re-summarized → didCompact=false, still one marker.
	info, did, err := sh.Compact(context.Background(), "s")
	if err != nil {
		t.Fatalf("second compact err: %v", err)
	}
	if did {
		t.Errorf("second compact re-folded: did=true info=%+v", info)
	}
	if markerCount(store) != 1 {
		t.Errorf("marker count after second compact = %d; want 1", markerCount(store))
	}
}

// On a tool-heavy turn the pristine tail fills with call/result pairs and the
// turn's own ask falls into the older region; a fold summarized it away and the
// model answered that it was given no task (dun, 2026-11-16). PinLatestUser
// keeps it verbatim across every fold of the turn, out of the summarizer's
// input, and the second fold still leaves one marker.
func TestCompact_PinLatestUserSurvivesToolHeavyFolds(t *testing.T) {
	const ask = "rename Foo to Bar across the repo"
	store := &memStore{}
	store.entries = append(store.entries,
		Entry{ID: "old", Kind: KindUser, Content: "earlier question", CreatedAt: 1},
		Entry{ID: "olda", Kind: KindAssistant, Content: "earlier answer", CreatedAt: 2},
		Entry{ID: "ask", Kind: KindUser, Content: ask, CreatedAt: 3},
	)
	at := int64(4)
	addPairs := func(n int) {
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("c%d", at)
			store.entries = append(store.entries,
				Entry{ID: id, Kind: KindToolCall, ToolCallID: id, ToolName: "grep", Content: `{"p":"Foo"}`, CreatedAt: at},
				Entry{ID: id + "r", Kind: KindToolResult, ToolCallID: id, Content: "match", CreatedAt: at + 1},
			)
			at += 2
		}
	}
	addPairs(4) // more than PreserveLastToolCalls
	r := &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}, {{Content: "SUMMARY2"}}}}
	sh := &Shaper{Store: store, Runner: r, Policy: ShaperPolicy{
		BudgetTokens: 1_000_000, PreserveLastMessages: 1, PreserveLastToolCalls: 2, PinLatestUser: true}}

	check := func(fold int) {
		t.Helper()
		ctxEntries, err := store.Context(context.Background(), "s")
		if err != nil {
			t.Fatal(err)
		}
		kept := false
		for _, e := range ctxEntries {
			if e.ID == "ask" && e.Content == ask {
				kept = true
			}
		}
		if !kept {
			t.Errorf("fold %d: the latest ask is gone from Store.Context", fold)
		}
		for _, m := range r.seen[fold-1] {
			if strings.Contains(m.Content, ask) {
				t.Errorf("fold %d: the summarizer was asked to fold the pinned ask", fold)
			}
		}
		if n := markerCount(store); n != 1 {
			t.Errorf("fold %d: marker count = %d, want 1", fold, n)
		}
	}
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("first compact: did %v err %v", did, err)
	}
	check(1)
	addPairs(3) // the same turn goes on calling tools
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("second compact: did %v err %v", did, err)
	}
	check(2)
	if strings.Contains(fmt.Sprint(r.seen[0]), "earlier question") == false {
		t.Error("the older user entry should be folded: only the latest is pinned")
	}
}

// ── AlwaysLOD ───────────────────────────────────────────────────────

// AlwaysLOD forces LOD truncation of oversized older entries on every Build even
// when the context is well under budget; without it, the same under-budget Build
// leaves the entry pristine.
func TestAlwaysLOD(t *testing.T) {
	big := strings.Repeat("x", 5000)
	seed := func() *memStore {
		s := &memStore{}
		s.entries = append(s.entries,
			Entry{ID: "a", Kind: KindToolResult, Content: big, ToolCallID: "tc1", CreatedAt: 1},
			Entry{ID: "b", Kind: KindUser, Content: "and now?", CreatedAt: 2},
		)
		return s
	}
	// PreserveLastMessages:1 keeps only "b" pristine; "a" is older → LOD-eligible.
	// Huge budget so no compaction fires.
	pol := ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1, LODTruncateAboveChars: 100}

	// Without AlwaysLOD: under budget → pristine, full content survives.
	shOff := &Shaper{Store: seed(), Policy: pol}
	offMsgs, err := shOff.Build(context.Background(), "s", "")
	if err != nil {
		t.Fatal(err)
	}
	if !containsFull(offMsgs, big) {
		t.Errorf("AlwaysLOD=false: expected full oversized content to survive under budget")
	}

	// With AlwaysLOD: truncated even under budget.
	polOn := pol
	polOn.AlwaysLOD = true
	shOn := &Shaper{Store: seed(), Policy: polOn}
	onMsgs, err := shOn.Build(context.Background(), "s", "")
	if err != nil {
		t.Fatal(err)
	}
	if containsFull(onMsgs, big) {
		t.Errorf("AlwaysLOD=true: oversized older entry was NOT truncated")
	}
	if !anyContains(onMsgs, "[truncated event_id=a") {
		t.Errorf("AlwaysLOD=true: expected LOD stub back-pointer for entry a")
	}
}

func containsFull(msgs []llm.Message, s string) bool {
	return anyContains(msgs, s)
}

func anyContains(msgs []llm.Message, s string) bool {
	for _, m := range msgs {
		if strings.Contains(m.Content, s) {
			return true
		}
	}
	return false
}

// An unset BudgetTokens means "nobody told me the window size", NOT "the window
// is zero tokens". Read the second way, every Build is over budget and compacts
// — measured in the wild as 45 compactions in 29 minutes, one per turn, each
// spending a summarization call to fold history that had just been folded, and
// leaving 5 of 50 entries alive.
func TestBuild_ZeroBudgetNeverCompacts(t *testing.T) {
	store := &memStore{}
	kinds := []EntryKind{KindUser, KindAssistant, KindToolCall, KindToolResult, KindAssistant}
	for i, k := range kinds {
		store.entries = append(store.entries, Entry{
			ID: string(rune('a' + i)), Kind: k, Content: strings.Repeat("event content here ", 50),
			CreatedAt: int64(i + 1),
		})
	}
	sh := &Shaper{
		Store:  store,
		Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}},
		Policy: ShaperPolicy{BudgetTokens: 0, PreserveLastMessages: 1, LODTruncateAboveChars: 40},
	}
	for turn := 0; turn < 3; turn++ {
		if _, err := sh.Build(context.Background(), "s", "sys"); err != nil {
			t.Fatalf("turn %d: %v", turn, err)
		}
		if n := markerCount(store); n != 0 {
			t.Fatalf("turn %d: unbudgeted Build compacted (%d markers)", turn, n)
		}
	}
	// And the history is rendered whole, not folded away.
	msgs, err := sh.Build(context.Background(), "s", "sys")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) < len(kinds) {
		t.Errorf("history was dropped: %d messages for %d entries", len(msgs), len(kinds))
	}
}

// A real budget still compacts — the fix must not disable the feature.
func TestBuild_RealBudgetStillCompacts(t *testing.T) {
	store := &memStore{}
	for i := 0; i < 6; i++ {
		store.entries = append(store.entries, Entry{
			ID: string(rune('a' + i)), Kind: KindUser, Content: strings.Repeat("x", 4000),
			CreatedAt: int64(i + 1),
		})
	}
	sh := &Shaper{
		Store:  store,
		Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}, {{Content: "SUMMARY2"}}}},
		Policy: ShaperPolicy{BudgetTokens: 500, LODHeadroomTokens: -1, PreserveLastMessages: 1,
			LODTruncateAboveChars: 100},
	}
	if _, err := sh.Build(context.Background(), "s", "sys"); err != nil {
		t.Fatal(err)
	}
	if markerCount(store) == 0 {
		t.Error("a genuinely over-budget session should still compact")
	}
}

// summarizeErr must carry the turn's budget cause out so the jsonl says WHY the
// fold died, not just "context canceled". A named cause (errTurnBudget in
// dun) reads as the real reason; a bare context.Canceled cause (ctrl-C, or the
// parent going down) says so instead of masquerading as a transient fault.
func TestSummarizeErr_CarriesCause(t *testing.T) {
	// Named cause: the budget clock set it.
	causeErr := fmt.Errorf("the turn ran past its 30m budget")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	cancel(causeErr)
	got := summarizeErr(ctx, ctx.Err())
	if !strings.Contains(got.Error(), "compaction aborted") {
		t.Errorf("want 'compaction aborted', got %q", got)
	}
	if !strings.Contains(got.Error(), "30m budget") {
		t.Errorf("want the cause named, got %q", got)
	}

	// Bare Canceled cause: says it's ctrl-C / parent-down, not a fault.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	cancel2()
	got2 := summarizeErr(ctx2, ctx2.Err())
	if !strings.Contains(got2.Error(), "no turn-budget cause") {
		t.Errorf("want 'no turn-budget cause', got %q", got2)
	}

	// A non-cancel error is returned unchanged (a real 500 keeps its message).
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	plain := fmt.Errorf("upstream 500")
	if got3 := summarizeErr(ctx3, plain); got3 != plain {
		t.Errorf("non-cancel error must pass through unchanged, got %v", got3)
	}
}

// The Pause hook must be called around the compaction LLM call and resumed
// afterwards, so a slow endpoint + a long fold cannot burn the turn's budget.
func TestSummarize_PausesClock(t *testing.T) {
	store := &memStore{}
	kinds := []EntryKind{KindUser, KindAssistant, KindToolCall, KindToolResult, KindAssistant}
	for i, k := range kinds {
		store.entries = append(store.entries, Entry{
			ID: string(rune('a' + i)), Kind: k, Content: "event content here", CreatedAt: int64(i + 1),
		})
	}
	store.entries = append(store.entries, Entry{ID: "z", Kind: KindUser, Content: "recap?", CreatedAt: 100})

	var paused, resumed bool
	sh := newCompactShaper(store)
	sh.Pause = func() func() {
		paused = true
		return func() { resumed = true }
	}
	if _, _, err := sh.Compact(context.Background(), "s"); err != nil {
		t.Fatal(err)
	}
	if !paused {
		t.Error("Pause was not called around the compaction LLM call")
	}
	if !resumed {
		t.Error("the resume func was not called after the compaction")
	}
}

// A tool that answers at the BOTTOM keeps its bottom.
//
// `lodStub` kept a head only, so a truncated test suite lost the one line that
// says whether it passed: suites put first failures at the top and the verdict
// at the end. Recorded as a known tradeoff on 2026-09-06 and deliberately not
// gold-plated then — "a head+tail option on lodStub would close it".
func TestATailAnsweringToolKeepsItsVerdict(t *testing.T) {
	body := "FAIL TestOne\n" + strings.Repeat("noise\n", 4000) + "SUITE FAILED: 1 of 900\n"
	e := Entry{ID: "e1", Kind: KindToolResult, ToolName: "test.run", Content: body}

	if head := lodStub(e, 2000, LODHead, "test.run", ""); strings.Contains(head, "SUITE FAILED") {
		t.Fatal("the fixture does not discriminate: the verdict is inside the head")
	}
	ends := lodStub(e, 2000, LODEnds, "test.run", "")
	if !strings.Contains(ends, "SUITE FAILED: 1 of 900") {
		t.Errorf("the verdict was truncated away: %q", last(ends, 200))
	}
	if !strings.Contains(ends, "FAIL TestOne") {
		t.Errorf("the first failure was dropped; both ends is the point: %q", ends[:200])
	}
	// The elision is COUNTED, so a model can tell a gap from a join.
	if !strings.Contains(ends, "characters") {
		t.Errorf("the stub does not say how much it removed: %q", ends)
	}

	tail := lodStub(e, 2000, LODTail, "test.run", "")
	if !strings.Contains(tail, "SUITE FAILED") {
		t.Errorf("a tail-keeping stub lost the tail: %q", tail)
	}
}

// A stub says what the call ASKED, not only what came back.
//
// The head of a truncated result is the top of whatever the tool returned — for
// a file its first lines, for a listing an arbitrary few — and never why the
// session went looking. The arguments answer that for nothing: the model
// already wrote them and they are already in the log.
func TestAStubCarriesTheCallThatProducedIt(t *testing.T) {
	e := Entry{ID: "e2", Kind: KindToolResult, ToolName: "dir.grep",
		Content: strings.Repeat("match\n", 5000)}
	stub := lodStub(e, 1000, LODHead, "dir.grep", `{"pattern":"func TestD1"}`)

	if !strings.Contains(stub, "dir.grep") {
		t.Errorf("the stub does not name the tool: %q", stub)
	}
	if !strings.Contains(stub, "func TestD1") {
		t.Errorf("the stub does not say what was asked, which is the whole point: %q", stub)
	}
	if !strings.Contains(stub, "event_id=e2") {
		t.Errorf("the back-pointer was lost: %q", stub)
	}
}

func last(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// The summarizer is shown the session's task, so a fold keeps what serves it.
//
// Before this it saw only the oldest entries under "Summarize the following
// events", and a large early tool result decided what the summary was about.
// Both paths are covered: Build folds under budget pressure and knows the
// system prompt; Compact is forced and knows only what the host set.
func TestSummarize_SeesTheTask(t *testing.T) {
	const task = "Fix the flaky TestLeaseRenewal in internal/lease"
	history := func() *memStore {
		s := &memStore{}
		kinds := []EntryKind{KindUser, KindToolCall, KindToolResult, KindAssistant, KindUser}
		for i, k := range kinds {
			s.entries = append(s.entries, Entry{
				ID: fmt.Sprintf("e%d", i), Kind: k, ToolCallID: "c1",
				Content: strings.Repeat("unrelated file body ", 60), CreatedAt: int64(i + 1),
			})
		}
		return s
	}
	promptOf := func(t *testing.T, r *scriptRunner) string {
		t.Helper()
		if len(r.seen) == 0 {
			t.Fatal("no summarize call was made")
		}
		var b strings.Builder
		for _, m := range r.seen[0] {
			b.WriteString(m.Content)
		}
		return b.String()
	}

	t.Run("Build passes the system prompt", func(t *testing.T) {
		r := &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "S"}}, {{Content: "S"}}, {{Content: "S"}}, {{Content: "S"}}}}
		sh := &Shaper{Store: history(), Runner: r, Policy: ShaperPolicy{
			BudgetTokens: 300, LODHeadroomTokens: -1, PreserveLastMessages: 1,
		}}
		if _, err := sh.Build(context.Background(), "s", task); err != nil {
			t.Fatal(err)
		}
		if p := promptOf(t, r); !strings.Contains(p, task) {
			t.Errorf("the summarizer was not shown the task; its prompt began: %.200q", p)
		}
	})
	t.Run("Compact passes the host's Task", func(t *testing.T) {
		r := &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "S"}}}}
		sh := &Shaper{Store: history(), Runner: r, Task: task, Policy: ShaperPolicy{
			BudgetTokens: 1_000_000, PreserveLastMessages: 1,
		}}
		if _, ok, err := sh.Compact(context.Background(), "s"); err != nil || !ok {
			t.Fatalf("Compact: ok=%v err=%v", ok, err)
		}
		if p := promptOf(t, r); !strings.Contains(p, task) {
			t.Errorf("the summarizer was not shown the task; its prompt began: %.200q", p)
		}
	})
}

// ── LOD boundary steps ──────────────────────────────────────────────

// growingTurns renders a conversation after each of n turns (a call and a big
// result) and returns, per turn, the rendered messages.
func growingTurns(t *testing.T, pol ShaperPolicy, n int) [][]llm.Message {
	t.Helper()
	store := &memStore{}
	sh := &Shaper{Store: store, Policy: pol}
	store.entries = append(store.entries, Entry{ID: "u", Kind: KindUser, Content: "do the work", CreatedAt: 1})
	var out [][]llm.Message
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("tc%02d", i)
		store.entries = append(store.entries,
			Entry{ID: "c" + id, Kind: KindToolCall, ToolCallID: id, ToolName: "file_read", Content: `{"path":"` + id + `"}`, CreatedAt: int64(10 + 2*i)},
			Entry{ID: "r" + id, Kind: KindToolResult, ToolCallID: id, ToolName: "file_read", Content: strings.Repeat(string(rune('a'+i%26)), 4000), CreatedAt: int64(11 + 2*i)},
		)
		msgs, err := sh.Build(context.Background(), "s", "")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, msgs)
	}
	return out
}

// rewrites counts the turns whose rendered prompt does not extend the previous
// turn's: an already-sent message changed, so a prompt cache keyed on the
// prefix is invalid from there.
func rewrites(turns [][]llm.Message) int {
	n := 0
	for i := 1; i < len(turns); i++ {
		prev, cur := turns[i-1], turns[i]
		ok := len(cur) >= len(prev)
		for j := 0; ok && j < len(prev); j++ {
			ok = prev[j].Role == cur[j].Role && prev[j].Content == cur[j].Content && prev[j].ToolCallID == cur[j].ToolCallID
		}
		if !ok {
			n++
		}
	}
	return n
}

/*
History is append-only between rare, batched boundary moves. Once the context is
over budget the entries older than the pristine tail are stubbed; the tail moves
a tool call per turn, so stubbing right up to it turned one already-sent
verbatim result into a stub every turn, each invalidating the model's prompt
cache from that entry on (i_1m52s5e2ndw0ttvtc43v4p). With a step, the boundary
moves once per LODStep entries: of 40 turns, only the few at a step rewrite
history. LODStep 1 is the old per-turn behavior, and rewrites on nearly every
turn once over budget. This is the stateless boundary (LODHysteresisPct off);
the sticky one holds still at LODStep 1 too.
*/
func TestLODBoundaryMovesInStepsNotPerTurn(t *testing.T) {
	pol := ShaperPolicy{
		BudgetTokens: 16_000, LODHeadroomTokens: -1, PreserveLastToolCalls: 2,
		LODTruncateAboveChars: 200, LODStep: 20, LODHysteresisPct: -1,
	}
	stepped := rewrites(growingTurns(t, pol, 40))
	if stepped > 5 {
		t.Errorf("LODStep 20: %d of 40 turns rewrote an already-sent message, want at most 5 (a step every ten turns)", stepped)
	}

	pol.LODStep = 1
	perTurn := rewrites(growingTurns(t, pol, 40))
	if perTurn < 15 {
		t.Fatalf("LODStep 1: only %d rewrites in 40 turns: the test does not reach the over-budget regime", perTurn)
	}

	pol.LODHysteresisPct = 0 // sticky, the default
	if sticky := rewrites(growingTurns(t, pol, 40)); sticky > 5 {
		t.Errorf("sticky boundary, LODStep 1: %d of 40 turns rewrote an already-sent message, want at most 5", sticky)
	}
}

// The step does not break the budget: when the extra verbatim entries do not
// fit, the boundary steps on (never back) until the context fits.
func TestLODStepStillFitsTheBudget(t *testing.T) {
	pol := ShaperPolicy{
		BudgetTokens: 12_000, LODHeadroomTokens: -1, PreserveLastToolCalls: 2,
		LODTruncateAboveChars: 200, LODStep: 20,
	}
	sh := &Shaper{Policy: pol, Estimate: Default()}
	for i, msgs := range growingTurns(t, pol, 40) {
		if tok := sh.tokens(msgs); tok > pol.BudgetTokens {
			t.Fatalf("turn %d: %d tokens, over the %d budget", i, tok, pol.BudgetTokens)
		}
	}
}

// ── pinned first user entry ─────────────────────────────────────────

// A host that states the session's subject in the first user message (so the
// system message is identical across sessions) needs it to survive the shaping
// that would otherwise reach it: it is the oldest, and big, entry. With
// PinFirstUser it stays verbatim under LOD and out of a fold; without, both
// take it.
func TestPinFirstUser_SurvivesLODAndCompaction(t *testing.T) {
	subject := "THE SUBJECT " + strings.Repeat("s", 6000)
	seed := func() *memStore {
		s := &memStore{}
		s.entries = append(s.entries, Entry{ID: "subj", Kind: KindUser, Content: subject, CreatedAt: 1})
		for i := 0; i < 6; i++ {
			s.entries = append(s.entries,
				Entry{ID: fmt.Sprintf("c%d", i), Kind: KindToolCall, ToolCallID: fmt.Sprintf("t%d", i), ToolName: "read", Content: "{}", CreatedAt: int64(10 + 2*i)},
				Entry{ID: fmt.Sprintf("r%d", i), Kind: KindToolResult, ToolCallID: fmt.Sprintf("t%d", i), ToolName: "read", Content: strings.Repeat("x", 4500), CreatedAt: int64(11 + 2*i)})
		}
		return s
	}
	pol := func(pin bool) ShaperPolicy {
		return ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastToolCalls: 1, LODTruncateAboveChars: 100, AlwaysLOD: true, PinFirstUser: pin}
	}
	// LOD: the older big user entry is stubbed unless pinned.
	for _, pin := range []bool{false, true} {
		sh := &Shaper{Store: seed(), Policy: pol(pin)}
		msgs, err := sh.Build(context.Background(), "s", "")
		if err != nil {
			t.Fatal(err)
		}
		if got := containsFull(msgs, subject); got != pin {
			t.Errorf("PinFirstUser=%v: subject verbatim after LOD = %v, want %v", pin, got, pin)
		}
	}
	// Compaction: the pinned entry is not subsumed and the summarizer is not
	// asked to fold it.
	for _, pin := range []bool{false, true} {
		store := seed()
		sh := &Shaper{Store: store, Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}, Policy: pol(pin)}
		sh.Policy.AlwaysLOD = false
		if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
			t.Fatalf("compact: did %v err %v", did, err)
		}
		kept := false
		for _, e := range store.entries {
			if e.ID == "subj" && e.Content == subject {
				kept = true
			}
		}
		if kept != pin {
			t.Errorf("PinFirstUser=%v: subject kept verbatim after a fold = %v, want %v", pin, kept, pin)
		}
	}
}

// A summary's budget follows the fold: an eighth of what is folded, within
// [SummaryMinTokens, SummaryMaxTokens], cut to keep the rebuilt prompt within
// 60% of the target.
func TestDefaultSummaryTokens(t *testing.T) {
	for _, c := range []struct{ folded, kept, target, want int }{
		{2_000, 0, 0, SummaryMinTokens},             // a small fold still gets the floor
		{40_000, 0, 0, 5_000},                       // an eighth
		{400_000, 0, 0, SummaryMaxTokens},           // the ceiling
		{40_000, 10_000, 100_000, 5_000},            // room enough
		{40_000, 57_000, 100_000, 3_000},            // pressure: 60k - 57k
		{40_000, 70_000, 100_000, SummaryMinTokens}, // no room: still the floor
	} {
		if got := DefaultSummaryTokens(c.folded, c.kept, c.target); got != c.want {
			t.Errorf("DefaultSummaryTokens(%d, %d, %d) = %d, want %d", c.folded, c.kept, c.target, got, c.want)
		}
	}
}

// The fold call carries the host's options (thinking off), a completion cap
// from the budget, the budget in its prompt, what to keep, and the task as
// TaskFunc says it now.
func TestSummarize_OptionsBudgetAndTaskFunc(t *testing.T) {
	s := &memStore{}
	for i, k := range []EntryKind{KindUser, KindToolCall, KindToolResult, KindAssistant, KindUser} {
		s.entries = append(s.entries, Entry{ID: fmt.Sprintf("e%d", i), Kind: k, ToolCallID: "c1",
			Content: strings.Repeat("body ", 2_000), CreatedAt: int64(i + 1)})
	}
	r := &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "S"}}}}
	task := "first"
	var sized [3]int
	sh := &Shaper{Store: s, Runner: r, Task: "stale", TaskFunc: func() string { return task },
		SummaryOpts: &llm.ChatOpts{Effort: llm.EffortNone, TraceID: "t"},
		SummaryTokens: func(folded, kept, target int) int {
			sized = [3]int{folded, kept, target}
			return 1234
		},
		Policy: ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1}}
	task = "now"
	if _, ok, err := sh.Compact(context.Background(), "s"); err != nil || !ok {
		t.Fatalf("Compact: ok=%v err=%v", ok, err)
	}
	if sized[0] == 0 || sized[2] != 0 {
		t.Errorf("SummaryTokens got folded=%d kept=%d target=%d", sized[0], sized[1], sized[2])
	}
	o := r.opts[0]
	if o == nil || o.Effort != llm.EffortNone || o.TraceID != "t" {
		t.Fatalf("the host's options did not reach the fold: %+v", o)
	}
	if o.MaxTokens != SummaryCap(1234) {
		t.Errorf("MaxTokens %d, want %d", o.MaxTokens, SummaryCap(1234))
	}
	if sh.SummaryOpts.MaxTokens != 0 {
		t.Error("the host's options were changed in place")
	}
	var p strings.Builder
	for _, m := range r.seen[0] {
		p.WriteString(m.Content)
	}
	for _, want := range []string{"about 1234 tokens", "work in flight", "ruled out", "<task>\nnow\n</task>"} {
		if !strings.Contains(p.String(), want) {
			t.Errorf("the fold prompt lacks %q", want)
		}
	}
}

// The host writes the fold's instructions and system message; the events
// still follow, numbered.
func TestSummarize_HostPrompt(t *testing.T) {
	s := &memStore{}
	for i, k := range []EntryKind{KindUser, KindAssistant, KindUser} {
		s.entries = append(s.entries, Entry{ID: fmt.Sprintf("e%d", i), Kind: k, Content: "event " + fmt.Sprint(i), CreatedAt: int64(i + 1)})
	}
	r := &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "S"}}}}
	var gotTask string
	var gotBudget int
	sh := &Shaper{Store: s, Runner: r, Task: "the task",
		SummaryPrompt: func(task string, budget int) string {
			gotTask, gotBudget = task, budget
			return "HOST RULES\n"
		},
		SummarySystem: "host system",
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1}}
	if _, ok, err := sh.Compact(context.Background(), "s"); err != nil || !ok {
		t.Fatalf("Compact: ok=%v err=%v", ok, err)
	}
	if gotTask != "the task" || gotBudget != SummaryMinTokens {
		t.Errorf("SummaryPrompt got task %q budget %d", gotTask, gotBudget)
	}
	msgs := r.seen[0]
	if msgs[0].Content != "host system" {
		t.Errorf("system %q", msgs[0].Content)
	}
	if u := msgs[1].Content; !strings.HasPrefix(u, "HOST RULES\n1. [") || strings.Contains(u, "Summarize the following") {
		t.Errorf("user message %q", u)
	}
}
