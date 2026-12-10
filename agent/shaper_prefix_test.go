package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// ── F6: the single-stage fold reuses the session's provider cache prefix ──
//
// The fold used to send {worker-system, numbered-text-blob} with nil tools,
// so the whole session history was re-read uncached on every fold. With
// SessionPrefix set, a fold that fits in one request instead sends the
// session's own system prompt and tool definitions, the session history
// rendered as messages, and the summary instruction as the final user
// message, with no tool_choice of its own — so the provider cache prefix stays warm
// and the round's uncached input is the summary instruction only. A staged
// fold (history larger than the window) keeps the worker's own prompt.

// prefixTools is a non-trivial tool set whose byte identity can be checked.
func prefixTools() []llm.ToolDef {
	a := llm.ToolDef{Type: "function"}
	a.Function.Name = "read_file"
	a.Function.Description = "Read a file"
	a.Function.Parameters = map[string]any{"type": "object",
		"properties": map[string]any{"path": map[string]any{"type": "string"}}}
	b := llm.ToolDef{Type: "function"}
	b.Function.Name = "run_tests"
	b.Function.Description = "Run the test suite"
	b.Function.Parameters = map[string]any{"type": "object",
		"properties": map[string]any{"filter": map[string]any{"type": "string"}}}
	return []llm.ToolDef{a, b}
}

// smallHistory is a foldable backlog of ~10k estimated tokens.
func smallHistory() *memStore {
	st := &memStore{}
	for i := 0; i < 10; i++ {
		st.entries = append(st.entries, Entry{ID: fmt.Sprintf("e%d", i), Kind: KindUser,
			Content: fmt.Sprintf("event %d %s", i, strings.Repeat("x", 3000)), CreatedAt: int64(i + 1)})
	}
	// pristine tail
	st.entries = append(st.entries, Entry{ID: "tail", Kind: KindAssistant, Content: "last", CreatedAt: 100})
	return st
}

// recordingMultiRunner records EVERY request it answers, one canned summary
// per call.
type recordingMultiRunner struct {
	turns [][]llm.StreamChunk
	msgs  [][]llm.Message
	tools [][]llm.ToolDef
	opts  []*llm.ChatOpts
}

func (r *recordingMultiRunner) ChatStream(_ context.Context, msgs []llm.Message, tools []llm.ToolDef, o *llm.ChatOpts) (<-chan llm.StreamChunk, error) {
	cp := make([]llm.Message, len(msgs))
	copy(cp, msgs)
	r.msgs = append(r.msgs, cp)
	r.tools = append(r.tools, tools)
	r.opts = append(r.opts, o)
	var chunks []llm.StreamChunk
	if len(r.turns) > 0 {
		chunks = r.turns[0]
		r.turns = r.turns[1:]
	}
	ch := make(chan llm.StreamChunk, len(chunks)+1)
	for _, c := range chunks {
		ch <- c
	}
	ch <- llm.StreamChunk{Done: true}
	close(ch)
	return ch, nil
}

func toolsByteEqual(a, b []llm.ToolDef) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type ||
			a[i].Function.Name != b[i].Function.Name ||
			a[i].Function.Description != b[i].Function.Description {
			return false
		}
		aj, aerr := json.Marshal(a[i].Function.Parameters)
		bj, berr := json.Marshal(b[i].Function.Parameters)
		if aerr != nil || berr != nil || !bytes.Equal(aj, bj) {
			return false
		}
	}
	return true
}

// Scenario: the fold request's system prompt is byte-identical to the
// session's system prompt.
func TestFoldCarriesSessionPrefix(t *testing.T) {
	const sessionSystem = "You are the assistant. Be brief.\nSlot note: session s."
	st := smallHistory()
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: sessionSystem, Tools: prefixTools()},
	}
	if _, did, err := sh.Compact(context.Background(), "the task"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) != 1 {
		t.Fatalf("a fold that fits must be one request, got %d", len(r.msgs))
	}
	got := r.msgs[0][0]
	if got.Role != "system" || got.Content != sessionSystem {
		t.Errorf("system prompt = %q, want byte-identical %q", got.Content, sessionSystem)
	}
}

// Scenario: the fold request's tool definitions are byte-identical to the
// session's tool definitions.
func TestFoldToolDefinitionsByteIdentical(t *testing.T) {
	tools := prefixTools()
	st := smallHistory()
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "sys", Tools: tools},
	}
	if _, did, err := sh.Compact(context.Background(), "t"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.tools) != 1 {
		t.Fatalf("no tools recorded on the fold request")
	}
	if !toolsByteEqual(r.tools[0], tools) {
		t.Errorf("fold request's tool definitions are not byte-identical to the session's")
	}
}

// Scenario: the fold request's messages are the session history with the
// summary instruction as the final user message, sent with no tool_choice
// (the session sends none; "none" changes the rendered prompt) and a plain-text
// reply rule in the instruction instead.
func TestFoldRequestShape(t *testing.T) {
	const sessionSystem = "session system"
	st := smallHistory()
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: sessionSystem, Tools: prefixTools()},
	}
	if _, did, err := sh.Compact(context.Background(), "the task"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	msgs := r.msgs[0]
	if len(msgs) < 3 {
		t.Fatalf("want system + history + instruction, got %d message(s)", len(msgs))
	}
	// First message: the session's system prompt.
	if msgs[0].Role != "system" || msgs[0].Content != sessionSystem {
		t.Errorf("first message = (%s, %q), want the session's system prompt", msgs[0].Role, msgs[0].Content)
	}
	// The rendered history carries the foldable events, one message per entry.
	body := ""
	for _, m := range msgs[1:] {
		body += m.Content
	}
	for i := 0; i < 10; i++ {
		if !strings.Contains(body, fmt.Sprintf("event %d", i)) {
			t.Errorf("the fold request is missing foldable event %d", i)
		}
	}
	// The pristine tail must not be folded.
	for _, m := range msgs {
		if m.Content == "last" {
			t.Error("the pristine tail was folded; it must stay out of the request")
		}
	}
	// Final message: the summary instruction, as a user message.
	last := msgs[len(msgs)-1]
	if last.Role != "user" {
		t.Errorf("final message role = %q, want user", last.Role)
	}
	if !strings.Contains(last.Content, "Summarize the following events") {
		t.Errorf("final message is not the summary instruction: %q", last.Content[:min(len(last.Content), 80)])
	}
	if !strings.Contains(last.Content, prefixReplyRule) {
		t.Errorf("final message lacks the plain-text reply rule")
	}
	// No tool_choice: the session's rounds send none.
	if r.opts[0] == nil || r.opts[0].ToolChoice != "" {
		t.Errorf("tool_choice = %+v, want unset", r.opts[0])
	}
}

// Scenario: a fold too large for one request sends its FIRST request as the
// session's prefix (system, tools, key, no tool_choice), covering the head
// of the history that fits; every later stage uses the worker prompt with no
// tools and no key, carrying the running summary. A fold is triggered near the
// budget, so this split is the common case: in v0.33.1 the split fold sent no
// prefix at all and most real folds read the history uncached (dun-bf).
func TestSplitFoldFirstRequestCarriesPrefixRestStage(t *testing.T) {
	st := smallHistory()
	// 5k window against ~10k of events: the fold must split.
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{
		{{Content: "S0"}}, {{Content: "S1"}}, {{Content: "S2"}}, {{Content: "S3"}},
		{{Content: "S4"}}, {{Content: "S5"}}, {{Content: "S6"}}, {{Content: "S7"}},
		{{Content: "S8"}}, {{Content: "S9"}}, {{Content: "S10"}},
	}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 5000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
		Estimate:      Default(),
	}
	summary, err := sh.summarize(context.Background(), st.entries[:10], "t", 100, 5000, "k")
	if err != nil {
		t.Fatal(err)
	}
	if summary == "" {
		t.Fatal("empty summary")
	}
	if len(r.msgs) < 2 {
		t.Fatalf("a fold that exceeds the window must split, got %d request(s)", len(r.msgs))
	}
	first := r.msgs[0]
	if first[0].Content != "session system" || !toolsByteEqual(r.tools[0], prefixTools()) ||
		r.opts[0].ToolChoice != "" || r.opts[0].PromptCacheKey != "k" {
		t.Fatalf("first request is not the session prefix: system=%q tools=%d opts=%+v",
			first[0].Content, len(r.tools[0]), r.opts[0])
	}
	if first[1].Content != st.entries[0].Content {
		t.Errorf("first request must start at the first event, got %q", first[1].Content)
	}
	for i := 1; i < len(r.msgs); i++ {
		call := r.msgs[i]
		if call[0].Role != "system" || call[0].Content != DefaultSummarySystem {
			t.Errorf("stage %d system = %q, want the worker prompt", i, call[0].Content)
		}
		if len(r.tools[i]) != 0 || r.opts[i].ToolChoice != "" || r.opts[i].PromptCacheKey != "" {
			t.Errorf("stage %d carries tools=%d opts=%+v; a later stage is not the session prefix", i, len(r.tools[i]), r.opts[i])
		}
	}
	if !strings.Contains(r.msgs[1][1].Content, "S0") {
		t.Errorf("stage 1 must carry the prefix request's summary, got %q", r.msgs[1][1].Content)
	}
}

// Scenario: fold round reads from cache.
//
// A warm session folds over its own history. The fold request carries the
// session's prefix (part 1), so the provider reports the session prompt as a
// cache read; its usage must land in the session's ledger (s.usageCached)
// with the cached count at 90% or more of the session's prompt size.
func TestFoldRoundUsageSurfacesIntoSessionLedger(t *testing.T) {
	const sessionPrompt = 120_000 // the warm prefix the fold request reuses

	st := smallHistory() // ~10k estimated tokens, over the budget below
	shaper := &Shaper{
		Store:         st,
		Policy:        ShaperPolicy{BudgetTokens: 10_000, PreserveLastMessages: 1},
		Estimate:      Default(),
		SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
	}
	// Warm mock: the prefix fold request reports the whole session prompt as
	// a cache read; the second fold stage and the final round report nothing.
	r := &scriptRunner{turns: [][]llm.StreamChunk{
		{{Content: "SUMMARY"},
			{Usage: &llm.Usage{PromptTokens: sessionPrompt + 200,
				PromptTokensDetails: &llm.PromptTokensDetails{CachedTokens: sessionPrompt},
				CompletionTokens:    800}}},
		{{Content: "STAGE2"}},
		{{Content: "done"}},
	}}
	shaper.Runner = r
	s := &Session{
		SessionID: "s",
		Store:     st,
		Runner:    r,
		MaxTurns:  5,
		Build:     shaper.Build,
	}
	shaper.OnFoldUsage = s.AddFoldUsage

	// The turn's prompt arrives in the inbox; Build sees it and the backlog
	// is over budget, so the round forces a fold first.
	st.queue(Entry{ID: "ask", Kind: KindUser, Content: "keep going", CreatedAt: 200})
	res, err := s.Turn(context.Background())
	if err != nil {
		t.Fatalf("turn: %v", err)
	}

	// The fold round's usage reached the session ledger: the cached count is
	// the session prompt size, and the ledger says so.
	if got := res.Usage.Cached; got < sessionPrompt {
		t.Fatalf("ledger cached = %d, want >= %d (the fold round's cache read must land in the ledger)",
			got, sessionPrompt)
	}
	ratio := float64(res.Usage.Cached) / float64(sessionPrompt)
	if ratio < 0.90 {
		t.Errorf("fold round's cached count is %.1f%% of the session prompt, want >=90%%", ratio*100)
	}
	// The fold's generated tokens are in the ledger too, not only the cache.
	if res.Usage.Generated < 800 {
		t.Errorf("ledger generated = %d, want >= 800 (the fold's summary)", res.Usage.Generated)
	}
	// The fold request was the warm one: prefix system and tools.
	fold := r.seen[0]
	if fold[0].Content != "session system" {
		t.Errorf("fold request system = %q, want the session's", fold[0].Content)
	}
}

// Scenario: the split never ends the prefix request on a tool call whose
// result it leaves out: a strict endpoint refuses a call with no result.
func TestPrefixCutKeepsToolExchangesWhole(t *testing.T) {
	sh := &Shaper{Estimate: Default(), SessionPrefix: SessionPrefix{System: "s"}}
	big := strings.Repeat("x", 4000)
	entries := []Entry{
		{Kind: KindUser, Content: "u"},
		{Kind: KindToolCall, ToolCallID: "c1", Content: "{}"},
		{Kind: KindToolResult, ToolCallID: "c1", Content: big},
		{Kind: KindAssistant, Content: "a"},
	}
	lines := make([]string, len(entries))
	for i, e := range entries {
		lines[i] = e.Content
	}
	// Room for the user and the call, not for the result.
	window := sh.Estimate.Estimate("s") + sh.Estimate.Estimate("h") + SummaryCap(100) +
		sh.Estimate.Estimate("u") + sh.Estimate.Estimate("{}") + 10
	if cut := sh.prefixCut(entries, lines, "h", 100, window); cut != 1 {
		t.Fatalf("cut = %d, want 1 (before the call, not between call and result)", cut)
	}
}

// Scenario: the prefix request's size check counts the SESSION's fixed part,
// tools included. Counting the worker prompt instead let a request pass the
// check and be refused as too large, a wasted round.
func TestPrefixCutCountsSessionTools(t *testing.T) {
	tools := prefixTools()
	tools[0].Function.Description = strings.Repeat("d", 8000)
	with := &Shaper{Estimate: Default(), SessionPrefix: SessionPrefix{System: "s", Tools: tools}}
	without := &Shaper{Estimate: Default(), SessionPrefix: SessionPrefix{System: "s"}}
	var entries []Entry
	var lines []string
	for i := 0; i < 20; i++ {
		c := strings.Repeat("y", 1000)
		entries = append(entries, Entry{Kind: KindUser, Content: c})
		lines = append(lines, c)
	}
	a := with.prefixCut(entries, lines, "h", 100, 6000)
	b := without.prefixCut(entries, lines, "h", 100, 6000)
	if a >= b {
		t.Fatalf("cut with big tools = %d, without = %d; tools must take room", a, b)
	}
}

// Scenario: a host's runner can tell a fold request from a session round by
// the ctx, not by matching the system prompt (which a prefix fold shares with
// the session).
func TestIsFoldMarksEveryFoldRequest(t *testing.T) {
	st := smallHistory()
	var marks []bool
	r := &ctxRecordingRunner{inner: &recordingMultiRunner{turns: [][]llm.StreamChunk{
		{{Content: "S0"}}, {{Content: "S1"}}, {{Content: "S2"}}, {{Content: "S3"}},
		{{Content: "S4"}}, {{Content: "S5"}}, {{Content: "S6"}}, {{Content: "S7"}},
	}}, marks: &marks}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 5000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
		Estimate:      Default(),
	}
	if _, err := sh.summarize(context.Background(), st.entries[:10], "t", 100, 5000, "k"); err != nil {
		t.Fatal(err)
	}
	if len(marks) < 2 {
		t.Fatalf("want a split fold, got %d request(s)", len(marks))
	}
	for i, m := range marks {
		if !m {
			t.Errorf("request %d: IsFold = false", i)
		}
	}
	if IsFold(context.Background()) {
		t.Error("IsFold true on a plain ctx")
	}
}

type ctxRecordingRunner struct {
	inner *recordingMultiRunner
	marks *[]bool
}

func (r *ctxRecordingRunner) ChatStream(ctx context.Context, m []llm.Message, td []llm.ToolDef, o *llm.ChatOpts) (<-chan llm.StreamChunk, error) {
	*r.marks = append(*r.marks, IsFold(ctx))
	return r.inner.ChatStream(ctx, m, td, o)
}

// On an InputTooLargeError the prefix path falls back to the staged
// worker-prompt loop and the fold still gets through.
func TestFoldInputTooLargeFallsBackToStaged(t *testing.T) {
	st := smallHistory()
	inner := &recordingMultiRunner{turns: [][]llm.StreamChunk{
		{{Content: "S0"}}, {{Content: "S1"}}, {{Content: "S2"}},
		{{Content: "S3"}}, {{Content: "S4"}}, {{Content: "S5"}},
	}}
	r := &refusePrefix{recordingMultiRunner: inner}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
	}
	if _, did, err := sh.Compact(context.Background(), "t"); err != nil || !did {
		t.Fatalf("fold after fallback: did=%v err=%v", did, err)
	}
	if len(r.msgs) < 2 {
		t.Fatalf("want a prefix attempt + a staged call, got %d", len(r.msgs))
	}
	// The staged call must open with the worker prompt and carry no tools.
	if r.msgs[1][0].Content != DefaultSummarySystem {
		t.Errorf("fallback staged system = %q, want %q", r.msgs[1][0].Content, DefaultSummarySystem)
	}
	if len(r.tools[1]) != 0 {
		t.Errorf("fallback staged call carries %d tool(s), want none", len(r.tools[1]))
	}
}

// refusePrefix records like recordingMultiRunner and refuses requests that
// carry tools — i.e. the prefix path — with a typed InputTooLargeError.
type refusePrefix struct {
	*recordingMultiRunner
}

func (r *refusePrefix) ChatStream(ctx context.Context, msgs []llm.Message, tools []llm.ToolDef, o *llm.ChatOpts) (<-chan llm.StreamChunk, error) {
	if len(tools) > 0 {
		cp := make([]llm.Message, len(msgs))
		copy(cp, msgs)
		r.msgs = append(r.msgs, cp)
		r.tools = append(r.tools, tools)
		r.opts = append(r.opts, o)
		return nil, &llm.InputTooLargeError{Status: 400, PromptTokens: 200000, ContextTokens: 128000}
	}
	return r.recordingMultiRunner.ChatStream(ctx, msgs, tools, o)
}

// Scenario: the prefix fold must send the key the session's own rounds send
// (session id + newest marker before this fold). The key routes the request on
// OpenAI-shaped endpoints and corrallm; without it the warm prefix can sit on a
// slot the fold never reaches, and SessionPrefix buys nothing. v0.33.0 sent no
// key.
func TestPrefixFoldSendsTheSessionsCacheKey(t *testing.T) {
	st := smallHistory()
	// An earlier fold's marker: the session's current key names it.
	st.entries = append([]Entry{{ID: "m-old", Kind: KindCompaction, Content: "older", CreatedAt: 0}}, st.entries...)
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "sys", Tools: prefixTools()},
	}
	if _, did, err := sh.Compact(context.Background(), "s1"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	want := promptCacheKey("s1", "m-old")
	if len(r.opts) != 1 || r.opts[0] == nil || r.opts[0].PromptCacheKey != want {
		t.Fatalf("fold key = %+v, want %q (the session's current key)", r.opts, want)
	}
}

// Scenario: a host that sets its own key in SummaryOpts keeps it, as a host
// key in Session.ChatOpts is kept on the session's rounds.
func TestPrefixFoldKeepsHostSummaryKey(t *testing.T) {
	st := smallHistory()
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
		SessionPrefix: SessionPrefix{System: "sys", Tools: prefixTools()},
		SummaryOpts:   &llm.ChatOpts{PromptCacheKey: "host-key"},
	}
	if _, did, err := sh.Compact(context.Background(), "s1"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if got := r.opts[0].PromptCacheKey; got != "host-key" {
		t.Fatalf("fold key = %q, want the host's", got)
	}
}

// Scenario: the prefix request is the session's own request up to the end of
// the folded history, byte for byte: the same messages Build sends for the
// same entries (pinned entries in their place, reasoning replayed from the
// session's boundary) and the same tools. dun on llama.cpp, 2026-12-08: every
// prefix fold read 0% from the cache, because the pinned first user entry was
// left out (messages[1] differed) and tool_choice "none" made the template
// drop the tools block.
func TestPrefixFoldMatchesSessionRequest(t *testing.T) {
	const sys = "session system"
	tools := prefixTools()
	st := &memStore{}
	add := func(e Entry) {
		e.ID = fmt.Sprintf("e%d", len(st.entries))
		e.CreatedAt = int64(len(st.entries) + 1)
		st.entries = append(st.entries, e)
	}
	add(Entry{Kind: KindUser, Content: "first ask: fix the parser"}) // PinFirstUser
	add(Entry{Kind: KindAssistant, Content: "looking"})
	add(Entry{Kind: KindToolCall, ToolCallID: "c1", ToolName: "read_file", Content: `{"path":"a.go"}`})
	add(Entry{Kind: KindToolResult, ToolCallID: "c1", Content: "package a"})
	add(Entry{Kind: KindAssistant, Content: "read it", Reasoning: "old reasoning"})
	add(Entry{Kind: KindUser, Content: "also the lexer"})
	add(Entry{Kind: KindToolCall, ToolCallID: "c2", ToolName: "run_tests", Content: `{"filter":"Lex"}`})
	add(Entry{Kind: KindToolResult, ToolCallID: "c2", Content: "FAIL TestLex"})
	add(Entry{Kind: KindUser, Content: "latest ask: commit when green"}) // PinLatestUser
	add(Entry{Kind: KindAssistant, Content: "fixing", Reasoning: "this turn's reasoning"})
	add(Entry{Kind: KindToolCall, ToolCallID: "c3", ToolName: "run_tests", Content: `{}`})
	add(Entry{Kind: KindToolResult, ToolCallID: "c3", Content: "ok"})
	add(Entry{Kind: KindAssistant, Content: "last"}) // pristine tail

	policy := ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1,
		PinFirstUser: true, PinLatestUser: true, ReplayReasoning: ReplayTurn}
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{Store: st, Runner: r, Policy: policy,
		SessionPrefix: SessionPrefix{System: sys, Tools: tools}}

	// The session's own request for these entries (under target: no fold).
	session, err := sh.Build(context.Background(), "s", sys)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.msgs) != 0 {
		t.Fatalf("Build under target sent %d fold request(s)", len(r.msgs))
	}
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) != 1 {
		t.Fatalf("want one prefix request, got %d", len(r.msgs))
	}
	fold := r.msgs[0]
	history := fold[:len(fold)-1]
	// Everything but the pristine "last" assistant message.
	if len(history) != len(session)-1 {
		t.Fatalf("fold history = %d messages, session = %d; want all but the pristine tail", len(history), len(session))
	}
	for i := range history {
		hj, _ := json.Marshal(history[i])
		sj, _ := json.Marshal(session[i])
		if !bytes.Equal(hj, sj) || !reflect.DeepEqual(history[i], session[i]) {
			t.Fatalf("message %d differs:\n fold    %s (reasoning %q)\n session %s (reasoning %q)",
				i, hj, history[i].Reasoning, sj, session[i].Reasoning)
		}
	}
	if history[1].Content != "first ask: fix the parser" {
		t.Errorf("messages[1] = %q, want the pinned first user entry", history[1].Content)
	}
	tj, _ := json.Marshal(r.tools[0])
	wj, _ := json.Marshal(tools)
	if !bytes.Equal(tj, wj) {
		t.Errorf("fold tools differ:\n fold    %s\n session %s", tj, wj)
	}
	if r.opts[0].ToolChoice != "" {
		t.Errorf("tool_choice = %q, want unset", r.opts[0].ToolChoice)
	}
	last := fold[len(fold)-1]
	if last.Role != "user" || !strings.Contains(last.Content, prefixReplyRule) {
		t.Errorf("final message = (%s, %q), want the instruction with the reply rule", last.Role, last.Content)
	}
	// The pins are shown, not subsumed: they stay verbatim beside the marker.
	after, _ := st.Context(context.Background(), "s")
	kept := map[string]bool{}
	for _, e := range after {
		kept[e.Content] = true
	}
	for _, c := range []string{"first ask: fix the parser", "latest ask: commit when green"} {
		if !kept[c] {
			t.Errorf("pinned entry %q was subsumed", c)
		}
	}
}

// Scenario: a split fold's prefix request counts the pinned entries it now
// carries, maps its cut back to the foldable entries, and the staged loop
// picks up at the first foldable entry the prefix did not cover.
func TestSplitPrefixFoldWithPinsContinuesAtCut(t *testing.T) {
	st := smallHistory() // e0..e9 users of ~750 tokens each, then the tail
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{
		{{Content: "S0"}}, {{Content: "S1"}}, {{Content: "S2"}}, {{Content: "S3"}},
		{{Content: "S4"}}, {{Content: "S5"}}, {{Content: "S6"}}, {{Content: "S7"}},
		{{Content: "S8"}}, {{Content: "S9"}}, {{Content: "S10"}},
	}}
	sh := &Shaper{
		Store: st, Runner: r,
		Policy: ShaperPolicy{BudgetTokens: 5000, PreserveLastMessages: 1,
			PinFirstUser: true, PinLatestUser: true},
		SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
		Estimate:      Default(),
	}
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) < 2 {
		t.Fatalf("want a split fold, got %d request(s)", len(r.msgs))
	}
	first := r.msgs[0]
	if !strings.HasPrefix(first[1].Content, "event 0 ") {
		t.Fatalf("prefix request messages[1] = %.20q, want the pinned first user entry", first[1].Content)
	}
	// The prefix covered e0 (pinned) .. e<n>; the first staged request starts
	// at the next event, numbered as a foldable entry.
	covered := len(first) - 2 // minus system and instruction
	stage := r.msgs[1][1].Content
	if !strings.Contains(stage, fmt.Sprintf("event %d ", covered)) {
		t.Errorf("stage 1 does not start at event %d", covered)
	}
	if strings.Contains(stage, fmt.Sprintf("event %d ", covered-1)) {
		t.Errorf("stage 1 repeats event %d, which the prefix request covered", covered-1)
	}
}

// Scenario: with no tool_choice, the model can still answer the prefix
// request with a tool call. That is no summary: the fold does not fail, it
// refolds from the start with the staged worker prompt. An empty reply is the
// same.
func TestPrefixFoldToolCallFallsBackToStaged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []llm.StreamChunk
	}{
		{"tool call", []llm.StreamChunk{{Content: "let me check", ToolCall: foldToolCall()}}},
		{"empty", []llm.StreamChunk{{Content: "  "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := smallHistory()
			r := &recordingMultiRunner{turns: [][]llm.StreamChunk{tc.reply, {{Content: "STAGED"}}}}
			sh := &Shaper{
				Store: st, Runner: r,
				Policy:        ShaperPolicy{BudgetTokens: 1_000_000, PreserveLastMessages: 1},
				SessionPrefix: SessionPrefix{System: "session system", Tools: prefixTools()},
			}
			info, did, err := sh.Compact(context.Background(), "s")
			if err != nil || !did {
				t.Fatalf("fold: did=%v err=%v", did, err)
			}
			if len(r.msgs) != 2 {
				t.Fatalf("want the prefix request + one staged request, got %d", len(r.msgs))
			}
			if len(r.tools[0]) == 0 {
				t.Fatal("first request is not the prefix request")
			}
			staged := r.msgs[1]
			if staged[0].Content != DefaultSummarySystem || len(r.tools[1]) != 0 {
				t.Errorf("fallback is not the staged worker prompt: system=%q tools=%d", staged[0].Content, len(r.tools[1]))
			}
			if !strings.Contains(staged[1].Content, "event 0 ") || strings.Contains(staged[1].Content, "[summary of the earlier events]") {
				t.Errorf("fallback must refold from the first event with no carried summary")
			}
			if info.Summary != "STAGED" {
				t.Errorf("summary = %q, want the staged one", info.Summary)
			}
		})
	}
}

func foldToolCall() *llm.ToolCall {
	c := &llm.ToolCall{ID: "x", Type: "function"}
	c.Function.Name, c.Function.Arguments = "read_file", `{"path":"a"}`
	return c
}

// Scenario: the host shapes the session's rounds with LOD, media stubs and
// the render-time cap (dun sets LODTruncateAboveChars on every build). The
// prefix fold's history is then the request the session's last build sent,
// byte for byte: rendered with that build's pristine edge, LOD boundary,
// latest pin and policy, decided over the whole context it rendered, not
// over the fold's cut, and not with a policy the host changed after it.
func TestPrefixFoldMatchesShapedSessionRequest(t *testing.T) {
	const sys = "session system"
	st := &memStore{}
	add := func(e Entry) {
		e.ID = fmt.Sprintf("e%d", len(st.entries))
		e.CreatedAt = int64(len(st.entries) + 1)
		st.entries = append(st.entries, e)
	}
	img := llm.ImageData("image/png", []byte("png-bytes"))
	add(Entry{Kind: KindUser, Content: "first ask: fix the parser"}) // PinFirstUser
	add(Entry{Kind: KindAssistant, Content: "looking"})
	add(Entry{Kind: KindToolCall, ToolCallID: "c0", ToolName: "file_read", Content: `{"path":"shot.png"}`})
	add(Entry{Kind: KindToolResult, ToolCallID: "c0", ToolName: "file_read",
		Content: "shot.png: image/png, 9 bytes", Parts: []llm.ContentPart{img}})
	for k := 1; k <= 6; k++ {
		id := fmt.Sprintf("c%d", k)
		add(Entry{Kind: KindToolCall, ToolCallID: id, ToolName: "run_tests",
			Content: fmt.Sprintf(`{"filter":"%s"}`, strings.Repeat("q", 3000))}) // capped
		add(Entry{Kind: KindToolResult, ToolCallID: id, ToolName: "run_tests",
			Content: fmt.Sprintf("run %d\n%s", k, strings.Repeat("z", 4000))}) // LOD-stubbed
		add(Entry{Kind: KindAssistant, Content: fmt.Sprintf("round %d", k), Reasoning: fmt.Sprintf("r%d", k)})
	}
	add(Entry{Kind: KindUser, Content: "latest ask: commit when green"}) // PinLatestUser at round N
	add(Entry{Kind: KindAssistant, Content: "fixing", Reasoning: "this turn's reasoning"})
	add(Entry{Kind: KindToolCall, ToolCallID: "c9", ToolName: "run_tests", Content: `{}`})
	add(Entry{Kind: KindToolResult, ToolCallID: "c9", ToolName: "run_tests", Content: "ok"})

	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{Store: st, Runner: r, Estimate: Default(),
		Policy: ShaperPolicy{PreserveLastMessages: 1, PreserveLastToolCalls: 2,
			PinFirstUser: true, PinLatestUser: true, ReplayReasoning: ReplayTurn,
			LODTruncateAboveChars: 800, LODStep: 4, LODHeadroomTokens: -1,
			StubMediaOlderThan: 3, MediaReadTool: "file_read",
			RenderCapChars: 1500},
		SessionPrefix: SessionPrefix{System: sys, Tools: prefixTools()},
		SummaryTokens: func(int, int, int) int { return 100 },
	}
	// Round N: one token over target verbatim, so Build sends phase 1's LOD.
	entries, _ := st.Context(context.Background(), "s")
	pc := classifyPristineCount(entries, 1, 2)
	sh.Policy.BudgetTokens = sh.tokens(sh.render(entries, pc, sys, false)) - 1
	session, err := sh.Build(context.Background(), "s", sys)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.msgs) != 0 {
		t.Fatalf("round N folded (%d requests); it must fit by LOD", len(r.msgs))
	}
	all, _ := json.Marshal(session)
	for _, want := range []string{"[truncated", "[capped", "media:"} {
		if !bytes.Contains(all, []byte(want)) {
			t.Fatalf("round N's request has no %q: the scenario does not shape what it means to", want)
		}
	}

	// Round N's reply and a new ask arrive; the host changes LOD for the next
	// build; then the fold runs (room for the whole fold in one request).
	add(Entry{Kind: KindAssistant, Content: "green"})
	add(Entry{Kind: KindUser, Content: "one more thing"})
	add(Entry{Kind: KindAssistant, Content: "tail"})
	sh.Policy.LODTruncateAboveChars = 0
	sh.Policy.BudgetTokens = 1_000_000
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) != 1 {
		t.Fatalf("want one prefix request, got %d", len(r.msgs))
	}
	fold := r.msgs[0]
	history := fold[:len(fold)-1]
	if len(history) < len(session) {
		t.Fatalf("fold history = %d messages, round N sent %d", len(history), len(session))
	}
	for i := range session {
		hj, _ := json.Marshal(history[i])
		sj, _ := json.Marshal(session[i])
		if !bytes.Equal(hj, sj) || !reflect.DeepEqual(history[i], session[i]) {
			t.Fatalf("message %d differs:\n fold    %.300s (reasoning %q)\n session %.300s (reasoning %q)",
				i, hj, history[i].Reasoning, sj, session[i].Reasoning)
		}
	}
}

// Scenario: the host rewrites an older entry in the store, keeping its ID,
// between the build the session sent and the fold. dun's Rehead does this
// just before every fold: an oversized result is clipped to its head and tail
// with a note. The round had sent that result LOD-stubbed from its original
// text; the clipped text is under the LOD threshold and renders whole. A fold
// that re-read the store sent the clipped text where the session had sent
// the stub, and the cache missed from that message on (dun, 2026-12-08: 4 of
// 6 folds). The fold's history is the bytes the round sent.
func TestPrefixFoldIgnoresInPlaceRewriteSinceSentBuild(t *testing.T) {
	const sys = "session system"
	st := &memStore{}
	add := func(e Entry) {
		e.ID = fmt.Sprintf("e%d", len(st.entries))
		e.CreatedAt = int64(len(st.entries) + 1)
		st.entries = append(st.entries, e)
	}
	add(Entry{Kind: KindUser, Content: "read the files"})
	for k := 1; k <= 6; k++ {
		id := fmt.Sprintf("c%d", k)
		add(Entry{Kind: KindToolCall, ToolCallID: id, ToolName: "read", Content: fmt.Sprintf(`{"path":"f%d.go"}`, k)})
		add(Entry{Kind: KindToolResult, ToolCallID: id, ToolName: "read",
			Content: fmt.Sprintf("f%d.go: 300 lines\n%s", k, strings.Repeat("x", 3000))})
		add(Entry{Kind: KindAssistant, Content: fmt.Sprintf("read %d", k)})
	}
	r := &recordingMultiRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}}
	sh := &Shaper{Store: st, Runner: r, Estimate: Default(),
		Policy: ShaperPolicy{PreserveLastMessages: 1, PreserveLastToolCalls: 1,
			LODTruncateAboveChars: 800, LODStep: 1, LODHeadroomTokens: -1},
		SessionPrefix: SessionPrefix{System: sys, Tools: prefixTools()},
		SummaryTokens: func(int, int, int) int { return 100 },
	}
	// The round: one token over target verbatim, so Build sends LOD stubs.
	entries, _ := st.Context(context.Background(), "s")
	pc := classifyPristineCount(entries, 1, 1)
	sh.Policy.BudgetTokens = sh.tokens(sh.render(entries, pc, sys, false)) - 1
	session, err := sh.Build(context.Background(), "s", sys)
	if err != nil {
		t.Fatal(err)
	}
	stubbed := -1
	for i, m := range session {
		if m.Role == "tool" && strings.HasPrefix(m.Content, "[truncated event_id=e2 ") {
			stubbed = i
		}
	}
	if stubbed < 0 {
		t.Fatal("the round did not LOD-stub e2: the scenario does not shape what it means to")
	}

	// The host clips e2 in place before the fold: same ID, shorter content,
	// under the LOD threshold.
	st.mu.Lock()
	st.entries[2].Content = "f1.go: 300 lines\n…[host: 2900 characters were cut]…\nxxxx"
	st.mu.Unlock()
	sh.Policy.BudgetTokens = 1_000_000
	if _, did, err := sh.Compact(context.Background(), "s"); err != nil || !did {
		t.Fatalf("fold: did=%v err=%v", did, err)
	}
	if len(r.msgs) != 1 {
		t.Fatalf("want one prefix request, got %d", len(r.msgs))
	}
	history := r.msgs[0][:len(r.msgs[0])-1]
	if len(history) <= stubbed {
		t.Fatalf("fold history = %d messages; it must reach the stubbed one (%d)", len(history), stubbed)
	}
	// The fold's history ends at its cut, which may split the session's last
	// message there (an assistant text and the call it grouped with); every
	// message before it is the session's.
	for i := range min(len(history)-1, len(session)) {
		hj, _ := json.Marshal(history[i])
		sj, _ := json.Marshal(session[i])
		if !bytes.Equal(hj, sj) {
			t.Fatalf("message %d differs:\n fold    %.200s\n session %.200s", i, hj, sj)
		}
	}
}
