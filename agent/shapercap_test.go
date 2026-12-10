package agent

import (
	"reflect"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// The render-time cap (ShaperPolicy.RenderCapChars) bounds every entry
// OUTSIDE the newest round at render time — tool-call arguments and assistant
// text included — while the stored session stays whole. A fold keeps the
// newest entries whole, so without this one oversized entry in the kept tail
// rode along verbatim through every fold and the context never shrank.
//
// These tests call render() directly: the cap is a property of the rendered
// output, and render is the only path that knows the pristine-tail boundary.

const capHead = "HEADMARK-0123456789"
const capTail = "9876543210-TAILMARK"

func capBody(n int) string {
	return capHead + strings.Repeat("x", n) + capTail
}

// renderedToolCallArgs returns the arguments of the first tool call in msgs.
func renderedToolCallArgs(t *testing.T, msgs []llm.Message) string {
	t.Helper()
	for _, m := range msgs {
		for _, tc := range m.ToolCalls {
			return tc.Function.Arguments
		}
	}
	t.Fatal("no tool call in rendered messages")
	return ""
}

// firstAssistantText returns the content of the first assistant message that
// carries TEXT (an assistant message holding only tool_calls has empty
// Content by design).
func firstAssistantText(t *testing.T, msgs []llm.Message) string {
	t.Helper()
	for _, m := range msgs {
		if m.Role == "assistant" && m.Content != "" {
			return m.Content
		}
	}
	t.Fatal("no assistant message with text in rendered messages")
	return ""
}

// TestShaperRenderCapToolCallArguments: an oversized tool call whose arguments
// exceed the cap, outside the newest round. The rendered arguments fit the
// cap, the cut keeps BOTH ends of the arguments (a bash heredoc's meaning is
// at its start and its finish), and the stored entry stays whole.
func TestShaperRenderCapToolCallArguments(t *testing.T) {
	args := capBody(20_000)
	entries := []Entry{
		{ID: "e1", Kind: KindToolCall, ToolName: "bash", ToolCallID: "c1", Content: args},
		{ID: "e2", Kind: KindToolResult, ToolCallID: "c1", Content: "ok"},
		{ID: "e3", Kind: KindUser, Content: "next round"},
	}
	sh := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, RenderCapChars: 1000}}
	// pristineCount 2: the tool call (i=0) is outside the newest round.
	msgs := sh.render(entries, 2, "sys", false)

	got := renderedToolCallArgs(t, msgs)
	if len(got) > 1000 {
		t.Errorf("rendered arguments %d chars, cap is 1000", len(got))
	}
	if !strings.Contains(got, capHead) {
		t.Error("cut dropped the HEAD of the arguments")
	}
	if !strings.Contains(got, capTail) {
		t.Error("cut dropped the TAIL of the arguments")
	}
	if !strings.Contains(got, "[capped") {
		t.Error("no cap marker in the rendered arguments")
	}
	// The stored session keeps the entry whole: render did not touch it.
	if entries[0].Content != args {
		t.Errorf("stored tool-call entry mutated: len %d, want %d", len(entries[0].Content), len(args))
	}
}

// TestShaperRenderCapAssistantText: assistant text outside the newest round
// over the cap renders capped; the stored entry is unchanged.
func TestShaperRenderCapAssistantText(t *testing.T) {
	text := capBody(20_000)
	entries := []Entry{
		{ID: "e1", Kind: KindAssistant, Content: text},
		{ID: "e2", Kind: KindUser, Content: "next round"},
	}
	sh := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, RenderCapChars: 1000}}
	msgs := sh.render(entries, 1, "sys", false)

	got := firstAssistantText(t, msgs)
	if len(got) > 1000 {
		t.Errorf("rendered assistant text %d chars, cap is 1000", len(got))
	}
	if !strings.Contains(got, capHead) || !strings.Contains(got, capTail) {
		t.Error("cut did not keep both ends of the assistant text")
	}
	if entries[0].Content != text {
		t.Errorf("stored assistant entry mutated: len %d, want %d", len(entries[0].Content), len(text))
	}
}

// TestShaperRenderCapStubHook: a caller that supplies a stub-text hook naming
// where the full text is kept gets that text in place of the cut, and the
// stored entry stays whole.
func TestShaperRenderCapStubHook(t *testing.T) {
	text := capBody(20_000)
	entries := []Entry{
		{ID: "e1", Kind: KindAssistant, Content: text},
		{ID: "e2", Kind: KindUser, Content: "next round"},
	}
	sh := &Shaper{
		Policy:        ShaperPolicy{BudgetTokens: 170_000, RenderCapChars: 1000},
		RenderCapStub: func(e Entry) string { return "[full text kept at /tmp/agentkit/" + e.ID + ".txt]" },
	}
	msgs := sh.render(entries, 1, "sys", false)

	got := firstAssistantText(t, msgs)
	if !strings.Contains(got, "/tmp/agentkit/e1.txt") {
		t.Errorf("caller's stub text not in the rendered entry: %.80s", got)
	}
	if strings.Contains(got, "[capped") {
		t.Error("default marker rendered alongside the caller's stub")
	}
	if len(got) > 1000 {
		t.Errorf("stub text %d chars exceeds the cap anyway", len(got))
	}
	if entries[0].Content != text {
		t.Errorf("stored assistant entry mutated: len %d, want %d", len(entries[0].Content), len(text))
	}
}

// TestShaperRenderCapNewestRoundUncapped: the newest round renders in full;
// only entries outside it are capped.
func TestShaperRenderCapNewestRoundUncapped(t *testing.T) {
	oldText := capBody(20_000)
	newText := capBody(20_000)
	entries := []Entry{
		{ID: "e1", Kind: KindAssistant, Content: oldText},
		{ID: "e2", Kind: KindUser, Content: "middle"},
		{ID: "e3", Kind: KindAssistant, Content: newText},
	}
	sh := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, RenderCapChars: 1000}}
	// pristineCount 2: only e1 (i=0) is outside the newest round.
	msgs := sh.render(entries, 2, "sys", false)

	var assistants []string
	for _, m := range msgs {
		if m.Role == "assistant" {
			assistants = append(assistants, m.Content)
		}
	}
	if len(assistants) != 2 {
		t.Fatalf("want 2 assistant messages, got %d", len(assistants))
	}
	if !strings.Contains(assistants[0], "[capped") {
		t.Error("entry outside the newest round was not capped")
	}
	if len(assistants[0]) > 1000 {
		t.Errorf("capped entry %d chars, cap is 1000", len(assistants[0]))
	}
	if assistants[1] != newText {
		t.Error("newest round's entry was capped; it must render in full")
	}
}

// TestShaperRenderCapZeroIsPreF44Behaviour: a caller that sets no cap gets
// exactly what a pre-F44 Shaper renders — byte for byte — and only the
// existing 64k-style tool-result cap applies.
func TestShaperRenderCapZeroIsPreF44Behaviour(t *testing.T) {
	big := capBody(70_000)
	entries := []Entry{
		{ID: "e1", Kind: KindToolCall, ToolName: "write", ToolCallID: "c1", Content: big},
		{ID: "e2", Kind: KindToolResult, ToolCallID: "c1", Content: big},
		{ID: "e3", Kind: KindAssistant, Content: big},
		{ID: "e4", Kind: KindUser, Content: "next round"},
	}
	control := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, MaxToolResultChars: 64_000}}
	capped := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, MaxToolResultChars: 64_000, RenderCapChars: 0}}

	want := control.render(entries, 0, "sys", true)
	got := capped.render(entries, 0, "sys", true)
	if !reflect.DeepEqual(want, got) {
		t.Fatal("RenderCapChars=0 changed the render; it must be pre-F44 behaviour exactly")
	}

	// The existing tool-result cap still applies, and nothing else does: the
	// tool RESULT is stubbed, the tool-call arguments and assistant text ride
	// whole (that is the pre-F44 world the cap field must not disturb).
	var result string
	for _, m := range got {
		if m.Role == "tool" {
			result = m.Content
		}
	}
	if !strings.Contains(result, "[truncated") {
		t.Error("MaxToolResultChars=64000 no longer stubs the oversized tool result")
	}
	if got := renderedToolCallArgs(t, got); got != big {
		t.Errorf("tool-call arguments were altered with no cap set: len %d, want %d", len(got), len(big))
	}
	if got := firstAssistantText(t, got); got != big {
		t.Errorf("assistant text was altered with no cap set: len %d, want %d", len(got), len(big))
	}
}

// TestRenderCapShrinksTheEstimate: the estimator counts tool-call arguments
// (messageTokens adds Estimate(tc.Function.Arguments)), so capping them at
// render time must shrink the estimate of the rendered messages — the fold
// finally frees something. This is the dun bug in reverse: a meter that
// calibrated on Content alone would see no change here and the thrash would
// continue.
func TestRenderCapShrinksTheEstimate(t *testing.T) {
	args := capBody(90_000)
	entries := []Entry{
		{ID: "e1", Kind: KindToolCall, ToolName: "write", ToolCallID: "c1", Content: args},
		{ID: "e2", Kind: KindToolResult, ToolCallID: "c1", Content: "ok"},
		{ID: "e3", Kind: KindUser, Content: "next round"},
	}
	plain := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000}, Estimate: CharsByThree{}}
	capped := &Shaper{Policy: ShaperPolicy{BudgetTokens: 170_000, RenderCapChars: 1000}, Estimate: CharsByThree{}}

	plainMsgs := plain.render(entries, 2, "sys", false)
	cappedMsgs := capped.render(entries, 2, "sys", false)

	plainTok, cappedTok := plain.tokens(plainMsgs), capped.tokens(cappedMsgs)
	if cappedTok >= plainTok {
		t.Errorf("capping did not shrink the estimate: %d -> %d", plainTok, cappedTok)
	}
	// And the estimate still counts the arguments at all: a session whose only
	// content is the tool call must estimate far above zero.
	if plainTok < 20_000 {
		t.Errorf("estimate %d does not count the 90k arguments", plainTok)
	}
}
