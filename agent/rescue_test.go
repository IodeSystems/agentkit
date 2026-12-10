package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/llm"
)

// rescue_test.go proves the prompt-too-large rescue (rescue.go): on a refusal
// the caller enabled the rescue for, the OLDER half of the context is folded
// away and the request resent; and when the resent request is refused again the
// rescue stops at its bound and the Turn ends in a recorded, distinguishable
// overflow state.

// tooLargeErr is the refusal the endpoint sends when the prompt does not fit
// its window. A Session must not try to read it (the transport does not retry
// it either) — it must act on the type.
func tooLargeErr(ctxTokens int) *llm.InputTooLargeError {
	return &llm.InputTooLargeError{ContextTokens: ctxTokens}
}

// refusalRunner replays a scripted per-round outcome: an error for the rounds
// that must be refused prompt-too-large, canned content for the ones that get
// through. It records the messages each round actually saw, which is the only
// way to check WHAT was sent after a fold.
//
// The refusal travels as ChatStream's error rather than an error chunk: that is
// how the client reports a 4xx before any stream opens, and Session's own
// handling does not distinguish the two (both reach the same errors.As on the
// round's error). A refusal delivered that way cannot be mistaken for a stream
// error carrying a message that merely says "too large".
type refusalRunner struct {
	// refuse[i] is the refusal for round i. A nil entry means round i is
	// answered with content. Rounds past the script are answered with content.
	refuse []error
	seen   [][]llm.Message
	calls  int
}

func (r *refusalRunner) ChatStream(_ context.Context, msgs []llm.Message, _ []llm.ToolDef, _ *llm.ChatOpts) (<-chan llm.StreamChunk, error) {
	cp := make([]llm.Message, len(msgs))
	copy(cp, msgs)
	r.seen = append(r.seen, cp)
	call := r.calls
	r.calls++
	if call < len(r.refuse) && r.refuse[call] != nil {
		return nil, r.refuse[call]
	}
	ch := make(chan llm.StreamChunk, 2)
	ch <- llm.StreamChunk{Content: fmt.Sprintf("answer %d", call)}
	ch <- llm.StreamChunk{Done: true}
	close(ch)
	return ch, nil
}

// foldRefuser keeps the Shaper's summarizing calls out of a refusalRunner's
// script: a fold stage is answered with a summary (as mainRunner does in
// shaper_overflow_test.go), and only MAIN sends consult the refusal script.
// Without it the Shaper's fold under the narrowed window eats a scripted slot
// and the main send that follows is answered with the fold's content.
type foldRefuser struct{ inner *refusalRunner }

func (f *foldRefuser) ChatStream(ctx context.Context, msgs []llm.Message, defs []llm.ToolDef, opts *llm.ChatOpts) (<-chan llm.StreamChunk, error) {
	if len(msgs) > 0 && msgs[0].Content == DefaultSummarySystem {
		ch := make(chan llm.StreamChunk, 2)
		ch <- llm.StreamChunk{Content: "SUMMARY"}
		ch <- llm.StreamChunk{Done: true}
		close(ch)
		return ch, nil
	}
	return f.inner.ChatStream(ctx, msgs, defs, opts)
}

// lastUser is the last user message a round was sent, or "" when it had none.
func lastUser(msgs []llm.Message) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			return msgs[i].Content
		}
	}
	return ""
}

// hasContent reports whether any message sent carries s.
func hasContent(msgs []llm.Message, s string) bool {
	for _, m := range msgs {
		if strings.Contains(m.Content, s) {
			return true
		}
	}
	return false
}

// rescueSession wires a Session over st with the rescue installed. A host that
// does not set OnPromptTooLarge keeps today's behaviour, so every test here
// installs the hook explicitly; what the hook answers is the test's choice.
func rescueSession(st *memStore, r LLMRunner, fold bool) (*Session, func() []PromptTooLarge) {
	var asked []PromptTooLarge
	s := &Session{
		SessionID: "s",
		ThreadID:  "s",
		Store:     st,
		Runner:    r,
		OnPromptTooLarge: func(_ context.Context, p PromptTooLarge) RescueDecision {
			asked = append(asked, p)
			return RescueDecision{Fold: fold}
		},
	}
	return s, func() []PromptTooLarge { return asked }
}

// sixTurns is a session that outgrew its window: six exchanges, oldest first.
func sixTurns() *memStore {
	st := &memStore{}
	for i := 0; i < 3; i++ {
		st.entries = append(st.entries,
			Entry{ID: fmt.Sprintf("u%d", i), Kind: KindUser, Content: fmt.Sprintf("old user %d", i), CreatedAt: int64(2*i + 1)},
			Entry{ID: fmt.Sprintf("a%d", i), Kind: KindAssistant, Content: fmt.Sprintf("old reply %d", i), CreatedAt: int64(2*i + 2)})
	}
	return st
}

// A prompt-too-large refusal with the rescue enabled folds the OLDER half of
// the context and resends; the resend gets through.
func TestRescueFoldsOlderHalfAndResends(t *testing.T) {
	st := sixTurns()
	// Round 1 is refused. Everything after is answered, so the proof that the
	// resend happened is the second entry of seen, not just a nil error.
	r := &refusalRunner{refuse: []error{tooLargeErr(200000), nil, nil}}
	s, asked := rescueSession(st, r, true)

	var ended []TurnEnd
	s.OnTurnEnd = func(te TurnEnd) { ended = append(ended, te) }
	var folds []CompactionInfo
	s.OnCompactionComplete = func(ci CompactionInfo) { folds = append(folds, ci) }

	if _, err := s.Turn(context.Background()); err != nil {
		t.Fatalf("turn: %v", err)
	}

	if len(asked()) != 1 {
		t.Fatalf("the caller was asked to decide %d time(s), want 1", len(asked()))
	}
	if asked()[0].Err == nil {
		t.Fatalf("the refusal was not passed to the caller: %+v", asked()[0])
	}
	if asked()[0].Attempt != 0 {
		t.Fatalf("the first refusal arrived as attempt %d, want 0", asked()[0].Attempt)
	}
	if len(r.seen) != 2 {
		t.Fatalf("the round was sent %d time(s), want 2 (the refusal and the resend)", len(r.seen))
	}

	// The fold dropped the older half: the resent request carries the marker in
	// place of the old history and none of its content.
	if !hasContent(r.seen[1], "rescue:") {
		t.Fatalf("the resent request carries no rescue marker; messages: %q", contentsOf(r.seen[1]))
	}
	// The older half (u0, a0, u1) must be gone.
	for _, dropped := range []string{"old user 0", "old reply 0", "old user 1"} {
		if hasContent(r.seen[1], dropped) {
			t.Fatalf("the older half survived the fold: %q", contentsOf(r.seen[1]))
		}
	}
	// The NEWER half (a1, u2, a2) must still be there: folding the wrong end
	// loses the conversation the model was mid-way through.
	for _, kept := range []string{"old reply 1", "old user 2", "old reply 2"} {
		if !hasContent(r.seen[1], kept) {
			t.Fatalf("the newer half was dropped too: %q", contentsOf(r.seen[1]))
		}
	}

	// The fold is reported like any other compaction, and it names the refusal
	// that forced it rather than presenting itself as a budget choice.
	if len(folds) != 1 {
		t.Fatalf("the fold reported %d compaction(s), want 1", len(folds))
	}
	if folds[0].SubsumedCount != 3 {
		t.Fatalf("the fold subsumed %d entries, want the 3 older ones", folds[0].SubsumedCount)
	}
	if !strings.Contains(folds[0].Summary, "refused") {
		t.Fatalf("the marker does not say the fold was forced by a refusal: %q", folds[0].Summary)
	}
	if len(ended) != 1 || ended[0].Reason != TurnReply {
		t.Fatalf("the turn ended as %+v, want TurnReply: the resend got through", ended)
	}
}

// When the resent request is refused again the rescue stops at its bound: no
// third send, and the Turn ends in a recorded, distinguishable overflow state.
func TestRescueBoundedAtTwo(t *testing.T) {
	st := sixTurns()
	// Round 1 refused (the fold follows), round 2 — the resend — refused again.
	// Round 3 would be the second resend and must never happen.
	r := &refusalRunner{refuse: []error{tooLargeErr(200000), tooLargeErr(190000), nil, nil}}
	s, asked := rescueSession(st, r, true)

	var ended []TurnEnd
	s.OnTurnEnd = func(te TurnEnd) { ended = append(ended, te) }

	_, err := s.Turn(context.Background())
	if err == nil {
		t.Fatal("the turn ended in success although the rescue never got under the window")
	}
	var exhausted *RescueExhaustedError
	if !errors.As(err, &exhausted) {
		t.Fatalf("the turn's error is not a *RescueExhaustedError: %v", err)
	}
	var refused *llm.InputTooLargeError
	if !errors.As(err, &refused) {
		t.Fatalf("the typed refusal is not reachable through the turn's error: %v", err)
	}
	if exhausted.Retries != MaxRescueRetries {
		t.Fatalf("the rescue spent %d retries, want the bound %d", exhausted.Retries, MaxRescueRetries)
	}

	// Two sends: the refusal and the one resend after the fold. The second
	// resend is not run.
	if len(r.seen) != 2 {
		t.Fatalf("the request went on the wire %d time(s), want 2: the second resend must not run", len(r.seen))
	}
	// The caller is asked ONCE: at the first refusal. The rescue's bound is
	// spent by the second refusal itself, so it is not asked a second time —
	// there is no third send for the answer to change.
	if len(asked()) != 1 {
		t.Fatalf("the caller was asked %d time(s), want 1 (the first refusal; the bound ends the rescue at the second)", len(asked()))
	}

	// The state is distinguishable three ways: the end reason, the typed error,
	// and a record in the transcript.
	if len(ended) != 1 {
		t.Fatalf("OnTurnEnd ran %d time(s), want 1", len(ended))
	}
	if ended[0].Reason != TurnOverflow {
		t.Fatalf("the turn ended as %q, want %q", ended[0].Reason, TurnOverflow)
	}
	if !ended[0].Reason.Failed() {
		t.Fatalf("the overflow end reason does not report as failed")
	}
	var found []Entry
	for _, e := range st.entries {
		if e.Kind == KindNotification && e.Tag == RescueTag {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the transcript holds %d rescue records, want 1", len(found))
	}
	if !strings.Contains(found[0].Content, "too large") {
		t.Fatalf("the recorded state does not name what happened: %q", found[0].Content)
	}
}

// A host that answers Fold=false gets the refusal unhandled, and no fold or
// resend is made on its account.
func TestRescueDeclinedSurfacesTheRefusal(t *testing.T) {
	st := sixTurns()
	r := &refusalRunner{refuse: []error{tooLargeErr(200000), nil, nil}}
	s, asked := rescueSession(st, r, false)

	var ended []TurnEnd
	s.OnTurnEnd = func(te TurnEnd) { ended = append(ended, te) }

	_, err := s.Turn(context.Background())
	if err == nil {
		t.Fatal("a declined rescue must not swallow the refusal")
	}
	var refused *llm.InputTooLargeError
	if !errors.As(err, &refused) {
		t.Fatalf("the caller did not get the refusal back: %v", err)
	}
	var exhausted *RescueExhaustedError
	if errors.As(err, &exhausted) {
		t.Fatal("a declined rescue is not an exhausted one; it spent no retry")
	}
	if len(r.seen) != 1 {
		t.Fatalf("the request went on the wire %d time(s), want 1: a declined rescue resends nothing", len(r.seen))
	}
	if len(asked()) != 1 {
		t.Fatalf("the caller was asked %d time(s), want 1", len(asked()))
	}
	if len(ended) != 1 || ended[0].Reason != TurnOverflow {
		t.Fatalf("the turn ended as %+v, want TurnOverflow", ended)
	}
	for _, e := range st.entries {
		if e.Tag == RescueTag {
			t.Fatalf("a declined rescue recorded a rescue failure: %q", e.Content)
		}
	}
}

// Without the hook installed the refusal takes today's path: one rebuild under
// narrowed limits and a resend, no fold, and no rescue record.
func TestRescueAbsentKeepsTodayBehaviour(t *testing.T) {
	st := sixTurns()
	// PromptTokens is the endpoint's own count of the refused prompt: with it
	// learnRefusal measures the estimator's undercount and the rebuild is
	// provably smaller, so the shrink guard lets the shape-hint resend through
	// (as TestTurn_RefusedPromptShrinksAndRetriesOnce proves for the same
	// path). Without it the guard refuses to resend bytes it cannot prove
	// smaller — also today's behaviour, but not the one this scenario is about.
	// The window must sit BELOW the context's own estimate (~39 tokens for six
	// tiny turns) or the rebuild has nothing to cut and the guard fires on the
	// rebuild being equal, not smaller.
	refusal := &llm.InputTooLargeError{ContextTokens: 20, PromptTokens: 200}
	r := &refusalRunner{refuse: []error{refusal, nil, nil}}
	// The shrink path rebuilds under the shape hint, and only a Shaper's Build
	// reads the hint (DefaultContextBuilder ignores it and cannot shrink, which
	// the shrink guard then fails at once — see TestTurn_RefusalWithoutShrink
	// DoesNotResend). Wire the Shaper the way the host overflow tests do.
	// The Shaper's own summarizing call (its fold) goes through the same
	// runner, so the refusal is scripted per MAIN send, not per call.
	sh := &Shaper{Store: st, Runner: &foldRefuser{r}, Policy: ShaperPolicy{PreserveLastMessages: 1}}
	s := &Session{SessionID: "s", ThreadID: "s", Store: st, Runner: r, Build: sh.Build}

	var ended []TurnEnd
	s.OnTurnEnd = func(te TurnEnd) { ended = append(ended, te) }

	if _, err := s.Turn(context.Background()); err != nil {
		t.Fatalf("turn: %v", err)
	}
	if len(r.seen) != 2 {
		t.Fatalf("the round was sent %d time(s), want 2 (the refusal and the shape-hint resend)", len(r.seen))
	}
	// The shape-hint rebuild shrinks the render; it does not fold the older
	// half away behind a marker.
	for _, msgs := range r.seen {
		if hasContent(msgs, "rescue:") {
			t.Fatalf("the absent-hook path folded anyway: %q", contentsOf(msgs))
		}
	}
	for _, e := range st.entries {
		if e.Tag == RescueTag {
			t.Fatalf("the absent-hook path recorded a rescue: %q", e.Content)
		}
	}
	if len(ended) != 1 || ended[0].Reason != TurnReply {
		t.Fatalf("the turn ended as %+v, want TurnReply", ended)
	}
}

// contentsOf renders a request's messages for a failure message.
func contentsOf(msgs []llm.Message) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = fmt.Sprintf("%s: %s", m.Role, clip(m.Content, 120))
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// keep the time import meaningful if the assertions above grow timing checks
var _ = time.Second
