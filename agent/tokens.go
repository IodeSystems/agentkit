package agent

import (
	"math"

	"github.com/iodesystems/agentkit/llm"
)

// TokenEstimator estimates the token count of a string for budget
// calculations. Real tokenizers plug in behind the same interface.
//
// ## The error must point UP
//
// An estimator is wrong in one of two directions and they are not comparable:
//
//	too HIGH  the Shaper folds earlier than it had to. Costs a summarization
//	          call and some history that could have stayed.
//	too LOW   the Shaper believes it is under budget while the real context
//	          passes the window. The provider refuses the request and the
//	          session dies mid-turn, having done the work and lost it.
//
// So an estimator that is occasionally expensive is correct and one that is
// occasionally optimistic is not, and every default here errs high on purpose.
type TokenEstimator interface {
	Estimate(s string) int
}

// CharsByFour is the v1 default: byte length / 4, rounded up.
//
// KEPT, and no longer the default. It was documented here as "conservative for
// English+code" and for prose it is. For AGENT traffic it is not:
//
//	measured 2026-09-02, a real agent session against a 188k window
//	604,565 rendered characters → 173,648 tokens counted by the provider
//	= 3.48 chars per token, so chars/4 estimated 151,141 — 13% under
//
// That gap sat below the Shaper's restructure threshold, nothing folded, and the
// next request was refused. Agent context is not prose: hex identifiers tokenize
// near one token per two characters, and source, JSON tool payloads, stack
// traces and diffs are all denser than English.
//
// Use it when the traffic really is prose and the extra headroom matters.
type CharsByFour struct{}

func (CharsByFour) Estimate(s string) int {
	if len(s) == 0 {
		return 0
	}
	return (len(s) + 3) / 4
}

// CharsByThree is the default: byte length / 3, rounded up.
//
// Three rather than the measured 3.48 because one workload on one tokenizer is
// not a constant, and the margin is the cheap side of the asymmetry above.
type CharsByThree struct{}

func (CharsByThree) Estimate(s string) int {
	if len(s) == 0 {
		return 0
	}
	return (len(s) + 2) / 3
}

// Default returns the package-level default estimator.
//
// Changed from CharsByFour on 2026-09-02. A host that wants the old behaviour
// sets Estimate: CharsByFour{} explicitly, which is the right way round: the
// default should be the safe one and the optimistic one should be a choice.
func Default() TokenEstimator { return CharsByThree{} }

// Budget returns the active-context budget for a model: the context-window
// size scaled down by the reserve percentage. reserve_pct=25 on a 254 000-
// token model yields 190 500, leaving room for the model's own response and
// any compaction work.
func Budget(contextTokens, reservePct int) int {
	if contextTokens <= 0 {
		return 0
	}
	if reservePct < 0 {
		reservePct = 0
	}
	if reservePct >= 100 {
		reservePct = 99
	}
	return contextTokens * (100 - reservePct) / 100
}

// messageTokens is the estimated cost of one message: its text, each part of a
// multimodal message (partTokens → llm.PartTokens: an image by its dimensions
// under the provider's formula, audio and video by duration, files by pages or
// text — mediatokens.go), its role and name, and each
// native tool call's function name and arguments. A message whose body is in
// Parts or ToolCalls has an empty Content and must not count as free: an
// assistant round that only calls tools was counted as its role alone, so
// every estimate of a tool-heavy window was low, and low is the wrong
// direction (see TokenEstimator).
func messageTokens(est TokenEstimator, m llm.Message) int {
	// Reasoning is "" unless the render replays it (ReplayReasoning), so the
	// estimate is unchanged by default. The opaque record is not counted: its
	// text is the same text, or encrypted bytes the provider does not bill as
	// prompt text at their length.
	t := satAdd(satAdd(est.Estimate(m.Content), est.Estimate(m.Role)), satAdd(est.Estimate(m.Name), est.Estimate(m.Reasoning)))
	for _, p := range m.Parts {
		t = satAdd(t, partTokens(est, p))
	}
	for _, tc := range m.ToolCalls {
		t = satAdd(t, satAdd(est.Estimate(tc.Function.Name), est.Estimate(tc.Function.Arguments)))
	}
	return t
}

// satAdd adds two token counts, saturating at math.MaxInt instead of wrapping:
// two parts of ~2^62 once summed to a negative estimate, i.e. "fits". A
// negative operand counts as 0 (an estimator that returns one is wrong, and
// the safe side of wrong is not subtracting).
func satAdd(a, b int) int {
	a, b = max(a, 0), max(b, 0)
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}
