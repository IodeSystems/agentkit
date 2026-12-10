package agent

import (
	"context"
	"fmt"
	"strings"
)

// overflowpolicy.go — a DECLARED policy for length-cut rounds, beside the
// per-round report in overflow.go.
//
// OnOverflow asks the host what to do on every cut round; a host that always
// wants the same answer (always fold, or always nudge the model to answer
// briefly) can instead declare a policy once and let the loop apply it. A
// session with no policy set keeps its current behaviour exactly: the cut is
// reported and OnOverflow decides per round, and with neither set the Turn
// ends on the cut text as today.
//
// The policy is bounded like everything else here: a brief-answer nudge
// retries EXACTLY ONCE per episode of consecutive cuts (a clean round ends the
// episode and re-arms it), and folds are bounded by MaxOverflowRetries like
// any retry. When the policy has nothing left to give, the Turn ends in the
// overflow state — TurnEndReason TurnOverflow, an error, and the cut text is
// NOT delivered as the reply and NOT read down the idle path.

// DefaultOverflowNudge is the note a RetryBrief policy appends when no custom
// Nudge is set: it asks the model to answer again within the room it has.
const DefaultOverflowNudge = "Your last reply was cut off for room. Answer again, " +
	"briefly: the shortest reply that completes the task."

// OverflowPolicy is a declared decision for length-cut rounds. It replaces
// OnOverflow for a Session that has it set (enabled — at least one branch
// declared); the report (Overflow) is still what a fold or nudge acts on.
//
// Fold: compact the older half of the session behind a compaction marker and
// re-run the round. The fold is the same dumb fold the rescue uses — no
// summarizer round-trip — and is bounded by MaxOverflowRetries like any retry.
//
// RetryBrief: append a brief-answer nudge note and re-run — exactly once per
// episode of consecutive cuts. A second consecutive cut exhausts the policy.
//
// Both may be set: Fold is tried first; when there is nothing to fold (the
// context is already minimal) the policy falls through to RetryBrief, and when
// that is exhausted the Turn ends on the overflow state.
type OverflowPolicy struct {
	// Fold declares the fold-context branch.
	Fold bool
	// RetryBrief declares the retry-once-with-a-nudge branch.
	RetryBrief bool
	// Nudge overrides DefaultOverflowNudge, the note appended when a
	// RetryBrief retry is taken.
	Nudge string
}

// enabled reports whether a policy is declared at all. A zero OverflowPolicy
// declares nothing: the session keeps its current behaviour.
func (p *OverflowPolicy) enabled() bool {
	return p != nil && (p.Fold || p.RetryBrief)
}

// nudge is the note a RetryBrief retry appends.
func (p *OverflowPolicy) nudge() string {
	if p.Nudge != "" {
		return p.Nudge
	}
	return DefaultOverflowNudge
}

// decideOverflowPolicy applies the declared policy to one cut round and says
// what the loop should do: the decision to append and (for prose cuts) retry,
// or that the policy is spent and the Turn must end on the overflow state.
//
// The cut's Attempt counts consecutive cuts in this episode (1 for the first),
// which is what bounds the brief-answer nudge to exactly one retry.
func (s *Session) decideOverflowPolicy(ctx context.Context, cut Overflow) (dec OverflowDecision, spent bool, err error) {
	p := s.OverflowPolicy
	if p.Fold {
		folded, e := s.overflowFold(ctx)
		if e != nil {
			return dec, false, e
		}
		if folded {
			// The context is smaller; the re-run gets room the cut did not
			// have. No note: the compaction marker and the compaction sink
			// already record what happened.
			return OverflowDecision{Retry: true}, false, nil
		}
		if !p.RetryBrief {
			// The declared fold found nothing to fold and no other branch is
			// declared: the policy has nothing left to give.
			return dec, true, nil
		}
		// Fall through: a model with no room to fold can still be asked to
		// answer in the room it has.
	}
	if p.RetryBrief && cut.Attempt <= 1 {
		return OverflowDecision{Note: p.nudge(), Retry: true}, false, nil
	}
	return dec, true, nil
}

// overflowFold folds the older half of the session's entries into a
// compaction marker and reports what went, the same fold and sink the rescue
// uses. Returns false when there is nothing to fold — the caller decides what
// a fold it could not make means.
func (s *Session) overflowFold(ctx context.Context) (bool, error) {
	return s.foldOlderHalf(ctx, "overflow policy", overflowMarkerText)
}

// overflowMarkerText is the marker an overflow-policy fold writes. It names
// what happened and lists the dropped entries by kind and id, so a reader of
// the transcript can tell a forced drop from a chosen compaction and see what
// was lost.
func overflowMarkerText(dropped []Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[overflow: a generation was cut for room; %d older entries were folded away to make room]\n", len(dropped))
	for _, e := range dropped {
		fmt.Fprintf(&b, "- %s %s\n", e.Kind, e.ID)
	}
	return b.String()
}
