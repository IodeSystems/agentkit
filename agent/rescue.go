package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/iodesystems/agentkit/llm"
)

// rescue.go — the prompt-too-large rescue: when the endpoint refuses the
// request as too large, fold the OLDER half of the context away and resend,
// bounded, so a session that outgrew its window recovers instead of dying on
// the refusal.
//
// This is opt-in. Session.OnPromptTooLarge unset is today's behaviour exactly:
// the refusal takes the shape-hint path (rebuild under narrowed limits, resend
// once) and a second refusal ends the Turn as overflow. A caller that installs
// OnPromptTooLarge gets the fold-and-resend rescue instead, bounded at
// MaxRescueRetries resends per Turn.
//
// The fold is deliberately dumb — dun's rescue.go shape, ported: drop the
// older half of the session's entries behind a compaction marker that says how
// much was dropped and that the drop was forced by a refusal, not chosen. No
// summarizer round-trip: a round already just failed for want of room, and the
// recovery must not need one. A host that wants a summarized fold answers
// RescueDecision.Fold=false and compacts itself, or relies on the shape-hint
// path.
//
// On exhaustion the Turn ends in a RECORDED, DISTINGUISHABLE state:
// endReason=TurnOverflow, TurnError carrying *RescueExhaustedError (which
// wraps the endpoint's *llm.InputTooLargeError), and the refusal recorded as a
// notification entry tagged RescueTag. It is not read as success and it is not
// retried past the bound.
//
// A refusal is not the same thing as a length cut: this is the prompt arriving
// too large, handled here, while OnOverflow handles a GENERATION the provider
// cut for room (overflow.go). Installing one does not change the other.

// MaxRescueRetries is the bound on retries one Turn makes against a
// prompt-too-large refusal: the initial refusal arrives, the older half of the
// context is folded and resent (that resend is retry 1); a refusal of the
// resend is retry 2, which ends the rescue — the third send is not made.
//
// Counted this way so the bound is "retries at most 2" in the sense the feature
// names, and so a Turn never makes more than one fold: the fold is what makes
// the next send smaller by construction, and a second fold of an already-halved
// context is a different question (how much of the window the NEWER half costs)
// that belongs to the caller, who can answer it by declining the rescue.
const MaxRescueRetries = 2

// rescueResendLimit is how many resends the loop makes after a fold. The bound
// counts the refusals answered: the last one is answered by ending the rescue
// recorded, not by sending again — so the Turn makes at most one resend after
// its fold, and "retries at most 2" (refusal, fold+resend, refusal-of-resend
// ends it) is exactly MaxRescueRetries refusals.
const rescueResendLimit = MaxRescueRetries - 1

// RescueTag marks the notification entry recorded when the rescue exhausts,
// so a host can tell a rescue failure from a plain overflow in the transcript.
const RescueTag = "prompt-too-large-rescue"

// PromptTooLarge is what Session.OnPromptTooLarge reports when the endpoint
// refuses the request as too large and a rescue is possible.
type PromptTooLarge struct {
	// Err is the endpoint's refusal, verbatim.
	Err *llm.InputTooLargeError
	// Attempt counts rescues already spent in this Turn, from 0: the first
	// refusal arrives with Attempt 0. A host uses it to escalate or give up.
	Attempt int
	// SentTokens is the session's estimate of the refused context.
	SentTokens int
}

// RescueDecision is what the caller answers a prompt-too-large refusal with.
type RescueDecision struct {
	// Fold folds the older half of the context and resends. True means: the
	// loop drops the older entries behind a compaction marker and sends the
	// request again, spending one of the Turn's MaxRescueRetries.
	//
	// False surfaces the refusal to the caller unhandled (the Turn fails with
	// the refusal, endReason TurnOverflow), spending no retry. This is also
	// what a nil OnPromptTooLarge does.
	Fold bool
}

// RescueExhaustedError is the error a Turn returns when the rescue spent its
// bound: the endpoint refused the prompt too large, the folds did not bring it
// under the window, and the Turn stopped rather than retrying forever. It
// wraps the endpoint's *llm.InputTooLargeError; errors.As finds either.
type RescueExhaustedError struct {
	// Last is the endpoint's final refusal.
	Last *llm.InputTooLargeError
	// Retries is how many fold-and-resend attempts the Turn spent.
	Retries int
}

func (e *RescueExhaustedError) Error() string {
	return fmt.Sprintf("agent: prompt too large: rescue spent %d retries and the endpoint still refused it: %v", e.Retries, e.Last)
}

func (e *RescueExhaustedError) Unwrap() error { return e.Last }

// rescueFold folds the older half of the session's entries into a compaction
// marker and reports what went. Returns false when there is nothing to fold
// (one entry, or the older half is all markers) — the loop then exhausts
// rather than resend the same bytes.
//
// The marker is placed at the newest subsumed CreatedAt so it sits where the
// folded history was, and its content says plainly that the fold was forced by
// the endpoint's refusal, so a later reader does not mistake it for a chosen
// compaction.
func (s *Session) rescueFold(ctx context.Context) (bool, error) {
	return s.foldOlderHalf(ctx, "rescue", rescueMarkerText)
}

// foldOlderHalf folds the older half of the session's entries into a
// compaction marker and reports what went through the same compaction sink the
// Shaper's folds use. label names the caller in errors ("rescue", "overflow
// policy"); markerText builds the marker's content from the entries actually
// dropped, and must say what forced the fold so a later reader does not
// mistake it for a chosen compaction. Returns false when there is nothing to
// fold (one entry, or the older half is all markers) — the caller decides what
// a fold it could not make means.
func (s *Session) foldOlderHalf(ctx context.Context, label string, markerText func([]Entry) string) (bool, error) {
	entries, err := s.Store.Context(ctx, s.SessionID)
	if err != nil {
		return false, fmt.Errorf("agent: %s: load context: %w", label, err)
	}
	sortEntries(entries)
	olderEnd := len(entries) / 2
	if olderEnd <= 0 {
		return false, nil
	}
	folded := entries[:olderEnd]
	var fresh []Entry
	newest := int64(0)
	for _, e := range folded {
		if e.Kind != KindCompaction {
			fresh = append(fresh, e)
		}
		if e.CreatedAt > newest {
			newest = e.CreatedAt
		}
	}
	if len(fresh) == 0 {
		return false, nil // a marker beside nothing new is already as small as it gets
	}
	// Measured on the store after the fold, the same basis CompactionInfo
	// promises: what the next build sends, against what the refused one sent.
	before := s.rescueCount(ctx)
	marker := Entry{
		ID:        NewID(),
		Kind:      KindCompaction,
		CreatedAt: newest,
		Content:   markerText(fresh),
	}
	if err := s.Store.Compact(ctx, s.SessionID, Compaction{Marker: marker, Subsumes: folded}); err != nil {
		return false, fmt.Errorf("agent: %s: compact: %w", label, err)
	}
	after := s.rescueCount(ctx)
	// Surface the forced fold through the same compaction sink the Shaper's
	// folds use, so a host watching OnCompactionComplete sees it.
	reportCompaction(ctx, CompactionInfo{
		MarkerID:      marker.ID,
		Summary:       marker.Content,
		SubsumedCount: len(fresh),
		TokensBefore:  before,
		TokensAfter:   after,
	})
	return true, nil
}

// rescueCount estimates the tokens the NEXT build would send, measured on the
// store as it is now: the same estimate Session.Turn reports as Usage.Active
// for a round, computed without sending it. Used as CompactionInfo's
// TokensBefore/TokensAfter around the fold, so a host watching
// OnCompactionComplete sees the rescue's effect on the same basis as the
// Shaper's folds.
func (s *Session) rescueCount(ctx context.Context) int {
	msgs, e := DefaultContextBuilder(ctx, s.Store, s.SessionID, s.System)
	if e != nil {
		return 0
	}
	return s.estimateTokens(msgs)
}

// recordRescueExhausted writes the exhaustion into the transcript, so the
// failure is visible to anyone reading the session and not only to the caller
// of Turn, and the state is distinguishable from a plain overflow.
func (s *Session) recordRescueExhausted(ctx context.Context, e *RescueExhaustedError) {
	if s.Store == nil {
		return
	}
	_ = s.Store.Append(ctx, s.SessionID, Entry{
		ID:      NewID(),
		Kind:    KindNotification,
		Tag:     RescueTag,
		Content: fmt.Sprintf("prompt-too-large rescue exhausted after %d retries; the endpoint still refused the context: %v", e.Retries, e.Last),
	})
}

// rescueMarkerText is the marker a rescue fold writes. It names what happened
// and lists the dropped entries by kind and id, so a reader of the transcript
// can tell a forced drop from a chosen compaction and see what was lost.
func rescueMarkerText(dropped []Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[rescue: the endpoint refused the context as too large; %d older entries were dropped to make room]\n", len(dropped))
	for _, e := range dropped {
		fmt.Fprintf(&b, "- %s %s\n", e.Kind, e.ID)
	}
	return b.String()
}
