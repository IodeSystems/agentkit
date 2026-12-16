package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"maps"
	"strings"
	"time"

	"github.com/iodesystems/agentkit/llm"
)

// Session bundles everything needed to run one agent conversation through the
// unified turn loop. The host constructs it per unit of work and calls Turn.
// The turn model is event-driven: async arrivals reach the model at two seams
// only — the return of a tool result, or the end of an assistant turn — so
// Turn claims the pending inbox at the top of every iteration and re-checks
// after an idle response.
type Session struct {
	ThreadID  string // opaque grouping label (stamped on spans + the chat trace id)
	SessionID string
	System    string // baseline system prompt

	Store    Store
	Runner   LLMRunner
	Build    ContextBuilder // nil → DefaultContextBuilder over Store
	Tools    []llm.ToolDef
	Dispatch ToolDispatcher

	// ToolFormat selects the tool-call transport. Empty = the provider's native
	// tool_calls. See ToolFormatHeredoc for when to leave it.
	ToolFormat ToolFormat

	// ChatOpts forwards LLM-call options on every round-trip. Nil OK. Used
	// by protocol-bound roles to force tool_choice=required.
	ChatOpts *llm.ChatOpts

	// OnReasoningCut, if set, is told about a round that ended with reasoning
	// and no text and no tool call (see reasoningcut.go). Called once when the
	// cut is detected (Repaired false, a repair round is about to run) and once
	// more with Repaired true when that round produced text or a tool call. If
	// the repair fails there is no second call: the Turn ends with
	// TurnReasoningCut and *ReasoningCutError.
	OnReasoningCut func(ReasoningCut)
	// NoReasoningCutRepair turns the repair off, for both kinds of empty round
	// (reasoning only, and nothing at all). A round with no text and no tool
	// call then ends the Turn as TurnEmptyReply with *EmptyReplyError, with no
	// repair round; a length cut still goes to the overflow path. See
	// emptyreply.go.
	NoReasoningCutRepair bool
	// MaxProviderFailRetries caps, per Turn in total, how many times a round
	// the provider failed (empty, finish "stop", a native_finish_reason that is
	// not a clean stop; see providerfail.go) is resent unchanged before it goes
	// to the empty-round repairs above. 0 → 10; negative → off (no resend).
	// The same native reason twice in a row stops the resends early: at most
	// 2 resends in a row of one reason.
	MaxProviderFailRetries int
	// MaxMalformedCallRepairs caps, per Turn, the repairs of an empty round
	// whose native_finish_reason is MALFORMED_FUNCTION_CALL (any finish): a
	// MalformedCallTag notice and one more round, opts unchanged. Its own
	// budget, apart from the shared repair above and the resends; when spent
	// the Turn ends TurnEmptyReply. 0 → 3; negative → off (such a round is
	// then a provider failure, as before). See malformedcall.go.
	MaxMalformedCallRepairs int
	// OnProviderFailRetry, if set, is told about each such resend BEFORE its
	// backoff sleep, with the wait it is about to take.
	OnProviderFailRetry func(ProviderFailRetry)
	// sleep waits out a provider-failure backoff. Nil → sleepCtx. Tests set it.
	sleep func(context.Context, time.Duration) error
	// reasoningOffRound makes the next chat round send reasoning off, on a copy
	// of ChatOpts. Set by Turn per round; never persisted.
	reasoningOffRound bool
	// roundFinish and roundNative are the provider's finish_reason and
	// native_finish_reason for the round streamChat last ran, verbatim. Reset
	// at the start of every round; Turn copies them onto TurnResult right after
	// the call, so a failed round still reports what the provider said.
	roundFinish, roundNative string
	// roundOpaque is the provider's reasoning record (llm.StreamChunk.
	// ReasoningOpaque) for the round streamChat last ran; reset per round, and
	// nil for a round cut for repetition.
	roundOpaque json.RawMessage

	// UnrunResult, if set, writes the tool result for a call the Turn never
	// ran because ctx was canceled first. It gets the Turn's CANCELED ctx, so
	// a host can read why the turn stopped from its values (dun tells a user
	// interrupt from a budget cut, and the model must not read a budget cut as
	// the user). Nil, or "", keeps "ERROR: canceled before this call ran". It
	// only words the result: the call is not dispatched either way.
	UnrunResult func(ctx context.Context, tc llm.ToolCall) string

	// PrepareToolResult, if set, sees every dispatched call's result (text
	// only too, and a dispatcher error already turned into its "ERROR: ..."
	// text) AFTER dispatch and BEFORE it is persisted, and returns what is
	// persisted. It is the host's say over media in the history: keep a part,
	// replace it with a text description (a model or endpoint that cannot take
	// that kind), or drop it. Here and not in a dispatcher wrapper because the
	// host's answer depends on the session (its model, its endpoint), not on
	// the tool, and every toolset would otherwise need the same wrapper. A
	// returned error is recorded as an "ERROR: ..." text result, the way a
	// dispatcher error is. Nil = the result unchanged. It does not see a call
	// that was never dispatched (refused arguments, a cancel).
	PrepareToolResult func(ctx context.Context, tc llm.ToolCall, r llm.ToolResult) (llm.ToolResult, error)

	// OnAssistantToken, if set, receives streamed content chunks for
	// SSE / live broadcast.
	OnAssistantToken func(string)

	// OnTurnStart, if set, fires once at the top of Turn, before the first chat
	// round. Paired with OnTurnEnd, which fires on every exit path.
	OnTurnStart func(TurnStart)

	// OnTurnEnd, if set, fires exactly once per Turn with WHY the loop stopped,
	// and with how much of its wall clock the proxy admits was not the model.
	//
	// The reason is the point. Without it a host distinguishes six exits by the
	// text of an error, so "a terminal tool closed the session" and "the store
	// failed" look alike to anything that is not a person reading a log.
	OnTurnEnd func(TurnEnd)

	// OnCompactionStart, if set, fires when the Shaper decides to fold, BEFORE
	// the summarizer is called. Paired with OnCompactionComplete.
	//
	// Compaction is the one thing that happens to a turn without anyone asking,
	// and it costs an LLM round-trip. With only a completion hook a host cannot
	// say "this is compacting" while it happens — the turn stalls and the reason
	// arrives after the wait is over.
	OnCompactionStart func(CompactionStart)

	// OnCompactionComplete, if set, fires when the fold is recorded — the same
	// info Turn returns in TurnResult.Compactions, plus how long it took.
	//
	// The summary is the whole record of what was folded: an append-only host
	// stores THIS, not a flag on the entries it replaced. See CompactionInfo.
	OnCompactionComplete func(CompactionInfo)

	// OnUsage, if set, fires after each chat round with the running token tally
	// (cumulative Total + current Active window). Mirrors TurnResult.Usage.
	OnUsage func(TokenUsage)

	// OnToolCalls, if set, is called with the tool calls returned by the
	// model, before they are persisted or dispatched. The callback may add,
	// remove, or modify the slice. A returned nil or empty slice is treated
	// as "no tool calls" (the turn ends or checks for pending events).
	//
	// This is the seam for injecting host-initiated tool calls that appear
	// as if the model made them — e.g. a /ship command that forces the
	// assistant to call the ship tool, so the exchange is persisted as
	// assistant(tool_calls) → tool(result), not as a disembodied Aside.
	OnToolCalls func([]llm.ToolCall) []llm.ToolCall

	// OnOverflow, if set, fires when the provider ended a round with
	// finish_reason="length" — it ran out of room mid-response. The host decides
	// what to say and whether to retry; see overflow.go for why the policy
	// cannot live here.
	//
	// Nil means the previous behaviour: a cut tool call is still answered with
	// an error result (the model can retry smaller), and a cut REPLY still ends
	// the turn half-finished. The second of those is the one worth setting this
	// for.
	OnOverflow func(context.Context, Overflow) OverflowDecision

	// OverflowPolicy, when set (at least one branch declared), is a DECLARED
	// policy for length-cut rounds and takes the place of OnOverflow: Fold
	// compacts the older half of the session and re-runs the round; RetryBrief
	// appends a brief-answer nudge and re-runs exactly once per episode of
	// consecutive cuts. A cut round the policy cannot recover ends the Turn on
	// the overflow state — the cut text is not delivered as the reply and does
	// not fall through to the idle path. Nil (the default) is today's behaviour
	// exactly: OnOverflow decides per round, and with neither set the Turn ends
	// on the cut text as it always has. See overflowpolicy.go.
	OverflowPolicy *OverflowPolicy

	// OnPromptTooLarge, if set, installs the prompt-too-large rescue: when the
	// endpoint refuses the request as too large, the loop asks here instead of
	// only rebuilding under narrowed limits, and a Fold answer drops the older
	// half of the context behind a compaction marker and resends — bounded at
	// MaxRescueRetries per Turn. On exhaustion the Turn ends in a recorded,
	// distinguishable overflow state: TurnEndReason TurnOverflow, an error
	// wrapping *RescueExhaustedError, and a notification tagged RescueTag.
	//
	// Nil is today's behaviour exactly: the shape-hint rebuild-and-resend once,
	// then a second refusal ends the Turn as overflow with the refusal's error.
	// See rescue.go.
	OnPromptTooLarge func(ctx context.Context, r PromptTooLarge) RescueDecision

	// OnIdle, if set, is asked when the model ends a round with no tool calls
	// and nothing is pending: the point where the Turn would end. A non-empty
	// note is appended as a notification and the Turn runs another round, so
	// the host can make the model check its work before it stops. rounds is
	// how many rounds this Turn has run; asks counts earlier non-empty answers
	// in this Turn, so the host bounds itself (return "" to let the Turn end).
	OnIdle func(ctx context.Context, rounds, asks int) string

	// MaxOverflowRetries bounds consecutive length-cut rounds in one Turn before
	// the Turn fails with the evidence. 0 → 2. Negative → unbounded, which is
	// only sane if OnOverflow sheds context on every pass.
	MaxOverflowRetries int

	// Estimate counts tokens for the Active-window figure. Nil → Default()
	// (chars/4). Set to the same estimator the Shaper uses for consistency.
	Estimate TokenEstimator

	// OutputBudget, when set, bounds each round's output max_tokens per endpoint
	// (outputbudget.go): window minus the round's estimated prompt minus that
	// endpoint's output reserve. The Session consults it every round in
	// streamChat, keyed by model; a nil budget, or an endpoint the table does not
	// declare, adds no max_tokens and the request is unchanged.
	OutputBudget *OutputBudget
	// ModelKey names the endpoint the current round is about to be served by, so
	// the OutputBudget table is keyed by the model that serves it rather than one
	// shared constant. It is called once per round in streamChat. Nil → the empty
	// key, so a single-endpoint Session that declares its window under "" is
	// bounded without a resolver; set it when a Session routes several models so
	// each round resolves its own endpoint's window.
	ModelKey func() string

	// shapeHint is what refused prompts have taught this Session about the
	// endpoint's window and the estimator's undercount. It persists across
	// Turns, so the next build already fits; see Turn's refusal handling.
	shapeHint ShapeHint

	// usageTotal accumulates cumulative billed tokens across this Session's
	// Turn calls (persisted state, not set by the host).
	usageTotal int
	// usageCached/Processed/Generated split usageTotal into the three channels
	// that price differently, and usageTurns counts the round-trips they came
	// from. Accumulated alongside usageTotal so a host can report cost honestly
	// instead of by a sum the cached prefix dominates.
	usageCached    int
	usageProcessed int
	usageGenerated int
	usageTurns     int
	// usageReasoning sums the reasoning tokens that are KNOWN, and the two
	// counters say how each round came to be known. A round in neither was not
	// reported at all — unknown, not zero.
	usageReasoning          int
	usageReasoningReported  int
	usageReasoningEstimated int

	// slots holds transclusion slots captured from tool results during the
	// current Turn (see transclude.go). Reset at the top of each Turn; results
	// merge last-writer-wins and {OUTPUT} tracks the most-recent one. The
	// engine expands an assistant reply's {name}/{OUTPUT} placeholders against
	// this before returning it as TurnResult.Reply — the model writes the short
	// placeholder, the host displays the spliced-in bytes.
	slots map[string]string

	// MaxTurns caps the loop (default 100 — generous, since a role may chain
	// read tool calls before its terminal output; better to pay extra
	// round-trips than wedge the pipeline). Tests set this small.
	MaxTurns int

	// ForcedTerminalTool, when non-empty, names the single tool the caller
	// pinned via ChatOpts.ToolChoice as the session's only legitimate exit.
	// If MaxTurns elapses without the model ever invoking it, Turn returns a
	// diagnostic naming the tool — distinguishing "ran out of budget" from
	// "provider silently ignored tool_choice and never called the right
	// tool". Empty for roles where every tool is acceptable.
	ForcedTerminalTool string

	// MaxRepetitionRetries caps how many CONSECUTIVE rounds may be cut for
	// degenerate repetition (llm.RepetitionGuard) before Turn gives up. 0 → 2;
	// negative → unlimited (MaxTurns still bounds the loop).
	//
	// Each cut round costs a re-prompt, and a model that has collapsed twice
	// running usually collapses on the third: past that the retries reproduce
	// the very cost the cut exists to avoid, just in installments.
	MaxRepetitionRetries int

	// MaxRepeatedExchanges bounds the TURN-level loop: consecutive rounds whose
	// tool calls AND their results are byte-identical. At this many, the model
	// is told; at twice this many, Turn stops. 0 → 5; negative → off.
	//
	// The result is part of the comparison on purpose — see the check in Turn.
	// A poll whose answer keeps changing is progress and must never trip this.
	MaxRepeatedExchanges int

	// Preparer, if set, revalidates + clears stale pending notifications
	// before each iteration's context is built (the prepareNotifications-
	// BeforeSend seam). Nil = no preparation.
	Preparer NotificationPreparer

	// SpanPrefix names the span namespace (default "agent"): spans are
	// "<prefix>.Turn" and "<prefix>.streamChat". A host sets this to keep
	// its existing observability labels stable.
	SpanPrefix string

	// OmitSlotInstructions suppresses the automatic append of SlotSystemNote to
	// the system prompt (see transclude.go). By default, when Tools are attached
	// agent teaches the model the {OUTPUT}/{name} transclusion convention; set
	// this when the host writes those instructions itself or wants them gone.
	OmitSlotInstructions bool

	// MaxToolResultChars, if > 0, caps how much of each tool result the MODEL
	// sees: a longer result is truncated (head+tail, with a marker) in the
	// context sent this round. Storage keeps the COMPLETE result, and the
	// truncation is view-only — a reply can still surface the full bytes to the
	// user with {OUTPUT}/{name} (see transclude.go). The marker tells the model
	// the escape hatch exists. 0 = no truncation (default; no behavior change).
	MaxToolResultChars int

	// RenderCapChars, if > 0, caps what the MODEL sees of assistant text and
	// tool-call arguments OUTSIDE the newest round (everything before the last
	// user message): a longer text is cut to the ends RenderCapKeep names, with
	// a marker — or RenderCapStub's text — in place of the cut. The newest round
	// renders whole. Storage keeps every entry COMPLETE; the cap is view-only,
	// so a fold's input and a later round's read of the session are unchanged.
	// 0 = no cap (default; no behavior change).
	//
	// This is the Session-side mirror of ShaperPolicy.RenderCapChars for hosts
	// whose Build is not a Shaper's; with a Shaper Build, set it on the policy
	// instead and leave these alone.
	RenderCapChars int
	// RenderCapKeep says which ends of a capped text to keep: LODHead, LODTail
	// or LODEnds. Unset = both ends, the shape arguments and prose want.
	RenderCapKeep LODKeep
	// RenderCapStub, if set, replaces the text of a capped message; it sees the
	// message as it was before the cap, so it can name where the full text is
	// kept. Return "" to fall back to the "[capped …]" marker. Tool-call
	// arguments are always capped with the marker. nil = the marker.
	RenderCapStub func(m llm.Message) string

	// EncodeToolResult, if set, re-encodes a raw tool-result string BEFORE it is
	// stored + rendered into the model's context — e.g. JSON → YAML/TOON/CSV for a
	// terser, more token-efficient representation. nil = passthrough (the raw
	// result is stored unchanged). The transform must be information-preserving:
	// the model only READS the result, so a non-JSON representation is safe.
	EncodeToolResult func(raw string) string

	// Now is overridable in tests.
	Now func() int64

	// Tracer optionally captures spans. Nil = no tracing.
	Tracer Tracer

	// The newest compaction marker's ID, for the prompt-cache key. Read from
	// the store once per Session, then kept current by the compaction sink, so
	// the key costs no store read per round. A fold the host runs outside this
	// Session's Turn is not seen: the key goes stale until the host builds a new
	// Session, which costs a cache miss, never a wrong answer.
	cacheMarker      string
	cacheMarkerKnown bool
}

func (s *Session) spanName(n string) string {
	p := s.SpanPrefix
	if p == "" {
		p = "agent"
	}
	return p + "." + n
}

// Inject appends an entry to this session's log so the NEXT Turn renders it —
// notification / message injection. ID and CreatedAt are filled if zero.
// Injection into a different session's inbox is a host concern (broadcast /
// delivery); this is the self-inbox primitive.
func (s *Session) Inject(ctx context.Context, e Entry) error {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.CreatedAt == 0 {
		if s.Now != nil {
			e.CreatedAt = s.Now()
		} else {
			e.CreatedAt = time.Now().UnixNano()
		}
	}
	return s.Store.Append(ctx, s.SessionID, e)
}

// errCanceledBeforeRun is the tool result written for a call the Turn never
// dispatched because ctx was done.
const errCanceledBeforeRun = "ERROR: canceled before this call ran"

// Turn runs the unified loop and returns a TurnResult: the model's final reply,
// any compactions the Shaper performed to stay in budget, and the running token
// tally (cumulative Total + current Active window).
//
// Queued-message BATCHING is inherent here: ClaimPending marks ALL pending
// inbox arrivals shown at the top of an iteration, and build() renders every
// non-subsumed entry — so N messages that queued between activations are seen
// in ONE turn, not one turn each.
func (s *Session) Turn(ctx context.Context) (result TurnResult, err error) {
	sp, ctx := startSpan(s.Tracer, ctx, s.spanName("Turn"))
	sp.Set("thread_id", s.ThreadID).Set("session_id", s.SessionID)

	// endReason is set at the exits that KNOW why they are leaving. The deferred
	// reporter classifies the rest, so a return added later still reports
	// something honest rather than silently going unreported.
	var endReason TurnEndReason
	var rounds int
	// serverOverheadMS accumulates what the PROXY said it spent not running the
	// model — queueing and cold loads. Reported separately from Duration rather
	// than subtracted from it: a host that wants wall clock must still be able
	// to get it, and the two answer different questions.
	var serverOverheadMS int64
	var sawServerTiming bool
	startedAt := time.Now()
	if s.OnTurnStart != nil {
		s.OnTurnStart(TurnStart{
			SessionID: s.SessionID,
			ThreadID:  s.ThreadID,
			At:        startedAt,
		})
	}
	defer func() {
		if err != nil {
			sp.EndError(err)
		} else {
			sp.End()
		}
		if s.OnTurnEnd == nil {
			return
		}
		reason := endReason
		if reason == "" {
			switch {
			case err == nil:
				reason = TurnReply
			case ctx.Err() != nil:
				// Classify by the context rather than by the error's text: a
				// cancellation surfaces wrapped in whatever the failing call
				// said, and only ctx knows it was a cancellation.
				reason = TurnCanceled
			default:
				reason = TurnError
			}
		}
		s.OnTurnEnd(TurnEnd{
			SessionID:        s.SessionID,
			ThreadID:         s.ThreadID,
			Reason:           reason,
			Err:              err,
			Rounds:           rounds,
			Usage:            result.Usage,
			Duration:         time.Since(startedAt),
			ServerOverheadMS: serverOverheadMS,
			ServerTimingSeen: sawServerTiming,
		})
	}()

	// Install the compaction sink so a Shaper's mid-Turn compaction surfaces
	// into result.Compactions + OnCompactionComplete, without changing
	// ContextBuilder.
	if s.OnCompactionStart != nil {
		ctx = withCompactionStartSink(ctx, s.OnCompactionStart)
	}
	ctx = withCompactionSink(ctx, func(ci CompactionInfo) {
		result.Compactions = append(result.Compactions, ci)
		s.cacheMarker, s.cacheMarkerKnown = ci.MarkerID, true
		if s.OnCompactionComplete != nil {
			s.OnCompactionComplete(ci)
		}
	})

	maxTurns := s.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 100
	}
	maxOverTrips := s.MaxOverflowRetries
	if maxOverTrips == 0 {
		maxOverTrips = 2
	}
	overTrips := 0
	// repairPending: the round about to run is the reasoning-cut repair.
	// repairedOnce: the one repair of this Turn was spent.
	var repairPending, repairedOnce bool
	var repairKind repairKindT // which kind the pending repair is; see emptyreply.go
	maxRepTrips := s.MaxRepetitionRetries
	if maxRepTrips == 0 {
		maxRepTrips = 2
	}
	maxRepeatRounds := s.MaxRepeatedExchanges
	if maxRepeatRounds == 0 {
		maxRepeatRounds = 5
	}
	maxProvFails := s.MaxProviderFailRetries
	if maxProvFails == 0 {
		maxProvFails = defaultProviderFailRetries
	}
	provFails := 0 // resends spent this Turn; see providerfail.go
	// provStreak resends in a row of provNative, the same native reason
	// (case-insensitive). Any round that is not a provider failure clears it.
	provStreak, provNative := 0, ""
	maxMalformed := s.MaxMalformedCallRepairs
	if maxMalformed == 0 {
		maxMalformed = defaultMalformedCallRepairs
	}
	malformedRepairs := 0 // see malformedcall.go
	sleep := s.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	now := s.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixNano() }
	}
	build := s.Build
	if build == nil {
		build = func(ctx context.Context, sessionID, system string) ([]llm.Message, error) {
			return DefaultContextBuilder(ctx, s.Store, sessionID, system)
		}
	}

	// Effective system prompt: when tools are attached, teach the model the
	// transclusion convention (SlotSystemNote) so {OUTPUT}/{name} work out of the
	// box — no placeholders make sense with no tools, so only append then. Opt
	// out with OmitSlotInstructions when the host manages the prompt itself.
	// Computed once; constant across the loop's iterations.
	system := s.System
	if s.ToolFormat == ToolFormatHeredoc && len(s.Tools) > 0 {
		// The grammar enforces the SHAPE; this conveys the intent it cannot —
		// that a body is literal and must never be escaped — plus the tool list,
		// which no longer travels in a `tools` array.
		system += "\n\n" + llm.HeredocSystemPrompt(s.Tools)
	}
	if len(s.Tools) > 0 && !s.OmitSlotInstructions {
		if system == "" {
			system = SlotSystemNote
		} else {
			system += "\n\n" + SlotSystemNote
		}
	}

	// Fresh transclusion registry per Turn: a reply only references tool output
	// produced within the same Turn's loop.
	s.slots = map[string]string{}

	// A refused prompt (the endpoint says it does not fit) is rebuilt smaller
	// and sent once more per Turn. refused/refusedAt hold that refusal until a
	// round gets through, so a rebuild that did not shrink fails at once
	// instead of resending the same bytes.
	if s.shapeHint != (ShapeHint{}) {
		ctx = WithShapeHint(ctx, s.shapeHint)
	}
	var refused *llm.InputTooLargeError
	var refusedAt int
	retriedRefusal := false
	// rescues counts fold-and-resend attempts against prompt-too-large
	// refusals in this Turn (see rescue.go). Zero when no rescue hook is
	// installed; the shape-hint path above never touches it.
	var rescues int

	var sawForcedToolCall bool
	// repTrips counts CONSECUTIVE rounds cut for degenerate repetition;
	// repeatRounds counts how many times the CURRENT exchange appears in the
	// recent window. See the check in Turn for why a window and not a streak.
	var repTrips, repeatRounds int
	var recentExchanges []uint64
	notifiedLoop := map[uint64]bool{}
	idleAsks := 0
	for i := 0; i < maxTurns; i++ {
		rounds = i + 1
		// Claim any pending inbox arrivals (marks them shown). They're
		// already persisted, so the model sees them via build() next call;
		// this is just "mark shown".
		if _, e := s.Store.ClaimPending(ctx, s.SessionID, now()); e != nil {
			return result, fmt.Errorf("agent: claim pending: %w", e)
		}

		// prepareNotificationsBeforeSend: revalidate + clear stale notices so
		// the model never re-validates a resolved condition.
		if s.Preparer != nil {
			if e := s.Preparer.PrepareNotifications(ctx, s.SessionID); e != nil {
				return result, fmt.Errorf("agent: prepare notifications: %w", e)
			}
		}

		messages, e := build(ctx, s.SessionID, system)
		if e != nil {
			return result, fmt.Errorf("agent: build context: %w", e)
		}
		// Cap the model's view of large tool results (storage keeps the
		// complete bytes; {OUTPUT}/{name} still surface them to the user).
		if s.MaxToolResultChars > 0 {
			truncateToolMessages(messages, s.MaxToolResultChars)
		}
		// Cap the model's view of oversized assistant text and tool-call
		// arguments outside the newest round (storage keeps them whole).
		if s.RenderCapChars > 0 {
			capRoundMessages(messages, s.RenderCapChars, s.RenderCapKeep, s.RenderCapStub)
		}
		// Active window = the tokens actually sent this round (post compaction +
		// LOD + tool-result truncation). The last build of the Turn wins.
		result.Usage.Active = s.estimateTokens(messages)
		if refused != nil && result.Usage.Active >= refusedAt {
			endReason = TurnOverflow
			return result, fmt.Errorf("agent: chat: the context did not shrink after the endpoint refused it (~%d estimated tokens): %w",
				result.Usage.Active, refused)
		}

		s.reasoningOffRound = repairPending && repairKind == repairReasoning
		resp, reasoning, toolCalls, usage, rep, cut, finish, e := s.streamChat(ctx, messages)
		result.FinishReason, result.NativeFinishReason = s.roundFinish, s.roundNative
		if e != nil {
			var tooLarge *llm.InputTooLargeError
			if errors.As(e, &tooLarge) {
				if s.OnPromptTooLarge != nil {
					// The opt-in rescue (rescue.go) owns the refusal: ask the
					// caller, and on Fold drop the older half of the context
					// and resend, bounded at MaxRescueRetries resends against
					// this refusal. The first refusal (rescues 0) folds and
					// resends — that resend is retry 1 — and a refusal of it
					// is retry 2, which ends the rescue: the third send is
					// not made. The shape-hint rebuild path below is the
					// absent-hook behaviour and is untouched.
					if rescues >= rescueResendLimit {
						// The refusal was already reported to the caller once
						// (the hook ran at the previous refusal); asking again
						// to be refused the same way would spend nothing. End
						// the rescue recorded, at the bound — "retries at most
						// 2" counts refusals answered, and this is the last
						// one. No third send.
						endReason = TurnOverflow
						exhausted := &RescueExhaustedError{Last: tooLarge, Retries: MaxRescueRetries}
						s.recordRescueExhausted(ctx, exhausted)
						return result, fmt.Errorf("agent: chat: %w", exhausted)
					}
					dec := s.OnPromptTooLarge(ctx, PromptTooLarge{
						Err:        tooLarge,
						Attempt:    rescues,
						SentTokens: result.Usage.Active,
					})
					if !dec.Fold {
						// The caller refused the rescue: surface the refusal
						// unhandled, spending no retry.
						endReason = TurnOverflow
						return result, fmt.Errorf("agent: chat: %w", e)
					}
					folded, err := s.rescueFold(ctx)
					if err != nil {
						endReason = TurnOverflow
						return result, fmt.Errorf("agent: chat: rescue: %w", err)
					}
					if !folded {
						// Nothing older left to drop: resending would send the
						// same bytes, so stop at the recorded state.
						endReason = TurnOverflow
						exhausted := &RescueExhaustedError{Last: tooLarge, Retries: rescues}
						s.recordRescueExhausted(ctx, exhausted)
						return result, fmt.Errorf("agent: chat: %w", exhausted)
					}
					// The fold changed the context, so the next build is
					// smaller by construction; re-run the loop without spending
					// a round on the refused send, and count the resend it is
					// about to make as a retry against this refusal.
					rescues++
					i--
					continue
				}
				if !retriedRefusal {
					// The Shaper's estimate said this fit and the endpoint says
					// it does not. Learn by how much, rebuild under the
					// narrowed limits (LOD, then a fold), and send once more.
					retriedRefusal = true
					s.learnRefusal(tooLarge, result.Usage.Active)
					ctx = WithShapeHint(ctx, s.shapeHint)
					refused, refusedAt = tooLarge, result.Usage.Active
					// The refused send was not a model round: do not let it
					// spend MaxTurns, or a refusal on the last round surfaces
					// as "max turns exceeded" and loses the typed error. Bounded
					// by retriedRefusal, so this cannot loop.
					i--
					continue
				}
				endReason = TurnOverflow
			}
			return result, fmt.Errorf("agent: chat: %w", e)
		}
		refused = nil

		if rep != nil {
			// The transport cut a looping generation. Keep ONE copy of the
			// repeated block and drop the rest before this reply is persisted:
			// the whole point is that the loop must not enter the context it
			// will be re-prompted from, or the next round is primed to continue
			// it. The single copy stays because the text before the loop is
			// usually the answer the model was part-way through giving.
			// A language drift (llm.KindScript) can start at the first byte, so
			// Trailing may be the whole reply: then nothing is persisted.
			if rep.Trailing > 0 && rep.Trailing <= len(resp) {
				resp = resp[:len(resp)-rep.Trailing]
			}
		}
		if usage != nil {
			s.addRoundUsage(usage)
			// Summed across the turn's rounds, because a Turn's cost is the sum
			// of its round-trips and a host budgets the turn, not the round.
			serverOverheadMS += usage.Server.OverheadMS()
			if usage.Server.Reported {
				sawServerTiming = true
			}
		}
		eu := s.entryUsage(usage, reasoning)
		if eu != nil {
			switch eu.ReasoningSource {
			case ReasoningReported:
				s.usageReasoning += eu.Reasoning
				s.usageReasoningReported++
			case ReasoningEstimated:
				s.usageReasoning += eu.Reasoning
				s.usageReasoningEstimated++
			}
		}
		result.Usage.Reasoning = s.usageReasoning
		result.Usage.ReasoningReported = s.usageReasoningReported
		result.Usage.ReasoningEstimated = s.usageReasoningEstimated
		result.Usage.Total = s.usageTotal
		result.Usage.Cached = s.usageCached
		result.Usage.Processed = s.usageProcessed
		result.Usage.Generated = s.usageGenerated
		result.Usage.Turns = s.usageTurns
		if s.OnUsage != nil {
			s.OnUsage(result.Usage)
		}

		// A provider failure dressed as a stop: discard the round and resend
		// the same request. BEFORE anything is persisted (whitespace text
		// included) and before the repair state is touched, so the resend is
		// byte-identical and a pending repair stays pending. Not a model round:
		// i-- keeps it off MaxTurns, bounded by maxProvFails and by the streak:
		// the same native reason after 2 resends in a row is not transient, so
		// the round goes to the repairs. A malformed call is the model's error,
		// not the provider's, and goes to its own repair (malformedcall.go).
		provFailed := rep == nil && cut == nil && strings.TrimSpace(resp) == "" && len(toolCalls) == 0 &&
			providerFailed(s.roundFinish, s.roundNative) && !(maxMalformed > 0 && malformedCall(s.roundNative))
		if !provFailed {
			provStreak, provNative = 0, ""
		} else if strings.EqualFold(s.roundNative, provNative) {
			provStreak++
		} else {
			provStreak, provNative = 1, s.roundNative
		}
		if provFailed && maxProvFails > 0 && provFails < maxProvFails && provStreak <= maxProvFailStreak {
			provFails++
			wait := providerFailDelay(provFails)
			if s.OnProviderFailRetry != nil {
				s.OnProviderFailRetry(ProviderFailRetry{
					Attempt: provFails, Max: maxProvFails,
					FinishReason: s.roundFinish, NativeFinishReason: s.roundNative,
					Wait: wait,
				})
			}
			if e := sleep(ctx, wait); e != nil {
				// OnTurnEnd classifies this TurnCanceled from ctx.
				return result, fmt.Errorf("agent: provider-failure backoff: %w", e)
			}
			i--
			continue
		}

		if resp != "" {
			// Persist the reply RAW (placeholders intact) so model replay stays
			// token-lean; expand only for display in TurnResult.Reply. A reply
			// with no known {name}/{OUTPUT} placeholder is unchanged.
			if e := s.Store.Append(ctx, s.SessionID, Entry{
				ID:      NewID(),
				Kind:    KindAssistant,
				Content: resp,
				// Replayed only under ShaperPolicy.ReplayReasoning: see
				// Entry.Reasoning. A round cut for repetition stores none: the
				// loop may be in the reasoning, and a replay would prime it.
				Reasoning:       roundReasoningOf(reasoning, rep),
				ReasoningOpaque: s.roundOpaque,
				// What this round-trip cost, recorded WITH the reply it produced.
				// The session log is the durable record, so a replay can answer
				// "how long, and how much" per turn without a trace sidecar.
				Usage: eu,
				// now(), NOT time.Now(): this was the one Append in the loop
				// that ignored the session clock, and history is ordered by
				// CreatedAt.
				//
				// A host that supplies Now — a counter, a fake clock, a test —
				// got wall-clock nanoseconds here and small integers everywhere
				// else, so every assistant reply sorted AFTER the entire rest of
				// the conversation. The model was then shown tool calls with no
				// reasoning in front of them, and the replies bunched at the end
				// in a block. Two of them in a row is a hard error from
				// llama.cpp ("Cannot have 2 or more assistant messages at the
				// end of the list"), which is how this surfaced, but the
				// reordering corrupted every turn before it ever reached that.
				CreatedAt: now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist llm reply: %w", e)
			}
			result.Reply = expandSlots(resp, s.slots)
		}

		if rep != nil {
			repTrips++
			// Tell the model what happened, as context rather than as a tool
			// result: the cut may have landed in prose, where there is no call
			// to answer. A notification is tail-kept and budget-neutral, so the
			// notice survives to the next round without competing with history.
			if e := s.Store.Append(ctx, s.SessionID, Entry{
				ID:        NewID(),
				Kind:      KindNotification,
				Tag:       repetitionTag(rep),
				Content:   repetitionNotice(rep),
				CreatedAt: now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist repetition notice: %w", e)
			}
			if maxRepTrips > 0 && repTrips > maxRepTrips {
				// Re-prompting is only worth it while the model can still
				// recover. Past that it is the same 30 minutes, paid in
				// installments — so fail with the evidence instead.
				endReason = TurnRepetition
				if rep.Kind == llm.KindScript {
					return result, fmt.Errorf(
						"agent: model left the allowed languages %d rounds in a row (last: %s); giving up "+
							"rather than re-prompting it again", repTrips, rep)
				}
				return result, fmt.Errorf(
					"agent: model looped %d times in a row (last: %s); giving up rather than "+
						"re-prompting a generation that keeps collapsing", repTrips, rep)
			}
			continue
		}
		// A clean round clears the streak: the cap counts CONSECUTIVE collapses,
		// so a model that loops, recovers, and loops again much later is not
		// killed for the sum.
		repTrips = 0

		// Empty-round repair: ONE repair per Turn, shared by the two kinds of
		// empty round (no text, no tool call). BEFORE the overflow handling
		// below: a length cut with empty content and reasoning is a reasoning
		// cut, not a cut reply, and OnOverflow's prose retry would resend the
		// same round. A length cut inside a tool call is not empty
		// (cut.InToolCall) and stays there.
		empty := strings.TrimSpace(resp) == "" && len(toolCalls) == 0 && (cut == nil || !cut.InToolCall())
		wasRepair, wasKind := repairPending, repairKind
		repairPending = false
		reasoned := strings.TrimSpace(reasoning) != ""
		switch {
		case !empty:
			if wasRepair && wasKind == repairReasoning && s.OnReasoningCut != nil {
				s.OnReasoningCut(ReasoningCut{Tokens: eu.reasoningTokens(), Finish: finish, Repaired: true})
			}
		case maxMalformed > 0 && malformedCall(s.roundNative):
			// The model wrote a tool call the provider could not parse. Ahead of
			// the shared repair, whatever finish carried it: the notice names
			// the cause. A pending shared repair that came back malformed is
			// consumed (repairedOnce stays spent).
			if malformedRepairs >= maxMalformed {
				endReason = TurnEmptyReply
				return result, &EmptyReplyError{FinishReason: s.roundFinish, NativeFinishReason: s.roundNative}
			}
			malformedRepairs++
			if e := s.Store.Append(ctx, s.SessionID, Entry{
				ID:        NewID(),
				Kind:      KindNotification,
				Tag:       MalformedCallTag,
				Content:   malformedCallNotice(s.roundNative),
				CreatedAt: now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist malformed-call notice: %w", e)
			}
			continue
		case wasRepair:
			// The repair round was empty too.
			if wasKind == repairReasoning {
				endReason = TurnReasoningCut
				return result, &ReasoningCutError{Tokens: eu.reasoningTokens(), Finish: finish}
			}
			endReason = TurnEmptyReply
			return result, &EmptyReplyError{FinishReason: s.roundFinish, NativeFinishReason: s.roundNative}
		case reasoned && !s.NoReasoningCutRepair:
			rc := ReasoningCut{Tokens: eu.reasoningTokens(), Finish: finish}
			if s.OnReasoningCut != nil {
				s.OnReasoningCut(rc)
			}
			if repairedOnce {
				endReason = TurnReasoningCut
				return result, &ReasoningCutError{Tokens: rc.Tokens, Finish: rc.Finish}
			}
			repairedOnce, repairPending, repairKind = true, true, repairReasoning
			if e := s.Store.Append(ctx, s.SessionID, Entry{
				ID:        NewID(),
				Kind:      KindNotification,
				Tag:       ReasoningCutTag,
				Content:   reasoningCutNotice(reasoning),
				CreatedAt: now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist reasoning-cut notice: %w", e)
			}
			continue
		case cut != nil:
			// Empty because the provider ran out of room (finish length), with
			// no reasoning to blame. Not an empty reply: the overflow path
			// below owns it (OnOverflow, MaxOverflowRetries, TurnOverflow), and
			// a repair note would ask a model with no room to answer in the
			// room it just ran out of.
		default:
			// No text, no tool call, no reasoning, and not a length cut: the
			// model said nothing (seen: Gemini through OpenRouter, native
			// finish MALFORMED_RESPONSE once its provider-failure resends are
			// spent; MALFORMED_FUNCTION_CALL only with MaxMalformedCallRepairs
			// off). Never a TurnReply with Reply "".
			if s.NoReasoningCutRepair || repairedOnce {
				endReason = TurnEmptyReply
				return result, &EmptyReplyError{FinishReason: s.roundFinish, NativeFinishReason: s.roundNative}
			}
			repairedOnce, repairPending, repairKind = true, true, repairEmpty
			if e := s.Store.Append(ctx, s.SessionID, Entry{
				ID:        NewID(),
				Kind:      KindNotification,
				Tag:       EmptyReplyTag,
				Content:   emptyReplyNotice(s.roundFinish),
				CreatedAt: now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist empty-reply notice: %w", e)
			}
			continue
		}

		// Host hook: transform the tool calls before they are persisted or
		// dispatched. After the repetition cut, which discards the round: a hook
		// that injects or records must not act on calls that never run. A returned nil or empty slice is treated as "no tool
		// calls" (the turn ends or checks for pending events).
		if s.OnToolCalls != nil {
			toolCalls = s.OnToolCalls(toolCalls)
		}

		if cut != nil {
			// The provider ended this round for room. A declared policy decides
			// first; otherwise ask the host what to do. Append whatever the
			// decision says the model should read, and only then decide whether
			// the round is worth re-running. See overflow.go, overflowpolicy.go.
			overTrips++
			cut.Attempt = overTrips
			var dec OverflowDecision
			spent := false
			switch {
			case s.OverflowPolicy.enabled():
				var e error
				dec, spent, e = s.decideOverflowPolicy(ctx, *cut)
				if e != nil {
					return result, e
				}
				if spent && !cut.InToolCall() {
					// The policy has nothing left to give. The cut text is not
					// the answer and the round must not fall through to the
					// idle path: end the Turn on the overflow state. A cut
					// TOOL CALL keeps its own recovery (the placeholder and
					// error result below), so spent is ignored there.
					result.Reply = ""
					endReason = TurnOverflow
					return result, fmt.Errorf(
						"agent: the overflow policy is spent after %d consecutive length-cut rounds (last: %s)",
						overTrips, cut)
				}
			case s.OnOverflow != nil:
				dec = s.OnOverflow(ctx, *cut)
			}
			if dec.Note != "" {
				if e := s.Store.Append(ctx, s.SessionID, Entry{
					ID:        NewID(),
					Kind:      KindNotification,
					Tag:       OverflowTag,
					Content:   dec.Note,
					CreatedAt: now(),
				}); e != nil {
					return result, fmt.Errorf("agent: persist overflow notice: %w", e)
				}
			}
			if maxOverTrips > 0 && overTrips > maxOverTrips {
				// Past this the host is not shedding anything that helps, and
				// another pass is the same wall at the same speed.
				endReason = TurnOverflow
				return result, fmt.Errorf(
					"agent: the provider cut generation for room %d rounds in a row (last: %s); "+
						"giving up rather than retrying into the same wall", overTrips, cut)
			}
			// A cut TOOL CALL already has a recovery path: it is persisted with
			// a placeholder, answered with an error result, and the model sees
			// both. Re-running the round on top of that would ask the same
			// question twice, so fall through to the normal dispatch. A cut
			// REPLY has no such path — without a retry the Turn ends on half a
			// sentence — so that is the case Retry is consulted for.
			if !cut.InToolCall() && dec.Retry {
				continue
			}
		} else {
			overTrips = 0
		}

		if len(toolCalls) == 0 {
			// Idle. If new events arrived between the chat call and now, loop
			// to deliver them. Otherwise we're done.
			pending, e := s.Store.ClaimPending(ctx, s.SessionID, now())
			if e != nil {
				return result, fmt.Errorf("agent: re-check pending: %w", e)
			}
			if pending == 0 && s.OnIdle != nil {
				if note := s.OnIdle(ctx, rounds, idleAsks); note != "" {
					idleAsks++
					if e := s.Store.Append(ctx, s.SessionID, Entry{
						ID: NewID(), Kind: KindNotification, Tag: "idle_check",
						Content: note, CreatedAt: now(),
					}); e != nil {
						return result, fmt.Errorf("agent: persist idle check: %w", e)
					}
					continue
				}
			}
			if pending == 0 {
				endReason = TurnReply
				return result, nil
			}
			continue
		}

		// Persist the assistant's tool CALLS (id + name + arguments) so a
		// rebuilt context has a valid assistant(tool_calls) → tool(tool_call_id)
		// structure, not orphan tool messages that confuse the model on replay.
		// A round that wrote no prose persisted no assistant entry above, so its
		// reasoning and its cost ride on the FIRST call it made instead. Without
		// this a tool-only round — most rounds of an agent — records neither.
		roundReasoning, roundOpaque, roundUsage := "", json.RawMessage(nil), (*EntryUsage)(nil)
		if resp == "" {
			roundReasoning, roundOpaque, roundUsage = reasoning, s.roundOpaque, eu
		}
		for _, tc := range toolCalls {
			// Arguments that are not valid JSON must never be persisted VERBATIM.
			// They POISON THE SESSION: providers deserialize historical
			// tool_calls to render them (the Qwen chat template iterates
			// `arguments` as a mapping to emit <parameter=…> tags), so one bad
			// entry makes every later request fail at parse time, before
			// inference. Measured: 19,310 chars of unterminated JSON left a
			// session permanently unresumable — a 50ms 500 on every request,
			// immune to compacting the context 51x.
			//
			// But DROPPING the call is wrong too: the dispatcher still records a
			// tool_result against tc.ID, which would then reference a call that
			// is not in the history — an orphan, which is what this loop exists
			// to avoid.
			//
			// So keep the call and REPLACE its arguments with a valid-JSON
			// stand-in that says what happened. The exchange stays paired, the
			// model sees its own truncated call and the matching error result,
			// and nothing unparseable ever enters the history.
			args, refusal := checkArgs(tc.Function.Arguments)
			if refusal != "" {
				args = rejectedArgsPlaceholder(tc.Function.Arguments, refusal)
			}
			// WithoutCancel: the round already happened, and its calls are
			// answered below even on a cancel. A canceled ctx here would write
			// some calls and not others, or none, and lose the round.
			if e := s.Store.Append(context.WithoutCancel(ctx), s.SessionID, Entry{
				ID:              NewID(),
				Kind:            KindToolCall,
				Content:         args,
				ToolCallID:      tc.ID,
				ToolName:        tc.Function.Name,
				Reasoning:       roundReasoning,
				ReasoningOpaque: roundOpaque,
				Usage:           roundUsage,
				CreatedAt:       now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist tool call: %w", e)
			}
			roundReasoning, roundOpaque, roundUsage = "", nil, nil
		}

		var sessionClosed bool
		results := make([]llm.ToolResult, 0, len(toolCalls))
		// Every persisted KindToolCall MUST get a KindToolResult, even when the
		// host cancels the turn mid-round. An assistant(tool_calls) message
		// with no matching tool message is refused by strict endpoints (OpenAI,
		// Anthropic), so one cancel would make every later request on the
		// session fail. Once ctx is done: stop dispatching, answer this call and
		// every remaining one with errCanceledBeforeRun, then end the Turn
		// (TurnCanceled) without another chat round. A call whose Dispatch was
		// already running and returned keeps its real result.
		//
		// Result appends after a cancel use context.WithoutCancel: the host
		// canceled the turn, not the history, and a ctx-honouring Store would
		// otherwise reject the very writes that keep the history valid. It is
		// used for these persistence writes ONLY, never for dispatch.
		// Synthetic results skip slot capture and EncodeToolResult: there are
		// no tool bytes to transclude or re-encode, and PrepareToolResult does not
		// see them: it is for what a tool returned.
		canceled := false
		for _, tc := range toolCalls {
			if ctx.Err() != nil {
				canceled = true
			}
			if canceled {
				unrun := errCanceledBeforeRun
				if s.UnrunResult != nil {
					if txt := s.UnrunResult(ctx, tc); txt != "" {
						unrun = txt
					}
				}
				results = append(results, llm.TextResult(unrun))
				if e := s.Store.Append(context.WithoutCancel(ctx), s.SessionID, Entry{
					ID:         NewID(),
					Kind:       KindToolResult,
					Content:    unrun,
					ToolCallID: tc.ID,
					ToolName:   tc.Function.Name,
					CreatedAt:  now(),
				}); e != nil {
					return result, fmt.Errorf("agent: persist tool result: %w", e)
				}
				continue
			}
			if s.ForcedTerminalTool != "" && tc.Function.Name == s.ForcedTerminalTool {
				sawForcedToolCall = true
			}
			// Validate before dispatching, not inside each dispatcher. Arguments
			// arrive as an opaque string, so a truncated payload is indistinguishable
			// from a well-formed one until it is parsed — and every dispatcher would
			// otherwise have to rediscover that, each with its own error wording.
			//
			// Running a call with half its arguments is the real hazard (a write
			// with a truncated body, a delete with a truncated filter), so the call
			// is answered rather than executed. Answering it — instead of dropping
			// it — is what lets the model recover: it sees its own call paired with
			// a result that names the failure, and retries smaller.
			var toolResult llm.ToolResult
			var e error
			if args, refusal := checkArgs(tc.Function.Arguments); refusal != "" {
				toolResult = llm.TextResult(refusal)
			} else {
				// Dispatch the REPAIRED text, not what arrived, so the tool and
				// the stored history see the same strict JSON. tc is a copy.
				tc.Function.Arguments = args
				toolResult, e = s.Dispatch(ctx, tc)
				if e != nil {
					if errors.Is(e, ErrSessionClosed) {
						sessionClosed = true
					} else {
						toolResult = llm.TextResult(fmt.Sprintf("ERROR: %v", e))
					}
				}
				if s.PrepareToolResult != nil {
					if r, pe := s.PrepareToolResult(ctx, tc, toolResult); pe != nil {
						toolResult = llm.TextResult(fmt.Sprintf("ERROR: %v", pe))
					} else {
						toolResult = r
					}
				}
			}
			// Register this result's transclusion slots ({OUTPUT} + any
			// <name>...</name> sections) from the RAW result, so a reply can
			// surface the COMPLETE, human-readable bytes to the user via
			// {OUTPUT}/{name} — independent of the model-side encoding /
			// truncation below. Text only: a slot is bytes for the user's
			// reply, and a media part has no place in one.
			maps.Copy(s.slots, captureSlots(toolResult.Text))
			if s.EncodeToolResult != nil {
				toolResult.Text = s.EncodeToolResult(toolResult.Text)
			}
			results = append(results, toolResult)
			// Cancel may have hit while Dispatch ran; see the block above.
			appendCtx := ctx
			if ctx.Err() != nil {
				appendCtx = context.WithoutCancel(ctx)
			}
			if e := s.Store.Append(appendCtx, s.SessionID, Entry{
				ID:         NewID(),
				Kind:       KindToolResult,
				Content:    toolResult.Text,
				Parts:      toolResult.Parts,
				ToolCallID: tc.ID,
				ToolName:   tc.Function.Name,
				CreatedAt:  now(),
			}); e != nil {
				return result, fmt.Errorf("agent: persist tool result: %w", e)
			}
		}
		if sessionClosed {
			// A terminal tool fired. Don't loop into another chat round.
			endReason = TurnTerminalTool
			return result, nil
		}
		if err := ctx.Err(); err != nil {
			// Canceled during or before dispatch; every call is answered.
			// No further chat round. OnTurnEnd classifies this TurnCanceled.
			return result, err
		}

		// Turn-level loop: the model keeps making the same call and getting the
		// same answer. Distinct from a cut generation — every round here is
		// individually well-formed; what repeats is the EXCHANGE.
		//
		// The signature covers the results as well as the calls, and that is
		// what makes the guard safe to leave on. Polling is a legitimate reason
		// to repeat a call, so keying on the call alone would kill a job that is
		// correctly waiting for a status to change. A poll whose result changes
		// is progress; one that returns byte-identical output round after round
		// is not going to start.
		//
		// Counted over a WINDOW, not as a consecutive streak. Comparing each
		// round to the previous one only sees a model repeating itself in ONE
		// state: alternate between two and the comparison never matches, the
		// counter resets every round, and the guard never fires however long it
		// runs. Measured in autowork3 on 2026-09-08 — a session read the same
		// file at offset 46 and offset 47, alternating, 285 times over ten
		// minutes at two-second intervals, with this guard enabled the whole
		// time and its counter never above 1.
		//
		// The window is 4x the bound so a two-state cycle still reaches it: a
		// cycle is half as dense as a streak, so it takes about twice as many
		// rounds to trip, which is the right way round — one repeat is more
		// certainly stuck than the other.
		if maxRepeatRounds > 0 && len(toolCalls) > 0 {
			sig := exchangeSignature(toolCalls, results)
			if window := 4 * maxRepeatRounds; len(recentExchanges) >= window {
				recentExchanges = recentExchanges[len(recentExchanges)-window+1:]
			}
			recentExchanges = append(recentExchanges, sig)
			repeatRounds = 0
			for _, seen := range recentExchanges {
				if seen == sig {
					repeatRounds++
				}
			}
			if repeatRounds >= 2*maxRepeatRounds {
				endReason = TurnToolLoop
				return result, fmt.Errorf(
					"agent: tool-call loop — the same call(s) returned the same result(s) %d "+
						"rounds running (last: %s); stopping rather than paying for more identical "+
						"round-trips", repeatRounds, callNames(toolCalls))
			}
			if repeatRounds >= maxRepeatRounds && !notifiedLoop[sig] {
				// Say it once PER EXCHANGE, in context, and let the model break
				// out itself — it may have a genuine reason to wait, and only it
				// knows what the alternative move is. Keyed by signature because
				// a windowed count can cross the bound, fall back under it as
				// other calls age in, and cross again; a streak could only ever
				// do that once.
				notifiedLoop[sig] = true
				if e := s.Store.Append(ctx, s.SessionID, Entry{
					ID:   NewID(),
					Kind: KindNotification,
					Tag:  "tool_loop",
					Content: fmt.Sprintf(
						"You have called %s %d times in the last few rounds and received an "+
							"IDENTICAL result every time. Repeating it will not produce a different "+
							"answer, and alternating between it and one other call is the same "+
							"loop. At %d identical rounds this turn is stopped. Change the "+
							"approach: wait for what you are polling if the tool can, do other "+
							"work, or report what you have and stop.",
						callNames(toolCalls), repeatRounds, 2*maxRepeatRounds),
					CreatedAt: now(),
				}); e != nil {
					return result, fmt.Errorf("agent: persist tool-loop notice: %w", e)
				}
			}
		}
	}
	if s.ForcedTerminalTool != "" && !sawForcedToolCall {
		endReason = TurnMaxTurns
		return result, fmt.Errorf(
			"agent: max turns (%d) exceeded without ever calling forced terminal tool %q "+
				"(the LLM provider may be ignoring tool_choice forcing — verify against a "+
				"spec-compliant endpoint)",
			maxTurns, s.ForcedTerminalTool)
	}
	endReason = TurnMaxTurns
	return result, fmt.Errorf("agent: max turns (%d) exceeded", maxTurns)
}

// LanguageDriftTag is the notification tag for a round cut because the reply
// left the allowed languages (loopdetector's script kind, llm.KindScript).
// Other cuts are tagged "repetition".
//
// It shares MaxRepetitionRetries with the loop cuts, as one streak of
// CONSECUTIVE cut rounds: each is a re-prompt of a generation that went wrong
// in a way the model was told about, and a model that drifts, is told, and
// drifts again on the next two rounds is not going to answer in the language
// this round either. A budget of its own would let a model that alternates
// between a loop and a drift run twice as many cut rounds in a row.
const LanguageDriftTag = "language-drift"

func repetitionTag(rep *llm.RepetitionInfo) string {
	if rep.Kind == llm.KindScript {
		return LanguageDriftTag
	}
	return "repetition"
}

// repetitionNotice tells the model why its reply was cut. A tool loop has no text
// to resume, and its calls were not run: told to reword, it makes the same call.
// A language drift is told which language to answer in, and is not shown the
// drifted text: quoting it back would prime the round to continue it.
func repetitionNotice(rep *llm.RepetitionInfo) string {
	if rep.Kind == llm.KindScript {
		return fmt.Sprintf(
			"Your previous response was CUT OFF because it switched language: it began writing "+
				"in %s script, and this conversation allows %s. The text after the switch was "+
				"discarded. Continue from where it switched, in the language the user wrote in.",
			rep.Script, rep.Expected)
	}
	if rep.Kind == llm.KindTool {
		return fmt.Sprintf(
			"Your previous response was CUT OFF and its tool calls were NOT run: you made the "+
				"same call for the same result %d times, from %q to %q. Calling it again will "+
				"not change the answer. Wait on an event if you can, change the approach, or "+
				"report what you have and stop.", rep.Reps, rep.First, rep.Last)
	}
	return fmt.Sprintf(
		"Your previous response was CUT OFF because it had started repeating itself: "+
			"you %s. The repeated copies were discarded. Do not resume that text — "+
			"continue from where the repetition began, differently, and if you have "+
			"nothing further to add then stop.", rep)
}

// exchangeSignature fingerprints one round's tool calls together with what they
// returned. Hashed rather than compared as text so a session that pulls back
// megabyte results does not hold a second copy of each one just to notice it is
// stuck. Call IDs are excluded — they are fresh every round by construction and
// would make every exchange look distinct.
//
// A result's media parts are part of what it returned: each is hashed by its
// JSON encoding (fixed field order, so the same part hashes the same every
// round). Text alone would call a screenshot poll whose image changes stuck;
// polling that returns the identical image every round still matches, which is
// the loop this exists to catch.
func exchangeSignature(calls []llm.ToolCall, results []llm.ToolResult) uint64 {
	h := fnv.New64a()
	for i, tc := range calls {
		h.Write([]byte(tc.Function.Name))
		h.Write([]byte{0})
		h.Write([]byte(tc.Function.Arguments))
		h.Write([]byte{0})
		if i < len(results) {
			h.Write([]byte(results[i].Text))
			for _, p := range results[i].Parts {
				h.Write([]byte{1})
				b, _ := json.Marshal(p) // strings and pointers to structs of strings: cannot fail
				h.Write(b)
			}
		}
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// callNames lists the tools in a round, for a message that has to name what is
// looping without dumping the arguments into it.
func callNames(calls []llm.ToolCall) string {
	names := make([]string, 0, len(calls))
	for _, tc := range calls {
		names = append(names, tc.Function.Name)
	}
	return strings.Join(names, ", ")
}

// estimateTokens sizes a built message list with the session's estimator (nil →
// Default). Used for the Active-window figure.
// learnRefusal narrows shapeHint from a refused prompt of sent estimated
// tokens. The endpoint's window caps the budget; its prompt count over our
// estimate is the estimator's undercount. With neither, assume a 25% undercount
// on top of what is known, so the rebuild is at least smaller.
func (s *Session) learnRefusal(e *llm.InputTooLargeError, sent int) {
	h := s.shapeHint
	if e.ContextTokens > 0 && (h.Window == 0 || e.ContextTokens < h.Window) {
		h.Window = e.ContextTokens
	}
	switch {
	case e.PromptTokens > 0 && sent > 0:
		h.Scale = max(h.Scale, float64(e.PromptTokens)/float64(sent))
	case e.ContextTokens == 0:
		h.Scale = max(h.Scale, 1) * 1.25
	}
	s.shapeHint = h
}

func (s *Session) estimateTokens(msgs []llm.Message) int {
	est := s.Estimate
	if est == nil {
		est = Default()
	}
	t := 0
	for _, m := range msgs {
		t = satAdd(t, messageTokens(est, m))
	}
	return t
}

// outputBudgetKey is the key this round's OutputBudget table is read with:
// the host's ModelKey when it set one (a Session that routes several models),
// or the empty key otherwise (a single-endpoint Session that declares its
// window under "").
func (s *Session) outputBudgetKey() string {
	if s.ModelKey != nil {
		return s.ModelKey()
	}
	return ""
}

// streamChat consumes the streaming response, accumulates content, collects
// tool calls, captures token usage (when reported), and emits per-token
// notifications.
func (s *Session) streamChat(ctx context.Context, messages []llm.Message) (out, reasoning string, toolCalls []llm.ToolCall, usage *llm.Usage, rep *llm.RepetitionInfo, cut *Overflow, finish llm.StopReason, err error) {
	sp, ctx := startSpan(s.Tracer, ctx, s.spanName("streamChat"))
	sp.Set("thread_id", s.ThreadID).Set("session_id", s.SessionID).Set("n_messages", len(messages))
	defer func() {
		sp.Set("n_tool_calls", len(toolCalls)).Set("response_chars", len(out))
		if usage != nil {
			sp.Set("prompt_tokens", usage.PromptTokens).
				Set("completion_tokens", usage.CompletionTokens).
				Set("total_tokens", usage.TotalTokens)
			if usage.CacheReadInputTokens > 0 {
				sp.Set("cache_read_input_tokens", usage.CacheReadInputTokens)
			}
			if usage.CacheCreationInputTokens > 0 {
				sp.Set("cache_creation_input_tokens", usage.CacheCreationInputTokens)
			}
		}
		if err != nil {
			sp.EndError(err)
		} else {
			sp.End()
		}
	}()
	// Stamp the trace id on every round-trip so server-side logs attribute
	// requests back to a thread. Copy ChatOpts so we don't mutate shared
	// state (the pointer is shared across Turns within a Session).
	opts := llm.ChatOpts{}
	if s.ChatOpts != nil {
		opts = *s.ChatOpts
	}
	if s.reasoningOffRound {
		// The reasoning-cut repair round: a copy, so s.ChatOpts (shared across
		// Turns) is never touched and the next round has the host's opts back.
		opts = *reasoningOff(&opts)
	}
	opts.TraceID = s.ThreadID
	// Output budget: bound this round's max_tokens per endpoint, from the window
	// this round's model serves minus the round's estimated prompt minus that
	// model's output reserve. A nil budget, or an endpoint the table does not
	// declare, leaves opts.MaxTokens exactly as the host set it (or unset), so a
	// caller that declared none sends the same request it would have before.
	if s.OutputBudget != nil {
		s.OutputBudget.Apply(s.outputBudgetKey(), s.estimateTokens(messages), &opts)
	}
	// Conversation identity for prefix-cache affinity. A host-set key wins.
	// Derived here, after the round's build (the caller), so a fold that
	// happened inside build is already in the store. The Shaper's summarizer
	// call does not pass through here and carries none: it shares no prefix
	// with the conversation.
	if opts.PromptCacheKey == "" {
		opts.PromptCacheKey = promptCacheKey(s.SessionID, s.compactionMarker(ctx))
	}

	// HEREDOC transport: tool calls travel as ordinary content, parsed after the
	// stream, instead of through the provider's tool_calls field.
	//
	// This is not a stylistic preference. The native format cannot carry a value
	// containing its own delimiter — asked for a value holding `</parameter>` the
	// MODEL truncates at it, silently — and llama.cpp refuses a grammar alongside
	// `tools`, so leaving the native path is the only way to constrain generation
	// at the sampler. That constraint is what took a payload-shape matrix from
	// 25/28 to 28/28.
	tools := s.Tools
	heredoc := s.ToolFormat == ToolFormatHeredoc && len(tools) > 0
	if heredoc {
		tools = nil
		opts.Grammar = llm.HeredocGrammar(s.Tools)
		// No stop sequence. It used to end generation at the first "@@end", which
		// silently capped every reply at ONE call once the grammar learned to
		// batch. It was added when an unbounded grammar let the model re-emit a
		// call forever; that cause was the unbounded pair list, since bounded, and
		// the grammar now terminates on its own.
	}
	s.roundFinish, s.roundNative, s.roundOpaque = "", "", nil
	ch, err := s.Runner.ChatStream(ctx, messages, tools, &opts)
	if err != nil {
		return "", "", nil, nil, nil, nil, "", err
	}
	var content, think strings.Builder
	defer func() { reasoning = think.String() }()
	done := false
	for chunk := range ch {
		if chunk.Error != "" {
			return content.String(), "", toolCalls, usage, nil, nil, finish, chunk.Err()
		}
		think.WriteString(chunk.Reasoning)
		if len(chunk.ReasoningOpaque) > 0 {
			s.roundOpaque = chunk.ReasoningOpaque
		}
		if chunk.FinishReason != "" {
			s.roundFinish = chunk.FinishReason
		}
		if chunk.NativeFinishReason != "" {
			s.roundNative = chunk.NativeFinishReason
		}
		if chunk.StopReason != "" {
			finish = chunk.StopReason
		}
		if chunk.StopReason == llm.StopReasonRepetition {
			rep = chunk.Repetition
		}
		if chunk.StopReason == llm.StopReasonLength {
			// The provider ran out of room. Recorded, not acted on: what to do
			// depends on which ceiling was hit, and only the host knows that.
			cut = &Overflow{TruncatedToolCalls: chunk.TruncatedToolCalls}
		}
		if chunk.Content != "" {
			content.WriteString(chunk.Content)
			if s.OnAssistantToken != nil {
				s.OnAssistantToken(chunk.Content)
			}
		}
		if chunk.ToolCall != nil {
			toolCalls = append(toolCalls, *chunk.ToolCall)
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
		}
		if chunk.Done {
			done = true
		}
		if done && usage != nil {
			go func() {
				for range ch {
				}
			}()
			break
		}
	}
	if cut != nil {
		// The finish words and the cap come from the Usage when one arrived (the
		// client stamps both there), else the finish words from the Done chunk.
		// No Usage means the cap is unknown: 0, the same as "none sent".
		cut.FinishReason, cut.NativeFinishReason = s.roundFinish, s.roundNative
		if usage != nil {
			cut.PromptTokens, cut.Generated = usage.PromptTokens, usage.CompletionTokens
			cut.MaxTokens = usage.MaxTokens
			if usage.FinishReason != "" {
				cut.FinishReason, cut.NativeFinishReason = usage.FinishReason, usage.NativeFinishReason
			}
		}
	}
	if rep != nil {
		// The stream was cut mid-generation, so anything still open is
		// incomplete BY CONSTRUCTION — a heredoc block here would fail to parse
		// and abort the Turn with a message about truncation, blaming the wrong
		// cause. Hand back the prose and the finding; the caller answers it.
		s.roundOpaque = nil
		return content.String(), "", nil, usage, rep, cut, finish, nil
	}
	if !heredoc {
		return content.String(), "", toolCalls, usage, nil, cut, finish, nil
	}
	// The stop sequence consumes the terminator, so put it back before parsing.
	// Deliberately explicit: the parser must keep REFUSING an unterminated block,
	// because that is what truncated generation looks like.
	raw := llm.CloseHeredoc(content.String())
	calls, prose, perr := llm.ParseToolCalls(raw)
	if perr != nil {
		// A cut-off heredoc block is not a malformed call, it is the SAME cut
		// the provider already reported — and returning it as an error aborts
		// the Turn, blaming the parser for running out of room. When the round
		// was length-cut, hand back the overflow instead and let the host's
		// policy retry it; the parse error carries no information the cut does
		// not already carry.
		//
		// The native transport names the truncated calls; heredoc cannot, since
		// the block never got far enough to be a call. Naming the shape is
		// enough for InToolCall, which is all the distinction is used for.
		if cut != nil {
			cut.TruncatedToolCalls = []string{"unterminated heredoc block"}
			return prose, "", nil, usage, nil, cut, finish, nil
		}
		// A malformed or cut-off call is reported, not silently dropped. The
		// caller answers it with a tool result so the model can retry.
		return prose, "", nil, usage, nil, nil, finish, perr
	}
	return prose, "", calls, usage, nil, cut, finish, nil
}

// addRoundUsage folds one chat round's provider usage report into the
// session's ledger: the cumulative Total and the three priced channels,
// plus the round counter. The normal chat loop (Turn) and the Shaper's
// fold calls (via FoldUsageSink) both route through it, so every model
// request this session pays for is counted the same way.
func (s *Session) addRoundUsage(u *llm.Usage) {
	s.usageTotal += u.PromptTokens + u.CompletionTokens
	s.usageCached += u.CachedPromptTokens()
	s.usageProcessed += u.NewPromptTokens()
	s.usageGenerated += u.CompletionTokens
	s.usageTurns++
}

// AddFoldUsage is the function a host points Shaper.OnFoldUsage at to
// surface the fold's usage into this session's ledger. The Shaper is the
// host's to build, so the session hands out the sink rather than receiving
// the shaper:
//
//	shaper.OnFoldUsage = s.AddFoldUsage
//
// A fold runs inside the session's Turn (mid-loop compaction) and the loop
// and the fold write the same counters from the same goroutine, so no lock
// is needed. Without it, a host reporting cost from the ledger undercounts
// every compaction.
func (s *Session) AddFoldUsage(u *llm.Usage) {
	if u == nil {
		return // the endpoint did not report this request's usage
	}
	s.addRoundUsage(u)
}

// entryUsage projects a provider usage report, and the reasoning text the round
// streamed, onto the per-entry record. Returns nil when there is nothing to
// say, so the field stays absent rather than persisting a row of zeros that
// reads as "this call was free".
//
// Reasoning is counted in the order of how much the number can be trusted: the
// provider's own count, else an estimate from the streamed text, else nothing —
// and nothing leaves ReasoningSource empty, which means NOT REPORTED. It never
// means zero: a provider that hides its reasoning still bills for it inside
// CompletionTokens.
func (s *Session) entryUsage(u *llm.Usage, reasoning string) *EntryUsage {
	eu := &EntryUsage{}
	if u != nil {
		eu.LatencyMS = u.LatencyMS
		eu.ServedModel, eu.RequestID = u.ServedModel, u.RequestID
		eu.Cached = u.CachedPromptTokens()
		eu.Processed = u.NewPromptTokens()
		eu.Generated = u.CompletionTokens
		if t := u.Timings; t != nil {
			eu.CacheN, eu.PromptN, eu.PromptMS = t.CacheN, t.PromptN, t.PromptMS
			eu.PredictedN, eu.PredictedMS = t.PredictedN, t.PredictedMS
			eu.DraftN, eu.DraftNAccepted = t.DraftN, t.DraftNAccepted
		}
	}
	if n, ok := u.ReportedReasoningTokens(); ok {
		eu.Reasoning, eu.ReasoningSource = n, ReasoningReported
	} else if reasoning != "" {
		est := s.Estimate
		if est == nil {
			est = Default()
		}
		n := est.Estimate(reasoning)
		// The estimator is conservative (it over-counts), and reasoning is a
		// part of the completion, so the completion is a hard ceiling on it.
		if u != nil && u.CompletionTokens > 0 && n > u.CompletionTokens {
			n = u.CompletionTokens
		}
		eu.Reasoning, eu.ReasoningSource = n, ReasoningEstimated
	}
	if eu.LatencyMS == 0 && eu.Cached == 0 && eu.Processed == 0 && eu.Generated == 0 && eu.ReasoningSource == "" &&
		eu.ServedModel == "" && eu.RequestID == "" {
		return nil
	}
	return eu
}

// checkArgs decides what to do with a call's arguments. It returns the text to
// dispatch and persist, plus a refusal — the tool result to answer with instead
// — which is empty when the call is fit to run.
//
// Fit means a JSON OBJECT: the wire format is a map of parameter name to value,
// and providers that render historical calls walk it as one. A bare `"hello"`
// or `[1,2]` is valid JSON that satisfies no tool's schema — and under the Qwen
// template it silently renders zero <parameter=…> tags, so the model sees a call
// it never made.
//
// THE ORDER OF THESE CHECKS IS THE SAFETY PROPERTY. Truncation is diagnosed
// before repair is attempted, and a truncated payload is never repaired: closing
// its open braces would manufacture a complete-looking call out of output the
// model never finished, which is precisely the failure this code exists to
// prevent. Repair only ever sees a payload that is whole but malformed.
//
// Truncation is also reported separately from a syntax error, because they ask
// for different things: truncation means retry SMALLER (the model wrote too
// much), a syntax error means retry CORRECTLY (the model wrote the wrong thing).
// Collapsed into "bad arguments" the model guesses, and it usually guesses the
// same size again.
func checkArgs(raw string) (args string, refusal string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		// Tools with no parameters legitimately send nothing.
		return raw, ""
	}
	err := llm.DecodeErr(s)
	if err != nil {
		if llm.IsTruncationErr(err) {
			return raw, truncationRefusal(raw)
		}
		// Whole, but malformed. Worth a repair attempt: refusing costs the model
		// a full regeneration of arguments it already produced correctly enough
		// to read, and generated tokens are the priciest channel.
		fixed, repairs, outcome := llm.RepairLooseJSON(s)
		switch outcome {
		case llm.RepairOK:
			log.Printf("agent: repaired loose tool-call arguments (%s); "+
				"the strict form is what gets dispatched and stored",
				strings.Join(repairs, "; "))
			return fixed, ""
		case llm.RepairTruncated:
			// Looseness masked the truncation from the first-pass decode.
			return raw, truncationRefusal(raw)
		}
		return raw, fmt.Sprintf(
			"ERROR: malformed json: %v. This call was NOT executed. Retry with "+
				"well-formed arguments.", err)
	}
	if s[0] != '{' {
		got := jsonKind(json.RawMessage(s))
		if got == "" {
			got = "null"
		}
		return raw, fmt.Sprintf(
			"ERROR: arguments must be a JSON object mapping parameter names to values, "+
				"got %s. This call was NOT executed.", got)
	}
	return raw, ""
}

// truncationRefusal is the answer to a call that stopped early. It says retry
// SMALLER, which is the one thing the model cannot work out for itself: from
// where it sits, it wrote a complete call.
func truncationRefusal(raw string) string {
	return fmt.Sprintf(
		"ERROR: malformed json — truncation detected: the arguments were cut off "+
			"after %d characters, so this call was NOT executed. Retry with a smaller "+
			"call: split a large write into successive edits.", len(raw))
}

// rejectedArgsPlaceholder replaces unusable tool-call arguments with a VALID
// JSON OBJECT recording what happened. why is the same explanation the model
// gets as the tool result, so the persisted call and its answer never disagree.
//
// A valid object is the whole point: a provider that deserializes historical
// tool_calls (to render them as anything other than raw JSON) must be able to
// parse every entry in the conversation, forever. A stand-in keeps that
// invariant while staying honest about the failure.
//
// The tail is kept because the model wrote the beginning and can see it; what
// it cannot infer is where its own output stopped.
func rejectedArgsPlaceholder(raw, why string) string {
	const keep = 800
	tail := raw
	if len(tail) > keep {
		tail = "…" + tail[len(tail)-keep:]
	}
	b, err := json.Marshal(map[string]any{
		"_error":     why,
		"_raw_chars": len(raw),
		"_tail":      tail,
	})
	if err != nil {
		return `{"_error":"arguments were unusable; this call was NOT executed"}`
	}
	return string(b)
}

// reasoningTokens is the round's reasoning-token count, 0 when none is known.
// Nil-safe: entryUsage returns nil when it has nothing to say.
func (eu *EntryUsage) reasoningTokens() int {
	if eu == nil {
		return 0
	}
	return eu.Reasoning
}
