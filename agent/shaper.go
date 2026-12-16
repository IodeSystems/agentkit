package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/llm"
)

// LODKeep says which end of a truncated tool result carries its answer.
//
// A file read is answered at the top and a test run at the bottom: its first
// failures come first and its verdict comes last, so a head-only stub of a
// suite drops the line that says whether it passed. Which end matters is the
// tool's business, and the tool is the only thing that knows it.
type LODKeep string

const (
	// LODHead keeps the beginning. The default, and right for a file, a
	// listing, or a search whose matches are ordered.
	LODHead LODKeep = "head"
	// LODTail keeps the end — output whose conclusion is its last line.
	LODTail LODKeep = "tail"
	// LODEnds keeps both, with the elision counted between them. For output
	// that opens with what went wrong and closes with the verdict on it.
	LODEnds LODKeep = "ends"
)

// ShaperPolicy captures per-model context-window policy. A host builds it
// from its model row at session-resolve time.
type ShaperPolicy struct {
	// BudgetTokens is the model's usable context window in tokens.
	//
	// ZERO (or negative) means UNBUDGETED: no LOD, no compaction, the
	// conversation is rendered whole. It cannot mean "a budget of nothing" —
	// that reading cost a real session 45 compactions in 29 minutes, one per
	// turn, each spending a summarization call to fold history that had just
	// been summarized, leaving 5 surviving entries out of 50. A host that has
	// not been told the window size must not have its history destroyed on
	// that basis.
	BudgetTokens          int
	PreserveLastMessages  int
	PreserveLastToolCalls int

	// VerbatimToolResults passes tool-result content to the model byte for byte,
	// INCLUDING chat-template control tokens. Off by default.
	//
	// Set it only when the server's chat template neutralizes those tokens
	// itself, which is the right place for the fix: it costs nothing there and
	// covers every client. Left off against a stock template, `<|im_start|>` in a
	// file — a log, a README, a document about the template — tokenizes to the
	// real control token and opens a turn inside the prompt. Verified end to end:
	// the rendered turn sequence gains a SYSTEM message that came from disk.
	//
	// Probe a server before turning this on: ml-kit/templates/probe.py render
	// grades a template's tier-1 (frame-breaking) behavior, and llm.ProbeToolSurface
	// checks a live endpoint's tool-call round trip.
	VerbatimToolResults bool

	// ToolFormat must match the Session's, so replayed history is shown in the
	// same dialect the model writes.
	ToolFormat ToolFormat

	// FoldUserIntoToolResult is for chat templates that refuse a user message
	// directly after tool results. Off by default: the normal rendering is
	// assistant(tool_calls) → tool → user, which is what a host's mid-turn
	// interjection (a pending KindUser saved while a tool ran) should look like.
	//
	// When set, a TEXT user entry that would directly follow tool results (no
	// assistant between) is appended to the last tool result's content as
	// "\n\n[the user wrote, while this ran] <text>" (into its text part when
	// the tool result carries media Parts). Models that read functionResponse
	// text poorly may ignore it; that is why it is not the default. A user
	// entry carrying multimodal Parts stays a user message: folding moves only
	// words and would drop the attachment.
	FoldUserIntoToolResult bool

	// ReplayReasoning sends assistant entries' stored reasoning back to the
	// model (replay.go): ReplayNone (default, requests byte-identical to
	// before), ReplayTurn (entries after the newest KindUser: the current tool
	// loop), ReplayAll. Applied in render; the token estimate counts the text.
	// Under ReplayTurn a new user message drops the earlier reasoning once:
	// one prompt-cache break per user turn, at the first assistant message
	// that carried reasoning.
	ReplayReasoning ReasoningReplay

	LODTruncateAboveChars int
	// MaxToolResultChars bounds a single tool result REGARDLESS of age.
	//
	// LODTruncateAboveChars only reaches entries older than the preserved tail.
	// That exemption protects the result a session is about to act on, and it
	// means one oversized result rides in the window whole for as many turns as
	// the tail is long. This is the floor under that: the freshest result may be
	// large, but not unbounded. 0 → no limit.
	MaxToolResultChars int
	// RenderCapChars is a render-time cap on EVERY entry outside the newest
	// (pristine) round: tool-call arguments and assistant text as well as tool
	// results. A fold keeps the newest entries whole, so one oversized entry in
	// the kept tail rides along verbatim through every fold — the context never
	// shrinks enough and the fold runs again next round. This bounds that: an
	// entry older than the pristine tail renders at most this many characters,
	// cut to the ends RenderCapKeep names, with the caller's stub text (or a
	// default marker naming the entry) in place of the cut. The STORED session
	// stays whole — the cap is render-time and stateless, like LOD. 0 → no cap
	// (default; pre-F44 behaviour exactly). With LODHysteresisPct on, a
	// budgeted build caps before the larger of the held LOD boundary and the
	// tail edge rounded down to LODStep, so the cap moves in steps, not with
	// the tail every round.
	RenderCapChars int
	// RenderCapKeep says which part of a capped entry's content to keep:
	// LODHead, LODTail or LODEnds (head AND tail, the default shape for
	// tool-call arguments and prose, whose ends carry the meaning).
	RenderCapKeep LODKeep
	// LODHeadroomTokens is the runway kept below BudgetTokens. The Shaper
	// restructures (LOD, then compaction) once the estimated context would
	// exceed BudgetTokens-LODHeadroomTokens — NOT at the hard budget. Keeping
	// headroom means the prompt prefix is rewritten (and the KV cache
	// invalidated) in one decisive pass with room to spare, instead of eagerly
	// re-truncating a little more every turn. 0 → defaultLODHeadroom (10k);
	// negative → no headroom (restructure only at BudgetTokens).
	LODHeadroomTokens int
	// LODStep is how many entries the LOD boundary moves at a time. Entries
	// older than the pristine tail are stubbed, and the tail moves by one tool
	// call per turn; stubbing right up to it rewrites one already-sent result
	// from verbatim to stub on every turn, and a prompt cache keyed on the
	// prefix is invalid from that entry on. So the boundary is rounded down to a
	// multiple of LODStep: between steps history only grows at the end, and at a
	// step a whole batch is stubbed together. Entries between the rounded
	// boundary and the tail ride verbatim, at most LODStep-1 more than the
	// policy preserves; if that does not fit the budget the boundary steps
	// further (never back), up to the exact tail edge. 0 → defaultLODStep;
	// 1 → the exact edge every turn (the old behavior).
	//
	// With LODHysteresisPct on (the default) the over-target LOD boundary is
	// sticky and LODStep no longer decides it; LODStep still steps FoldMidLOD's
	// boundary, the media boundary and the render cap's.
	LODStep int
	// LODHysteresisPct makes the LOD boundary sticky per session, with a
	// band of this percent of the shape target below it. 0 →
	// defaultLODHysteresisPct (50); negative → off, the stateless stepped
	// boundary above (LODStep) exactly as before.
	//
	// WHY: stubbing the least that fits puts the prompt just under target, so
	// the next round's result pushes it over and one more already-sent result
	// turns into a stub: a prompt cache keyed on the prefix is invalid from that
	// entry on, every round (dun on basalt, 2026-12-08: main rounds reused 9k or
	// only the 2k root of 14-20k; a stateless step does not help once the
	// step's verbatim entries do not fit, which is every round at pressure).
	//
	// With this on, Build remembers the boundary it sent per session (the same
	// record the prefix fold replays) and holds it: entries before it are
	// stubbed, every entry after it is sent verbatim, even when it is no longer
	// in the newest round, so consecutive builds extend each other byte for
	// byte. Only when the held render is over target does the boundary move,
	// and then as far as it takes to bring the prompt to the low-water mark,
	// target less this percent, so the next move is that many tokens of new
	// history away. When LOD alone cannot reach the mark, Rehead runs at the
	// same build (its rewrite shares the move's cache break), then a fold if
	// the prompt is still over target. A fold or a reordered history resets
	// the boundary; a new process starts without one (one cache miss).
	//
	// Why 50: a move re-reads everything after the old boundary uncached (on a
	// server that checkpoints only the root and the latest turn ends, all of
	// it), and the band is the history that can arrive before the next move,
	// so the band sets how often that is paid: at 50 a 150k-token target
	// moves once per ~75k tokens of new history, tens of rounds. What a wide
	// band costs is stubs sooner than the budget needs them, and the stateless
	// boundary already stubbed everything but the newest LODStep entries at
	// pressure, so half the target verbatim is still more than it sent. A
	// quarter moved half again as often in a 40-round simulation
	// (shaper_sticky_test.go), and did no better than the stateless step on
	// roomier budgets. The band never costs the budget: a build is sent only
	// at or under target, and a move that cannot reach the mark goes on to
	// Rehead and, over target, to a fold, as before. Capped at 90.
	LODHysteresisPct int
	// NoFold: Build never folds. A build still over target after LOD and
	// Rehead is returned as it is, over target and possibly over budget; the
	// host checks its size. For a host that has decided a fold now would free
	// too little (dun's fold backoff). Off by default.
	NoFold bool
	// PinFirstUser keeps the session's first user entry verbatim for the life
	// of the session. A host that states the session's subject in that message
	// (rather than in the system message, to keep the system message identical
	// across sessions) needs it to survive: older entries are otherwise
	// LOD-truncated once over budget and the oldest are folded into a
	// summary, and the subject is the oldest entry there is. A pinned entry is
	// never stubbed, never counted among the entries a fold subsumes, and
	// stays where it was.
	PinFirstUser bool
	// PinLatestUser keeps the session's LATEST user entry verbatim the same
	// way: never stubbed, never folded, rendered in place. The pristine tail is
	// counted in tool calls as well as messages, so on a tool-heavy turn the
	// tail fills with call/result pairs and the turn's own ask falls into the
	// older region; a fold then summarizes it away and the model answers that
	// it was given no task (dun, 2026-11-16). With this set the ask survives
	// every fold of its turn, until a newer user entry takes the pin. Both pins
	// may be set; they name the same entry while there is one user entry.
	PinLatestUser bool
	// AlwaysLOD forces LOD (level-of-detail) truncation of oversized older
	// entries on EVERY Build, from Phase 0 on — skipping the "pristine, no-LOD"
	// fast path that otherwise leaves the context untouched while under budget.
	// Use it to force LOD every turn (e.g. a benchmark measuring recall over
	// truncated history). LOD is render-time and stateless — there is no
	// persisted-LOD op — so a policy flag, not a stored operation, is the right
	// shape for this knob.
	AlwaysLOD bool
	// FoldKeepPct makes a fold keep more than the pristine tail: the newest
	// entries stay verbatim, as many as fit with the prompt after the fold
	// (the caller's prefix, a summary at its cap, the pinned entries and the
	// kept ones, rendered as the next build renders them: without LOD, or with
	// FoldMidLOD's stubs) within FoldKeepPct percent of the
	// target. Only the oldest entries are folded. WHY: a fold that keeps only
	// the pristine tail leaves the window nearly empty, so the next fold comes
	// soon and each one pays a summarizer round-trip. The pristine tail is the
	// minimum kept, so when the band cannot hold more than it, the fold is what
	// it was without this. The kept part is widened so no result loses its
	// call. 0 → the pristine tail only. A fold with no target (Compact) keeps
	// the pristine tail.
	FoldKeepPct int
	// FoldMidLOD stubs old oversized entries UNDER target once the session has
	// been folded. Off by default, and off is the old behavior exactly.
	//
	// Under target a build normally sends every entry verbatim, so the cached
	// prefix only grows at the end. After a fold that keeps a wide band
	// (FoldKeepPct), the band is full of results that were sent whole before
	// the fold; with them verbatim the window fills again quickly and the next
	// fold comes soon. With this set, a build of a context that holds a
	// KindCompaction entry renders as phase 1 does: entries older than the LOD
	// boundary get LOD stubs (content only; every call keeps its result), the
	// pristine tail, the pins and the markers stay verbatim. The boundary is
	// stepped by LODStep from the pristine tail edge, so the prefix changes
	// once per step, not on every round as the tail moves. A fold sizes its
	// kept band with the same render (FoldKeepPct keeps more entries), and
	// CompactionInfo.TokensAfter is that render.
	FoldMidLOD bool
	// StubMediaOlderThan stops resending media parts (images, audio, video,
	// files) of tool results and user entries that at least this many model
	// rounds have followed. 0 → off, and off is the old render exactly.
	//
	// LOD stubs an entry only when its TEXT is long, and a read's text is a
	// one-line label, so a screenshot read once rode every later request
	// whole. With this set, such an entry renders with each media part
	// replaced by a text label that names it by llm.MediaRef ("media:<hex>")
	// and says how to see it again: read with that path (MediaReadTool). The
	// text is unchanged, the Store keeps the parts, pins and the pristine tail
	// keep their media. The boundary is stepped by LODStep like FoldMidLOD's,
	// so the prefix changes once per step, not every round. See mediastub.go.
	StubMediaOlderThan int
	// MediaReadTool is the tool name a media stub label tells the model to
	// call with a "media:<hex>" path: a files toolset's read tool
	// (Toolset.Name(files.Read)), wired to Session.MediaRef through
	// files.Config.MediaRef. "" → the label says "the read file tool".
	MediaReadTool string
}

// defaultLODHeadroom is the runway kept below budget when LODHeadroomTokens is
// unset — a rule of thumb: start reshaping with ~10k tokens to spare.
const defaultLODHeadroom = 10_000

// defaultLODStep is the LOD boundary step when LODStep is unset: about eight
// turns of (assistant, call, result), so a stub rewrite costs a cache miss once
// per eight turns instead of every turn.
const defaultLODStep = 24

// defaultLODHysteresisPct is LODHysteresisPct when unset; see there for why.
const defaultLODHysteresisPct = 50

// lodHysteresis is the band below target, in percent, that a sticky LOD
// boundary move aims under; 0 → the boundary is not sticky.
func (p ShaperPolicy) lodHysteresis() int {
	switch {
	case p.LODHysteresisPct == 0:
		return defaultLODHysteresisPct
	case p.LODHysteresisPct < 0:
		return 0
	}
	return min(p.LODHysteresisPct, 90)
}

func (p ShaperPolicy) lodStep() int {
	switch {
	case p.LODStep == 0:
		return defaultLODStep
	case p.LODStep < 1:
		return 1
	}
	return p.LODStep
}

// shapeTarget is the token ceiling the Shaper actually shapes to: the hard
// budget minus the headroom, so a restructure leaves runway. Falls back to the
// hard budget when the headroom would meet or exceed it (small budgets/tests).
func (p ShaperPolicy) shapeTarget() int {
	headroom := p.LODHeadroomTokens
	if headroom == 0 {
		headroom = defaultLODHeadroom
	}
	if headroom < 0 {
		headroom = 0
	}
	target := p.BudgetTokens - headroom
	if target <= 0 {
		return p.BudgetTokens
	}
	return target
}

// ShapeHint is what a Session learned from a prompt the endpoint refused as
// too large. It narrows the Shaper's limits for later builds; see limits.
type ShapeHint struct {
	// Window is the endpoint's own context size, or 0 when it did not say.
	Window int
	// Scale is real tokens per estimated token, from the refused prompt, or 0
	// when unknown. Above 1 the estimator undercounts and limits shrink by it.
	Scale float64
}

type shapeHintKey struct{}

// WithShapeHint carries h to the Shaper through ctx, like the compaction sinks:
// the ContextBuilder signature stays as it is.
func WithShapeHint(ctx context.Context, h ShapeHint) context.Context {
	return context.WithValue(ctx, shapeHintKey{}, h)
}

// limits is the budget and shape target for this build, in estimator units:
// the policy's, narrowed by a ShapeHint in ctx. A window the endpoint reported
// caps the budget (and gives an unbudgeted Shaper one: the endpoint has now
// said how big the window is), and a Scale above 1 shrinks both by the
// estimator's measured undercount.
func (sh *Shaper) limits(ctx context.Context) (budget, target int) {
	p := sh.Policy
	h, _ := ctx.Value(shapeHintKey{}).(ShapeHint)
	if h.Window > 0 {
		if wb := Budget(h.Window, DefaultOutputReservePct); p.BudgetTokens <= 0 || wb < p.BudgetTokens {
			p.BudgetTokens = wb
		}
	}
	if h.Scale > 1 && p.BudgetTokens > 0 {
		p.BudgetTokens = int(float64(p.BudgetTokens) / h.Scale)
	}
	if p.BudgetTokens <= 0 {
		return 0, 0
	}
	return p.BudgetTokens, p.shapeTarget()
}

// Shaper builds the LLM message list with a three-step algorithm:
//
//  0. pristine tail: the last N text messages + M tool-call exchanges are
//     always included verbatim regardless of size.
//  1. LOD render: older entries whose content exceeds the policy threshold
//     get truncated stubs (entry-id pointer + head). No writes — pure
//     render-time transformation; the source entry stays intact.
//  2. Compaction: if LOD-truncated context still exceeds budget, summarize
//     the oldest contiguous prefix of "older" entries into a compaction
//     marker via Store.Compact. Build re-runs with the marker substituted.
type Shaper struct {
	Store    Store
	Runner   LLMRunner
	Estimate TokenEstimator
	Policy   ShaperPolicy
	// SpanPrefix names the span namespace (default "agent"): the build span
	// is "<prefix>.Shaper.Build". A host sets this to keep its labels stable.
	SpanPrefix string
	Tracer     Tracer // optional; nil = no spans
	// ToolLOD says which end of a truncated result each tool answers at.
	//
	// Keyed by tool name; absent means LODHead, which is right for the majority
	// (a file, a listing, a search). It is a property of the TOOL, known where
	// the tool is registered, so the shaper is told rather than guessing — and
	// it cannot ride on `llm.ToolDef`, which is the wire shape sent to the
	// provider.
	ToolLOD map[string]LODKeep

	// RenderCapStub supplies the text that REPLACES an entry the policy's
	// RenderCapChars capped at render time. It sees the entry as stored — whole
	// — so it can name where the full text is kept (a file, a ref) or re-render
	// it any way the caller likes. Return "" to fall back to the Shaper's own
	// marker (a "[capped …]" header plus the kept ends). nil = the marker.
	//
	// This is the seam a host uses to retire its own pre-fold entry rewriting:
	// the stored session stays whole and the cap happens on the way out.
	RenderCapStub func(e Entry) string

	// Pause, if set, is called before the compaction LLM call and returns the
	// resume func. A host uses it to STOP the turn's budget clock for the
	// duration of the summarize call: compaction is bookkeeping, not model
	// work, so it must not burn the turn's time budget. Without this, a slow
	// endpoint + a long compaction can run the turn past its budget MID-fold,
	// cancelling the compaction worker with a bare "context canceled" that
	// reads as a crash. nil = no pause (the call runs on the caller's context
	// and budget as-is).
	Pause func() (resume func())

	// SummaryOpts are the fold call's request options; nil sends none, and the
	// server's defaults decide. A host sets thinking off here: a summarizer that
	// thinks spends its budget before it writes, and on a server whose default
	// thinks, a fold cost thousands of reasoning tokens to write a few hundred.
	// The fold sends a copy with MaxTokens set from the summary budget.
	SummaryOpts *llm.ChatOpts

	// SummaryTokens sizes a fold's summary from the tokens being folded, the
	// tokens the prompt keeps beside the summary, and the build's target (0
	// for a fold that was asked for, not forced). nil = DefaultSummaryTokens.
	SummaryTokens func(folded, kept, target int) int

	// SummaryPrompt writes a fold's instructions from the task ("" when there
	// is none) and the budget in tokens; the numbered events follow it. nil =
	// DefaultSummaryPrompt. A host wraps the default to add to it, or writes
	// its own: what a summary must keep depends on what the host runs.
	SummaryPrompt func(task string, budget int) string
	// SummarySystem is the fold call's system message; "" =
	// DefaultSummarySystem.
	SummarySystem string

	// TaskFunc, when set, is the task at each fold and wins over Task: a
	// host's task changes during a session (a goal set, a plan revised, work
	// started), and a string set once goes stale.
	TaskFunc func() string

	// Task is what the session is FOR, shown to the summarizer on every fold.
	//
	// A fold sends only the oldest entries, and the summarizer was told nothing
	// else — so it judged what mattered by what was there, and one large early
	// tool result dominated the summary while the task it was read for went
	// unmentioned. The task is the measure of what to keep.
	//
	// Empty → Build falls back to the system prompt it was given, which is
	// where a host normally states the task. Compact has no system prompt, so
	// a host that forces folds sets this.
	Task string

	// Rehead, if set, is the host's own way to shrink the context, tried once
	// per Build just before a compaction fold — after the window has been
	// found over target even with LOD. With the sticky boundary
	// (LODHysteresisPct) it runs at a boundary move that LOD alone cannot
	// take to the low-water mark, which may be under target: the move breaks
	// the cache there anyway.
	//
	// It exists because a fold is the one moment the prompt prefix is
	// rewritten anyway: any other rewrite of earlier context breaks the
	// provider's prompt cache from that entry on, once per rewrite. A host that
	// knows some entries are redundant (a file read that a later, wider read
	// covers; a read made stale by an edit) replaces them here, through its
	// Store, and the cache is broken once for both. Rehead reports whether it
	// changed the context; when it did, Build re-reads the context and checks
	// the budget again, and the fold runs only if the window is still over.
	//
	// The host owns its errors: a re-heading that fails reports false and the
	// fold proceeds as it would have without one. nil = no re-heading, which is
	// the behavior before this field existed.
	Rehead func(ctx context.Context, sessionID string) (changed bool)

	// Index, if set, keeps each fold's subsumed entries searchable, with the
	// fold's summary as their description (see SessionIndex). A failed Put
	// does not undo the fold; it is reported in CompactionInfo.IndexErr.
	Index SessionIndex

	// SessionPrefix, when set, carries the session's own prefix into a
	// single-stage fold: the session's system prompt and tool definitions,
	// byte-identical to what the session sends on its normal rounds. The
	// provider caches that prefix, so a fold that reuses it spends its
	// uncached input only on the summary instruction.
	//
	// Set it to the session's EFFECTIVE system — the same string the turn is
	// built with, including any slot note the session appends — and the
	// session's tools. A staged fold (history larger than the window) keeps
	// the compaction worker's own prompt and does not use the prefix, because
	// a shrunk stage is not the session and would not match the cache.
	SessionPrefix SessionPrefix

	// OnFoldUsage, if set, receives each fold request's usage report as the
	// fold runs — once per model request, so a staged fold fires once per
	// stage. A nil usage is a request the endpoint did not report.
	//
	// The fold bypasses the session's chat loop, so without this its tokens
	// never reach the session's ledger (Session.usageTotal and friends), and
	// a host reporting cost from the ledger undercounts every compaction.
	// Session.AddFoldUsage is the sink to install.
	OnFoldUsage func(u *llm.Usage)

	// sent is what Build last returned per session; see lastRender.
	sent *sentLog
}

// lastRender is how Build rendered the request it last returned for a
// session: the entries as it read them, the pristine count and LOD flag
// render was called with, and the policy it read. A prefix fold renders its
// history from it, so the fold's bytes are the bytes the session sent, under
// whatever LOD, media stubs and caps the host had on: those depend on the
// whole context (the newest round, the latest pin, the stepped boundaries),
// not on the fold's cut.
//
// The entries are kept whole, not only their IDs: a host may rewrite an
// entry in place between the build that was sent and the fold, keeping its
// ID. dun's Rehead clips oversized entries in the store just before a fold
// (Phase 1b), so the session had sent "[truncated event_id=… len=11826 …]"
// (LOD over the original text) and a fold that re-read the store sent the
// clipped text instead, which is under the LOD threshold and renders whole:
// the bytes diverged at that entry and the cache missed (dun, 2026-12-08,
// 4 of 6 folds). The fold reads what was sent, not what the store holds now.
//
// cut.lodEnd is also the session's held LOD boundary (LODHysteresisPct): the
// next build stubs at least what this one stubbed, while the record matches.
type lastRender struct {
	entries []Entry
	cut     renderCut
	policy  ShaperPolicy
}

// sentLog holds one lastRender per session. A pointer on Shaper, so a
// shallow copy of a Shaper shares it and copies no lock.
type sentLog struct {
	mu sync.Mutex
	m  map[string]lastRender
}

var sentLogInit sync.Mutex

func (sh *Shaper) sentLog() *sentLog {
	sentLogInit.Lock()
	defer sentLogInit.Unlock()
	if sh.sent == nil {
		sh.sent = &sentLog{m: map[string]lastRender{}}
	}
	return sh.sent
}

// remember records the render Build is about to return for sessionID.
func (sh *Shaper) remember(sessionID string, entries []Entry, pristine int, lod bool) {
	sh.rememberCut(sessionID, entries, cutOf(len(entries), pristine, lod))
}

func (sh *Shaper) rememberCut(sessionID string, entries []Entry, cut renderCut) {
	l := sh.sentLog()
	l.mu.Lock()
	l.m[sessionID] = lastRender{entries: slices.Clone(entries), cut: cut, policy: sh.Policy}
	l.mu.Unlock()
}

// heldBoundary is the LOD boundary the session's last build sent, when that
// build's entries are still the head of entries; 0 otherwise (no build yet, a
// fold or a reorder since, a new process).
func (sh *Shaper) heldBoundary(sessionID string, entries []Entry) int {
	if r, ok := sh.lastSent(sessionID, entries); ok {
		return r.cut.lodEnd
	}
	return 0
}

// lastSent is the session's lastRender when its entries are still the head of
// entries (same IDs, same order); false otherwise (no build yet, a fold or a
// reorder since). Contents are not compared: an entry rewritten in place since
// renders from the record, as it was sent.
func (sh *Shaper) lastSent(sessionID string, entries []Entry) (lastRender, bool) {
	l := sh.sentLog()
	l.mu.Lock()
	r, ok := l.m[sessionID]
	l.mu.Unlock()
	if !ok || len(r.entries) == 0 || len(r.entries) > len(entries) {
		return lastRender{}, false
	}
	for i, e := range r.entries {
		if e.ID == "" || entries[i].ID != e.ID {
			return lastRender{}, false
		}
	}
	return r, true
}

// SessionPrefix is the session's prefix: its system prompt and tool
// definitions. A single-stage fold sends it byte-identically so the provider
// cache prefix stays warm; a staged fold ignores it.
type SessionPrefix struct {
	System string
	Tools  []llm.ToolDef
}

func (sh *Shaper) spanName(n string) string {
	p := sh.SpanPrefix
	if p == "" {
		p = "agent"
	}
	return p + "." + n
}

// Build is the ContextBuilder entry point. It reads the session's entries,
// then applies the pristine-tail + LOD + compaction phases.
func (sh *Shaper) Build(ctx context.Context, sessionID, system string) (msgs []llm.Message, err error) {
	sp, ctx := startSpan(sh.Tracer, ctx, sh.spanName("Shaper.Build"))
	sp.Set("session_id", sessionID).Set("budget_tokens", sh.Policy.BudgetTokens)
	defer func() {
		sp.Set("n_messages", len(msgs))
		if err != nil {
			sp.EndError(err)
		} else {
			sp.End()
		}
	}()
	if sh.Estimate == nil {
		sh.Estimate = Default()
	}

	// Unbudgeted: render and return. Every phase below compares against a token
	// ceiling, and with no ceiling there is nothing to compare — treating 0 as
	// the ceiling makes every build "over budget" and compacts on every turn.
	budget, target := sh.limits(ctx)
	if budget <= 0 {
		entries, err := sh.Store.Context(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		sortEntries(entries)
		pristineCount := classifyPristineCount(entries, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)
		sh.remember(sessionID, entries, pristineCount, sh.Policy.AlwaysLOD)
		return sh.render(entries, pristineCount, system, sh.Policy.AlwaysLOD), nil
	}

	if sh.Policy.lodHysteresis() > 0 && !sh.Policy.AlwaysLOD {
		return sh.buildSticky(ctx, sessionID, system, budget, target)
	}
	reheaded := false
	for attempt := 0; attempt < 4; attempt++ {
		entries, err := sh.Store.Context(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		sortEntries(entries)

		pristineCount := classifyPristineCount(entries, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)

		// Phase 0: pristine tail, normally rendered WITHOUT LOD. If we're under
		// target, DON'T touch the prefix — appending to the tail keeps the cached
		// prefix intact. AlwaysLOD forces LOD truncation from this phase on, so
		// oversized older entries are truncated every turn even under budget;
		// FoldMidLOD does the same at a stepped boundary once a fold happened.
		sentPC, sentLOD := sh.underTargetArgs(entries, pristineCount)
		messages := sh.render(entries, sentPC, system, sentLOD)
		before := sh.tokens(messages)
		if before <= target {
			sh.remember(sessionID, entries, sentPC, sentLOD)
			return messages, nil
		}
		// Phase 1: LOD. Truncate older oversized entries. If that fits the
		// target, we're done — LOD is cheaper + lossless-ish vs compaction.
		// The boundary is stepped (ShaperPolicy.LODStep): the smallest step at
		// which the stubbed history fits, then the exact tail edge. It only
		// grows with the history, so between steps the prefix is append-only.
		olderEnd := len(entries) - pristineCount
		step := sh.Policy.lodStep()
		for b := sh.Policy.lodBoundary(olderEnd); ; b += step {
			if b > olderEnd {
				b = olderEnd
			}
			if b == 0 && olderEnd > 0 {
				continue // nothing stubbed: the render measured above
			}
			messages = sh.render(entries, len(entries)-b, system, true)
			sentPC, sentLOD = len(entries)-b, true
			if sh.tokens(messages) <= target {
				sh.remember(sessionID, entries, sentPC, sentLOD)
				return messages, nil
			}
			if b == olderEnd {
				break
			}
		}

		// Phase 1b: the host's re-heading, once, before any fold. It does not
		// spend an attempt: the attempts bound folds, and this is not one.
		if sh.Rehead != nil && !reheaded {
			reheaded = true
			if sh.Rehead(ctx, sessionID) {
				attempt--
				continue
			}
		}

		// Phase 2: compaction. Fold the oldest contiguous prefix of "older"
		// entries into a summary marker. If nothing summarizable remains, return
		// what we have.
		// The system prompt counts toward the fold decision (it is sent), but
		// the fold reports conversation tokens only, so TokensBefore and
		// TokensAfter are on one basis.
		sysTokens := 0
		if system != "" {
			sysTokens = messageTokens(sh.Estimate, messages[0])
		}
		if sh.Policy.NoFold {
			sh.remember(sessionID, entries, sentPC, sentLOD)
			return messages, nil
		}
		info, didCompact, err := sh.compactOldest(ctx, sessionID, before, sysTokens, target, budget, sh.taskOr(system))
		if err != nil {
			return nil, err
		}
		if !didCompact {
			sh.remember(sessionID, entries, sentPC, sentLOD)
			return messages, nil
		}
		// Surface the compaction (summary + meta) to whoever installed a sink —
		// the Session records it into TurnResult + fires OnCompactionComplete.
		reportCompaction(ctx, info)

		// Loop: Context picks up the marker in place of the subsumed rows and
		// we re-check budget.
	}
	return nil, fmt.Errorf("agent/shaper: compaction did not converge in 4 attempts")
}

// buildSticky is Build's budgeted ladder with a sticky LOD boundary
// (ShaperPolicy.LODHysteresisPct): hold the boundary the session last sent;
// over target, move it far enough to reach the low-water mark; then Rehead,
// then a fold, as Build's phases 1b and 2.
//
// Every rule that renders differently by position holds still between moves:
// LOD stops at the held boundary, the render cap at the larger of it and the
// stepped tail edge (lodBoundary), media at its own stepped boundary
// (mediaBoundary). So between moves a build's messages are the previous
// build's plus what was appended. The exceptions are a host's own: a pin that
// moves to a newer user entry, reasoning dropped at a new user turn
// (ReplayTurn), an entry the host rewrote in the store.
func (sh *Shaper) buildSticky(ctx context.Context, sessionID, system string, budget, target int) ([]llm.Message, error) {
	low := target - target*sh.Policy.lodHysteresis()/100
	reheaded := false
	// moving: this build found the held render over target. A Rehead re-reads
	// the context; the build then aims at the low-water mark, not the target,
	// so the move is not cut short by what the Rehead freed.
	moving := false
	for attempt := 0; attempt < 4; attempt++ {
		entries, err := sh.Store.Context(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		sortEntries(entries)
		pristineCount := classifyPristineCount(entries, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)
		olderEnd := len(entries) - pristineCount

		// The under-target render (FoldMidLOD's stepped stubs once folded),
		// with the held boundary on top: never fewer stubs than last build.
		pc, lod := sh.underTargetArgs(entries, pristineCount)
		cut := cutOf(len(entries), pc, lod)
		cut.capEnd = sh.Policy.lodBoundary(cut.capEnd)
		if held := min(sh.heldBoundary(sessionID, entries), olderEnd); held > cut.lodEnd {
			cut.lodEnd = held
		}
		cut.capEnd = max(cut.capEnd, cut.lodEnd)
		messages := sh.renderAt(entries, cut, system)
		limit := target
		if moving {
			limit = low
		}
		if sh.tokens(messages) <= limit {
			sh.rememberCut(sessionID, entries, cut)
			return messages, nil
		}
		moving = true

		// Move: the nearest boundary at which the prompt is at the low-water
		// mark, else every entry older than the pristine tail.
		cut, messages = sh.lodMove(entries, cut, olderEnd, system, low)
		n := sh.tokens(messages)
		if n <= low {
			sh.rememberCut(sessionID, entries, cut)
			return messages, nil
		}
		// LOD cannot make the room: the host's re-heading, once, at the same
		// build as the move, so both rewrites cost one cache break.
		if sh.Rehead != nil && !reheaded {
			reheaded = true
			if sh.Rehead(ctx, sessionID) {
				attempt--
				continue
			}
		}
		if n <= target || sh.Policy.NoFold {
			sh.rememberCut(sessionID, entries, cut)
			return messages, nil
		}

		// Fold. TokensBefore is the under-target render's, as Build's.
		before := sh.tokens(sh.render(entries, pc, system, lod))
		sysTokens := 0
		if system != "" {
			sysTokens = messageTokens(sh.Estimate, messages[0])
		}
		info, didCompact, err := sh.compactOldest(ctx, sessionID, before, sysTokens, target, budget, sh.taskOr(system))
		if err != nil {
			return nil, err
		}
		if !didCompact {
			sh.rememberCut(sessionID, entries, cut)
			return messages, nil
		}
		reportCompaction(ctx, info)
		// The fold rewrote the head: the record no longer matches, the
		// boundary starts over, and the folded render is judged by the target.
		moving = false
	}
	return nil, fmt.Errorf("agent/shaper: compaction did not converge in 4 attempts")
}

// lodMove moves cut's LOD boundary forward (never back) to the smallest one in
// (cut.lodEnd, olderEnd] whose render is at most low tokens, or to olderEnd
// when none is. The render cap follows it. Returns the cut and its render.
func (sh *Shaper) lodMove(entries []Entry, cut renderCut, olderEnd int, system string, low int) (renderCut, []llm.Message) {
	at := func(b int) (renderCut, []llm.Message) {
		c := cut
		c.lodEnd, c.capEnd = b, max(cut.capEnd, b)
		return c, sh.renderAt(entries, c, system)
	}
	lo, hi := cut.lodEnd+1, olderEnd
	if lo > hi {
		return at(cut.lodEnd)
	}
	bestCut, best := at(hi)
	if sh.tokens(best) > low {
		return bestCut, best
	}
	// Stubbing more never adds tokens, so the fitting boundaries are a suffix
	// of the range: binary search, a render per probe, only at a move.
	for lo < hi {
		mid := (lo + hi) / 2
		c, m := at(mid)
		if sh.tokens(m) <= low {
			hi, bestCut, best = mid, c, m
		} else {
			lo = mid + 1
		}
	}
	return bestCut, best
}

// compactOldest folds the oldest contiguous prefix of non-pristine entries into
// a single compaction marker: it loads + sorts the session's entries, classifies
// the pristine tail under the policy, collects the summarizable older entries
// (skipping any existing KindCompaction markers so a marker is never
// re-summarized), summarizes them, and records the marker via Store.Compact at
// the latest CreatedAt among the subsumed rows (so the marker sits chrono-
// logically where those events were, not at wall-clock now).
//
// Returns (info, didCompact, err). didCompact is false with a zero
// CompactionInfo — NOT an error — when there is nothing summarizable (only the
// pristine tail remains, or every older entry is already a marker). This is the
// single implementation shared by Build's Phase 2 and the public Compact.
// tokensBefore/target are what the CALLER measured, passed in rather than
// recomputed: Build already rendered the window to decide a fold was needed, and
// re-measuring here would report a different number than the one that triggered
// it. CompactionStart carries it as measured; CompactionInfo carries it less
// sysTokens (the caller's system message), on the same basis as TokensAfter.
// Zero from a caller that has no measurement (the public Compact) means it is
// measured here, without the system prompt.
//
// window is the budget the fold call itself must fit, in estimator units; 0
// leaves the fold input unbounded (an unbudgeted Shaper).
func (sh *Shaper) compactOldest(ctx context.Context, sessionID string, tokensBefore, sysTokens, target, window int, task string) (CompactionInfo, bool, error) {
	if sh.Estimate == nil {
		sh.Estimate = Default()
	}
	entries, err := sh.Store.Context(ctx, sessionID)
	if err != nil {
		return CompactionInfo{}, false, err
	}
	sortEntries(entries)
	pristineCount := classifyPristineCount(entries, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)
	pristineCount = sh.foldKeep(entries, pristineCount, sysTokens, target)

	olderEnd := len(entries) - pristineCount
	if olderEnd <= 0 {
		return CompactionInfo{}, false, nil
	}

	pinned := sh.pins(entries)
	var subsumed []Entry
	var foldable []Entry // what the summarizer reads: the older entries but the pinned one
	var fresh []Entry    // the subsumed entries that are not markers
	// The prefix request renders the session's entries as its rounds do, the
	// pinned ones included in their place; view.at maps foldable back to them.
	view := sh.sessionView(sessionID, entries, olderEnd)
	for i := 0; i < olderEnd; i++ {
		if pinned.has(i) {
			continue // the subject and the latest ask stay verbatim
		}
		view.at = append(view.at, i)
		foldable = append(foldable, entries[i])
		subsumed = append(subsumed, entries[i])
		if entries[i].Kind != KindCompaction {
			fresh = append(fresh, entries[i])
		}
	}
	// A marker beside nothing new is already as small as it gets. A marker
	// beside new entries is read by the summarizer, so the new summary carries
	// it and it is subsumed with them: one marker remains, not one per fold.
	if len(fresh) == 0 {
		return CompactionInfo{}, false, nil
	}

	before := sh.tokens(sh.render(entries, pristineCount, "", false))
	// The summary's size follows the fold: what is folded, and what stays
	// beside it. A fixed 500 tokens was a twentieth of a 10k fold and a
	// two-hundred-and-fortieth of a 120k one.
	folded := sh.tokens(sh.render(subsumed, 0, "", false))
	if tokensBefore == 0 {
		tokensBefore, sysTokens = before, 0
	}
	whole := tokensBefore
	sizeFor := sh.SummaryTokens
	if sizeFor == nil {
		sizeFor = DefaultSummaryTokens
	}
	budget := sizeFor(folded, max(whole-folded, 0), target)

	// Announced only now: everything above can still decide there is nothing to
	// fold, and a start with no matching completion is worse than no start.
	startedAt := time.Now()
	reportCompactionStart(ctx, CompactionStart{
		SessionID:    sessionID,
		TokensBefore: tokensBefore,
		Target:       target,
		Subsuming:    len(fresh),
		At:           startedAt,
	})

	// The key the session's rounds send right now: session id + the newest
	// marker in the history being folded (the new marker does not exist yet).
	// Same derivation as Session.streamChat, so the prefix fold is routed to
	// the slot that holds the session's prefix.
	newest := ""
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == KindCompaction {
			newest = entries[i].ID
			break
		}
	}
	summary, err := sh.summarizeFrom(ctx, foldable, view, task, budget, window, promptCacheKey(sessionID, newest))
	if err != nil {
		return CompactionInfo{}, false, fmt.Errorf("agent/shaper: summarize: %w", err)
	}

	// Place the marker at the latest CreatedAt among the subsumed rows so it
	// sits chronologically where those events were — not at wall-clock now.
	// Otherwise the marker (older history) floats to the end and the pristine
	// tail reorders behind it.
	markerCreatedAt := int64(0)
	for _, e := range entries[:olderEnd] {
		if e.CreatedAt > markerCreatedAt {
			markerCreatedAt = e.CreatedAt
		}
	}
	marker := Entry{
		ID:        NewID(),
		Kind:      KindCompaction,
		Content:   summary,
		CreatedAt: markerCreatedAt,
	}
	if err := sh.Store.Compact(ctx, sessionID, Compaction{Marker: marker, Subsumes: subsumed}); err != nil {
		return CompactionInfo{}, false, fmt.Errorf("agent/shaper: compact: %w", err)
	}
	// After the fold has applied: what was deleted from the transcript is kept
	// in the index, under the marker that replaced it.
	indexErr := PutSpan(ctx, sh.Index, SessionDocFold, "fold-"+marker.ID, "", summary, fresh)

	info := CompactionInfo{
		MarkerID:      marker.ID,
		Summary:       summary,
		SubsumedCount: len(fresh),
		TokensBefore:  max(tokensBefore-sysTokens, 0),
		Duration:      time.Since(startedAt),
		IndexErr:      indexErr,
	}
	var pinnedIDs map[string]bool
	for i := 0; i < olderEnd; i++ {
		if pinned.has(i) {
			if pinnedIDs == nil {
				pinnedIDs = map[string]bool{}
			}
			pinnedIDs[entries[i].ID] = true
		}
	}
	if afterEntries, err := sh.Store.Context(ctx, sessionID); err == nil {
		sortEntries(afterEntries)
		sh.measureAfter(&info, afterEntries, pinnedIDs)
	}
	return info, true, nil
}

// measureAfter fills the fold's after-numbers from the store AFTER
// Store.Compact, all from one render: the one the next build sends.
//
// WHY one store: the entries loaded before the summary call are a snapshot.
// The summary call is slow, and anything that removes entries while it runs (a
// second fold, a host's drop) leaves that snapshot describing entries that are
// no longer sent; a kept count measured on it was larger than the whole window
// after (dun: "kept 54.4k, after 48.6k"). The post-compact store is what the
// next build reads, so every number is measured there.
//
// WHY the under-target render: a fold lands under target, and a build under
// target sends without LOD (unless AlwaysLOD or FoldMidLOD stubs its older
// part). Measuring with LOD forced reported fewer tokens than were sent.
//
// The parts are attributed per rendered message: the marker and the pinned
// entries each render as their own message, and KeptTokens is the rest, so
// SummaryTokens + PinnedTokens + KeptTokens == TokensAfter exactly. A pinned
// user entry that renders folded into a tool result (FoldUserIntoToolResult)
// has no message of its own; its tokens stay in KeptTokens.
func (sh *Shaper) measureAfter(info *CompactionInfo, after []Entry, pinnedIDs map[string]bool) {
	pc := classifyPristineCount(after, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)
	msgs := sh.underTarget(after, pc, "")
	info.TokensAfter = sh.tokens(msgs)
	kept := len(after)
	for _, e := range after {
		switch {
		case e.ID == info.MarkerID:
			kept--
			info.SummaryTokens += messageTokens(sh.Estimate, renderEntry(e, e.Content, sh.Policy.VerbatimToolResults, sh.Policy.ToolFormat))
		case pinnedIDs[e.ID]:
			kept--
			m := renderEntry(e, e.Content, sh.Policy.VerbatimToolResults, sh.Policy.ToolFormat)
			if hasMessage(msgs, m) {
				info.PinnedTokens += messageTokens(sh.Estimate, m)
			}
		}
	}
	info.KeptCount = kept
	info.KeptTokens = info.TokensAfter - info.SummaryTokens - info.PinnedTokens
}

// hasMessage reports whether m is one of msgs as rendered: a user entry
// folded into a tool result has no message of its own.
func hasMessage(msgs []llm.Message, m llm.Message) bool {
	for _, x := range msgs {
		if x.Role == m.Role && x.Content == m.Content && len(x.Parts) == len(m.Parts) {
			return true
		}
	}
	return false
}

// foldKeep is how many of the newest entries a fold keeps verbatim: floor (the
// pristine tail) without Policy.FoldKeepPct or a target, else the most whose
// rebuilt prompt fits FoldKeepPct of target, never fewer than floor. The prefix
// is the caller's system message (sysTokens); the summary is reserved at its
// largest cap, so the band holds whatever size the summary comes out. The
// rebuilt prompt is rendered as the next build under target renders it:
// without LOD, or with FoldMidLOD's stubs (a marker will be in the context),
// so with FoldMidLOD the band holds more entries.
func (sh *Shaper) foldKeep(entries []Entry, floor, sysTokens, target int) int {
	if sh.Policy.FoldKeepPct <= 0 || target <= 0 || floor >= len(entries) {
		return floor
	}
	room := target*sh.Policy.FoldKeepPct/100 - sysTokens - SummaryCap(SummaryMaxTokens)
	pinned := sh.pins(entries)
	// midLOD: the next build stubs below a stepped boundary (underTarget), so the
	// band is measured that way. AlwaysLOD wins over FoldMidLOD there, and the
	// band ignores it, as it did before FoldMidLOD.
	midLOD := sh.Policy.FoldMidLOD && !sh.Policy.AlwaysLOD
	keptFor := func(k int) []Entry {
		var kept []Entry
		marked := false
		for i, e := range entries {
			if midLOD && !marked && i >= len(entries)-k {
				// Where the marker will be: it counts toward the stepped
				// boundary, and it switches FoldMidLOD on. Its content is in
				// the SummaryCap reserve.
				kept = append(kept, Entry{Kind: KindCompaction})
				marked = true
			}
			if i >= len(entries)-k || pinned.has(i) {
				kept = append(kept, e)
			}
		}
		return kept
	}
	pristine := func(kept []Entry) int {
		return classifyPristineCount(kept, sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls)
	}
	fits := func(k int) bool {
		kept := keptFor(k)
		if !midLOD {
			return sh.tokens(sh.render(kept, len(kept), "", false)) <= room
		}
		return sh.tokens(sh.underTarget(kept, pristine(kept), "")) <= room
	}
	// plateau is k's LOD step: the next build stubs plateau*LODStep entries.
	// Without midLOD there is one plateau and nothing is stubbed.
	step := sh.Policy.lodStep()
	plateau := func(k int) int {
		if !midLOD {
			return 0
		}
		kept := keptFor(k)
		return sh.Policy.lodBoundary(len(kept)-pristine(kept)) / step
	}
	// first is the smallest k at or above floor on plateau j or a later one.
	first := func(j int) int {
		lo, hi := floor, len(entries)-1
		for lo < hi {
			m := (lo + hi) / 2
			if plateau(m) >= j {
				hi = m
			} else {
				lo = m + 1
			}
		}
		return lo
	}
	// With midLOD a k is judged by its widened kept part (keepCallsWithResults,
	// below). A band edge whose widening overshoots falls back to the floor,
	// and with stubs the edge sits on a cliff: one entry wider can be a
	// verbatim result where the narrower one was a stub.
	search := fits
	if midLOD {
		search = func(k int) bool { return fits(keepCallsWithResults(entries, k)) }
	}
	lo, hi := floor, len(entries)-1
	if lo > hi || !fits(lo) {
		return floor
	}
	// Within one plateau the kept size only grows with k. At the next plateau
	// it drops: a step of entries becomes stubs. So the largest k that fits is
	// on the last plateau whose first k fits (those first sizes grow with the
	// plateau too), and then the largest k on it, both by halving.
	if jf, jmax := plateau(floor), plateau(hi); jmax > jf {
		a, b := jf, jmax
		for a < b {
			m := (a + b + 1) / 2
			if search(first(m)) {
				a = m
			} else {
				b = m - 1
			}
		}
		if a > jf {
			lo = first(a)
		}
		if a < jmax {
			hi = first(a+1) - 1
		}
	}
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if search(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	// Widening for the calls can overshoot the band: then the floor stands.
	k := keepCallsWithResults(entries, lo)
	if !fits(k) {
		return floor
	}
	// The fold must still have something new to fold; otherwise it folds what
	// it would have without the band.
	for i := 0; i < len(entries)-k; i++ {
		if !pinned.has(i) && entries[i].Kind != KindCompaction {
			return k
		}
	}
	return floor
}

// Compact forces a compaction fold NOW, regardless of budget — the manual
// counterpart to the implicit folds Build performs under budget pressure. It
// summarizes the oldest contiguous prefix of non-pristine entries into a marker
// (via compactOldest) and returns (info, didCompact, err). When only pristine
// entries remain (nothing summarizable), it returns (zero, false, nil): no
// marker written, no error — so calling it repeatedly is safe and idempotent-ish
// once history is fully folded. Hosts use this to force a deterministic fold
// (e.g. a benchmark that must exercise history compaction, then measure recall).
func (sh *Shaper) Compact(ctx context.Context, sessionID string) (CompactionInfo, bool, error) {
	// No measured trigger: this fold was asked for, not forced by a budget, so
	// there is no "tokens before" that caused it and no target it is aiming at.
	return sh.compactOldest(ctx, sessionID, 0, 0, 0, sh.Policy.BudgetTokens, sh.taskOr(""))
}

// taskOr is the task a fold is judged against: the host's, else the system
// prompt the turn was built with.
func (sh *Shaper) taskOr(system string) string {
	if sh.TaskFunc != nil {
		if t := sh.TaskFunc(); t != "" {
			return t
		}
	}
	if sh.Task != "" {
		return sh.Task
	}
	return system
}

// pinSet is the indexes PinFirstUser and PinLatestUser keep verbatim; -1 for
// a pin that is off or names no entry.
type pinSet struct{ first, latest int }

func (p pinSet) has(i int) bool { return i >= 0 && (i == p.first || i == p.latest) }

// pins finds the first and the latest KindUser entry, each only when its
// policy asks for it.
func (sh *Shaper) pins(entries []Entry) pinSet {
	p := pinSet{first: -1, latest: -1}
	for i, e := range entries {
		if e.Kind != KindUser {
			continue
		}
		if sh.Policy.PinFirstUser && p.first < 0 {
			p.first = i
		}
		if sh.Policy.PinLatestUser {
			p.latest = i
		}
	}
	return p
}

// classifyPristineCount returns the number of trailing entries that qualify
// as the pristine tail under the policy.
func classifyPristineCount(entries []Entry, maxMessages, maxToolCalls int) int {
	if maxMessages < 0 {
		maxMessages = 0
	}
	if maxToolCalls < 0 {
		maxToolCalls = 0
	}
	msgs, tools := 0, 0
	count := 0
	for i := len(entries) - 1; i >= 0; i-- {
		switch entries[i].Kind {
		case KindUser, KindAssistant:
			if msgs < maxMessages {
				msgs++
				count++
				continue
			}
			return keepCallsWithResults(entries, count)
		case KindToolCall, KindToolResult:
			if tools < maxToolCalls {
				tools++
				count++
				continue
			}
			return keepCallsWithResults(entries, count)
		case KindCompaction:
			// Markers are already compressed; always pass through.
			count++
		default:
			// Notifications / system entries — count toward neither budget
			// but stay in the tail.
			count++
		}
	}
	return keepCallsWithResults(entries, count)
}

// keepCallsWithResults widens a tail so no result in it has its call outside it.
// A fold that summarized the call and kept the result leaves a tool message with
// no tool_call before it, and a provider rejects the request. Widening keeps the
// pair verbatim; it can only keep more, never fold more. An entry with no
// ToolCallID cannot be paired and is left as classified.
func keepCallsWithResults(entries []Entry, count int) int {
	calls := map[string]int{}
	for i, e := range entries {
		if e.Kind == KindToolCall && e.ToolCallID != "" {
			calls[e.ToolCallID] = i
		}
	}
	start := len(entries) - count
	for i := len(entries) - 1; i >= start; i-- {
		if entries[i].Kind != KindToolResult {
			continue
		}
		if c, ok := calls[entries[i].ToolCallID]; ok && c < start {
			start = c
		}
	}
	return len(entries) - start
}

// render builds the llm.Message list. When lod is true, entries outside the
// pristine tail get LOD-truncated content.
func (sh *Shaper) render(entries []Entry, pristineCount int, system string, lod bool) []llm.Message {
	return sh.renderAt(entries, cutOf(len(entries), pristineCount, lod), system)
}

// renderAt is render at an explicit cut.
func (sh *Shaper) renderAt(entries []Entry, cut renderCut, system string) []llm.Message {
	prepared, contentOf := sh.renderPrepCut(entries, cut)
	return groupMessages(system, prepared, contentOf, sh.Policy.renderOptions())
}

// renderCut says where each of render's whole-context rules stops. render's
// (pristineCount, lod) is the cut whose three ends are all the pristine tail
// edge (lodEnd 0 without lod); a sticky build (LODHysteresisPct) holds lodEnd
// and capEnd short of it, so they do not move with the tail every round.
type renderCut struct {
	// pristine is the newest entries the media boundary stops at.
	pristine int
	// lodEnd: entries before it over LODTruncateAboveChars are LOD-stubbed.
	lodEnd int
	// capEnd: entries before it are capped at RenderCapChars.
	capEnd int
}

// cutOf is render's cut for (pristine, lod) over n entries.
func cutOf(n, pristine int, lod bool) renderCut {
	c := renderCut{pristine: pristine, capEnd: n - pristine}
	if lod {
		c.lodEnd = n - pristine
	}
	return c
}

// renderPrep is render less the grouping: the entries as the renderer reads
// them (media stubbed, call arguments capped) and the content of each. Every
// whole-context rule is decided here, from all of entries; grouping a head of
// prepared with contentOf is the head of render's messages (the order is a
// pure function of the entries), which the prefix fold relies on.
func (sh *Shaper) renderPrep(entries []Entry, pristineCount int, lod bool) ([]Entry, func(i int, e Entry) string) {
	return sh.renderPrepCut(entries, cutOf(len(entries), pristineCount, lod))
}

// renderPrepCut is renderPrep at an explicit cut.
func (sh *Shaper) renderPrepCut(entries []Entry, cut renderCut) ([]Entry, func(i int, e Entry) string) {
	olderEnd := len(entries) - cut.pristine
	pinned := sh.pins(entries)
	// What each result was ASKED. The arguments live on the call and the
	// truncation happens on the result, so a stub cannot see them without this.
	//
	// A stub says what it replaced — "[truncated event_id=… len=191623]" — and
	// the head that follows is the top of whatever came back, which for a file
	// is its first lines and for a listing is an arbitrary few. What it never
	// said is what the session was LOOKING for, which is the thing it needs
	// forty rounds later. The arguments answer that for free: the model already
	// wrote them, they are already in the log, and `{"pattern":"func TestD1"}`
	// is the purpose of that call in compressed form.
	askedBy := map[string]string{}
	for _, e := range entries {
		if e.Kind == KindToolCall && e.ToolCallID != "" {
			askedBy[e.ToolCallID] = e.Content
		}
	}
	entries = sh.stubMedia(entries, olderEnd, pinned)
	if n := sh.Policy.RenderCapChars; n > 0 {
		// Tool-call arguments are the one content the message renderer reads
		// straight from the entry (toToolCall), so the cap must also land on
		// the entries handed to the renderer, not only on contentOf's result.
		entries = sh.capToolCallArgs(entries, cut.capEnd, pinned, n)
	}
	return entries, func(i int, e Entry) string {
		content := e.Content
		if pinned.has(i) {
			return content
		}
		if e.Kind == KindCompaction {
			// A marker is the only record of what it folded; cutting it loses
			// that for good, and SummaryMaxTokens already bounds it.
			return content
		}
		if i < cut.lodEnd && len(content) > sh.Policy.LODTruncateAboveChars && sh.Policy.LODTruncateAboveChars > 0 {
			content = sh.stub(e, sh.Policy.LODTruncateAboveChars, askedBy[e.ToolCallID])
		} else if n := sh.Policy.MaxToolResultChars; n > 0 && e.Kind == KindToolResult && len(content) > n {
			// Not aged out and not under LOD — the preserved tail. Bounded
			// anyway, because "recent" is not a reason to be unbounded.
			content = sh.stub(e, n, askedBy[e.ToolCallID])
		}
		if n := sh.Policy.RenderCapChars; n > 0 && i < cut.capEnd && len(content) > n {
			// The render-time cap: EVERY entry outside the newest round,
			// tool-call arguments and assistant text included. Render-time and
			// stateless — the stored entry stays whole.
			content = sh.capEntry(e, content)
		}
		return content
	}
}

// lodBoundary is the stepped LOD boundary for olderEnd entries older than the
// pristine tail: olderEnd rounded down to a multiple of LODStep.
func (p ShaperPolicy) lodBoundary(olderEnd int) int {
	step := p.lodStep()
	return olderEnd / step * step
}

// underTarget is the render a build sends when it is under target (phase 0).
// Without AlwaysLOD or FoldMidLOD that is every entry verbatim. AlwaysLOD
// stubs everything older than the pristine tail. FoldMidLOD, once the context
// holds a marker, stubs what is older than the stepped boundary, as phase 1's
// first step does. A fold measures TokensAfter with this, so the number is
// what the next build sends.
func (sh *Shaper) underTarget(entries []Entry, pristineCount int, system string) []llm.Message {
	pc, lod := sh.underTargetArgs(entries, pristineCount)
	return sh.render(entries, pc, system, lod)
}

// underTargetArgs is the pristine count and LOD flag underTarget renders with.
func (sh *Shaper) underTargetArgs(entries []Entry, pristineCount int) (int, bool) {
	if sh.Policy.AlwaysLOD || !sh.Policy.FoldMidLOD || !hasMarker(entries) {
		return pristineCount, sh.Policy.AlwaysLOD
	}
	return len(entries) - sh.Policy.lodBoundary(len(entries)-pristineCount), true
}

func hasMarker(entries []Entry) bool {
	for _, e := range entries {
		if e.Kind == KindCompaction {
			return true
		}
	}
	return false
}

// renderOptions is the policy's share of the rendering knobs.
func (p ShaperPolicy) renderOptions() RenderOptions {
	return RenderOptions{ToolFormat: p.ToolFormat, VerbatimToolResults: p.VerbatimToolResults,
		FoldUserIntoToolResult: p.FoldUserIntoToolResult, ReplayReasoning: p.ReplayReasoning}
}

// stub truncates one entry, keeping the end of it this tool's answers live at.
func (sh *Shaper) stub(e Entry, maxChars int, asked string) string {
	keep := LODHead
	if k, ok := sh.ToolLOD[e.ToolName]; ok {
		keep = k
	}
	return lodStub(e, maxChars, keep, e.ToolName, asked)
}

// lodStub replaces content with a short excerpt + a pointer back to the source
// entry so a future read-truncated-field tool call can fetch the full version.
//
// WHICH excerpt is the tool's business, not the shaper's. A file read is
// answered at the top; a test run puts its first failures at the top and its
// verdict at the BOTTOM, so a head-only stub of a suite drops the one line that
// says whether it passed — a known defect since 2026-09-06, deliberately not
// gold-plated then and closed here.
func lodStub(e Entry, maxChars int, keep LODKeep, tool, asked string) string {
	body, n := e.Content, maxChars/2
	if n < 100 {
		n = 100
	}
	var excerpt string
	switch {
	case len(body) <= n:
		excerpt = body
	case keep == LODTail:
		excerpt = "…\n" + cutRunes(body[len(body)-n:], true)
	case keep == LODEnds:
		// Half each end. The elision says how much went, so a model can tell a
		// gap from a join.
		h := n / 2
		excerpt = cutRunes(body[:h], false) +
			fmt.Sprintf("\n… %d characters …\n", len(body)-2*h) +
			cutRunes(body[len(body)-h:], true)
	default:
		excerpt = cutRunes(body[:n], false) + "\n…"
	}
	head := fmt.Sprintf("[truncated event_id=%s len=%d", e.ID, len(e.Content))
	if tool != "" {
		head += " · " + tool
	}
	if asked != "" {
		head += " " + oneLine(asked, 200)
	}
	return head + "]\n" + excerpt
}

// capToolCallArgs caps the arguments of tool-call entries outside the newest
// round in the entries handed to the renderer. Tool-call arguments reach the
// wire through toToolCall, which reads the entry itself, so a cap applied
// only inside contentOf would not reach them. Nothing is written back: the
// slice is copied and strings are immutable, so the stored session stays whole.
// Pinned entries and entries inside the pristine tail are left alone.
func (sh *Shaper) capToolCallArgs(entries []Entry, olderEnd int, pinned pinSet, n int) []Entry {
	out := entries
	copied := false
	for i, e := range entries {
		if e.Kind != KindToolCall || i >= olderEnd || pinned.has(i) || len(e.Content) <= n {
			continue
		}
		if !copied {
			out = make([]Entry, len(entries))
			copy(out, entries)
			copied = true
		}
		out[i].Content = sh.capEntry(e, e.Content)
	}
	return out
}

// capEntry caps one entry's rendered content at Policy.RenderCapChars: the
// caller's stub text when it supplied one (RenderCapStub, falling back to the
// marker when it returns ""), otherwise a "[capped …]" marker in the lodStub
// style with the ends Policy.RenderCapKeep names. The stored entry is never
// touched — this runs on the way out, so a fold's input stays whole and the
// session a later round reads is unchanged.
//
// A cap under 64 characters cannot carry a marker plus kept ends; the marker
// alone wins there.
func (sh *Shaper) capEntry(e Entry, content string) string {
	if sh.RenderCapStub != nil {
		if s := sh.RenderCapStub(e); s != "" {
			return s
		}
	}
	n := sh.Policy.RenderCapChars
	head := fmt.Sprintf("[capped event_id=%s len=%d", e.ID, len(content))
	if e.ToolName != "" {
		head += " · " + e.ToolName
	}
	if n < 64 {
		return head + "]"
	}
	head += "]\n"
	// -1: capExcerpt may land one byte over its budget after the elision
	// re-size; the rendered entry must fit the cap.
	return head + capExcerpt(content, n-len(head)-1, sh.Policy.RenderCapKeep)
}

// capExcerpt cuts content to budget characters, keeping the end the policy
// names. Unset or LODEnds keeps BOTH ends with a counted elision between them
// — the shape tool-call arguments and prose want, whose meaning is at both
// ends. The result is at most budget characters.
func capExcerpt(content string, budget int, keep LODKeep) string {
	if budget < 24 {
		budget = 24
	}
	switch keep {
	case LODHead:
		return cutRunes(content[:budget-2], false) + "\n…"
	case LODTail:
		return "…\n" + cutRunes(content[len(content)-(budget-2):], true)
	default:
		// Ends. The elision's own width depends on the counts, so size h
		// against a worst-case elision and re-size once against the real one.
		h := (budget - 40) / 2
		if h < 1 {
			h = 1
		}
		elide := fmt.Sprintf("\n… %d characters …\n", len(content)-2*h)
		if h2 := (budget - len(elide)) / 2; h2 >= 1 {
			h = h2
			elide = fmt.Sprintf("\n… %d characters …\n", len(content)-2*h)
		}
		return cutRunes(content[:h], false) + elide + cutRunes(content[len(content)-h:], true)
	}
}

// capRoundMessages is the Session-side render cap: assistant text and
// tool-call arguments outside the newest round (everything before the last
// user message) are cut to chars, keeping the ends keep names. The newest
// round — what the model is about to answer — renders whole, and tool results
// are left to MaxToolResultChars / truncateToolMessages. Storage is untouched:
// this runs on the built messages, after the fact.
func capRoundMessages(messages []llm.Message, chars int, keep LODKeep, stub func(m llm.Message) string) {
	lastUser := -1
	for i, m := range messages {
		if m.Role == "user" {
			lastUser = i
		}
	}
	if lastUser < 0 {
		// No user message at all: nothing is older than the newest round.
		return
	}
	capText := func(s string) string {
		if chars < 64 {
			// Too tight for a marker plus kept ends; the marker alone wins.
			return fmt.Sprintf("[capped len=%d]", len(s))
		}
		head := fmt.Sprintf("[capped len=%d]\n", len(s))
		return head + capExcerpt(s, chars-len(head)-1, keep)
	}
	for i := 0; i < lastUser; i++ {
		m := &messages[i]
		if m.Role != "assistant" {
			continue
		}
		if len(m.Content) > chars {
			orig := *m
			m.Content = capText(m.Content)
			if stub != nil {
				if s := stub(orig); s != "" {
					m.Content = s
				}
			}
		}
		for j := range m.ToolCalls {
			tc := &m.ToolCalls[j]
			if len(tc.Function.Arguments) > chars {
				tc.Function.Arguments = capText(tc.Function.Arguments)
			}
		}
	}
}

// cutRunes trims a byte slice back to a rune boundary — from the front when the
// cut was at the front, from the back otherwise. A cut mid-rune is invalid
// UTF-8, which some providers reject outright.
func cutRunes(s string, fromFront bool) string {
	for len(s) > 0 && !utf8.ValidString(s) {
		if fromFront {
			s = s[1:]
		} else {
			s = s[:len(s)-1]
		}
	}
	return s
}

// oneLine flattens a call's arguments onto the stub's header line.
func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = cutRunes(s[:max], false) + "…"
	}
	return s
}

// summarizeErr wraps a compaction failure so the jsonl says WHY the fold died,
// not just "context canceled". A cancelled context is inherited from the turn
// clock, so the same two words cover a real budget expiry, a deferred Stop()
// from a turn that already ended, and a user ctrl-C — all three read as an
// unexplained crash at the error site. The context's CAUSE distinguishes them
// when the clock set one (errTurnBudget); we carry it out so turnErr and the
// event log can name the decision rather than let "context canceled" masquerade
// as a transient fault.
func summarizeErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		cause := context.Cause(ctx)
		if cause != nil && !errors.Is(cause, context.Canceled) {
			return fmt.Errorf("agent/shaper: summarize: compaction aborted — %v (the turn's budget clock cancelled it)", cause)
		}
		return fmt.Errorf("agent/shaper: summarize: compaction aborted — %v (no turn-budget cause: ctrl-C, or the parent context went down)", ctxErr)
	}
	return err
}

// summarize calls the model on the oldest contiguous prefix of entries and
// asks for a concise summary. The returned text becomes the marker content.
//
// The task goes first, so the summarizer keeps what serves it rather than what
// was largest. The session after the fold still has its system prompt; what it
// loses is the history, so the summary must carry what the task needs from it.
// Summary sizes (DefaultSummaryTokens): a summary is about an eighth of what
// it folds, at least SummaryMinTokens and at most SummaryMaxTokens.
const (
	SummaryMinTokens = 500
	SummaryMaxTokens = 8192
	summaryShare     = 8
	// summaryRoomPct is the share of the target the rebuilt prompt may fill:
	// a summary that leaves the prompt near the target is folded again on the
	// next round.
	summaryRoomPct = 60
)

// DefaultSummaryTokens is a summary's budget: folded/8 within [SummaryMin,
// SummaryMax], cut to what keeps the rebuilt prompt within 60% of target
// (when there is one), but never under SummaryMinTokens.
func DefaultSummaryTokens(folded, kept, target int) int {
	n := min(max(folded/summaryShare, SummaryMinTokens), SummaryMaxTokens)
	if target > 0 {
		n = min(n, target*summaryRoomPct/100-kept)
	}
	return max(n, SummaryMinTokens)
}

// SummaryCap is the completion cap for a budget: the budget with room
// to finish its last sentence. The budget is asked for in the prompt; the
// cap stops a model that ignores it.
func SummaryCap(budget int) int { return budget + budget/2 + 256 }

// DefaultSummarySystem is the fold call's system message when the host sets
// no SummarySystem.
const DefaultSummarySystem = "You are a compaction worker. Summarize event logs concisely."

// DefaultSummaryPrompt is the fold's instructions when the host sets no
// SummaryPrompt: the task (when there is one), the budget, and what to keep.
// The numbered events follow it.
func DefaultSummaryPrompt(task string, budget int) string {
	var b strings.Builder
	if task = strings.TrimSpace(task); task != "" {
		b.WriteString("The session these events belong to has this task:\n<task>\n")
		b.WriteString(task)
		b.WriteString("\n</task>\n\nKeep what serves that task: files and identifiers it touched, what was changed or committed, results that decide it, and what remains. Drop output that does not bear on it.\n\n")
	}
	fmt.Fprintf(&b, "Summarize the following events in about %d tokens, no more. The work continues from this summary, so keep, most important first:\n"+
		"- the user's requests and corrections, in their own words when short;\n"+
		"- work in flight: what was started and not finished, agents and jobs still running and what each was asked, changes not yet committed;\n"+
		"- discoveries: facts learned, causes found, approaches tried and ruled out, and why;\n"+
		"- decisions and their reasons; files, identifiers, agent ids and commits touched;\n"+
		"- open questions.\n"+
		"Drop output that bears on none of these. Output the summary only — no preamble.\n\n", budget)
	return b.String()
}

// summarize folds entries into one summary. The fold call has to fit the
// window like any other request, and the entries it folds are the RAW history
// (no LOD), which is much larger than the shaped context that fit. Sent whole,
// a long backlog made one fold request larger than the model's window, the
// endpoint refused it, and the turn died on its own bookkeeping (aw4,
// 2026-11-06: 89,653 tokens against 86,016).
//
// So the events go in STAGES that each fit the window: the first stage
// summarizes the oldest events that fit, and each later stage summarizes the
// summary so far plus the next events. When everything fits — the common case
// — there is one stage and the request is the same as before. Only the
// summarizer's reading is staged; the entries the fold subsumes are unchanged.
//
// If the endpoint still refuses a stage (the estimator undercounted), the cap
// shrinks by the endpoint's own counts and the stage is sent again, once.
// cacheKey is the session's current prompt-cache key. Only the prefix path
// sends it: a staged request is not the session's prefix, and naming the
// session's slot for it would route it there for nothing.
func (sh *Shaper) summarize(ctx context.Context, entries []Entry, task string, budget, window int, cacheKey string) (string, error) {
	at := make([]int, len(entries))
	for i := range at {
		at[i] = i
	}
	return sh.summarizeFrom(ctx, entries, foldView{session: entries, at: at,
		replayAt: replayFrom(entries, sh.Policy.ReplayReasoning)}, task, budget, window, cacheKey)
}

// sessionView is the session's own render of entries[:olderEnd], for the
// prefix request: the render Build last returned (lastSent), with the
// pristine count, LOD flag and policy it used, decided over the list it
// rendered, not over the fold's cut, and with the contents it rendered, not
// the store's now (see lastRender). Entries newer than that render, and
// every entry when there is none to match (a public Compact, a fold since),
// render as a build under target would render the context now.
func (sh *Shaper) sessionView(sessionID string, entries []Entry, olderEnd int) foldView {
	pc, lod := sh.underTargetArgs(entries, classifyPristineCount(entries,
		sh.Policy.PreserveLastMessages, sh.Policy.PreserveLastToolCalls))
	prepared, contentOf := sh.renderPrep(entries, pc, lod)
	replayAt := replayFrom(entries, sh.Policy.ReplayReasoning)
	ro := sh.Policy.renderOptions()
	if last, ok := sh.lastSent(sessionID, entries); ok {
		n := len(last.entries)
		rs := *sh
		rs.Policy = last.policy
		head, headContent := rs.renderPrepCut(last.entries, last.cut)
		prepared = append(append(make([]Entry, 0, len(entries)), head...), prepared[n:]...)
		nowContent := contentOf
		contentOf = func(i int, e Entry) string {
			if i < n {
				return headContent(i, e)
			}
			return nowContent(i, e)
		}
		replayAt = replayFrom(last.entries, last.policy.ReplayReasoning)
		ro = last.policy.renderOptions()
	}
	return foldView{session: prepared[:olderEnd], contentOf: contentOf, replayAt: replayAt, ro: &ro}
}

// foldView is the session's own view of the history a fold reads, for the
// prefix request. The summarizer reads the foldable entries; the session's
// rounds render more: the pinned entries, verbatim and in their place among
// them. A prefix request that left them out differed from the session's
// bytes right after the system prompt and read nothing from the cache.
type foldView struct {
	// session is the session's entries up to the end of the folded part, in
	// session order, pinned entries included, as the renderer reads them.
	session []Entry
	// contentOf is each session entry's rendered content (LOD, caps), indexed
	// as session; nil renders the stored content.
	contentOf func(i int, e Entry) string
	// ro is the session's render options; nil is the Shaper's policy's.
	ro *RenderOptions
	// at[i] is the index in session of the i-th foldable entry; increasing.
	at []int
	// replayAt is the reasoning-replay boundary as an index into session,
	// taken from the WHOLE context: the boundary of a turn is the newest user
	// entry of the session, not of the folded part.
	replayAt int
}

// summarizeFrom is summarize with the session's view given: the prefix
// request renders view.session as the session's rounds do; the staged loop
// reads entries only. Pinned entries are shown to the prefix request's
// summarizer, never subsumed.
func (sh *Shaper) summarizeFrom(ctx context.Context, entries []Entry, view foldView, task string, budget, window int, cacheKey string) (string, error) {
	prompt, system := sh.SummaryPrompt, sh.SummarySystem
	if prompt == nil {
		prompt = DefaultSummaryPrompt
	}
	if system == "" {
		system = DefaultSummarySystem
	}
	header := prompt(task, budget)
	fixed := sh.Estimate.Estimate(system) + sh.Estimate.Estimate(header) + SummaryCap(budget)
	limit := 0 // max event tokens per stage; 0 → unbounded
	if window > 0 && window-fixed > 0 {
		limit = window - fixed
	}

	// Stop the turn's budget clock for the fold: compaction is bookkeeping, not
	// model work, so it must not burn the turn's time budget. See Pause.
	resume := func() {}
	if sh.Pause != nil {
		resume = sh.Pause()
	}
	defer resume()

	lines := make([]string, len(entries))
	for i, e := range entries {
		label := string(e.Kind)
		if e.Tag != "" {
			label = e.Tag
		}
		lines[i] = fmt.Sprintf("%d. [%s] %s\n", i+1, label, e.Content)
	}

	// Prefix path: the first request carries the session's own prefix (its
	// system, its tools, the history as messages, pinned entries in their
	// place, and no tool_choice of its own) and the session's cache key, so
	// the provider reads that part from its cache and the uncached input is
	// the summary instruction. tool_choice "none" broke the match: llama.cpp's
	// template drops the tools block under it, and Anthropic invalidates the
	// message cache when tool_choice changes. The instruction asks for plain
	// text instead; a reply that calls a tool anyway, or says nothing, is
	// refolded by the staged loop from the start. When the whole fold fits,
	// that one request is the fold. When it does not, it covers the longest
	// head of the history that fits, and the staged worker-prompt loop folds
	// the rest on top of its summary. Only the first request can match the
	// cache: every later one carries a running summary the session never sent.
	// A fold is triggered near the budget, so most real folds are this split
	// case; sending only whole folds this way left most folds uncached.
	var summary string
	start := 0
	if sh.SessionPrefix.System != "" {
		contentOf := view.contentOf
		if contentOf == nil {
			contentOf = func(_ int, e Entry) string { return e.Content }
		}
		sessionLines := make([]string, len(view.session))
		for i, e := range view.session {
			sessionLines[i] = fmt.Sprintf("%d. [%s] %s\n", i+1, e.Kind, contentOf(i, e))
		}
		cut := sh.prefixCut(view.session, sessionLines, header, budget, window)
		// covered: how many foldable entries the session's head [:cut] holds.
		covered := 0
		for covered < len(view.at) && view.at[covered] < cut {
			covered++
		}
		if covered > 0 {
			ro := sh.Policy.renderOptions()
			if view.ro != nil {
				ro = *view.ro
			}
			msgs := groupMessagesFrom(sh.SessionPrefix.System, view.session[:cut],
				contentOf, ro, view.replayAt)
			msgs = append(msgs, llm.Message{Role: "user", Content: header + prefixReplyRule})
			out, err := sh.summaryCallWithPrefix(ctx, msgs, budget, cacheKey)
			var tooLarge *llm.InputTooLargeError
			switch {
			case err == nil && covered == len(entries):
				return out, nil
			case err == nil:
				summary, start = out, covered
			case errors.As(err, &tooLarge):
				// Refused as too large: the estimate was wrong. The staged loop
				// starts from the first event and shrinks its stages itself.
			case errors.Is(err, errFoldToolCall), errors.Is(err, errEmptySummary):
				// No summary to build on: the staged loop folds it all.
			default:
				return "", summarizeErr(ctx, err)
			}
		}
	}

	shrunk := false
	for next := start; next < len(lines); {
		var b strings.Builder
		b.WriteString(header)
		room := limit
		if summary != "" {
			carried := "0. [summary of the earlier events] " + summary + "\n"
			b.WriteString(carried)
			room -= sh.Estimate.Estimate(carried)
		}
		end := next
		for end < len(lines) {
			line := lines[end]
			if limit > 0 {
				n := sh.Estimate.Estimate(line)
				if n > room {
					if end > next {
						break // the next stage takes it
					}
					// One event larger than a whole stage: send its head and
					// tail rather than fail the fold on it.
					line = clipToTokens(sh.Estimate, line, max(room, SummaryMinTokens))
					n = room
				}
				room -= n
			}
			b.WriteString(line)
			end++
		}

		out, err := sh.summaryCall(ctx, system, b.String(), budget)
		var tooLarge *llm.InputTooLargeError
		if errors.As(err, &tooLarge) && !shrunk {
			// The estimate said this stage fit and the endpoint says it does not.
			// Scale the cap by the endpoint's own ratio, with a margin, and send
			// this stage again. Once: a second refusal is returned as is.
			shrunk = true
			limit = shrinkLimit(sh.Estimate.Estimate(b.String()), fixed, tooLarge)
			continue
		}
		if err != nil {
			return "", summarizeErr(ctx, err)
		}
		summary = out
		next = end
	}
	if summary == "" {
		return "", errEmptySummary
	}
	return summary, nil
}

// prefixReplyRule closes the prefix request's instruction. The request sends
// the session's tools with no tool_choice, so that it matches the session's
// cached prefix; this is what keeps the model from acting on them.
const prefixReplyRule = "Reply with the summary as plain text. Do not call any tool: the tools are listed only because this request repeats the session's own.\n"

var (
	// errEmptySummary is a fold request answered with no text.
	errEmptySummary = errors.New("agent/shaper: model returned empty summary")
	// errFoldToolCall is a prefix fold request answered with a tool call.
	errFoldToolCall = errors.New("agent/shaper: fold request answered with a tool call")
)

// prefixCut is how many leading entries the prefix request can carry: the
// longest head whose events fit the window beside the SESSION's fixed part
// (its system, its tool definitions, the instruction, the summary's room).
// The worker prompt's fixed part is the wrong measure here: the session's
// tools alone can be thousands of tokens. 0 means not even one entry fits.
//
// The cut never splits a tool exchange: it does not end on a tool call or
// start on a tool result, since a strict endpoint refuses a call with no
// result and a result with no call.
func (sh *Shaper) prefixCut(entries []Entry, lines []string, header string, budget, window int) int {
	limit := 0 // 0: unbounded
	if window > 0 {
		fixed := sh.Estimate.Estimate(sh.SessionPrefix.System) +
			sh.Estimate.Estimate(header) + SummaryCap(budget)
		if b, err := json.Marshal(sh.SessionPrefix.Tools); err == nil && len(sh.SessionPrefix.Tools) > 0 {
			fixed += sh.Estimate.Estimate(string(b))
		}
		if window-fixed <= 0 {
			return 0
		}
		limit = window - fixed
	}
	cut, used := 0, 0
	for cut < len(lines) {
		n := sh.Estimate.Estimate(lines[cut])
		if limit > 0 && used+n > limit {
			break
		}
		used += n
		cut++
	}
	for cut > 0 && cut < len(entries) &&
		(entries[cut-1].Kind == KindToolCall || entries[cut].Kind == KindToolResult) {
		cut--
	}
	return cut
}

// foldKey marks the ctx of a fold's model requests; see IsFold.
type foldKey struct{}

// IsFold reports whether ctx is that of a request the Shaper sends to fold
// history. A host that wraps the LLMRunner (to account fold usage apart from
// the session's, or to route it) reads this instead of matching the system
// prompt: with SessionPrefix set, a fold sends the session's own system, so
// the prompt no longer tells a fold from a round.
func IsFold(ctx context.Context) bool {
	v, _ := ctx.Value(foldKey{}).(bool)
	return v
}

// shrinkLimit is the per-stage event cap after the endpoint refused a stage of
// sent estimated tokens. With the endpoint's counts, the estimate is scaled to
// what the window really holds, less the fixed part and a 10% margin; without
// them, it halves.
func shrinkLimit(sent, fixed int, e *llm.InputTooLargeError) int {
	n := sent / 2
	if e.PromptTokens > 0 && e.ContextTokens > 0 {
		n = int(float64(sent) * float64(e.ContextTokens) / float64(e.PromptTokens) * 0.9)
	}
	return max(n-fixed, SummaryMinTokens)
}

// clipToTokens keeps the head and tail of s within about n estimated tokens.
func clipToTokens(est TokenEstimator, s string, n int) string {
	have := est.Estimate(s)
	if have <= n || have == 0 {
		return s
	}
	keep := len(s) * n / have
	head := keep * 2 / 3
	tail := keep - head
	return strings.ToValidUTF8(s[:head], "") +
		fmt.Sprintf("\n[… %d characters elided for the summarizer …]\n", len(s)-keep) +
		strings.ToValidUTF8(s[len(s)-tail:], "")
}

// summaryCall sends one worker-prompt fold request: the compaction worker's
// system prompt, the numbered events, and no tools — so the request does not
// carry the session's prefix and cannot match the session's cache.
func (sh *Shaper) summaryCall(ctx context.Context, system, user string, budget int) (string, error) {
	return sh.summaryCallWithTools(ctx, []llm.Message{
		{Role: "system", Content: system},
		{Role: "user", Content: user},
	}, nil, budget, "")
}

// summaryCallWithPrefix sends a fold request that carries the session's
// prefix: the messages are the session's system + rendered history + the
// summary instruction, and the request goes out with the session's tools and
// no tool_choice, exactly as the session's rounds send them (the instruction
// asks for plain text; see prefixReplyRule). The provider caches that prefix,
// so the round's uncached input is the summary instruction only. cacheKey is the session's prompt-cache key: on an
// OpenAI-shaped endpoint (and corrallm) the key routes the request, so without
// it the matching prefix can sit on a slot the fold is never sent to.
func (sh *Shaper) summaryCallWithPrefix(ctx context.Context, msgs []llm.Message, budget int, cacheKey string) (string, error) {
	return sh.summaryCallWithTools(ctx, msgs, sh.SessionPrefix.Tools, budget, cacheKey)
}

// summaryCallWithTools is the one wire call both fold paths share. It never
// sets tool_choice: a tool_choice the session does not send changes the
// rendered prompt (llama.cpp drops the tools block under "none") and so the
// cache match. A reply that calls a tool is errFoldToolCall; one with no text
// is errEmptySummary. cacheKey fills PromptCacheKey when SummaryOpts does not set one; a host key
// in SummaryOpts wins, as a host key in Session.ChatOpts does.
func (sh *Shaper) summaryCallWithTools(ctx context.Context, msgs []llm.Message, tools []llm.ToolDef, budget int, cacheKey string) (string, error) {
	var opts llm.ChatOpts
	if sh.SummaryOpts != nil {
		opts = *sh.SummaryOpts
	}
	opts.MaxTokens = SummaryCap(budget)
	if opts.PromptCacheKey == "" {
		opts.PromptCacheKey = cacheKey
	}
	ch, err := sh.Runner.ChatStream(context.WithValue(ctx, foldKey{}, true), msgs, tools, &opts)
	if err != nil {
		return "", err
	}
	var summary strings.Builder
	var usage *llm.Usage
	calledTool := false
	for chunk := range ch {
		if chunk.Error != "" {
			return "", chunk.Err()
		}
		summary.WriteString(chunk.Content)
		if chunk.ToolCall != nil {
			calledTool = true
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
		}
		if chunk.Done {
			if sh.OnFoldUsage != nil {
				sh.OnFoldUsage(usage)
			}
			go func() {
				for range ch {
				}
			}()
			break
		}
	}
	if calledTool {
		return "", errFoldToolCall
	}
	out := strings.TrimSpace(summary.String())
	if out == "" {
		return "", errEmptySummary
	}
	return out, nil
}

// tokens estimates the token cost of a fully built message list.
func (sh *Shaper) tokens(msgs []llm.Message) int {
	t := 0
	for _, m := range msgs {
		t = satAdd(t, messageTokens(sh.Estimate, m))
	}
	return t
}
