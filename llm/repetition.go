package llm

import (
	"bytes"
	"strconv"
)

// Degenerate-repetition detection, and the reason it lives in the transport.
//
// A model that falls into a loop emits the same block of text over and over
// until something else stops it — and with MaxTokens unset, "something else" is
// the server's context limit. Measured: one generation spent ~30 MINUTES
// re-emitting an 85-character fragment of a legal property description. Nothing
// upstream cut it. `Stop` cannot: the loop's text is not known in advance.
// A grammar cannot: the output was well-formed the whole time. Only the party
// WATCHING THE BYTES ARRIVE can see it, which is readStream.
//
// The cut is the point. Closing the response body disconnects, and the server
// abandons the generation — so the detector does not just fail faster, it stops
// paying for tokens nobody will read.
//
// It watches ALL THREE channels: content, tool arguments and reasoning. The
// measured case arrived inside a tool call's
// `arguments` (the fragment carried literal `\n` escapes, i.e. it was already
// JSON-encoded), streamed as tool_calls deltas — a detector on content deltas
// alone would have watched that 30 minutes go by. Reasoning is the same bytes on
// another channel, and a model looping there has told the caller nothing yet.

// StopReason names why a stream ended other than the model finishing. Empty on
// a normal completion, so a consumer that ignores it behaves as before.
type StopReason string

// StopReasonRepetition means the client cut the stream because generation had
// collapsed into a repeating block. The output up to the cut is still valid;
// what follows would have been more copies of the same bytes.
const StopReasonRepetition StopReason = "repetition"

// StopReasonLength means the PROVIDER ended the generation because it ran out of
// room: finish_reason="length". Not a transport fault and not a model decision —
// the response hit a ceiling, either a max_tokens the caller sent or, when none
// was sent, the context window itself.
//
// It is reported rather than handled here because the transport cannot tell
// those two apart, and the remedy differs: a cap the caller chose is raised or
// the reply is continued; a window that filled has to be SHED before anything
// else is tried. Only the caller knows which number it sent.
//
// The failure it exists to make visible: with no max_tokens set, llama.cpp's
// n_predict defaults to -1, so generation runs until prompt + output fills the
// slot. Measured on a 188,160-token window — a tool call cut off after 1278
// characters of arguments, the model retried, and the retry hit the same wall,
// because nothing in the loop knew the wall was there.
const StopReasonLength StopReason = "length"

// RepetitionInfo describes the loop that was cut: enough to log it, to tell the
// model what it did, and to trim the redundant copies before they are persisted
// into the next context (which would otherwise TEACH the loop).
//
// Its JSON is the `loop` object a proxy that cut the stream sends with
// finish_reason "content_filter". See the stream reader.
type RepetitionInfo struct {
	// Where the loop was detected: "content", "reasoning", or "tool:<name>" for
	// a call's arguments.
	Where string `json:"where"`
	// Kind names the detector when it was not RepetitionGuard, which leaves it
	// empty. See package loopdetector.
	Kind string `json:"kind,omitempty"`
	// Rule names which of RepetitionGuard's rules fired: RulePeriod or
	// RuleCompress. Empty from other detectors.
	Rule string `json:"rule,omitempty"`
	// Ratio is how far the window compressed, for RuleCompress (Period is 0
	// then, and Reps is Ratio rounded down: the window holds about that many
	// copies of what it says).
	Ratio float64 `json:"ratio,omitempty"`
	// Period is the length in bytes of the repeating block, 0 when the loop has
	// no one block (Kind is set); Reps is how many copies of it were seen.
	Period int `json:"period,omitempty"`
	Reps   int `json:"loops"`
	// Trailing is the byte count of redundant copies — (Reps-1)*Period — i.e.
	// how much can be trimmed from the end of the accumulated text while leaving
	// one intact copy of the block. For RuleCompress it is the degenerate
	// region less its first 200 bytes (Sample).
	Trailing int `json:"trailing,omitempty"`
	// Sample is one copy of the repeating block, capped for logging.
	Sample string `json:"sample,omitempty"`
	// First and Last are the earliest repeat in view and the one that tripped
	// this, capped: sentences, or for KindTool the call's name and arguments.
	// They show where the loop was entered and where it has got to, which one
	// sample cannot. Empty from RepetitionGuard.
	First string `json:"first,omitempty"`
	Last  string `json:"last,omitempty"`
}

// KindTool is RepetitionInfo.Kind for the same tool call returning the same
// result, where nothing in the text repeated and there is nothing to reword.
const KindTool = "tool"

// String renders the finding for a log line or a message to the model.
func (r *RepetitionInfo) String() string {
	if r == nil {
		return ""
	}
	if r.Rule == RuleCompress {
		return "collapsed into output that compresses " + strconv.Itoa(r.Reps) + "x in " +
			r.Where + ", starting: " + strconv.Quote(r.Sample)
	}
	if r.Period == 0 {
		return "went round a " + r.Kind + " loop " + strconv.Itoa(r.Reps) + " times in " +
			r.Where + ": " + strconv.Quote(r.Sample)
	}
	return "repeated a " + strconv.Itoa(r.Period) + "-character block " +
		strconv.Itoa(r.Reps) + " times in " + r.Where + ": " + strconv.Quote(r.Sample)
}

// RepetitionGuard configures degenerate-loop detection for a Client's streams.
// The zero value means "on, with defaults" — the failure it prevents is
// expensive and silent, so it is not opt-in. Set Off to disable it.
//
// The thresholds exist to separate a LOOP from legitimate repetition. Real
// output repeats constantly: markdown table rules, blank lines, boilerplate
// headers, near-identical rows. What a loop adds is scale — the same bytes,
// exactly, for a long span with nothing else between. Requiring several copies
// AND a non-trivial period AND a large total span is what makes a false
// positive cost real work to construct, while the measured case (an 85-byte
// period, hundreds of copies) trips within the first kilobyte.
type RepetitionGuard struct {
	// Off disables detection entirely.
	Off bool

	// MinPeriod is the shortest repeating block considered a loop (default 24).
	// Below this, ordinary formatting repeats freely.
	MinPeriod int
	// MaxPeriod is the longest block scanned for (default 1024). Cost is linear
	// in this, so it bounds the check rather than the phenomenon.
	MaxPeriod int
	// MinReps is how many consecutive identical copies are required (default 3).
	MinReps int
	// MinSpan is the minimum total bytes the repetition must cover (default
	// 512). This is what stops three copies of a short header from tripping it.
	MinSpan int
	// CheckEvery is how many newly-arrived bytes trigger a scan (default 256).
	// The scan is not run per delta: a delta is a token, and scanning per token
	// would multiply the cost by ~4 for no earlier detection than this.
	CheckEvery int

	// CompressWindow is how many recent bytes of a channel the compressibility
	// rule deflates (default 4096), CompressRatio the ratio at which it cuts
	// (default 20). It runs every CompressWindow/4 new bytes once the window
	// is full, and catches what MinPeriod lets through: short cycles, and
	// degenerate output with no period at all. Negative in either turns the
	// rule off. See repetition_compress.go for the measured ratios.
	CompressWindow int
	CompressRatio  float64
	// CompressArgs runs the compressibility rule on tool-call arguments too.
	// Off by default (Carl, 2026-11-30): arguments carry file writes, and a
	// legitimate file can compress past any useful ratio (a markdown table of
	// zeros measured 105x), so a cut there fails a real write. Content and
	// reasoning are always checked while the rule is on. The period rule
	// watches arguments either way.
	CompressArgs bool
}

func (g RepetitionGuard) resolve() RepetitionGuard {
	if g.MinPeriod <= 0 {
		g.MinPeriod = 24
	}
	if g.MaxPeriod <= 0 {
		g.MaxPeriod = 1024
	}
	if g.MinReps <= 1 {
		g.MinReps = 3
	}
	if g.MinSpan <= 0 {
		g.MinSpan = 512
	}
	if g.CheckEvery <= 0 {
		g.CheckEvery = 256
	}
	if g.CompressWindow == 0 {
		g.CompressWindow = 4096
	}
	if g.CompressRatio == 0 {
		g.CompressRatio = 20
	}
	return g
}

func (g RepetitionGuard) compressOn() bool { return g.CompressWindow > 0 && g.CompressRatio > 0 }

// keep is how much of a channel a watcher holds: the period scan's window, and
// for the compressibility rule four windows, so that degenerateStart can find
// a region that began before the window did.
func (g RepetitionGuard) keep() int {
	n := g.window()
	if g.compressOn() {
		n = max(n, 4*g.CompressWindow)
	}
	return n
}

// window is how much history the scan needs: enough for MinReps copies of the
// longest period, and enough to reach MinSpan with a period one byte longer
// than the minimum.
func (g RepetitionGuard) window() int {
	n := g.MaxPeriod * g.MinReps
	if s := g.MinSpan + g.MaxPeriod; s > n {
		n = s
	}
	return n
}

// StreamWatcher sees a stream's output as it arrives, one delta at a time, on
// the channel it came from: ChannelContent, ChannelReasoning or ToolChannel. A
// non-nil return cuts the stream. One watcher serves one stream.
type StreamWatcher interface {
	Watch(channel, delta string) *RepetitionInfo
}

// ToolCallWatcher is a StreamWatcher that also wants each tool call whole, when
// the model has finished it. A non-nil return cuts the stream and the calls are
// not delivered.
type ToolCallWatcher interface {
	WatchToolCall(name, args string) *RepetitionInfo
}

// The channels a StreamWatcher is fed.
const (
	ChannelContent   = "content"
	ChannelReasoning = "reasoning"
)

// ToolChannel names the channel of the arguments of the tool call at index.
func ToolChannel(index int) string { return "tool:" + strconv.Itoa(index) }

// NewStreamWatcher returns the guard's watcher, with one window per channel so
// that no channel can break up a repeat in another.
func NewStreamWatcher(g RepetitionGuard) StreamWatcher {
	return &guardWatcher{cfg: g, channels: map[string]*repWatcher{}}
}

type guardWatcher struct {
	cfg      RepetitionGuard
	channels map[string]*repWatcher
}

func (g *guardWatcher) Watch(channel, delta string) *RepetitionInfo {
	w := g.channels[channel]
	if w == nil {
		where, cfg := channel, g.cfg
		if channel != ChannelContent && channel != ChannelReasoning {
			where = "tool arguments"
			if !cfg.CompressArgs {
				cfg.CompressWindow = -1
			}
		}
		w = newRepWatcher(cfg, where)
		g.channels[channel] = w
	}
	return w.feed(delta)
}

// repWatcher accumulates one logical byte stream (the content channel, or one
// tool call's arguments) and reports the first degenerate repetition in it.
type repWatcher struct {
	cfg   RepetitionGuard
	where string
	tail  []byte
	since int
	// csince is the new bytes since the last compressibility check.
	csince int
}

func newRepWatcher(cfg RepetitionGuard, where string) *repWatcher {
	return &repWatcher{cfg: cfg.resolve(), where: where}
}

// feed appends a delta and scans when enough new bytes have arrived. It returns
// non-nil at each scan that finds the stream collapsed into a loop.
func (w *repWatcher) feed(s string) *RepetitionInfo {
	if w == nil || s == "" || w.cfg.Off {
		return nil
	}
	w.tail = append(w.tail, s...)
	if keep := w.cfg.keep(); len(w.tail) > 2*keep {
		// Keep the most recent bytes. Copy down rather than reslice so the
		// backing array does not grow without bound over a long generation;
		// at twice the size, so that the copy is not paid per token.
		w.tail = w.tail[:copy(w.tail, w.tail[len(w.tail)-keep:])]
	}
	w.since += len(s)
	w.csince += len(s)
	if w.since >= w.cfg.CheckEvery {
		w.since = 0
		if info := w.periodFinding(); info != nil {
			return info
		}
	}
	if win := w.cfg.CompressWindow; w.cfg.compressOn() && len(w.tail) >= win && w.csince >= win/4 {
		w.csince = 0
		if r := compressRatio(w.tail[len(w.tail)-win:]); r >= w.cfg.CompressRatio {
			return w.compressFinding(r)
		}
	}
	return nil
}

// periodFinding runs the period scan over the last window() bytes.
func (w *repWatcher) periodFinding() *RepetitionInfo {
	tail := w.tail
	if n := w.cfg.window(); len(tail) > n {
		tail = tail[len(tail)-n:]
	}
	period, reps, ok := periodicSuffix(tail, w.cfg)
	if !ok {
		return nil
	}
	sample := tail[len(tail)-period:]
	if len(sample) > 200 {
		sample = sample[:200]
	}
	return &RepetitionInfo{
		Where:    w.where,
		Rule:     RulePeriod,
		Period:   period,
		Reps:     reps,
		Trailing: (reps - 1) * period,
		Sample:   string(sample),
	}
}

// periodicSuffix reports whether tail ends in a block repeated back-to-back,
// returning the block's TRUE period and how many copies of it are present.
//
// The search is a plain ascending scan over candidate periods rather than a
// suffix-automaton trick, because a loop is a property of the SUFFIX only, and
// the comparison at each candidate almost always fails on its first byte —
// bytes.Equal short-circuits, so the real cost is closer to MaxPeriod than to
// the MaxPeriod*MinReps the shape suggests.
//
// The first match is then REDUCED to its minimal period, and that is what
// MinPeriod is tested against. Skipping this step made MinPeriod decorative:
// every multiple of a period is also a period, so a stream of "abab…" matched
// at p=24 and sailed past a MinPeriod of 24 — measured, as a false positive on
// blank lines and on indentation.
//
// The consequence is deliberate: a cycle SHORTER than MinPeriod (a flood of
// newlines, one repeated word) is not reported as a loop here, at any length.
// That is the price of never firing on ordinary formatting. Such output is the
// compressibility rule's (CompressWindow, repetition_compress.go), which looks
// at how little a window says rather than at its period.
func periodicSuffix(tail []byte, cfg RepetitionGuard) (period, reps int, ok bool) {
	n := len(tail)
	for p := cfg.MinPeriod; p <= cfg.MaxPeriod && p*cfg.MinReps <= n; p++ {
		if !bytes.Equal(tail[n-2*p:n-p], tail[n-p:]) {
			continue
		}
		// Only the FIRST match is examined. Any further match is a multiple of
		// the same underlying cycle, so it cannot change the verdict — and
		// scanning on would turn a degenerate stream into a quadratic one.
		d := minimalPeriod(tail[n-p:])
		if d < cfg.MinPeriod {
			return 0, 0, false
		}
		r := countReps(tail, d)
		if r >= cfg.MinReps && r*d >= cfg.MinSpan {
			return d, r, true
		}
		return 0, 0, false
	}
	return 0, 0, false
}

// countReps returns how many consecutive copies of tail's last p bytes end it.
func countReps(tail []byte, p int) int {
	n, last, r := len(tail), tail[len(tail)-p:], 1
	for (r+1)*p <= n && bytes.Equal(tail[n-(r+1)*p:n-r*p], last) {
		r++
	}
	return r
}

// minimalPeriod returns the length of the shortest block whose repetition
// builds b exactly — b itself when b is not internally periodic.
func minimalPeriod(b []byte) int {
	n := len(b)
	for d := 1; d <= n/2; d++ {
		if n%d != 0 {
			continue
		}
		if bytes.Equal(b[:n-d], b[d:]) {
			return d
		}
	}
	return n
}
