// Package loopdetector answers one question about a model's output: is it going
// round in a loop, and how many times has it gone round.
//
// llm.RepetitionGuard is on by default and catches one shape, the same bytes
// back to back. Loops seen in practice also come with random data between the
// copies, or go round ten or more variations before repeating, and those have
// no period for it to find. This package finds them, for a host that installs it.
//
// THE INPUT IS THE SESSION PLUS THE STREAM. Begin takes the messages the request
// was sent with, and reads the turn since a person last spoke; Watch takes the reply's deltas as they arrive, thinking
// included. There is no cache to size or to go stale, and nothing lives past
// the reply: what the detector compares against is the conversation itself,
// which any party that can see the request already holds, the corrallm proxy
// included. The history has no thinking in it (clients do not send it back), so
// a loop in thinking is found within the reply being built.
//
// THE OUTPUT IS A COUNT. Loops says how many times the output has gone round;
// Config.Tolerance says at what count Watch asks for the stream to be cut. A
// host that wants to watch before it trusts this sets a negative Tolerance and
// reads the Counters.
//
// Only output being built can be interrupted. A session whose history already
// loops is counted, but a reply is cut only once it continues the loop: a model
// told to stop must be given the reply in which to stop.
//
// Eight detectors feed the count:
//
//	exact   the same block back to back: llm.RepetitionGuard's period rule.
//	compress  output that says almost nothing: a recent window that deflates
//	        past Config.CompressRatio (a run of ".", one short word over and
//	        over). A heuristic with known false positives, so it is here and not
//	        in the guard. Content and reasoning only, never tool arguments.
//	cycle   the same sentences recurring, in any order, around other output.
//	phrase  the same, reworded a little. Words are stemmed and sentences matched
//	        by BM25: word order and word forms do not matter, synonyms do. BM25
//	        rather than a count of shared words, because it discounts what every
//	        sentence has: rows of a table share almost all their words and
//	        differ in a few, and it is those few that decide the score.
//	tool    the same call returning the same result. A result that changed
//	        is progress, so the count for that call starts again.
//	letterless  replies with no letter or digit in them ("...."), several in a
//	        row. Opt-in: Config.Letterless.
//	short   a block under 48 bytes repeated over 2 KB, whitespace ignored, so
//	        a run of "." broken by newlines anywhere, or a short phrase said
//	        1500 times. Not table markup, numbers or base64/hex (short.go).
//	script  a reply that drifts out of the allowed languages (Chinese in an
//	        English answer). Opt-in: Config.Languages. By Unicode script, so
//	        en and fr cannot be told apart; fenced and inline code skipped;
//	        content only unless Config.ScriptReasoning (script.go, language.go).
//
// A HARNESS /lang COMMAND. The script kind's policy is an atomic swap read at
// each delta, so a command can change it between (or during) replies. The
// command belongs to the harness; the parsing is here:
//
//	base, _ := loopdetector.NewLanguagePolicy([]string{"en"}, nil, true)
//	d := loopdetector.New(loopdetector.Config{Languages: base})
//	d.Install(client)
//	// on "/lang <arg>", e.g. "+zh -ru", "allow ja", "deny ar", "auto", "reset", "off":
//	p, err := loopdetector.ParseLanguageCommand(d.Languages(), base, arg)
//	if err != nil {
//		show(err.Error()) // unknown names listed; "allow en, deny fr" refused
//		return
//	}
//	d.SetLanguages(p)
//	show(p.String()) // "allow en, zh (Han, Latin); auto (...)"
package loopdetector

import (
	"sync/atomic"

	"github.com/iodesystems/agentkit/llm"
)

// Kinds of loop, as reported in llm.RepetitionInfo.Kind and the Counters.
const (
	KindExact  = "exact"
	KindCycle  = "cycle"
	KindPhrase = "phrase"
	KindTool   = llm.KindTool

	KindCompress   = llm.KindCompress
	KindLetterless = "letterless"
	KindShort      = "short"
	KindScript     = llm.KindScript
)

// Config is the detector's settings. The zero value is usable.
type Config struct {
	// Off disables detection: a Session counts nothing and interrupts nothing.
	Off bool

	// Tolerance is the loop count at which Watch returns a finding, which cuts
	// the stream. 0 → 3; negative → never, the count is only reported.
	Tolerance int

	// ToolTolerance is Tolerance for the tool detector, for a host that refuses
	// repeated calls itself and wants text cut but tools only counted. 0 →
	// Tolerance; negative → never.
	ToolTolerance int

	// Exact configures the exact detector.
	Exact llm.RepetitionGuard

	// Window is how many recent sentences the cycle and phrase detectors look at
	// (default 48), and MinShare the share of them that must be repeats (default
	// 0.7). What is not a repeat is the room left for other output between the
	// copies. A list worked through in thinking is a false hit, and such lists
	// are shorter than 48 sentences: over 13,454 blocks of real thinking, 24 and
	// 0.6 gave 14 cuts at Tolerance 3, these gave none, and a real reply of 40
	// sentences said about 21 times was still found.
	Window   int
	MinShare float64
	// MinSpan is the bytes the Window must cover (default 1024), so that a run
	// of short lines does not count as a loop.
	MinSpan int
	// MinTokens is the fewest words that make a sentence (default 4). Shorter
	// ones, closing braces and "Let me check.", are not evidence of anything.
	MinTokens int
	// MaxSegment splits text with no sentence end in it (default 512 bytes).
	MaxSegment int
	// Similarity is the BM25 score, as a share of a sentence's score against
	// itself, at which two sentences are the same (default 0.85). Words are
	// stemmed first. Most false hits came from here: lower, a list whose lines
	// differ in a few words is taken for one line said many times. Negative
	// turns the phrase detector off.
	Similarity float64

	// SampleBytes caps the First, Last and Sample of a finding (default 200).
	SampleBytes int

	// CompressWindow is how many recent bytes of a content or reasoning channel
	// the compress kind deflates (default 4096), CompressRatio the ratio at
	// which that counts as a loop, with the ratio as its count (default 20).
	// Checked every CompressWindow/4 new bytes once the window is full. Negative
	// in either turns the kind off. Measured ratios: compress.go.
	CompressWindow int
	CompressRatio  float64

	// ShortMinBytes is how many non-whitespace bytes a short block must repeat
	// over before the short kind counts it (default 2048); negative turns the
	// kind off. A block is under 48 bytes with whitespace removed, and must not
	// be table markup ('|'), hold a digit, or be letters with no space in the
	// run. See short.go.
	ShortMinBytes int

	// Letterless is how many assistant replies in a row with no letter or digit
	// in them (unicode.IsLetter, unicode.IsDigit) count as a loop; 0, the
	// default, turns the rule off. It is also the rule's Tolerance. Measured in
	// dun: a model answering "...." to every prompt, each reply too short for
	// any other detector to see.
	//
	// The run is counted over the WHOLE history, not the turn the others read:
	// a person who asks again and gets "...." again has not been answered, so
	// their message does not restart the count. A reply with a tool call ends
	// the run (it did something). The reply being built continues the run once
	// it holds letterlessCutBytes of non-space bytes and still no letter or
	// digit; a shorter reply ends unseen and is counted by the next Begin.
	Letterless int

	// ToolWindow is how many recent tool calls the tool detector looks at
	// (default 12). MinShare applies to them too. No tool is exempt: polling for
	// a result that has not changed is the waste this finds. A host waits on an
	// event instead.
	ToolWindow int

	// Languages is the policy the script kind starts with (script.go,
	// language.go): which languages a reply may be written in. The zero value
	// turns the kind off. LoopDetector.SetLanguages replaces it at runtime.
	Languages LanguagePolicy
	// ScriptReasoning makes the script kind read reasoning too. Off by default:
	// a model reasoning in Chinese and answering in English is often fine.
	ScriptReasoning bool
	// ScriptWindow is how many recent letters the script kind looks at (default
	// 64), ScriptRatio the share of them that must be off-policy (default 0.5)
	// and ScriptMinLetters the fewest off-policy letters that count (default
	// 24). Negative in any turns the kind off. Why these: script.go.
	ScriptWindow     int
	ScriptRatio      float64
	ScriptMinLetters int
}

func (c Config) resolve() Config {
	if c.Tolerance == 0 {
		c.Tolerance = 3
	}
	if c.Window <= 0 {
		c.Window = 48
	}
	if c.MinShare <= 0 {
		c.MinShare = 0.7
	}
	if c.MinSpan <= 0 {
		c.MinSpan = 1024
	}
	if c.MinTokens <= 0 {
		c.MinTokens = 4
	}
	if c.MaxSegment <= 0 {
		c.MaxSegment = 512
	}
	if c.Similarity == 0 {
		c.Similarity = 0.85
	}
	if c.SampleBytes <= 0 {
		c.SampleBytes = 200
	}
	if c.CompressWindow == 0 {
		c.CompressWindow = 4096
	}
	if c.CompressRatio == 0 {
		c.CompressRatio = 20
	}
	if c.ShortMinBytes == 0 {
		c.ShortMinBytes = 2048
	}
	if c.ScriptWindow == 0 {
		c.ScriptWindow = 64
	}
	if c.ScriptRatio == 0 {
		c.ScriptRatio = 0.5
	}
	if c.ScriptMinLetters == 0 {
		c.ScriptMinLetters = 24
	}
	if c.ToolWindow <= 0 {
		c.ToolWindow = 12
	}
	return c
}

func (d *LoopDetector) toleranceFor(kind string) int {
	if kind == KindTool && d.cfg.ToolTolerance != 0 {
		return d.cfg.ToolTolerance
	}
	if kind == KindLetterless {
		return d.cfg.Letterless
	}
	if kind == KindScript && d.cfg.Tolerance > 0 {
		// A count of letters, not of loops: it cuts on detection.
		return 1
	}
	return d.cfg.Tolerance
}

// LoopDetector holds the settings and the counters. It is safe for concurrent
// use; each reply gets its own Session from Begin.
type LoopDetector struct {
	cfg  Config
	lang atomic.Pointer[LanguagePolicy] // the script kind's live policy

	sessions, bytes, sentences, repeats atomic.Int64
	detected, interrupted               [len(kinds)]atomic.Int64 // by kind, see kindIndex
}

// New returns a detector with cfg's settings.
func New(cfg Config) *LoopDetector {
	d := &LoopDetector{cfg: cfg.resolve()}
	if cfg.Languages.On() {
		d.SetLanguages(cfg.Languages)
	}
	return d
}

// SetLanguages replaces the script kind's policy, for a harness command such
// as /lang. It is an atomic swap: a reply being watched reads it at its next
// delta. The zero policy turns the kind off.
func (d *LoopDetector) SetLanguages(p LanguagePolicy) { d.lang.Store(&p) }

// Languages returns the live policy, the zero one when none was set.
func (d *LoopDetector) Languages() LanguagePolicy {
	if p := d.lang.Load(); p != nil {
		return *p
	}
	return LanguagePolicy{}
}

// Install makes the detector watch every stream of c, in place of c.Repetition.
func (d *LoopDetector) Install(c *llm.Client) {
	c.Watch = func(history []llm.Message) llm.StreamWatcher { return d.Begin(history) }
}

// Counters are totals since New, for a host to export as metrics.
type Counters struct {
	// Sessions is how many replies were watched. Bytes and Sentences are how much
	// of them was; Repeats is how many sentences matched an earlier one.
	Sessions, Bytes, Sentences, Repeats int64
	// Detected counts sessions, by kind, in which a loop was found, whatever the
	// Tolerance. Interrupted counts those where Watch asked for a cut.
	Detected, Interrupted map[string]int64
}

var kinds = [...]string{KindExact, KindCycle, KindPhrase, KindTool, KindCompress, KindLetterless, KindShort, KindScript}

func kindIndex(kind string) int {
	for i, k := range kinds {
		if k == kind {
			return i
		}
	}
	return 0
}

// Counters returns the totals so far.
func (d *LoopDetector) Counters() Counters {
	c := Counters{
		Sessions:    d.sessions.Load(),
		Bytes:       d.bytes.Load(),
		Sentences:   d.sentences.Load(),
		Repeats:     d.repeats.Load(),
		Detected:    map[string]int64{},
		Interrupted: map[string]int64{},
	}
	for i, k := range kinds {
		c.Detected[k] = d.detected[i].Load()
		c.Interrupted[k] = d.interrupted[i].Load()
	}
	return c
}
