package loopdetector

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/llm"
)

// The script kind: a reply that drifts out of the allowed languages.
//
// Models trained mostly on Chinese text switch into Chinese part-way through
// an English (or Russian, or Korean) answer, and once they have, every token
// after is more of it. The repair is the loop repair: cut the stream, keep the
// reply up to the switch, tell the model which language to answer in, and run
// the round again.
//
// It works on Unicode SCRIPT, not language (see LanguagePolicy): each letter
// outside code is classed by the unicode script tables, against the live
// policy. Stdlib only, no n-gram model, and cheap: an ASCII letter is one table
// lookup decided when the policy is built, any other letter a few
// unicode.Is binary searches (the denied scripts, the allowed ones, then
// Common/Inherited, which are neutral).
//
// WHEN IT TRIPS. Over the last Config.ScriptWindow letters (default 64), the
// off-policy ones reach Config.ScriptRatio of them (default 0.5) AND number
// Config.ScriptMinLetters at least (default 24). Before 64 letters have
// arrived the window is what there is, so a reply in the wrong language from
// its first word is cut at 24 letters. Why those numbers (TestScriptDefaults
// logs each case):
//
//	not cut                                          off-policy letters
//	English naming 张伟 / 毛泽东                              2-3
//	a reply that is only "Ask 毛泽东."                        3 (share 0.5)
//	English quoting a 20- or 25-character couplet      20-25 (share <= 0.39)
//	Chinese user, Han + English terms (Latin allowed)     0
//	English with a ``` / ~~~ block or `inline` of CJK     0 (code is skipped)
//	cut
//	English switching to Chinese mid-sentence          at the 32nd Han character
//	English switching to Russian                       at the 33rd Cyrillic letter
//	a reply in Chinese from the start                  at the 24th
//
// 24 letters is a full Chinese sentence, or five Russian words: past what a
// quoted name or term is, short of a paragraph of the wrong language. The
// ratio keeps a long quotation inside a long English answer below the line.
//
// THE TRIM. Trailing reaches back to the first off-policy letter of the
// current run, so the persisted reply is the good prefix. The run starts at
// an off-policy letter and is forgotten after scriptResetLetters allowed
// letters in a row: an English sentence after a quoted name ends it, an
// English word inside the Chinese drift does not.
//
// WHAT IT READS. Content, and reasoning only with Config.ScriptReasoning:
// a model reasoning in Chinese and answering in English is often fine. Tool-
// call arguments are never read (file contents, as for compress). Fenced code
// (``` or ~~~ at a line start) and inline code (`...`, ended at the line's
// end at the latest) are skipped: a string literal in Chinese is not drift.
//
// THE COUNT. Reps is the off-policy letters in the window. The kind cuts on
// detection whatever Tolerance is, unless Tolerance is negative (count only):
// a count of letters is not a count of loops.
//
// A policy change (LoopDetector.SetLanguages) applies at the next delta: the
// window is reclassified under it, so turning zh on mid-reply does not leave
// the Han already counted as drift.
//
// Cost: BenchmarkScriptWatch, 1 KB fed in 16-byte deltas: ~14 us English,
// ~29 us Chinese (Ryzen 3900X, loaded; BenchmarkCompressCheck read 60 us in
// the same run), no allocations once the channel's buffers exist. Per byte,
// not per check: there is no window to re-read.

// scriptResetLetters is how many allowed letters in a row end an off-policy
// run, so that the next off-policy letter starts a new one.
const scriptResetLetters = 16

// scriptTailBytes is how much of a channel is kept for a finding's Sample.
const scriptTailBytes = 8192

// Letter classes.
const (
	clsNeutral uint8 = iota
	clsIn
	clsOut
)

// matcher classes letters under one policy.
type matcher struct {
	allowT, denyT []*unicode.RangeTable
	anyAllow      bool
	ascii         [128]uint8
	expected      string // for the finding: what was allowed
}

func newMatcher(p LanguagePolicy) *matcher {
	m := &matcher{allowT: p.allowT, denyT: p.denyT, anyAllow: len(p.allowT) > 0}
	for c := rune(0); c < 128; c++ {
		if unicode.IsLetter(c) {
			m.ascii[c] = m.slow(c)
		}
	}
	allowed := p.allowed()
	switch {
	case len(allowed) > 0:
		m.expected = strings.Join(allowed, ", ")
		if len(p.allow) > 0 {
			m.expected = strings.Join(p.allow, ", ") + " (" + m.expected + ")"
		}
	default:
		m.expected = "anything but " + strings.Join(p.deny, ", ")
	}
	return m
}

// class returns r's class; r is a letter.
func (m *matcher) class(r rune) uint8 {
	if r < 128 {
		return m.ascii[r]
	}
	return m.slow(r)
}

func (m *matcher) slow(r rune) uint8 {
	for _, t := range m.denyT {
		if unicode.Is(t, r) {
			return clsOut
		}
	}
	if !m.anyAllow {
		return clsIn
	}
	for _, t := range m.allowT {
		if unicode.Is(t, r) {
			return clsIn
		}
	}
	if unicode.Is(unicode.Latin, r) {
		return clsIn // the Latin companion; a denied Latin was caught above
	}
	if unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
		return clsNeutral
	}
	return clsOut
}

// codeScan follows markdown code spans across deltas and yields the letters
// outside them with their byte offsets.
type codeScan struct {
	pend      [utf8.UTFMax]byte // a rune split across deltas
	npend     int
	off       int // bytes consumed
	lineStart bool
	lead      int  // spaces at the line's start
	tick      byte // the '`' or '~' run in progress, 0 for none
	tickN     int
	tickLine  bool // that run began a line
	fence     byte // the open fence's character, 0 for none
	fenceN    int
	inline    int // the open inline span's backtick count, 0 for none
}

func newCodeScan() codeScan { return codeScan{lineStart: true} }

func (c *codeScan) flushTicks() {
	if c.tick == 0 {
		return
	}
	switch {
	case c.fence != 0:
		if c.tickLine && c.tick == c.fence && c.tickN >= c.fenceN {
			c.fence, c.fenceN = 0, 0
		}
	case c.inline > 0:
		if c.tick == '`' && c.tickN == c.inline {
			c.inline = 0
		}
	case c.tickLine && c.tickN >= 3:
		c.fence, c.fenceN = c.tick, c.tickN
	case c.tick == '`':
		c.inline = c.tickN
	}
	c.tick, c.tickN = 0, 0
}

// feed scans s and calls fn for each letter outside code.
func (c *codeScan) feed(s string, fn func(r rune, off int)) {
	for i := 0; i < len(s); i++ {
		b := s[i]
		off := c.off
		c.off++
		if c.npend > 0 || b >= utf8.RuneSelf {
			c.pend[c.npend] = b
			c.npend++
			if !utf8.FullRune(c.pend[:c.npend]) {
				continue
			}
			r, _ := utf8.DecodeRune(c.pend[:c.npend])
			start := c.off - c.npend
			c.npend = 0
			c.flushTicks()
			c.lineStart = false
			if c.fence == 0 && c.inline == 0 && unicode.IsLetter(r) {
				fn(r, start)
			}
			continue
		}
		if b == '`' || b == '~' {
			if c.tick != b {
				c.flushTicks()
				c.tick, c.tickLine = b, c.lineStart && c.lead <= 3
			}
			c.tickN++
			c.lineStart = false
			continue
		}
		c.flushTicks()
		switch {
		case b == '\n':
			c.lineStart, c.lead, c.inline = true, 0, 0
		case b == ' ' && c.lineStart:
			c.lead++
		default:
			c.lineStart = false
			if c.fence == 0 && c.inline == 0 && (b|0x20 >= 'a' && b|0x20 <= 'z') {
				fn(rune(b), off)
			}
		}
	}
}

// scriptBuf is one channel's state for the script kind.
type scriptBuf struct {
	scan     codeScan
	runes    []rune  // the window's letters, a ring by n % len
	cls      []uint8 // their classes
	n        int     // letters pushed (in and out; neutral letters are not)
	out      int     // off-policy letters in the window
	runStart int     // offset of the current off-policy run, -1 for none
	inStreak int
	tail     []byte
	base     int // offset of tail[0]
	done     bool
}

// scriptState is a Session's view of the policy: the matcher for the policy
// it last read, and what Auto infers from.
type scriptState struct {
	pol      *LanguagePolicy
	m        *matcher
	person   string // the latest person message, for Auto
	inferred []string
	inferOK  bool
	bufs     map[string]*scriptBuf
}

func (c Config) scriptOn() bool {
	return c.ScriptWindow > 0 && c.ScriptMinLetters > 0 && c.ScriptRatio > 0
}

// matcherFor returns the matcher for the live policy, nil when it is off,
// rebuilding (and reclassifying the windows) when the policy changed.
func (s *Session) matcherFor() *matcher {
	st := &s.script
	p := s.d.lang.Load()
	if p == st.pol {
		return st.m
	}
	st.pol, st.m = p, nil
	if p == nil || !p.On() {
		return nil
	}
	eff := *p
	if p.auto {
		if !st.inferOK {
			st.inferred, st.inferOK = ScriptsOf(st.person), true
		}
		eff = p.withScripts(st.inferred)
	}
	if len(eff.allowT) == 0 && len(eff.denyT) == 0 {
		return nil // auto with nothing to infer from
	}
	st.m = newMatcher(eff)
	for _, b := range st.bufs {
		b.out = 0
		for i := range min(b.n, len(b.runes)) {
			b.cls[i] = st.m.class(b.runes[i])
			if b.cls[i] == clsOut {
				b.out++
			}
		}
	}
	return st.m
}

// watchScript feeds a delta of the content channel (and reasoning, when
// Config.ScriptReasoning) and returns a finding once the window drifts.
func (s *Session) watchScript(channel, delta string) *llm.RepetitionInfo {
	cfg := s.d.cfg
	if !cfg.scriptOn() || !(channel == llm.ChannelContent || channel == llm.ChannelReasoning && cfg.ScriptReasoning) {
		return nil
	}
	m := s.matcherFor()
	if m == nil {
		return nil
	}
	if s.script.bufs == nil {
		s.script.bufs = map[string]*scriptBuf{}
	}
	b := s.script.bufs[channel]
	if b == nil {
		b = &scriptBuf{scan: newCodeScan(), runes: make([]rune, cfg.ScriptWindow),
			cls: make([]uint8, cfg.ScriptWindow), runStart: -1}
		s.script.bufs[channel] = b
	}
	if b.done {
		return nil
	}
	b.tail = append(b.tail, delta...)
	if len(b.tail) > 2*scriptTailBytes {
		drop := len(b.tail) - scriptTailBytes
		b.tail = b.tail[:copy(b.tail, b.tail[drop:])]
		b.base += drop
	}
	tripped := false
	w := len(b.runes)
	b.scan.feed(delta, func(r rune, off int) {
		c := m.class(r)
		if c == clsNeutral {
			return
		}
		i := b.n % w
		if b.n >= w && b.cls[i] == clsOut {
			b.out--
		}
		b.runes[i], b.cls[i] = r, c
		b.n++
		if c == clsOut {
			b.out++
			b.inStreak = 0
			if b.runStart < 0 {
				b.runStart = off
			}
		} else if b.inStreak++; b.inStreak >= scriptResetLetters {
			b.runStart = -1
		}
		filled := min(b.n, w)
		if b.out >= cfg.ScriptMinLetters && float64(b.out) >= cfg.ScriptRatio*float64(filled) {
			tripped = true
		}
	})
	if !tripped || b.runStart < 0 {
		return nil
	}
	b.done = true
	region := b.tail[max(b.runStart-b.base, 0):]
	sample := s.capSample(string(region))
	return &llm.RepetitionInfo{
		Where: channel, Kind: KindScript, Reps: b.out,
		Trailing: b.scan.off - b.runStart, Sample: sample, First: sample, Last: sample,
		Script: b.offScript(), Expected: m.expected,
	}
}

// offScript names the script most of the window's off-policy letters are in.
func (b *scriptBuf) offScript() string {
	counts := map[string]int{}
	for i := range min(b.n, len(b.runes)) {
		if b.cls[i] == clsOut {
			counts[scriptOf(b.runes[i])]++
		}
	}
	best, n := "", 0
	for k, c := range counts {
		if c > n || c == n && k < best {
			best, n = k, c
		}
	}
	return best
}

// scriptOf returns the name of r's script, "" for none.
func scriptOf(r rune) string {
	if r < 128 {
		if unicode.IsLetter(r) {
			return "Latin"
		}
		return "Common"
	}
	for _, name := range commonScripts {
		if unicode.Is(unicode.Scripts[name], r) {
			return name
		}
	}
	for name, t := range unicode.Scripts {
		if unicode.Is(t, r) {
			return name
		}
	}
	return ""
}

// commonScripts are tried first by scriptOf, before the map of all of them.
var commonScripts = []string{"Latin", "Han", "Cyrillic", "Hiragana", "Katakana", "Hangul", "Arabic",
	"Greek", "Hebrew", "Devanagari", "Thai", "Common", "Inherited"}

// scriptsOfMinShare is the share of a text's letters a script needs to be one
// of the text's scripts: a Chinese name in an English message does not make it
// a Chinese one.
const scriptsOfMinShare = 0.2

// ScriptsOf returns the Unicode scripts text is written in, most letters
// first: each script with at least a fifth of the letters outside code,
// Common and Inherited left out. A host infers a turn's allowed scripts from
// the user's message with it (what LanguagePolicy's Auto does), or shows it.
// The names are unicode.Scripts keys, which NewLanguagePolicy accepts.
func ScriptsOf(text string) []string {
	counts := map[string]int{}
	total := 0
	sc := newCodeScan()
	sc.feed(text, func(r rune, _ int) {
		name := scriptOf(r)
		if name == "" || name == "Common" || name == "Inherited" {
			return
		}
		counts[name]++
		total++
	})
	var out []string
	for k, c := range counts {
		if float64(c) >= scriptsOfMinShare*float64(total) {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if counts[out[i]] != counts[out[j]] {
			return counts[out[i]] > counts[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}
