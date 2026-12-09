package loopdetector

import (
	"unicode"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/llm"
)

// The short kind: a block shorter than the exact detector looks for, repeated
// with whitespace anywhere in it.
//
// llm.RepetitionGuard ignores periods under its MinPeriod (24), because short
// cycles are what blank lines and indentation look like, and it compares
// bytes, so a loop whose copies are split by newlines at irregular places has
// no period for it at all. Measured in dun (aw4 i_1m8q3smxq7nx42as6sx15e), each
// running to MaxTokens (~12 minutes on a local 27B): 20 KB of "."; "." with a
// newline every 60-139 bytes; "the quick fox " 1500 times. The compress kind
// finds them by deflate ratio but also fires on a markdown table of zeros, and
// dun keeps it off.
//
// This kind drops whitespace (space, tab, CR, LF, FF, VT) and looks for a
// period of 1..shortMaxPeriod bytes in what is left, covering at least
// Config.ShortMinBytes of it (default 2048). Ignoring whitespace is what makes
// it robust to the irregular spacing; the length floor is what keeps ordinary
// short repeats out: a table rule, a row of "-", an ellipsis in prose, a run of
// closing braces are all far shorter than 2 KB.
//
// A long run alone is not enough, because some legitimate output repeats a
// short block for kilobytes. The block (the period's bytes) must also be:
//
//   - free of '|': markdown table markup, so "| 0 | 0 |" rows and "|---|" rules
//     never count, however many;
//   - free of digits: numeric data, a zero matrix, a hex dump of zeros;
//   - when it has letters, two distinct ones at least, and the run must have a
//     space or tab in it: words, as the degenerate phrase is. base64 has no
//     space in a line ("AAAA" of zero bytes), a hex dump of 0xff ("ff ff") one
//     letter, and random data of either no period.
//
// What is left fires: punctuation runs ("....", "-.-.") and short phrases
// said over and over. The known cost: 2 KB of one punctuation block written
// on purpose, base64 of 0xff bytes ("////") for one, is counted. Reps is the copies of the block (run / period), Period
// the block's length without whitespace, Trailing the run less its first
// compressKeepBytes, as for the compress kind. Content and reasoning only: a
// tool's arguments carry file contents.
//
// Cost: about 2*shortMaxPeriod compares per non-whitespace byte, and a tail
// of at most 2*shortTailBytes per channel.

// shortMaxPeriod is the longest block, in non-whitespace bytes, the short kind
// looks for. Past the exact detector's 24 because whitespace defeats that one
// at any period: a 30-byte sentence with irregular newlines has none it sees.
const shortMaxPeriod = 48

// shortRing holds the newest non-whitespace bytes and their offsets in the
// channel: two copies of the longest block, which shortBlockCounts reads.
const shortRing = 128

// shortTailBytes is how much of the channel's own text is kept for a finding's
// Sample.
const shortTailBytes = 8192

type shortBuf struct {
	n     int             // non-whitespace bytes so far
	total int             // channel bytes so far
	ring  [shortRing]byte // newest non-whitespace bytes, by n % shortRing
	off   [shortRing]int  // their offsets in the channel
	run   [shortMaxPeriod + 1]int
	start [shortMaxPeriod + 1]int // channel offset where period p's run began
	space int                     // n at the newest space or tab, -1 for none
	next  int                     // run length at which to report again
	tail  []byte                  // the channel's newest bytes
	base  int                     // channel offset of tail[0]
}

func (c Config) shortOn() bool { return c.ShortMinBytes > 0 }

// watchShort feeds a delta of a content or reasoning channel and returns a
// finding when a short block has repeated over ShortMinBytes, then again each
// quarter of that more, so the count grows with the run.
func (s *Session) watchShort(channel, delta string) *llm.RepetitionInfo {
	cfg := s.d.cfg
	if !cfg.shortOn() || (channel != llm.ChannelContent && channel != llm.ChannelReasoning) {
		return nil
	}
	b := s.short[channel]
	if b == nil {
		b = &shortBuf{space: -1, next: cfg.ShortMinBytes}
		s.short[channel] = b
	}
	b.tail = append(b.tail, delta...)
	if len(b.tail) > 2*shortTailBytes {
		drop := len(b.tail) - shortTailBytes
		b.tail = b.tail[:copy(b.tail, b.tail[drop:])]
		b.base += drop
	}
	var found *llm.RepetitionInfo
	var foundAt int
	for i := 0; i < len(delta); i++ {
		c := delta[i]
		off := b.total
		b.total++
		switch c {
		case ' ', '\t':
			b.space = b.n
			continue
		case '\n', '\r', '\f', '\v':
			continue
		}
		n := b.n
		b.ring[n%shortRing], b.off[n%shortRing] = c, off
		b.n++
		for p := 1; p <= shortMaxPeriod; p++ {
			switch {
			case n < p:
				// Too few bytes to compare: the run is everything so far.
				if n == 0 {
					b.start[p] = off
				}
			case b.ring[(n-p)%shortRing] == c:
				b.run[p]++
			default:
				b.run[p] = 0
				b.start[p] = b.off[(n-p+1)%shortRing]
			}
		}
		if info := s.shortFinding(b, channel); info != nil {
			found, foundAt = info, b.total
		}
	}
	if found != nil {
		// Trailing counts to the end of the delta, which the caller holds.
		found.Trailing += b.total - foundAt
	}
	return found
}

// shortFinding reports the shortest qualifying period whose run has reached
// the next report point, nil when none has.
func (s *Session) shortFinding(b *shortBuf, channel string) *llm.RepetitionInfo {
	for p := 1; p <= shortMaxPeriod; p++ {
		covered := min(b.run[p]+p, b.n)
		if covered < b.next || covered < 2*p {
			continue
		}
		if !s.shortBlockCounts(b, p) {
			continue
		}
		b.next = covered + max(s.d.cfg.ShortMinBytes/4, 1)
		// The run's start, or the tail's when the run began before it.
		region := b.tail[max(b.start[p]-b.base, 0):]
		for len(region) > 0 && !utf8.RuneStart(region[0]) {
			region = region[1:]
		}
		start := b.base + len(b.tail) - len(region)
		keep := min(len(region), compressKeepBytes)
		for keep < len(region) && !utf8.RuneStart(region[keep]) {
			keep++
		}
		sample := string(region[:keep])
		return &llm.RepetitionInfo{
			Where: channel, Kind: KindShort, Period: p, Reps: covered / p,
			Trailing: b.total - start - keep, Sample: sample, First: sample, Last: sample,
		}
	}
	return nil
}

// shortBlockCounts reports whether period p's block is one the kind counts:
// see the rules at the top of this file. The block is read as runes from its
// two newest copies, so a multi-byte rune the period cuts is seen whole once.
func (s *Session) shortBlockCounts(b *shortBuf, p int) bool {
	var block [2 * shortMaxPeriod]byte
	k := 0
	for i := b.n - min(2*p, b.n); i < b.n; i++ {
		block[k] = b.ring[i%shortRing]
		k++
	}
	var first rune = -1
	letters, distinct := false, false
	for _, r := range string(block[:k]) {
		switch {
		case r == '|' || unicode.IsDigit(r):
			return false
		case unicode.IsLetter(r):
			if letters && r != first {
				distinct = true
			}
			if !letters {
				letters, first = true, r
			}
		}
	}
	if !letters {
		return true
	}
	runStart := b.n - min(b.run[p]+p, b.n)
	return distinct && b.space > runStart
}
