package loopdetector

import (
	"compress/flate"
	"sync"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/llm"
)

// The compress kind: degenerate output with no period to find.
//
// llm.RepetitionGuard's period rule looks for one block repeated back to back
// and must ignore blocks shorter than its MinPeriod, because short cycles are
// what blank lines and indentation look like. Measured in dun, that leaves
// three shapes a local model can stream for ~12 minutes until MaxTokens: 20 KB
// of "."; "." runs with "\n" at irregular 60-139 byte gaps (no period at all);
// and "the quick fox " 1500 times (a 14-byte period, under MinPeriod).
//
// What they share is that they carry almost no information. A general-purpose
// compressor measures exactly that, with no notion of period, alignment or
// tokens: the last Config.CompressWindow bytes of a channel are deflated
// (BestSpeed, the cheapest level that still finds matches; HuffmanOnly cannot
// get past ~8x on one repeated byte) and a ratio of Config.CompressRatio or
// more is a loop whose count is that ratio.
//
// WHY IT LIVES HERE AND NOT IN THE GUARD (Carl, 2026-11-30). It is a heuristic
// with known false positives: a markdown table of zeros is 105x and a real
// file. llm.RepetitionGuard is on by default and cuts, so it takes only rules
// that cannot misfire on ordinary output. A host that installs this package
// has chosen a count and a Tolerance, and a heuristic belongs behind that
// choice. It reads content and reasoning ONLY: tool-call arguments carry file
// writes, and a legitimate file can compress past any useful ratio. There is no
// option to turn that on.
//
// Why the default ratio is 20. Each figure is the best-compressing 4096-byte
// window checked (every 1 KB) at BestSpeed; TestCompressRatios logs them:
//
//	legit                                    degenerate
//	Go source                       2.3-2.7x "." x20000                   178x
//	JSON, 500 objects, indented        3.8x  "." + "\n" every 96 bytes    102x
//	markdown table, 400 rows           3.5x  "the quick fox " x1500        98x
//	base64 of random bytes             1.0x  33-byte sentence x600         65x
//	numeric CSV, 600 rows              2.7x  "." + "\n" gaps 60-139       34x
//	deep indentation + blank lines     4.9x
//	rows differing in a counter       10-12x (log lines, generated Go, a table)
//
// Legit tops out at 11.5x and degenerate starts at 33.9x; 20 sits between.
// The realistic case found above it is a markdown table of zeros (105x): it is
// counted. That is the cost this kind accepts, since 4 KB of "| 0 | 0 |" says
// as little as 4 KB of ".". A host that streams such tables sets
// CompressRatio higher or negative.
//
// Cost: one check deflates 4 KB, ~39 us and no allocations (BenchmarkCompressCheck,
// on Go source), i.e. under 40 us per 1 KB of stream.

// compressor is a reusable deflater that only counts its output. A
// flate.Writer is hundreds of KB of tables, so it is pooled rather than held per
// channel: most channels never reach a full window.
type compressor struct {
	fw *flate.Writer
	n  int
}

func (c *compressor) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

var compressors = sync.Pool{New: func() any {
	c := &compressor{}
	c.fw, _ = flate.NewWriter(c, flate.BestSpeed) // only errors on a bad level
	return c
}}

// deflatedSize returns how many bytes b deflates to at BestSpeed.
func deflatedSize(b []byte) int {
	c := compressors.Get().(*compressor)
	c.n = 0
	c.fw.Reset(c)
	c.fw.Write(b)
	c.fw.Close()
	n := c.n
	compressors.Put(c)
	return n
}

// compressRatio is len(b) over its deflated size.
func compressRatio(b []byte) float64 {
	return float64(len(b)) / float64(max(deflatedSize(b), 1))
}

// compressStep is the resolution, in bytes, at which degenerateStart finds
// where the degenerate region begins.
const compressStep = 128

// compressKeepBytes is how much of the degenerate region a finding's Trailing
// leaves: the model is shown the start of what it did, and the copies that
// would prime the next round to continue it are not persisted.
const compressKeepBytes = 200

// degenerateStart returns where the degenerate region at the end of tail
// begins, given that the last window bytes compress at ratio or more.
//
// The window is not the region: a loop entered 500 bytes ago fills a window
// whose first 3.5 KB are the answer the model was giving, and one entered long
// ago reaches back further than the window. So the boundary is found by what a
// step of compressStep bytes COSTS: prepending a step of more of the same adds
// almost nothing to the deflated size, prepending real text adds most of its
// length. A step is degenerate when it costs less than step/ratio, the rate
// the rule fires at. Walk back from the window while steps are degenerate,
// then forward from the window's start while they are not.
//
// It runs once per finding, so its cost (a few dozen deflates of at most tail)
// is paid by a stream that is being cut anyway.
func degenerateStart(tail []byte, window int, ratio float64) int {
	n := len(tail)
	start := n - window
	cheap := func(cost int) bool { return float64(cost)*ratio < compressStep }
	size := deflatedSize(tail[start:])
	for start-compressStep >= 0 {
		s := deflatedSize(tail[start-compressStep:])
		if !cheap(s - size) {
			break
		}
		start, size = start-compressStep, s
	}
	if start == n-window {
		for start+compressStep < n {
			s := deflatedSize(tail[start+compressStep:])
			if cheap(size - s) {
				break
			}
			start, size = start+compressStep, s
		}
	}
	for start < n && !utf8.RuneStart(tail[start]) {
		start++
	}
	return start
}

// compressBuf is one channel's recent bytes: four windows, so that
// degenerateStart can find a region that began before the window did.
type compressBuf struct {
	tail  []byte
	since int // new bytes since the last check
}

func (c Config) compressOn() bool { return c.CompressWindow > 0 && c.CompressRatio > 0 }

// watchCompress feeds a delta of a content or reasoning channel and returns a
// finding once the window compresses past CompressRatio. Tool channels never
// reach it. Its Reps is the ratio rounded down, the count report() weighs
// against Tolerance.
func (s *Session) watchCompress(channel, delta string) *llm.RepetitionInfo {
	cfg := s.d.cfg
	if !cfg.compressOn() || (channel != llm.ChannelContent && channel != llm.ChannelReasoning) {
		return nil
	}
	b := s.compress[channel]
	if b == nil {
		b = &compressBuf{}
		s.compress[channel] = b
	}
	b.tail = append(b.tail, delta...)
	if keep := 4 * cfg.CompressWindow; len(b.tail) > 2*keep {
		// Copy down rather than reslice so the backing array does not grow
		// without bound; at twice the size so the copy is not paid per token.
		b.tail = b.tail[:copy(b.tail, b.tail[len(b.tail)-keep:])]
	}
	b.since += len(delta)
	win := cfg.CompressWindow
	if len(b.tail) < win || b.since < win/4 {
		return nil
	}
	b.since = 0
	ratio := compressRatio(b.tail[len(b.tail)-win:])
	if ratio < cfg.CompressRatio {
		return nil
	}
	return compressFinding(b.tail, channel, ratio, cfg)
}

// compressFinding reports the degenerate region at the end of tail. Trailing
// drops all of it but its first compressKeepBytes.
func compressFinding(tail []byte, where string, ratio float64, cfg Config) *llm.RepetitionInfo {
	start := degenerateStart(tail, cfg.CompressWindow, cfg.CompressRatio)
	region := tail[start:]
	keep := min(len(region), compressKeepBytes)
	for keep < len(region) && !utf8.RuneStart(region[keep]) {
		keep++
	}
	sample := string(region[:keep])
	return &llm.RepetitionInfo{
		Where: where, Kind: KindCompress, Reps: int(ratio),
		Trailing: len(region) - keep, Sample: sample, First: sample, Last: sample,
	}
}
