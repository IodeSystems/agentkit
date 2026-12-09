package loopdetector

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// The degenerate streams dun measured, each of which ran ~12 minutes to
// MaxTokens on a local model because no rule of the guard saw it.
func degenerateCases() map[string]string {
	irregular := func() string {
		var b strings.Builder
		x := 7
		for b.Len() < 20000 {
			x = (x*1103515245 + 12345) & 0x7fffffff
			b.WriteString(strings.Repeat(".", 60+x%80) + "\n")
		}
		return b.String()
	}
	return map[string]string{
		"dots x20000":                         strings.Repeat(".", 20000),
		"dots, newline every 96":              strings.Repeat(strings.Repeat(".", 95)+"\n", 210),
		"dots, irregular newline gaps 60-139": irregular(),
		"14-byte phrase x1500":                strings.Repeat("the quick fox ", 1500),
		"33-byte sentence x600":               strings.Repeat("I will check the file again now. ", 600),
	}
}

// Output a model legitimately streams, which must not be cut at the defaults.
func legitCases(t *testing.T) map[string]string {
	t.Helper()
	cases := map[string]string{}
	for _, f := range []string{"client.go", "repetition.go", "capabilities.go", "stall.go"} {
		b, err := os.ReadFile(filepath.Join("..", "llm", f))
		if err != nil {
			t.Fatalf("fixture %s: %v", f, err)
		}
		cases["go source "+f] = string(b)
	}
	r := rand.New(rand.NewSource(1))
	words := strings.Fields("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima " +
		"mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu")
	word := func() string { return words[r.Intn(len(words))] }

	type item struct {
		ID       int               `json:"id"`
		Name     string            `json:"name"`
		Email    string            `json:"email"`
		Created  string            `json:"created_at"`
		Score    float64           `json:"score"`
		Active   bool              `json:"active"`
		Tags     []string          `json:"tags"`
		Address  map[string]string `json:"address"`
		Balances []int             `json:"balances"`
	}
	var items []item
	for i := range 500 {
		items = append(items, item{
			ID: 10000 + r.Intn(90000), Name: word() + " " + word(),
			Email:   fmt.Sprintf("%s.%s%d@example.com", word(), word(), r.Intn(1000)),
			Created: fmt.Sprintf("2026-%02d-%02dT%02d:%02d:%02dZ", 1+r.Intn(12), 1+r.Intn(28), r.Intn(24), r.Intn(60), r.Intn(60)),
			Score:   float64(r.Intn(100000)) / 100, Active: i%3 != 0,
			Tags:     []string{word(), word()},
			Address:  map[string]string{"street": fmt.Sprintf("%d %s St", r.Intn(9999), word()), "city": word(), "zip": fmt.Sprintf("%05d", r.Intn(99999))},
			Balances: []int{r.Intn(5000), r.Intn(5000), r.Intn(5000)},
		})
	}
	j, _ := json.MarshalIndent(items, "", "  ")
	cases["json, 500 objects, indented"] = string(j)

	var md strings.Builder
	md.WriteString("| id | name | status | updated | notes |\n| --- | --- | --- | --- | --- |\n")
	for i := range 400 {
		fmt.Fprintf(&md, "| %d | %s %s | %s | 2026-%02d-%02d | %s %s %s |\n", i+1, word(), word(),
			[]string{"ok", "failed", "pending"}[r.Intn(3)], 1+r.Intn(12), 1+r.Intn(28), word(), word(), word())
	}
	cases["markdown table, 400 rows"] = md.String()

	raw := make([]byte, 12000)
	r.Read(raw)
	cases["base64 of random bytes"] = base64.StdEncoding.EncodeToString(raw)

	var csv strings.Builder
	csv.WriteString("timestamp,sensor,temp_c,humidity,pressure_hpa,voltage\n")
	for i := range 600 {
		fmt.Fprintf(&csv, "%d,%d,%.2f,%.1f,%.1f,%.3f\n", 1764500000+i*60, r.Intn(16),
			15+r.Float64()*10, 30+r.Float64()*40, 990+r.Float64()*30, 3.2+r.Float64()*0.2)
	}
	cases["numeric csv, 600 rows"] = csv.String()

	// Deeply nested config with blank lines between blocks: the shape the old
	// period tests guarded with synthetic tabs.
	var ind strings.Builder
	for i := range 120 {
		fmt.Fprintf(&ind, "service_%d:\n", i)
		for d := 1; d <= 6; d++ {
			fmt.Fprintf(&ind, "%s%s: %s\n", strings.Repeat("    ", d), word(), word())
		}
		fmt.Fprintf(&ind, "%sreplicas: %d\n\n\n", strings.Repeat("    ", 6), r.Intn(9))
	}
	cases["deep indentation + blank lines"] = ind.String()

	// Rows that differ in a counter only: the most repetitive legit output met.
	rows := func(format string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i, i*7+3)
		}
		return b.String()
	}
	cases["rows differing in a counter"] = rows("| item %04d | ok | 2026-07-28 | a reasonably long description %d |\n", 400)
	cases["log lines"] = rows("2026-07-28T10:00:00Z INFO worker %d finished job in %d milliseconds without error\n", 400)
	cases["generated go, one stmt per step"] = rows("if err := step%d(ctx); err != nil {\n\treturn fmt.Errorf(\"step %d: %%w\", err)\n}\n", 200)
	return cases
}

// bestWindow is the highest ratio of any window the detector would check, at
// the default size and cadence.
func bestWindow(s string) float64 {
	c := Config{}.resolve()
	best := 0.0
	for end := c.CompressWindow; end <= len(s); end += c.CompressWindow / 4 {
		best = max(best, compressRatio([]byte(s[end-c.CompressWindow:end])))
	}
	return best
}

// The ratios behind the defaults, logged so a change of fixture or level shows
// in -v output. The doc comment in compress.go records them.
func TestCompressRatios(t *testing.T) {
	for name, s := range legitCases(t) {
		t.Logf("legit      %6.1fx  %s (%d B)", bestWindow(s), name, len(s))
	}
	zeros := strings.Repeat("| 0 | 0 | 0 | 0 |\n", 400)
	t.Logf("legit?     %6.1fx  markdown table of zeros", bestWindow(zeros))
	for name, s := range degenerateCases() {
		t.Logf("degenerate %6.1fx  %s", bestWindow(s), name)
	}
}

// What a model streams legitimately must not be counted as a compress loop,
// in content or in reasoning.
func TestCompressDoesNotCutLegitOutput(t *testing.T) {
	for name, s := range legitCases(t) {
		for _, ch := range []string{llm.ChannelContent, llm.ChannelReasoning} {
			sess := New(Config{}).Begin(nil)
			if info := watch4(sess, ch, s); info != nil {
				t.Errorf("%s on %s: false positive: %s", name, ch, info)
			}
			if n, kind := sess.Loops(); kind == KindCompress {
				t.Errorf("%s on %s: counted a %d compress loop", name, ch, n)
			}
		}
	}
}

// dun's measured misses, fed 4 bytes at a time as a local model streams them,
// must be cut in content and in reasoning, and say what they are.
func TestCompressCutsTheMeasuredMissesInContentAndReasoning(t *testing.T) {
	for name, s := range degenerateCases() {
		for _, ch := range []string{llm.ChannelContent, llm.ChannelReasoning} {
			info := watch4(New(Config{ShortMinBytes: -1}).Begin(nil), ch, s)
			if info == nil {
				t.Errorf("%s on %s: not cut", name, ch)
				continue
			}
			if info.Kind != KindCompress && info.Kind != KindExact {
				t.Errorf("%s on %s: kind %q", name, ch, info.Kind)
			}
			if info.Kind == KindCompress && info.Where != ch {
				t.Errorf("%s on %s: Where %q", name, ch, info.Where)
			}
		}
	}
}

// A file write arrives in a tool call's arguments, and a legitimate file can
// compress past any ratio (a table of zeros is ~105x). The kind never reads
// that channel, whatever the config.
func TestCompressNeverCutsAToolChannel(t *testing.T) {
	for name, s := range map[string]string{
		"table of zeros": strings.Repeat("| 0 | 0 | 0 | 0 |\n", 600),
		"zeros":          strings.Repeat("0", 20000),
		"dots":           strings.Repeat(".", 20000),
		"spaces":         strings.Repeat(" ", 20000),
	} {
		d := New(Config{Tolerance: -1, CompressRatio: 2})
		sess := d.Begin(nil)
		if info := watch4(sess, llm.ToolChannel(0), s); info != nil {
			t.Errorf("%s: cut a tool channel: %s", name, info)
		}
		if c := d.Counters(); c.Detected[KindCompress] != 0 {
			t.Errorf("%s: counted a compress loop in tool arguments", name)
		}
	}
}

// The shapes MinPeriod lets through by design are this kind's.
func TestCompressCountsAPureShortCycle(t *testing.T) {
	for name, s := range map[string]string{
		"dots":       strings.Repeat(".", 20000),
		"tabs":       strings.Repeat("\t", 8000),
		"table rule": strings.Repeat("| --- | --- |\n", 600),
		"ab":         strings.Repeat("ab", 4000),
	} {
		info := watch4(New(Config{ShortMinBytes: -1}).Begin(nil), llm.ChannelContent, s)
		if info == nil || info.Kind != KindCompress || info.Period != 0 || info.Reps < 20 {
			t.Errorf("%s: want a compress finding, got %+v", name, info)
		}
	}
}

// The cut must not be found too late: within a window and a check of the loop
// starting.
func TestCompressCutsWithinAWindowOfTheLoop(t *testing.T) {
	prose := legitCases(t)["go source client.go"][:6000]
	s := New(Config{ShortMinBytes: -1}).Begin(nil)
	if info := watch4(s, llm.ChannelContent, prose); info != nil {
		t.Fatalf("cut the prose: %s", info)
	}
	dots := strings.Repeat(".", 50000)
	for i := 0; i < len(dots); i += 4 {
		if s.Watch(llm.ChannelContent, dots[i:i+4]) != nil {
			if n := i + 4; n > 4096+1024 {
				t.Errorf("cut after %d bytes of dots, want within a window and a check", n)
			}
			return
		}
	}
	t.Fatal("never cut")
}

// agent trims Trailing bytes off the reply. The trimmed reply must keep all of
// the real text before the loop, and the start of the loop (so the model is
// shown what it did), and drop the rest: persisted, the copies prime the next
// round to continue them.
func TestCompressTrailingKeepsTheTextAndTheLoopsStart(t *testing.T) {
	prose := legitCases(t)["go source client.go"][:3000]
	for name, loop := range degenerateCases() {
		// The period rule and the sentence detectors (a window that never fills)
		// are out of the way so that the finding is this kind's.
		s := New(Config{Window: 1 << 20, Exact: llm.RepetitionGuard{MinPeriod: 1 << 20}, ShortMinBytes: -1}).Begin(nil)
		if info := watch4(s, llm.ChannelContent, prose); info != nil {
			t.Fatalf("cut the prose: %s", info)
		}
		reply := prose
		var info *llm.RepetitionInfo
		for i := 0; i < len(loop) && info == nil; i += 4 {
			d := loop[i:min(i+4, len(loop))]
			reply += d
			info = s.Watch(llm.ChannelContent, d)
		}
		if info == nil || info.Kind != KindCompress {
			t.Errorf("%s: want a compress cut, got %+v", name, info)
			continue
		}
		kept := reply[:len(reply)-info.Trailing]
		if !strings.HasPrefix(kept, prose) {
			t.Errorf("%s: the trim cut into the text before the loop: kept %d of its %d bytes",
				name, len(kept), len(prose))
			continue
		}
		if got := len(kept) - len(prose); got < 100 || got > compressKeepBytes+compressStep {
			t.Errorf("%s: kept %d bytes of the loop, want its start (~200)", name, got)
		}
		if !strings.HasSuffix(kept, info.Sample) {
			t.Errorf("%s: Sample is not the kept start of the loop", name)
		}
	}
}

// A loop entered long before the window: Trailing must reach back past it,
// or most of the loop is persisted and re-prompted from.
func TestCompressTrailingReachesBeforeTheWindow(t *testing.T) {
	cfg := Config{}.resolve()
	prose := legitCases(t)["go source client.go"][:3000]
	loop := strings.Repeat("the quick fox ", 900) // 12.6 KB, three windows
	tail := []byte(prose + loop)
	ratio := compressRatio(tail[len(tail)-cfg.CompressWindow:])
	info := compressFinding(tail, llm.ChannelContent, ratio, cfg)
	kept := len(tail) - info.Trailing
	start := len(tail) - len(loop)
	if kept < start || kept > start+compressKeepBytes+compressStep {
		t.Errorf("kept up to %d, loop starts at %d: Trailing %d does not reach the loop's start",
			kept, start, info.Trailing)
	}
}

// Negative in either field turns the kind off.
func TestCompressOff(t *testing.T) {
	s := strings.Repeat(".", 20000)
	for _, c := range []Config{{CompressWindow: -1, ShortMinBytes: -1}, {CompressRatio: -1, ShortMinBytes: -1}} {
		d := New(c)
		if info := watch4(d.Begin(nil), llm.ChannelContent, s); info != nil {
			t.Errorf("%+v: cut with the kind off: %s", c, info)
		}
		if n := d.Counters().Detected[KindCompress]; n != 0 {
			t.Errorf("%+v: counted %d compress loops with the kind off", c, n)
		}
	}
}

// The finding must survive the proxy's JSON (the `loop` object) with its kind.
func TestCompressFindingRoundTripsAsJSON(t *testing.T) {
	info := watch4(New(Config{ShortMinBytes: -1}).Begin(nil), llm.ChannelContent, strings.Repeat(".", 20000))
	b, _ := json.Marshal(info)
	var back llm.RepetitionInfo
	if err := json.Unmarshal(b, &back); err != nil || back.Kind != KindCompress || back.Reps != info.Reps {
		t.Fatalf("round trip: %s -> %+v (%v)", b, back, err)
	}
	if !strings.Contains(info.String(), "compresses") {
		t.Errorf("String() does not say what was found: %s", info)
	}
}

// BenchmarkCompressCheck is the cost of one check: one default window deflated
// at BestSpeed, run every 1 KB of a stream once 4 KB has arrived.
func BenchmarkCompressCheck(b *testing.B) {
	src, _ := os.ReadFile(filepath.Join("..", "llm", "client.go"))
	win := src[:4096]
	b.SetBytes(int64(len(win)))
	b.ReportAllocs()
	for b.Loop() {
		compressRatio(win)
	}
}
