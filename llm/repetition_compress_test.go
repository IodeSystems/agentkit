package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		b, err := os.ReadFile(f)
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

// bestWindow is the highest ratio of any window the guard would check, at the
// default size and cadence.
func bestWindow(s string) float64 {
	g := RepetitionGuard{}.resolve()
	best := 0.0
	for end := g.CompressWindow; end <= len(s); end += g.CompressWindow / 4 {
		best = max(best, compressRatio([]byte(s[end-g.CompressWindow:end])))
	}
	return best
}

func feedChunks(w StreamWatcher, channel, s string, n int) *RepetitionInfo {
	for i := 0; i < len(s); i += n {
		if info := w.Watch(channel, s[i:min(i+n, len(s))]); info != nil {
			return info
		}
	}
	return nil
}

// The ratios behind the defaults, logged so a change of fixture or level shows
// in -v output. The doc comment in repetition_compress.go records them.
func TestCompressRuleRatios(t *testing.T) {
	for name, s := range legitCases(t) {
		t.Logf("legit      %6.1fx  %s (%d B)", bestWindow(s), name, len(s))
	}
	zeros := strings.Repeat("| 0 | 0 | 0 | 0 |\n", 400)
	t.Logf("legit?     %6.1fx  markdown table of zeros", bestWindow(zeros))
	for name, s := range degenerateCases() {
		t.Logf("degenerate %6.1fx  %s", bestWindow(s), name)
	}
}

// What a model streams legitimately must not be cut, in content or in a tool
// call's arguments (a file being written arrives there).
func TestCompressRuleDoesNotCutLegitOutput(t *testing.T) {
	for name, s := range legitCases(t) {
		for _, ch := range []string{ChannelContent, ToolChannel(0)} {
			if info := feedChunks(NewStreamWatcher(RepetitionGuard{}), ch, s, 4); info != nil {
				t.Errorf("%s on %s: false positive: %s", name, ch, info)
			}
		}
	}
}

// The measured misses, fed 4 bytes at a time as a local model streams them,
// must be cut by the default guard in content, and in a tool call's arguments
// once the host opts in with CompressArgs.
func TestCompressRuleCutsTheMeasuredMisses(t *testing.T) {
	for name, s := range degenerateCases() {
		for _, ch := range []string{ChannelContent, ToolChannel(0)} {
			info := feedChunks(NewStreamWatcher(RepetitionGuard{CompressArgs: true}), ch, s, 4)
			if info == nil {
				t.Errorf("%s on %s: not cut", name, ch)
				continue
			}
			if info.Rule == "" {
				t.Errorf("%s on %s: finding names no rule: %+v", name, ch, info)
			}
		}
	}
}

// The three shapes MinPeriod lets through by design are the compress rule's.
func TestCompressRuleCutsAPureShortCycle(t *testing.T) {
	for name, s := range map[string]string{
		"dots":       strings.Repeat(".", 20000),
		"tabs":       strings.Repeat("\t", 8000),
		"table rule": strings.Repeat("| --- | --- |\n", 600),
		"ab":         strings.Repeat("ab", 4000),
	} {
		info := feedChunks(NewStreamWatcher(RepetitionGuard{}), ChannelContent, s, 4)
		if info == nil || info.Rule != RuleCompress || info.Period != 0 || info.Ratio < 20 || info.Reps != int(info.Ratio) {
			t.Errorf("%s: want a compress finding, got %+v", name, info)
		}
	}
}

// The cut must not be found too late: a stream is cut within a window and a
// check of the loop starting.
func TestCompressRuleCutsWithinAWindowOfTheLoop(t *testing.T) {
	prose := legitCases(t)["go source client.go"][:6000]
	w := NewStreamWatcher(RepetitionGuard{})
	sent := len(prose)
	if info := feedChunks(w, ChannelContent, prose, 4); info != nil {
		t.Fatalf("cut the prose: %s", info)
	}
	dots := strings.Repeat(".", 50000)
	for i := 0; i < len(dots); i += 4 {
		sent += 4
		if w.Watch(ChannelContent, dots[i:i+4]) != nil {
			if n := sent - len(prose); n > 4096+1024 {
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
func TestCompressRuleTrailingKeepsTheTextAndTheLoopsStart(t *testing.T) {
	prose := legitCases(t)["go source client.go"][:3000]
	for name, loop := range degenerateCases() {
		w := NewStreamWatcher(RepetitionGuard{CompressRatio: 20, MinPeriod: 1 << 20})
		reply := prose
		if info := feedChunks(w, ChannelContent, prose, 4); info != nil {
			t.Fatalf("cut the prose: %s", info)
		}
		var info *RepetitionInfo
		for i := 0; i < len(loop) && info == nil; i += 4 {
			d := loop[i:min(i+4, len(loop))]
			reply += d
			info = w.Watch(ChannelContent, d)
		}
		if info == nil || info.Rule != RuleCompress {
			t.Errorf("%s: want a compress cut, got %+v", name, info)
			continue
		}
		kept := reply[:len(reply)-info.Trailing]
		if !strings.HasPrefix(kept, prose) {
			t.Errorf("%s: the trim cut into the text before the loop: kept %d of its %d bytes",
				name, len(kept), len(prose))
			continue
		}
		if got := len(kept) - len(prose); got < 100 || got > 200+compressStep {
			t.Errorf("%s: kept %d bytes of the loop, want its start (~200)", name, got)
		}
		if !strings.HasSuffix(kept, info.Sample) {
			t.Errorf("%s: Sample is not the kept start of the loop", name)
		}
	}
}

// A loop entered long before the window: Trailing must reach back past it,
// or most of the loop is persisted and re-prompted from.
func TestCompressRuleTrailingReachesBeforeTheWindow(t *testing.T) {
	g := RepetitionGuard{CompressRatio: 1e9} // never cuts on its own
	w := newRepWatcher(g, "content")
	prose := legitCases(t)["go source client.go"][:3000]
	loop := strings.Repeat("the quick fox ", 900) // 12.6 KB, three windows
	w.feed(prose)
	w.feed(loop)
	w.cfg.CompressRatio = 20
	info := w.compressFinding(compressRatio(w.tail[len(w.tail)-w.cfg.CompressWindow:]))
	kept := len(w.tail) - info.Trailing
	start := len(w.tail) - len(loop)
	if kept < start || kept > start+200+compressStep {
		t.Errorf("kept up to %d, loop starts at %d: Trailing %d does not reach the loop's start",
			kept, start, info.Trailing)
	}
}

// Negative in either field turns the rule off; the period rule stays.
func TestCompressRuleOff(t *testing.T) {
	s := strings.Repeat(".", 20000)
	for _, g := range []RepetitionGuard{{CompressWindow: -1}, {CompressRatio: -1}} {
		if info := feedChunks(NewStreamWatcher(g), ChannelContent, s, 4); info != nil {
			t.Errorf("%+v: cut with the rule off: %s", g, info)
		}
	}
}

// The finding must survive the proxy's JSON (the `loop` object) with its rule.
func TestCompressFindingRoundTripsAsJSON(t *testing.T) {
	info := feedChunks(NewStreamWatcher(RepetitionGuard{}), ChannelContent, strings.Repeat(".", 20000), 4)
	b, _ := json.Marshal(info)
	var back RepetitionInfo
	if err := json.Unmarshal(b, &back); err != nil || back.Rule != RuleCompress || back.Ratio != info.Ratio {
		t.Fatalf("round trip: %s → %+v (%v)", b, back, err)
	}
	if !strings.Contains(info.String(), "compresses") {
		t.Errorf("String() does not say what was found: %s", info)
	}
}

// BenchmarkCompressCheck is the cost of one check: one default window deflated
// at BestSpeed, run every 1 KB of a stream once 4 KB has arrived.
func BenchmarkCompressCheck(b *testing.B) {
	src, _ := os.ReadFile(filepath.Join(".", "client.go"))
	win := src[:4096]
	b.SetBytes(int64(len(win)))
	b.ReportAllocs()
	for b.Loop() {
		compressRatio(win)
	}
}

// A file write is not cut by compressibility by default: a table of zeros in a
// tool call's arguments compresses ~105x and is a legitimate file.
func TestCompressRuleLeavesToolArgumentsAloneByDefault(t *testing.T) {
	zeros := strings.Repeat("| 0 | 0 | 0 | 0 |\n", 600)
	if info := feedChunks(NewStreamWatcher(RepetitionGuard{}), ToolChannel(0), zeros, 4); info != nil && info.Rule == RuleCompress {
		t.Fatalf("default guard cut a file write by compressibility: %s", info)
	}
	if info := feedChunks(NewStreamWatcher(RepetitionGuard{}), ChannelContent, zeros, 4); info == nil || info.Rule != RuleCompress {
		t.Fatalf("content not cut by compressibility: %+v", info)
	}
}

// Through the real stream reader: dots in a tool call's arguments, 4 bytes a
// delta, are cut once the Client opts in with CompressArgs, and the call is
// not delivered.
func TestChatStreamCutsDotsInToolArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		head, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
			"tool_calls": []any{map[string]any{"index": 0, "id": "c1", "type": "function",
				"function": map[string]any{"name": "write", "arguments": `{"text":"`}}},
		}}}})
		fmt.Fprintf(w, "data: %s\n\n", head)
		for range 50000 / 4 {
			frag, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
				"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": "...."}}},
			}}}})
			if _, err := fmt.Fprintf(w, "data: %s\n\n", frag); err != nil {
				return
			}
			fl.Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", "m")
	c.Repetition.CompressArgs = true
	ch, err := c.ChatStream(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	var rep *RepetitionInfo
	calls := 0
	for chunk := range ch {
		if chunk.ToolCall != nil {
			calls++
		}
		if chunk.StopReason == StopReasonRepetition {
			rep = chunk.Repetition
		}
	}
	if rep == nil || rep.Rule != RuleCompress || !strings.Contains(rep.Where, "write") {
		t.Fatalf("Repetition = %+v, want a compress cut in write's arguments", rep)
	}
	if calls != 0 {
		t.Errorf("delivered %d calls built from the loop", calls)
	}
}
