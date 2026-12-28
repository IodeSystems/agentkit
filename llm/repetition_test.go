package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The measured failure: an 85-character fragment of a legal property
// description, re-emitted until the server's context limit — ~30 minutes.
const loopingBlock = "EXCLUSIVE OF THE EASTERLY 100 FEET\\nOF SAID LOTS 7 TO 10, EXCLUSIVE OF THE EASTERLY "

func TestRepetitionTripsOnTheMeasuredLoop(t *testing.T) {
	w := newRepWatcher(RepetitionGuard{}, "content")
	var info *RepetitionInfo
	for i := 0; i < 200 && info == nil; i++ {
		info = w.feed(loopingBlock)
	}
	if info == nil {
		t.Fatal("a block repeated 200 times was not detected as a loop")
	}
	if info.Period != len(loopingBlock) {
		t.Errorf("period = %d, want the block length %d (a multiple means the shortest period was missed)",
			info.Period, len(loopingBlock))
	}
	if info.Trailing != (info.Reps-1)*info.Period {
		t.Errorf("Trailing = %d, want (%d-1)*%d — the redundant copies, leaving one intact",
			info.Trailing, info.Reps, info.Period)
	}
	// It must cut EARLY. Detecting the loop after a megabyte is not a fix.
	if got := info.Reps * info.Period; got > 4096 {
		t.Errorf("detected only after %d bytes; the point is to cut before the tokens are spent", got)
	}
}

// The real thing: 3,953 captured characters of the generation that ran 29.8
// minutes and produced 176,309 tokens from a 3,912-token prompt (corrallm
// activity id 107421, 2026-07-28 13:43, Qwen3-6-27B-MPT, finish_reason=length).
// It is a county surveyor's plat being transcribed by the VLM OCR path; the
// model transcribes cleanly for fifteen lines, then locks onto one clause.
//
// Note WHY this document seeds a loop: the source text legitimately repeats
// ("EXCLUSIVE OF ... EXCLUSIVE OF ..."), which is ordinary in a legal
// description. So the fixture also pins the boundary — the guard must fire on
// the runaway without firing on the document's own repetition.
func TestRepetitionCutsTheCapturedOCRRunaway(t *testing.T) {
	b, err := os.ReadFile("testdata/looping_ocr.txt")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	text := string(b)

	w := newRepWatcher(RepetitionGuard{}, "content")
	var info *RepetitionInfo
	var fed int
	for i := 0; i < len(text) && info == nil; i += 64 {
		j := min(i+64, len(text))
		fed = j
		info = w.feed(text[i:j])
	}
	if info == nil {
		t.Fatal("the guard did not fire on the generation that burned 30 minutes of GPU")
	}
	// The whole point is cutting EARLY. This ran to 176,309 tokens; the fixture
	// is the first ~4 KB, and detection must land well inside it.
	if fed > 2048 {
		t.Errorf("detected only after %d chars; too late to matter", fed)
	}
	if info.Period < 24 {
		t.Errorf("period %d is below MinPeriod — the minimal-period reduction is wrong", info.Period)
	}
	t.Logf("cut after %d chars: %s", fed, info)
}

// Legitimate output repeats constantly. These are the shapes that would make
// the guard unusable if it fired on them.
func TestRepetitionIgnoresOrdinaryRepetition(t *testing.T) {
	cases := map[string]string{
		"blank lines":         strings.Repeat("\n", 4000),
		"markdown table rule": strings.Repeat("| --- | --- |\n", 300),
		"indentation":         strings.Repeat("\t\t\t\t", 2000),
		"near-identical rows": func() string {
			var b strings.Builder
			for i := 0; i < 400; i++ {
				fmt.Fprintf(&b, "| item %04d | ok | 2026-07-28 | a reasonably long description |\n", i)
			}
			return b.String()
		}(),
		// Boilerplate that recurs but never back-to-back — the shape of a real
		// document, and the one most likely to be mistaken for a loop.
		"recurring boilerplate": func() string {
			var b strings.Builder
			for i := 0; i < 200; i++ {
				fmt.Fprintf(&b, "EXCLUSIVE OF THE EASTERLY 100 FEET OF SAID LOTS %d TO %d;\n"+
					"together with the appurtenances thereto, situate in the County of Record.\n",
					i, i+3)
			}
			return b.String()
		}(),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			w := newRepWatcher(RepetitionGuard{}, "content")
			for i := 0; i+64 <= len(text); i += 64 {
				if info := w.feed(text[i : i+64]); info != nil {
					t.Fatalf("false positive on %s: %s", name, info)
				}
			}
		})
	}
}

// Blank lines and single characters ARE repetition, but a guard that fires on
// them fires on everything. Only MinPeriod separates the two, so pin it.
func TestRepetitionRespectsMinPeriod(t *testing.T) {
	short := strings.Repeat("ab", 4000)
	if info := newRepWatcher(RepetitionGuard{}, "content").feed(short); info != nil {
		t.Fatalf("a 2-char cycle tripped the default guard: %s", info)
	}
	loose := RepetitionGuard{MinPeriod: 2, MinSpan: 64}
	if info := newRepWatcher(loose, "content").feed(short); info == nil {
		t.Fatal("a 2-char cycle was not detected even with MinPeriod=2")
	}
}

func TestRepetitionOffDisablesDetection(t *testing.T) {
	w := newRepWatcher(RepetitionGuard{Off: true}, "content")
	for i := 0; i < 200; i++ {
		if info := w.feed(loopingBlock); info != nil {
			t.Fatalf("Off did not disable detection: %s", info)
		}
	}
}

// The stream must be CUT, not merely reported: the caller sees a Done chunk
// carrying the reason, and content stops arriving.
func TestChatStreamCutsALoopingGeneration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("test server cannot flush")
		}
		for i := 0; i < 5000; i++ {
			delta, _ := json.Marshal(map[string]any{
				"choices": []any{map[string]any{"delta": map[string]any{"content": loopingBlock}}},
			})
			fmt.Fprintf(w, "data: %s\n\n", delta)
			fl.Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		fl.Flush()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", "m")
	ch, err := c.ChatStream(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	var chars int
	var stop StopReason
	var info *RepetitionInfo
	for chunk := range ch {
		chars += len(chunk.Content)
		if chunk.StopReason != "" {
			stop = chunk.StopReason
			info = chunk.Repetition
		}
	}
	if stop != StopReasonRepetition {
		t.Fatalf("StopReason = %q, want %q — the loop was not cut", stop, StopReasonRepetition)
	}
	if info == nil || info.Period != len(loopingBlock) {
		t.Fatalf("Repetition = %+v, want the %d-char block", info, len(loopingBlock))
	}
	// 5000 blocks were on offer; the cut must land in the first handful.
	if chars > 8192 {
		t.Errorf("consumed %d chars before cutting; the server offered %d",
			chars, 5000*len(loopingBlock))
	}
}

// The measured loop arrived inside a tool call's arguments, not in content.
func TestChatStreamCutsALoopInToolArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		head, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
			"tool_calls": []any{map[string]any{"index": 0, "id": "c1", "type": "function",
				"function": map[string]any{"name": "record_legal", "arguments": `{"text":"`}}},
		}}}})
		fmt.Fprintf(w, "data: %s\n\n", head)
		fl.Flush()
		for i := 0; i < 5000; i++ {
			frag, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"delta": map[string]any{
				"tool_calls": []any{map[string]any{"index": 0,
					"function": map[string]any{"arguments": loopingBlock}}},
			}}}})
			fmt.Fprintf(w, "data: %s\n\n", frag)
			fl.Flush()
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		fl.Flush()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", "m")
	ch, err := c.ChatStream(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	var stop StopReason
	var where string
	var calls int
	for chunk := range ch {
		if chunk.ToolCall != nil {
			calls++
		}
		if chunk.StopReason != "" {
			stop = chunk.StopReason
			where = chunk.Repetition.Where
		}
	}
	if stop != StopReasonRepetition {
		t.Fatalf("StopReason = %q, want %q — a loop in tool arguments went undetected", stop, StopReasonRepetition)
	}
	if !strings.Contains(where, "record_legal") {
		t.Errorf("Where = %q, want the offending tool named", where)
	}
	// A call built from mid-loop arguments must never reach the caller.
	if calls != 0 {
		t.Errorf("emitted %d tool call(s) from a looping argument buffer; want 0", calls)
	}
}

// A cut is not a cure: it stops the burn but leaves the CAUSE, and at
// temperature 0 the cause is deterministic. The sampling knobs are the only
// thing that gives a retry a different outcome, so they must reach the wire.
func TestSamplingCarriesRepetitionControls(t *testing.T) {
	f, p, r := 0.5, 0.2, 1.1
	body := map[string]any{}
	NewClient("http://x/v1", "", "m").applySampling(body, &ChatOpts{FrequencyPenalty: &f, PresencePenalty: &p, RepeatPenalty: &r})
	for k, want := range map[string]float64{
		"frequency_penalty": 0.5, "presence_penalty": 0.2, "repeat_penalty": 1.1,
	} {
		got, ok := body[k]
		if !ok {
			t.Errorf("%s never reached the request body", k)
			continue
		}
		if got != want {
			t.Errorf("%s = %v, want %v", k, got, want)
		}
	}
	// Unset must stay absent — sending a 0 would silently DISABLE a penalty the
	// server was configured with.
	empty := map[string]any{}
	NewClient("http://x/v1", "", "m").applySampling(empty, &ChatOpts{})
	for _, k := range []string{"frequency_penalty", "presence_penalty", "repeat_penalty"} {
		if _, ok := empty[k]; ok {
			t.Errorf("%s was sent despite being unset", k)
		}
	}
}

// Thinking is a channel like the others, and a generation looping there has
// shown the caller nothing yet. Trailing stays 0: the copies are not in the reply.
func TestRepetitionCutsALoopInReasoning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for range 200 {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":%q}}]}\n\n", loopingBlock)
		}
	}))
	defer srv.Close()

	ch, err := NewClient(srv.URL, "", "m").ChatStream(context.Background(), []Message{{Role: "user", Content: "go"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var last StreamChunk
	for c := range ch {
		if c.Done {
			last = c
		}
	}
	if last.StopReason != StopReasonRepetition || last.Repetition == nil {
		t.Fatalf("final chunk = %+v", last)
	}
	if r := last.Repetition; r.Where != ChannelReasoning || r.Trailing != 0 {
		t.Errorf("finding = %+v", r)
	}
}

func finalChunks(t *testing.T, sse string) (last StreamChunk, calls int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, sse)
	}))
	defer srv.Close()
	ch, err := NewClient(srv.URL, "", "m").ChatStream(context.Background(), []Message{{Role: "user", Content: "go"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := false
	for c := range ch {
		if c.ToolCall != nil {
			calls++
		}
		// The first Done is what a caller acts on: [DONE] adds a bare one.
		if c.Done && !done {
			last, done = c, true
		}
	}
	return last, calls
}

// A proxy that cut the stream reports it in the finish event. The caller must
// see what it sees for a cut of its own, and the open tool call must not arrive
// as broken JSON.
func TestAProxyCutIsAnsweredLikeOurOwn(t *testing.T) {
	last, calls := finalChunks(t, `data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"write","arguments":"{\"pa"}}]}}]}

data: {"choices":[{"delta":{},"finish_reason":"content_filter"}],"loop":{"where":"content","kind":"cycle","loops":3,"trailing":40,"sample":"again"}}

data: [DONE]

`)
	if last.StopReason != StopReasonRepetition || last.Repetition == nil {
		t.Fatalf("final chunk = %+v", last)
	}
	if r := last.Repetition; r.Kind != "cycle" || r.Reps != 3 || r.Trailing != 40 {
		t.Errorf("finding = %+v", r)
	}
	if calls != 0 {
		t.Errorf("%d tool calls delivered from a cut stream", calls)
	}
}

func TestAProviderContentFilterIsNotALoop(t *testing.T) {
	last, _ := finalChunks(t, `data: {"choices":[{"delta":{"content":"x"},"finish_reason":"content_filter"}]}

data: [DONE]

`)
	if last.StopReason != "" || last.Repetition != nil {
		t.Fatalf("final chunk = %+v", last)
	}
}

// A proxy reports a loop it let pass. Nothing was cut, so nothing changes for a
// caller that does not look.
func TestALoopThatPassedIsReportedAndCutsNothing(t *testing.T) {
	last, _ := finalChunks(t, `data: {"choices":[{"delta":{"content":"x"},"finish_reason":"stop"}],"loop":{"where":"content","kind":"cycle","loops":2}}

data: [DONE]

`)
	if last.StopReason != "" {
		t.Errorf("StopReason = %q", last.StopReason)
	}
	if last.Repetition == nil || last.Repetition.Reps != 2 {
		t.Errorf("Repetition = %+v", last.Repetition)
	}
}

// The guard does NOT cut by compressibility (Carl, 2026-11-30): that rule is a
// heuristic with false positives and lives in loopdetector, opt-in. These are
// dun's measured misses; with the default guard they run on to MaxTokens, and
// a regression that moves the rule back here makes this fail.
func TestDefaultGuardDoesNotCutOutputThatOnlyCompresses(t *testing.T) {
	for name, text := range map[string]string{
		"dots x20000":          strings.Repeat(".", 20000),
		"14-byte phrase x1500": strings.Repeat("the quick fox ", 1500),
	} {
		for _, ch := range []string{ChannelContent, ChannelReasoning, ToolChannel(0)} {
			w := NewStreamWatcher(RepetitionGuard{})
			for i := 0; i < len(text); i += 4 {
				if info := w.Watch(ch, text[i:min(i+4, len(text))]); info != nil {
					t.Fatalf("%s on %s: the default guard cut it: %s", name, ch, info)
				}
			}
		}
	}
}

// fakeClock is the RepetitionGuard.Clock seam: tests move time by hand so
// the elapsed bound is exercised without waiting real minutes. The mutex
// makes it safe for a ChatStream test, where the handler goroutine
// advances the clock and the stream goroutine reads it.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// A 64-character unit (all distinct bytes, so its minimal period is 64)
// repeated slowly. MinSpan is set far above anything fed, so a volume-only
// guard can never fire in this test: only the elapsed bound can cut it.
// A non-nil Watch return is the stop signal readStream acts on.
func TestRepetitionCutsByElapsedTimeNotVolume(t *testing.T) {
	unit := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-"
	if len(unit) != 64 {
		t.Fatalf("test unit is %d chars, want 64", len(unit))
	}
	clk := &fakeClock{t: time.Unix(0, 0).UTC()}
	const minSpan = 100_000
	w := NewStreamWatcher(RepetitionGuard{
		MinSpan:    minSpan,
		MaxElapsed: 60 * time.Second,
		CheckEvery: len(unit),
		Clock:      clk.now,
	})
	var info *RepetitionInfo
	var feeds, bytes int
	for i := 0; i < 200 && info == nil; i++ {
		clk.advance(time.Second)
		feeds++
		bytes += len(unit)
		info = w.Watch(ChannelContent, unit)
	}
	if info == nil {
		t.Fatal("repetition persisting past MaxElapsed was not cut (volume was far below MinSpan)")
	}
	if elapsed := clk.t.Sub(time.Unix(0, 0).UTC()); elapsed < 60*time.Second || elapsed > 70*time.Second {
		t.Errorf("cut after %v of fake time, want ~60s (onset + MaxElapsed), well below 20m", elapsed)
	}
	if bytes >= minSpan || bytes > 10_000 {
		t.Errorf("cut only after %d bytes (feeds=%d); the cut waited for volume, not elapsed time", bytes, feeds)
	}
	if info.Period != len(unit) || info.Reps < 3 {
		t.Errorf("finding = %+v, want period %d with at least 3 reps", info, len(unit))
	}
}

// A 24-character unit at 24 chars/sec — 240 chars per 10 seconds, well
// under 1000 per 10 seconds. MinSpan is unreachable in the test, so the
// cut must come from the elapsed bound, within 120s and far before the
// measured 277,622 characters.
func TestRepetitionCutsLowRateStreamWithin120s(t *testing.T) {
	unit := "abcdefghijklmnopqrstuvwx"
	if len(unit) != 24 {
		t.Fatalf("test unit is %d chars, want 24", len(unit))
	}
	clk := &fakeClock{t: time.Unix(0, 0).UTC()}
	w := NewStreamWatcher(RepetitionGuard{
		MinSpan:    100_000,
		MaxElapsed: 60 * time.Second,
		CheckEvery: len(unit),
		Clock:      clk.now,
	})
	var info *RepetitionInfo
	var bytes int
	for i := 0; i < 200 && info == nil; i++ {
		clk.advance(time.Second) // 24 chars per second: 240 per 10 seconds
		bytes += len(unit)
		info = w.Watch(ChannelContent, unit)
	}
	if info == nil {
		t.Fatal("low-rate repetition was not cut within 200 fake seconds")
	}
	if elapsed := clk.t.Sub(time.Unix(0, 0).UTC()); elapsed > 120*time.Second {
		t.Errorf("cut after %v, want within 120s of the repetition starting", elapsed)
	}
	if bytes >= 277_622 {
		t.Errorf("cut only after %d characters, want before 277622", bytes)
	}
	if info.Period != len(unit) {
		t.Errorf("period = %d, want %d", info.Period, len(unit))
	}
}

// Long, non-repeating output over far more than MaxElapsed of fake time.
// Elapsed time alone must never cut: only a periodic suffix can.
func TestRepetitionElapsedAloneDoesNotCutNonRepeating(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "entry %05d: the surveyor recorded a distinct bearing, distance and remark for parcel %05d.\n", i, i)
	}
	text := b.String()
	clk := &fakeClock{t: time.Unix(0, 0).UTC()}
	w := NewStreamWatcher(RepetitionGuard{Clock: clk.now}) // default 60s MaxElapsed
	for i := 0; i < len(text); i += 128 {
		clk.advance(10 * time.Second)
		if info := w.Watch(ChannelContent, text[i:min(i+128, len(text))]); info != nil {
			t.Fatalf("elapsed time alone cut non-repeating output after %v: %s", clk.t.Sub(time.Unix(0, 0).UTC()), info)
		}
	}
	if clk.t.Sub(time.Unix(0, 0).UTC()) <= 60*time.Second {
		t.Fatalf("test did not actually advance past MaxElapsed: %v", clk.t.Sub(time.Unix(0, 0).UTC()))
	}
}

// A repetition that is seen (onset recorded) and then diverges must not be
// cut when the clock passes MaxElapsed: divergence clears the onset.
func TestRepetitionBriefThenDivergesDoesNotCut(t *testing.T) {
	unit := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-"
	clk := &fakeClock{t: time.Unix(0, 0).UTC()}
	w := NewStreamWatcher(RepetitionGuard{
		MinSpan:    100_000,
		MaxElapsed: 60 * time.Second,
		CheckEvery: len(unit),
		Clock:      clk.now,
	})
	// Brief repetition: enough copies to record an onset, only seconds long.
	for i := 0; i < 4; i++ {
		clk.advance(time.Second)
		if info := w.Watch(ChannelContent, unit); info != nil {
			t.Fatalf("brief repetition cut early: %s", info)
		}
	}
	// Then diverge for 200 fake seconds — far past the onset's MaxElapsed.
	for i := 0; i < 20; i++ {
		clk.advance(10 * time.Second)
		line := fmt.Sprintf("diverging note %05d: a fresh observation about parcel %05d, bearing north-east.\n", i, i)
		if info := w.Watch(ChannelContent, line); info != nil {
			t.Fatalf("diverged stream cut after %v: %s", clk.t.Sub(time.Unix(0, 0).UTC()), info)
		}
	}
}

// End to end through ChatStream: the unit tests above prove repWatcher
// returns a finding for an elapsed-time cut, but only this proves the
// caller-visible contract — a Done chunk with StopReasonRepetition and a
// RepetitionInfo, not a natural end — and that the clock reaches the guard
// through Client.Repetition and NewStreamWatcher. MinSpan is far above
// anything fed, so volume cannot fire: only the elapsed bound can cut.
// The handler advances the fake clock 10s per delta and waits for the
// caller to consume each one, so the server cannot race ahead and the
// cut lands within a couple of deltas of onset+MaxElapsed.
func TestChatStreamCutsSlowLoopByElapsedTime(t *testing.T) {
	unit := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+-"
	if len(unit) != 64 {
		t.Fatalf("test unit is %d chars, want 64", len(unit))
	}
	clk := &fakeClock{t: time.Unix(0, 0).UTC()}
	const minSpan = 100_000
	const maxElapsed = 60 * time.Second
	// Buffered (capacity 1): the cutting delta is sent to the caller before
	// Watch runs, and the cut then closes the response body, so the handler
	// may exit via r.Context().Done() before this goroutine sends the ack
	// for that delta. An unbuffered send would block forever on a handler
	// that is already gone (and srv.Close would wait on it). Capacity 1 is
	// enough: the handler waits for one ack per delta, so at most one ack
	// is ever outstanding.
	ack := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Error("test server cannot flush")
			return
		}
		delta, _ := json.Marshal(map[string]any{
			"choices": []any{map[string]any{"delta": map[string]any{"content": unit}}},
		})
		for i := 0; i < 5000; i++ {
			clk.advance(10 * time.Second)
			if _, err := fmt.Fprintf(w, "data: %s\n\n", delta); err != nil {
				return
			}
			fl.Flush()
			select {
			case <-ack:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		fl.Flush()
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "k", "m")
	c.Repetition = RepetitionGuard{
		MinSpan:    minSpan,
		MaxElapsed: maxElapsed,
		CheckEvery: len(unit),
		Clock:      clk.now,
	}
	ch, err := c.ChatStream(context.Background(), []Message{{Role: "user", Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	var chars, contentChunks, doneChunks int
	var firstDone *StreamChunk
	sawDone := false
	for chunk := range ch {
		if chunk.Content != "" {
			if sawDone {
				t.Errorf("content %q arrived after the Done chunk", chunk.Content)
			}
			chars += len(chunk.Content)
			contentChunks++
			ack <- struct{}{}
		}
		if chunk.Done {
			sawDone = true
			doneChunks++
			if firstDone == nil {
				cp := chunk
				firstDone = &cp
			}
			if chunk.StopReason == "" {
				t.Errorf("Done chunk reported a natural end (StopReason %q), want the repetition cut-off", chunk.StopReason)
			}
		}
	}
	if doneChunks != 1 || firstDone == nil {
		t.Fatalf("saw %d Done chunks, want exactly 1 (the cut)", doneChunks)
	}
	if firstDone.StopReason != StopReasonRepetition {
		t.Fatalf("first Done StopReason = %q, want %q — the elapsed cut was not reported as a repetition cut-off",
			firstDone.StopReason, StopReasonRepetition)
	}
	info := firstDone.Repetition
	if info == nil {
		t.Fatalf("first Done Repetition = nil, want the loop that was cut")
	}
	if info.Period != len(unit) || info.Reps < 3 {
		t.Errorf("Repetition = %+v, want period %d with at least 3 reps", info, len(unit))
	}
	if info.Where != ChannelContent {
		t.Errorf("Repetition.Where = %q, want %q", info.Where, ChannelContent)
	}
	if info.Trailing != (info.Reps-1)*info.Period {
		t.Errorf("Trailing = %d, want (%d-1)*%d", info.Trailing, info.Reps, info.Period)
	}
	// Volume cannot have fired: the cut landed orders of magnitude below
	// MinSpan and far below the measured 277,622 characters.
	if chars >= minSpan || chars > 11*len(unit) {
		t.Errorf("cut only after %d chars (%d deltas); the cut waited for volume, not elapsed time", chars, contentChunks)
	}
	if contentChunks < 8 {
		t.Errorf("cut after only %d deltas; the elapsed bound fired before a periodic suffix could persist", contentChunks)
	}
	if elapsed := clk.now().Sub(time.Unix(0, 0).UTC()); elapsed < maxElapsed || elapsed > 2*maxElapsed {
		t.Errorf("cut after %v of fake time, want onset+MaxElapsed (60s, within a couple of 10s deltas)", elapsed)
	}
}
