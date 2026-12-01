package loopdetector

import (
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// watch4 streams text 4 bytes at a time, as a local model does.
func watch4(s *Session, channel, text string) *llm.RepetitionInfo {
	for i := 0; i < len(text); i += 4 {
		if info := s.Watch(channel, text[i:min(i+4, len(text))]); info != nil {
			return info
		}
	}
	return nil
}

func irregularDots() string {
	var b strings.Builder
	x := 7
	for b.Len() < 20000 {
		x = (x*1103515245 + 12345) & 0x7fffffff
		b.WriteString(strings.Repeat(".", 60+x%80) + "\n")
	}
	return b.String()
}

// dun's measured misses: each ran a local model ~12 minutes to MaxTokens.
// The cut mode must stop every one in content, and in a tool's arguments once
// the host opts in with Exact.CompressArgs (off by default: file writes).
func TestCutModeStopsDegenerateOutputWithNoLongPeriod(t *testing.T) {
	cases := map[string]string{
		"dots x20000":                    strings.Repeat(".", 20000),
		"dots, irregular newline gaps":   irregularDots(),
		"14-byte phrase x1500":           strings.Repeat("the quick fox ", 1500),
		"dots, newline every 96 (exact)": strings.Repeat(strings.Repeat(".", 95)+"\n", 210),
	}
	for name, text := range cases {
		for _, ch := range []string{llm.ChannelContent, llm.ToolChannel(0)} {
			info := watch4(New(Config{Exact: llm.RepetitionGuard{CompressArgs: true}}).Begin(nil), ch, text)
			if info == nil {
				t.Errorf("%s on %s: not cut", name, ch)
				continue
			}
			if info.Kind != KindCompress && info.Kind != KindExact {
				t.Errorf("%s on %s: kind %q", name, ch, info.Kind)
			}
		}
	}
}

// A compress finding has no period; the exact detector's copy count divides by
// one. Mixing the two on one channel must not panic or lose the cut.
func TestCompressFindingAfterAnExactOneDoesNotDivideByZero(t *testing.T) {
	s := New(Config{Tolerance: -1}).Begin(nil)
	watch4(s, llm.ChannelContent, strings.Repeat("I will check the file again now. ", 200))
	watch4(s, llm.ChannelContent, strings.Repeat(".", 20000))
	if n, _ := s.Loops(); n == 0 {
		t.Fatal("counted nothing")
	}
}

// Counted, not cut, at a negative Tolerance, and the counters say which kind.
func TestCompressIsCountedWithoutCutting(t *testing.T) {
	d := New(Config{Tolerance: -1})
	s := d.Begin(nil)
	if info := watch4(s, llm.ChannelContent, strings.Repeat(".", 20000)); info != nil {
		t.Fatalf("cut at Tolerance -1: %s", info)
	}
	if n, kind := s.Loops(); n < 20 || kind != KindCompress {
		t.Errorf("Loops = %d %q, want a compress count of at least the ratio 20", n, kind)
	}
	if c := d.Counters(); c.Detected[KindCompress] != 1 || c.Interrupted[KindCompress] != 0 {
		t.Errorf("counters %+v", c)
	}
}

func dotsHistory(n int, reply string) []llm.Message {
	var h []llm.Message
	for range n {
		h = append(h, llm.Message{Role: "user", Content: "go"}, llm.Message{Role: "assistant", Content: reply})
	}
	return h
}

// dun's case c: "...." to every prompt, each too short for any other detector.
func TestLetterlessRepliesInARowAreALoop(t *testing.T) {
	d := New(Config{Letterless: 3})
	if n, _ := d.Begin(dotsHistory(2, "....")).Loops(); n != 0 {
		t.Errorf("two letterless replies counted %d, want 0 under Letterless 3", n)
	}
	n, kind := d.Begin(dotsHistory(10, "....")).Loops()
	if n != 10 || kind != KindLetterless {
		t.Errorf("ten letterless replies: Loops = %d %q, want 10 %q", n, kind, KindLetterless)
	}
	// The third, built now, is cut once it is long enough to tell.
	s := d.Begin(dotsHistory(2, "...."))
	info := watch4(s, llm.ChannelContent, strings.Repeat(".", 40))
	if info == nil || info.Kind != KindLetterless || info.Reps != 3 {
		t.Fatalf("third letterless reply: %+v, want a cut at 3", info)
	}
	if c := d.Counters(); c.Interrupted[KindLetterless] != 1 {
		t.Errorf("counters %+v", c)
	}
}

// Off unless the host sets it: a terse reply style is not a loop by default.
func TestLetterlessIsOffByDefault(t *testing.T) {
	s := New(Config{}).Begin(dotsHistory(10, "...."))
	if n, kind := s.Loops(); n != 0 {
		t.Errorf("counted %d %s loops with Letterless unset", n, kind)
	}
	if info := watch4(s, llm.ChannelContent, strings.Repeat(".", 40)); info != nil {
		t.Errorf("cut with Letterless unset: %s", info)
	}
}

// A reply that did something (a tool call) or said something (a word, a
// number) ends the run; a reply that opens with markup is not letterless.
func TestLetterlessRunEndsAtAReplyThatDidSomething(t *testing.T) {
	d := New(Config{Letterless: 3})
	h := dotsHistory(3, "....")
	call := llm.ToolCall{ID: "c"}
	call.Function.Name = "ls"
	h = append(h, llm.Message{Role: "assistant", ToolCalls: []llm.ToolCall{call}},
		llm.Message{Role: "tool", ToolCallID: "c", Content: "a.go"},
		llm.Message{Role: "assistant", Content: "...."})
	if n, _ := d.Begin(h).Loops(); n != 0 {
		t.Errorf("run crossed a tool call: counted %d", n)
	}
	h = append(dotsHistory(3, "...."), llm.Message{Role: "assistant", Content: "42"})
	if n, _ := d.Begin(h).Loops(); n != 0 {
		t.Errorf("run crossed a reply with a digit: counted %d", n)
	}
	s := d.Begin(dotsHistory(2, "...."))
	if info := watch4(s, llm.ChannelContent, "- **`` ``** - --- *** ```\nfunc main() {}\n"); info != nil {
		t.Errorf("cut a reply that opens with markup and then says something: %s", info)
	}
}
