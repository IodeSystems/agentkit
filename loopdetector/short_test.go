package loopdetector

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// dunLoops is the detector as dun configures it: the compress kind off.
func dunLoops(cfg Config) Config {
	cfg.CompressRatio = -1
	return cfg
}

// shortOnly leaves the short kind the only one that can see a stream: the
// cycle and phrase window never fills and the exact period is out of reach.
func shortOnly(cfg Config) Config {
	cfg = dunLoops(cfg)
	cfg.Window = 1 << 20
	cfg.Exact = llm.RepetitionGuard{Off: true}
	return cfg
}

// spaced joins n copies of word with 1-3 whitespace bytes chosen at random
// (space, newline, tab), the irregular spacing that defeats a byte period.
func spaced(word string, n int, seed int64) string {
	r := rand.New(rand.NewSource(seed))
	ws := []string{" ", "\n", "\t", "  ", " \n", "\n\n", "   "}
	var b strings.Builder
	for range n {
		b.WriteString(word)
		b.WriteString(ws[r.Intn(len(ws))])
	}
	return b.String()
}

// The issue's misses (aw4 i_1m8q3smxq7nx42as6sx15e), and the irregular-spacing
// shapes of them, are found by the short kind with the compress kind off, in
// content and in reasoning.
func TestShortFindsTheShortPeriodMisses(t *testing.T) {
	irregularDots := func() string {
		var b strings.Builder
		x := 7
		for b.Len() < 20000 {
			x = (x*1103515245 + 12345) & 0x7fffffff
			b.WriteString(strings.Repeat(".", 60+x%80) + "\n")
		}
		return b.String()
	}()
	cases := []struct {
		name   string
		text   string
		period int
	}{
		{"dots x20000", strings.Repeat(".", 20000), 1},
		{"dots, irregular newline gaps 60-139", irregularDots, 1},
		{"dots, irregular spaces and newlines", spaced("....", 3000, 1), 1},
		{"14-byte phrase x1500", strings.Repeat("the quick fox ", 1500), 11},
		{"14-byte phrase, irregular whitespace", spaced("the quick fox", 1500, 2), 11},
		{"words split by irregular whitespace", spaced("the", 1500, 3) + "", 3},
		{"32-byte sentence, irregular whitespace", spaced("I will check the file again now.", 300, 4), 26},
		{"dot-dash punctuation", spaced("-.-.", 1500, 5), 2},
		{"exactly the floor", strings.Repeat(".", 2048), 1},
	}
	for _, tc := range cases {
		for _, ch := range []string{llm.ChannelContent, llm.ChannelReasoning} {
			t.Run(tc.name+"/"+ch, func(t *testing.T) {
				// With dun's settings it is cut, by this kind or another.
				if info := watch4(New(dunLoops(Config{})).Begin(nil), ch, tc.text); info == nil {
					t.Fatal("not cut with dun's settings")
				}
				// The short kind alone: cycle, phrase and exact out of reach.
				info := watch4(New(shortOnly(Config{})).Begin(nil), ch, tc.text)
				if info == nil {
					t.Fatal("not cut by the short kind")
				}
				if info.Kind != KindShort || info.Where != ch || info.Period != tc.period {
					t.Errorf("finding %+v; want kind %q on %s, period %d", info, KindShort, ch, tc.period)
				}
				if info.Reps < 3 {
					t.Errorf("Reps %d; want the copies, at least Tolerance", info.Reps)
				}
			})
		}
	}
}

// What a model writes on purpose that repeats a short block must not count:
// table markup, numbers, base64 and hex, ellipses in prose, rules and runs
// under the floor, and the compress kind's legit fixtures. Asserted of the
// short kind: the exact guard's own rule already cuts some of these shapes
// when whole lines repeat verbatim (base64 of zeros wrapped at 64), and that
// is not this kind's to change.
func TestShortDoesNotCountLegitRepeats(t *testing.T) {
	r := rand.New(rand.NewSource(9))
	raw := make([]byte, 9000)
	r.Read(raw)
	words := strings.Fields("so the plan is to read the file first and then decide whether the fix belongs here or in the caller")
	var prose strings.Builder
	for prose.Len() < 12000 {
		for range 3 + r.Intn(6) {
			prose.WriteString(words[r.Intn(len(words))] + " ")
		}
		prose.WriteString([]string{"... ", "...\n", ". ", "…  "}[r.Intn(4)])
	}
	zeros := make([]string, 3000)
	for i := range zeros {
		zeros[i] = "0"
	}
	var hexZeros, hexFF strings.Builder
	for i := range 400 {
		fmt.Fprintf(&hexZeros, "%08x  %s\n", i*16, strings.TrimSpace(strings.Repeat("00 ", 16)))
		fmt.Fprintf(&hexFF, "%08x  %s\n", i*16, strings.TrimSpace(strings.Repeat("ff ", 16)))
	}
	cases := map[string]string{
		"markdown table of zeros":           strings.Repeat("| 0 | 0 | 0 | 0 |\n", 400),
		"markdown table of empty cells":     strings.Repeat("| - | - | - | - |\n", 400),
		"table rule, 200 columns":           "|" + strings.Repeat("---|", 200) + "\n",
		"table rules, many":                 strings.Repeat("|---|---|---|---|\n", 300),
		"row of '-' under the floor":        strings.Repeat("-", 2000) + "\n",
		"rows of '-' between sections":      sections(r),
		"dots under the floor":              strings.Repeat(".", 2047),
		"ellipses in prose":                 prose.String(),
		"zero matrix":                       "[" + strings.Join(zeros, ", ") + "]",
		"hex dump of zeros":                 hexZeros.String(),
		"hex dump of 0xff":                  hexFF.String(),
		"hex of random bytes":               hex.EncodeToString(raw),
		"base64 of random bytes":            base64.StdEncoding.EncodeToString(raw),
		"base64 of zero bytes":              base64.StdEncoding.EncodeToString(make([]byte, 9000)),
		"base64 of zero bytes, PEM wrapped": pemWrap(base64.StdEncoding.EncodeToString(make([]byte, 9000))),
		"box rule under the floor":          strings.Repeat("═", 600),
		"closing braces":                    strings.Repeat("}\n", 40),
	}
	for name, s := range legitCases(t) {
		cases[name] = s
	}
	for name, s := range cases {
		for _, ch := range []string{llm.ChannelContent, llm.ChannelReasoning} {
			t.Run(name+"/"+ch, func(t *testing.T) {
				sess := New(dunLoops(Config{})).Begin(nil)
				if info := watch4(sess, ch, s); info != nil && info.Kind == KindShort {
					t.Fatalf("false positive: %s", info)
				}
				if n, kind := sess.Loops(); kind == KindShort {
					t.Errorf("counted a %d short loop", n)
				}
			})
		}
	}
}

// sections is prose under headings ruled with 80 '-', the rules far apart.
func sections(r *rand.Rand) string {
	words := strings.Fields("results notes setup cleanup design review open questions risks")
	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "%s %d\n%s\n", words[r.Intn(len(words))], i, strings.Repeat("-", 80))
		for range 5 {
			b.WriteString(words[r.Intn(len(words))] + " ")
		}
		b.WriteString("\n\n")
	}
	return b.String()
}

func pemWrap(s string) string {
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	return b.String() + s + "\n"
}

// The issue's fourth shape, "...." as every reply, is each reply too short for
// any stream rule; it is the letterless rule's, which a host turns on.
func TestShortLeavesShortRepliesToLetterless(t *testing.T) {
	s := New(dunLoops(Config{})).Begin(dotsHistory(10, "...."))
	if info := watch4(s, llm.ChannelContent, "...."); info != nil {
		t.Errorf("short kind cut a 4-byte reply: %s", info)
	}
	s = New(dunLoops(Config{Letterless: 3})).Begin(dotsHistory(10, "...."))
	if n, kind := s.Loops(); n != 10 || kind != KindLetterless {
		t.Errorf("with Letterless 3: Loops = %d %q; want 10 %q", n, kind, KindLetterless)
	}
}

// Trailing drops the run but its first compressKeepBytes, so a trimmed reply
// keeps the answer and the start of the loop, with whitespace in the run.
func TestShortTrailingKeepsTheAnswerAndTheLoopsStart(t *testing.T) {
	answer := "The fix is in client.go: the refusal is typed before the retry gate\n\n"
	text := answer + spaced("....", 1000, 7)
	s := New(dunLoops(Config{})).Begin(nil)
	var got string
	var info *llm.RepetitionInfo
	for i := 0; i < len(text) && info == nil; i += 4 {
		d := text[i:min(i+4, len(text))]
		got += d
		info = s.Watch(llm.ChannelContent, d)
	}
	if info == nil {
		t.Fatal("not cut")
	}
	kept := got[:len(got)-info.Trailing]
	if !strings.HasPrefix(kept, answer) || len(kept) != len(answer)+compressKeepBytes {
		t.Errorf("kept %d bytes %q; want the answer and %d bytes of the run", len(kept), kept, compressKeepBytes)
	}
	if !strings.HasPrefix(info.Sample, "....") {
		t.Errorf("Sample %q; want the run's start", info.Sample)
	}
}

// Counted, not cut, at a negative Tolerance (dun's count mode), the count
// growing with the run; off when ShortMinBytes is negative; never on a tool
// channel.
func TestShortCountsOffAndToolChannels(t *testing.T) {
	d := New(dunLoops(Config{Tolerance: -1}))
	s := d.Begin(nil)
	if info := watch4(s, llm.ChannelContent, strings.Repeat(".", 20000)); info != nil {
		t.Fatalf("cut at Tolerance -1: %s", info)
	}
	if n, kind := s.Loops(); kind != KindShort || n < 19000 {
		t.Errorf("Loops = %d %q; want the run's copies, kind %q", n, kind, KindShort)
	}
	if c := d.Counters(); c.Detected[KindShort] != 1 || c.Interrupted[KindShort] != 0 {
		t.Errorf("counters %+v", c)
	}
	if info := watch4(New(dunLoops(Config{ShortMinBytes: -1})).Begin(nil), llm.ChannelContent, strings.Repeat(".", 20000)); info != nil {
		t.Errorf("cut with ShortMinBytes -1: %s", info)
	}
	if info := watch4(New(dunLoops(Config{})).Begin(nil), "tool:write", strings.Repeat(".", 20000)); info != nil && info.Kind == KindShort {
		t.Errorf("short kind read a tool channel: %s", info)
	}
}
