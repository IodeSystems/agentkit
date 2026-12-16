package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/llm"
	"github.com/iodesystems/agentkit/loopdetector"
)

const repBlock = "EXCLUSIVE OF THE EASTERLY 100 FEET OF SAID LOTS 7 TO 10, "

// loopedTurn is what the transport hands back when it cuts a looping
// generation: the content that arrived before the cut, then a Done chunk
// carrying the finding.
func loopedTurn(prefix string, reps int) []llm.StreamChunk {
	chunks := []llm.StreamChunk{{Content: prefix}}
	for i := 0; i < reps; i++ {
		chunks = append(chunks, llm.StreamChunk{Content: repBlock})
	}
	return append(chunks, llm.StreamChunk{
		Done:       true,
		StopReason: llm.StopReasonRepetition,
		Repetition: &llm.RepetitionInfo{
			Where: "content", Period: len(repBlock), Reps: reps,
			Trailing: (reps - 1) * len(repBlock), Sample: repBlock,
		},
	})
}

// A cut round must not end the Turn: the model gets told what it did and
// re-prompted, because the text before the loop is usually a real answer in
// progress.
func TestRepetitionIsRetriedNotFatal(t *testing.T) {
	store := &memStore{}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{
		loopedTurn("The parcel is described as: ", 6),
		{{Content: "The parcel covers lots 7 to 10."}},
	}}
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5}

	res, err := s.Turn(context.Background())
	if err != nil {
		t.Fatalf("Turn: %v", err)
	}
	if res.Reply != "The parcel covers lots 7 to 10." {
		t.Errorf("Reply = %q, want the recovered second round", res.Reply)
	}

	// The loop must NOT be persisted in full: re-prompting from a context that
	// contains it primes the model to continue it.
	var assistant string
	var notice string
	for _, e := range store.entries {
		switch {
		case e.Kind == KindAssistant && assistant == "":
			assistant = e.Content
		case e.Kind == KindNotification && e.Tag == "repetition":
			notice = e.Content
		}
	}
	if want := "The parcel is described as: " + repBlock; assistant != want {
		t.Errorf("persisted assistant reply = %q,\nwant one copy of the block kept: %q", assistant, want)
	}
	if notice == "" {
		t.Fatal("no repetition notice was injected; the model is never told why it was cut")
	}
	if !strings.Contains(notice, "CUT OFF") {
		t.Errorf("notice does not say the response was cut: %q", notice)
	}

	// The notice has to actually REACH the model on the retry.
	if len(runner.seen) < 2 {
		t.Fatalf("only %d chat rounds; the cut round was not retried", len(runner.seen))
	}
	var sawNotice bool
	for _, m := range runner.seen[1] {
		if strings.Contains(m.Content, "[repetition]") {
			sawNotice = true
		}
	}
	if !sawNotice {
		t.Error("the retry round did not carry the repetition notice")
	}
}

// Retrying forever is the same 30 minutes paid in installments.
func TestRepeatedCollapseGivesUp(t *testing.T) {
	store := &memStore{}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{
		loopedTurn("a", 6), loopedTurn("b", 6), loopedTurn("c", 6), loopedTurn("d", 6),
	}}
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 20}

	_, err := s.Turn(context.Background())
	if err == nil {
		t.Fatal("a model that collapses every round never stopped the Turn")
	}
	if !strings.Contains(err.Error(), "looped") {
		t.Errorf("error does not name the cause: %v", err)
	}
	// Default MaxRepetitionRetries=2 → two retries, then the third trip aborts.
	if len(runner.seen) != 3 {
		t.Errorf("made %d chat rounds, want 3 (the cut round plus 2 retries)", len(runner.seen))
	}
}

// A loop in TOOL ARGUMENTS arrives with no content and no usable call. The Turn
// must still recover rather than idling out as if the model had nothing to say.
func TestRepetitionInToolArgumentsRetries(t *testing.T) {
	store := &memStore{}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{
		{{Done: true, StopReason: llm.StopReasonRepetition, Repetition: &llm.RepetitionInfo{
			Where: "tool:record_legal arguments", Period: len(repBlock), Reps: 6,
			Trailing: 5 * len(repBlock), Sample: repBlock,
		}}},
		{{Content: "done"}},
	}}
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5}

	res, err := s.Turn(context.Background())
	if err != nil {
		t.Fatalf("Turn: %v", err)
	}
	if res.Reply != "done" {
		t.Errorf("Reply = %q, want the recovered round", res.Reply)
	}
	var notice string
	for _, e := range store.entries {
		if e.Kind == KindNotification && e.Tag == "repetition" {
			notice = e.Content
		}
	}
	if !strings.Contains(notice, "record_legal") {
		t.Errorf("notice does not name the offending tool: %q", notice)
	}
}

// A loop in thinking is cut before there is any reply: the round is retried
// like any other, and an empty reply is not persisted as one.
func TestRepetitionInReasoningRetries(t *testing.T) {
	store := &memStore{}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{
		{
			{Reasoning: strings.Repeat(repBlock, 6)},
			{Done: true, StopReason: llm.StopReasonRepetition, Repetition: &llm.RepetitionInfo{
				Where: llm.ChannelReasoning, Period: len(repBlock), Reps: 6, Sample: repBlock,
			}},
		},
		{{Content: "The parcel covers lots 7 to 10."}},
	}}
	s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5}

	res, err := s.Turn(context.Background())
	if err != nil {
		t.Fatalf("Turn: %v", err)
	}
	if res.Reply != "The parcel covers lots 7 to 10." {
		t.Errorf("Reply = %q", res.Reply)
	}
	for _, e := range store.entries {
		if e.Kind == KindAssistant && e.Content == "" {
			t.Error("an empty assistant reply was persisted")
		}
	}
}

// A tool loop has no text to resume. The stock notice would tell the model to
// reword, and it would make the same call.
func TestAToolLoopNoticeSaysTheCallsWereNotRun(t *testing.T) {
	got := repetitionNotice(&llm.RepetitionInfo{Kind: llm.KindTool, Reps: 4, First: "read a", Last: "read b"})
	for _, want := range []string{"NOT run", "4 times", `"read a"`, `"read b"`} {
		if !strings.Contains(got, want) {
			t.Errorf("notice lacks %q: %s", want, got)
		}
	}
	if strings.Contains(got, "resume") {
		t.Errorf("notice talks about text: %s", got)
	}
}

// A cut round is discarded and re-prompted, so a host's OnToolCalls must not see
// it: the hook can have side effects (injecting, counting, recording) for calls
// that are never persisted or dispatched.
func TestOnToolCallsIsNotRunForARoundTheRepetitionGuardCut(t *testing.T) {
	tc := &llm.ToolCall{ID: "c1", Type: "function"}
	tc.Function.Name = "write"
	tc.Function.Arguments = `{"a":`
	cut := []llm.StreamChunk{{ToolCall: tc}, {Done: true, StopReason: llm.StopReasonRepetition, Repetition: &llm.RepetitionInfo{
		Where: "tool:write arguments", Period: len(repBlock), Reps: 6, Trailing: 5 * len(repBlock), Sample: repBlock,
	}}}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{cut, {{Content: "done"}}}}
	hooked := 0
	s := &Session{SessionID: "s", Store: &memStore{}, Runner: runner, MaxTurns: 5,
		OnToolCalls: func(c []llm.ToolCall) []llm.ToolCall { hooked++; return c }}
	if _, err := s.Turn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hooked != 1 {
		t.Fatalf("OnToolCalls ran %d times, want 1 (clean rounds only: the cut round is discarded; the idle round still calls it once)", hooked)
	}
}

// A compress cut (loopdetector, opt-in) has no period, so Trailing is the
// degenerate region less its start; the short kind's is the same with
// whitespace anywhere in the run. The persisted reply must keep the answer
// before the loop and that start, and none of the rest: re-prompted from the
// copies, the model continues them.
func TestCompressCutKeepsTheAnswerAndTheLoopsStart(t *testing.T) {
	irregularDots := func(n int) string {
		var b strings.Builder
		x := 7
		for b.Len() < n {
			x = (x*1103515245 + 12345) & 0x7fffffff
			b.WriteString(strings.Repeat(".", 60+x%80) + "\n")
		}
		return b.String()
	}
	const answer = "The parcel covers lots 7 to 10 of the survey, as recorded in book 12, page 40. "
	cases := []struct {
		name   string
		cfg    loopdetector.Config
		loop   string
		kind   string
		notice string
	}{
		{"compress", loopdetector.Config{ShortMinBytes: -1}, strings.Repeat("the quick fox ", 1500), llm.KindCompress, "compresses"},
		{"short", loopdetector.Config{CompressRatio: -1}, strings.Repeat("the quick fox ", 1500), loopdetector.KindShort, "11-character block"},
		{"short, irregular newlines", loopdetector.Config{CompressRatio: -1}, irregularDots(8000), loopdetector.KindShort, "1-character block"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply := answer + tc.loop
			w := loopdetector.New(tc.cfg).Begin(nil)
			var info *llm.RepetitionInfo
			sent := ""
			for i := 0; i < len(reply) && info == nil; i += 4 {
				d := reply[i:min(i+4, len(reply))]
				sent += d
				info = w.Watch(llm.ChannelContent, d)
			}
			if info == nil || info.Kind != tc.kind {
				t.Fatalf("loopdetector finding %+v, want a %s cut", info, tc.kind)
			}
			store := &memStore{}
			runner := &scriptRunner{turns: [][]llm.StreamChunk{
				{{Content: sent}, {Done: true, StopReason: llm.StopReasonRepetition, Repetition: info}},
				{{Content: "Lots 7 to 10."}},
			}}
			s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5}
			if _, err := s.Turn(context.Background()); err != nil {
				t.Fatalf("Turn: %v", err)
			}
			var persisted, notice string
			for _, e := range store.entries {
				switch {
				case e.Kind == KindAssistant && persisted == "":
					persisted = e.Content
				case e.Kind == KindNotification && e.Tag == "repetition":
					notice = e.Content
				}
			}
			if !strings.HasPrefix(persisted, answer) {
				t.Fatalf("persisted %q: the answer before the loop was trimmed", persisted)
			}
			if loop := len(persisted) - len(answer); loop < 100 || loop > 400 {
				t.Errorf("persisted %d bytes of the loop, want its start (~200)", loop)
			}
			if !strings.Contains(notice, tc.notice) {
				t.Errorf("notice does not say what was cut: %q", notice)
			}
		})
	}
}

// A reply that drifts out of the allowed languages (loopdetector's script
// kind) is cut at the switch: the English before it is persisted, the drift is
// not, the model is told under its own tag which language to answer in, and
// the round runs again.
func TestLanguageDriftIsCutAtTheSwitchAndRetried(t *testing.T) {
	const answer = "The migration moves the session table to the new schema and keeps every row. "
	const drift = "迁移会把会话表移到新的模式中，并保留每一行数据。请在维护窗口期间运行它，然后在删除旧表之前检查行数是否一致。"
	for _, tc := range []struct{ name, prefix string }{
		{"mid-reply", answer},
		{"from the first word", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := loopdetector.NewLanguagePolicy([]string{"en"}, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			w := loopdetector.New(loopdetector.Config{Languages: p}).Begin(nil)
			reply := tc.prefix + drift
			var info *llm.RepetitionInfo
			sent := ""
			for i := 0; i < len(reply) && info == nil; i += 6 {
				d := reply[i:min(i+6, len(reply))]
				sent += d
				info = w.Watch(llm.ChannelContent, d)
			}
			if info == nil || info.Kind != llm.KindScript {
				t.Fatalf("loopdetector finding %+v, want a script cut", info)
			}
			store := &memStore{}
			runner := &scriptRunner{turns: [][]llm.StreamChunk{
				{{Content: sent}, {Done: true, StopReason: llm.StopReasonRepetition, Repetition: info}},
				{{Content: "Run it in the maintenance window."}},
			}}
			s := &Session{SessionID: "s", Store: store, Runner: runner, MaxTurns: 5}
			res, err := s.Turn(context.Background())
			if err != nil {
				t.Fatalf("Turn: %v", err)
			}
			if res.Reply != "Run it in the maintenance window." {
				t.Errorf("Reply = %q, want the retried round", res.Reply)
			}
			var persisted []string
			var notice string
			for _, e := range store.entries {
				switch {
				case e.Kind == KindAssistant:
					persisted = append(persisted, e.Content)
				case e.Kind == KindNotification && e.Tag == LanguageDriftTag:
					notice = e.Content
				}
			}
			want := []string{"Run it in the maintenance window."}
			if tc.prefix != "" {
				want = append([]string{tc.prefix}, want...)
			}
			if strings.Join(persisted, "|") != strings.Join(want, "|") {
				t.Errorf("persisted %q, want %q: the drift must not enter the context", persisted, want)
			}
			if !strings.Contains(notice, "Han") || !strings.Contains(notice, "en (Latin)") {
				t.Errorf("notice does not name the drift and the allowed language: %q", notice)
			}
			if strings.Contains(notice, "迁移") {
				t.Errorf("notice quotes the drift back to the model: %q", notice)
			}
			if len(runner.seen) != 2 {
				t.Fatalf("%d chat rounds, want the cut round and one retry", len(runner.seen))
			}
			var carried bool
			for _, m := range runner.seen[1] {
				carried = carried || strings.Contains(m.Content, "["+LanguageDriftTag+"]")
			}
			if !carried {
				t.Error("the retry round did not carry the language-drift notice")
			}
		})
	}
}

// Drift shares the streak of consecutive cut rounds with the loop cuts, and
// gives up with an error that names it.
func TestRepeatedLanguageDriftGivesUp(t *testing.T) {
	drifted := func() []llm.StreamChunk {
		return []llm.StreamChunk{{Content: "迁移会把会话表移到新的模式中"}, {Done: true, StopReason: llm.StopReasonRepetition,
			Repetition: &llm.RepetitionInfo{Where: "content", Kind: llm.KindScript, Reps: 24,
				Trailing: len("迁移会把会话表移到新的模式中"), Script: "Han", Expected: "en (Latin)"}}}
	}
	runner := &scriptRunner{turns: [][]llm.StreamChunk{drifted(), loopedTurn("a", 6), drifted(), drifted()}}
	s := &Session{SessionID: "s", Store: &memStore{}, Runner: runner, MaxTurns: 20}
	_, err := s.Turn(context.Background())
	if err == nil || !strings.Contains(err.Error(), "allowed languages") {
		t.Fatalf("err = %v, want a give-up naming the language drift", err)
	}
	if len(runner.seen) != 3 {
		t.Errorf("made %d chat rounds, want 3: a loop cut between drifts does not reset the streak", len(runner.seen))
	}
}
