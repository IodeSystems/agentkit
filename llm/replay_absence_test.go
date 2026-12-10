package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestUndeclaredCallerByteIdenticalAndNoFactLearned is the composition and
// absence case, judged by "a caller that declares nothing is unchanged": a
// caller that declares no reasoning replay behaviour — no declared facts, no
// dialect pin, no reasoning in its history — sends rounds to one endpoint
// that also serves /props, and:
//
//   - every chat request body is byte-identical to the pre-replay code's
//     form for that history (a plain marshal of the caller's messages,
//     naming no reasoning field), and the recorded request log is unchanged
//     across a 400 that does not name reasoning_content;
//   - such a 400 teaches nothing: no reasoning.replay fact, no OnLearn
//     event, the typed accessor stays unknown;
//   - only a 400 naming a missing reasoning_content field teaches: exactly
//     one "wanted" fact from SourceObserved, one OnLearn event, the
//     accessor reads turn — and even that leaves the request log unchanged;
//   - the shared /props read (ContextWindow + EndpointProps) is served by
//     one cached GET, teaches no replay fact, and touches nothing in the
//     request log.
//
// Each part is tested on its own elsewhere (merge rule, learn-wanted, the
// accessor, the props cache); this test is the composition over all four on
// one client that declares nothing, plus the absence case the merge rule
// guards.
func TestUndeclaredCallerByteIdenticalAndNoFactLearned(t *testing.T) {
	const propsBody = `{"n_ctx":0,"default_generation_settings":{"n_ctx":180224},"chat_template_caps":{"supports_preserve_reasoning":true}}`
	replies := []reply{
		// A 400 that does NOT name reasoning_content: must teach nothing.
		{status: http.StatusBadRequest, body: `{"error":{"message":"temperature is not supported with this model","type":"invalid_request_error"}}`},
		{status: http.StatusOK, body: okStream},
		// The DeepSeek shape: names a missing reasoning_content field.
		{status: http.StatusBadRequest, body: "{\"error\":{\"message\":\"Missing `reasoning_content` field in the assistant message at message index 2\",\"type\":\"invalid_request_error\"}}"},
		{status: http.StatusOK, body: okStream},
	}
	var propsHits int32
	bs := &bodyServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/props") {
			atomic.AddInt32(&propsHits, 1)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, propsBody)
			return
		}
		b, _ := io.ReadAll(r.Body)
		bs.mu.Lock()
		n := len(bs.bodies)
		bs.bodies = append(bs.bodies, b)
		bs.mu.Unlock()
		if n >= len(replies) {
			n = len(replies) - 1
		}
		rp := replies[n]
		if rp.status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rp.status)
			fmt.Fprint(w, rp.body)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, rp.body)
	}))
	t.Cleanup(srv.Close)
	resetPropsCache()

	// The caller declares nothing: no SetCapabilities, no dialect pin, no
	// reasoning anywhere in its history.
	c := NewClient(srv.URL, "test-key", "deepseek-v4")
	var learned []Learned
	c.OnLearn = func(l Learned) { learned = append(learned, l) }

	plain := []Message{
		{Role: "user", Content: "go"},
		{Role: "assistant", Content: "plain answer"},
		{Role: "user", Content: "again"},
	}
	wantBytes, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal plain history: %v", err)
	}
	// byteIdentical(i): request body i is what the pre-replay code would have
	// sent for this history, and names no reasoning field.
	byteIdentical := func(i int) {
		t.Helper()
		bs.mu.Lock()
		body := string(bs.bodies[i])
		bs.mu.Unlock()
		if !strings.Contains(body, `"messages":`+string(wantBytes)) {
			t.Errorf("body %d is not the pre-replay byte form: %s", i, body)
		}
		if strings.Contains(body, "reasoning") {
			t.Errorf("body %d names a reasoning field; a caller that declares nothing must not send one: %s", i, body)
		}
	}
	// bodiesUnchanged: every recorded chat body so far is byte-equal to body 0.
	bodiesUnchanged := func(when string) {
		t.Helper()
		bs.mu.Lock()
		defer bs.mu.Unlock()
		for i := 1; i < len(bs.bodies); i++ {
			if !bytes.Equal(bs.bodies[0], bs.bodies[i]) {
				t.Errorf("%s: request body %d differs from body 0; the request log must be unchanged\n  first: %s\n  then:  %s", when, i, bs.bodies[0], bs.bodies[i])
			}
		}
	}
	// noReplayFact: the replay store holds nothing and the accessor is unknown.
	noReplayFact := func(when string) {
		t.Helper()
		if f, ok := c.Capabilities().Facts[CapReasoningReplay]; ok {
			t.Errorf("%s: a reasoning.replay fact was learned (%+v); a 400 that does not name the field must teach nothing", when, f)
		}
		if got := c.Capabilities().ReasoningReplay(); got != ReplayModeUnknown {
			t.Errorf("%s: ReasoningReplay() = %v; want %v", when, got, ReplayModeUnknown)
		}
		for _, l := range learned {
			if l.Key == CapReasoningReplay {
				t.Errorf("%s: OnLearn saw %s=%s; nothing should have been learned", when, l.Key, l.Fact.Value)
			}
		}
	}

	ctx := context.Background()

	// (1) A 400 that does not name reasoning_content: byte-identical request,
	// nothing learned.
	replayRound(t, c, plain)
	byteIdentical(0)
	noReplayFact("after the temperature 400")

	// (2) A successful round on the same history: same bytes again, still
	// nothing learned — the request log is unchanged.
	replayDrain(t, c, plain)
	byteIdentical(1)
	bodiesUnchanged("after the success round")
	noReplayFact("after the success round")

	// (3) The DeepSeek 400: the ONE thing that teaches. Exactly one wanted
	// fact from observation, one OnLearn event, the accessor reads turn —
	// and the request log is still unchanged, because this caller's history
	// carries no reasoning to resend.
	replayRound(t, c, plain)
	byteIdentical(2)
	f, ok := c.Capabilities().Facts[CapReasoningReplay]
	if !ok {
		t.Fatal("no reasoning.replay fact after a 400 naming a missing reasoning_content field; want one learned as wanted")
	}
	if f.Value != "wanted" || f.Source != SourceObserved {
		t.Errorf("fact = %s/%s; want wanted/%s", f.Value, f.Source, SourceObserved)
	}
	if got := c.Capabilities().ReasoningReplay(); got != ReplayModeTurn {
		t.Errorf("ReasoningReplay() = %v; want %v", got, ReplayModeTurn)
	}
	var sawWanted, sawRefused bool
	var n int
	for _, l := range learned {
		if l.Key != CapReasoningReplay {
			continue
		}
		n++
		switch l.Fact.Value {
		case "wanted":
			sawWanted = true
		case "refused":
			sawRefused = true
		}
	}
	if n != 1 || !sawWanted || sawRefused {
		t.Errorf("OnLearn events for %s: %d (wanted=%v refused=%v); want exactly one wanted and never refused", CapReasoningReplay, n, sawWanted, sawRefused)
	}
	bodiesUnchanged("after the missing-field 400")

	// (4) A successful round after the lesson: still byte-identical —
	// learning wanted changed no byte for a caller that declares nothing.
	replayDrain(t, c, plain)
	byteIdentical(3)
	bodiesUnchanged("after the post-lesson round")

	// (5) The shared /props read composes with all of this on the same
	// client: one cached GET serves ContextWindow and EndpointProps,
	// teaches no replay fact, and adds nothing to the request log.
	nw, ok := c.ContextWindow(ctx)
	if !ok || nw != 180224 {
		t.Fatalf("ContextWindow = %d, %v; want 180224, true", nw, ok)
	}
	p, ok := c.EndpointProps(ctx)
	if !ok {
		t.Fatal("EndpointProps: ok = false; want the same cached read")
	}
	if got, _ := p.ChatTemplateCaps["supports_preserve_reasoning"].(bool); !got {
		t.Errorf("ChatTemplateCaps = %v; want supports_preserve_reasoning true", p.ChatTemplateCaps)
	}
	if got := atomic.LoadInt32(&propsHits); got != 1 {
		t.Errorf("props server hit %d times; want exactly 1 (one cached read serves every caller)", got)
	}
	bs.mu.Lock()
	gotBodies := len(bs.bodies)
	bs.mu.Unlock()
	if gotBodies != 4 {
		t.Errorf("chat request log holds %d bodies; want 4 (the props read must not touch it)", gotBodies)
	}
	if f, ok := c.Capabilities().Facts[CapReasoningReplay]; !ok || f.Value != "wanted" {
		t.Errorf("replay store after the props read = %+v, %v; want the wanted fact unchanged and nothing new", f, ok)
	}
	// OnLearn may carry other keys (the success rounds teach stream.usage),
	// but exactly one replay event ever fired, in round 3, as wanted — the
	// props read taught nothing new.
	var replayEvents int
	for _, l := range learned {
		if l.Key == CapReasoningReplay {
			replayEvents++
			if l.Fact.Value != "wanted" {
				t.Errorf("replay OnLearn event = %s; want wanted", l.Fact.Value)
			}
		}
	}
	if replayEvents != 1 {
		t.Errorf("replay OnLearn events = %d; want exactly 1 (from round 3; the props read must teach nothing)", replayEvents)
	}
}
