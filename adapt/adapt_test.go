package adapt

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestFromHeaderAndSSEComment(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderServedDigest, " sha256:0123456789abcdef ")
	if got := FromHeader(h); got != "sha256:0123456789abcdef" {
		t.Fatalf("FromHeader = %q", got)
	}
	if got := FromHeader(nil); got != "" {
		t.Fatalf("FromHeader(nil) = %q", got)
	}
	fp, ok := FromSSEComment(": x-corrallm-served-digest: sha256:aa\r\n")
	if !ok || fp != "sha256:aa" {
		t.Fatalf("FromSSEComment = %q %v", fp, ok)
	}
	if _, ok := FromSSEComment(": x-corrallm-served: m"); ok {
		t.Fatal("another header read as the digest")
	}
	if _, ok := FromSSEComment("data: {}"); ok {
		t.Fatal("a data line read as the digest")
	}
}

func TestFromPropsStableAndSensitive(t *testing.T) {
	a := FromProps([]byte(`{"chat_template":"T","chat_template_caps":{"b":1,"a":2},"total_slots":4}`))
	b := FromProps([]byte(`{"total_slots":16,"chat_template_caps":{"a":2,"b":1},"chat_template":"T"}`))
	if a == "" || a != b {
		t.Fatalf("slot count or key order changed the fingerprint: %q vs %q", a, b)
	}
	if c := FromProps([]byte(`{"chat_template":"T2","chat_template_caps":{"a":2,"b":1}}`)); c == a {
		t.Fatal("a new template kept the fingerprint")
	}
	if FromProps([]byte(`{"total_slots":4}`)) != "" || FromProps([]byte(`<html>`)) != "" {
		t.Fatal("a body with nothing to fingerprint got one")
	}
}

func TestReplayFromPropsBasaltGlimmer(t *testing.T) {
	body, err := os.ReadFile("testdata/props-basalt-museglimmer.json")
	if err != nil {
		t.Fatal(err)
	}
	v := ReplayFromProps(body)
	if v.Replay != ReplayRenders || v.Source != SourceProps || v.Fingerprint == "" {
		t.Fatalf("glimmer props = %+v", v)
	}
	// The template reads the field as message.get('reasoning_content'), which
	// dun's regex missed: the caps flag decided there. Without the flag the
	// template alone must still say renders.
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	delete(m, "chat_template_caps")
	b2, _ := json.Marshal(m)
	if v := ReplayFromProps(b2); v.Replay != ReplayRenders {
		t.Fatalf("glimmer template without caps = %+v", v)
	}
}

func TestReplayFromPropsShapes(t *testing.T) {
	cases := []struct {
		name, body string
		want       Replay
	}{
		{"basalt encoder, caps true", `{"chat_template":"qwen4 encoder (serve/models/qwen4.py)","chat_template_caps":{"supports_preserve_reasoning":true}}`, ReplayRenders},
		{"caps false beats template", `{"chat_template":"{{ message.reasoning_content }}","chat_template_caps":{"supports_preserve_reasoning":false}}`, ReplayIgnores},
		{"qwen jinja", `{"chat_template":"{%- if message.reasoning_content is string %}"}`, ReplayRenders},
		{"glm jinja", `{"chat_template":"{{ m.reasoning_content }}"}`, ReplayRenders},
		{"subscript", `{"chat_template":"{{ message['reasoning_content'] }}"}`, ReplayRenders},
		{"tool-use template", `{"chat_template":"x","chat_template_tool_use":"{{ message.reasoning_content }}"}`, ReplayRenders},
		{"template without it", `{"chat_template":"{{ message.content }}"}`, ReplayIgnores},
		{"no template", `{"total_slots":4}`, ReplayUnknown},
		{"not json", `<html>`, ReplayUnknown},
	}
	for _, c := range cases {
		if got := ReplayFromProps([]byte(c.body)).Replay; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func fakeSend(t *testing.T, with, without ProbeResult) Send {
	return func(_ context.Context, body []byte) (ProbeResult, error) {
		if strings.Contains(string(body), "reasoning_content") {
			return with, nil
		}
		return without, nil
	}
}

func TestProbeReplay(t *testing.T) {
	ctx := context.Background()
	v, err := ProbeReplay(ctx, "m", fakeSend(t,
		ProbeResult{Status: 200, PromptTokens: 706, Fingerprint: "sha256:g"},
		ProbeResult{Status: 200, PromptTokens: 689, Fingerprint: "sha256:g"}))
	if err != nil || v.Replay != ReplayRenders || v.Fingerprint != "sha256:g" || v.Source != SourceProbe {
		t.Fatalf("renders: %+v %v", v, err)
	}
	v, err = ProbeReplay(ctx, "m", fakeSend(t,
		ProbeResult{Status: 200, PromptTokens: 689}, ProbeResult{Status: 200, PromptTokens: 689}))
	if err != nil || v.Replay != ReplayIgnores {
		t.Fatalf("ignores: %+v %v", v, err)
	}
	v, err = ProbeReplay(ctx, "m", fakeSend(t,
		ProbeResult{Status: 400, Body: []byte(`{"error":{"message":"Unrecognized request argument supplied: reasoning_content"}}`)},
		ProbeResult{Status: 200, PromptTokens: 10}))
	if err != nil || v.Replay != ReplayRefuses || v.Source != SourceProbe {
		t.Fatalf("refuses: %+v %v", v, err)
	}
	if _, err = ProbeReplay(ctx, "m", fakeSend(t, ProbeResult{Status: 200}, ProbeResult{Status: 200})); err == nil {
		t.Fatal("no usage counts must be inconclusive")
	}
	if _, err = ProbeReplay(ctx, "m", fakeSend(t,
		ProbeResult{Status: 200, PromptTokens: 2, Fingerprint: "a"},
		ProbeResult{Status: 200, PromptTokens: 1, Fingerprint: "b"})); err == nil {
		t.Fatal("two backends answering must be inconclusive")
	}
}

func TestReplayProbeBodiesDifferOnlyInReasoning(t *testing.T) {
	with, without := ReplayProbeBodies("m")
	stripped, n, field := StripReplay(with)
	if n != 1 || field != "reasoning_content" {
		t.Fatalf("strip: n=%d field=%q", n, field)
	}
	var a, b any
	_ = json.Unmarshal(stripped, &a)
	_ = json.Unmarshal(without, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("bodies differ beyond the reasoning:\n%s\n%s", ja, jb)
	}
}

func TestReplayFromRefusal(t *testing.T) {
	sent := []byte(`{"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"","reasoning_content":"r"}]}`)
	cases := []struct {
		name   string
		status int
		body   string
		sent   []byte
		want   Replay
	}{
		{"strict schema", 400, `Unrecognized request argument supplied: reasoning_content`, sent, ReplayRefuses},
		{"pydantic", 422, `messages.1.reasoning_content: Extra inputs are not permitted`, sent, ReplayRefuses},
		{"deepseek wants it", 400, "Missing `reasoning_content` field in the assistant message at message index 2", nil, ReplayRequiresAll},
		{"other 400", 400, `max_tokens too large`, sent, ReplayUnknown},
		{"not sent", 400, `reasoning_content not allowed`, []byte(`{"messages":[]}`), ReplayUnknown},
		{"5xx", 500, `reasoning_content`, sent, ReplayUnknown},
		{"effort is not the field", 400, `reasoning_effort is required`, nil, ReplayUnknown},
	}
	for _, c := range cases {
		if got := ReplayFromRefusal(c.status, []byte(c.body), c.sent).Replay; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRequestTransform(t *testing.T) {
	body := []byte(`{"model":"m","messages":[{"role":"user","content":"x"},` +
		`{"role":"assistant","content":"","reasoning_content":"r","tool_calls":[]},` +
		`{"role":"tool","content":"y","reasoning_content":"not mine"},` +
		`{"role":"assistant","content":"z","reasoning":"r2","reasoning_details":[{"type":"reasoning.text"}]}],"stream":true}`)
	for _, keep := range []Replay{ReplayUnknown, ReplayRenders, ReplayRequiresAll} {
		if out, ch := Request(body, Verdict{Replay: keep}); &out[0] != &body[0] || ch != nil {
			t.Fatalf("%q changed the body", keep)
		}
	}
	out, ch := Request(body, Verdict{Replay: ReplayRefuses, Source: SourceRefusal, Evidence: "400"})
	if len(ch) != 1 || !strings.Contains(ch[0].What, "2 assistant") {
		t.Fatalf("changes = %+v", ch)
	}
	var got struct {
		Model    string                       `json:"model"`
		Stream   bool                         `json:"stream"`
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "m" || !got.Stream || len(got.Messages) != 4 {
		t.Fatalf("body lost fields: %s", out)
	}
	for i, m := range got.Messages {
		for _, f := range replayFields {
			if _, ok := m[f]; ok && role(m) == "assistant" {
				t.Errorf("message %d kept %s", i, f)
			}
		}
	}
	if _, ok := got.Messages[2]["reasoning_content"]; !ok {
		t.Error("a tool message's field was touched")
	}
	if _, ok := got.Messages[1]["tool_calls"]; !ok {
		t.Error("tool_calls lost")
	}
	if out, ch := Request([]byte(`not json`), Verdict{Replay: ReplayRefuses}); string(out) != "not json" || ch != nil {
		t.Fatal("a non-JSON body was changed")
	}
}

func TestFamily(t *testing.T) {
	cases := map[string]Replay{
		"local-qwen4-35b-a3b":             ReplayRenders,
		"Qwen3.8-27B":                     ReplayRenders,
		"deepseek-r1-distill-qwen3-32b":   ReplayRefuses,
		"fireworks-deepseek-v4p1-flash":   ReplayRequiresAll,
		"local-muse-glimmer-1.5-30b":      ReplayRenders,
		"anthropic-claude-opus-5-5":       ReplayRenders,
		"local-chandra-ocr-2":             ReplayUnknown,
		"moonshot/kimi-k2-thinking-turbo": ReplayRenders,
	}
	for id, want := range cases {
		if got := ReplayFromFamily(id).Replay; got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}

func TestCacheFingerprint(t *testing.T) {
	var c Cache
	if !c.Put("glimmer", Verdict{Replay: ReplayRenders, Source: SourceProps, Fingerprint: "A"}) {
		t.Fatal("first put refused")
	}
	if _, ok := c.Get("glimmer", "B"); ok {
		t.Fatal("a verdict on build A answered for build B")
	}
	if v, ok := c.Get("glimmer", "A"); !ok || v.Replay != ReplayRenders {
		t.Fatal("verdict on A not returned for A")
	}
	if c.Put("glimmer", Verdict{Replay: ReplayIgnores, Source: SourceFamily}) {
		t.Fatal("a family row replaced props evidence")
	}
	if !c.Put("glimmer", Verdict{Replay: ReplayIgnores, Source: SourceProps, Fingerprint: "B"}) {
		t.Fatal("a verdict on the new build did not replace the old build's")
	}
	if !c.Put("glimmer", Verdict{Replay: ReplayRefuses, Source: SourceRefusal, Fingerprint: "B"}) {
		t.Fatal("a refusal did not replace props")
	}
	if c.Put("glimmer", Verdict{Replay: ReplayRenders, Source: SourceDeclared, Fingerprint: "B"}) {
		t.Fatal("a claim replaced a refusal on the same build")
	}
	if !c.Put("glimmer", Verdict{Replay: ReplayRenders, Source: SourceProbe, Fingerprint: "B"}) {
		t.Fatal("a probe that saw it accepted did not replace the refusal")
	}
	if v, ok := c.Get("any", ""); ok {
		t.Fatalf("unknown key answered %+v", v)
	}
	c.Put("fam", Verdict{Replay: ReplayRenders, Source: SourceFamily})
	if _, ok := c.Get("fam", "whatever"); !ok {
		t.Fatal("a fingerprint-less verdict must apply to any fingerprint")
	}
}
