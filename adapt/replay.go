package adapt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Replay is what one backend does with an assistant message's earlier
// reasoning sent back to it.
type Replay string

const (
	// ReplayUnknown: nothing has said. The best request is sent unchanged.
	ReplayUnknown Replay = ""
	// ReplayRenders: the template puts the reasoning in the prompt. Keep it.
	ReplayRenders Replay = "renders"
	// ReplayIgnores: the prompt is the same with or without it. Dropping it
	// saves bytes and changes nothing else.
	ReplayIgnores Replay = "ignores"
	// ReplayRefuses: the API answers 4xx to the field. Drop it.
	ReplayRefuses Replay = "refuses"
	// ReplayRequiresAll: the API refuses a tool request whose assistant turns
	// lack their reasoning (DeepSeek thinking mode). Keep it, every turn.
	ReplayRequiresAll Replay = "requires_all"
)

// Source says what a verdict rests on. Evidence (refusal, probe) outranks the
// server's claim (props, declared), which outranks the name table (family).
type Source string

const (
	SourceRefusal  Source = "refusal"  // the endpoint answered 4xx naming the field
	SourceProbe    Source = "probe"    // the same request with and without it, compared
	SourceProps    Source = "props"    // the server's /props: its caps flag or template
	SourceDeclared Source = "declared" // a gateway's published verdict (corrallm /v1/models)
	SourceFamily   Source = "family"   // agentkit's table of model families, by id
)

func (s Source) rank() int {
	switch s {
	case SourceRefusal:
		return 5
	case SourceProbe:
		return 4
	case SourceDeclared:
		return 3
	case SourceProps:
		return 2
	case SourceFamily:
		return 1
	}
	return 0
}

// Verdict is what is known about one backend's handling of replayed reasoning.
type Verdict struct {
	Replay      Replay
	Source      Source
	Evidence    string      // what was seen, short: the props flag, the token counts, the 4xx line
	Fingerprint Fingerprint // what it was seen on; "" when the source could not tell
	At          time.Time
}

// Known reports whether the verdict says anything.
func (v Verdict) Known() bool { return v.Replay != ReplayUnknown }

// Outranks reports whether v should replace w. Any verdict replaces one taken
// on another fingerprint (that one describes something else); on the same
// fingerprint, the stronger source wins, and a refusal holds against anything
// but a newer refusal or a probe that saw the field accepted.
func (v Verdict) Outranks(w Verdict) bool {
	if !w.Known() {
		return v.Known()
	}
	if v.Fingerprint != w.Fingerprint && v.Fingerprint != "" && w.Fingerprint != "" {
		return true
	}
	if w.Replay == ReplayRefuses {
		return v.Source == SourceRefusal || v.Source == SourceProbe
	}
	return v.Source.rank() >= w.Source.rank()
}

// --- the server's own word: GET /props -----------------------------------------------------

// reTemplateReasoning finds a chat template that reads reasoning_content off a
// message: message.reasoning_content, m.reasoning_content,
// message['reasoning_content'], message.get('reasoning_content').
var reTemplateReasoning = regexp.MustCompile(`\.\s*reasoning_content\b|\[\s*['"]reasoning_content['"]\s*\]|\.get\(\s*['"]reasoning_content['"]`)

// ReplayFromProps is what a GET /props body says, Known false when it says
// nothing. chat_template_caps.supports_preserve_reasoning is the server's own
// answer and beats reading the template: a server that renders in code
// (basalt) has no template to read, and a template can mention the field
// without rendering it.
func ReplayFromProps(body []byte) Verdict {
	var p struct {
		Template        *string `json:"chat_template"`
		TemplateToolUse string  `json:"chat_template_tool_use"`
		Caps            struct {
			Preserve *bool `json:"supports_preserve_reasoning"`
		} `json:"chat_template_caps"`
	}
	if json.Unmarshal(body, &p) != nil {
		return Verdict{}
	}
	fp := FromProps(body)
	v := Verdict{Source: SourceProps, Fingerprint: fp, At: time.Now()}
	switch {
	case p.Caps.Preserve != nil && *p.Caps.Preserve:
		v.Replay, v.Evidence = ReplayRenders, "chat_template_caps.supports_preserve_reasoning=true"
	case p.Caps.Preserve != nil:
		v.Replay, v.Evidence = ReplayIgnores, "chat_template_caps.supports_preserve_reasoning=false"
	case p.Template != nil && reTemplateReasoning.MatchString(*p.Template+"\n"+p.TemplateToolUse):
		v.Replay, v.Evidence = ReplayRenders, "chat_template reads reasoning_content"
	case p.Template != nil && *p.Template != "":
		// A Jinja template that never reads the field cannot render it.
		v.Replay, v.Evidence = ReplayIgnores, "chat_template does not read reasoning_content"
	default:
		return Verdict{}
	}
	return v
}

// --- evidence: the probe -------------------------------------------------------------------

// probeThought is the reasoning the probe replays. Short: the comparison needs
// only a difference, and the probe pays for both prompts.
const probeThought = "I should list the directory first to see which files exist."

// ReplayProbeBodies are the two chat bodies the probe sends: one tool round,
// identical but for the assistant message's reasoning_content. max_tokens 1,
// so the probe costs two short prompts and two tokens.
func ReplayProbeBodies(model string) (with, without []byte) {
	build := func(reasoning bool) []byte {
		a := map[string]any{"role": "assistant", "content": "",
			"tool_calls": []any{map[string]any{"id": "call_1", "type": "function",
				"function": map[string]any{"name": "ls", "arguments": "{}"}}}}
		if reasoning {
			a["reasoning_content"] = probeThought
		}
		b, _ := json.Marshal(map[string]any{
			"model":      model,
			"max_tokens": 1,
			"stream":     false,
			"messages": []any{
				map[string]any{"role": "user", "content": "List the files."},
				a,
				map[string]any{"role": "tool", "tool_call_id": "call_1", "content": "a.go b.go"},
			},
			"tools": []any{map[string]any{"type": "function", "function": map[string]any{
				"name": "ls", "description": "List files.",
				"parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}},
		})
		return b
	}
	return build(true), build(false)
}

// ProbeResult is one probe request's answer.
type ProbeResult struct {
	Status       int
	Body         []byte // the reply body, for a refusal's wording
	PromptTokens int    // usage.prompt_tokens; 0 when the reply has none
	Fingerprint  Fingerprint
}

// Send sends one probe body and returns its answer. Transport failures are
// errors; an HTTP status is a ProbeResult.
type Send func(ctx context.Context, body []byte) (ProbeResult, error)

// ErrProbeInconclusive: the probe ran but the answers do not decide (no usage
// counts, a server error). Nothing should be recorded from it.
var ErrProbeInconclusive = errors.New("adapt: replay probe inconclusive")

// ProbeReplay asks the backend directly: the same tool round with and without
// the reasoning, comparing the prompt tokens it counted. More tokens with it:
// renders. The same: ignores. A 4xx to the one with it that names the field:
// refuses.
func ProbeReplay(ctx context.Context, model string, send Send) (Verdict, error) {
	with, without := ReplayProbeBodies(model)
	a, err := send(ctx, with)
	if err != nil {
		return Verdict{}, err
	}
	if a.Status/100 == 4 {
		if v := ReplayFromRefusal(a.Status, a.Body, with); v.Known() {
			v.Source, v.Fingerprint = SourceProbe, a.Fingerprint
			return v, nil
		}
	}
	b, err := send(ctx, without)
	if err != nil {
		return Verdict{}, err
	}
	if a.Status/100 != 2 || b.Status/100 != 2 || a.PromptTokens <= 0 || b.PromptTokens <= 0 {
		return Verdict{}, fmt.Errorf("%w: statuses %d/%d, prompt tokens %d/%d", ErrProbeInconclusive,
			a.Status, b.Status, a.PromptTokens, b.PromptTokens)
	}
	fp := a.Fingerprint
	if fp == "" {
		fp = b.Fingerprint
	}
	if a.Fingerprint != "" && b.Fingerprint != "" && a.Fingerprint != b.Fingerprint {
		return Verdict{}, fmt.Errorf("%w: answered by %s and %s", ErrProbeInconclusive, a.Fingerprint, b.Fingerprint)
	}
	v := Verdict{Source: SourceProbe, Fingerprint: fp, At: time.Now(),
		Evidence: fmt.Sprintf("prompt tokens %d with reasoning, %d without", a.PromptTokens, b.PromptTokens)}
	if a.PromptTokens > b.PromptTokens {
		v.Replay = ReplayRenders
	} else {
		v.Replay = ReplayIgnores
	}
	return v, nil
}

// --- evidence: a refusal -------------------------------------------------------------------

var (
	// The plain reasoning field is also OpenRouter's top-level effort object,
	// so only a refusal naming it inside a message counts.
	reMessageReasoning = regexp.MustCompile(`messages\W{1,4}\d+\W{1,4}reasoning\b`)
	// A body asking for MORE reasoning (DeepSeek, thinking + tools): "Missing
	// `reasoning_content` field in the assistant message at message index 2".
	reReplayWanted      = regexp.MustCompile(`(?i)(missing|required|must (include|contain|be passed))\W[^.]{0,60}reasoning|reasoning\w*\W[^.]{0,40}(is required|is missing|must be passed)`)
	reReplayWantedField = regexp.MustCompile(`(?i)reasoning_(?:content|details)|messages?\W{1,4}\d+\W{1,4}reasoning\b`)
)

// ReplayFromRefusal is what a 4xx answer to sent teaches about replay, Known
// false when it names nothing about it. The same wordings agentkit's llm has
// learned from since v0.43, in one place.
func ReplayFromRefusal(status int, respBody, sent []byte) Verdict {
	if status/100 != 4 {
		return Verdict{}
	}
	text := string(respBody)
	line := firstLine(text)
	if reReplayWanted.MatchString(text) && reReplayWantedField.MatchString(text) {
		return Verdict{Replay: ReplayRequiresAll, Source: SourceRefusal, At: time.Now(),
			Evidence: fmt.Sprintf("%d: %s", status, line)}
	}
	field := replayFieldIn(sent)
	if field == "" {
		return Verdict{}
	}
	hit := false
	switch field {
	case "reasoning":
		hit = reMessageReasoning.MatchString(text)
	default:
		hit = strings.Contains(text, field)
	}
	if !hit {
		return Verdict{}
	}
	return Verdict{Replay: ReplayRefuses, Source: SourceRefusal, At: time.Now(),
		Evidence: fmt.Sprintf("%d to messages[].%s: %s", status, field, line)}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// --- the transform -------------------------------------------------------------------------

// replayFields are the assistant-message fields that carry replayed reasoning,
// in every dialect agentkit writes: llama.cpp/OpenAI reasoning_content,
// OpenRouter reasoning and reasoning_details.
var replayFields = []string{"reasoning_content", "reasoning_details", "reasoning"}

// replayFieldIn is the first replay field an assistant message of body
// carries, "" when none.
func replayFieldIn(body []byte) string {
	var b struct {
		Messages []map[string]json.RawMessage `json:"messages"`
	}
	if json.Unmarshal(body, &b) != nil {
		return ""
	}
	for _, m := range b.Messages {
		if role(m) != "assistant" {
			continue
		}
		for _, f := range replayFields {
			if v, ok := m[f]; ok && !emptyJSON(v) {
				return f
			}
		}
	}
	return ""
}

// Change is one adjustment a transform made, for the caller to report.
type Change struct {
	Key  string // what changed: "messages.reasoning"
	What string // "dropped reasoning_content from 3 assistant messages"
	Why  string // the verdict's evidence
}

// Request adapts a chat request body to what serves it. With replay refused or
// ignored, the reasoning fields come off the assistant messages; every other
// verdict leaves the body as it is. The body is returned unchanged (the same
// slice) when nothing applies, so a caller can compare it.
func Request(body []byte, v Verdict) ([]byte, []Change) {
	if v.Replay != ReplayRefuses && v.Replay != ReplayIgnores {
		return body, nil
	}
	out, n, field := StripReplay(body)
	if n == 0 {
		return body, nil
	}
	why := string(v.Replay)
	if v.Evidence != "" {
		why += " (" + string(v.Source) + ": " + v.Evidence + ")"
	}
	return out, []Change{{Key: "messages.reasoning",
		What: fmt.Sprintf("dropped %s from %d assistant message(s)", field, n), Why: why}}
}

// StripReplay removes the replay fields from body's assistant messages. n is
// how many messages lost one; field the first field removed. A body that is
// not a chat body, or carries none, is returned as it is.
func StripReplay(body []byte) (out []byte, n int, field string) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body, 0, ""
	}
	raw, ok := top["messages"]
	if !ok {
		return body, 0, ""
	}
	var msgs []map[string]json.RawMessage
	if json.Unmarshal(raw, &msgs) != nil {
		return body, 0, ""
	}
	for _, m := range msgs {
		if role(m) != "assistant" {
			continue
		}
		hit := false
		for _, f := range replayFields {
			if _, ok := m[f]; ok {
				delete(m, f)
				if !hit && field == "" {
					field = f
				}
				hit = true
			}
		}
		if hit {
			n++
		}
	}
	if n == 0 {
		return body, 0, ""
	}
	nm, err := json.Marshal(msgs)
	if err != nil {
		return body, 0, ""
	}
	top["messages"] = nm
	b, err := json.Marshal(top)
	if err != nil {
		return body, 0, ""
	}
	return b, n, field
}

func role(m map[string]json.RawMessage) string {
	var s string
	_ = json.Unmarshal(m["role"], &s)
	return s
}

func emptyJSON(v json.RawMessage) bool {
	s := strings.TrimSpace(string(v))
	return s == "" || s == "null" || s == `""` || s == "[]"
}
