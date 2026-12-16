// Learning the capability record from traffic, and translating requests by it.
//
// Slice 2 of plan/capabilities-design.md. Three things live here:
//
//   - Observation: facts read off normal traffic (a usage chunk arrived, which
//     delta field carried reasoning, the window an overflow named, whether a
//     forced tool_choice produced a call, which efforts were served). Source
//     observed. Each flips only on a clear signal, never on a count of zero.
//   - Refusals: refusalFacts reads a 4xx chat body that names a request field,
//     through a table of patterns, each with the server it came from. Source
//     refused. The request still fails exactly as before; a body no pattern
//     knows teaches nothing.
//   - Translation: translate rewrites the outgoing body by the record (an off
//     request becomes the effort the model accepts; a refused effort becomes
//     the nearest one below it, then above; a known output limit caps max_tokens). Every
//     change is reported through OnTranslate, so it is never silent. The effort
//     clamp itself lives in effort.go (EffortFor); chatBody applies it for every
//     dialect, and translate applies the same core to a raw body's
//     reasoning_effort (a proxy's passthrough).
//
// A refusal that changed the translated bytes is sent once more, translated
// (at most once per call); Client.NoResendOnRefusal turns that off.
package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Translation is one request field the capability record changed on the way
// out. Reported through Client.OnTranslate just before the request is sent.
type Translation struct {
	Key    string
	Sent   string // what went on the wire; "" when the field was dropped
	Wanted string // what the caller asked for; "" when it asked for nothing
	// Reason says why, for the "effort" key (EffortChoice.Reason); "" for the
	// keys whose change is the record's plain rule.
	Reason string
}

// effortLadder is every effort level, lowest first: the OpenAI Chat Completions
// reasoning_effort values plus max, which some endpoints take and others
// refuse (the record learns which). "Nearest above" and "lowest not refused"
// are positions on it, and ProbeCapabilities sends each rung.
var effortLadder = []string{"none", "minimal", "low", "medium", "high", "xhigh", "max"}

func effortRank(e string) int {
	for i, l := range effortLadder {
		if l == e {
			return i
		}
	}
	return len(effortLadder)
}

// Values of stream.reasoning_field.
const (
	reasoningFieldContent   = "reasoning_content" // llama.cpp, DeepSeek
	reasoningFieldReasoning = "reasoning"         // vLLM, OpenRouter
	reasoningFieldDetails   = "reasoning_details" // OpenRouter, when it sends only the structured form
	// "think_tags" (inline <think> in content) is a legal value, but nothing in
	// this package detects inline tags today, so nothing learns it.
)

// --- translation -----------------------------------------------------------

// translate rewrites body by the capability record and returns what it
// changed. Called at the end of chatBody, after every dialect has written its
// fields, so one pass covers the openai dialect and the Messages API (both put
// reasoning_effort on the body as a string) and a max_tokens that opts==nil
// never set. An empty record changes nothing: a host with no record sends
// exactly the bytes it sent before this file existed.
func (c *Client) translate(body map[string]any, opts *ChatOpts) []Translation {
	return c.translateWith(body, opts, c.capsFor(pinnedFromBody(body)))
}

// translateWith is translate against a record the caller already took, so one
// request is shaped and reported by ONE snapshot: chatBody resolves the level
// and then translates, and a fact learned by a concurrent request between two
// snapshots would make the two passes disagree.
func (c *Client) translateWith(body map[string]any, opts *ChatOpts, caps Capabilities) []Translation {
	if len(caps.Facts) == 0 {
		return nil
	}

	var out []Translation
	if want, ok := body["reasoning_effort"].(string); ok {
		if v, _ := caps.fact(CapSamplingPrefix + "reasoning_effort"); v == "refused" {
			// The endpoint refused the field itself, whatever its value.
			delete(body, "reasoning_effort")
			out = append(out, Translation{Key: "reasoning_effort", Wanted: want})
		} else if send := translateEffort(want, caps); send != want {
			if send == "" {
				delete(body, "reasoning_effort")
			} else {
				body["reasoning_effort"] = send
			}
			out = append(out, Translation{Key: "reasoning_effort", Sent: send, Wanted: want,
				Reason: EffortFor("", false, "", caps, Effort(want)).Reason})
		}
	}
	// A server that refused either budget field by name gets neither: the
	// message means nothing without the budget, and one 400 should teach both.
	if n, has := body["reasoning_budget_tokens"]; has && budgetFieldsRefused(caps) {
		delete(body, "reasoning_budget_tokens")
		delete(body, "reasoning_budget_message")
		out = append(out, Translation{Key: "reasoning_budget_tokens", Wanted: fmt.Sprint(n)})
	}
	if only, ok := caps.ThinkingOnly(); ok && only {
		out = append(out, translateOffForms(body, caps)...)
	}
	if want, ok := body["prompt_cache_key"].(string); ok {
		if v, _ := caps.fact(CapSamplingPrefix + "prompt_cache_key"); v == "refused" {
			// Same as a refused reasoning_effort: the endpoint rejects the field
			// itself, so a repeat is a certain 400.
			delete(body, "prompt_cache_key")
			out = append(out, Translation{Key: "prompt_cache_key", Wanted: want})
		}
	}
	if lim, ok := caps.OutputLimit(); ok {
		want := bodyInt(body["max_tokens"])
		if want == 0 || want > lim {
			body["max_tokens"] = lim
			w := ""
			if want > 0 {
				w = strconv.Itoa(want)
			}
			out = append(out, Translation{Key: "max_tokens", Sent: strconv.Itoa(lim), Wanted: w})
		}
	}
	return out
}

// budgetFieldsRefused: the record says the endpoint refused the budget field or
// its message.
func budgetFieldsRefused(caps Capabilities) bool {
	for _, f := range []string{"reasoning_budget_tokens", "reasoning_budget_message"} {
		if v, _ := caps.fact(CapSamplingPrefix + f); v == "refused" {
			return true
		}
	}
	return false
}

// translateOffForms removes the "thinking off" forms other than
// reasoning_effort from body, for a model the record says is thinking-only.
// reasoning_effort="none" is handled by translateEffort; the dialects in
// reasoning.go write three more, and a thinking-only endpoint refuses each of
// them the same way ("Reasoning is mandatory for this endpoint and cannot be
// disabled", Gemini behind a llama.cpp-dialect proxy), so leaving them on the
// wire makes every retry the same 400:
//
//   - chat_template_kwargs.enable_thinking=false: dropped; true is left alone,
//     and the kwargs map goes too when it ends up empty.
//   - reasoning_budget_tokens=0: dropped. Only 0 means "off"; a positive
//     budget is a limit on thinking, which a thinking-only model can honor.
//   - reasoning={"enabled":false}: becomes the lowest effort the record does
//     not refuse (the same pick translateEffort makes for "none"), or is
//     dropped when none can be chosen.
func translateOffForms(body map[string]any, caps Capabilities) []Translation {
	var out []Translation
	if kw, ok := body["chat_template_kwargs"].(map[string]any); ok {
		if v, ok := kw["enable_thinking"].(bool); ok && !v {
			delete(kw, "enable_thinking")
			if len(kw) == 0 {
				delete(body, "chat_template_kwargs")
			}
			out = append(out, Translation{Key: "chat_template_kwargs.enable_thinking", Wanted: "false"})
		}
	}
	if n, ok := body["reasoning_budget_tokens"]; ok && isZeroNumber(n) {
		delete(body, "reasoning_budget_tokens")
		out = append(out, Translation{Key: "reasoning_budget_tokens", Wanted: "0"})
	}
	if r, ok := body["reasoning"].(map[string]any); ok {
		if v, ok := r["enabled"].(bool); ok && !v {
			if send := translateEffort("none", caps); send != "none" && send != "" {
				body["reasoning"] = map[string]any{"effort": send}
				out = append(out, Translation{Key: "reasoning.enabled", Sent: send, Wanted: "false"})
			} else {
				delete(body, "reasoning")
				out = append(out, Translation{Key: "reasoning.enabled", Wanted: "false"})
			}
		}
	}
	return out
}

func isZeroNumber(v any) bool {
	switch n := v.(type) {
	case int:
		return n == 0
	case int64:
		return n == 0
	case float64:
		return n == 0
	}
	return false
}

// translateEffort is the effort to send for want under caps: the clamp of
// EffortFor on a raw body (no dialect row, every level passes as itself), so a
// proxy's passthrough and a Client's own request resolve a level the same way.
// A value that is not a level is left alone. "" means nothing is left to send.
func translateEffort(want string, caps Capabilities) string {
	if effortIndex(Effort(want)) < 0 {
		return want
	}
	return string(EffortFor("", false, "", caps, Effort(want)).Effective)
}

func (c *Client) reportTranslations(trs []Translation) {
	if c.OnTranslate == nil {
		return
	}
	for _, t := range trs {
		c.OnTranslate(t)
	}
}

// --- record updates ----------------------------------------------------------

// update applies next to the current value of key under the record's lock and
// the same precedence rule as learn (replaces, plus the reasoning.replay
// refusal rung: a stored refusal survives a write of any other value and the
// call reports no change), and reports the change through OnLearn after the
// lock is released. next returns ok=false for "nothing to do". Returns whether
// the value or source changed.
//
// Not learn itself because a comma list is a read-modify-write: two requests
// finishing together would each read the old list and the second write would
// drop the first one's value.
func (c *Client) update(provider, key string, src Source, evidence string, next func(old string) (string, bool)) bool {
	c.caps.mu.Lock()
	facts := c.caps.factsOf(provider)
	old, had := facts[key]
	if had && !replaces(src, old.Source) {
		c.caps.mu.Unlock()
		return false
	}
	val, ok := next(old.Value)
	if !ok {
		c.caps.mu.Unlock()
		return false
	}
	if had && replayRefusalHolds(key, old, Fact{Value: val, Source: src}) {
		c.caps.mu.Unlock()
		return false
	}
	f := Fact{Value: val, Source: src, Evidence: evidence, At: time.Now()}
	facts[key] = f
	changed := !had || old.Value != val || old.Source != src
	c.caps.mu.Unlock()

	if !changed || c.OnLearn == nil {
		return changed
	}
	l := Learned{Endpoint: normalizeEndpoint(c.baseURL), Model: c.model, Provider: provider, Key: key, Fact: f}
	if had {
		p := old
		l.Previous = &p
	}
	c.OnLearn(l)
	return changed
}

// editList adds add to and removes remove from a comma list, deduped, in ladder
// order (values off the ladder last, sorted). ok=false when nothing changed.
func editList(cur, add, remove string) (string, bool) {
	var items []string
	seen := map[string]bool{}
	changed := false
	for _, p := range strings.Split(cur, ",") {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if p == remove {
			changed = true
			continue
		}
		seen[p] = true
		items = append(items, p)
	}
	if add != "" && !seen[add] {
		items = append(items, add)
		changed = true
	}
	if !changed {
		return cur, false
	}
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := effortRank(items[i]), effortRank(items[j])
		if ri != rj {
			return ri < rj
		}
		return items[i] < items[j]
	})
	return strings.Join(items, ","), true
}

// factUpdate is one fact a refusal (or an observation) teaches.
type factUpdate struct {
	Key   string
	Value string
	// List: Value is added to the comma list at Key and removed from the list
	// at Opposite, so an effort is never both accepted and refused. The latest
	// evidence wins per effort, as it does per key.
	List     bool
	Opposite string
	Evidence string
	// Source overrides the source the caller applies the update under, for
	// the one signal that is not a refusal: a body asking for reasoning
	// content the request did not carry teaches wanted, not refused
	// (replay.go). "" uses the caller's source.
	Source Source
}

// apply writes u into provider's record (providerOf the response that taught it).
func (c *Client) apply(provider string, u factUpdate, src Source) bool {
	if u.Source != "" {
		src = u.Source
	}
	if !u.List {
		return c.update(provider, u.Key, src, u.Evidence, func(string) (string, bool) { return u.Value, true })
	}
	changed := c.update(provider, u.Key, src, u.Evidence, func(old string) (string, bool) { return editList(old, u.Value, "") })
	if u.Opposite != "" {
		if c.update(provider, u.Opposite, src, u.Evidence, func(old string) (string, bool) { return editList(old, "", u.Value) }) {
			changed = true
		}
	}
	return changed
}

// --- observation -------------------------------------------------------------

// sentRequest is what a chat request asked for that the response can confirm
// or deny. Read off the body as sent (after translation), not off opts.
type sentRequest struct {
	effort      string // the effort on the wire (sentEffort); "" when none was sent
	effortField string // the field it went in: reasoning_effort or reasoning.effort
	provider    string // providerOf the response, set once it is read; the record facts go to
	forced      string // tool_choice when it forces a call: "required" or "function:<name>"
	raw         bool   // a probe request: observe nothing (see withRawProbe)
	maxTokens   int    // the output cap on the wire (Usage.MaxTokens); 0 = none sent
	// ask is the data policy, model and send time a Route reports; pin is the
	// routes a `provider` that went on the wire pins the reply to
	// (RouteMismatchError).
	ask routeAsk
	pin []string
}

// rawProbeKey marks a request made by ProbeCapabilities. A probe must see the
// endpoint's answer to exactly what it chose to send, so its requests skip
// translation (probing "none" after "none" was refused would otherwise send
// "minimal" and record that answer as the answer to "none"), and they teach
// the record nothing as traffic: the probe records its own findings, as
// probed, with evidence.
type rawProbeKey struct{}

func withRawProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, rawProbeKey{}, true)
}

func isRawProbe(ctx context.Context) bool {
	v, _ := ctx.Value(rawProbeKey{}).(bool)
	return v
}

// sentEffort is the effort level a chat body carries, and the field it is in:
// reasoning_effort (openai, the Messages API, a raw body) or OpenRouter's
// reasoning.effort. ("", "") when neither is set. Both are the same fact about
// the endpoint: which values of the effort field it takes.
func sentEffort(body map[string]any) (effort, field string) {
	if e, ok := body["reasoning_effort"].(string); ok {
		return e, "reasoning_effort"
	}
	if r, ok := body["reasoning"].(map[string]any); ok {
		if e, ok := r["effort"].(string); ok {
			return e, "reasoning.effort"
		}
	}
	return "", ""
}

func sentFrom(body map[string]any) sentRequest {
	var s sentRequest
	s.effort, s.effortField = sentEffort(body)
	if _, ok := body["tools"]; !ok {
		return s
	}
	switch tc := body["tool_choice"].(type) {
	case string:
		if tc == "required" {
			s.forced = "required"
		}
	case map[string]any:
		if fn, ok := tc["function"].(map[string]any); ok {
			if n, _ := fn["name"].(string); n != "" {
				s.forced = "function:" + n
			}
		}
	}
	return s
}

// observeAccepted records the effort a 200 was given. A 200 is the clear signal
// here: an endpoint that does not take a value refuses the request before it
// generates (GLM-5.3: 400; Qwen3.8's template: 500), so a stream that later
// dies says nothing about the field.
//
// TODO(capabilities): accepted is not honored. "none" accepted with as many
// reasoning tokens as the default would mean off is not honored, and only
// Usage.ReportedReasoningTokens can show it. Needed first: the reasoning-token
// count at "none" against the count at the endpoint's default, on the same
// prompt, per model — a threshold set from that measurement, not guessed.
func (c *Client) observeAccepted(s sentRequest) bool {
	if s.raw || s.effort == "" {
		return false
	}
	return c.apply(s.provider, factUpdate{
		Key: CapReasoningEffortsAccepted, Value: s.effort, List: true, Opposite: CapReasoningEffortsRefused,
		Evidence: "sent " + s.effortField + "=" + s.effort + " → 200",
	}, SourceObserved)
}

// observeToolChoice records whether a forced tool_choice produced a call, from
// a reply that finished normally. A reply cut by length or a filter has no
// verdict: the call may simply not have fit.
func (c *Client) observeToolChoice(s sentRequest, finish string, calls int) {
	if s.raw {
		return
	}
	if s.forced == "" {
		return
	}
	switch finish {
	case "stop", "tool_calls", "function_call":
	default:
		return
	}
	v, ev := "true", fmt.Sprintf("sent tool_choice=%s → %d tool call(s)", s.forced, calls)
	if calls == 0 {
		v, ev = "false", fmt.Sprintf("sent tool_choice=%s → finish_reason=%s with no tool call", s.forced, finish)
	}
	c.apply(s.provider, factUpdate{Key: CapToolsChoiceForced, Value: v, Evidence: ev}, SourceObserved)
}

// streamObservation is what one stream showed, collected by readStream.
type streamObservation struct {
	// served and provider make the route (joinProvider): the X-Corrallm-Served
	// header, replaced by a late ": x-corrallm-served:" comment; the first
	// `provider` (or error.metadata.provider_name) a chunk carried.
	served, provider string
	usage            bool   // a usage chunk arrived
	done             bool   // the stream ended with [DONE]
	failed           bool   // an error event, or a loop cut (ours or a proxy's)
	reasoningField   string // the delta field that first carried reasoning
	finish           string // finish_reason, "" when none arrived
	toolCalls        int    // calls flushed
}

// observeStream learns what a stream showed, the effort it was given included:
// at the end, because the route that served it is known only from its chunks.
func (c *Client) observeStream(s sentRequest, o streamObservation) {
	if s.raw {
		return
	}
	s.provider = joinProvider(o.served, o.provider)
	c.observeAccepted(s)
	switch {
	case o.usage:
		// A usage chunk on an errored stream is still a usage chunk.
		c.apply(s.provider, factUpdate{Key: CapStreamUsage, Value: "true",
			Evidence: "sent stream_options.include_usage → usage chunk"}, SourceObserved)
	case o.done && !o.failed:
		// Every stream asks for include_usage, and the spec puts the usage
		// chunk just before [DONE]. A stream that reached [DONE] without one
		// is the clear signal; one that ended any other way is not, since it
		// may simply have stopped before the usage chunk.
		c.apply(s.provider, factUpdate{Key: CapStreamUsage, Value: "false",
			Evidence: "sent stream_options.include_usage → [DONE] with no usage chunk"}, SourceObserved)
	}
	if o.reasoningField != "" {
		c.apply(s.provider, factUpdate{Key: CapStreamReasoningField, Value: o.reasoningField,
			Evidence: "streamed reasoning in delta." + o.reasoningField}, SourceObserved)
	}
	if !o.failed {
		c.observeToolChoice(s, o.finish, o.toolCalls)
	}
}

// learnFromChatError records the window an overflow named. Chat paths only: an
// embedding model's window is not the chat model's. Both the 4xx (statusError)
// and the 5xx (postWithRetry) overflow arrive here as *InputTooLargeError.
// served is the X-Corrallm-Served header when the caller still has it; the
// body's provider is read here.
func (c *Client) learnFromChatError(err error, served string) bool {
	var big *InputTooLargeError
	if !errors.As(err, &big) || big.ContextTokens <= 0 {
		return false
	}
	provider := joinProvider(served, bodyProvider([]byte(big.Body)))
	ev := fmt.Sprintf("sent a prompt → %d %q", big.Status, clip(firstLineOfBody(big.Body), 120))
	if big.PromptTokens > 0 {
		ev = fmt.Sprintf("sent %d prompt tokens → %d %q", big.PromptTokens, big.Status, clip(firstLineOfBody(big.Body), 120))
	}
	return c.apply(provider, factUpdate{Key: CapLimitsContext, Value: strconv.Itoa(big.ContextTokens), Evidence: ev}, SourceObserved)
}

// chatRefusal turns a non-200 chat response (msg: its body, read by the caller) into the same error statusError
// returns, and learns from its body on the way, into the record of the route
// that refused (providerOf). taught reports whether any fact was added or
// changed.
func (c *Client) chatRefusal(resp *http.Response, msg string, sent map[string]any) (taught bool, err error) {
	status := resp.StatusCode
	err = statusErrorBody(status, msg)
	provider := providerOf(resp.Header, []byte(msg))
	for _, u := range refusalFacts(status, msg, sent) {
		if c.apply(provider, u, SourceRefused) {
			taught = true
		}
	}
	if c.learnFromChatError(err, resp.Header.Get(HeaderServed)) {
		taught = true
	}
	return taught, err
}

// --- refusals ----------------------------------------------------------------

// refusalCtx is what a pattern sees besides its match.
type refusalCtx struct {
	status      int
	sent        map[string]any
	effort      string // the effort as sent (sentEffort), "" when none was
	effortField string // reasoning_effort or reasoning.effort
	text        string // the whole body, unescaped (for a pattern that needs a second anchor)
}

// namesEffortField: the refusal names an effort field. An upstream behind
// OpenRouter names reasoning_effort when OpenRouter sent reasoning.effort, so
// either name counts for either field.
func namesEffortField(s string) bool {
	return strings.Contains(s, "reasoning_effort") || strings.Contains(s, "reasoning.effort")
}

func (r refusalCtx) evidence(what, match string) string {
	return fmt.Sprintf("sent %s → %d %q", what, r.status, clip(strings.TrimSpace(match), 120))
}

func (r refusalCtx) effortRefused(match string) factUpdate {
	return factUpdate{
		Key: CapReasoningEffortsRefused, Value: r.effort, List: true, Opposite: CapReasoningEffortsAccepted,
		Evidence: r.evidence(r.effortField+"="+r.effort, match),
	}
}

// supportedLevelsRe finds the levels a refusal says the endpoint takes:
// llama.cpp "supported levels: low, medium, xhigh" and OpenAI "Supported values
// are: 'low', 'medium', and 'high'." Only words on the effort ladder count.
var supportedLevelsRe = regexp.MustCompile(`(?i)supported levels: ([\w, ]+)|supported values are: ((?:'\w+'|,|\s|and)+)`)

var wordRe = regexp.MustCompile(`\w+`)

// effortRefusedListed is effortRefused plus, when the body lists the levels the
// endpoint takes, the whole ladder in one pass: each listed level is accepted,
// each unlisted one refused. none is left alone: a list of effort levels says
// nothing about turning thinking off (reasoning.off and thinking_only own
// that), and refusing it would rewrite none to the lowest level. Call it only
// when the refusal is anchored to the effort sent; the list is that endpoint's
// own statement about the field, so it is as trustworthy as the anchor.
func (r refusalCtx) effortRefusedListed(match string) []factUpdate {
	out := []factUpdate{r.effortRefused(match)}
	m := supportedLevelsRe.FindStringSubmatch(r.text)
	if m == nil {
		return out
	}
	listed := map[string]bool{}
	for _, w := range wordRe.FindAllString(m[1]+m[2], -1) {
		if w = strings.ToLower(w); effortRank(w) < len(effortLadder) {
			listed[w] = true
		}
	}
	if len(listed) == 0 {
		return out
	}
	ev := r.evidence(r.effortField+"="+r.effort, "lists "+clip(strings.TrimSpace(m[0]), 100))
	for _, l := range effortLadder {
		if l == "none" || l == r.effort {
			continue
		}
		key, opp := CapReasoningEffortsRefused, CapReasoningEffortsAccepted
		if listed[l] {
			key, opp = opp, key
		}
		out = append(out, factUpdate{Key: key, Value: l, List: true, Opposite: opp, Evidence: ev})
	}
	return out
}

// paramRefused is the fact for "the endpoint does not take field X". Only for a
// field that was sent: on the Messages API the shim writes fields of its own,
// and a refusal of one of those says nothing about the OpenAI-shaped request.
func (r refusalCtx) paramRefused(field, match string) []factUpdate {
	top, _, _ := strings.Cut(field, ".")
	if _, ok := r.sent[top]; !ok {
		return nil
	}
	ev := r.evidence(field, match)
	if field == "grammar" {
		return []factUpdate{{Key: CapDecodeGrammar, Value: "false", Evidence: ev}}
	}
	return []factUpdate{{Key: CapSamplingPrefix + field, Value: "refused", Evidence: ev}}
}

type refusalPattern struct {
	re    *regexp.Regexp
	facts func(m []string, r refusalCtx) []factUpdate
}

// refusalPatterns: one entry per wording, each naming the server it came from.
// A pattern that matches but whose field or value was not sent teaches nothing.
var refusalPatterns = []refusalPattern{
	// OpenAI: "Unsupported parameter: 'temperature' is not supported with this
	// model." (o-series and gpt-5 on temperature, top_p, max_tokens).
	{regexp.MustCompile(`Unsupported parameter: '([\w.\[\]-]+)'`), func(m []string, r refusalCtx) []factUpdate {
		return r.paramRefused(m[1], m[0])
	}},
	// OpenAI: "Unsupported value: 'reasoning_effort' does not support 'none'
	// with this model. Supported values are: 'low', 'medium', and 'high'."
	{regexp.MustCompile(`Unsupported value: '([\w.]+)' does not support '([^']*)'`), func(m []string, r refusalCtx) []factUpdate {
		if namesEffortField(m[1]) && r.effort != "" && m[2] == r.effort {
			return r.effortRefusedListed(m[0])
		}
		return nil
	}},
	// OpenAI: {"error":{"message":"Invalid value: 'max'. Supported values are:
	// 'low', 'medium', and 'high'.","type":"invalid_request_error",
	// "param":"reasoning_effort","code":"unsupported_value"}}. The message does
	// not name the field, so two anchors: the value is the effort sent, and the
	// body (its param) names an effort field.
	{regexp.MustCompile(`Invalid value: '([^']*)'\.? Supported values are`), func(m []string, r refusalCtx) []factUpdate {
		if r.effort != "" && m[1] == r.effort && namesEffortField(r.text) {
			return r.effortRefusedListed(m[0])
		}
		return nil
	}},
	// llama.cpp (through corrallm), HTTP 400: {"error":{"code":400,"message":
	// "reasoning_effort \"max\" is not supported by the chat template, supported
	// levels: low, medium, xhigh","type":"invalid_request_error"}}. The message
	// names the field and the value; anchored to the value sent.
	{regexp.MustCompile(`reasoning_effort "(\w+)" is not supported by the chat template`), func(m []string, r refusalCtx) []factUpdate {
		if r.effort != "" && m[1] == r.effort {
			return r.effortRefusedListed(m[0])
		}
		return nil
	}},
	// Azure OpenAI: "Unrecognized request argument supplied: reasoning_effort".
	{regexp.MustCompile(`Unrecognized request argument supplied: ([\w.]+)`), func(m []string, r refusalCtx) []factUpdate {
		return r.paramRefused(m[1], m[0])
	}},
	// Python jsonschema's enum message, from a server that validates the body
	// against the OpenAI request schema: "'none' is not one of ['low',
	// 'medium', 'high']". Only the effort that was sent is refused: the
	// message rarely names the field, so the value is the anchor.
	{regexp.MustCompile(`'([^'\s]+)' is not one of`), func(m []string, r refusalCtx) []factUpdate {
		if r.effort != "" && m[1] == r.effort {
			return []factUpdate{r.effortRefused(m[0])}
		}
		return nil
	}},
	// A thinking-only model refusing off. See thinkingOnlyRe.
	{thinkingOnlyRe,
		func(m []string, r refusalCtx) []factUpdate {
			out := []factUpdate{{Key: CapReasoningThinkingOnly, Value: "true", Evidence: r.evidence("thinking off", m[0])}}
			if r.effort == "none" {
				out = append(out, r.effortRefused(m[0]))
			}
			return out
		}},
	// A minimum thinking budget. Anthropic: "thinking.budget_tokens: Input
	// should be greater than or equal to 1024"; GLM-5.3 on Fireworks measured
	// the same floor (thinking.budget_tokens ≥ 1024, dun-bb). The field name is
	// kept as written, dotted path included.
	{regexp.MustCompile(`((?:[A-Za-z_]+\.)*budget_tokens)\W[^0-9\n]{0,80}?(?:>=|≥|greater than or equal to|at least)\s*(\d+)`),
		func(m []string, r refusalCtx) []factUpdate {
			ev := r.evidence(m[1], m[0])
			return []factUpdate{
				{Key: CapReasoningBudgetMin, Value: m[2], Evidence: ev},
				{Key: CapReasoningBudgetField, Value: m[1], Evidence: ev},
			}
		}},
	// OpenAI: "max_tokens is too large: 50000. This model supports at most
	// 16384 completion tokens, whereas you provided 50000."
	{regexp.MustCompile(`supports at most (\d+) completion tokens`), func(m []string, r refusalCtx) []factUpdate {
		return []factUpdate{{Key: CapLimitsOutput, Value: m[1], Evidence: r.evidence("max_tokens", m[0])}}
	}},
	// Anthropic: "max_tokens: 100000 > 64000, which is the maximum allowed
	// number of output tokens for claude-...".
	{regexp.MustCompile(`max_tokens: \d+ > (\d+), which is the maximum`), func(m []string, r refusalCtx) []factUpdate {
		return []factUpdate{{Key: CapLimitsOutput, Value: m[1], Evidence: r.evidence("max_tokens", m[0])}}
	}},
}

var (
	// One pydantic error entry starts at a dict whose first key is type (v2)
	// or loc (v1). Splitting there keeps one entry's msg from being read as
	// another's.
	rePydanticEntry = regexp.MustCompile(`\{\s*['"](?:type|loc)['"]\s*:`)
	// loc: ["body", "x"] in JSON (FastAPI), ('body', 'x') in a Python repr
	// (vLLM puts the error list's repr in its message).
	rePydanticLoc = regexp.MustCompile(`['"]loc['"]\s*:\s*[\[(]\s*['"]body['"]\s*,\s*['"]([\w.]+)['"]`)
)

// pydanticFacts reads FastAPI/pydantic validation errors (vLLM, SGLang, any
// FastAPI server with extra="forbid"):
//
//	{"type":"extra_forbidden","loc":["body","x"],"msg":"Extra inputs are not permitted"}
//	{"type":"literal_error","loc":["body","reasoning_effort"],"msg":"Input should be 'low', 'medium' or 'high'"}
func pydanticFacts(body string, r refusalCtx) []factUpdate {
	var out []factUpdate
	idx := rePydanticEntry.FindAllStringIndex(body, -1)
	for i, at := range idx {
		end := len(body)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		entry := body[at[0]:end]
		m := rePydanticLoc.FindStringSubmatch(entry)
		if m == nil {
			continue
		}
		switch {
		case strings.Contains(entry, "Extra inputs are not permitted") ||
			strings.Contains(entry, "extra fields not permitted") ||
			strings.Contains(entry, "extra_forbidden"):
			out = append(out, r.paramRefused(m[1], entry)...)
		case m[1] == "reasoning_effort" && r.effort != "" &&
			(strings.Contains(entry, "literal_error") || strings.Contains(entry, "Input should be")):
			out = append(out, r.effortRefused(entry))
		}
	}
	return out
}

// refusalFacts reads a 400 or 422 chat body that names a request field and
// returns the facts it teaches. sent is the request body as sent. Only those
// two statuses say "this request is wrong": a 401, 402, 403 or 429 is about the
// caller or its account, and its text can still quote the model's own
// message. A proxy's 402 that carried a GLM "thinking-only" line taught
// thinking_only=true (corrallm, 2026-11-09), so the status gates the match
// (Carl, 2026-11-10). A 5xx is not a statement about the request (a llama.cpp
// template's 500 on "high" is real, but so is every crash). An unknown body
// returns nil.
func refusalFacts(status int, body string, sent map[string]any) []factUpdate {
	if (status != 400 && status != 422) || body == "" {
		return nil
	}
	r := refusalCtx{status: status, sent: sent}
	r.effort, r.effortField = sentEffort(sent)
	// A message carried as a JSON string inside a JSON body has its quotes
	// escaped; the patterns are written against the plain text.
	text := strings.ReplaceAll(body, `\"`, `"`)
	r.text = text

	var out []factUpdate
	seen := map[string]bool{}
	add := func(us []factUpdate) {
		for _, u := range us {
			if k := u.Key + "\x00" + u.Value; !seen[k] {
				seen[k] = true
				out = append(out, u)
			}
		}
	}
	for _, p := range refusalPatterns {
		for _, m := range p.re.FindAllStringSubmatch(text, -1) {
			add(p.facts(m, r))
		}
	}
	add(pydanticFacts(text, r))
	add(replayRefusal(r))
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// thinkingOnlyRe matches a refusal saying thinking cannot be switched off.
// The first alternative is VERIFIED, verbatim from Fireworks GLM-5.3 through
// corrallm (dun-bb, 2026-11-07):
//
//	{"error":{"message":"GLM-5.3 is a thinking-only model; disabling thinking
//	(reasoning_effort='none') is not supported.","type":"invalid_request_error","code":400}}
//
// The rest are wordings of the same refusal reported for other providers and
// not captured here. Shared by traffic learning and ProbeCapabilities, so the
// two never disagree about the same body.
// "Reasoning is mandatory for this endpoint and cannot be disabled" (Gemini
// behind a llama.cpp proxy) and a bare "reasoning is required" both match on the
// is/must-be alternative, with no "cannot be disabled" needed.
var thinkingOnlyRe = regexp.MustCompile(`(?i)thinking[- ]only|disabling (?:thinking|reasoning)[^.]{0,60}?not supported|(?:thinking|reasoning)[\w\s]{0,40}?(?:cannot|can ?not|can't) be (?:disabled|turned off|switched off)|(?:thinking|reasoning) (?:is|must be) (?:required|mandatory|enabled|always on)|(?:cannot|can ?not|can't|does not support|doesn't support) (?:disabl(?:e|ing)|turn(?:ing)? off) (?:thinking|reasoning)`)

// bodyInt reads a numeric body field whether chatBody put it there (int) or it
// was decoded from a caller's JSON (float64, or json.Number with UseNumber).
// Reading only int made a decoded max_tokens of 512 look like "unset", and the
// output cap then RAISED it to the model's limit.
func bodyInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}
