package llm

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// Thinking budgets.
//
// A reasoning model spends tokens BEFORE it answers, and the two providers this
// client reaches disagree about how to bound that spend:
//
//	llama.cpp   reasoning_budget_tokens: N   (+ reasoning_budget_message)
//	Anthropic   thinking: {type, budget_tokens}
//
// Neither rejects the other's field. Both answer 200 and drop it — measured
// 2026-08-14 against llama.cpp b10380 and Anthropic's OpenAI-compat endpoint,
// each sent the wrong field and each returned a normal completion. That is the
// whole reason this file exists: a hand-written body with a plausible-looking
// `reasoning_budget` cannot be told apart from one that worked, so the mapping
// has to happen somewhere that a typo is a compile error.

// Reasoning dialects: how an endpoint is asked to think. "" detects one
// from the model id and the address, never by probing: the dialects share one
// route and each answers 200 to the other's field, so a probe learns nothing; a caller that knows better (a LiteLLM
// proxy in front of OpenRouter has neither in its address) names it with
// SetReasoningDialect.
const (
	DialectAuto       = ""
	DialectLlamaCpp   = "llamacpp"   // chat_template_kwargs.enable_thinking, reasoning_budget_tokens
	DialectAnthropic  = "anthropic"  // thinking: {type, budget_tokens}
	DialectOpenRouter = "openrouter" // reasoning: {effort | max_tokens | enabled}
	DialectOpenAI     = "openai"     // reasoning_effort: none|minimal|low|medium|high|xhigh (OpenAI Chat Completions)
)

// SetReasoningDialect names this endpoint's dialect; "" detects it. Not
// safe to call while requests are in flight.
func (c *Client) SetReasoningDialect(d string) { c.reasoningDialect = d }

// dialect is the one in force: the named one, else detected.
func (c *Client) dialect() string {
	if c.reasoningDialect != DialectAuto {
		return c.reasoningDialect
	}
	switch {
	case c.anthropicDetected():
		return DialectAnthropic
	case strings.Contains(strings.ToLower(c.baseURL), "openrouter"):
		// openrouter.ai, or an enterprise endpoint whose address names it.
		return DialectOpenRouter
	}
	return DialectLlamaCpp
}

// openRouterVerified says this endpoint is OpenRouter on better evidence than
// dialect(): SetReasoningDialect(DialectOpenRouter), or a base URL whose HOST
// is openrouter.ai or a subdomain of it. dialect() matches "openrouter"
// anywhere in the address, which is fine for choosing a reasoning field (a
// wrong guess costs a dropped field) and not for what rests on OpenRouter
// honoring `provider.zdr`: http://127.0.0.1/litellm/openrouter/v1 and
// https://openrouter.ai.evil.example both contain it. The DataPolicy gate and
// Client.Generation use this.
func (c *Client) openRouterVerified() bool {
	switch c.reasoningDialect {
	case DialectOpenRouter:
		return true
	case DialectAuto:
		return isOpenRouterHost(c.baseURL)
	}
	return false
}

// isOpenRouterHost: the URL's host is openrouter.ai or ends in .openrouter.ai
// (case and a trailing dot ignored). Userinfo, path and port do not count.
func isOpenRouterHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return h == "openrouter.ai" || strings.HasSuffix(h, ".openrouter.ai")
}

func (c *Client) anthropicDialect() bool { return c.dialect() == DialectAnthropic }

func (c *Client) anthropicDetected() bool {
	return strings.HasPrefix(c.model, "claude-") ||
		strings.Contains(c.baseURL, "api.anthropic.com")
}

// applyReasoning maps the reasoning knobs in opts onto an outgoing body in
// whichever dialect this endpoint speaks.
//
// Called from applySampling so both the streaming and non-streaming paths get
// it from one place; adding a third body-builder without routing it through
// there would silently lose the budget.
func (c *Client) applyReasoning(body map[string]any, opts *ChatOpts) {
	c.applyReasoningWith(body, opts, c.Capabilities())
}

// applyReasoningWith resolves opts.Effort with EffortFor against caps (empty
// caps: the static table only, which is what a raw probe needs) and writes the
// dialect's fields for the level that comes back. effort.go owns the table.
//
// ReasoningBudgetTokens is a CAP on the budget the level implies (budgetFor):
// min(level, explicit). With no Effort the explicit budget alone is sent, as
// before. A level with no budget (llama.cpp high) sends the explicit budget as
// before. Not applied at none: a budget on a request that turned thinking off
// contradicts it.
func (c *Client) applyReasoningWith(body map[string]any, opts *ChatOpts, caps Capabilities) {
	if opts == nil {
		return
	}
	dialect := c.dialect()
	eff := EffortFor(dialect, c.usesMessagesAPI(), c.model, caps, opts.Effort).Effective
	if c.usesMessagesAPI() {
		// The shim reads the effort and refuses nothing it does not know; it
		// forwards no budget.
		if eff != EffortUnset {
			body["reasoning_effort"] = string(eff)
		}
		return
	}
	switch dialect {
	case DialectOpenRouter:
		applyOpenRouterReasoning(body, opts, eff)
		return
	case DialectOpenAI:
		// The OpenAI Chat Completions values: none, minimal, low, medium, high,
		// xhigh (Carl, 2026-11-07: use the most open standard), so off is
		// "none". A model that refuses a value the standard defines (GLM-5.3 on
		// Fireworks answers 400 to "none") is a capability gap the record
		// holds, and EffortFor clamps by it. This dialect is named, never
		// detected: a llama.cpp template refuses an effort it does not know
		// (measured: Qwen3.8 answered 500 to "high").
		if eff != EffortUnset {
			body["reasoning_effort"] = string(eff)
		}
		// The explicit budget, as sent: llama.cpp behind a proxy (corrallm)
		// takes reasoning_budget_tokens next to the effort, and the level
		// alone does not limit thinking. No level table here: the dialect has
		// none. Not at none; non-positive sends nothing (-1 is "server
		// default" there). A server that does not take the field refuses it by
		// name and translateWith drops it once the record learns that.
		if n, ok := openAIBudget(opts, eff); ok {
			body["reasoning_budget_tokens"] = n
			if opts.ReasoningBudgetMessage != "" {
				body["reasoning_budget_message"] = opts.ReasoningBudgetMessage
			}
		}
		return
	}
	anth := dialect == DialectAnthropic

	// Anthropic has no separate thinking toggle: a `thinking` block with a
	// budget IS the toggle, and none is the absence of the block.
	plan := budgetFor(dialect, opts, eff, caps)
	budget, hasBudget := plan.budget, plan.has
	if eff != EffortUnset && !anth {
		// chat_template_kwargs is a passthrough to the server's Jinja template,
		// so this only means anything to a template that reads it (Qwen3.x
		// does). Merged rather than assigned: a caller may already have put
		// other kwargs here, and clobbering them would be a silent loss.
		kw, _ := body["chat_template_kwargs"].(map[string]any)
		if kw == nil {
			kw = map[string]any{}
		}
		kw["enable_thinking"] = eff != EffortNone
		body["chat_template_kwargs"] = kw
	}
	if !hasBudget {
		return
	}

	if anth {
		// A non-positive budget is "no budget" here, not "think for zero
		// tokens": Anthropic rejects budget_tokens < 1, and llama.cpp's 0
		// ("end immediately") has no equivalent.
		if budget > 0 {
			body["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
		}
		return
	}

	body["reasoning_budget_tokens"] = budget
	if opts.ReasoningBudgetMessage != "" {
		// Worth sending on every budgeted request. The cut is HARD: measured on
		// Qwen3.8-27B, reasoning stopped mid-word and the message was appended
		// to the fragment ("...first has 1 hourBudget reached. Give the final
		// answer now."). Without it the model gets an amputation and no
		// instruction. llama.cpp PR #25961 adds a soft ratio that warns at a
		// fraction of the budget and waits for a newline; until that merges,
		// this message is the only thing telling the model what happened.
		body["reasoning_budget_message"] = opts.ReasoningBudgetMessage
	}
}

// openAIBudget is the explicit budget the openai dialect sends for eff.
func openAIBudget(opts *ChatOpts, eff Effort) (int, bool) {
	if opts == nil || eff == EffortNone || opts.ReasoningBudgetTokens == nil || *opts.ReasoningBudgetTokens <= 0 {
		return 0, false
	}
	return *opts.ReasoningBudgetTokens, true
}

// budgetPlan is the token budget a budget dialect (llama.cpp, anthropic-compat)
// sends for a level, after the explicit cap and Anthropic's max_tokens rule.
type budgetPlan struct {
	budget int
	has    bool
	// none: thinking ends up off although a level was resolved (no room under
	// max_tokens, or an explicit cap of zero on anthropic-compat).
	none bool
	// note says each reduction, for the effort Translation's Reason; "" when
	// the budget is the level's own.
	note string
}

// budgetFor resolves the budget for eff. Pure: chatBody calls it again to
// report what applyReasoningWith wrote.
//
//   - No Effort: the explicit ReasoningBudgetTokens alone, as before the level
//     existed (byte-identical for a caller that never sets Effort).
//   - Effort with a level budget: min(level, explicit). The explicit value is a
//     cap, never a raise; a negative one ("disabled") caps nothing.
//   - Effort with no level budget (llama.cpp high): the explicit budget, as before.
//   - none: no explicit budget; it contradicts "off".
//   - anthropic-compat: budget_tokens must be below max_tokens. The smaller of
//     opts.MaxTokens and the record's output limit is the ceiling; a budget at
//     or above it becomes ceiling-1 when that is >= 1024 (Anthropic's floor),
//     else no thinking block at all. An explicit cap of 0 is no block either.
func budgetFor(dialect string, opts *ChatOpts, eff Effort, caps Capabilities) budgetPlan {
	var p budgetPlan
	if opts == nil || (dialect != DialectLlamaCpp && dialect != DialectAnthropic) {
		return p
	}
	p.budget, p.has = effortBudget(dialect, eff)
	var notes []string
	if ex := opts.ReasoningBudgetTokens; ex != nil && eff != EffortNone {
		switch {
		case eff == EffortUnset || !p.has:
			p.budget, p.has = *ex, true
		case *ex >= 0 && *ex < p.budget:
			notes = append(notes, fmt.Sprintf("budget %d capped to %d by ReasoningBudgetTokens", p.budget, *ex))
			p.budget = *ex
		}
	}
	if dialect == DialectAnthropic && eff != EffortUnset && p.has {
		if p.budget <= 0 {
			p.has, p.none = false, true
			notes = append(notes, "none (ReasoningBudgetTokens 0 caps thinking at zero)")
		} else if lim := maxTokensCeiling(opts, caps); lim > 0 && p.budget >= lim {
			if lim-1 >= minAnthropicBudget {
				notes = append(notes, fmt.Sprintf("budget %d reduced to %d (max_tokens %d)", p.budget, lim-1, lim))
				p.budget = lim - 1
			} else {
				p.has, p.none = false, true
				notes = append(notes, fmt.Sprintf("none (max_tokens %d leaves no room for thinking)", lim))
			}
		}
	}
	p.note = strings.Join(notes, "; ")
	return p
}

// minAnthropicBudget is the smallest budget_tokens Anthropic accepts.
const minAnthropicBudget = 1024

// maxTokensCeiling is the smaller of the request's max_tokens and the record's
// output limit, 0 when neither is known.
func maxTokensCeiling(opts *ChatOpts, caps Capabilities) int {
	lim := opts.MaxTokens
	if o, ok := caps.OutputLimit(); ok && o > 0 && (lim <= 0 || o < lim) {
		lim = o
	}
	return lim
}

// applyOpenRouterReasoning is OpenRouter's `reasoning` object for the resolved
// level: off, an explicit token cap, or the effort (native, decision 2).
func applyOpenRouterReasoning(body map[string]any, opts *ChatOpts, eff Effort) {
	switch {
	case eff == EffortNone:
		body["reasoning"] = map[string]any{"enabled": false}
	case opts.ReasoningBudgetTokens != nil && *opts.ReasoningBudgetTokens > 0:
		body["reasoning"] = map[string]any{"max_tokens": *opts.ReasoningBudgetTokens}
	case eff != EffortUnset:
		body["reasoning"] = map[string]any{"effort": string(eff)}
	}
}

// DefaultBudgetMessage is what to say at the cut when the caller has no opinion.
// Imperative and short: it is injected mid-thought, so it competes with whatever
// the model was in the middle of saying.
const DefaultBudgetMessage = "Thinking budget reached. Stop reasoning and give your final answer now."

// reasoningShare is the fraction of the free window handed to thinking.
//
// 2/3 is Qwen3.8's own published ratio — its card recommends 262,144 tokens of
// reasoning against 131,072 of final response. Those absolutes are quoted
// "within the 1M context length" and do not survive being moved to a smaller
// window; the RATIO does, which is the only part worth carrying.
const reasoningShare = 2.0 / 3.0

// AutoReasoningBudget sizes a thinking budget from what is actually left in the
// context window, and ok=false when it cannot be sized honestly.
//
// reserve is what the caller wants kept back for the final answer BEYOND the
// share arithmetic — tool results still to come, a compaction margin, whatever
// the caller knows and this package does not.
//
// ok=false is a fact, not an error, and the caller should send no budget at all
// rather than guess one: an unbudgeted request thinks as much as it wants, which
// is right when the window is unknown. A guessed budget can only truncate.
func (c *Client) AutoReasoningBudget(ctx context.Context, system string, tools []ToolDef, reserve int) (int, bool) {
	window, ok := c.ContextWindow(ctx)
	if !ok || window <= 0 {
		return 0, false
	}
	used, ok := c.CountPrompt(ctx, system, tools)
	if !ok {
		// An estimate here would be worse than nothing. Overshooting the prompt
		// size inflates the budget and the model runs past the window; the
		// failure lands on the request, not on this function, so it would be
		// diagnosed as anything but a bad guess.
		return 0, false
	}
	free := window - used - reserve
	if free <= 0 {
		return 0, false
	}
	budget := int(float64(free) * reasoningShare)
	if budget <= 0 {
		return 0, false
	}
	return budget, true
}

// WithAutoReasoningBudget fills in ReasoningBudgetTokens on opts when it is
// unset, leaving a caller's explicit budget alone.
//
// Deliberately does NOT set Effort. Whether to think is a decision about
// the task; how long to think is a decision about the window, and only the
// second one is arithmetic this package can do.
func (c *Client) WithAutoReasoningBudget(ctx context.Context, opts *ChatOpts, system string, tools []ToolDef, reserve int) *ChatOpts {
	if opts == nil {
		opts = &ChatOpts{}
	}
	if opts.ReasoningBudgetTokens != nil {
		return opts
	}
	n, ok := c.AutoReasoningBudget(ctx, system, tools, reserve)
	if !ok {
		return opts
	}
	opts.ReasoningBudgetTokens = &n
	if opts.ReasoningBudgetMessage == "" {
		opts.ReasoningBudgetMessage = DefaultBudgetMessage
	}
	return opts
}
