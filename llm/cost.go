package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Money and limits, as the endpoint reports them.
//
// Token counts say how much work a call was; they do not say what it cost or
// how close the caller is to being refused. Gateways that bill do say so, each
// in its own place:
//
//   - LiteLLM proxy stamps the response cost (USD) on non-streaming responses
//     (x-litellm-response-cost), the key's spend and budget on every response
//     (x-litellm-key-spend, x-litellm-key-max-budget), and the rate-limit window
//     in the OpenAI shape (x-ratelimit-*). On a stream the cost header is absent
//     — headers go out before the cost is known — and the proxy puts it in the
//     final usage chunk instead (usage.cost), when the operator turned on
//     include_cost_in_streaming_usage.
//   - OpenRouter always puts usage.cost in the usage object, on the final chunk
//     of a stream. Its FAQ: "OpenRouter uses a credit system where the base
//     currency is US dollars" (https://openrouter.ai/docs/faq), and its key API
//     reports limit_usd/spend_usd, so the amount is USD.
//   - corrallm puts usage.cost (USD, its cost_usd column) and usage.cost_currency
//     on every reply that carries a cost.
//   - OpenAI sends x-ratelimit-{limit,remaining,reset}-{requests,tokens}.
//   - Anthropic sends anthropic-ratelimit-{requests,tokens,input-tokens,
//     output-tokens}-{limit,remaining,reset}. LiteLLM forwards a provider's own
//     headers with an llm_provider- prefix, so the Anthropic family is also read
//     under that prefix.
//
// Everything here is stamped client-side from the response, like ServerTiming:
// zero-valued and Reported=false against an endpoint that says nothing, because
// "costs nothing" and "did not say" are different facts.

// Currency of a usage.cost in the body, first match wins (responseMeta.stamp):
//
//  1. usage.cost_estimated true -> CurrencyUSDEstimate. An estimate is never a
//     reported amount, whatever currency label rides along.
//  2. usage.cost_currency, non-empty: trimmed; "usd" in any case -> CurrencyUSD,
//     anything else kept verbatim.
//  3. usage.cost_source present (any value; only corrallm sends it) -> CurrencyUSD.
//     Stopgap until corrallm sends cost_currency.
//  4. LiteLLM response header -> CurrencyUSD.
//  5. base URL contains openrouter.ai -> CurrencyUSD.
//  6. "" (the source did not say).
//
// Currencies a cost or budget can be in. Empty means the source did not say.
const (
	CurrencyUSD = "USD"
	// CurrencyUSDEstimate is USD worked out from tokens and a price list, not a
	// figure the provider reported. A currency of its own, so that it is never
	// summed into a reported amount and every total shows which it is.
	CurrencyUSDEstimate = "USD estimate"
)

// LiteLLM's per-response headers. Values are decimal strings; a header whose
// value is None on the proxy side is omitted.
const (
	HeaderLiteLLMResponseCost = "X-Litellm-Response-Cost"
	HeaderLiteLLMKeySpend     = "X-Litellm-Key-Spend"
	HeaderLiteLLMKeyMaxBudget = "X-Litellm-Key-Max-Budget"
)

// Cost is the money one response cost.
type Cost struct {
	// Amount in Currency. A reported 0 is a real zero (a cache hit, a free
	// model).
	Amount float64
	// Currency is CurrencyUSD, CurrencyUSDEstimate, another code the
	// body named, or "" when the source names none (usage.cost from an endpoint
	// that is none of the above).
	Currency string
	// Reported is true when the response carried a cost at all.
	Reported bool
}

// RateWindow is one rate-limit window: requests, or tokens of some kind.
type RateWindow struct {
	// Limit is the window's size. 0 = not reported (a limit of zero is not a
	// window anyone is sent).
	Limit int64
	// Remaining is what is left in the window. Meaningful only when
	// HasRemaining: 0 left is the most important value this can carry.
	Remaining    int64
	HasRemaining bool
	// ResetAt is when the window is full again, absolute — a relative reset
	// ("6m0s") is added to the time the response arrived. Zero = not reported.
	ResetAt time.Time
	// Reported is true when any of the window's headers was present.
	Reported bool
}

// Fraction is Remaining/Limit, and ok=false when either is not reported.
func (w RateWindow) Fraction() (f float64, ok bool) {
	if !w.HasRemaining || w.Limit <= 0 {
		return 0, false
	}
	return float64(w.Remaining) / float64(w.Limit), true
}

// RateLimits is the rate-limit snapshot one response carried.
type RateLimits struct {
	Requests RateWindow
	// Tokens is the combined token window (OpenAI, LiteLLM), or on Anthropic
	// the most restrictive token limit in effect.
	Tokens RateWindow
	// InputTokens and OutputTokens are Anthropic's split windows.
	InputTokens  RateWindow
	OutputTokens RateWindow
	// Reported is true when any window was.
	Reported bool
}

// Windows lists the reported windows with a short name each, in a fixed order.
func (l RateLimits) Windows() []NamedWindow {
	var out []NamedWindow
	for _, w := range []NamedWindow{
		{"requests", l.Requests}, {"tokens", l.Tokens},
		{"input tokens", l.InputTokens}, {"output tokens", l.OutputTokens},
	} {
		if w.Window.Reported {
			out = append(out, w)
		}
	}
	return out
}

// NamedWindow is a RateWindow with its name, for display.
type NamedWindow struct {
	Name   string
	Window RateWindow
}

// rate-limit header families, in precedence order. The gateway's own headers
// come first: behind LiteLLM, x-ratelimit-* are the KEY's limits when it has
// any, which bind before the provider's.
var rateFamilies = []struct {
	prefix string
	// name builds a header from a window ("requests") and a field ("limit").
	name func(prefix, window, field string) string
}{
	{"x-ratelimit-", openAIHeader},
	{"anthropic-ratelimit-", anthropicHeader},
	{"llm_provider-anthropic-ratelimit-", anthropicHeader},
	{"llm_provider-x-ratelimit-", openAIHeader},
}

// x-ratelimit-remaining-requests: field before window.
func openAIHeader(prefix, window, field string) string { return prefix + field + "-" + window }

// anthropic-ratelimit-requests-remaining: window before field.
func anthropicHeader(prefix, window, field string) string { return prefix + window + "-" + field }

// rateLimitsFrom reads every family it knows. Per window, the first family that
// reports it wins; families are not mixed within one window, so a limit and a
// remaining from two different sources never form a fraction.
func rateLimitsFrom(h http.Header, now time.Time) RateLimits {
	var l RateLimits
	if h == nil {
		return l
	}
	for _, w := range []struct {
		name   string
		dst    *RateWindow
		openAI bool // the OpenAI shape has only requests and tokens
	}{
		{"requests", &l.Requests, true},
		{"tokens", &l.Tokens, true},
		{"input-tokens", &l.InputTokens, false},
		{"output-tokens", &l.OutputTokens, false},
	} {
		for _, f := range rateFamilies {
			isOpenAI := strings.HasSuffix(f.prefix, "x-ratelimit-")
			if isOpenAI && !w.openAI {
				continue
			}
			if win := windowFrom(h, now, f.prefix, w.name, f.name); win.Reported {
				*w.dst = win
				l.Reported = true
				break
			}
		}
	}
	return l
}

func windowFrom(h http.Header, now time.Time, prefix, window string, name func(string, string, string) string) RateWindow {
	var w RateWindow
	if n, ok := parseCount(h.Get(name(prefix, window, "limit"))); ok && n > 0 {
		w.Limit, w.Reported = n, true
	}
	if n, ok := parseCount(h.Get(name(prefix, window, "remaining"))); ok {
		w.Remaining, w.HasRemaining, w.Reported = n, true, true
	}
	if t, ok := parseReset(h.Get(name(prefix, window, "reset")), now); ok {
		w.ResetAt, w.Reported = t, true
	}
	return w
}

// parseCount reads a non-negative count. A float ("59.0") is accepted, since a
// gateway re-serializing through a dynamic language may write one.
func parseCount(v string) (int64, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n, n >= 0
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
		return int64(f), true
	}
	return 0, false
}

// parseReset reads a reset in any of the shapes seen: a Go-style duration
// (OpenAI: "1s", "6m0s", "20ms"), plain seconds (an integer or float), or an
// RFC 3339 time (Anthropic). Relative shapes are taken from now.
func parseReset(v string, now time.Time) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, true
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 0 {
		return now.Add(d), true
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 {
		return now.Add(time.Duration(f * float64(time.Second))), true
	}
	return time.Time{}, false
}

// parseMoney reads a decimal amount. Negative, NaN and the proxy's "None" are
// not amounts.
func parseMoney(v string) (float64, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f != f || f < 0 {
		return 0, false
	}
	return f, true
}

// isLiteLLM reports whether a response came through a LiteLLM proxy: it stamps
// x-litellm-* on everything it serves.
func isLiteLLM(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-litellm-") {
			return true
		}
	}
	return false
}

// costFromHeader reads LiteLLM's response-cost header (USD).
func costFromHeader(h http.Header) Cost {
	if h == nil {
		return Cost{}
	}
	if f, ok := parseMoney(h.Get(HeaderLiteLLMResponseCost)); ok {
		return Cost{Amount: f, Currency: CurrencyUSD, Reported: true}
	}
	return Cost{}
}

// keyBudgetFromHeader reads LiteLLM's per-response key spend and budget. It is
// the same number /key/info would return, delivered for free on every call —
// but without the reset time, which only /key/info has.
func keyBudgetFromHeader(h http.Header) KeyBudget {
	if h == nil {
		return KeyBudget{}
	}
	spend, ok := parseMoney(h.Get(HeaderLiteLLMKeySpend))
	if !ok {
		return KeyBudget{}
	}
	b := KeyBudget{Spend: spend, Currency: CurrencyUSD, Source: BudgetSourceLiteLLMHeaders, Reported: true}
	if max, ok := parseMoney(h.Get(HeaderLiteLLMKeyMaxBudget)); ok {
		b.setLimit(max)
	}
	return b
}

// responseMeta is everything a response's headers said, read once when they
// arrive and stamped on every Usage the body produces.
type responseMeta struct {
	timing ServerTiming
	// served and requestID are attribution read from headers. served is only
	// the corrallm header here; the body's "model" is folded in by stamp.
	served, requestID string
	// servedDigest is X-Corrallm-Served-Digest; it rides Route only.
	servedDigest string
	cost         Cost
	limits       RateLimits
	budget       KeyBudget
	// bodyCurrency is the currency a usage.cost in the body is in, when the
	// response or the endpoint says which.
	bodyCurrency string
	// traceID is the X-Trace-Id the request carried; set by the caller, since
	// no response header holds it.
	traceID string
	// ids is every id header (Route.RequestIDs).
	ids map[string]string
	// lane is corrallm's X-Corrallm-Requested (Route.Lane).
	lane string
}

// requestIDHeaders are the headers that name one request, in precedence order.
// The proxy's own id comes first: when a corrallm sits in front of a vendor, its
// id is the key to the log the caller can actually reach, while the vendor's id
// (also forwarded) is only useful to the vendor's support.
var requestIDHeaders = []string{
	HeaderRequestID,     // corrallm
	"X-Request-Id",      // OpenAI and most OpenAI-compatible servers
	"Request-Id",        // Anthropic
	"X-Litellm-Call-Id", // LiteLLM
	// OpenRouter: UNVERIFIED that it sends this header; kept as a last fallback.
	// Usage.ResponseID (the body id) is the reliable OpenRouter key.
	"X-Generation-Id",
}

// requestIDFrom is the first non-empty of requestIDHeaders.
func requestIDFrom(h http.Header) string {
	for _, k := range requestIDHeaders {
		if v := strings.TrimSpace(h.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

// metaFromCall is metaFrom plus the trace id the chat request carried.
func (c *Client) metaFromCall(h http.Header, ctx context.Context, opts *ChatOpts) responseMeta {
	m := c.metaFrom(h)
	m.traceID = identFor(ctx, opts).traceID
	return m
}

func (c *Client) metaFrom(h http.Header) responseMeta {
	m := responseMeta{
		timing:       serverTimingFrom(h),
		served:       strings.TrimSpace(h.Get(HeaderServed)),
		servedDigest: strings.TrimSpace(h.Get(HeaderServedDigest)),
		requestID:    requestIDFrom(h),
		cost:         costFromHeader(h),
		limits:       rateLimitsFrom(h, time.Now()),
		budget:       keyBudgetFromHeader(h),
		ids:          requestIDsFrom(h),
		lane:         strings.TrimSpace(h.Get(HeaderRequested)),
	}
	switch {
	case isLiteLLM(h):
		m.bodyCurrency = CurrencyUSD // LiteLLM prices from its own USD cost map
	case strings.Contains(c.baseURL, "openrouter.ai"):
		m.bodyCurrency = CurrencyUSD // credits are dollars; see the FAQ cited above
	}
	return m
}

// stamp copies the response's header facts onto a Usage, and the body's
// usage.cost when it had one. A cost in the body wins over the header: on a
// stream only the body knows it, and where both exist they are one number.
//
// bodyModel is the reply's own top-level "model" (first one seen on a stream).
// ServedModel precedence: the proxy's header, else bodyModel. A proxy's header
// names the backend that answered after failover; the body's model may be the
// upstream's own name for it, or the name the caller asked for. On vLLM and
// llama.cpp the body echoes whatever the server was started with, so a body
// model is never wrong but is not proof of failover: it says what the server
// calls itself, not that anything was substituted.
func (m responseMeta) stamp(u *Usage, body *bodyCost, bodyModel string) {
	u.Server = m.timing
	u.ServedModel, u.RequestID = m.served, m.requestID
	u.TraceID = m.traceID
	if u.ServedModel == "" {
		u.ServedModel = strings.TrimSpace(bodyModel)
	}
	u.Cost = m.cost
	if body != nil && body.amount >= 0 {
		cur := m.bodyCurrency
		switch {
		case body.estimated:
			cur = CurrencyUSDEstimate
		case body.currency != "":
			cur = body.currency
		case body.hasSource:
			cur = CurrencyUSD
		}
		u.Cost = Cost{Amount: body.amount, Currency: cur, Reported: true}
	}
	u.Limits = m.limits
	u.KeyBudget = m.budget
}

// lateServedModel puts a stream's served name on its Usage. served is the
// stream's observation: the HeaderServed value, replaced by corrallm's late
// `: x-corrallm-served:` comment when one came (the lane is known only after
// the headers went out). stamp sees the headers alone, so without this a host
// reading only Usage.ServedModel got the header's name or the body's model,
// while Route.Served had the late one. Empty leaves stamp's answer standing.
// The usage chunk the caller already received is stamped when it arrives, so a
// comment after it reaches OnUsage's copy, not that chunk.
func lateServedModel(u *Usage, served string) {
	if served != "" {
		u.ServedModel = served
	}
}

// reported is whether the headers said anything worth a Usage of their own.
func (m responseMeta) reported() bool {
	return m.cost.Reported || m.limits.Reported || m.budget.Reported || m.timing.Reported ||
		m.served != "" || m.requestID != ""
}

// usageCost pulls usage.cost out of a raw event or response. A second, narrow
// decode rather than a field on Usage: the wire carries a bare number, and
// Usage.Cost is a struct that also needs a currency the body does not state.
func usageCost(data []byte) *bodyCost {
	var v struct {
		Usage struct {
			Cost      *float64         `json:"cost"`
			Estimated bool             `json:"cost_estimated"`
			Currency  string           `json:"cost_currency"`
			Source    *json.RawMessage `json:"cost_source"`
		} `json:"usage"`
	}
	if json.Unmarshal(data, &v) != nil || v.Usage.Cost == nil {
		return nil
	}
	cur := strings.TrimSpace(v.Usage.Currency)
	if strings.EqualFold(cur, "usd") {
		cur = CurrencyUSD
	}
	return &bodyCost{amount: *v.Usage.Cost, estimated: v.Usage.Estimated, currency: cur, hasSource: v.Usage.Source != nil}
}

// bodyCost is a usage.cost, and whether the sender says it worked it out.
type bodyCost struct {
	amount    float64
	estimated bool
	// currency is usage.cost_currency, normalized; "" when absent.
	currency string
	// hasSource is whether usage.cost_source was present (corrallm only).
	hasSource bool
}

// stampFor is meta.stamp, with the batch completion accounted at the batch
// rate. It stamps the response's header and body facts as before, and when the
// call was batch it marks the Usage as batch and scales whatever cost was
// reported by the dialect's batch rate. The shim owns the absolute standard
// cost (usage.cost in the body, priced from its own model list); this owns only
// the ratio, so a batch cost is what the call actually cost — 50% of the
// standard rate on Claude — not the real-time price of the same tokens.
//
// The real-time path (batch=false) is byte-identical to meta.stamp: the
// reported cost is untouched and Batch stays the zero value, so a real-time
// Usage and a batch Usage for the same parts differ by exactly this field and
// the scaled cost.
func (c *Client) stampFor(meta responseMeta, u *Usage, body *bodyCost, model string, batch bool) {
	meta.stamp(u, body, model)
	u.Batch = batch
	if batch && u.Cost.Reported {
		u.Cost.Amount *= BatchRate(c.dialect())
	}
}
