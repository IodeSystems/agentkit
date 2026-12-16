package llm

// Data policy: asking for zero data retention (ZDR) or no training, per request.
//
// Only OpenRouter takes a per-request flag (`provider.zdr`,
// `provider.data_collection`), and it is ORed with the account's settings, so a
// request can tighten routing but never loosen it. Everywhere else ZDR is an
// account or org arrangement with no field on the request: OpenAI's ZDR or
// Modified Abuse Monitoring by approval, Anthropic's org-level ZDR, Azure,
// Bedrock, and so on (plan/zdr-and-routes.md). A request that asks for a policy
// the endpoint cannot be told about would be a lie in the host's own audit log,
// so it is REFUSED before a byte is sent (ErrDataPolicyUnsupported) unless the
// host vouches for its account with Client.AccountZDR.
//
// The gate trusts OpenRouter by the base URL's HOST (openrouter.ai or
// *.openrouter.ai: openRouterVerified), not by the reasoning dialect's
// substring match, so a proxy in front of OpenRouter (a LiteLLM, a corrallm),
// even one whose path or hostname merely contains "openrouter", is refused:
// the flags would reach a server that may drop them. A host that knows its
// proxy forwards `provider` names the dialect
// (SetReasoningDialect(DialectOpenRouter)). Fail closed.
//
// No response from any provider says ZDR was honoured. The evidence is what was
// asked (Route.DataPolicy) plus OpenRouter's generation stats (Client.Generation:
// provider_name, provider_responses[].endpoint_id) checked against
// GET /api/v1/endpoints/zdr at the time.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// DataPolicy is what a request asks of the provider about the data it sends.
type DataPolicy string

const (
	// DataPolicyUnset asks nothing: the request bytes are exactly as before.
	DataPolicyUnset DataPolicy = ""
	// DataPolicyNoTrain asks that no endpoint that stores data and may train
	// on it serve the request (OpenRouter `provider.data_collection: "deny"`).
	DataPolicyNoTrain DataPolicy = "no_train"
	// DataPolicyZDR asks for zero data retention (OpenRouter `provider.zdr:
	// true` AND `data_collection: "deny"`). It also refuses the features known
	// to retain data that this client calls: ChatOpts.Batch (batch endpoints
	// store the request and its results) and a file part by FileID (a
	// reference into the provider's file store; Anthropic's Files API is not
	// ZDR-eligible).
	DataPolicyZDR DataPolicy = "zdr"
)

// ErrDataPolicyUnsupported is returned, before anything is sent, for a request
// whose data policy this endpoint cannot be asked for: every dialect but
// OpenRouter without Client.AccountZDR, a feature known to retain data under
// ZDR, a non-chat request (embeddings, transcription, tokenize, the context
// probe) under Client.DataPolicy without AccountZDR, or an unknown policy value.
var ErrDataPolicyUnsupported = errors.New("llm: data policy unsupported")

// rank orders policies by strictness. An unknown value ranks above ZDR so the
// stricter-of rule keeps it and the check refuses it.
func (p DataPolicy) rank() int {
	switch p {
	case DataPolicyUnset:
		return 0
	case DataPolicyNoTrain:
		return 1
	case DataPolicyZDR:
		return 2
	}
	return 3
}

func (p DataPolicy) known() bool { return p.rank() < 3 }

// stricter is the stricter of two policies: a request can tighten the client's
// default, never loosen it.
func stricter(a, b DataPolicy) DataPolicy {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// policyFor is the policy a chat request carries: Client.DataPolicy, tightened
// by opts.DataPolicy.
func (c *Client) policyFor(opts *ChatOpts) DataPolicy {
	p := c.DataPolicy
	if opts != nil {
		p = stricter(p, opts.DataPolicy)
	}
	return p
}

func unsupported(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrDataPolicyUnsupported}, a...)...)
}

// checkChatPolicy is the refusal before send for a chat request. nil = send.
func (c *Client) checkChatPolicy(messages []Message, opts *ChatOpts) error {
	p := c.policyFor(opts)
	if p == DataPolicyUnset {
		return nil
	}
	if !p.known() {
		return unsupported("unknown data policy %q", p)
	}
	if p == DataPolicyZDR {
		if opts != nil && opts.Batch {
			return unsupported("zdr refuses ChatOpts.Batch: a batch endpoint stores the request and its results")
		}
		if hasFileID(messages) {
			return unsupported("zdr refuses a file part by file_id: it names a file kept in the provider's file store; send the bytes as file_data")
		}
	}
	if c.AccountZDR {
		return nil
	}
	if c.usesMessagesAPI() {
		return unsupported("%s: the Claude Messages API has no per-request data policy (ZDR is an org arrangement); set Client.AccountZDR if this account has it", p)
	}
	if c.openRouterVerified() {
		return nil
	}
	return unsupported("%s: dialect %q has no per-request data policy, only OpenRouter does (an address whose host is openrouter.ai); set Client.AccountZDR if this account has it, or SetReasoningDialect(DialectOpenRouter) if this endpoint is OpenRouter behind a proxy that forwards `provider`", p, c.dialect())
}

// checkAuxPolicy is the refusal for a request that is not a chat completion but
// carries the caller's data (embeddings, transcription, tokenize, the context
// probe). Those requests have no ChatOpts, so only Client.DataPolicy applies,
// and no endpoint, OpenRouter included, is known to take a policy flag on them:
// they go only with AccountZDR. GETs that carry no prompt data (model lists,
// props, key budget, Generation) are not gated.
func (c *Client) checkAuxPolicy(what string) error {
	p := c.DataPolicy
	if p == DataPolicyUnset || c.AccountZDR && p.known() {
		return nil
	}
	if !p.known() {
		return unsupported("unknown data policy %q", p)
	}
	return unsupported("%s: %s takes no data policy flag on any endpoint; set Client.AccountZDR if this account has it", p, what)
}

func hasFileID(messages []Message) bool {
	for _, m := range messages {
		for _, part := range m.Parts {
			if part.File != nil && part.File.FileID != "" {
				return true
			}
		}
	}
	return false
}

// applyDataPolicy writes the policy onto an outgoing chat body. Unset writes
// nothing. OpenRouter: `provider` gets zdr and data_collection merged into the
// caller's routing, tightening only: a host's data_collection "deny" or zdr
// true is kept under any policy, and a host's "allow" or false is overridden by
// a policy that asks for more. opts.Provider is never mutated. OpenAI
// (reachable only with AccountZDR): store false. Other dialects carry no field.
func (c *Client) applyDataPolicy(body map[string]any, opts *ChatOpts) {
	p := c.policyFor(opts)
	if p == DataPolicyUnset || !p.known() || c.usesMessagesAPI() {
		return
	}
	switch c.dialect() {
	case DialectOpenRouter:
		var r ProviderRouting
		if opts != nil && opts.Provider != nil {
			r = *opts.Provider
		}
		r.DataCollection = "deny"
		if p == DataPolicyZDR {
			t := true
			r.ZDR = &t
		}
		body["provider"] = &r
	case DialectOpenAI:
		body["store"] = false
	}
}

// DataPolicyError is a provider refusing a request because no endpoint matches
// its data policy: OpenRouter's 404 "No endpoints found matching your data
// policy". The policy may be the request's or the account's own settings. It
// is never retried, never relaxed (a resend without the flag would be the
// loosening the policy exists to prevent), and never learned into the
// capability record: it says nothing about what the endpoint can do.
type DataPolicyError struct {
	Status int
	Body   string
	// Asked is the policy the request carried (Unset when the refusal came
	// from the account's settings alone).
	Asked DataPolicy
	// Route is what the refusal's response said about the route.
	Route *Route
}

func (e *DataPolicyError) Error() string {
	return fmt.Sprintf("llm: no endpoint matches the data policy (asked %q): status %d: %s",
		string(e.Asked), e.Status, firstLineOfBody(e.Body))
}

// isDataPolicyRefusal matches OpenRouter's refusal narrowly: a 4xx whose body
// says no endpoints match the data policy. Measured wording (reported, the
// response is undocumented): 404 "No endpoints found matching your data
// policy". Anything else stays an ordinary refusal.
func isDataPolicyRefusal(status int, body string) bool {
	if status < 400 || status >= 500 || status == http.StatusTooManyRequests {
		return false
	}
	b := strings.ToLower(body)
	return strings.Contains(b, "no endpoints") && strings.Contains(b, "data policy")
}
