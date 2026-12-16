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
// A gateway that is not OpenRouter but reads and ENFORCES the same fields is
// named with Client.Gateway: GatewayCorrallm (corrallm filters a lane to its
// ZDR-eligible members and answers 403 reason "zdr_unavailable" when none is),
// or GatewayProviderFields for any other gateway that does the same. The
// fields are then sent on the dialect in force (llamacpp, openai, openrouter)
// and the request is not refused. Header evidence of corrallm is NOT enough:
// the first request has heard none, and a gate that opens after some earlier
// reply would make the same request pass or fail by history.
//
// Two promises, kept apart: AccountZDR is the host saying an ACCOUNT-level
// agreement exists, so nothing is sent on the request (beyond openai's
// store:false); Gateway is the host saying the gateway enforces the
// PER-REQUEST fields, so they are sent and a refusal is possible. Both may be
// set; the fields are then sent too.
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

// The gateways Client.Gateway names.
const (
	// GatewayCorrallm is corrallm: it enforces OpenRouter's per-request
	// data-policy fields and serves GET /api/v1/generation on its root.
	GatewayCorrallm = "corrallm"
	// GatewayProviderFields is any other gateway that reads and enforces
	// OpenRouter's `provider.zdr` / `provider.data_collection` on chat
	// requests. Nothing else is assumed of it.
	GatewayProviderFields = "provider-fields"
)

// gatewayEnforcesPolicy: the host named a gateway that enforces the
// per-request data-policy fields.
func (c *Client) gatewayEnforcesPolicy() bool {
	return c.Gateway == GatewayCorrallm || c.Gateway == GatewayProviderFields
}

// policyFieldsHonoured: a chat request's `provider` data-policy fields reach
// something that enforces them: OpenRouter (openRouterVerified) or a named
// gateway.
func (c *Client) policyFieldsHonoured() bool {
	return c.openRouterVerified() || c.gatewayEnforcesPolicy()
}

// ErrDataPolicyUnsupported is returned, before anything is sent, for a request
// whose data policy this endpoint cannot be asked for: every dialect but
// OpenRouter without Client.AccountZDR or Client.Gateway, a feature known to
// retain data under ZDR, a non-chat request (embeddings, transcription,
// tokenize; the context probe unless the fields are honoured) under
// Client.DataPolicy without AccountZDR, or an unknown policy value.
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
	if c.policyFieldsHonoured() {
		return nil
	}
	return unsupported("%s: dialect %q has no per-request data policy, only OpenRouter does (an address whose host is openrouter.ai); set Client.Gateway if this endpoint is a gateway that enforces OpenRouter's provider.zdr/data_collection (corrallm), SetReasoningDialect(DialectOpenRouter) if it is OpenRouter behind a proxy that forwards `provider`, or Client.AccountZDR if this account has an account-level agreement", p, c.dialect())
}

// checkAuxPolicy is the refusal for a request that is not a chat completion but
// carries the caller's data (embeddings, transcription, tokenize, the context
// probe). Those requests have no ChatOpts, so only Client.DataPolicy applies,
// and no endpoint, OpenRouter included, is known to take a policy flag on them:
// they go only with AccountZDR. GETs that carry no prompt data (model lists,
// props, key budget, Generation) are not gated.
//
// Not even for a named Gateway: tokenize and count_tokens are passthrough
// shapes (/tokenize, corrallm's /upstream/<model>/tokenize, /v1/tokenize,
// /v1/messages/count_tokens) with no `provider` object, and corrallm's
// /upstream path goes to the named model's backend without the lane's ZDR
// filter. The context probe is the exception (checkProbePolicy): it is a chat
// request and carries the fields.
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

// checkProbePolicy is the refusal for the context probe (DiscoverContext). The
// probe is an ordinary chat completion, so it can carry the policy fields: it
// is checked as a chat request under Client.DataPolicy (no ChatOpts), and
// applyDataPolicy writes the fields onto its body. Where the fields are not
// honoured it is refused exactly as a chat request would be.
func (c *Client) checkProbePolicy() error { return c.checkChatPolicy(nil, nil) }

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
// nothing. OpenRouter's dialect, or a named Gateway on any dialect: `provider`
// gets zdr and data_collection merged into the caller's routing, tightening
// only: a host's data_collection "deny" or zdr true is kept under any policy,
// and a host's "allow" or false is overridden by a policy that asks for more.
// opts.Provider is never mutated. OpenAI: store false as well (reachable with
// AccountZDR or a Gateway). Other dialects with AccountZDR alone carry no
// field.
func (c *Client) applyDataPolicy(body map[string]any, opts *ChatOpts) {
	p := c.policyFor(opts)
	if p == DataPolicyUnset || !p.known() || c.usesMessagesAPI() {
		return
	}
	d := c.dialect()
	if d == DialectOpenAI {
		body["store"] = false
	}
	if d == DialectOpenRouter || c.gatewayEnforcesPolicy() {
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
	}
}

// DataPolicyError is a provider refusing a request because no endpoint matches
// its data policy: OpenRouter's 404 "No endpoints found matching your data
// policy", or a gateway's refusal with reason "zdr_unavailable" (corrallm's
// 403, in its {"error":{"reason":…}} or huma {"title","status","detail"} body,
// or the same reason in a stream's error event). The policy may be the
// request's or the account's own settings. It
// is never retried, never relaxed (a resend without the flag would be the
// loosening the policy exists to prevent), and never learned into the
// capability record: it says nothing about what the endpoint can do.
type DataPolicyError struct {
	Status int
	Body   string
	// Asked is the policy the request carried (Unset when the refusal came
	// from the account's settings alone).
	Asked DataPolicy
	// Reason is the gateway's machine reason ("zdr_unavailable"); "" for
	// OpenRouter's refusal, which has none.
	Reason string
	// Route is what the refusal's response said about the route.
	Route *Route
}

// ReasonZDRUnavailable is corrallm's reason for a request whose data policy no
// member of the lane can meet.
const ReasonZDRUnavailable = "zdr_unavailable"

func (e *DataPolicyError) Error() string {
	return fmt.Sprintf("llm: no endpoint matches the data policy (asked %q): status %d: %s",
		string(e.Asked), e.Status, firstLineOfBody(e.Body))
}

// dataPolicyRefusal matches a data-policy refusal narrowly: a 4xx (not 429)
// whose body says no endpoints match the data policy (OpenRouter; measured
// wording, reported, the response is undocumented: 404 "No endpoints found
// matching your data policy"), or names the reason zdr_unavailable in any of
// corrallm's shapes (error.reason, a huma body's detail or title, or a
// top-level reason). reason is the gateway's, "" for OpenRouter's. Anything
// else stays an ordinary refusal.
func dataPolicyRefusal(status int, body string) (reason string, ok bool) {
	if status < 400 || status >= 500 || status == http.StatusTooManyRequests {
		return "", false
	}
	b := strings.ToLower(body)
	if strings.Contains(b, ReasonZDRUnavailable) {
		return ReasonZDRUnavailable, true
	}
	return "", strings.Contains(b, "no endpoints") && strings.Contains(b, "data policy")
}

// isDataPolicy: a stream error event that is a data-policy
// refusal: corrallm's reason zdr_unavailable (as error.reason, or in the
// code or message). Never retried: a resend asks for the same policy.
func (e *StreamError) isDataPolicy() bool {
	return strings.EqualFold(e.Reason, ReasonZDRUnavailable) ||
		strings.Contains(strings.ToLower(e.Code+" "+e.Message), ReasonZDRUnavailable)
}
