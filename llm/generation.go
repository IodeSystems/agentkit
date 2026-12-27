package llm

// Generation stats: the gateway's own record of one request, asked for
// directly with the host's key. Two gateways have one, in one shape:
//
//   - OpenRouter: GET /api/v1/generation?id=<gen-…>. It is the strongest
//     evidence of the route there is: the reply body's `provider` is
//     OpenRouter's word as relayed by whatever sits in the path, while this
//     comes from OpenRouter itself and lists one provider_responses entry per
//     fallback attempt (endpoint_id, model_permaslug, status). Checking those
//     endpoint ids against GET /api/v1/endpoints/zdr at the time is how a host
//     shows a ZDR request went to ZDR endpoints; no response says so.
//   - corrallm (v0.4.0-13+, `reply_identity` in GET /v1/capabilities): the same
//     path and envelope on ITS root, keyed by the reply body's id or the
//     X-Corrallm-Request-Id ticket, with request_id/upstream_id/router (the
//     lane) and provider_responses oldest first, endpoint_id being the
//     X-Corrallm-Served-Digest of the member that answered. Its errors are
//     huma's {"title","status","detail"}.
//
// Which one a client asks is decided by evidence, never by the address's
// spelling (generationAPI): an openrouter.ai host is OpenRouter; a client
// that heard a corrallm header (or whose host set Client.Gateway =
// GatewayCorrallm) is
// corrallm; a dialect the host named openrouter is OpenRouter. Anything else
// is refused (ErrNoGenerationAPI) before a byte is sent: a GET with the key to
// a path the endpoint does not have teaches nothing.
//
// Never called by the client: a host calls it soon after a request (OpenRouter's
// retention, and the delay before it is available, are undocumented; a 404
// right after the call may mean "not yet") and stores the result, with the
// Route, in its own audit log.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxGenerationBody caps the stats response read. A generation record is a few
// KB; an endpoint answering with more is not the API described here, and the
// call fails rather than handing back a truncated record.
const maxGenerationBody = 4 << 20

// ErrNoGenerationAPI is returned by Generation on a client whose endpoint is
// neither OpenRouter (by host, or named with SetReasoningDialect) nor corrallm
// (a corrallm header heard, or Client.Gateway GatewayCorrallm). Nothing was sent.
var ErrNoGenerationAPI = errors.New("llm: generation stats are OpenRouter's or corrallm's API, and this endpoint is shown to be neither")

// The generation APIs Generation speaks (GenerationStats.API).
const (
	GenerationOpenRouter = "openrouter"
	GenerationCorrallm   = "corrallm"
)

// GenerationStats is the gateway's record of one generation: the typed fields
// an audit reads, and Raw, the whole response body verbatim (every field the
// API has, typed here or not). Fields an API does not send, or sends as null,
// are "" or 0: read Raw where absent and zero must differ.
type GenerationStats struct {
	// API is which gateway answered: GenerationOpenRouter or
	// GenerationCorrallm. Not a response field.
	API string `json:"-"`
	ID  string `json:"id"`
	// Model is the model the gateway recorded for the generation, and each
	// ProviderResponses[].ModelPermaslug is the exact versioned slug an
	// attempt ran on: the version behind an alias such as a `~…-latest` tag.
	// The reply body's `model` (Route.Model) also names the concrete version
	// per OpenRouter's latest-resolution docs, but as relayed through
	// whatever sits in the path; these are the gateway's own record.
	Model string `json:"model"`
	// ProviderName is who answered: OpenRouter's upstream, or corrallm's
	// member (Route.Served). "" when nothing answered (corrallm sends null).
	ProviderName string `json:"provider_name"`
	// UpstreamID is the upstream provider's own id for the request.
	UpstreamID string `json:"upstream_id"`
	// Router is OpenRouter's router (e.g. "openrouter/auto"), or corrallm's
	// lane when it differs from the member.
	Router     string `json:"router"`
	DataRegion string `json:"data_region"`
	// RequestID is the gateway's request id: corrallm's ticket, the
	// X-Corrallm-Request-Id the reply carried.
	RequestID string `json:"request_id"`
	// APIType is the kind of request recorded (corrallm's api_type).
	APIType string `json:"api_type"`
	// CreatedAt is verbatim (an ISO 8601 time in both APIs).
	CreatedAt          string             `json:"created_at"`
	Streamed           bool               `json:"streamed"`
	FinishReason       string             `json:"finish_reason"`
	NativeFinishReason string             `json:"native_finish_reason"`
	ProviderResponses  []ProviderResponse `json:"provider_responses"`

	// Token counts. TokensPrompt/TokensCompletion are the gateway's own
	// normalized count (OpenRouter's, by one tokenizer for every model);
	// the Native ones are what the upstream reported for its own tokenizer,
	// the numbers it bills by. NativeTokensReasoning and NativeTokensCached
	// are parts of the completion and prompt counts, not additions to them.
	TokensPrompt           int64 `json:"tokens_prompt"`
	TokensCompletion       int64 `json:"tokens_completion"`
	NativeTokensPrompt     int64 `json:"native_tokens_prompt"`
	NativeTokensCompletion int64 `json:"native_tokens_completion"`
	NativeTokensReasoning  int64 `json:"native_tokens_reasoning"`
	NativeTokensCached     int64 `json:"native_tokens_cached"`
	// Latency and GenerationTime are milliseconds, verbatim from the gateway
	// (corrallm sends latency; OpenRouter sends both). Floats so a fractional
	// value decodes instead of failing the lookup.
	Latency        float64 `json:"latency"`
	GenerationTime float64 `json:"generation_time"`
	// TotalCost and Usage are the gateway's two cost fields, verbatim, in its
	// billing unit (OpenRouter: credits, which are dollars). Both are kept
	// because the API sends both and this package does not decide which one a
	// host bills by.
	TotalCost float64 `json:"total_cost"`
	Usage     float64 `json:"usage"`

	Raw json.RawMessage `json:"-"`
}

// ProviderResponse is one attempt the gateway made for the generation, a
// fallback included (corrallm: oldest first).
type ProviderResponse struct {
	// EndpointID is OpenRouter's endpoint id, or corrallm's served digest
	// (Route.ServedDigest) of the member; "" when nothing answered.
	EndpointID string `json:"endpoint_id"`
	// ID is the attempt's id, when the API gives one (corrallm does).
	ID string `json:"id"`
	// ModelPermaslug is the exact, versioned model this attempt ran on.
	ModelPermaslug string `json:"model_permaslug"`
	ProviderName   string `json:"provider_name"`
	// Latency is the attempt's milliseconds as the API gave it (corrallm
	// sends it per attempt); 0 when absent.
	Latency float64 `json:"latency"`
	// Status is the attempt's status as the API gave it: a number's text
	// ("200") or a string verbatim.
	Status string `json:"-"`
}

func (p *ProviderResponse) UnmarshalJSON(b []byte) error {
	type plain ProviderResponse
	var v struct {
		plain
		Status json.RawMessage `json:"status"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*p = ProviderResponse(v.plain)
	var s string
	switch {
	case len(v.Status) == 0 || string(v.Status) == "null":
	case json.Unmarshal(v.Status, &s) == nil:
		p.Status = s
	default:
		p.Status = strings.TrimSpace(string(v.Status))
	}
	return nil
}

// generationAPI is the generation API this client may ask, "" for none (see
// the file comment). An openrouter.ai host is OpenRouter whatever a header
// says: corrallm is never served from it. corrallm's lookup is keyed by its
// ticket as well as the body id, so the Messages API path through corrallm is
// asked too; OpenRouter's is a chat-completions record only.
func (c *Client) generationAPI() string {
	switch {
	case c.reasoningDialect == DialectAuto && isOpenRouterHost(c.baseURL):
		if c.usesMessagesAPI() {
			return ""
		}
		return GenerationOpenRouter
	case c.Gateway == GatewayCorrallm || c.corrallmSeen.Load():
		return GenerationCorrallm
	case c.openRouterVerified() && !c.usesMessagesAPI():
		return GenerationOpenRouter
	}
	return ""
}

// noteCorrallm records that a response came from corrallm: it carried the
// ticket or the served header, which corrallm stamps on every inference reply
// and no other server sends. Called by Client.do for every response.
func (c *Client) noteCorrallm(h http.Header) {
	if c.corrallmSeen.Load() || h == nil {
		return
	}
	if h.Get(HeaderRequestID) != "" || h.Get(HeaderServed) != "" {
		c.corrallmSeen.Store(true)
	}
}

// generationURL is the lookup for api.
//
// OpenRouter: <base>/v1/generation, the sibling of chatURL
// (https://openrouter.ai/api/v1 → https://openrouter.ai/api/v1/generation).
//
// corrallm: <root>/api/v1/generation, where root is the base less its "/v1"
// (chatURL adds one when it is missing, so the root is the same server
// chat goes to): http://h:8080/v1 → http://h:8080/api/v1/generation, and a
// corrallm mounted under a prefix keeps it (http://h/llm/v1 →
// http://h/llm/api/v1/generation).
func (c *Client) generationURL(api, id string) string {
	u := strings.TrimSuffix(c.baseURL, "/")
	switch api {
	case GenerationCorrallm:
		u = strings.TrimSuffix(u, "/v1") + "/api/v1"
	default:
		if !strings.HasSuffix(u, "/v1") {
			u += "/v1"
		}
	}
	return u + "/generation?id=" + url.QueryEscape(id)
}

// GenerationError is a non-2xx answer to Generation. Message is the API's
// own: huma's title and detail (corrallm), error.message (OpenRouter), else
// the body's first line. A 404 is "no such id, or another key's" on corrallm;
// on OpenRouter it may also mean "not yet".
type GenerationError struct {
	API     string
	ID      string
	Status  int
	Message string
}

func (e *GenerationError) Error() string {
	return fmt.Sprintf("llm: generation %s (%s): status %d: %s", e.ID, e.API, e.Status, e.Message)
}

// generationErrorMessage reads an error body in either API's shape.
func generationErrorMessage(body []byte) string {
	var v struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) == nil {
		switch t, d := strings.TrimSpace(v.Title), strings.TrimSpace(v.Detail); {
		case t != "" && d != "":
			return t + ": " + d
		case d != "":
			return d
		case t != "":
			return t
		case v.Error != nil && strings.TrimSpace(v.Error.Message) != "":
			return strings.TrimSpace(v.Error.Message)
		}
	}
	return firstLineOfBody(strings.TrimSpace(string(body)))
}

// Generation fetches the gateway's stats for one generation: Route.GenerationID
// (the reply body's id: OpenRouter "gen-…", or on corrallm the upstream's id,
// corrallm's ticket when the upstream sent none), or on corrallm the
// X-Corrallm-Request-Id ticket (Route.RequestIDs). Refused with
// ErrNoGenerationAPI on an endpoint shown to be neither (generationAPI). One GET
// with the client's key and headers, under the stall watchdog, no retry loop;
// the body is capped at 4 MiB. A non-2xx is a *GenerationError.
func (c *Client) Generation(ctx context.Context, id string) (GenerationStats, error) {
	api := c.generationAPI()
	if api == "" {
		return GenerationStats{}, ErrNoGenerationAPI
	}
	if strings.TrimSpace(id) == "" {
		return GenerationStats{}, errors.New("llm: generation: empty id")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.generationURL(api, id), nil)
	if err != nil {
		return GenerationStats{}, fmt.Errorf("llm: generation request: %w", err)
	}
	c.setProbeHeaders(req)
	resp, err := c.do(req)
	if err != nil {
		return GenerationStats{}, fmt.Errorf("llm: generation: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGenerationBody+1))
	if err != nil {
		return GenerationStats{}, fmt.Errorf("llm: generation: read: %w", err)
	}
	if len(body) > maxGenerationBody {
		return GenerationStats{}, fmt.Errorf("llm: generation: response over %d bytes", maxGenerationBody)
	}
	if resp.StatusCode/100 != 2 {
		return GenerationStats{}, &GenerationError{API: api, ID: id, Status: resp.StatusCode,
			Message: generationErrorMessage(body)}
	}
	var v struct {
		Data *GenerationStats `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return GenerationStats{}, fmt.Errorf("llm: generation: decode: %w", err)
	}
	if v.Data == nil {
		return GenerationStats{API: api, Raw: body}, fmt.Errorf("llm: generation: response has no data object")
	}
	v.Data.API = api
	v.Data.Raw = body
	return *v.Data, nil
}
