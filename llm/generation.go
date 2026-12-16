package llm

// Generation stats: OpenRouter's own record of one request, asked for directly
// with the host's key. It is the strongest evidence of the route there is: the
// reply body's `provider` is OpenRouter's word as relayed by whatever sits in
// the path, while GET /api/v1/generation?id= comes from OpenRouter itself and
// lists one provider_responses entry per fallback attempt (endpoint_id,
// model_permaslug, status). Checking those endpoint ids against
// GET /api/v1/endpoints/zdr at the time is how a host shows a ZDR request went
// to ZDR endpoints; no response says so.
//
// Never called by the client: a host calls it soon after a request (its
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

// ErrNotOpenRouter is returned by Generation on a client whose dialect is not
// OpenRouter (detected by address or named with SetReasoningDialect).
var ErrNotOpenRouter = errors.New("llm: generation stats are OpenRouter's API, and this client's dialect is not openrouter")

// GenerationStats is OpenRouter's record of one generation: the typed fields an
// audit reads, and Raw, the whole response body verbatim (every field the API
// has, including the token and cost counts not typed here).
type GenerationStats struct {
	ID string `json:"id"`
	// Model is the model OpenRouter recorded for the generation, and each
	// ProviderResponses[].ModelPermaslug is the exact versioned slug an
	// attempt ran on: the version behind an alias such as a `~…-latest` tag.
	// The reply body's `model` (Route.Model) also names the concrete version
	// per OpenRouter's latest-resolution docs, but as relayed through
	// whatever sits in the path; these are OpenRouter's own record.
	Model        string `json:"model"`
	ProviderName string `json:"provider_name"`
	// UpstreamID is the upstream provider's own id for the request.
	UpstreamID string `json:"upstream_id"`
	Router     string `json:"router"`
	DataRegion string `json:"data_region"`
	RequestID  string `json:"request_id"`
	// CreatedAt is verbatim (an ISO 8601 time in the documented example).
	CreatedAt         string             `json:"created_at"`
	Streamed          bool               `json:"streamed"`
	ProviderResponses []ProviderResponse `json:"provider_responses"`
	Raw               json.RawMessage    `json:"-"`
}

// ProviderResponse is one attempt OpenRouter made for the generation, a
// fallback included.
type ProviderResponse struct {
	EndpointID string `json:"endpoint_id"`
	// ModelPermaslug is the exact, versioned model this attempt ran on.
	ModelPermaslug string `json:"model_permaslug"`
	ProviderName   string `json:"provider_name"`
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

// generationURL is <base>/v1/generation, the sibling of chatURL:
// https://openrouter.ai/api/v1 → https://openrouter.ai/api/v1/generation.
func (c *Client) generationURL(id string) string {
	u := c.baseURL
	if !strings.HasSuffix(u, "/v1") {
		u += "/v1"
	}
	return u + "/generation?id=" + url.QueryEscape(id)
}

// Generation fetches OpenRouter's stats for one generation (Route.GenerationID,
// the reply body's "gen-…" id). OpenRouter only, by host or by
// SetReasoningDialect(DialectOpenRouter) (openRouterVerified; ErrNotOpenRouter
// otherwise): the GET carries the client's key. One GET with the client's key and headers, under the stall
// watchdog, no retry loop; the body is capped at 4 MiB. A non-2xx is an error
// carrying the status and the body's first line.
func (c *Client) Generation(ctx context.Context, id string) (GenerationStats, error) {
	if !c.openRouterVerified() || c.usesMessagesAPI() {
		return GenerationStats{}, ErrNotOpenRouter
	}
	if strings.TrimSpace(id) == "" {
		return GenerationStats{}, errors.New("llm: generation: empty id")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.generationURL(id), nil)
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
		return GenerationStats{}, fmt.Errorf("llm: generation %s: status %d: %s", id, resp.StatusCode,
			firstLineOfBody(strings.TrimSpace(string(body))))
	}
	var v struct {
		Data *GenerationStats `json:"data"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return GenerationStats{}, fmt.Errorf("llm: generation: decode: %w", err)
	}
	if v.Data == nil {
		return GenerationStats{Raw: body}, fmt.Errorf("llm: generation: response has no data object")
	}
	v.Data.Raw = body
	return *v.Data, nil
}
