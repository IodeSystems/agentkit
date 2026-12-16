package llm

// Route recording: which provider served a request, by every name the response
// gave it, so a host can audit its traffic after the fact (Carl: "know what
// provider was used so we can back research compromised routers").
//
// Everything here is the response's WORD, not proof: the body `provider`,
// `model` and `id` are OpenRouter's (or a proxy's) and any proxy in the path can
// rewrite them. The strongest record is OpenRouter's generation stats asked for
// directly with the host's own key (Client.Generation, keyed by
// Route.GenerationID). Route is delivered:
//
//   - on Usage.Route, through OnUsage, on the paths that call OnUsage today
//     (a completed response; a stream that ended with an error but carried
//     usage or header facts);
//   - through OnRoute, once per chat response received, success or failure:
//     a 4xx refusal, every 429/5xx/402 attempt the retry loop consumed, a
//     stream that failed (and was resent or not), a body that did not decode.
//     OnUsage is NOT extended to failures: hosts total spend and count calls
//     with it, and a refused request is neither.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Route is what one response said about the route that served it.
type Route struct {
	// Provider is the upstream the body names: OpenRouter's top-level
	// `provider` (reply body or stream chunk), else an error's
	// metadata.provider_name. Empty from a direct endpoint. Verbatim: from a
	// direct corrallm (v0.4.0-13+) it is the member, equal to Served, since
	// corrallm stamps it on every reply an upstream did not name itself in.
	Provider string `json:"provider,omitempty"`
	// Served is corrallm's X-Corrallm-Served (on a stream, its late SSE
	// comment wins), the lane that answered.
	Served string `json:"served,omitempty"`
	// ServedDigest is corrallm's X-Corrallm-Served-Digest (on a stream, its
	// late SSE comment wins), "sha256:<16 hex>", read exactly as Served is.
	// It is an opaque identifier of what served, NOT a content hash: for a
	// local backend corrallm hashes the spawned command plus the path, size
	// and mtime of the files on it; for a remote one, the upstream URL plus
	// the model name. Equal digests mean the same thing served; a changed
	// file or flag changes it. The audit lookup is corrallm's (admin-only)
	// GET /api/v1/activity/by-request?id=<X-Corrallm-Request-Id>, whose
	// answering row carries servedDigest.
	ServedDigest string `json:"served_digest,omitempty"`
	// RequestedModel is the model this client SENT (after alias resolution
	// on the Messages API). Model is what the body says answered; Served is
	// the proxy's lane member. All three are kept apart because they differ:
	//
	//   - OpenRouter: a `~…-latest` alias request is answered with the
	//     CONCRETE slug in the body `model` (docs: guides/routing/routers/
	//     latest-resolution, "the specific version that answered"). Its word,
	//     relayed; GenerationStats.Model and provider_responses[].
	//     model_permaslug are OpenRouter's own record of the exact version.
	//   - corrallm: Served (X-Corrallm-Served) is the configured member's
	//     MODEL NAME (e.g. "local-qwen4-35b-a3b" for lane "coding"), never a
	//     member that was failed over, and never a build or weights hash; Lane
	//     is X-Corrallm-Requested, the ask it echoes; the body `model` is the
	//     upstream's own (e.g. "qwen4-35b-a3b"), never rewritten. No response
	//     says which build or weights served beyond ServedDigest (an opaque
	//     identifier, not a weights hash): corrallm's activity record for one
	//     ticket (RequestIDs "X-Corrallm-Request-Id") is at
	//     /api/v1/activity/by-request?id=<ticket>.
	//   - a direct vLLM / llama.cpp server echoes the name it was started with.
	RequestedModel string `json:"requested_model,omitempty"`
	// Model is the body's `model`, verbatim (on a stream, the last chunk that
	// carried one).
	Model string `json:"model,omitempty"`
	// Lane is corrallm's X-Corrallm-Requested: the lane (the model name the
	// client asked corrallm for), echoed.
	Lane string `json:"lane,omitempty"`
	// GenerationID is the body's `id`, verbatim (on a stream, the first chunk
	// that carried one): OpenRouter "gen-…", the key Client.Generation takes.
	GenerationID string `json:"generation_id,omitempty"`
	// RequestIDs is every id header the response carried, by canonical header
	// name: X-Request-Id, Request-Id, X-Corrallm-Request-Id, X-Litellm-Call-Id,
	// X-Generation-Id, Cf-Ray, and any other header named *-Request-Id,
	// *-Requestid, *-Call-Id or *-Generation-Id. Several values are joined by
	// ", ". Nil when there were none. (Usage.RequestID is unchanged: the first
	// of a fixed list.)
	RequestIDs map[string]string `json:"request_ids,omitempty"`
	// Fingerprint is the body's system_fingerprint.
	Fingerprint string `json:"system_fingerprint,omitempty"`
	// DataPolicy is the policy the request ASKED for (Client.DataPolicy
	// tightened by ChatOpts.DataPolicy). Never a statement that it was honoured.
	DataPolicy DataPolicy `json:"data_policy,omitempty"`
	// Status is the HTTP status of this response.
	Status int `json:"status,omitempty"`
	// Requested is when the call was first sent (retries included after it);
	// Completed is when this response was read to its end.
	Requested time.Time `json:"requested,omitzero"`
	Completed time.Time `json:"completed,omitzero"`
}

// idHeaderExact are id headers whose names do not follow the suffix rule.
var idHeaderExact = map[string]bool{"Request-Id": true, "Cf-Ray": true}

// idHeaderSuffixes name a request id by convention (lowercased).
var idHeaderSuffixes = []string{"-request-id", "-requestid", "-call-id", "-generation-id"}

// requestIDsFrom collects every id header in h. Nil when there are none.
func requestIDsFrom(h http.Header) map[string]string {
	var out map[string]string
	for k, vs := range h {
		ck := http.CanonicalHeaderKey(k)
		lk := strings.ToLower(ck)
		hit := idHeaderExact[ck]
		for _, s := range idHeaderSuffixes {
			if strings.HasSuffix(lk, s) {
				hit = true
			}
		}
		if !hit {
			continue
		}
		var vals []string
		for _, v := range vs {
			if v = strings.TrimSpace(v); v != "" {
				vals = append(vals, v)
			}
		}
		if len(vals) == 0 {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[ck] = strings.Join(vals, ", ")
	}
	return out
}

// routeFields is the body's part of a Route.
type routeFields struct {
	id, model, fingerprint, provider string
}

// routeFieldsOf reads id, model, system_fingerprint and the provider from a
// reply or error body. Zero for a body that is not JSON.
func routeFieldsOf(body []byte) routeFields {
	var v struct {
		ID          string `json:"id"`
		Model       string `json:"model"`
		Fingerprint string `json:"system_fingerprint"`
	}
	if len(body) == 0 || json.Unmarshal(body, &v) != nil {
		return routeFields{}
	}
	return routeFields{id: v.ID, model: v.Model, fingerprint: v.Fingerprint, provider: bodyProvider(body)}
}

// HeaderRequested is corrallm's echo of the model (lane) the client asked for.
const HeaderRequested = "X-Corrallm-Requested"

// routeAsk is the request's part of a Route: what was asked, and when.
type routeAsk struct {
	policy DataPolicy
	model  string
	at     time.Time
}

// newRoute is the Route of a response from its headers and body fields.
func newRoute(status int, h http.Header, f routeFields, ask routeAsk) Route {
	r := Route{
		Provider:       strings.TrimSpace(f.provider),
		RequestedModel: ask.model,
		Model:          f.model,
		GenerationID:   f.id,
		Fingerprint:    f.fingerprint,
		DataPolicy:     ask.policy,
		Status:         status,
		Requested:      ask.at,
		Completed:      time.Now(),
	}
	if h != nil {
		r.Served = strings.TrimSpace(h.Get(HeaderServed))
		r.ServedDigest = strings.TrimSpace(h.Get(HeaderServedDigest))
		r.Lane = strings.TrimSpace(h.Get(HeaderRequested))
		r.RequestIDs = requestIDsFrom(h)
	}
	return r
}

// emitRoute calls OnRoute, if set.
func (c *Client) emitRoute(r Route, err error) {
	if c.OnRoute != nil {
		c.OnRoute(r, err)
	}
}

// RouteMismatchError is a reply from a provider outside the request's pin
// (ChatOpts.Provider Only, or Order with AllowFallbacks false). The request's
// data already reached that provider; the error says so instead of passing the
// reply on as if the pin held. Compared without case, as the capability record
// does (providerMatches). A reply that names no provider is not a mismatch:
// there is nothing to compare. Nor is one whose provider is only corrallm's
// stamp of its own member (equal to Served, as joinProvider reads it): the
// pin names OpenRouter's providers, and before corrallm stamped the field
// that reply named none.
type RouteMismatchError struct {
	Pin      []string
	Provider string
	Route    *Route
}

func (e *RouteMismatchError) Error() string {
	return fmt.Sprintf("llm: route mismatch: the request was pinned to %v and the reply names provider %q",
		e.Pin, e.Provider)
}

// routeMismatch is the error for a provider outside pin, nil when it is inside,
// either is empty, or provider is the served member (corrallm's stamp).
func routeMismatch(pin []string, served, provider string) *RouteMismatchError {
	provider = strings.TrimSpace(provider)
	if len(pin) == 0 || provider == "" || strings.EqualFold(provider, strings.TrimSpace(served)) ||
		providerMatches(provider, pin) {
		return nil
	}
	return &RouteMismatchError{Pin: append([]string(nil), pin...), Provider: provider}
}
