package llm

// One cached /props read, shared by every caller of the endpoint's facts.
//
// The endpoint's /props route (GET /props?model=<id> on corrallm and its
// /v1/props mount; the bare /props and /upstream/<model>/props of llama.cpp)
// is one body answering several questions: the served context window
// (default_generation_settings.n_ctx) AND the chat template AND the
// template's declared capabilities (chat_template_caps, e.g.
// supports_preserve_reasoning). A caller that needs the window and another
// that needs the caps must not each pay their own fetch, so this is the ONE
// read: the first caller fetches, the rest are served from the cache.
//
// The cache is keyed baseURL+model exactly like tokenizeRoutes, and the
// absence is remembered the same way: a route that definitively is not there
// (404/405/501 on every candidate, or a body that is not JSON — a proxy's
// HTML catch-all) is cached as an absence so a caller that polls the window
// does not re-probe every turn. A transport fault or a 5xx says nothing about
// the endpoint and is NOT cached: caching it would turn one bad moment into
// "no props" for the life of the process (tokenize.go's rule).
//
// Invalidation is the endpoint's model set. Each entry records the
// fingerprint (sorted data[].id) of the last successful /models read for its
// endpoint (noteModelSet, called by LoadDeclared). A later read of the same
// key compares its recorded fingerprint against the endpoint's latest and
// re-fetches when they differ: a model added or removed under the same
// endpoint URL changes what /props?model=<id> answers. Before any /models
// read there is no fingerprint either side, which reads as "unchanged" — the
// props cache is only as fresh as the model-set knowledge the client holds.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Props is what one cached /props read says about serving this client's
// model. It is a snapshot: changing it does not change the client.
type Props struct {
	// ContextWindow is the context size the server states (llama.cpp:
	// default_generation_settings.n_ctx, falling back to top-level n_ctx).
	// 0 when it states none.
	ContextWindow int

	// ChatTemplate is the server's chat template verbatim. "" when the route
	// serves none.
	ChatTemplate string

	// ChatTemplateCaps is the template's declared capability map (e.g.
	// supports_preserve_reasoning). nil when the route serves none.
	ChatTemplateCaps map[string]any

	// Raw is the whole props body as served, for facts not typed above.
	Raw json.RawMessage
}

// propsEntry is what one (endpoint, model) read of /props settled on, and the
// model-set fingerprint at fetch time.
type propsEntry struct {
	ok          bool // a definitive props body was read and parsed
	props       Props
	fingerprint string
}

var propsRoutes sync.Map // baseURL+model -> *propsEntry

func resetPropsCache() {
	propsRoutes.Range(func(k, _ any) bool { propsRoutes.Delete(k); return true })
}

// modelSetFingerprints is the endpoint's model set as of the last successful
// /models read: baseURL -> fingerprint. It is the only place llm sees the
// endpoint's model set (LoadDeclared), so it is where the fingerprint lives.
var modelSetFingerprints sync.Map // baseURL -> fingerprint

// noteModelSet records the endpoint's model set as the sorted join of the
// model ids, the fingerprint every later /props read compares against.
func noteModelSet(baseURL string, ids []string) {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	modelSetFingerprints.Store(baseURL, strings.Join(sorted, "\n"))
}

func modelSetFingerprint(baseURL string) string {
	if v, ok := modelSetFingerprints.Load(baseURL); ok {
		return v.(string)
	}
	return ""
}

// EndpointProps returns what the endpoint says about serving this client's
// model — the served context window, the chat template, the template's
// declared capabilities — from ONE cached read shared by every caller.
//
// ok=false when no candidate route serves a definitive props body, or when
// the endpoint's model set has changed since the cached read and the refetch
// also came up short. The absence is cached like the window's (see the file
// comment); a transport fault is not, so the next call retries.
//
// ContextWindow is this read plus one field; there is no second fetch behind
// either caller.
func (c *Client) EndpointProps(ctx context.Context) (Props, bool) {
	key := c.baseURL + "\x00" + c.model
	fp := modelSetFingerprint(c.baseURL)
	if v, ok := propsRoutes.Load(key); ok {
		if e := v.(*propsEntry); e.fingerprint == fp {
			return e.props, e.ok
		}
	}
	p, ok, cache := c.fetchProps(ctx, fp)
	if cache {
		propsRoutes.Store(key, &propsEntry{ok: ok, props: p, fingerprint: fp})
	}
	return p, ok
}

// propsCandidates is where /props lives, most specific first: the query form
// the spec names (corrallm serves GET /props?model=<id> at both the root and
// the /v1 mount), then the two candidates the uncached ContextWindow already
// tried (llama.cpp's passthrough under corrallm, and bare /props — llama.cpp
// ignores the query, so the query form serves it too, but the bare form keeps
// an endpoint that rejects unknown queries reachable).
func (c *Client) propsCandidates() []string {
	root := strings.TrimSuffix(c.baseURL, "/v1")
	v1 := c.baseURL
	if !strings.HasSuffix(v1, "/v1") {
		v1 += "/v1"
	}
	q := url.Values{"model": []string{c.model}}.Encode()
	return []string{
		root + "/props?" + q,
		v1 + "/props?" + q,
		root + "/upstream/" + c.model + "/props",
		root + "/props",
	}
}

// fetchProps tries the candidates and reports the first definitive props body.
// cache reports whether the result may be remembered: yes for an answer and
// for a definitive absence (every candidate routeAbsent), no when a transport
// fault or a non-definitive status left the question genuinely open.
func (c *Client) fetchProps(ctx context.Context, fp string) (p Props, ok bool, cache bool) {
	faulted := false
	for _, u := range c.propsCandidates() {
		got, err := c.getProps(ctx, u)
		if err == nil {
			return got, true, true
		}
		var absent *routeAbsentError
		if !errors.As(err, &absent) {
			faulted = true
		}
	}
	return Props{}, false, !faulted
}

func (c *Client) getProps(ctx context.Context, url string) (Props, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Props{}, err
	}
	c.setProbeHeaders(req)
	resp, err := c.do(req)
	if err != nil {
		return Props{}, err
	}
	defer resp.Body.Close()
	// 8MB: a Jinja chat template is routinely tens of KB and the caps map is
	// small; unbounded is not.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Props{}, err
	}
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("llm: props %s: status %d", url, resp.StatusCode)
		if routeAbsentStatus(resp.StatusCode) {
			return Props{}, &routeAbsentError{err.Error()}
		}
		return Props{}, err
	}
	// A proxy's HTML catch-all answering 200 to every path is normal, and is
	// why a status check alone cannot decide the route serves props; only
	// parsing the body tells them apart (tokenize.go's rule).
	var out struct {
		NCtx     int `json:"n_ctx"`
		Defaults struct {
			NCtx int `json:"n_ctx"`
		} `json:"default_generation_settings"`
		ChatTemplate     string         `json:"chat_template"`
		ChatTemplateCaps map[string]any `json:"chat_template_caps"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Props{}, &routeAbsentError{fmt.Sprintf("llm: props %s: not a props response", url)}
	}
	n := out.NCtx
	if n <= 0 {
		n = out.Defaults.NCtx
	}
	// Parseable is not the same as props. A proxy's JSON catch-all answers
	// 200 to /props?model= with {} or some unrelated object, and treating that
	// body as the read would SHADOW the real /upstream/<model>/props behind it:
	// the window would be lost where base's ContextWindow (which required
	// n>0 per candidate) found it. A body is definitive only when it states a
	// window or a template; otherwise the candidate walk continues, and if no
	// candidate is definitive the absence is cached.
	if n <= 0 && out.ChatTemplate == "" && len(out.ChatTemplateCaps) == 0 {
		return Props{}, &routeAbsentError{fmt.Sprintf("llm: props %s: no props content", url)}
	}
	return Props{
		ContextWindow:    n,
		ChatTemplate:     out.ChatTemplate,
		ChatTemplateCaps: out.ChatTemplateCaps,
		Raw:              json.RawMessage(raw),
	}, nil
}
