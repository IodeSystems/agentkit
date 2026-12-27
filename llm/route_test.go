package llm

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// idHeaders sets every id header a route records, plus corrallm's lane pair.
func idHeaders(h http.Header) {
	h.Set("X-Request-Id", "req-openai")
	h.Set("Request-Id", "req-anthropic")
	h.Set(HeaderRequestID, "tkt_1")
	h.Set("X-Litellm-Call-Id", "call-1")
	h.Set("Cf-Ray", "ray-1")
	h.Set("X-Generation-Id", "gen-h")
	h.Set("Apim-Request-Id", "apim-1")
	h.Set(HeaderServed, "local-qwen4-35b-a3b")
	h.Set(HeaderRequested, "coding")
	h.Set("X-Unrelated", "nope")
}

var wantIDs = map[string]string{
	"X-Request-Id": "req-openai", "Request-Id": "req-anthropic", "X-Corrallm-Request-Id": "tkt_1",
	"X-Litellm-Call-Id": "call-1", "Cf-Ray": "ray-1", "X-Generation-Id": "gen-h", "Apim-Request-Id": "apim-1",
}

func checkRoute(t *testing.T, where string, r Route, provider string) {
	t.Helper()
	if r.Provider != provider || r.Served != "local-qwen4-35b-a3b" || r.Lane != "coding" ||
		r.RequestedModel != "some/model" || r.Model != "vendor/model-1.2" || r.GenerationID != "gen-1" ||
		r.Fingerprint != "fp_9" || r.DataPolicy != DataPolicyNoTrain || r.Status != 200 ||
		r.Requested.IsZero() || r.Completed.Before(r.Requested) {
		t.Errorf("%s: route %+v", where, r)
	}
	if len(r.RequestIDs) != len(wantIDs) {
		t.Errorf("%s: request ids %v, want %v", where, r.RequestIDs, wantIDs)
	}
	for k, v := range wantIDs {
		if r.RequestIDs[k] != v {
			t.Errorf("%s: %s = %q, want %q", where, k, r.RequestIDs[k], v)
		}
	}
}

const routedBody = `{"id":"gen-1","model":"vendor/model-1.2","system_fingerprint":"fp_9","provider":"DeepInfra","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`

const routedSSE = "data: {\"id\":\"gen-1\",\"model\":\"vendor/model-1.0\",\"provider\":\"DeepInfra\",\"system_fingerprint\":\"fp_9\",\"choices\":[{\"delta\":{\"content\":\"o\"}}]}\n\n" +
	": x-corrallm-served: local-qwen4-35b-a3b\n\n" +
	"data: {\"id\":\"gen-1\",\"model\":\"vendor/model-1.2\",\"choices\":[{\"delta\":{\"content\":\"k\"},\"finish_reason\":\"stop\"}]}\n\n" +
	"data: {\"id\":\"gen-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}\n\n" +
	"data: [DONE]\n\n"

func routedServer(t *testing.T, served string) *wireServer {
	return newWireServer(t, func(w http.ResponseWriter, _ *http.Request, body []byte) {
		idHeaders(w.Header())
		w.Header().Set(HeaderServed, served)
		if strings.Contains(string(body), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, routedSSE)
			return
		}
		_, _ = io.WriteString(w, routedBody)
	})
}

func TestRouteIsDeliveredOnUsageAndOnRouteOnSuccess(t *testing.T) {
	for _, stream := range []bool{false, true} {
		// On a stream the late SSE comment wins over the header.
		srv := routedServer(t, map[bool]string{false: "local-qwen4-35b-a3b", true: "lane-header-early"}[stream])
		c := openrouterClient(srv.URL)
		var usages []Usage
		c.OnUsage = func(u Usage) { usages = append(usages, u) }
		var routes []Route
		var errs []error
		c.OnRoute = func(r Route, err error) { routes, errs = append(routes, r), append(errs, err) }
		if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyNoTrain}, stream); err != nil {
			t.Fatalf("stream=%v: %v", stream, err)
		}
		where := map[bool]string{false: "chat", true: "stream"}[stream]
		if len(usages) != 1 || usages[0].Route == nil {
			t.Fatalf("%s: usages %+v", where, usages)
		}
		checkRoute(t, where+" usage", *usages[0].Route, "DeepInfra")
		// Usage.RequestID is unchanged: the first of the fixed list.
		if usages[0].RequestID != "tkt_1" {
			t.Errorf("%s: RequestID %q", where, usages[0].RequestID)
		}
		if len(routes) != 1 || errs[0] != nil {
			t.Fatalf("%s: OnRoute %v %v", where, routes, errs)
		}
		checkRoute(t, where+" OnRoute", routes[0], "DeepInfra")
	}
}

func TestRouteIsDeliveredOnErrors(t *testing.T) {
	fastBackoff(t)
	n := 0
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		n++
		idHeaders(w.Header())
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"upstream down","metadata":{"provider_name":"Flaky"}}}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"id":"gen-1","model":"vendor/model-1.2","system_fingerprint":"fp_9","error":{"message":"bad thing","metadata":{"provider_name":"DeepInfra"}}}`)
	})
	c := openrouterClient(srv.URL)
	usages := 0
	c.OnUsage = func(Usage) { usages++ }
	var routes []Route
	var errs []error
	c.OnRoute = func(r Route, err error) { routes, errs = append(routes, r), append(errs, err) }
	err := send(t, c, &ChatOpts{DataPolicy: DataPolicyNoTrain}, false)
	if err == nil {
		t.Fatal("no error")
	}
	if len(routes) != 2 {
		t.Fatalf("OnRoute heard %d responses, want 2 (the 503 retried, the 400)", len(routes))
	}
	if routes[0].Status != 503 || routes[0].Provider != "Flaky" || errs[0] == nil {
		t.Errorf("503: %+v %v", routes[0], errs[0])
	}
	r := routes[1]
	r.Status = 200 // checkRoute's success shape, the status aside
	checkRoute(t, "400", r, "DeepInfra")
	if routes[1].Status != 400 || errs[1] == nil || errs[1].Error() != err.Error() {
		t.Errorf("400: %+v %v (returned %v)", routes[1], errs[1], err)
	}
	if usages != 0 {
		t.Errorf("OnUsage fired %d times on a failed request", usages)
	}
}

func TestRouteIsDeliveredWhenAStreamFails(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		idHeaders(w.Header())
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"id\":\"gen-1\",\"provider\":\"DeepInfra\",\"choices\":[{\"delta\":{\"content\":\"o\"}}]}\n\n"+
			"data: {\"error\":{\"message\":\"bad request thing\",\"code\":400}}\n\n")
	})
	c := openrouterClient(srv.URL)
	var routes []Route
	var errs []error
	c.OnRoute = func(r Route, err error) { routes, errs = append(routes, r), append(errs, err) }
	if err := send(t, c, nil, true); err == nil {
		t.Fatal("no stream error")
	}
	if len(routes) != 1 || errs[0] == nil || routes[0].Provider != "DeepInfra" || routes[0].GenerationID != "gen-1" ||
		routes[0].RequestIDs["Cf-Ray"] != "ray-1" {
		t.Fatalf("OnRoute %+v %v", routes, errs)
	}
}

func TestReplyFromOutsideThePinIsARouteMismatch(t *testing.T) {
	no := false
	cases := []struct {
		name     string
		routing  *ProviderRouting
		mismatch bool
	}{
		{"only, other provider", &ProviderRouting{Only: []string{"together"}}, true},
		{"order without fallbacks", &ProviderRouting{Order: []string{"together"}, AllowFallbacks: &no}, true},
		{"only, same provider any case", &ProviderRouting{Only: []string{"deepinfra"}}, false},
		{"order with fallbacks is no pin", &ProviderRouting{Order: []string{"together"}}, false},
	}
	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			srv := routedServer(t, "local-qwen4-35b-a3b")
			c := openrouterClient(srv.URL)
			var usage *Route
			c.OnUsage = func(u Usage) { usage = u.Route }
			var heard error
			routes := 0
			c.OnRoute = func(_ Route, err error) { routes++; heard = err }
			err := send(t, c, &ChatOpts{Provider: tc.routing}, stream)
			var rm *RouteMismatchError
			got := errors.As(err, &rm)
			if got != tc.mismatch {
				t.Errorf("%s stream=%v: err %v, mismatch want %v", tc.name, stream, err, tc.mismatch)
				continue
			}
			if routes != 1 {
				t.Errorf("%s stream=%v: OnRoute %d times", tc.name, stream, routes)
			}
			if !tc.mismatch {
				continue
			}
			if rm.Provider != "DeepInfra" || rm.Route == nil || rm.Route.Provider != "DeepInfra" || rm.Route.GenerationID != "gen-1" {
				t.Errorf("%s stream=%v: %+v", tc.name, stream, rm)
			}
			if !errors.As(heard, &rm) {
				t.Errorf("%s stream=%v: OnRoute heard %v", tc.name, stream, heard)
			}
			if !stream && (usage == nil || usage.Provider != "DeepInfra") {
				t.Errorf("%s: OnUsage route %+v", tc.name, usage)
			}
			if TransientUpstream(err) {
				t.Errorf("%s: transient", tc.name)
			}
		}
	}
}

// generationDoc is shaped like OpenRouter's GET /api/v1/generation example,
// with the forensic fields.
const generationDoc = `{"data":{"id":"gen-1","upstream_id":"chatcmpl-up","total_cost":0.0012,"created_at":"2026-12-15T10:00:00Z","model":"deepseek/deepseek-v4-flash","streamed":true,"cancelled":false,"provider_name":"DeepInfra","latency":420,"finish_reason":"stop","tokens_prompt":10,"tokens_completion":2,"router":"openrouter/auto","data_region":"us","request_id":"req-or-1","provider_responses":[{"endpoint_id":"ep-a","model_permaslug":"deepseek/deepseek-v4-flash-20261201","provider_name":"Chutes","status":502},{"endpoint_id":"ep-b","model_permaslug":"deepseek/deepseek-v4-flash-20261201","provider_name":"DeepInfra","status":"200"}]}}`

func TestGenerationParsesTheDocShapeAndKeepsRaw(t *testing.T) {
	var auth string
	srv := newWireServer(t, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		auth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, generationDoc)
	})
	c := openrouterClient(srv.URL + "/api/v1")
	g, err := c.Generation(t.Context(), "gen-1")
	if err != nil {
		t.Fatal(err)
	}
	if srv.paths[0] != "/api/v1/generation?id=gen-1" || auth != "Bearer k" {
		t.Errorf("asked %s with %q", srv.paths[0], auth)
	}
	if g.ID != "gen-1" || g.ProviderName != "DeepInfra" || g.UpstreamID != "chatcmpl-up" || g.Router != "openrouter/auto" ||
		g.DataRegion != "us" || g.RequestID != "req-or-1" || g.CreatedAt != "2026-12-15T10:00:00Z" || !g.Streamed ||
		g.Model != "deepseek/deepseek-v4-flash" || len(g.ProviderResponses) != 2 {
		t.Fatalf("%+v", g)
	}
	p0, p1 := g.ProviderResponses[0], g.ProviderResponses[1]
	if p0.EndpointID != "ep-a" || p0.ModelPermaslug != "deepseek/deepseek-v4-flash-20261201" || p0.ProviderName != "Chutes" || p0.Status != "502" ||
		p1.EndpointID != "ep-b" || p1.Status != "200" {
		t.Errorf("provider responses %+v", g.ProviderResponses)
	}
	if string(g.Raw) != generationDoc {
		t.Errorf("Raw not verbatim: %s", g.Raw)
	}
}

// The counts are typed, and a value the doc does not promise an integer for
// (latency, generation_time) or a null (native_tokens_reasoning on a model
// with no reasoning) decodes instead of failing the whole lookup: a new typed
// field must never turn a record that parsed into an error.
func TestGenerationTypesTheCountsAndToleratesFractionsAndNulls(t *testing.T) {
	doc := `{"data":{"id":"gen-2","total_cost":0.0012,"usage":0.0011,"latency":420.5,"generation_time":1234.25,` +
		`"tokens_prompt":10,"tokens_completion":2,"native_tokens_prompt":11,"native_tokens_completion":3,` +
		`"native_tokens_reasoning":null,"native_tokens_cached":5,"provider_responses":[{"provider_name":"DeepInfra","status":200,"latency":null}]}}`
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { _, _ = io.WriteString(w, doc) })
	g, err := openrouterClient(srv.URL).Generation(t.Context(), "gen-2")
	if err != nil {
		t.Fatal(err)
	}
	if g.TotalCost != 0.0012 || g.Usage != 0.0011 || g.Latency != 420.5 || g.GenerationTime != 1234.25 ||
		g.TokensPrompt != 10 || g.TokensCompletion != 2 || g.NativeTokensPrompt != 11 || g.NativeTokensCompletion != 3 ||
		g.NativeTokensReasoning != 0 || g.NativeTokensCached != 5 || len(g.ProviderResponses) != 1 ||
		g.ProviderResponses[0].Latency != 0 || g.ProviderResponses[0].Status != "200" {
		t.Fatalf("%+v", g)
	}
}

func TestGenerationIsOpenRouterOnly(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { _, _ = io.WriteString(w, generationDoc) })
	c := NewClient(srv.URL, "k", "m")
	if _, err := c.Generation(t.Context(), "gen-1"); !errors.Is(err, ErrNoGenerationAPI) || srv.count() != 0 {
		t.Fatalf("err %v, %d requests", err, srv.count())
	}
}

func TestGenerationErrorsCarryTheStatus(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"message":"Generation not found"}}`)
	})
	c := openrouterClient(srv.URL)
	if _, err := c.Generation(t.Context(), "gen-1"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err %v", err)
	}
}

const (
	digestEarly = "sha256:00112233445566aa"
	digestLate  = "sha256:ffeeddccbbaa9988"
)

// digestServer answers with X-Corrallm-Served-Digest set to header (none when
// ""), and on a stream with the late comment set to late (none when "").
func digestServer(t *testing.T, header, late string) *wireServer {
	return newWireServer(t, func(w http.ResponseWriter, _ *http.Request, body []byte) {
		w.Header().Set(HeaderServed, "local-qwen4-35b-a3b")
		if header != "" {
			w.Header().Set(HeaderServedDigest, header)
		}
		if strings.Contains(string(body), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			sse := "data: {\"id\":\"gen-1\",\"choices\":[{\"delta\":{\"content\":\"o\"}}]}\n\n" +
				": x-corrallm-served: local-qwen4-35b-a3b\n\n"
			if late != "" {
				sse += ": x-corrallm-served-digest: " + late + "\n\n"
			}
			sse += "data: {\"id\":\"gen-1\",\"choices\":[{\"delta\":{\"content\":\"k\"},\"finish_reason\":\"stop\"}]}\n\n" +
				"data: {\"id\":\"gen-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}\n\n" +
				"data: [DONE]\n\n"
			_, _ = io.WriteString(w, sse)
			return
		}
		_, _ = io.WriteString(w, routedBody)
	})
}

// digestsOf sends one request and returns the ServedDigest on the Usage route
// and on the OnRoute route.
func digestsOf(t *testing.T, srv *wireServer, stream bool) (usage, route string) {
	t.Helper()
	c := openrouterClient(srv.URL)
	var usages []Usage
	c.OnUsage = func(u Usage) { usages = append(usages, u) }
	var routes []Route
	c.OnRoute = func(r Route, _ error) { routes = append(routes, r) }
	if err := send(t, c, nil, stream); err != nil {
		t.Fatalf("stream=%v: %v", stream, err)
	}
	if len(usages) != 1 || usages[0].Route == nil || len(routes) != 1 {
		t.Fatalf("stream=%v: usages %+v routes %+v", stream, usages, routes)
	}
	return usages[0].Route.ServedDigest, routes[0].ServedDigest
}

func TestServedDigestIsReadFromTheHeaderOnAChat(t *testing.T) {
	u, r := digestsOf(t, digestServer(t, digestEarly, ""), false)
	if u != digestEarly || r != digestEarly {
		t.Errorf("usage %q, OnRoute %q, want %q", u, r, digestEarly)
	}
}

func TestServedDigestLateSSECommentOverridesTheHeader(t *testing.T) {
	u, r := digestsOf(t, digestServer(t, digestEarly, digestLate), true)
	if u != digestLate || r != digestLate {
		t.Errorf("usage %q, OnRoute %q, want the late comment %q", u, r, digestLate)
	}
	// With no late comment the stream keeps the header's.
	u, r = digestsOf(t, digestServer(t, digestEarly, ""), true)
	if u != digestEarly || r != digestEarly {
		t.Errorf("no late comment: usage %q, OnRoute %q, want the header %q", u, r, digestEarly)
	}
	// A late comment alone (headers went first, without it) is read too.
	u, r = digestsOf(t, digestServer(t, "", digestLate), true)
	if u != digestLate || r != digestLate {
		t.Errorf("late only: usage %q, OnRoute %q, want %q", u, r, digestLate)
	}
}

func TestServedDigestIsEmptyWhenNotSent(t *testing.T) {
	for _, stream := range []bool{false, true} {
		u, r := digestsOf(t, digestServer(t, "", ""), stream)
		if u != "" || r != "" {
			t.Errorf("stream=%v: usage %q, OnRoute %q, want none", stream, u, r)
		}
	}
}

func TestServedDigestIsOnTheErrorPathRoute(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set(HeaderServed, "local-qwen4-35b-a3b")
		w.Header().Set(HeaderServedDigest, digestEarly)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"message":"bad thing"}}`)
	})
	c := openrouterClient(srv.URL)
	var routes []Route
	var errs []error
	c.OnRoute = func(r Route, err error) { routes, errs = append(routes, r), append(errs, err) }
	if err := send(t, c, nil, false); err == nil {
		t.Fatal("no error")
	}
	if len(routes) != 1 || errs[0] == nil || routes[0].Status != 400 || routes[0].ServedDigest != digestEarly {
		t.Errorf("OnRoute %+v %v, want the 400's route with digest %q", routes, errs, digestEarly)
	}
}

func TestServedDigestIsOnAFailedStreamRoute(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set(HeaderServedDigest, digestEarly)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"id\":\"gen-1\",\"choices\":[{\"delta\":{\"content\":\"o\"}}]}\n\n"+
			": x-corrallm-served-digest: "+digestLate+"\n\n"+
			"data: {\"error\":{\"message\":\"bad request thing\",\"code\":400}}\n\n")
	})
	c := openrouterClient(srv.URL)
	var routes []Route
	c.OnRoute = func(r Route, _ error) { routes = append(routes, r) }
	if err := send(t, c, nil, true); err == nil {
		t.Fatal("no error")
	}
	if len(routes) == 0 || routes[len(routes)-1].ServedDigest != digestLate {
		t.Errorf("OnRoute %+v, want the failed stream's route with digest %q", routes, digestLate)
	}
}
