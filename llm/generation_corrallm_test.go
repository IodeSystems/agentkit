package llm

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// corrallm v0.4.0-13+: every reply body carries `provider` = the member that
// answered (X-Corrallm-Served), unless the upstream named its own; `id` is the
// upstream's. GET /api/v1/generation?id= on corrallm's root is its record.

const (
	clMember  = "local-qwen4-35b-a3b"
	clTicket  = "tkt_01J9ZX"
	clBodyID  = "chatcmpl-0123456789abcdef01234567"
	clDigest  = "sha256:00112233445566aa"
	clUpModel = "qwen4-35b-a3b"
)

// corrallmReply is a buffered reply (stream false) or an SSE body naming
// provider in every event, as corrallm stamps them, with the late served
// comment ahead of the first event.
func corrallmReply(provider string, stream bool) string {
	if !stream {
		return `{"id":"` + clBodyID + `","model":"` + clUpModel + `","provider":"` + provider + `","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`
	}
	return ": x-corrallm-served: " + clMember + "\n\n" + sse(
		`{"id":"`+clBodyID+`","model":"`+clUpModel+`","provider":"`+provider+`","choices":[{"delta":{"content":"ok"}}]}`,
		`{"id":"`+clBodyID+`","model":"`+clUpModel+`","provider":"`+provider+`","choices":[{"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"`+clBodyID+`","provider":"`+provider+`","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`,
		`[DONE]`)
}

// corrallmServer answers chat with a body naming provider, the generation
// lookup with gen (status 200) or err (status, huma body), and records the
// lookups' paths and Authorization headers.
type corrallmServer struct {
	*wireServer
	lookups []string
	auth    []string
}

func newCorrallmServer(t *testing.T, provider string, genStatus int, genBody string) *corrallmServer {
	t.Helper()
	s := &corrallmServer{}
	s.wireServer = newWireServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set(HeaderRequestID, clTicket)
		if strings.HasPrefix(r.URL.Path, "/api/v1/generation") {
			s.mu.Lock()
			s.lookups = append(s.lookups, r.URL.RequestURI())
			s.auth = append(s.auth, r.Header.Get("Authorization"))
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(genStatus)
			_, _ = io.WriteString(w, genBody)
			return
		}
		stream := strings.Contains(string(body), `"stream":true`)
		if stream {
			// The headers went first: the served member is the late comment's.
			w.Header().Set("Content-Type", "text/event-stream")
		} else {
			w.Header().Set(HeaderServed, clMember)
			w.Header().Set(HeaderServedDigest, clDigest)
		}
		_, _ = io.WriteString(w, corrallmReply(provider, stream))
	})
	return s
}

// seen is the lookups' paths and Authorization headers so far.
func (s *corrallmServer) seen() (lookups, auth []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lookups...), append([]string(nil), s.auth...)
}

// corrallmGenerationDoc is corrallm's GET /api/v1/generation answer: one
// failed attempt, then the member that answered.
const corrallmGenerationDoc = `{"data":{"id":"` + clBodyID + `","request_id":"` + clTicket + `","upstream_id":"` + clBodyID + `","model":"` + clUpModel + `","provider_name":"` + clMember + `","router":"coding","api_type":"chat_completions","created_at":"2026-12-15T10:00:00.123Z","streamed":true,"finish_reason":"stop","native_finish_reason":"stop","tokens_prompt":10,"tokens_completion":2,"native_tokens_prompt":10,"native_tokens_completion":2,"native_tokens_cached":4,"latency":420,"total_cost":0.0001,"provider_responses":[{"id":"att-1","model_permaslug":"other-member","provider_name":"other-member","status":503,"latency":12},{"endpoint_id":"` + clDigest + `","id":"att-2","model_permaslug":"` + clUpModel + `","provider_name":"` + clMember + `","status":200,"latency":400}]}}`

func TestDirectCorrallmRouteKeyIsTheMemberNotDoubled(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newCorrallmServer(t, clMember, 200, corrallmGenerationDoc)
		c := openrouterClient(srv.URL + "/v1")
		var route Route
		c.OnRoute = func(r Route, _ error) { route = r }
		// A pin of OpenRouter providers does not trip on corrallm's stamp of its
		// own member: before corrallm sent the field, that reply named none.
		if err := send(t, c, &ChatOpts{Effort: EffortMax, Provider: &ProviderRouting{Only: []string{"DeepInfra"}}}, stream); err != nil {
			t.Fatalf("stream=%v: %v", stream, err)
		}
		recs := c.ProviderCapabilities()
		if len(recs) != 1 || recs[0].Provider != clMember {
			t.Fatalf("stream=%v: records %+v, want one for %q (not %q)", stream, recs, clMember, clMember+"/"+clMember)
		}
		if route.Provider != clMember || route.Served != clMember || route.GenerationID != clBodyID ||
			route.RequestIDs[HeaderRequestID] != clTicket {
			t.Errorf("stream=%v: route %+v", stream, route)
		}
	}
}

func TestCorrallmInFrontOfOpenRouterKeysMemberSlashProvider(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newCorrallmServer(t, "DeepInfra", 200, corrallmGenerationDoc)
		c := openrouterClient(srv.URL + "/v1")
		if err := send(t, c, &ChatOpts{Effort: EffortMax}, stream); err != nil {
			t.Fatalf("stream=%v: %v", stream, err)
		}
		recs := c.ProviderCapabilities()
		if len(recs) != 1 || recs[0].Provider != clMember+"/DeepInfra" {
			t.Fatalf("stream=%v: records %+v, want one for %s/DeepInfra", stream, recs, clMember)
		}
	}
}

func TestJoinProviderDoesNotDoubleTheServedMember(t *testing.T) {
	for _, tc := range []struct{ served, provider, want string }{
		{clMember, clMember, clMember},
		{clMember, strings.ToUpper(clMember), clMember},
		{clMember, "DeepInfra", clMember + "/DeepInfra"},
		{clMember, "", clMember},
		{"", "DeepInfra", "DeepInfra"},
		{"", "", ""},
	} {
		if got := joinProvider(tc.served, tc.provider); got != tc.want {
			t.Errorf("joinProvider(%q, %q) = %q, want %q", tc.served, tc.provider, got, tc.want)
		}
	}
}

func TestGenerationAsksCorrallmOnceAReplySaidCorrallm(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newCorrallmServer(t, clMember, 200, corrallmGenerationDoc)
		c := NewClient(srv.URL+"/v1", "k", "coding")
		if _, err := c.Generation(t.Context(), clBodyID); !errors.Is(err, ErrNoGenerationAPI) || srv.count() != 0 {
			t.Fatalf("stream=%v: before any reply: err %v, %d requests", stream, err, srv.count())
		}
		var route Route
		c.OnRoute = func(r Route, _ error) { route = r }
		if err := send(t, c, nil, stream); err != nil {
			t.Fatalf("stream=%v: %v", stream, err)
		}
		// By the body id (Route.GenerationID) and by the ticket.
		for _, id := range []string{route.GenerationID, route.RequestIDs[HeaderRequestID]} {
			g, err := c.Generation(t.Context(), id)
			if err != nil {
				t.Fatalf("stream=%v id=%s: %v", stream, id, err)
			}
			checkCorrallmStats(t, g)
		}
		lookups, auth := srv.seen()
		if len(lookups) != 2 || lookups[0] != "/api/v1/generation?id="+clBodyID ||
			lookups[1] != "/api/v1/generation?id="+clTicket {
			t.Errorf("stream=%v: lookups %v", stream, lookups)
		}
		for _, a := range auth {
			if a != "Bearer k" {
				t.Errorf("stream=%v: Authorization %q", stream, a)
			}
		}
	}
}

func checkCorrallmStats(t *testing.T, g GenerationStats) {
	t.Helper()
	if g.API != GenerationCorrallm || g.ID != clBodyID || g.RequestID != clTicket || g.UpstreamID != clBodyID ||
		g.Model != clUpModel || g.ProviderName != clMember || g.Router != "coding" || g.APIType != "chat_completions" ||
		g.CreatedAt != "2026-12-15T10:00:00.123Z" || !g.Streamed || g.FinishReason != "stop" ||
		g.NativeFinishReason != "stop" || len(g.ProviderResponses) != 2 {
		t.Fatalf("stats %+v", g)
	}
	p0, p1 := g.ProviderResponses[0], g.ProviderResponses[1]
	if p0.EndpointID != "" || p0.ID != "att-1" || p0.Status != "503" || p0.ProviderName != "other-member" ||
		p1.EndpointID != clDigest || p1.ID != "att-2" || p1.Status != "200" || p1.ModelPermaslug != clUpModel {
		t.Errorf("provider responses %+v", g.ProviderResponses)
	}
	if g.TokensPrompt != 10 || g.TokensCompletion != 2 || g.NativeTokensPrompt != 10 || g.NativeTokensCompletion != 2 ||
		g.NativeTokensCached != 4 || g.NativeTokensReasoning != 0 || g.Latency != 420 || g.TotalCost != 0.0001 ||
		p0.Latency != 12 || p1.Latency != 400 {
		t.Errorf("counts: tokens %d/%d native %d/%d cached %d reasoning %d latency %v cost %v attempts %v/%v",
			g.TokensPrompt, g.TokensCompletion, g.NativeTokensPrompt, g.NativeTokensCompletion, g.NativeTokensCached,
			g.NativeTokensReasoning, g.Latency, g.TotalCost, p0.Latency, p1.Latency)
	}
	if string(g.Raw) != corrallmGenerationDoc {
		t.Errorf("Raw not verbatim: %s", g.Raw)
	}
}

func TestGenerationCorrallmOptInNeedsNoReplyFirst(t *testing.T) {
	srv := newCorrallmServer(t, clMember, 200, corrallmGenerationDoc)
	c := NewClient(srv.URL+"/v1", "k", "coding")
	c.Gateway = GatewayCorrallm
	g, err := c.Generation(t.Context(), clTicket)
	if err != nil {
		t.Fatal(err)
	}
	checkCorrallmStats(t, g)
	if srv.count() != 1 {
		t.Errorf("%d requests, want the one lookup", srv.count())
	}
}

func TestGenerationDecodesCorrallmsHumaErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		msg    string
	}{
		{404, `{"title":"Not Found","status":404,"detail":"no generation with that id"}`, "Not Found: no generation with that id"},
		{401, `{"title":"Unauthorized","status":401,"detail":"unknown key"}`, "Unauthorized: unknown key"},
	} {
		srv := newCorrallmServer(t, clMember, tc.status, tc.body)
		c := NewClient(srv.URL+"/v1", "k", "coding")
		c.Gateway = GatewayCorrallm
		_, err := c.Generation(t.Context(), clBodyID)
		var ge *GenerationError
		if !errors.As(err, &ge) || ge.Status != tc.status || ge.Message != tc.msg || ge.API != GenerationCorrallm || ge.ID != clBodyID {
			t.Errorf("%d: err %v (%+v)", tc.status, err, ge)
		}
	}
}

func TestGenerationStillRefusedOnAPlainEndpointAfterAReply(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, body []byte) {
			w.Header().Set("X-Request-Id", "req-1") // an id, but not corrallm's
			if strings.Contains(string(body), `"stream":true`) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, sse(`{"id":"x","choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}`, `[DONE]`))
				return
			}
			_, _ = io.WriteString(w, okReply)
		})
		c := NewClient(srv.URL+"/v1", "k", "m")
		if err := send(t, c, nil, stream); err != nil {
			t.Fatal(err)
		}
		n := srv.count()
		if _, err := c.Generation(t.Context(), "x"); !errors.Is(err, ErrNoGenerationAPI) || srv.count() != n {
			t.Errorf("stream=%v: err %v, %d requests after the chat", stream, err, srv.count()-n)
		}
	}
}

// An openrouter.ai host is OpenRouter whatever a header claimed; elsewhere the
// corrallm root is the base less /v1, a mount prefix kept.
func TestGenerationURLPerAPI(t *testing.T) {
	for _, tc := range []struct {
		base, api, want string
	}{
		{"https://openrouter.ai/api/v1", GenerationOpenRouter, "https://openrouter.ai/api/v1/generation?id=g%2F1"},
		{"http://h:8080/v1", GenerationCorrallm, "http://h:8080/api/v1/generation?id=g%2F1"},
		{"http://h:8080/v1/", GenerationCorrallm, "http://h:8080/api/v1/generation?id=g%2F1"},
		{"http://h:8080", GenerationCorrallm, "http://h:8080/api/v1/generation?id=g%2F1"},
		{"http://h/llm/v1", GenerationCorrallm, "http://h/llm/api/v1/generation?id=g%2F1"},
	} {
		c := NewClient(tc.base, "k", "m")
		if got := c.generationURL(tc.api, "g/1"); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.base, tc.api, got, tc.want)
		}
	}
	c := NewClient("https://openrouter.ai/api/v1", "k", "m")
	c.Gateway = GatewayCorrallm
	if api := c.generationAPI(); api != GenerationOpenRouter {
		t.Errorf("openrouter.ai host with Gateway corrallm: %q", api)
	}
}
