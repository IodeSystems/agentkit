package llm

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// wireServer records every request's raw body and answers with reply.
type wireServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	paths  []string
}

func newWireServer(t *testing.T, reply func(w http.ResponseWriter, r *http.Request, body []byte)) *wireServer {
	t.Helper()
	s := &wireServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.bodies = append(s.bodies, b)
		s.paths = append(s.paths, r.URL.RequestURI())
		s.mu.Unlock()
		reply(w, r, b)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *wireServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.bodies)
}

func (s *wireServer) last() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) == 0 {
		return nil
	}
	return s.bodies[len(s.bodies)-1]
}

// refuse400 answers every request 400 with no body: the request bytes are
// captured and nothing is learned.
func refuse400(w http.ResponseWriter, _ *http.Request, _ []byte) {
	w.WriteHeader(http.StatusBadRequest)
}

// policyDialects are the five dialect shapes a data policy is judged in.
var policyDialects = map[string]func(string) *Client{
	"llamacpp":   func(u string) *Client { return NewClient(u, "k", "qwen") },
	"openai":     openaiClient,
	"openrouter": openrouterClient,
	"anthropic":  func(u string) *Client { return NewClient(u, "k", "claude-x") },
	"messages": func(u string) *Client {
		c := NewClient(u, "k", "claude-x")
		c.MessagesAPI = true
		return c
	},
}

// goldenUnset is the request bytes each dialect sent BEFORE ChatOpts.DataPolicy
// existed, captured from dev at 3b4827d with the same request (goldenOpts).
var goldenUnset = []struct {
	dialect string
	stream  bool
	body    string
}{
	{"llamacpp", false, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"qwen\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":false}"},
	{"llamacpp", true, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"qwen\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":true,\"stream_options\":{\"include_usage\":true}}"},
	{"openai", false, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"glm-5.3\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":false}"},
	{"openai", true, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"glm-5.3\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":true,\"stream_options\":{\"include_usage\":true}}"},
	{"openrouter", false, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"some/model\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":false}"},
	{"openrouter", true, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"some/model\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":true,\"stream_options\":{\"include_usage\":true}}"},
	{"anthropic", false, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"claude-x\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":false}"},
	{"anthropic", true, "{\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"model\":\"claude-x\",\"provider\":{\"only\":[\"deepinfra\"]},\"stream\":true,\"stream_options\":{\"include_usage\":true}}"},
	{"messages", false, "{\"model\":\"claude-x\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\",\"cache_control\":{\"type\":\"ephemeral\"}}]}]}"},
	{"messages", true, "{\"model\":\"claude-x\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"hi\",\"cache_control\":{\"type\":\"ephemeral\"}}]}],\"stream\":true}"},
}

func goldenOpts(p DataPolicy) *ChatOpts {
	return &ChatOpts{MaxTokens: 16, Provider: &ProviderRouting{Only: []string{"deepinfra"}}, DataPolicy: p}
}

var hiMsgs = []Message{{Role: "user", Content: "hi"}}

// send makes one chat call, streamed or not, and returns its error (a stream's
// first error chunk included).
func send(t *testing.T, c *Client, opts *ChatOpts, stream bool) error {
	t.Helper()
	return sendMsgs(t, c, hiMsgs, opts, stream)
}

func sendMsgs(t *testing.T, c *Client, msgs []Message, opts *ChatOpts, stream bool) error {
	t.Helper()
	if !stream {
		_, err := c.ChatWithOpts(t.Context(), msgs, nil, opts)
		return err
	}
	ch, err := c.ChatStream(t.Context(), msgs, nil, opts)
	if err != nil {
		return err
	}
	var first error
	for chunk := range ch {
		if e := chunk.Err(); e != nil && first == nil {
			first = e
		}
	}
	return first
}

func TestUnsetDataPolicyIsByteIdenticalToBefore(t *testing.T) {
	for _, g := range goldenUnset {
		srv := newWireServer(t, refuse400)
		c := policyDialects[g.dialect](srv.URL)
		_ = send(t, c, goldenOpts(DataPolicyUnset), g.stream)
		if got := string(srv.last()); got != g.body {
			t.Errorf("%s stream=%v:\n got %s\nwant %s", g.dialect, g.stream, got, g.body)
		}
	}
}

// wantProvider decodes the provider object a body carried.
func providerSent(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var b map[string]any
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatalf("body: %v", err)
	}
	p, _ := b["provider"].(map[string]any)
	return p
}

func TestOpenRouterMergesZDRAndDataCollectionIntoProvider(t *testing.T) {
	no := false
	yes := true
	cases := []struct {
		name   string
		client DataPolicy
		opts   *ChatOpts
		want   string // the provider object's JSON
	}{
		{"zdr into a pin", "", goldenOpts(DataPolicyZDR),
			`{"only":["deepinfra"],"data_collection":"deny","zdr":true}`},
		{"no-train sets only data_collection", "", goldenOpts(DataPolicyNoTrain),
			`{"only":["deepinfra"],"data_collection":"deny"}`},
		{"no provider at all", "", &ChatOpts{DataPolicy: DataPolicyZDR},
			`{"data_collection":"deny","zdr":true}`},
		{"host allow is tightened", "", &ChatOpts{DataPolicy: DataPolicyNoTrain, Provider: &ProviderRouting{DataCollection: "allow"}},
			`{"data_collection":"deny"}`},
		{"host zdr false is tightened", "", &ChatOpts{DataPolicy: DataPolicyZDR, Provider: &ProviderRouting{ZDR: &no}},
			`{"data_collection":"deny","zdr":true}`},
		{"host zdr true kept under no-train", "", &ChatOpts{DataPolicy: DataPolicyNoTrain, Provider: &ProviderRouting{ZDR: &yes}},
			`{"data_collection":"deny","zdr":true}`},
		{"host deny kept with no policy", "", &ChatOpts{Provider: &ProviderRouting{DataCollection: "deny"}},
			`{"data_collection":"deny"}`},
		{"client default applies", DataPolicyZDR, &ChatOpts{},
			`{"data_collection":"deny","zdr":true}`},
		{"opts cannot loosen the client", DataPolicyZDR, &ChatOpts{DataPolicy: DataPolicyNoTrain},
			`{"data_collection":"deny","zdr":true}`},
		{"opts tighten the client", DataPolicyNoTrain, &ChatOpts{DataPolicy: DataPolicyZDR},
			`{"data_collection":"deny","zdr":true}`},
	}
	for _, tc := range cases {
		srv := newWireServer(t, refuse400)
		c := openrouterClient(srv.URL)
		c.DataPolicy = tc.client
		var before string
		if tc.opts.Provider != nil {
			b, _ := json.Marshal(tc.opts.Provider)
			before = string(b)
		}
		_ = send(t, c, tc.opts, false)
		got, _ := json.Marshal(providerSent(t, srv.last()))
		// Compare as decoded objects: map order is not the struct's.
		var g, w any
		_ = json.Unmarshal(got, &g)
		_ = json.Unmarshal([]byte(tc.want), &w)
		gj, _ := json.Marshal(g)
		wj, _ := json.Marshal(w)
		if string(gj) != string(wj) {
			t.Errorf("%s: provider %s, want %s", tc.name, gj, wj)
		}
		if tc.opts.Provider != nil {
			after, _ := json.Marshal(tc.opts.Provider)
			if string(after) != before {
				t.Errorf("%s: opts.Provider mutated: %s -> %s", tc.name, before, after)
			}
		}
	}
}

func TestDataPolicyRefusedBeforeSendOnDialectsWithoutAFlag(t *testing.T) {
	for _, name := range []string{"llamacpp", "openai", "anthropic", "messages"} {
		for _, p := range []DataPolicy{DataPolicyNoTrain, DataPolicyZDR} {
			for _, stream := range []bool{false, true} {
				srv := newWireServer(t, refuse400)
				c := policyDialects[name](srv.URL)
				err := send(t, c, goldenOpts(p), stream)
				if !errors.Is(err, ErrDataPolicyUnsupported) {
					t.Errorf("%s %s stream=%v: err %v, want ErrDataPolicyUnsupported", name, p, stream, err)
				}
				if n := srv.count(); n != 0 {
					t.Errorf("%s %s stream=%v: server saw %d requests, want 0", name, p, stream, n)
				}
			}
		}
	}
}

// A proxy in front of OpenRouter detects as llamacpp by its address: refused
// until the host names the dialect.
func TestProxyInFrontOfOpenRouterFailsClosedUntilNamed(t *testing.T) {
	srv := newWireServer(t, refuse400)
	c := NewClient(srv.URL, "k", "some/model")
	c.DataPolicy = DataPolicyZDR
	if err := send(t, c, &ChatOpts{}, false); !errors.Is(err, ErrDataPolicyUnsupported) || srv.count() != 0 {
		t.Fatalf("unnamed proxy: err %v, %d requests", err, srv.count())
	}
	c.SetReasoningDialect(DialectOpenRouter)
	_ = send(t, c, &ChatOpts{}, false)
	if p := providerSent(t, srv.last()); p["zdr"] != true {
		t.Fatalf("named: provider %v", p)
	}
}

func TestAccountZDRSendsAndOnlyOpenAIGetsStoreFalse(t *testing.T) {
	for _, g := range goldenUnset {
		srv := newWireServer(t, refuse400)
		c := policyDialects[g.dialect](srv.URL)
		c.AccountZDR = true
		if err := send(t, c, goldenOpts(DataPolicyZDR), g.stream); errors.Is(err, ErrDataPolicyUnsupported) {
			t.Fatalf("%s: refused with AccountZDR: %v", g.dialect, err)
		}
		got := string(srv.last())
		switch g.dialect {
		case "openai":
			var b map[string]any
			_ = json.Unmarshal(srv.last(), &b)
			if b["store"] != false {
				t.Errorf("openai: store %v, want false: %s", b["store"], got)
			}
			delete(b, "store")
			var w map[string]any
			_ = json.Unmarshal([]byte(g.body), &w)
			bj, _ := json.Marshal(b)
			wj, _ := json.Marshal(w)
			if string(bj) != string(wj) {
				t.Errorf("openai: beyond store the body changed:\n got %s\nwant %s", bj, wj)
			}
		case "openrouter":
			if p := providerSent(t, srv.last()); p["zdr"] != true {
				t.Errorf("openrouter: provider %v", p)
			}
		default:
			// No field to carry it: the request is the Unset bytes.
			if got != g.body {
				t.Errorf("%s stream=%v: got %s, want the unset bytes %s", g.dialect, g.stream, got, g.body)
			}
		}
	}
}

func TestZDRRefusesFeaturesThatRetainDataEvenWithAccountZDR(t *testing.T) {
	file := []Message{{Role: "user", Parts: []ContentPart{{Type: "file", File: &FileRef{FileID: "file-1"}}}}}
	for _, name := range []string{"openrouter", "openai", "messages"} {
		srv := newWireServer(t, refuse400)
		c := policyDialects[name](srv.URL)
		c.AccountZDR = true
		if err := sendMsgs(t, c, hiMsgs, &ChatOpts{DataPolicy: DataPolicyZDR, Batch: true}, false); !errors.Is(err, ErrDataPolicyUnsupported) {
			t.Errorf("%s batch: err %v", name, err)
		}
		if err := sendMsgs(t, c, file, &ChatOpts{DataPolicy: DataPolicyZDR}, false); !errors.Is(err, ErrDataPolicyUnsupported) {
			t.Errorf("%s file_id: err %v", name, err)
		}
		if n := srv.count(); n != 0 {
			t.Errorf("%s: %d requests, want 0", name, n)
		}
		// NoTrain does not refuse them.
		_ = sendMsgs(t, c, hiMsgs, &ChatOpts{DataPolicy: DataPolicyNoTrain, Batch: true}, false)
		if srv.count() == 0 {
			t.Errorf("%s: no-train batch was refused", name)
		}
	}
}

func TestUnknownDataPolicyIsRefused(t *testing.T) {
	srv := newWireServer(t, refuse400)
	c := openrouterClient(srv.URL)
	c.AccountZDR = true
	if err := send(t, c, &ChatOpts{DataPolicy: "zdr-ish"}, false); !errors.Is(err, ErrDataPolicyUnsupported) || srv.count() != 0 {
		t.Fatalf("err %v, %d requests", err, srv.count())
	}
}

func TestClientDataPolicyGatesNonChatRequests(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		_, _ = io.WriteString(w, `{"data":[{"embedding":[1]}],"text":"x","tokens":[1]}`)
	})
	c := openrouterClient(srv.URL)
	c.DataPolicy = DataPolicyNoTrain
	if _, err := c.Embed(t.Context(), "e", []string{"a"}); !errors.Is(err, ErrDataPolicyUnsupported) {
		t.Errorf("embed: %v", err)
	}
	if _, err := c.Transcribe(t.Context(), "w", "a.wav", []byte("x")); !errors.Is(err, ErrDataPolicyUnsupported) {
		t.Errorf("transcribe: %v", err)
	}
	// The context probe is a chat request: refused where a chat is (a plain
	// endpoint), sent with the fields where they are honoured
	// (TestContextProbeCarriesThePolicyFieldsWhereHonoured).
	plain := NewClient(srv.URL, "k", "m")
	plain.DataPolicy = DataPolicyNoTrain
	if _, err := plain.DiscoverContext(t.Context()); !errors.Is(err, ErrDataPolicyUnsupported) {
		t.Errorf("discover context: %v", err)
	}
	if _, ok := c.CountTokens(t.Context(), "abc"); ok {
		t.Errorf("tokenize counted under a policy")
	}
	if n := srv.count(); n != 0 {
		t.Fatalf("server saw %d requests, want 0", n)
	}
	c.AccountZDR = true
	if _, err := c.Embed(t.Context(), "e", []string{"a"}); err != nil {
		t.Errorf("embed with AccountZDR: %v", err)
	}
	if srv.count() != 1 {
		t.Errorf("embed with AccountZDR sent %d", srv.count())
	}
}

// openRouterDataPolicy404 is the reported wording of OpenRouter's refusal.
const openRouterDataPolicy404 = `{"error":{"message":"No endpoints found matching your data policy (Zero data retention). Configure: https://openrouter.ai/settings/privacy","code":404}}`

func TestDataPolicyRefusalIsTypedNotRetriedNotLearned(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, openRouterDataPolicy404)
		})
		c := openrouterClient(srv.URL)
		learned := 0
		c.OnLearn = func(Learned) { learned++ }
		var routes []error
		c.OnRoute = func(_ Route, err error) { routes = append(routes, err) }
		err := send(t, c, goldenOpts(DataPolicyZDR), stream)
		var dp *DataPolicyError
		if !errors.As(err, &dp) {
			t.Fatalf("stream=%v: err %v, want *DataPolicyError", stream, err)
		}
		if dp.Asked != DataPolicyZDR || dp.Status != 404 || dp.Route == nil || dp.Route.Status != 404 {
			t.Errorf("stream=%v: %+v", stream, dp)
		}
		if n := srv.count(); n != 1 {
			t.Errorf("stream=%v: %d requests, want 1 (no resend)", stream, n)
		}
		if learned != 0 || len(c.Capabilities().Facts) != 0 {
			t.Errorf("stream=%v: learned %d facts: %v", stream, learned, c.Capabilities().Facts)
		}
		if TransientUpstream(err) {
			t.Errorf("stream=%v: classed transient", stream)
		}
		if len(routes) != 1 || !errors.As(routes[0], &dp) {
			t.Errorf("stream=%v: OnRoute heard %v", stream, routes)
		}
	}
	// The match is narrow: another 404 is an ordinary error.
	if _, ok := dataPolicyRefusal(404, `{"error":{"message":"No endpoints found for some/model"}}`); ok {
		t.Fatal("dataPolicyRefusal matched a plain 404")
	}
	if _, ok := dataPolicyRefusal(500, openRouterDataPolicy404); ok {
		t.Fatal("dataPolicyRefusal matched a 500")
	}
	if r, ok := dataPolicyRefusal(404, openRouterDataPolicy404); !ok || r != "" {
		t.Fatal("dataPolicyRefusal missed OpenRouter's 404")
	}
}

// ZDR rests on OpenRouter honoring `provider.zdr`, so the gate trusts the
// address's HOST, not a substring: a proxy whose path or hostname merely
// contains "openrouter" is refused before a byte is sent; openrouter.ai and its
// subdomains, or a dialect named by the host, pass.
func TestZDRGateTrustsTheOpenRouterHostNotASubstring(t *testing.T) {
	msgs := []Message{{Role: "user", Content: "hi"}}
	zdr := &ChatOpts{DataPolicy: DataPolicyZDR}
	for _, u := range []string{
		"http://127.0.0.1/litellm/openrouter/v1",
		"https://openrouter.ai.evil.example/api/v1",
		"https://evilopenrouter.ai/api/v1",
		"https://openrouter.ai@evil.example/api/v1",
		"https://evil.example/openrouter.ai/api/v1",
	} {
		c := NewClient(u, "k", "some/model")
		if c.dialect() != DialectOpenRouter {
			t.Errorf("%s: reasoning dialect %q; detection was meant to stay as it was", u, c.dialect())
		}
		if err := c.checkChatPolicy(msgs, zdr); !errors.Is(err, ErrDataPolicyUnsupported) {
			t.Errorf("%s: err %v, want refused", u, err)
		}
		if _, err := c.Generation(t.Context(), "gen-1"); !errors.Is(err, ErrNoGenerationAPI) {
			t.Errorf("%s: Generation err %v, want ErrNoGenerationAPI", u, err)
		}
	}
	for _, u := range []string{"https://openrouter.ai/api/v1", "https://OpenRouter.AI./api/v1", "https://eu.openrouter.ai:443/api/v1"} {
		if err := NewClient(u, "k", "some/model").checkChatPolicy(msgs, zdr); err != nil {
			t.Errorf("%s: err %v, want allowed", u, err)
		}
	}
	c := NewClient("http://127.0.0.1/litellm/v1", "k", "some/model")
	c.SetReasoningDialect(DialectOpenRouter)
	if err := c.checkChatPolicy(msgs, zdr); err != nil {
		t.Errorf("named dialect: err %v, want allowed", err)
	}
	c = NewClient("https://openrouter.ai/api/v1", "k", "some/model")
	c.SetReasoningDialect(DialectLlamaCpp)
	if err := c.checkChatPolicy(msgs, zdr); !errors.Is(err, ErrDataPolicyUnsupported) {
		t.Errorf("openrouter host named llamacpp: err %v, want refused", err)
	}
}
