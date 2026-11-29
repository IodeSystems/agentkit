package llm

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// usage_maxtokens_test.go — Usage.MaxTokens is the output cap that went on the
// wire. A host reading a finish_reason "length" uses it to tell the output cap
// from the context window, so a wrong value (the caller's ask instead of the
// clamped one, or 0 where the shim sent a default) sends it down the wrong fix.

// maxTokensUsage runs one call (streamed or not) against an OpenAI-shaped fake
// and returns what OnUsage saw.
func maxTokensUsage(t *testing.T, c *Client, opts *ChatOpts, stream bool) Usage {
	t.Helper()
	var got []Usage
	c.OnUsage = func(u Usage) { got = append(got, u) }
	msgs := []Message{{Role: "user", Content: "x"}}
	if stream {
		ch, err := c.ChatStream(context.Background(), msgs, nil, opts)
		if err != nil {
			t.Fatal(err)
		}
		for range ch {
		}
	} else if _, err := c.ChatWithOpts(context.Background(), msgs, nil, opts); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("OnUsage called %d times, want 1", len(got))
	}
	return got[0]
}

// openaiFake answers a streamed request with SSE and a plain one with JSON,
// both ending in finish_reason "length".
func openaiFake(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"hi"},"finish_reason":"length"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestUsageMaxTokensIsTheExplicitCap(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := NewClient(openaiFake(t), "k", "m")
		u := maxTokensUsage(t, c, &ChatOpts{MaxTokens: 777}, stream)
		if u.MaxTokens != 777 || u.FinishReason != "length" {
			t.Errorf("stream=%v: MaxTokens %d finish %q, want 777 length", stream, u.MaxTokens, u.FinishReason)
		}
	}
}

func TestUsageMaxTokensIsTheClampedCapNotTheAsk(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := openaiClient(openaiFake(t))
		c.SetCapabilities(Capabilities{Facts: map[string]Fact{CapLimitsOutput: fact("1000", SourceRefused)}})
		u := maxTokensUsage(t, c, &ChatOpts{MaxTokens: 5000}, stream)
		if u.MaxTokens != 1000 {
			t.Errorf("stream=%v: MaxTokens %d, want the learned limit 1000", stream, u.MaxTokens)
		}
	}
}

func TestUsageMaxTokensZeroWhenNoneSent(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := NewClient(openaiFake(t), "k", "m")
		if u := maxTokensUsage(t, c, nil, stream); u.MaxTokens != 0 {
			t.Errorf("stream=%v: MaxTokens %d, want 0 (server's own limit)", stream, u.MaxTokens)
		}
	}
}

// The Messages API path: the shim fills in a default the caller never set. The
// test compares Usage.MaxTokens with what the fake endpoint RECEIVED, so it
// fails if the shim changes its defaults and wireMaxTokens does not follow.
func TestUsageMaxTokensMessagesAPIDefaultMatchesWhatTheShimSent(t *testing.T) {
	events := []string{evStart,
		`{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":7}}`, evStop}
	for _, tc := range []struct {
		name string
		opts *ChatOpts
	}{{"default", nil}, {"explicit", &ChatOpts{MaxTokens: 123}}} {
		c, got := fakeMessages(t, events...)
		u := maxTokensUsage(t, c, tc.opts, true)
		wire, _ := (*got)["max_tokens"].(float64)
		if wire == 0 || u.MaxTokens != int(wire) {
			t.Errorf("%s: Usage.MaxTokens %d, wire max_tokens %v", tc.name, u.MaxTokens, wire)
		}
	}
}
