package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A 400 that says the prompt does not fit is typed, carries the endpoint's own
// counts, and is sent once: the same bytes fail the same way.
func TestContextOverflow400IsTypedWithCounts(t *testing.T) {
	for name, tc := range map[string]struct {
		status         int
		body           string
		prompt, window int
	}{
		"llama.cpp":              {400, `{"error":{"code":400,"message":"request (89653 tokens) exceeds the available context size (86016 tokens), try increasing it","type":"exceed_context_size_error","n_prompt_tokens":89653,"n_ctx":86016}}`, 89653, 86016},
		"llama.cpp message only": {400, `{"error":{"code":400,"message":"request (89653 tokens) exceeds the available context size (86016 tokens), try increasing it","type":"exceed_context_size_error"}}`, 89653, 86016},
		"openai":                 {400, `{"error":{"message":"This model's maximum context length is 128000 tokens. However, your messages resulted in 130512 tokens. Please reduce the length of the messages.","type":"invalid_request_error","param":"messages","code":"context_length_exceeded"}}`, 130512, 128000},
		"vllm":                   {400, `{"object":"error","message":"This model's maximum context length is 4096 tokens. However, you requested 5000 tokens (4000 in the messages, 1000 in the completion).","type":"BadRequestError","code":400}`, 4000, 4096},
		"anthropic":              {400, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 208310 tokens > 200000 maximum"}}`, 208310, 200000},
		"basalt":                 {400, `{"error": {"type": "invalid_request_error", "message": "request exceeds the context window: prompt (98347 tokens) + max tokens (32768) exceeds the context (131072); requests are never truncated. Send a smaller max_tokens (at most 32717 here)"}}`, 98347, 131072},
		"basalt no room":         {400, `{"error": {"type": "invalid_request_error", "message": "request exceeds the context window: prompt (131000 tokens) leaves no room to answer in the context (131072); requests are never truncated"}}`, 131000, 131072},
		"llama.cpp larger":       {400, `{"error":{"code":400,"message":"input (90000 tokens) is larger than the max context size (86016 tokens). skipping","type":"exceed_context_size_error"}}`, 90000, 86016},
		"vllm model length":      {400, `{"object":"error","message":"The decoder prompt (length 5000) is longer than the maximum model length of 4096. Make sure that ` + "`max_model_len`" + ` is no smaller than the number of text tokens.","type":"BadRequestError","param":null,"code":400}`, 5000, 4096},
		"vllm model length +1":   {400, `{"object":"error","message":"The decoder prompt (length 4096) plus the number of requested output tokens (at least 1) is longer than the maximum model length of 4096. Make sure that ` + "`max_model_len`" + ` is no smaller than the number of text tokens (prompt + requested output tokens).","type":"BadRequestError","code":400}`, 4096, 4096},
		"sglang":                 {400, `{"object":"error","message":"Requested token count exceeds the model's maximum context length. You requested a total of 140000 tokens: 130000 tokens from the input messages and 10000 tokens for the completion.","type":"BadRequestError","code":400}`, 0, 0},
		"sglang older":           {400, `{"object":"error","message":"The input (140000 tokens) is longer than the model's context length (131072 tokens).","type":"BadRequestError","code":400}`, 0, 0},
		"413 no counts":          {413, `{"error":{"code":"context_length_exceeded","message":"too big"}}`, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var hits int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt64(&hits, 1)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := NewClient(srv.URL, "k", "m").Chat(context.Background(), []Message{{Role: "user", Content: "x"}}, nil)
			var tl *InputTooLargeError
			if !errors.As(err, &tl) {
				t.Fatalf("want *InputTooLargeError, got %T: %v", err, err)
			}
			if tl.Status != tc.status || tl.PromptTokens != tc.prompt || tl.ContextTokens != tc.window {
				t.Errorf("got status %d prompt %d window %d, want %d %d %d",
					tl.Status, tl.PromptTokens, tl.ContextTokens, tc.status, tc.prompt, tc.window)
			}
			if n := atomic.LoadInt64(&hits); n != 1 {
				t.Errorf("made %d attempts; an overflow must not be resent unchanged", n)
			}
		})
	}
}

// Other 400s stay untyped.
func TestOrdinary400IsNotAnOverflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"tools[0].function.name is required","type":"invalid_request_error"}}`))
	}))
	defer srv.Close()
	_, err := NewClient(srv.URL, "k", "m").Chat(context.Background(), []Message{{Role: "user", Content: "x"}}, nil)
	var tl *InputTooLargeError
	if err == nil || errors.As(err, &tl) {
		t.Fatalf("a schema 400 is not an overflow: %v", err)
	}
}

// bodyIsInputTooLarge matches each server's own wording of "the request does
// not fit", case-insensitively, and nothing that merely mentions tokens or
// limits: a rate limit or an output cap is not the caller's input being too big.
func TestBodyIsInputTooLarge(t *testing.T) {
	for body, want := range map[string]bool{
		// basalt, both refusals verbatim (serve/prompt.py)
		`{"error": {"type": "invalid_request_error", "message": "request exceeds the context window: prompt (98347 tokens) + max tokens (32768) exceeds the context (131072); requests are never truncated. Send a smaller max_tokens (at most 32717 here), or start the server with --fit-max-tokens"}}`: true,
		`request exceeds the context window: prompt (131000 tokens) leaves no room to answer in the context (131072); requests are never truncated`:                                                                                                                                                       true,
		`REQUEST EXCEEDS THE CONTEXT WINDOW`: true,
		// llama.cpp
		`request (89653 tokens) exceeds the available context size (86016 tokens), try increasing it`:               true,
		`input (14969 tokens) is too large to process. increase the physical batch size (current batch size: 8192)`: true,
		`input (90000 tokens) is larger than the max context size (86016 tokens). skipping`:                         true,
		// vLLM
		`The decoder prompt (length 5000) is longer than the maximum model length of 4096.`:                                                      true,
		`This model's maximum context length is 4096 tokens. However, you requested 5000 tokens (4000 in the messages, 1000 in the completion).`: true,
		// SGLang
		`Requested token count exceeds the model's maximum context length. You requested a total of 140000 tokens`: true,
		`The input (140000 tokens) is longer than the model's context length (131072 tokens).`:                     true,
		// OpenAI, Anthropic
		`{"error":{"code":"context_length_exceeded"}}`:       true,
		`prompt is too long: 208310 tokens > 200000 maximum`: true,
		// negatives
		``: false,
		`Rate limit reached for gpt-4o in organization org-x on tokens per min (TPM): Limit 30000, Used 29000, Requested 2000.`: false,
		`max_tokens is too large: 200000. This model supports at most 16384 completion tokens, whereas you provided 200000.`:    false,
		`Invalid 'messages[0].content': string too long. Expected a string with maximum length 10485760`:                        false,
		`tools[0].function.name is required`:        false,
		`the server is overloaded, try again later`: false,
		`'max_tokens' must be at least 1, got 0.`:   false,
	} {
		if got := bodyIsInputTooLarge(body); got != want {
			t.Errorf("bodyIsInputTooLarge(%q) = %v, want %v", body, got, want)
		}
	}
}
