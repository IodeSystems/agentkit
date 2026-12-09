package llm

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A context refusal that arrives INSIDE a 200 stream is the same condition as
// the 400 before it, and must reach the caller as the same type with the same
// counts, or a host's shrink-and-resend never runs. The payloads are the
// servers' own (sources cited per case); nothing here is retried, before or
// after output, because the same bytes fail the same way.
func TestStreamContextRefusalIsInputTooLarge(t *testing.T) {
	const (
		partial  = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n"
		partTool = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"pa\"}}]}}]}\n\n"
		// basalt serve/handler.py _stream_error and the chat-completions
		// `except ValueError` after the stream started: {"error": {type
		// server_error, message}} then [DONE]; message from serve/prompt.py.
		basaltOverflow = "data: {\"error\": {\"type\": \"server_error\", \"message\": \"request exceeds the context window: prompt (98347 tokens) + max tokens (32768) exceeds the context (131072); requests are never truncated. Send a smaller max_tokens (at most 32717 here), or start the server with --fit-max-tokens\"}}\n\ndata: [DONE]\n\n"
		basaltNoRoom   = "data: {\"error\": {\"type\": \"server_error\", \"message\": \"request exceeds the context window: prompt (131000 tokens) leaves no room to answer in the context (131072); requests are never truncated\"}}\n\ndata: [DONE]\n\n"
		// llama.cpp tools/server: format_error -> format_oai_sse({"error":
		// result.to_json()}); server_task_result_error adds n_prompt_tokens
		// and n_ctx for ERROR_TYPE_EXCEED_CONTEXT_SIZE. No [DONE] after it.
		llamaAvailable = "data: {\"error\":{\"code\":400,\"message\":\"request (89653 tokens) exceeds the available context size (86016 tokens), try increasing it\",\"type\":\"exceed_context_size_error\",\"n_prompt_tokens\":89653,\"n_ctx\":86016}}\n\n"
		llamaLarger    = "data: {\"error\":{\"code\":400,\"message\":\"input (90000 tokens) is larger than the max context size (86016 tokens). skipping\",\"type\":\"exceed_context_size_error\",\"n_prompt_tokens\":90000,\"n_ctx\":86016}}\n\n"
		// llama.cpp's batch overflow is ERROR_TYPE_SERVER, code 500: the
		// transient-looking code must not buy it a resend.
		llamaBatch = "data: {\"error\":{\"code\":500,\"message\":\"input (5000 tokens) is too large to process. increase the physical batch size (current batch size: 2048)\",\"type\":\"server_error\"}}\n\n"
	)
	cases := []struct {
		name             string
		body             string
		status           int
		prompt, window   int
		text             string
		partialToolCalls int
	}{
		{"basalt overflow before output", basaltOverflow, 200, 98347, 131072, "", 0},
		{"basalt no room after content", partial + basaltNoRoom, 200, 131000, 131072, "partial", 0},
		{"llama.cpp available context", llamaAvailable, 400, 89653, 86016, "", 0},
		{"llama.cpp larger than max, after content", partial + llamaLarger, 400, 90000, 86016, "partial", 0},
		{"llama.cpp physical batch, code 500", llamaBatch, 500, 0, 0, "", 0},
		{"refusal mid tool call keeps the partial call", partTool + basaltOverflow, 200, 98347, 131072, "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastBackoff(t)
			var hits atomic.Int32
			srv := sseServer(t, &hits, tc.body, okStream)
			text, errs := drainStream(t, NewClient(srv.URL, "", "m"))
			if hits.Load() != 1 {
				t.Errorf("hits = %d; want 1 (a context refusal is never resent)", hits.Load())
			}
			if text != tc.text {
				t.Errorf("text = %q; want %q (content already streamed stays delivered)", text, tc.text)
			}
			if len(errs) != 1 {
				t.Fatalf("error chunks = %d; want 1", len(errs))
			}
			chunk := errs[0]
			var tl *InputTooLargeError
			if !errors.As(chunk.Err(), &tl) {
				t.Fatalf("Err() = %T %v; want *InputTooLargeError", chunk.Err(), chunk.Err())
			}
			if tl != chunk.InputTooLarge {
				t.Errorf("Err() is not the chunk's InputTooLarge")
			}
			if tl.Status != tc.status || tl.PromptTokens != tc.prompt || tl.ContextTokens != tc.window {
				t.Errorf("status/prompt/window = %d/%d/%d; want %d/%d/%d",
					tl.Status, tl.PromptTokens, tl.ContextTokens, tc.status, tc.prompt, tc.window)
			}
			var se *StreamError
			if !errors.As(chunk.Err(), &se) || se != chunk.StreamErr || tl.Stream != se {
				t.Errorf("the refusal does not unwrap to the chunk's *StreamError")
			}
			if len(chunk.PartialToolCalls) != tc.partialToolCalls {
				t.Errorf("partial tool calls = %d; want %d", len(chunk.PartialToolCalls), tc.partialToolCalls)
			}
		})
	}
}

// Other in-stream errors keep their old type and retry policy: only a context
// refusal is reclassified.
func TestStreamErrorOtherThanContextIsNotInputTooLarge(t *testing.T) {
	cases := []struct {
		name string
		body string
		hits int32
	}{
		{"400 bad input", badReqErr, 1},
		{"basalt engine died", "data: {\"error\": {\"type\": \"server_error\", \"message\": \"the engine died: exit status 1\"}}\n\ndata: [DONE]\n\n", 1},
		{"output max_tokens too large", "data: {\"error\":{\"code\":400,\"message\":\"max_tokens must be at most 8192\",\"type\":\"invalid_request_error\"}}\n\n", 1},
		{"transient 502 after content", contErr, 1},
		{"transient 502 before content is still retried", errEvent, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastBackoff(t)
			var hits atomic.Int32
			srv := sseServer(t, &hits, tc.body, okStream)
			_, errs := drainStream(t, NewClient(srv.URL, "", "m"))
			if hits.Load() != tc.hits {
				t.Errorf("hits = %d; want %d", hits.Load(), tc.hits)
			}
			for _, chunk := range errs {
				var tl *InputTooLargeError
				if chunk.InputTooLarge != nil || errors.As(chunk.Err(), &tl) {
					t.Errorf("%q typed as InputTooLargeError", chunk.Error)
				}
			}
		})
	}
}

// The Messages API path: basalt's /v1/messages stream error is Anthropic's own
// `event: error` shape; the shim rewrites it to an OpenAI error event, and the
// same classifier types it.
func TestMessagesAPI_StreamContextRefusalIsInputTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message_start\ndata: %s\n\n", evStart)
		fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n")
		fmt.Fprint(w, "event: error\ndata: {\"type\": \"error\", \"error\": {\"type\": \"server_error\", \"message\": \"request exceeds the context window: prompt (98347 tokens) + max tokens (32768) exceeds the context (131072); requests are never truncated\"}}\n\n")
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL+"/v1", "k", "claude-opus-5-5")
	c.MessagesAPI = true
	var text string
	var tl *InputTooLargeError
	for _, chunk := range msgChunks(t, c, []Message{{Role: "user", Content: "go"}}, nil) {
		text += chunk.Content
		if chunk.Error != "" && !errors.As(chunk.Err(), &tl) {
			t.Fatalf("Err() = %T %v; want *InputTooLargeError", chunk.Err(), chunk.Err())
		}
	}
	if tl == nil || tl.PromptTokens != 98347 || tl.ContextTokens != 131072 {
		t.Fatalf("refusal = %+v; want 98347/131072", tl)
	}
	if text != "partial" {
		t.Errorf("text = %q; want partial", text)
	}
}
