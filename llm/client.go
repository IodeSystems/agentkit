// Package llm is the OpenAI-compatible streaming chat client every
// agent role's Turn loop uses to reach the LLM. It supports streaming
// + non-streaming completions, tool calling via ToolDef / ToolCall,
// and per-call options through ChatOpts (notably ToolChoice for
// forcing a typed terminal tool). StreamChunk carries one token at a
// time plus the final Usage report; StreamChunkToSSE formats those
// for SSE relay to UI consumers.
package llm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	shim "github.com/iodesystems/openai-claude-api-shim"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Message represents a chat message in the OpenAI-compatible format.
//
// Content is the plain-text body — the overwhelmingly common case, and the wire
// shape is a bare string. For MULTIMODAL input (a vision model reading an
// image — e.g. OCR), set Parts instead: when Parts is non-empty it OWNS the
// "content" field, which marshals as OpenAI's array-of-parts shape
// ([{type:text,...},{type:image_url,...}]) and Content is ignored. The string
// path is left byte-for-byte unchanged so every existing caller is unaffected.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Name    string `json:"name,omitempty"`
	// Parts, when non-empty, replaces Content with a multimodal content array
	// (text + image, audio, video or file parts). Send-only: responses are always plain text, so this
	// is never populated on a decoded reply. Tagged "-" — MarshalJSON emits it
	// under "content" itself.
	Parts []ContentPart `json:"-"`
	// ToolCalls carries an assistant message's requested tool calls, so a
	// reconstructed conversation replays a valid assistant(tool_calls) →
	// tool(tool_call_id) structure instead of orphan tool messages.
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	// ToolCallID links a role="tool" result back to the assistant tool call
	// that produced it (OpenAI requires this correlation).
	ToolCallID string `json:"tool_call_id,omitempty"`

	// Reasoning and ReasoningOpaque are an ASSISTANT message's reasoning, sent
	// back so a thinking model does not re-derive its plan every request (see
	// replay.go). Reasoning is the text; ReasoningOpaque is the provider's own
	// record of it, kept verbatim: a JSON array in OpenRouter's
	// reasoning_details shape, which is also how the Claude Messages API's
	// thinking blocks (with their signatures) and redacted_thinking blocks
	// cross the shim. A reply read through this client carries both
	// (StreamChunk.ReasoningOpaque on the Done chunk, ChatResult).
	//
	// Tagged "-": the field and shape on the wire depend on the endpoint, so the
	// client writes them per dialect when it sends, and only on assistant
	// messages. Unset (the default), the request is byte-identical to one built
	// before these fields existed.
	Reasoning       string          `json:"-"`
	ReasoningOpaque json.RawMessage `json:"-"`
	// replay is what the client puts on the wire for the two fields above; set
	// by replayReasoning on a copy, never on a caller's message.
	replay *replayWire
}

// ContentPart is one element of a multimodal content array, in OpenAI's chat
// completions shape. Type names the one payload field that is set:
//
//	"text"        Text
//	"image_url"   ImageURL
//	"input_audio" InputAudio
//	"video_url"   VideoURL
//	"file"        File
//
// Which kinds a server reads is the server's business; agentkit sends what it is
// given. The Claude Messages API path refuses audio, video and any file that is
// not a PDF or text with an error wrapping ErrUnsupportedContent, before
// anything is sent. Other servers answer an unsupported part with their own 400.
// In a user message no kind is ever stripped on the way: a model that answers
// about media it never saw is worse than a refusal, and the fallback
// (transcribe, describe, caption) belongs to the host.
//
// A TOOL message is the one exception (toolmedia.go). Media there moves to a
// user message after the run of tool messages where the endpoint takes it only
// there, and is omitted where the endpoint takes it nowhere or the capability
// record says the model does not. An omitted part is replaced by a label naming
// it as not sent, so the model knows it did not see it — the rule's concern —
// and one tool's output does not fail the whole request.
type ContentPart struct {
	Type       string      `json:"type"`
	Text       string      `json:"text,omitempty"`
	ImageURL   *ImageURL   `json:"image_url,omitempty"`
	InputAudio *InputAudio `json:"input_audio,omitempty"`
	VideoURL   *VideoURL   `json:"video_url,omitempty"`
	File       *FileRef    `json:"file,omitempty"`
}

// ErrUnsupportedContent is wrapped by the error a request returns when the
// Claude Messages API cannot take one of its content parts (audio, video, a
// file that is neither PDF nor text, a file by id). Nothing was sent. Test with
// errors.Is to fall back. It is the shim's sentinel, re-exported so a host need
// not import the shim.
var ErrUnsupportedContent = shim.ErrUnsupportedContent

// InputAudio is an audio clip, OpenAI's input_audio. Data is BARE base64 — not a
// data: URI, unlike every other inline part. Format is the container: OpenAI
// takes "wav" or "mp3"; vLLM builds "data:audio/<format>;base64,…" from it, so
// it must be set (vllm/renderers/chat_utils/content_parser.py, parse_input_audio);
// llama.cpp ignores it and sniffs the bytes (tools/server/server-common.cpp,
// "don't need to validate format"; mp3, wav, flac via miniaudio).
type InputAudio struct {
	Data   string `json:"data"`
	Format string `json:"format"`
}

// VideoURL is a video clip: an http(s) URL or a data: URI
// ("data:video/mp4;base64,…"). OpenAI's chat completions and the Claude
// Messages API have no video input. The video_url shape is vLLM's
// (vllm/renderers/chat_utils/types.py, chat_message.py: part.video_url.url) and
// llama.cpp server takes it as an alias of its own input_video
// (tools/server/server-common.cpp oaicompat_content_load_media: "accept the
// OpenAI-style video_url key as an alias"; a data: URI must be data:video/…;
// ffmpeg decodes it). Verified against vLLM main b2094acc and llama.cpp
// master 6c01da62, 2026-11-06.
type VideoURL struct {
	URL string `json:"url"`
}

// FileRef is a document, OpenAI's file part. FileData is a data: URI
// ("data:application/pdf;base64,…"); FileID names a file uploaded to the
// provider's own store and is not portable between providers. OpenAI's chat
// completions take PDF only; the Claude Messages API takes PDF and text;
// OpenRouter parses PDFs with its file-parser plugin; llama.cpp server refuses a
// file part outright ("unsupported content[].type") — a corrallm in front of it
// converts a PDF to text or page images first.
type FileRef struct {
	Filename string `json:"filename,omitempty"`
	FileData string `json:"file_data,omitempty"`
	FileID   string `json:"file_id,omitempty"`
}

// ImageURL is an image reference: either an https URL or an inline data: URI
// ("data:image/png;base64,…"). Detail ("auto"|"low"|"high") is optional.
type ImageURL struct {
	URL    string `json:"url"`
	Detail string `json:"detail,omitempty"`
}

// TextPart builds a text content part.
func TextPart(text string) ContentPart { return ContentPart{Type: "text", Text: text} }

// ImagePart builds an image content part from a URL or data: URI.
func ImagePart(url string) ContentPart {
	return ContentPart{Type: "image_url", ImageURL: &ImageURL{URL: url}}
}

// ImageData builds an image content part from raw bytes, encoding them as a
// base64 data: URI with the given MIME type (e.g. "image/png"). This is the
// OCR path: rasterize/extract a page image, hand the bytes straight to a vision
// model without writing a temp file or hosting a URL.
func ImageData(mime string, raw []byte) ContentPart {
	uri := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)
	return ContentPart{Type: "image_url", ImageURL: &ImageURL{URL: uri}}
}

// AudioData builds an audio part from raw bytes. format is the container
// ("wav", "mp3"; OpenAI takes only those two, vLLM and llama.cpp more).
func AudioData(format string, raw []byte) ContentPart {
	return ContentPart{Type: "input_audio", InputAudio: &InputAudio{
		Data: base64.StdEncoding.EncodeToString(raw), Format: format}}
}

// VideoPart builds a video part from a URL or data: URI.
func VideoPart(url string) ContentPart {
	return ContentPart{Type: "video_url", VideoURL: &VideoURL{URL: url}}
}

// VideoData builds a video part from raw bytes as a base64 data: URI with the
// given MIME type (e.g. "video/mp4").
func VideoData(mime string, raw []byte) ContentPart {
	return VideoPart("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw))
}

// FileData builds a file part from raw bytes as a base64 data: URI. Only
// "application/pdf" is portable (see FileRef); the Messages API path also takes
// text/*. For text, a TextPart is the form every server reads.
func FileData(mime, filename string, raw []byte) ContentPart {
	return ContentPart{Type: "file", File: &FileRef{Filename: filename,
		FileData: "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)}}
}

// PDFData builds a PDF file part: FileData("application/pdf", filename, raw).
func PDFData(filename string, raw []byte) ContentPart {
	return FileData("application/pdf", filename, raw)
}

// MarshalJSON renders "content" as a bare string (Parts empty, the default) or
// as the multimodal array (Parts set). Everything else marshals normally.
func (m Message) MarshalJSON() ([]byte, error) {
	type alias Message // strip the custom marshaler to avoid recursion
	if len(m.Parts) == 0 {
		if m.replay == nil {
			return json.Marshal(alias(m))
		}
		return json.Marshal(struct {
			alias
			*replayWire
		}{alias(m), m.replay})
	}
	// Outer Content (array, depth 0) shadows alias.Content (string, depth 1).
	// A nil *replayWire marshals nothing.
	return json.Marshal(struct {
		alias
		*replayWire
		Content []ContentPart `json:"content"`
	}{alias: alias(m), replayWire: m.replay, Content: m.Parts})
}

// Citation is one citation the model attached to its reply, as the provider
// sends it (document_index, citation_text, start_char_index, end_char_index).
// A document_index names one of the document parts the request carried.
type Citation struct {
	DocumentIndex  int    `json:"document_index"`
	CitationText   string `json:"citation_text"`
	StartCharIndex int    `json:"start_char_index"`
	EndCharIndex   int    `json:"end_char_index"`
}

// ChatResult is a non-streaming chat completion. Content is the reply text
// (empty when the model answered only with tool calls); ToolCalls are the
// calls it made; Citations is the citation metadata the model attached — a
// field SEPARATE from Content, so a caller reads the text and the citations
// as distinct things. Citations is nil when the response carried none.
type ChatResult struct {
	Content   string
	ToolCalls []ToolCall
	Citations []Citation
	// Reasoning and ReasoningOpaque are the reply's reasoning, as
	// Message.Reasoning and Message.ReasoningOpaque take them: set both on the
	// assistant message to send them back.
	Reasoning       string
	ReasoningOpaque json.RawMessage
}

// ToolCall represents a tool call request from the LLM.
//
// Arguments is a STRING holding JSON, per the OpenAI spec — and per that same
// spec it is not guaranteed to be valid JSON, so every consumer must parse
// defensively (agent.Session refuses to dispatch a call it cannot parse).
// Marshalling keeps the string form, which is what a request must carry.
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// UnmarshalJSON accepts `arguments` as either the spec's JSON string or a bare
// JSON object, which some providers send instead.
//
// Without this, an object made the whole decode fail: the non-streaming path
// returned a decode error for the entire response, and the streaming path — which
// ignores unparseable events by design, since a provider may interleave shapes it
// does not recognise — dropped the chunk SILENTLY. Measured: zero tool calls, zero
// errors, no log. The turn saw a model that had said nothing, which is
// indistinguishable from a model that chose to say nothing.
func (tc *ToolCall) UnmarshalJSON(b []byte) error {
	var shadow struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"function"`
	}
	if err := json.Unmarshal(b, &shadow); err != nil {
		return err
	}
	tc.ID = shadow.ID
	tc.Type = shadow.Type
	tc.Function.Name = shadow.Function.Name
	tc.Function.Arguments = normalizeArgs(shadow.Function.Arguments)
	return nil
}

// normalizeArgs renders a wire `arguments` value as the JSON string the rest of
// the code works in.
//
// A JSON string is unquoted (its contents ARE the arguments, and in a stream it
// is one fragment of them). Anything else is taken verbatim as its own JSON —
// an off-spec provider sending the object directly. Absent and null both mean
// "no arguments", which is distinct from unparseable and must not be reported
// as a failure: a tool with no parameters legitimately has none.
func normalizeArgs(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	if s[0] == '"' {
		var out string
		if err := json.Unmarshal(raw, &out); err != nil {
			return "" // unreachable: raw came from a successful parse
		}
		return out
	}
	log.Printf("llm: provider sent tool-call arguments as %s, not the string the "+
		"OpenAI spec defines; accepting it verbatim", jsonShape(s))
	return s
}

// jsonShape names a JSON value's kind from its first byte, for the log above.
func jsonShape(s string) string {
	switch s[0] {
	case '{':
		return "an object"
	case '[':
		return "an array"
	case 't', 'f':
		return "a boolean"
	default:
		return "a number"
	}
}

// ToolDef describes a tool the LLM can call, matching the OpenAI tool format.
type ToolDef struct {
	Type     string `json:"type"`
	Function struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Parameters  any    `json:"parameters"`
		// Strict is the OpenAI strict-tools flag: the model must produce
		// arguments that validate against Parameters. A pointer so "unset" is
		// distinct from "false": an unset flag is not sent (the OpenAI body
		// carries no strict field), and the Claude path forwards it to the
		// Messages API's tool.strict, where a Sonnet 5.5 request needs it true.
		Strict *bool `json:"strict,omitempty"`
	} `json:"function"`
}

// StreamChunk is one token from the streaming response. The final
// chunk carries Usage (when the provider supports include_usage); all
// other fields will be zero on that chunk.
type StreamChunk struct {
	Content string
	// Reasoning is one delta of the model's reasoning text, when the provider
	// streams it apart from Content (llama.cpp and DeepSeek send
	// delta.reasoning_content; vLLM and OpenRouter send delta.reasoning). Empty
	// on a provider that hides its reasoning or sends none — which is not
	// evidence that no reasoning happened. Never part of Content, so a consumer
	// that ignores it sees exactly what it saw before.
	Reasoning string
	// ReasoningOpaque is the round's reasoning in the provider's own form,
	// merged from every delta.reasoning_details the stream carried (a JSON
	// array; see Message.ReasoningOpaque and mergeReasoningDetails). Set on
	// Done chunks only; nil when the stream carried none. Put it on the
	// assistant message to replay it.
	ReasoningOpaque json.RawMessage
	ToolCall        *ToolCall
	Done            bool
	// FinishReason is the choice's finish_reason, verbatim, on the Done chunk
	// of a round that sent one. NativeFinishReason is OpenRouter's
	// native_finish_reason (e.g. "MALFORMED_FUNCTION_CALL"). Both empty
	// otherwise. Unlike StopReason, they are the provider's words, not ours.
	FinishReason       string
	NativeFinishReason string
	Error              string
	// StreamErr is the parsed form of Error when the provider reported it as an
	// error event inside the 200 stream (code, type, metadata). Nil for every
	// other Error (read failure, truncation). Error stays set and starts with
	// the provider's message, so a consumer that reads only the string is
	// unchanged.
	StreamErr *StreamError
	// InputTooLarge is set beside StreamErr when that error event is a context
	// refusal (the endpoint says the prompt does not fit): the same
	// *InputTooLargeError, with counts, that a refusal before the stream gets.
	// Err() returns it, and it unwraps to StreamErr. Any content and tool
	// calls already sent in this stream stay sent; the refusal is the last
	// chunk, and the client does not resend.
	InputTooLarge *InputTooLargeError
	// Stall is the typed form of Error when the response went silent AFTER
	// output reached the caller (see StallError). Not retried: a resend would
	// regenerate the reply. Nil otherwise.
	Stall *StallError
	// RouteMismatch is set, with Error, when the reply names a provider
	// outside the request's pin (ChatOpts.Provider Only, or Order without
	// fallbacks). It is the stream's last chunk. Nil otherwise.
	RouteMismatch *RouteMismatchError
	// DataPolicy is set beside StreamErr when that error event is a
	// data-policy refusal (corrallm's reason zdr_unavailable): the same
	// *DataPolicyError a refusal before the stream gets. Err() returns it.
	// Not retried. Nil otherwise.
	DataPolicy *DataPolicyError
	Usage      *Usage

	// PartialToolCalls carries whatever tool-call arguments had accumulated
	// when an Error chunk was produced. Providers stream tool arguments
	// incrementally, so a call cut off mid-argument (a context window filling
	// mid-write) is already buffered client-side — the caller can salvage the
	// work instead of making the model regenerate it.
	//
	// These are INCOMPLETE and deliberately NOT delivered as ToolCall chunks:
	// dispatching a truncated call would run it with half its arguments.
	// Only ever set alongside Error.
	PartialToolCalls []ToolCall

	// StopReason names a non-model reason the stream ended — set on the Done
	// chunk. Empty on a normal completion, so consumers that ignore it are
	// unaffected. StopReasonRepetition (this client cut a loop) and
	// StopReasonLength (the provider ran out of room) are the values.
	StopReason StopReason

	// TruncatedToolCalls names the calls whose arguments the cut left
	// unparseable, when StopReason is StopReasonLength. Empty when the cut
	// landed in prose — which is the distinction a consumer needs, because a
	// truncated CALL already gets an error result to answer it and a truncated
	// REPLY gets nothing at all.
	TruncatedToolCalls []string

	// Repetition describes the degenerate loop that was cut, when StopReason is
	// StopReasonRepetition. With no StopReason, a proxy found a loop and let the
	// stream pass: nothing was cut and the finding is for the caller to weigh. It carries what to log, what to tell the model, and
	// how many trailing bytes are redundant copies. Nil otherwise.
	Repetition *RepetitionInfo
}

// Usage carries provider-reported token counts for one chat
// completion. Fields beyond prompt/completion/total are optional and
// only filled when the provider returns them (Anthropic's cache
// fields, OpenAI's reasoning tokens, etc).
//
// PromptTokens counts the prompt the provider was SENT, not the prompt it
// actually had to process — a cached prefix is billed here in full even
// though it was never re-evaluated. Use CachedPromptTokens/NewPromptTokens
// for the real work; see the note on CachedPromptTokens for why that
// distinction is easy to get catastrophically wrong.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`

	// Anthropic's shape: flat, top-level.
	CacheReadInputTokens     int `json:"cache_read_input_tokens,omitempty"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens,omitempty"`

	// OpenAI's shape: NESTED. llama-server (and thus corrallm) speaks this
	// one, and only this one — it was previously unparsed, so every cached
	// token read as zero and prompt_tokens looked like real work forever.
	PromptTokensDetails *PromptTokensDetails `json:"prompt_tokens_details,omitempty"`

	// CompletionTokensDetails is OpenAI's nested completion breakdown, which is
	// where a provider that counts reasoning separately reports it. llama.cpp
	// (b11191, measured 2026-09-26) sends no such block: its completion_tokens
	// includes the reasoning and says nothing about the split. See
	// ReportedReasoningTokens.
	CompletionTokensDetails *CompletionTokensDetails `json:"completion_tokens_details,omitempty"`

	// LatencyMS is wall-clock for this one round-trip, measured client-side.
	// Not reported by any provider — but "how long did that call take" is half
	// of what anyone asks of a trace, and without it the token counts alone
	// cannot distinguish a slow cold load from a large generation.
	LatencyMS int64 `json:"latency_ms,omitempty"`

	// Server is what the PROXY said about its own overhead on this round-trip —
	// queueing and cold-load time it held the request without running anything.
	// Stamped client-side from response headers, like LatencyMS; zero-valued and
	// Reported=false against an endpoint that says nothing.
	//
	// LatencyMS alone cannot be attributed: it is one number covering the model
	// working and the proxy waiting. This is what separates them.
	Server ServerTiming `json:"server_timing,omitzero"`

	// ServedModel is the model that answered: the proxy's HeaderServed when
	// present (on a stream, corrallm's late `: x-corrallm-served:` comment
	// replaces it, as on Route.Served), else the reply body's top-level "model". The body value can be
	// an echo of the requested name (vLLM and llama.cpp report what they were
	// started with), so it is never wrong but does not prove a failover.
	// RequestID is the first of X-Corrallm-Request-Id, X-Request-Id (OpenAI),
	// Request-Id (Anthropic), X-Litellm-Call-Id. Each is empty when the
	// endpoint sends nothing.
	ServedModel string `json:"served_model,omitempty"`
	RequestID   string `json:"request_id,omitempty"`

	// TraceID is the X-Trace-Id this request carried: ChatOpts.TraceID, else
	// the id from WithTraceID(ctx). Stamped by the client, not read from the
	// response, so a host that logs only Usage can join it to the thread that
	// made the call. Empty when the request sent none.
	TraceID string `json:"trace_id,omitempty"`

	// ResponseID is the reply body's top-level "id", verbatim (OpenAI
	// "chatcmpl-...", OpenRouter "gen-..."). On a stream it is the first
	// non-empty id any chunk carried. Unlike RequestID it comes from the body,
	// so it is the key a provider's generation lookup takes. Empty when the
	// body has none.
	ResponseID string `json:"response_id,omitempty"`

	// Model is the model field of the response body, verbatim: the last
	// streamed chunk that carried one, or the non-streaming body. Empty when
	// the response names none. Body-only — unlike ServedModel, it never falls
	// back to a proxy header. A caller resolving a configured alias to the
	// model that served it reads this.
	Model string `json:"model,omitempty"`

	// FinishReason is the choice's finish_reason, verbatim ("stop", "length",
	// "tool_calls", "content_filter", "error", or whatever the provider says).
	// Empty when the response carried none. Stamped by the client, never read
	// from the provider's usage object.
	FinishReason string `json:"finish_reason,omitempty"`
	// MaxTokens is the output cap that went on the wire for this request, after
	// every rewrite: the caller's ChatOpts.MaxTokens, the learned output-limit
	// clamp, and on the Messages API the shim's default when none was set
	// (64000 streamed, 16000 not). 0 = none was sent, so the server's own limit
	// applied. Not a provider field: the client stamps it. It is what tells a
	// length cut by the output cap (CompletionTokens >= MaxTokens) from one by
	// the context window (MaxTokens 0, or CompletionTokens well below it).
	MaxTokens int `json:"max_tokens,omitempty"`
	// NativeFinishReason is OpenRouter's native_finish_reason, verbatim: the
	// upstream provider's own word before OpenRouter normalizes it into
	// FinishReason (e.g. "MALFORMED_FUNCTION_CALL"). Empty elsewhere.
	NativeFinishReason string `json:"native_finish_reason,omitempty"`

	// Timings is what the MODEL SERVER said it spent computing this round, when
	// it says so: llama.cpp's non-standard top-level "timings" object, a sibling
	// of "usage" on the final stream event (corrallm relays it verbatim). Nil
	// against an endpoint that sends none.
	//
	// It is the other half Server cannot give. Server reports the proxy's own
	// admission queue; a request the proxy admitted can still wait inside
	// llama-server behind other requests on a single slot, and that wait is on
	// no header. LatencyMS minus Timings.ComputeMS is the whole of what this
	// round waited, wherever it waited.
	Timings *Timings `json:"timings,omitempty"`

	// Cost is the money this response cost, when the endpoint said: LiteLLM's
	// x-litellm-response-cost header, or usage.cost in the body (OpenRouter;
	// LiteLLM on a stream). Zero-valued and Reported=false otherwise. See
	// cost.go.
	Cost Cost `json:"response_cost,omitzero"`

	// Limits is the rate-limit snapshot the response headers carried (OpenAI,
	// Anthropic and LiteLLM shapes). Zero-valued and Reported=false when absent.
	Limits RateLimits `json:"rate_limits,omitzero"`

	// KeyBudget is the key's spend and budget as of this response, when the
	// gateway stamps it on every call (LiteLLM's x-litellm-key-spend and
	// x-litellm-key-max-budget). No reset time: for that, Client.KeyBudget.
	KeyBudget KeyBudget `json:"key_budget,omitzero"`

	// Batch is true when this completion came from the provider's batch
	// endpoint (Claude: /v1/messages/batches), where tokens are priced at a
	// fraction of the standard per-token rate. The fraction is dialect-specific:
	// see BatchRate. Stamped by the client on the batch path; zero-valued
	// (false) on the standard chat path, so a real-time Usage and a batch
	// Usage are distinguishable by this field alone.
	Batch bool `json:"batch,omitempty"`

	// Route is what the response said about the route that served it
	// (route.go): provider, served lane, model, generation id, every id
	// header, system_fingerprint, the data policy asked, and when. Set on the
	// Usage OnUsage gets; nil on the usage chunks a stream forwards (the
	// route is complete only at the stream's end). A pointer so Usage stays
	// comparable.
	Route *Route `json:"route,omitempty"`
}

// Timings is llama.cpp's per-request compute report. Milliseconds are floats on
// the wire; prompt_n counts only the tokens actually evaluated (cache_n were
// reused from the slot's KV cache).
type Timings struct {
	CacheN      int     `json:"cache_n"`
	PromptN     int     `json:"prompt_n"`
	PromptMS    float64 `json:"prompt_ms"`
	PredictedN  int     `json:"predicted_n"`
	PredictedMS float64 `json:"predicted_ms"`
	// DraftN and DraftNAccepted are the speculative-decoding (MTP) counts
	// llama.cpp adds when it drafts: tokens drafted and tokens the model kept.
	// Zero when the server does not draft.
	DraftN         int `json:"draft_n,omitempty"`
	DraftNAccepted int `json:"draft_n_accepted,omitempty"`
}

// ComputeMS is prompt evaluation plus generation: the time the model spent on
// THIS request, and nothing it spent waiting for its turn.
func (t *Timings) ComputeMS() int64 {
	if t == nil {
		return 0
	}
	return int64(t.PromptMS + t.PredictedMS)
}

// WorkMS is LatencyMS with the proxy's self-reported overhead removed — the
// closest thing to "how long the model actually took" a client can compute.
//
// Falls back to the full latency when the server reported nothing, which is the
// safe direction: unmeasured overhead is counted as work rather than discounted
// on a guess. Never returns less than zero — clock skew between the proxy's
// measurement and ours must not produce negative work.
func (u Usage) WorkMS() int64 {
	if !u.Server.Reported {
		return u.LatencyMS
	}
	if w := u.LatencyMS - u.Server.OverheadMS(); w > 0 {
		return w
	}
	return 0
}

// PromptTokensDetails is OpenAI's nested prompt-token breakdown.
type PromptTokensDetails struct {
	CachedTokens int `json:"cached_tokens"`
}

// CompletionTokensDetails is OpenAI's nested completion-token breakdown.
//
// ReasoningTokens is a pointer because absent and zero mean different things:
// zero is a provider saying "no reasoning", absent is a provider saying nothing.
type CompletionTokensDetails struct {
	ReasoningTokens *int `json:"reasoning_tokens,omitempty"`
}

// ReportedReasoningTokens returns the reasoning tokens the provider counted,
// and ok=false when it did not count them. ok=false is "unknown", never zero:
// the reasoning still happened, and is still inside CompletionTokens.
func (u *Usage) ReportedReasoningTokens() (n int, ok bool) {
	if u == nil || u.CompletionTokensDetails == nil || u.CompletionTokensDetails.ReasoningTokens == nil {
		return 0, false
	}
	return *u.CompletionTokensDetails.ReasoningTokens, true
}

// CachedPromptTokens returns prompt tokens served from cache, normalizing the
// two provider shapes.
//
// This matters more than it looks. A cached prefix costs ~nothing to process
// (llama.cpp reuses the KV slot; measured ~1,860 tok/s prompt eval vs ~110
// tok/s generation), but PromptTokens still reports it at full size on EVERY
// turn. Summing PromptTokens across a conversation therefore charges a stable
// prefix once per turn — which ranks the most-cached region of the prompt (the
// tool schemas, byte-identical every turn) as the dominant cost when it is
// very nearly free. That artifact drove a whole tool-surface redesign against
// a gap that, measured on generated tokens and wall clock, was ~12%.
func (u *Usage) CachedPromptTokens() int {
	if u == nil {
		return 0
	}
	if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens > 0 {
		return u.PromptTokensDetails.CachedTokens
	}
	return u.CacheReadInputTokens
}

// NewPromptTokens returns the prompt tokens the provider actually had to
// evaluate this turn — the honest per-turn prompt cost.
func (u *Usage) NewPromptTokens() int {
	if u == nil {
		return 0
	}
	if n := u.PromptTokens - u.CachedPromptTokens(); n > 0 {
		return n
	}
	return 0
}

// Client sends requests to an OpenAI-compatible LLM endpoint.
type Client struct {
	baseURL string
	// reasoningDialect is how this endpoint is asked to think (reasoning.go);
	// "" detects it.
	reasoningDialect string
	apiKey           string
	model            string
	http             *http.Client
	// corrallmSeen is set once any response carried a corrallm header
	// (noteCorrallm): the evidence Generation needs to use corrallm's lookup.
	corrallmSeen atomic.Bool

	// Gateway is the host naming what this endpoint is, when the address
	// cannot show it (datapolicy.go): "" (nothing named), GatewayCorrallm, or
	// GatewayProviderFields. Both named gateways ENFORCE OpenRouter's
	// per-request data-policy fields, so a request under a DataPolicy is sent
	// with `provider.zdr` / `provider.data_collection` instead of being
	// refused, and a gateway with no eligible route refuses it
	// (*DataPolicyError). That is a different promise from AccountZDR, which
	// says an account-level agreement exists and sends no field.
	// GatewayCorrallm also says Generation may use corrallm's
	// GET /api/v1/generation before any reply carried a corrallm header. Any
	// other value names nothing.
	Gateway string

	// RetryBudget caps the total wall-clock a single request spends retrying
	// 429/5xx before giving up (exponential backoff to retryMaxBackoff,
	// honoring retry_after, but bounded). 0 → defaultRetryBudget (5m). The
	// caller's ctx deadline still wins if shorter. Set it per Client for a
	// busy endpoint.
	//
	// NEGATIVE means unbounded: ride out backpressure until the ctx says stop.
	// Correct for a single-slot endpoint, where a wait is not a delay but
	// another attempt at the only slot, and a 5-minute default gives up in the
	// middle of an ordinary busy spell.
	//
	// Unbounded is safe because it only extends the 429 path. 5xx is ALSO capped
	// by an attempt count (retry5xxMaxAttempts), so a genuinely broken upstream
	// still stops; and a 500 reporting unparseable tool-call arguments is
	// returned immediately without retrying, since the model produced those bytes
	// deterministically from this context and every retry reproduces them.
	// Nothing can spin forever on an outcome that cannot change.
	RetryBudget time.Duration

	// FirstByteTimeout is the longest a request may wait, from sent until the
	// first response byte (headers included), before it is ended with a
	// *StallError and retried within RetryBudget. 0 = 15m: llama.cpp sends
	// nothing while it processes a long prompt, so a short value kills requests
	// that work, and corrallm can hold a queued request up to 12m with no
	// bytes. Negative = off. See stall.go.
	FirstByteTimeout time.Duration

	// StallTimeout is the longest gap between response bytes once the first one
	// arrived. 0 = 2m. Negative = off. ANY bytes count, SSE comment lines
	// included. Before output reached the caller the call is retried; after, the
	// *StallError is returned. See stall.go.
	StallTimeout time.Duration

	// Retry5xxAttempts caps how many times a 5xx is retried. 0 → default (5).
	//
	// The default is tuned for a chat turn, where five failures means the
	// upstream is genuinely broken and an operator should hear about it. It is
	// wrong for a long BATCH: transcribing a 33-page document is ~33 requests,
	// and a single upstream blip outlasting ~15s of backoff fails the whole
	// document. Measured on a real corpus, every document over 20 pages failed
	// this way and no document over 20 pages ever completed.
	//
	// Raising it is safe because RetryBudget still bounds the wall clock — the
	// attempt cap and the budget are two different guards, and for batch work the
	// budget is the one that should bind.
	Retry5xxAttempts int

	// TurnRetryBudget is the wall-clock budget for a CALLER's outer, turn-scope
	// retry (a caller that re-runs the whole turn after a mid-stream death —
	// see agentkit/agent or dun). 0 means unset: the caller falls back to this
	// client's request-scope RetryBudget. To DISABLE the caller's turn retry,
	// set DisableTurnRetry, because "0" here means "no opinion".
	TurnRetryBudget time.Duration

	// DisableTurnRetry tells a turn-scope caller not to retry at all: a
	// mid-stream death then fails the turn immediately.
	DisableTurnRetry bool

	// Repetition configures degenerate-loop detection on streamed output. The
	// zero value is ON with defaults; set Repetition.Off to disable. See
	// RepetitionGuard for why this is not opt-in.
	Repetition RepetitionGuard

	// MessagesAPI talks to the endpoint with the Claude Messages API whatever its
	// address; api.anthropic.com always does.
	MessagesAPI bool

	aliasMu sync.Mutex
	aliasID string
	aliasAt time.Time
	// aliasFailAt is when resolution last failed; see aliasRetryAfter.
	aliasFailAt time.Time

	// ClaudePrices override the shim's price list for the estimated cost of a
	// Messages API reply. A host loads its own.
	ClaudePrices shim.Prices

	// Watch, when set, REPLACES the Repetition guard for a stream: it is called
	// once per stream with the messages that were sent, and what it returns
	// sees every delta. loopdetector.Install is the usual way to set it. Repetition.Off
	// has no effect on it.
	Watch func(history []Message) StreamWatcher

	// OnRetry, when set, is called once per retry decision (and once when the
	// loop recovers or gives up), so a caller can SHOW the wait instead of
	// sitting mute through it. See RetryEvent.
	//
	// Called from the goroutine issuing the request, synchronously, while the
	// caller is blocked in Chat/ChatStream/Embed — so it must not block for long
	// and must not re-enter the client.
	OnRetry func(RetryEvent)

	// User is sent as the OpenAI-standard "user" field on every chat request:
	// a stable id for the end user or conversation behind the call. A host that
	// gives each conversation its own Client sets it to the conversation's id,
	// so a proxy can route that conversation's calls to the slot that already
	// holds its prompt prefix. Empty means the field is omitted.
	//
	// "user" identifies the end user (abuse tracking) and is NOT the slot-routing
	// key: for that, set ChatOpts.PromptCacheKey, which changes after a
	// compaction where a user id does not.
	User string

	// Header holds extra HTTP headers sent on every request this client makes
	// (chat, embeddings, transcription). The client's own headers —
	// Content-Type, Authorization, X-Trace-Id, X-Corrallm-Request-Id — are set
	// after these and win on a clash. nil sends none.
	Header http.Header

	// OnUsage, when set, is called once per completed chat response with its
	// final Usage — tokens, Cost, Limits and KeyBudget — so a host can total
	// spend across every call a client makes without reading each stream
	// itself. A stream that carried no usage chunk but whose headers reported
	// something still calls it, with the header facts alone.
	//
	// Called from the goroutine reading the response (for ChatStream, before
	// its channel closes), so it must not block for long and must not re-enter
	// the client.
	OnUsage func(Usage)

	// OnRoute, when set, is called once per chat response received, success
	// or failure, with what it said about its route (Route) and the error that
	// response ended in (nil on success): a refusal, each 429/5xx/402 attempt
	// the retry loop consumed, a stream that failed, a pin mismatch. It is the
	// audit hook: OnUsage fires on success only, and a host that records which
	// provider saw its data needs the failures too. Same rules as OnUsage.
	OnRoute func(Route, error)

	// DataPolicy is the data policy every request this client makes carries
	// (datapolicy.go); ChatOpts.DataPolicy can only tighten it. Unset sends
	// exactly what it sent before. Set, it also gates the non-chat requests
	// that carry data (Embed, Transcribe, CountTokens/CountPrompt,
	// DiscoverContext): no endpoint takes a flag on those, so they go only with
	// AccountZDR.
	DataPolicy DataPolicy

	// AccountZDR is the host vouching that this account has zero data
	// retention (an OpenAI or Anthropic ZDR arrangement, a Bedrock account, an
	// OpenRouter account set to ZDR). Without it a request with a data policy
	// is refused before sending on every dialect but OpenRouter, since no other
	// provider has a request flag for it. With it on the openai dialect, chat
	// requests under a policy also send store:false. It does not lift the ZDR
	// refusal of Batch and file_id parts.
	AccountZDR bool

	// OnLearn, when set, is called once per capability fact that was added or
	// whose value or source changed (see Capabilities). The host stores what it
	// hears and passes it back through SetCapabilities on the next run.
	//
	// Called from the goroutine that made the request, synchronously, after the
	// record's lock is released, so it may call c.Capabilities(). It must not
	// block for long and must not issue requests on the client.
	OnLearn func(Learned)

	// OnTranslate, when set, is called once per request field the capability
	// record changed on the way out (see Translation), just before the request
	// is sent, from the goroutine that sends it. A translation is never silent:
	// the host can show "sent minimal for none". Same rules as OnLearn.
	OnTranslate func(Translation)

	// NoResendOnRefusal turns off the one resend after a refusal that taught
	// the record something. By default a chat request refused with a 4xx that
	// taught a fact which changes the translated request bytes is sent once
	// more, translated. At most one resend per call; a refusal that teaches
	// nothing new, or a fact that leaves the bytes the same, is returned as is.
	// On by default (Carl, 2026-11-18): without it the FIRST request to a new
	// model always failed — a thinking-only model refused reasoning off, the
	// record learned it, and the caller still got the 400, including the
	// Session's reasoning-cut repair round, which then ended the Turn.
	NoResendOnRefusal bool

	caps capRecord
}

// retry5xxAttempts is the effective 5xx attempt cap.
func (c *Client) retry5xxAttempts() int {
	if c.Retry5xxAttempts > 0 {
		return c.Retry5xxAttempts
	}
	return retry5xxMaxAttempts
}

func NewClient(baseURL, apiKey, model string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		model:   model,
		http:    &http.Client{Transport: newTransport()},
	}
}

// RetryPolicy reports the backoff schedule this client actually uses: the first
// delay, the ceiling it climbs to, and the wall-clock budget for one call.
//
// It exists for a caller that must add an OUTER retry — the client's loop covers
// everything up to the response headers, but a stream that dies MID-generation
// is not resumable here, so only the caller can decide to run the turn again.
// Such a caller should not invent a second schedule out of thin air: the numbers
// (and any operator override of RetryBudget) are policy, and one policy is
// better than two that disagree.
//
// These are the UNJITTERED schedule. This client adds random slack to each of
// its own sleeps (retryJitterFraction) so concurrent callers don't retry in
// lockstep; an outer retrier that fans out across sessions wants the same
// property and should jitter what it builds from these numbers.
func (c *Client) RetryPolicy() (initial, max, budget time.Duration) {
	return retryInitialBackoff, retryMaxBackoff, c.retryBudget()
}

// retryBudget returns the effective retry budget: the field, the default, or
// effectively-forever when the caller asked for unbounded. The ctx still bounds
// it, so "forever" means "as long as the caller is willing to wait".
func (c *Client) retryBudget() time.Duration {
	if c.RetryBudget < 0 {
		return unboundedRetryBudget
	}
	if c.RetryBudget > 0 {
		return c.RetryBudget
	}
	return defaultRetryBudget
}

// chatURL returns the chat-completions endpoint. Accepts a baseURL with
// or without a trailing "/v1" so both http://host:11434/v1 and
// https://host (the OpenAI-compat convention) work.
func (c *Client) chatURL() string {
	u := c.baseURL
	if !strings.HasSuffix(u, "/v1") {
		u += "/v1"
	}
	if c.usesMessagesAPI() {
		return u + "/messages"
	}
	return u + "/chat/completions"
}

// batchURL is the provider's batch-completion endpoint, the sibling of chatURL:
// the same dialect, the batch path. OpenAI-compatible /v1/chat/completions/batch,
// the Messages API /v1/messages/batches. Only used when ChatOpts.Batch is set;
// the real-time path never calls it, so chatURL's bytes are untouched.
func (c *Client) batchURL() string {
	u := c.baseURL
	if !strings.HasSuffix(u, "/v1") {
		u += "/v1"
	}
	if c.usesMessagesAPI() {
		return u + "/messages/batches"
	}
	return u + "/chat/completions/batch"
}

// embedURL returns the embeddings endpoint (sibling of chatURL).
func (c *Client) embedURL() string {
	u := c.baseURL
	if !strings.HasSuffix(u, "/v1") {
		u += "/v1"
	}
	return u + "/embeddings"
}

// Embed returns one embedding vector per input string from an OpenAI-compatible
// /v1/embeddings endpoint. model is passed explicitly because embeddings use a
// different model than chat (the Client's configured model is the chat model).
// Output order matches input order. Honors the same auth + retry policy as Chat.
func (c *Client) Embed(ctx context.Context, model string, input []string) ([][]float32, error) {
	if len(input) == 0 {
		return nil, nil
	}
	if err := c.checkAuxPolicy("embeddings"); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(map[string]any{"model": model, "input": input})
	if err != nil {
		return nil, fmt.Errorf("llm: marshal embed: %w", err)
	}
	resp, err := c.postWithRetry(ctx, c.embedURL(), payload, callIdent{})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp)
	}
	var result struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
			Index     int       `json:"index"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("llm: decode embed: %w", err)
	}
	if len(result.Data) != len(input) {
		return nil, fmt.Errorf("llm: embed returned %d vectors for %d inputs", len(result.Data), len(input))
	}
	// Re-order by Index defensively (spec says input order, but don't trust it).
	vecs := make([][]float32, len(input))
	for _, d := range result.Data {
		if d.Index < 0 || d.Index >= len(vecs) {
			return nil, fmt.Errorf("llm: embed index %d out of range", d.Index)
		}
		vecs[d.Index] = d.Embedding
	}
	return vecs, nil
}

// 429 backoff schedule. Exp from initial → max, then HOLDS at max until
// the request succeeds, the ctx is canceled, or the RETRY BUDGET is
// exhausted (Client.RetryBudget, default defaultRetryBudget). On a
// contended box every wait is another shot at a slot — so we keep trying
// rather than giving up after a fixed attempt count — but a SUPER-busy box
// shouldn't be pounded forever, so the budget is the wall-clock ceiling.
//
// First few attempts climb 1s → 2s → 4s → 8s → 16s → 30s → 30s → …
// so a transient burst clears fast while a sustained limit doesn't
// flood the provider. Each individual sleep then gets additive random
// jitter on top (retryJitterFraction) so concurrent callers on one
// schedule don't wake and re-POST in lockstep; the schedule itself is
// what doubles, never the jittered value.
//
// var (not const) so tests can swap to millisecond timings via
// retry_test.go::retryInitialBackoffSet; production never mutates
// these values.
var (
	retryInitialBackoff = 1 * time.Second
	retryMaxBackoff     = 30 * time.Second
)

// retryJitterFraction is how much random slack is ADDED to every retry sleep,
// as a fraction of that sleep. 0 disables jitter.
//
// Without it the retry schedule is a synchronization primitive. corrallm hands
// every caller rejected in the same moment the SAME Retry-After — it is derived
// from lane state and rounded to whole seconds, not computed per caller — and
// this client sleeps it exactly. So N callers that queue-timeout together wake
// together and re-POST together, each re-uploading a FULL conversation payload
// (postWithRetry resends the same bytes every attempt), precisely when the box
// is already saturated. The exponential fallback has the same defect from the
// other direction: with no server hint, everyone doubles in lockstep.
//
// ADDITIVE only, never subtractive. Textbook "full jitter" (uniform over [0,d))
// spreads a herd better, but half its draws retry EARLIER than the server asked
// — a guaranteed second 429, since the delay is the one thing the proxy
// actually knows. So a sleep lands in [d, d*(1+fraction)): never before the
// server's word, and spread wide enough that admission serializes the arrivals.
//
// 20% is picked against the granularity that matters: corrallm floors
// Retry-After at 1s, so a herd spreads over ~200ms — tens of ms between
// arrivals at realistic fan-out — while the 30s ceiling grows to at most 36s.
//
// var (not const) so tests can zero it for deterministic timings; production
// never mutates it.
var retryJitterFraction = 0.20

// jittered returns d plus up to retryJitterFraction of extra random slack.
// Non-positive durations pass through: a zero sleep means "retry now" and there
// is nothing to spread.
func jittered(d time.Duration) time.Duration {
	if d <= 0 || retryJitterFraction <= 0 {
		return d
	}
	return d + time.Duration(rand.Float64()*retryJitterFraction*float64(d))
}

// maxQueueTimeoutStreak caps consecutive IMMEDIATE (no-backoff) retries on a
// queue-timeout 429 before this client falls back to the normal backoff
// schedule for one attempt. See the queue-timeout branch in postWithRetry.
//
// A queue-timeout 429 means corrallm already paced us: it queued the request
// and answered only once ITS OWN queue timeout elapsed, so retrying at once
// just re-enters the same queue rather than adding load. Backing off on top
// of that wait was measured idling the slot: 2026-09-25, 24h of the aw4
// journal — 392 queue-timeout 429s, ~7,537s spent asleep in this client's own
// backoff, against a model busy only 34% of the day. Retrying immediately
// (jittered 0-250ms, see immediateRetryDelay) removes that self-inflicted
// idle time.
//
// But a server that NEVER frees a slot must not be hammered forever, so the
// immediate path is capped. 5 matches retry5xxMaxAttempts — this client's
// other "how many times before we stop assuming the failure is transient and
// change strategy" cap — for the same reason: enough attempts to ride out an
// ordinary contention swing (the model is idle 66% of the day; a slot should
// free within a handful of tries), few enough that a queue which truly never
// drains falls back to exponential backoff within seconds, not minutes.
//
// var so tests can override; production never mutates.
var maxQueueTimeoutStreak = 5

// immediateRetryJitterCeiling bounds the jitter on an immediate (queue-timeout)
// retry. Not retryJitterFraction: that fraction scales a backoff being slept,
// and an immediate retry sleeps ~0. corrallm hands every caller queue-timed-out
// in the same instant the same signal (their shared queue timeout firing), so
// without spread they would all re-POST together; 250ms is enough to break
// that lockstep without adding a delay a human would notice.
//
// var so tests can override; production never mutates.
var immediateRetryJitterCeiling = 250 * time.Millisecond

// immediateRetryDelay returns a small random delay in [0, immediateRetryJitterCeiling)
// — "retry now", with just enough spread that concurrent callers whose
// queue-timeouts fired together don't re-POST in lockstep.
func immediateRetryDelay() time.Duration {
	if immediateRetryJitterCeiling <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(immediateRetryJitterCeiling)))
}

// immediateQueueRetry is the one rule for a queue-timeout, whether the server
// said it as an HTTP 429 (postTypedWithRetry) or as an error event inside a 200
// stream (pumpStream): retry at once, at most maxQueueTimeoutStreak times in a
// row. *streak counts the consecutive immediate retries and is the caller's.
//
// When it returns false the streak is reset, whether it was exhausted (fall
// back to backoff for this one attempt, then let the NEXT run of queue-timeouts
// earn its own immediate retries) or broken by another reason ("rejected" etc,
// which always backs off). The caller sleeps delay when immediate is true.
func immediateQueueRetry(reason string, streak *int) (immediate bool, delay time.Duration) {
	if reason == backpressureReasonQueueTimeout && *streak < maxQueueTimeoutStreak {
		*streak++
		return true, immediateRetryDelay()
	}
	*streak = 0
	return false, 0
}

// defaultRetryBudget bounds the TOTAL wall-clock a single postChatWithRetry
// spends retrying (429 + 5xx) before it gives up with a clear error, when the
// caller hasn't set Client.RetryBudget. 5m matches a "keep trying through a
// busy spell, but don't hang a caller forever" policy; the caller's ctx
// deadline still wins if it's shorter. var so tests can shrink it.
var defaultRetryBudget = 5 * time.Minute

// unboundedRetryBudget stands in for "no ceiling" (RetryBudget < 0). A duration
// rather than a special case throughout the retry loop: every deadline
// comparison keeps working unchanged, and the caller's ctx remains the real
// bound. A century is past any plausible ctx.
var unboundedRetryBudget = 100 * 365 * 24 * time.Hour

// retryLogEvery throttles the "still retrying" log line. The first
// few retries log every time; once we're holding at retryMaxBackoff
// every line is the same and one-per-call is noise, so we log every
// Nth attempt instead. Set to 1 for verbose debugging.
const retryLogEvery = 10

// retryAfterCeiling caps the Retry-After value the server is allowed
// to ask us to wait. The fair-share proxy is the authority on
// timing — we honor what it sends exactly, not the 30s schedule —
// but a misbehaving / misconfigured server saying "wait 1 hour"
// shouldn't lock the daemon out indefinitely. ctx is still the
// authoritative stop; this is just a sanity guard.
//
// var so retry_test.go can swap to ms scales alongside the backoff
// vars; production never mutates.
var retryAfterCeiling = 5 * time.Minute

// retry5xxMaxAttempts caps how many times we retry on a 5xx response.
// 429 has its own path (retry until a slot frees, bounded only by the
// RetryBudget + ctx — Retry-After is the proxy's authoritative signal).
// 5xx is different — it usually means
// "upstream broke" or "transient gateway error"; retrying a few
// times catches the proxy-blip / cold-start / momentary upstream
// hiccup, but persistent 5xx should fail fast so the operator hears
// about a real outage instead of waiting forever.
//
// Counts ATTEMPTS (so 5 means: first try + up to 4 retries). Set
// via var so tests can override; production never mutates.
var retry5xxMaxAttempts = 5

// postChatWithRetry issues a chat-completions POST and transparently
// retries on HTTP 429 with exponential backoff capped at 30s.
// Returns the live response (caller closes its body) on success or a
// non-retryable failure. The retry delay is taken from the Retry-After
// header OR a corrallm-style JSON backpressure body (retryAfterFrom),
// clamped to retryAfterCeiling; absent both, the next scheduled backoff
// wins.
//
// payload is the marshaled body. We rebuild the request every attempt
// because http.Request.Body is single-use; bytes.NewReader is cheap.
//
// Why bake this into the client (not the caller): every consumer of
// ChatStream/Chat hits 429 the same way (provider rate limit), and
// every consumer wants the same recovery (wait and retry, give up on
// ctx cancel, RetryBudget exhaustion, or repeated 5xx). Pushing this
// into the harness would duplicate the loop in every role.
func (c *Client) postChatWithRetry(ctx context.Context, payload []byte, ident callIdent) (*http.Response, error) {
	return c.postChatWithRetryBatch(ctx, payload, ident, batchMode{})
}

// batchMode is the per-call batch routing: which endpoint to post to and, on
// the Messages API, the completion window the provider may take. Zero value =
// the real-time path, untouched.
type batchMode struct {
	batch  bool
	window time.Duration
}

// postChatWithRetryBatch is postChatWithRetry with the batch routing decided.
// On the real-time path (batchMode{}) it posts to chatURL with the exact same
// payload, so a non-batch call is byte-identical to before.
//
// The completion window is attached here, AFTER shim.Request: the shim builds
// its body from a fixed struct of known fields and would drop an unknown
// completion_window field, so the window cannot ride in the OpenAI-shaped body
// on the Messages-API path. On the OpenAI-compatible path the shim is not run,
// so the same attach step is a no-op on the body bytes.
func (c *Client) postChatWithRetryBatch(ctx context.Context, payload []byte, ident callIdent, bm batchMode) (*http.Response, error) {
	url := c.chatURL()
	if bm.batch {
		url = c.batchURL()
	}
	if c.usesMessagesAPI() {
		var err error
		if payload, err = shim.Request(payload, shim.Options{}); err != nil {
			return nil, fmt.Errorf("llm: messages request: %w", err)
		}
	}
	if bm.batch {
		var err error
		if payload, err = withCompletionWindow(payload, bm.window); err != nil {
			return nil, fmt.Errorf("llm: batch window: %w", err)
		}
	}
	return c.postWithRetry(ctx, url, payload, ident)
}

// withCompletionWindow returns payload with a top-level completion_window field
// set to seconds. The field rides the wire shape (a number of seconds) the
// batch endpoints read. window<=0 omits the field — the provider's default
// window — so a batch call with no window is the batch endpoint with the
// unmodified body. Returns the input unchanged in that case.
func withCompletionWindow(payload []byte, window time.Duration) ([]byte, error) {
	if window <= 0 {
		return payload, nil
	}
	var body map[string]any
	if err := json.Unmarshal(payload, &body); err != nil {
		return nil, fmt.Errorf("unmarshal to add completion_window: %w", err)
	}
	body["completion_window"] = int64(window.Seconds())
	return json.Marshal(body)
}

// callIdent is who this call says it is: a thread (TraceID) and an attempt
// (RequestID). Passed as one value rather than two bare strings so a call site
// cannot silently swap them — they are both optional and both strings, which is
// exactly the pair positional arguments get wrong.
type callIdent struct {
	traceID   string
	requestID string
	// headers are ChatOpts.Headers: set after the client's own headers, minus
	// the keys in reservedHeaders.
	headers http.Header
	// onResponse, when set, hears every response the retry loop reads and does
	// not return (429, 5xx, 402, a billing refusal), with the body it read and
	// the error that response stands for. The chat path reports routes by it.
	onResponse func(status int, h http.Header, body []byte, err error)
}

// heard reports a response the retry loop consumed to onResponse. err nil
// stands for the status itself.
func (ident callIdent) heard(resp *http.Response, body []byte, err error) {
	if ident.onResponse == nil {
		return
	}
	if err == nil {
		err = statusErrorBody(resp.StatusCode, strings.TrimSpace(string(body)))
	}
	ident.onResponse(resp.StatusCode, resp.Header, body, err)
}

// reservedHeaders are the headers ChatOpts.Headers may not set: the ones that
// carry the credential and the body type. A per-request header that replaced
// them would send the key somewhere else or break the body.
var reservedHeaders = map[string]bool{
	"Authorization": true, "Content-Type": true,
	"X-Api-Key": true, // the Messages API credential
}

// identFor is the ident for a chat call: opts first, then the ctx trace id for
// a TraceID the opts leave empty.
func identFor(ctx context.Context, opts *ChatOpts) callIdent {
	ident := callIdent{}
	if opts != nil {
		ident = callIdent{traceID: opts.TraceID, requestID: opts.RequestID, headers: opts.Headers}
	}
	if ident.traceID == "" {
		ident.traceID = traceIDFrom(ctx)
	}
	return ident
}

// postWithRetry POSTs payload to url with the same auth headers and 429/5xx
// retry policy as the chat path — shared by Chat/ChatStream and Embed so every
// endpoint honors the fair-share backpressure + retry budget identically.
func (c *Client) postWithRetry(ctx context.Context, url string, payload []byte, ident callIdent) (*http.Response, error) {
	return c.postTypedWithRetry(ctx, url, "application/json", payload, ident)
}

// postTypedWithRetry is postWithRetry for a body that is not JSON (a multipart
// upload). The payload is resent byte-for-byte on every attempt.
func (c *Client) postTypedWithRetry(ctx context.Context, url, contentType string, payload []byte, ident callIdent) (*http.Response, error) {
	backoff := retryInitialBackoff
	fiveXXAttempts := 0
	// queueTimeoutStreak counts CONSECUTIVE queue-timeout 429s retried
	// immediately (no backoff sleep). Reset by anything that isn't a
	// queue-timeout 429 in a row — see maxQueueTimeoutStreak.
	queueTimeoutStreak := 0
	budget := c.retryBudget()
	start := time.Now()
	deadline := start.Add(budget)
	// ticket identifies this ATTEMPT to a fair-share proxy across every
	// rejection it takes. Seeded from the caller (ChatOpts.RequestID) when this
	// call CONTINUES an earlier attempt, otherwise empty until the server issues
	// one on a 429; from then on every retry carries it, which is what makes the
	// retries one caller waiting rather than a stream of strangers. See
	// Backpressure.Ticket.
	ticket := ident.requestID
	for attempt := 0; ; attempt++ {
		// Cheap ctx check before each attempt so a cancellation that
		// arrived between the last sleep and now short-circuits
		// before the next round-trip.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// withWireAttempt names the attempt in an AGENTKIT_WIRE_DUMP file; it
		// is ctx unchanged when the dump is off.
		req, err := http.NewRequestWithContext(withWireAttempt(ctx, attempt+1), http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("llm: request: %w", err)
		}
		for k, vs := range c.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		req.Header.Set("Content-Type", contentType)
		// X-Trace-Id (thread id, optional) lets the server logs attribute
		// requests back to an autowork3 thread for debugging. Skipped when
		// empty so an ad-hoc probe doesn't emit a header with no value.
		if ident.traceID != "" {
			req.Header.Set("X-Trace-Id", ident.traceID)
		}
		// The API key IS autowork3's scheduling identity to the llama-swap
		// fork: it maps the key to a priority. Configure the key on the
		// provider (api_key_env / secrets store); empty = no auth, default
		// priority.
		switch {
		case c.usesMessagesAPI():
			req.Header.Set("x-api-key", c.apiKey)
			req.Header.Set("anthropic-version", shim.APIVersion)
		case c.apiKey != "":
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}
		// Echo the ticket the server gave us when it turned this same request
		// away. A server that does not issue them never sees this header.
		if ticket != "" {
			req.Header.Set("X-Corrallm-Request-Id", ticket)
		}
		// Per-request headers go last so they can add to or replace the
		// client's own, except the credential and body type.
		for k, vs := range ident.headers {
			if reservedHeaders[http.CanonicalHeaderKey(k)] {
				continue
			}
			req.Header.Del(k)
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := c.do(req)
		if err != nil {
			// Breaks a queue-timeout streak: "consecutive" means uninterrupted
			// by any other kind of failure.
			queueTimeoutStreak = 0
			// Transport path: the gateway is DOWN, not answering. This never
			// reaches the 429/5xx branches below, because those classify a
			// status code and there is no response to classify — so before
			// this branch retried, a restart of the gateway failed every
			// in-flight and newly-issued call on attempt 1, with the 5m budget
			// and the 5xx cap both untouched.
			//
			// Treated like 429 rather than 5xx: "the server is not here yet"
			// is wait-your-turn, not broken, so no attempt cap — the wall-clock
			// RetryBudget and the caller's ctx are the bounds. A default 5m
			// budget covers an ordinary restart (stop, rebuild, cold-load)
			// with room to spare; a caller that wants to ride out longer sets
			// Client.RetryBudget, or a negative value for no ceiling.
			//
			// Scope: this covers failures up to and including response
			// headers. A stream that dies MID-generation is readStream's
			// problem and is not resumable — the tokens are already emitted,
			// so a retry would regenerate from scratch rather than continue.
			if !transportRetryable(ctx, err) {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Err: err,
					Elapsed: time.Since(start), Budget: budget,
					Reason: fmt.Sprintf("cannot reach the provider and retrying will not help: %v", err)})
				return nil, fmt.Errorf("llm: do: %w", err)
			}
			// Jitter here, not at the doubling below: `backoff` must stay the
			// clean schedule or the slack compounds exponentially with it.
			// Drawn BEFORE the deadline check so the budget is measured against
			// the sleep actually taken, and reported on the event so a UI shows
			// the real wait.
			sleep := jittered(backoff)
			if time.Now().Add(sleep).After(deadline) {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Err: err,
					Elapsed: time.Since(start), Budget: budget,
					Reason: fmt.Sprintf("gave up after %s of unreachable provider (retry budget %s): %v",
						time.Since(start).Round(time.Second), budget, err)})
				return nil, fmt.Errorf("llm: retry budget %s exhausted after %s of transport failures (last: %v)",
					budget, time.Since(start).Round(time.Second), err)
			}
			kind := RetryTransport
			if stallOf(err) != nil {
				kind = RetryStall
			}
			c.emitRetry(RetryEvent{Kind: kind, Attempt: attempt + 1, Err: err,
				Delay: sleep, Elapsed: time.Since(start), Budget: budget})
			if attempt < retryLogEvery || attempt%retryLogEvery == 0 {
				log.Printf("llm: cannot reach provider (attempt %d): %v; retrying in %s",
					attempt+1, err, sleep)
			}
			if !sleepOrCancel(ctx, sleep) {
				return nil, ctx.Err()
			}
			backoff *= 2
			if backoff > retryMaxBackoff {
				backoff = retryMaxBackoff
			}
			continue
		}

		status := resp.StatusCode
		// A provider's billing refusal sent as 400/403/429 (see funds.go) is
		// BudgetSpentError exactly like a 402: checked before the 429 retry and
		// before any caller learns from, or classifies, the body.
		if head, funds := peekFundsBody(resp); funds {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			bp, _ := backpressureFrom(resp.Header, head)
			bp = fundsBackpressure(bp, head)
			spent := &BudgetSpentError{Status: status, BP: bp, Body: string(head)}
			ident.heard(resp, head, spent)
			c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
				Body:    strings.TrimSpace(firstLineOfBody(string(head))),
				Elapsed: time.Since(start), Budget: budget, BP: &bp,
				Reason: "not retried: " + spent.Error()})
			return nil, spent
		}
		switch {
		case status == http.StatusPaymentRequired:
			// 402: a budget that refills at a RESET TIME (calendar day or month,
			// or a total) is spent. corrallm answers it with 402 rather than 429
			// so this loop does not honor a retry_after of hours or days: before,
			// a 429 carrying one slept the whole retryAfterCeiling before the
			// caller could fall back. Not retried and not slept on — the body is
			// parsed like a 429's and handed back at once as BudgetSpentError,
			// with one RetryGiveUp event for hosts that act on the hook.
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			bp, _ := backpressureFrom(resp.Header, bodyBytes)
			bp = spentWait(bp, resp.Header, bodyBytes)
			spent := &BudgetSpentError{Status: status, BP: bp, Body: string(bodyBytes)}
			ident.heard(resp, bodyBytes, spent)
			c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
				Body:    strings.TrimSpace(firstLineOfBody(string(bodyBytes))),
				Elapsed: time.Since(start), Budget: budget, BP: &bp,
				Reason: "not retried: " + spent.Error()})
			return nil, spent
		case status == http.StatusTooManyRequests:
			// 429 path: drain + close so the connection can be
			// reused for the retry. A queue-timeout retries at once (see
			// below); otherwise Retry-After is the fair-share proxy's
			// authoritative signal — honor it exactly (clamped to
			// retryAfterCeiling for safety against a misbehaving server).
			// When absent (other providers, transient overload at the
			// model), fall back to the exp-backoff schedule. Counter NOT
			// incremented for the 5xx cap — 429 is "wait your turn", not
			// "broken".
			sleep := backoff
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			ident.heard(resp, bodyBytes, nil)
			// The queue detail (slots busy, requests ahead, why) comes back with the
			// same parse that yields the delay, so reporting it costs nothing — and
			// it is the difference between "429" and "4/4 busy, 2 ahead of you".
			bp, asked := backpressureFrom(resp.Header, bodyBytes)
			// A queue-timeout means the server already paced us: it queued this
			// request and answered only once ITS OWN timeout elapsed, so sleeping
			// an additional client-side backoff on top just idles a slot that may
			// already be free again. Retry at once instead — capped at
			// maxQueueTimeoutStreak in a row so a queue that never drains still
			// falls back to backoff rather than being hammered. "rejected" (queue
			// already full) and every other reason keep the normal schedule below:
			// backing off matters when the server is telling every client it is
			// saturated, not just this one that waited its turn.
			immediate, immDelay := immediateQueueRetry(bp.Reason, &queueTimeoutStreak)
			serverAsked := asked
			if immediate {
				sleep = immDelay
				serverAsked = false
			} else {
				if asked {
					sleep = bp.RetryAfter
				}
				// Additive jitter — the herd-breaker. Applied to the server's own
				// Retry-After too, because that is where the lockstep actually comes
				// from: every caller rejected in one moment is handed the identical
				// value. Only ever later than asked, so the proxy's word is still
				// honored. See retryJitterFraction.
				sleep = jittered(sleep)
			}
			// Keep the ticket for the next attempt. Never cleared once set: a
			// later 429 that omits it (a different proxy in the path, a
			// restart) must not silently turn this caller back into a stranger
			// and forfeit the waiting it has already done.
			if bp.Ticket != "" {
				ticket = bp.Ticket
			}

			// A wait the server asks for that runs past the budget is CUT to
			// what is left of the budget, not refused. Refusing it gave up at
			// once: corrallm answers a paused model with Retry-After equal to
			// the 5m default budget, the jitter above puts the sleep past the
			// deadline, and every call failed "exhausted after 0s of 429
			// backpressure" — measured 2026-10-01 on three aw4 sessions. The
			// budget is a wall-clock promise to wait up to that long; it is
			// spent only when nothing of it is left.
			remaining := time.Until(deadline)
			if sleep > remaining {
				sleep = remaining
			}
			if remaining <= 0 {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
					Elapsed: time.Since(start), Budget: budget, BP: &bp,
					Reason: fmt.Sprintf("gave up after %s of 429 backpressure (retry budget %s)",
						time.Since(start).Round(time.Second), budget)})
				return nil, fmt.Errorf("llm: retry budget %s exhausted after %s of 429 backpressure",
					budget, time.Since(start).Round(time.Second))
			}
			ev := RetryEvent{Kind: Retry429, Attempt: attempt + 1, Status: status,
				Body:  strings.TrimSpace(firstLineOfBody(string(bodyBytes))),
				Delay: sleep, Elapsed: time.Since(start), Budget: budget,
				BP: &bp, ServerAsked: serverAsked}
			if immediate {
				ev.Reason = fmt.Sprintf("provider queue-timeout — retrying immediately, no backoff (attempt %d, %d/%d immediate retries)",
					attempt+1, queueTimeoutStreak, maxQueueTimeoutStreak)
			}
			c.emitRetry(ev)
			if attempt < retryLogEvery || attempt%retryLogEvery == 0 {
				q := bp.String()
				switch {
				case immediate && q != "":
					log.Printf("llm: provider returned 429 — %s (attempt %d); retrying immediately (%d/%d)",
						q, attempt+1, queueTimeoutStreak, maxQueueTimeoutStreak)
				case immediate:
					log.Printf("llm: provider returned 429 (attempt %d); retrying immediately (%d/%d)",
						attempt+1, queueTimeoutStreak, maxQueueTimeoutStreak)
				case q != "":
					log.Printf("llm: provider returned 429 — %s (attempt %d); retrying in %s",
						q, attempt+1, sleep)
				default:
					log.Printf("llm: provider returned 429 (attempt %d); retrying in %s",
						attempt+1, sleep)
				}
			}
			if !sleepOrCancel(ctx, sleep) {
				return nil, ctx.Err()
			}
		case status >= 500:
			// Breaks a queue-timeout streak: "consecutive" means uninterrupted
			// by any other kind of failure.
			queueTimeoutStreak = 0
			// 5xx path: transient upstream / proxy error. Retry a
			// bounded number of times so the trial doesn't fail
			// on a single bad-gateway blip, but don't loop forever
			// on a real outage — operator hears about it after the
			// cap. Same exp-backoff schedule as 429; Retry-After
			// also honored if the server sends it.
			fiveXXAttempts++
			sleep := backoff
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			ident.heard(resp, bodyBytes, nil)
			d, serverAsked := retryAfterFrom(resp.Header, bodyBytes)
			if serverAsked {
				sleep = d
			}
			// Same additive jitter as the 429 path: a 5xx blip hits every
			// in-flight caller at once, so an unjittered schedule marches them
			// back in together. See retryJitterFraction.
			sleep = jittered(sleep)

			// A 5xx that reports unparseable tool-call arguments is NOT
			// transient: the model produced them deterministically from this
			// exact context, so every retry reproduces the same bytes. Observed
			// on llama.cpp — five attempts, all failing at the identical column,
			// 15s of backoff spent on an outcome that could not change.
			if bodyIsTruncatedToolCall(string(bodyBytes)) {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
					Body: strings.TrimSpace(firstLineOfBody(string(bodyBytes))), Elapsed: time.Since(start), Budget: budget,
					Reason: "not retried: the provider rejected a tool call the model produced, so every retry reproduces it"})
				return nil, &TruncatedToolCallError{Status: status, Body: string(bodyBytes)}
			}
			// A 5xx that says the INPUT was too large is not transient either: the
			// request is the same bytes every time, so every retry reproduces it.
			// Observed as llama.cpp's "input (35871 tokens) is too large to
			// process. increase the physical batch size (current batch size:
			// 8192)" — five attempts and ~15s of backoff spent on an outcome that
			// could not change, and reported as an upstream fault when the caller
			// had simply sent too much at once.
			if bodyIsInputTooLarge(string(bodyBytes)) {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
					Body: strings.TrimSpace(firstLineOfBody(string(bodyBytes))), Elapsed: time.Since(start), Budget: budget,
					Reason: "not retried: the request is too large for this endpoint, so every retry fails identically"})
				return nil, newInputTooLarge(status, string(bodyBytes))
			}
			if fiveXXAttempts >= c.retry5xxAttempts() {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
					Body: strings.TrimSpace(firstLineOfBody(string(bodyBytes))), Elapsed: time.Since(start), Budget: budget,
					Attempts5xx: fiveXXAttempts, Max5xx: c.retry5xxAttempts(),
					Reason: fmt.Sprintf("gave up after %d attempts against status %d", fiveXXAttempts, status)})
				// Carry the SERVER'S OWN MESSAGE. Reporting only the status code
				// discards the one thing that says what to do about it: a corpus
				// spent hours on "llm: status 500 (after 4 retries)" repeated in
				// every failed job, while the endpoint had been saying "input
				// (35871 tokens) is too large to process. increase the physical
				// batch size (current batch size: 8192)" the whole time. The body
				// is already read for retry-after and is capped at 8 KiB.
				if body := strings.TrimSpace(firstLineOfBody(string(bodyBytes))); body != "" {
					return nil, fmt.Errorf("llm: status %d (after %d retries): %s", status, fiveXXAttempts-1, body)
				}
				return nil, fmt.Errorf("llm: status %d (after %d retries)", status, fiveXXAttempts-1)
			}
			// A wait past the budget is cut to what is left, as on the 429 path:
			// refusing it gave up at once on a server whose Retry-After equals
			// the budget. Only a budget with nothing left ends the retrying.
			remaining := time.Until(deadline)
			if sleep > remaining {
				sleep = remaining
			}
			if remaining <= 0 {
				c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt + 1, Status: status,
					Body: strings.TrimSpace(firstLineOfBody(string(bodyBytes))), Elapsed: time.Since(start), Budget: budget,
					Attempts5xx: fiveXXAttempts, Max5xx: c.retry5xxAttempts(),
					Reason: fmt.Sprintf("gave up after %s against status %d (retry budget %s)",
						time.Since(start).Round(time.Second), status, budget)})
				return nil, fmt.Errorf("llm: retry budget %s exhausted after %s (last status %d)",
					budget, time.Since(start).Round(time.Second), status)
			}
			c.emitRetry(RetryEvent{Kind: Retry5xx, Attempt: attempt + 1, Status: status,
				Body:  strings.TrimSpace(firstLineOfBody(string(bodyBytes))),
				Delay: sleep, Elapsed: time.Since(start), Budget: budget,
				Attempts5xx: fiveXXAttempts, Max5xx: c.retry5xxAttempts(), ServerAsked: serverAsked})
			log.Printf("llm: upstream returned %d (5xx attempt %d/%d); retrying in %s",
				status, fiveXXAttempts, c.retry5xxAttempts(), sleep)
			if !sleepOrCancel(ctx, sleep) {
				return nil, ctx.Err()
			}
		default:
			// Anything else (2xx success, 4xx non-429): hand back. A retried call
			// that finally worked says so, so a UI can take its banner down —
			// only for a real success, since a 400 arriving after five 503s is
			// the end of the retrying, not a recovery.
			if attempt > 0 && status < 400 {
				c.emitRetry(RetryEvent{Kind: RetryRecovered, Attempt: attempt + 1, Status: status,
					Elapsed: time.Since(start), Budget: budget})
			}
			return resp, nil
		}
		backoff *= 2
		if backoff > retryMaxBackoff {
			backoff = retryMaxBackoff
		}
	}
}

// transportRetryable reports whether an error from http.Client.Do is worth
// waiting out. True for the ways a restarting or briefly-unreachable gateway
// fails — connection refused, reset, EOF, timeouts, DNS blips.
//
// False for the two classes where waiting is pure delay before the same
// failure:
//
//   - the caller's ctx ended. Retrying past a cancellation is a bug, and the
//     ctx error arrives here wrapped in *url.Error rather than as a status.
//   - configuration faults — a bad scheme or a TLS chain the client will never
//     accept. These are deterministic; no amount of backoff changes them, and
//     retrying buries the real error under budget-exhaustion noise.
func transportRetryable(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostnameErr      x509.HostnameError
		certInvalid      x509.CertificateInvalidError
	)
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) || errors.As(err, &certInvalid) {
		return false
	}
	// net/http reports an unusable URL as a plain string on *url.Error; there is
	// no sentinel to match against.
	if strings.Contains(err.Error(), "unsupported protocol scheme") {
		return false
	}
	return true
}

// retryAfterFrom extracts a retry delay from a throttled/failed response.
// The Retry-After HEADER wins (HTTP standard: seconds, or an HTTP-date; fractions accepted). When absent,
// corrallm-style backpressure BODIES carry the hint as JSON — either a
// top-level "retry_after" or one nested under "error" (the shape corrallm's
// fair-share proxy returns on 429: {"error":{"reason":"queue-timeout",
// "retry_after":10,...}}). Returns ok=false when neither is present, so the
// caller keeps its exponential-backoff schedule. Always clamped to
// retryAfterCeiling so a misbehaving server can't park the daemon.
func retryAfterFrom(h http.Header, body []byte) (time.Duration, bool) {
	if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
		if secs, err := strconv.ParseFloat(ra, 64); err == nil && secs > 0 {
			return clampRetry(secs), true
		}
		if when, err := http.ParseTime(ra); err == nil {
			if d := time.Until(when); d > 0 {
				return clampRetry(d.Seconds()), true
			}
		}
	}
	if len(body) > 0 {
		var parsed struct {
			RetryAfter float64 `json:"retry_after"`
			Error      struct {
				RetryAfter float64 `json:"retry_after"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			secs := parsed.RetryAfter
			if secs == 0 {
				secs = parsed.Error.RetryAfter
			}
			if secs > 0 {
				return clampRetry(secs), true
			}
		}
	}
	return 0, false
}

func clampRetry(secs float64) time.Duration {
	d := time.Duration(secs * float64(time.Second))
	if d > retryAfterCeiling {
		d = retryAfterCeiling
	}
	return d
}

// sleepOrCancel waits sleep duration unless ctx fires first. Returns
// true if the sleep completed, false if ctx canceled — caller returns
// ctx.Err() on the false branch.
func sleepOrCancel(ctx context.Context, sleep time.Duration) bool {
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ChatOpts carries per-call switches.
//
// ToolChoice: "", "auto", "required", or a JSON-encoded
//
//	{"type":"function","function":{"name":"foo"}}.
//	OpenAI-compatible providers honor "required" or a specific
//	tool spec.
//
// TraceID: the value sent in the X-Trace-Id header, for correlation
//
//	only — server-side logs can attribute requests back to a thread.
//	Scheduling priority is keyed off the API key (Authorization
//	Bearer), not this header. Harness Sessions set TraceID = thread
//	id; empty is fine (the header just won't be sent).
//
// Grammar: when non-empty, forwarded as the request body's "grammar"
//
//	field — a GBNF grammar the server constrains token sampling to
//	(llama.cpp / corrallm). Raw passthrough; the server owns the
//	syntax. Use for hard structural guarantees the model cannot
//	violate (vs the client-side agent.Validator fix loop, which
//	corrects a bad reply after the fact).
//
// ResponseFormat: when non-nil, forwarded as the request body's
//
//	"response_format" — e.g. map[string]any{"type":"json_object"} or a
//	{"type":"json_schema","json_schema":{...}} object. Marshaled
//	as-is; the server decides support.
//
// Nil opts behaves as the default.
type ChatOpts struct {
	ToolChoice string
	TraceID    string
	// Headers are extra request headers for this request only, such as
	// OpenRouter's "x-openrouter-trace-<key>". They are applied after the
	// client's own headers and replace a header of the same name. Authorization,
	// Content-Type and X-Api-Key are ignored: a per-request value there would
	// redirect the credential or break the body. Nil adds nothing.
	Headers http.Header
	// PromptCacheKey is sent as the OpenAI "prompt_cache_key" field: an opaque
	// id (at most 256 characters) naming the conversation whose prompt prefix
	// this request extends. OpenAI, Mistral, Together, Moonshot and xAI accept
	// it, OpenRouter reads it, and a slot-affinity proxy (corrallm) uses it to
	// send a conversation back to the KV slot that already holds its prefix.
	//
	// It must stay the same across the turns of one conversation and change
	// after a compaction or fork, because the prefix it names is gone then.
	// agent.Session derives one when this is empty. Never sent on the Messages
	// API (Anthropic caches by cache_control, not by key). An endpoint that
	// refuses the field with a 400/422 is learned (sampling.prompt_cache_key)
	// and the field is dropped on later requests. Empty omits it.
	PromptCacheKey string
	// RequestID identifies this ATTEMPT to a fair-share proxy, and is what lets
	// a retry keep the place in line the previous attempt earned.
	//
	// Distinct from TraceID, which says WHICH THREAD this belongs to and lives
	// for the life of a conversation. A request id names one attempt to get one
	// answer, and its whole purpose is to be reused across the retries of that
	// attempt — including retries this client cannot see.
	//
	// That is the case it exists for. postWithRetry already carries the ticket
	// across its own 429 retries, but a TURN-SCOPE retry (a host re-running the
	// whole turn after a mid-stream death — see TurnRetryBudget) starts a fresh
	// loop, and the caller arrives as a stranger having forfeited the waiting it
	// already did. Setting this from the ticket the previous attempt was given
	// (RetryEvent.BP.Ticket) makes the new call the same customer.
	//
	// PASS BACK THE SERVER'S TICKET, not an id of your own. corrallm signs the
	// ones it mints and grants queue age only to those; an arbitrary id still
	// groups the attempts in its log — which is worth having — but earns no
	// priority, because otherwise priority would be a header anyone can write.
	// Empty means "no id": the server mints one if it turns us away.
	RequestID      string
	Grammar        string
	ResponseFormat any

	// Temperature and Seed pin sampling for reproducibility. Both are pointers
	// so "unset" stays distinct from a deliberate 0 — temperature 0 is exactly
	// the value a caller most wants to send, and a plain float64 could never
	// express it without also forcing it on every caller that had no opinion.
	//
	// A measurement harness needs these: without them the server's own sampling
	// config decides, so a model launched with --temp 0.7 makes a pass/fail
	// probe a coin flip and single-shot runs disagree with themselves.
	// Providers that do not support seed ignore the field.
	Temperature *float64
	Seed        *int

	// Stop ends generation when any of these strings is produced. The provider
	// excludes the matched string from the returned text.
	//
	// Needed with Grammar: a completed grammar does NOT force EOS. Measured with
	// `root ::= call`, the model finished a valid call and then emitted the same
	// call again, repeatedly, to the token cap. Stopping on the block terminator
	// is what actually ends the turn.
	Stop []string

	// MaxTokens caps the completion. 0 = leave it to the server.
	//
	// This matters most with Grammar set. A grammar that permits repetition (a
	// heredoc body is `bodyline*`) never REQUIRES termination, so an unbounded
	// request can run to the context limit instead of finishing — observed as a
	// hang, not an error.
	MaxTokens int

	// Repetition controls. Pointers for the same reason as Temperature: 0 is a
	// meaningful value (it is "off"), and a plain float64 could not distinguish
	// "the caller wants it off" from "the caller had no opinion".
	//
	// These exist because a CUT is not a cure. RepetitionGuard stops a runaway
	// after the fact; it does nothing about the cause, and at temperature 0 the
	// cause is deterministic — measured on one survey page, the same generation
	// was cut three times in 34 seconds with byte-identical output, because a
	// greedy decoder in a repeating basin has no way out. Only sampling does.
	//
	// FrequencyPenalty and PresencePenalty are the OpenAI-standard pair
	// (penalize by count seen, and by seen-at-all). RepeatPenalty is
	// llama.cpp's own multiplicative penalty over a trailing window, ignored by
	// providers that do not implement it — 1.0 is off, ~1.1 is a light touch.
	FrequencyPenalty *float64
	PresencePenalty  *float64
	RepeatPenalty    *float64

	// Reasoning budget. See reasoning.go for the provider mapping — the two
	// dialects use different fields and NEITHER rejects the other's, so a
	// hand-written body cannot tell a working budget from a dropped one.
	//
	// Pointer for the same reason as the penalties: 0 is a meaningful value
	// (llama.cpp reads it as "end reasoning immediately") and -1 means
	// disabled, so a plain int could not express either without also forcing a
	// choice on callers that have none.
	ReasoningBudgetTokens *int

	// ReasoningBudgetMessage is injected at the cut. Only llama.cpp has this;
	// Anthropic ends thinking without saying so. Empty sends nothing.
	ReasoningBudgetMessage string

	// Effort is how hard the model should think: the one reasoning level, in
	// every dialect (effort.go has the table and the clamp by the capability
	// record). EffortUnset sends nothing and leaves the server's default.
	// ReasoningBudgetTokens above is a CAP on the token budget the level implies:
	// with Effort set and a level budget, min(level, explicit); a level with no
	// budget (llama.cpp high, the effort-field dialects) sends the explicit
	// budget as before; explicit 0 caps at zero (llama.cpp budget 0,
	// anthropic-compat no thinking block). With Effort unset the explicit budget
	// is sent exactly as before. The level still decides on/off.
	Effort Effort

	// Provider is OpenRouter's provider routing (`provider` on the body), sent
	// as given; nil omits it. It also picks the capability record the request
	// is shaped by: one route with no fallback (Only, or Order with
	// AllowFallbacks false) uses that route's record; otherwise every route's
	// record applies, narrowest wins (capabilities_provider.go).
	Provider *ProviderRouting

	// DataPolicy asks for zero data retention or no training for this
	// request, tightening Client.DataPolicy (never loosening it). OpenRouter:
	// merged into `provider` as zdr / data_collection "deny". Every other
	// dialect has no request flag and refuses it before sending with
	// ErrDataPolicyUnsupported unless Client.AccountZDR. Unset is byte-identical
	// to before. See datapolicy.go.
	DataPolicy DataPolicy

	// Batch routes the completion to the provider's batch endpoint at the batch
	// token price, instead of the real-time Chat endpoint. With Batch unset the
	// request is byte-identical to today — same URL, same body, same Usage — so
	// turning this on for one call changes nothing about the real-time path.
	Batch bool
	// CompletionWindow is the deadline the provider may take to finish a batch
	// completion; it is sent as a top-level completion_window field. Only
	// meaningful when Batch is set. Zero omits the field and leaves the
	// provider's default window to the server.
	CompletionWindow time.Duration
}

// applySampling copies pinned sampling params onto an outgoing request body.
//
// A method rather than a free function because the reasoning knobs it forwards
// are dialect-dependent, and the dialect is a property of the client (its model
// and base URL), not of the options.
func (c *Client) applySampling(body map[string]any, opts *ChatOpts) {
	c.applySamplingWith(body, opts, c.Capabilities())
}

// wireMaxTokens is the output cap a chat body asks for, as the endpoint will
// read it: max_completion_tokens over max_tokens (the shim's own precedence),
// and on the Messages API, with neither set, the default the shim fills in
// (defaultStreamMaxTokens 64000 streamed, defaultMaxTokens 16000 not; shim.go
// request translation). The Client passes shim.Options{} so Options.MaxTokens
// never applies. Those two numbers are the shim's unexported constants, copied
// here (exporting them is a shim release); the test
// TestUsageMaxTokensMessagesAPIDefaultMatchesWhatTheShimSent fails if they drift. Read off the body
// map after the capability clamp, not re-derived from ChatOpts.
func (c *Client) wireMaxTokens(body map[string]any) int {
	if n := bodyInt(body["max_completion_tokens"]); n > 0 {
		return n
	}
	if n := bodyInt(body["max_tokens"]); n > 0 {
		return n
	}
	if c.usesMessagesAPI() {
		if s, _ := body["stream"].(bool); s {
			return 64000
		}
		return 16000
	}
	return 0
}

// applySamplingWith is applySampling with the record the level is resolved by.
func (c *Client) applySamplingWith(body map[string]any, opts *ChatOpts, caps Capabilities) {
	// OpenRouter caches Claude when asked, with one top-level field that it
	// advances along the conversation. Its address only: a proxy in front of it
	// may refuse the field.
	if strings.Contains(c.baseURL, "openrouter.ai") && strings.Contains(c.model, "claude") {
		body["cache_control"] = map[string]any{"type": "ephemeral"}
	}
	if opts == nil {
		return
	}
	c.applyReasoningWith(body, opts, caps)
	if opts.Temperature != nil {
		body["temperature"] = *opts.Temperature
	}
	if opts.Seed != nil {
		body["seed"] = *opts.Seed
	}
	if opts.MaxTokens > 0 {
		body["max_tokens"] = opts.MaxTokens
	}
	if len(opts.Stop) > 0 {
		body["stop"] = opts.Stop
	}
	if opts.FrequencyPenalty != nil {
		body["frequency_penalty"] = *opts.FrequencyPenalty
	}
	if opts.PresencePenalty != nil {
		body["presence_penalty"] = *opts.PresencePenalty
	}
	if opts.RepeatPenalty != nil {
		body["repeat_penalty"] = *opts.RepeatPenalty
	}
}

// chatBody is the request body both chat paths send, so a field one honors the
// other cannot drop: tool_choice, grammar and response_format are as binding on
// a non-streaming call as on a streaming one.
//
// It returns what the capability record changed on the way out (translate);
// the caller reports those when it sends, so a body built only to compare
// against another reports nothing.
func (c *Client) chatBody(ctx context.Context, messages []Message, tools []ToolDef, opts *ChatOpts, stream bool) (map[string]any, []Translation) {
	// A raw probe resolves the level against the static table only: the probe
	// is how the record gets made, and must not be shaped by it.
	raw := isRawProbe(ctx)
	caps := Capabilities{}
	if !raw {
		var pin []string
		if opts != nil {
			pin = opts.Provider.pinned()
		}
		caps = c.capsFor(pin)
	}
	// Tool-message media goes where this endpoint takes it (toolmedia.go), and
	// an assistant message's reasoning into this endpoint's field (replay.go).
	wire, replayTr := c.replayReasoning(c.wireMessageList(messages, caps), caps)
	body := map[string]any{
		"model":    c.wireModel(ctx),
		"messages": wire,
		"stream":   stream,
	}
	if stream {
		// Ask the provider for token usage on the final stream chunk.
		// Honored by OpenAI; Anthropic-via-compat provides usage by
		// default; other providers silently ignore.
		body["stream_options"] = map[string]any{"include_usage": true}
	}
	if c.User != "" {
		body["user"] = c.User
	}
	if opts != nil && opts.PromptCacheKey != "" && !c.usesMessagesAPI() {
		body["prompt_cache_key"] = opts.PromptCacheKey
	}
	if opts != nil && opts.Provider != nil && !c.usesMessagesAPI() {
		body["provider"] = opts.Provider
	}
	// After the caller's routing, which it tightens; a raw probe carries it too.
	c.applyDataPolicy(body, opts)
	if len(tools) > 0 {
		body["tools"] = tools
	}
	if opts != nil && opts.ToolChoice != "" {
		// Forward raw — "required" / "auto" / "none" pass through as
		// strings; an object-shaped choice is JSON-decoded first so the
		// body marshals it correctly.
		if strings.HasPrefix(opts.ToolChoice, "{") {
			var obj any
			if err := json.Unmarshal([]byte(opts.ToolChoice), &obj); err == nil {
				body["tool_choice"] = obj
			}
		} else {
			body["tool_choice"] = opts.ToolChoice
		}
	}
	// Constrained-decoding passthroughs. grammar (GBNF) and
	// response_format are server-side sampling constraints — llama.cpp /
	// corrallm honor them; providers that don't simply ignore the fields.
	if opts != nil && opts.Grammar != "" {
		body["grammar"] = opts.Grammar
	}
	if opts != nil && opts.ResponseFormat != nil {
		body["response_format"] = opts.ResponseFormat
	}
	c.applySamplingWith(body, opts, caps)
	if raw {
		return body, nil
	}
	var trs []Translation
	if replayTr != nil {
		trs = append(trs, *replayTr)
	}
	if opts != nil && opts.Effort != EffortUnset {
		// Reported on every request that did not get the level it asked for,
		// after the record's last lesson: the resend after a refusal rebuilds
		// this body, so the new level is reported in the same call.
		ch := EffortFor(c.dialect(), c.usesMessagesAPI(), c.model, caps, opts.Effort)
		sent, reason := ch.Effective, ch.Reason
		if sent != EffortUnset {
			// What applyReasoningWith wrote for the budget dialects: a cap or a
			// max_tokens reduction is a change the caller did not ask for.
			if plan := budgetFor(c.dialect(), opts, sent, caps); plan.note != "" {
				if plan.none {
					sent = EffortNone
				}
				if reason != "" {
					reason += "; "
				}
				reason += plan.note
			}
		}
		if c.dialect() == DialectOpenAI && !c.usesMessagesAPI() && sent != EffortUnset {
			// Written by applyReasoningWith for this dialect; reported so a
			// host can log it. A record that refuses the field drops it in
			// translateWith, and that drop is its own Translation.
			if n, ok := openAIBudget(opts, sent); ok {
				if !budgetFieldsRefused(caps) {
					if reason != "" {
						reason += "; "
					}
					reason += fmt.Sprintf("reasoning_budget_tokens %d sent", n)
				}
			}
		}
		if sent != ch.Wanted || reason != "" {
			trs = append(trs, Translation{Key: "effort", Sent: string(sent), Wanted: string(ch.Wanted), Reason: reason})
		}
	}
	return body, append(trs, c.translateWith(body, opts, caps)...)
}

// ChatStream sends a chat completion request with streaming enabled.
// It returns a channel that emits StreamChunks as they arrive.
func (c *Client) ChatStream(ctx context.Context, messages []Message, tools []ToolDef, opts *ChatOpts) (<-chan StreamChunk, error) {
	resp, sent, callStart, err := c.sendChat(ctx, messages, tools, opts, true)
	if err != nil {
		return nil, err
	}
	ch := make(chan StreamChunk, 64)
	go c.pumpStream(ctx, resp, ch, messages, tools, opts, callStart, sent)
	return ch, nil
}

// pumpStream owns the caller's channel for one ChatStream call and re-sends the
// request when the provider reports a transient error inside the 200 stream
// BEFORE anything reached the caller.
//
// Why here and not in postWithRetry: that loop classifies a status code, and
// this failure has status 200 — it is only knowable by reading the first
// events. Why not peek in ChatStream before returning: that would hold the call
// until the first token. The attempt already runs in a goroutine and owns every
// send, so it can know exactly whether it forwarded anything; that is the
// condition that makes a retry invisible. After the first forwarded chunk the
// reply is partly the caller's, a resend would regenerate it from scratch, and
// the typed error is returned instead.
//
// Same policy as the HTTP path: the sleep is the error's own retry_after when it
// gave one, else the exponential schedule, jittered additively, and the whole
// request (callStart onward, so HTTP retries count too) is bounded by
// Client.RetryBudget and ctx. A refused attempt skips its bookkeeping (OnUsage,
// observeStream) — it produced no reply — so a retried call is counted once,
// by the attempt that answered or the one that finally gave up.
func (c *Client) pumpStream(ctx context.Context, resp *http.Response, ch chan<- StreamChunk, messages []Message, tools []ToolDef, opts *ChatOpts, callStart time.Time, sent sentRequest) {
	defer close(ch)
	budget := c.retryBudget()
	deadline := callStart.Add(budget)
	backoff := retryInitialBackoff
	var sleep time.Duration
	// queueTimeoutStreak and immediate: see immediateQueueRetry. Same rule and
	// limit as the 429 path.
	queueTimeoutStreak := 0
	immediate := false
	gate := func(err error) bool {
		var se *StreamError
		retryable := false
		var hint time.Duration
		switch {
		case errors.As(err, &se):
			retryable, hint = se.Retryable(), se.RetryAfter
		case stallOf(err) != nil:
			retryable = true
		}
		if !retryable || ctx.Err() != nil {
			return false
		}
		reason := ""
		if se != nil {
			reason = se.Reason
		}
		var immDelay time.Duration
		immediate, immDelay = immediateQueueRetry(reason, &queueTimeoutStreak)
		if immediate {
			sleep = immDelay
		} else {
			sleep = backoff
			if hint > 0 {
				sleep = hint
			}
			sleep = jittered(sleep)
		}
		if time.Now().Add(sleep).After(deadline) {
			c.emitRetry(RetryEvent{Kind: RetryGiveUp, Err: err, Elapsed: time.Since(callStart), Budget: budget,
				Reason: fmt.Sprintf("gave up on a stream failure after %s (retry budget %s): %v",
					time.Since(callStart).Round(time.Second), budget, err)})
			return false
		}
		return true
	}
	for attempt := 1; ; attempt++ {
		se := c.streamAttempt(ctx, c.streamBody(resp.Body), ch, messages, callStart, c.metaFromCall(resp.Header, ctx, opts), sent, opts != nil && opts.Batch, gate)
		if se == nil {
			if attempt > 1 {
				c.emitRetry(RetryEvent{Kind: RetryRecovered, Attempt: attempt, Elapsed: time.Since(callStart), Budget: budget})
			}
			return
		}
		ev := RetryEvent{Kind: RetryStall, Attempt: attempt, Err: se,
			Delay: sleep, Elapsed: time.Since(callStart), Budget: budget}
		var streamErr *StreamError
		if errors.As(se, &streamErr) {
			ev.Kind, ev.Body, ev.ServerAsked = RetryStream, streamErr.Message, streamErr.RetryAfter > 0 && !immediate
		}
		if immediate {
			ev.Reason = fmt.Sprintf("provider queue-timeout — retrying immediately, no backoff (attempt %d, %d/%d immediate retries)",
				attempt, queueTimeoutStreak, maxQueueTimeoutStreak)
			log.Printf("llm: stream failed before any output (attempt %d): %v; retrying immediately (%d/%d)",
				attempt, se, queueTimeoutStreak, maxQueueTimeoutStreak)
		} else {
			log.Printf("llm: stream failed before any output (attempt %d): %v; resending in %s", attempt, se, sleep)
		}
		c.emitRetry(ev)
		if !sleepOrCancel(ctx, sleep) {
			ch <- StreamChunk{Error: ctx.Err().Error()}
			return
		}
		if !immediate {
			backoff *= 2
			if backoff > retryMaxBackoff {
				backoff = retryMaxBackoff
			}
		}
		var err error
		resp, _, _, err = c.sendChat(ctx, messages, tools, opts, true)
		if err != nil {
			ch <- StreamChunk{Error: err.Error()}
			return
		}
	}
}

// sendChat builds the chat body, sends it, and returns the 200 response. A
// refusal is learned from (capabilities_learn.go) and returned as the same
// error as before; unless NoResendOnRefusal it may be sent once more, translated
// by what it taught. callStart is taken BEFORE the first request so latency
// includes retries, queueing, a cold model load and a resend — the parts that
// make a call slow are exactly the parts a server-side number would omit.
func (c *Client) sendChat(ctx context.Context, messages []Message, tools []ToolDef, opts *ChatOpts, stream bool) (*http.Response, sentRequest, time.Time, error) {
	ident := identFor(ctx, opts)
	var bm batchMode
	if opts != nil {
		bm = batchMode{batch: opts.Batch, window: opts.CompletionWindow}
	}
	callStart := time.Now()
	// The data policy is decided before a body is built: a refusal sends
	// nothing (datapolicy.go).
	if err := c.checkChatPolicy(messages, opts); err != nil {
		return nil, sentRequest{}, callStart, err
	}
	ask := routeAsk{policy: c.policyFor(opts), at: callStart}
	var pin []string
	if opts != nil && !c.usesMessagesAPI() {
		pin = opts.Provider.pinned()
	}
	// Every response the retry loop consumes is a route the request reached.
	if c.OnRoute != nil {
		ident.onResponse = func(status int, h http.Header, b []byte, err error) {
			c.emitRoute(newRoute(status, h, routeFieldsOf(b), ask), err)
		}
	}
	body, trs := c.chatBody(ctx, messages, tools, opts, stream)
	ask.model, _ = body["model"].(string)
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, sentRequest{}, callStart, fmt.Errorf("llm: marshal: %w", err)
	}
	for resent := false; ; resent = true {
		c.reportTranslations(trs)
		resp, err := c.postChatWithRetryBatch(ctx, payload, ident, bm)
		raw := isRawProbe(ctx)
		if err != nil {
			if !raw {
				c.learnFromChatError(err, "")
			}
			return nil, sentRequest{}, callStart, err
		}
		if resp.StatusCode == http.StatusOK {
			// The accepted effort is learned by the reader (ChatWithOpts,
			// observeStream): the route that served it is in the body.
			sent := sentFrom(body)
			sent.raw = raw
			sent.maxTokens = c.wireMaxTokens(body)
			sent.ask, sent.pin = ask, pin
			return resp, sent, callStart, nil
		}
		msg := readErrorBody(resp)
		route := newRoute(resp.StatusCode, resp.Header, routeFieldsOf([]byte(msg)), ask)
		// No endpoint matches the data policy: never learned from, never
		// resent (a resend could only be looser).
		if reason, ok := dataPolicyRefusal(resp.StatusCode, msg); ok {
			err := &DataPolicyError{Status: resp.StatusCode, Body: msg, Asked: ask.policy, Reason: reason, Route: &route}
			c.emitRoute(route, err)
			return nil, sentRequest{}, callStart, err
		}
		if raw {
			err := statusErrorBody(resp.StatusCode, msg)
			c.emitRoute(route, err)
			return nil, sentRequest{}, callStart, err
		}
		taught, err := c.chatRefusal(resp, msg, body)
		c.emitRoute(route, err)
		if !taught || c.NoResendOnRefusal || resent {
			return nil, sentRequest{}, callStart, err
		}
		nbody, ntrs := c.chatBody(ctx, messages, tools, opts, stream)
		npayload, merr := json.Marshal(nbody)
		if merr != nil || bytes.Equal(npayload, payload) {
			// The fact is real but does not change what is sent: the same
			// bytes would fail the same way.
			return nil, sentRequest{}, callStart, err
		}
		body, trs, payload = nbody, ntrs, npayload
	}
}

// statusError formats a non-2xx response into an error that INCLUDES a snippet
// of the response body — the provider's error message (e.g. a 400 explaining
// which tool schema it rejected) is the single most useful thing for debugging
// an integration, and dropping it turns every failure into an opaque "status
// 400". Closes the body.
func statusError(resp *http.Response) error {
	return statusErrorBody(resp.StatusCode, readErrorBody(resp))
}

// readErrorBody reads and closes a non-2xx body, trimmed, capped at 4 KiB.
func readErrorBody(resp *http.Response) string {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	return strings.TrimSpace(string(body))
}

// statusErrorBody is statusError for a body already read: the chat path reads
// it once and both learns from it and returns it.
func statusErrorBody(status int, msg string) error {
	// A 4xx that says the request does not fit is the one refusal a caller can
	// act on without a human: send less. llama.cpp answers an over-window prompt
	// with 400 exceed_context_size_error, OpenAI with 400 context_length_exceeded.
	// Typed so the caller can shrink; still never retried as-is (postWithRetry
	// hands 4xx back), because the same bytes fail the same way.
	if (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge) &&
		bodyIsInputTooLarge(msg) {
		return newInputTooLarge(status, msg)
	}
	if msg == "" {
		return fmt.Errorf("llm: status %d", status)
	}
	return fmt.Errorf("llm: status %d: %s", status, msg)
}

// Chat sends a non-streaming chat completion request.
func (c *Client) Chat(ctx context.Context, messages []Message, tools []ToolDef) (*ChatResult, error) {
	return c.ChatWithOpts(ctx, messages, tools, nil)
}

// chatBodyBytes sends a non-streaming chat request and reads the whole body. A
// stall while reading (see StallError) happens before anything reached the
// caller, so the request is resent, with the same jitter and bounds as the
// other retries: Client.RetryBudget from the first attempt, and ctx.
func (c *Client) chatBodyBytes(ctx context.Context, messages []Message, tools []ToolDef, opts *ChatOpts) (*http.Response, sentRequest, time.Time, []byte, error) {
	first := time.Now()
	budget := c.retryBudget()
	backoff := retryInitialBackoff
	for attempt := 1; ; attempt++ {
		resp, sent, callStart, err := c.sendChat(ctx, messages, tools, opts, false)
		if err != nil {
			return nil, sentRequest{}, callStart, nil, err
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			c.emitRoute(newRoute(resp.StatusCode, resp.Header, routeFields{}, sent.ask), err)
		}
		if err == nil {
			if attempt > 1 {
				c.emitRetry(RetryEvent{Kind: RetryRecovered, Attempt: attempt, Elapsed: time.Since(first), Budget: budget})
			}
			return resp, sent, callStart, raw, nil
		}
		if stallOf(err) == nil || ctx.Err() != nil {
			return nil, sentRequest{}, callStart, nil, fmt.Errorf("llm: read: %w", err)
		}
		sleep := jittered(backoff)
		if time.Since(first)+sleep > budget {
			c.emitRetry(RetryEvent{Kind: RetryGiveUp, Attempt: attempt, Err: err, Elapsed: time.Since(first), Budget: budget,
				Reason: fmt.Sprintf("gave up on a stalled response after %s (retry budget %s): %v",
					time.Since(first).Round(time.Second), budget, err)})
			return nil, sentRequest{}, callStart, nil, fmt.Errorf("llm: read: %w", err)
		}
		c.emitRetry(RetryEvent{Kind: RetryStall, Attempt: attempt, Err: err, Delay: sleep, Elapsed: time.Since(first), Budget: budget})
		log.Printf("llm: response stalled (attempt %d): %v; resending in %s", attempt, err, sleep)
		if !sleepOrCancel(ctx, sleep) {
			return nil, sentRequest{}, callStart, nil, ctx.Err()
		}
		backoff *= 2
		if backoff > retryMaxBackoff {
			backoff = retryMaxBackoff
		}
	}
}

// citationsFromRaw reads the citation blocks out of a Messages-API reply body.
// Only the Anthropic shape carries them, and the shim's OpenAI translation has
// no place for them — so they are read from the raw body before it is
// translated, which is the only point where they exist. An OpenAI-shaped body
// (no content blocks) yields none, as does a reply with no citations.
func citationsFromRaw(raw []byte) []Citation {
	var body struct {
		Content []struct {
			Type      string `json:"type"`
			Citations []struct {
				Type           string `json:"type"`
				DocumentIndex  int    `json:"document_index"`
				CitedText      string `json:"cited_text"`
				StartCharIndex *int   `json:"start_char_index"`
				EndCharIndex   *int   `json:"end_char_index"`
			} `json:"citations"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil
	}
	var out []Citation
	for _, b := range body.Content {
		if b.Type != "text" {
			continue
		}
		for _, ci := range b.Citations {
			c := Citation{
				DocumentIndex:  ci.DocumentIndex,
				CitationText:   ci.CitedText,
				StartCharIndex: -1,
				EndCharIndex:   -1,
			}
			if ci.StartCharIndex != nil {
				c.StartCharIndex = *ci.StartCharIndex
			}
			if ci.EndCharIndex != nil {
				c.EndCharIndex = *ci.EndCharIndex
			}
			out = append(out, c)
		}
	}
	return out
}

// ChatWithOpts is Chat with sampling and constrained-decoding options.
func (c *Client) ChatWithOpts(ctx context.Context, messages []Message, tools []ToolDef, opts *ChatOpts) (*ChatResult, error) {
	resp, sent, callStart, raw, err := c.chatBodyBytes(ctx, messages, tools, opts)
	if err != nil {
		return nil, err
	}

	// Citations live on the raw Messages-API body only: the shim's OpenAI
	// translation has no field for them, so read them before translating.
	var citations []Citation
	if c.usesMessagesAPI() {
		citations = citationsFromRaw(raw)
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content          string          `json:"content"`
				ToolCalls        []ToolCall      `json:"tool_calls"`
				ReasoningContent string          `json:"reasoning_content"`
				Reasoning        string          `json:"reasoning"`
				ReasoningDetails json.RawMessage `json:"reasoning_details"`
			} `json:"message"`
			FinishReason       string `json:"finish_reason"`
			NativeFinishReason string `json:"native_finish_reason"`
		} `json:"choices"`
		ID    string `json:"id"`
		Model string `json:"model"`
		Usage *Usage `json:"usage"`
	}
	// The route that served the reply, then the effort it took: an error after
	// this point is about the body, not the request.
	sent.provider = providerOf(resp.Header, raw)
	c.observeAccepted(sent)
	// The route, from the body as the provider sent it (before the shim).
	route := newRoute(resp.StatusCode, resp.Header, routeFieldsOf(raw), sent.ask)
	if c.usesMessagesAPI() {
		if raw, err = shim.Response(raw, shim.StreamOptions{Prices: c.ClaudePrices}); err != nil {
			err = fmt.Errorf("llm: messages reply: %w", err)
			c.emitRoute(route, err)
			return nil, err
		}
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		err = fmt.Errorf("llm: decode: %w", err)
		c.emitRoute(route, err)
		return nil, err
	}
	// A reply from outside the pin is delivered to OnUsage and OnRoute like
	// any other (the host's audit needs it most), then returned as an error.
	var mismatch error
	if m := routeMismatch(sent.pin, route.Served, route.Provider); m != nil {
		m.Route = &route
		mismatch = m
	}
	defer c.emitRoute(route, mismatch)
	if c.OnUsage != nil {
		meta := c.metaFromCall(resp.Header, ctx, opts)
		if result.Usage != nil || meta.reported() {
			u := Usage{}
			if result.Usage != nil {
				u = *result.Usage
			}
			u.LatencyMS = time.Since(callStart).Milliseconds()
			c.stampFor(meta, &u, usageCost(raw), result.Model, opts != nil && opts.Batch)
			u.Model = result.Model
			u.ResponseID = result.ID
			if len(result.Choices) > 0 {
				u.FinishReason = result.Choices[0].FinishReason
				u.NativeFinishReason = result.Choices[0].NativeFinishReason
			}
			u.MaxTokens = sent.maxTokens
			r := route
			u.Route = &r
			c.OnUsage(u)
		}
	}
	if mismatch != nil {
		return nil, mismatch
	}
	if len(result.Choices) == 0 {
		return &ChatResult{Citations: citations}, nil
	}
	c.observeToolChoice(sent, result.Choices[0].FinishReason, len(result.Choices[0].Message.ToolCalls))
	msg := result.Choices[0].Message
	ds := parseReasoningDetails(msg.ReasoningDetails)
	reasoning := msg.ReasoningContent + msg.Reasoning
	if reasoning == "" {
		reasoning = reasoningFromDetails(ds)
	}
	return &ChatResult{
		Content:         msg.Content,
		ToolCalls:       msg.ToolCalls,
		Citations:       citations,
		Reasoning:       reasoning,
		ReasoningOpaque: marshalReasoningDetails(mergeReasoningDetails(nil, ds)),
	}, nil
}

// readStream parses SSE events from the response body.
//
// Content deltas are forwarded immediately (per token, for streaming
// to the UI). Tool-call deltas are *accumulated* internally — the
// OpenAI streaming protocol fragments each call's arguments across
// many chunks keyed by `index`. Emitting a chunk per fragment would
// dispatch one fake tool call per character of arguments. Tool calls
// are flushed as complete StreamChunks at `finish_reason` time.
//
// Usage lands on a final chunk (often a no-choices one when
// `stream_options.include_usage=true`); forward as soon as seen.
// readStream parses the SSE body. callStart is when the request was issued, so
// usage chunks can carry the round-trip latency no provider reports.
//
// sent is what the request asked for that the stream can confirm or deny
// (capabilities_learn.go); the zero value asks nothing.
func (c *Client) readStream(ctx context.Context, body io.ReadCloser, ch chan<- StreamChunk, history []Message, callStart time.Time, meta responseMeta, sent sentRequest) {
	defer close(ch)
	c.streamAttempt(ctx, body, ch, history, callStart, meta, sent, false, nil)
}

// streamAttempt reads one response. It does not close ch. When gate is non-nil
// and a provider error event (*StreamError) or a stall (*StallError) arrives
// before ANY chunk was sent to ch and gate says yes, it sends nothing, skips its
// end-of-stream bookkeeping and returns the error so the caller can resend;
// every other path returns nil.
func (c *Client) streamAttempt(ctx context.Context, body io.ReadCloser, rawCh chan<- StreamChunk, history []Message, callStart time.Time, meta responseMeta, sent sentRequest, batch bool, gate func(error) bool) (retry error) {
	defer body.Close()
	// forwarded: something reached the caller, so a resend can no longer be
	// invisible. Every send in this function goes through send.
	forwarded := false
	// endErr is the error the stream ended in, for OnRoute: the first error
	// chunk sent.
	var endErr error
	send := func(sc StreamChunk) {
		forwarded = true
		if endErr == nil {
			endErr = sc.Err()
		}
		rawCh <- sc
	}

	// lastUsage is what OnUsage gets, once, when the stream ends — not per
	// usage chunk, since a provider may send more than one and a host totalling
	// cost would count it twice. Deferred after close(ch), so it runs first.
	var lastUsage *Usage
	// streamModel is the first non-empty "model" any chunk carried; stamped on
	// the Usage because the usage chunk itself may omit it.
	var streamModel string
	// lastModel is the last non-empty "model" any chunk carried — the
	// body-only value Usage.Model reports, distinct from streamModel's
	// first-seen semantics.
	var lastModel string
	// streamID is the first non-empty top-level "id" any chunk carried.
	var streamID string
	// lastFinish and lastNative are the finish_reason and OpenRouter's
	// native_finish_reason as the stream sent them. Kept verbatim: the client
	// itself acts only on "length" and "content_filter", but a host needs the
	// rest to tell an empty reply from a refused or malformed one.
	var lastFinish, lastNative string
	// fingerprint is the first non-empty system_fingerprint any chunk carried.
	var fingerprint string
	// obs is what this stream showed about the endpoint, read by the route
	// below and learned by the defer after it.
	obs := streamObservation{served: meta.served}
	// servedDigest is the header's, replaced by a late comment (as obs.served).
	servedDigest := meta.servedDigest
	streamRoute := func() Route {
		return Route{Provider: obs.provider, Served: obs.served, ServedDigest: servedDigest, Lane: meta.lane,
			RequestedModel: sent.ask.model, Model: lastModel, GenerationID: streamID,
			RequestIDs: meta.ids, Fingerprint: fingerprint, DataPolicy: sent.ask.policy, Status: http.StatusOK,
			Requested: sent.ask.at, Completed: time.Now()}
	}
	defer func() {
		route := streamRoute()
		if retry != nil {
			// A response was received and refused; the resend is another.
			c.emitRoute(route, retry)
			return
		}
		defer c.emitRoute(route, endErr)
		if c.OnUsage == nil {
			return
		}
		if lastUsage != nil {
			// The finish words are the stream's LAST ones, not the ones seen
			// when the usage chunk was stamped: a server that sends usage
			// before (or beside) the finish chunk otherwise reports an empty
			// FinishReason. A copy, because *lastUsage already went to the
			// caller in a chunk.
			u := *lastUsage
			u.FinishReason, u.NativeFinishReason = lastFinish, lastNative
			u.MaxTokens = sent.maxTokens
			lateServedModel(&u, obs.served)
			u.Route = &route
			c.OnUsage(u)
		} else if meta.reported() {
			u := Usage{LatencyMS: time.Since(callStart).Milliseconds()}
			c.stampFor(meta, &u, nil, streamModel, batch)
			lateServedModel(&u, obs.served)
			u.Model = lastModel
			u.ResponseID = streamID
			u.FinishReason, u.NativeFinishReason = lastFinish, lastNative
			u.MaxTokens = sent.maxTokens
			u.Route = &route
			c.OnUsage(u)
		}
	}()
	// obs is learned in a defer registered after the others so it runs BEFORE
	// close(ch): a consumer that sees the channel close also sees the facts.
	defer func() {
		if retry == nil {
			c.observeStream(sent, obs)
		}
	}()

	// stampUsage is the one place a usage chunk gets what the client measured
	// and what the headers said.
	stampUsage := func(u *Usage, timings *Timings, data string) {
		u.LatencyMS = time.Since(callStart).Milliseconds()
		u.Timings = timings
		c.stampFor(meta, u, usageCost([]byte(data)), streamModel, batch)
		lateServedModel(u, obs.served)
		u.Model = lastModel
		u.ResponseID = streamID
		u.FinishReason, u.NativeFinishReason = lastFinish, lastNative
		u.MaxTokens = sent.maxTokens
		lastUsage = u
		obs.usage = true
	}

	// A Reader, not a Scanner: one SSE event is one line and a provider may
	// send a single data line far larger than any fixed token cap (a big
	// tool-call argument or a base64 payload).
	reader := bufio.NewReader(body)
	var readErr error

	// Tool-call accumulator. Keyed by index from the streaming protocol.
	// Order is maintained via toolOrder (deltas might arrive out of
	// numeric order, but typically index 0 streams first).
	toolBuf := map[int]*ToolCall{}
	var toolOrder []int
	// Stream forensics: on an abrupt end these are the difference between
	// "the provider truncated us" and "we mishandled a normal stream".
	var sawDone, sawFinish bool
	var events, contentChars int
	// details is the round's reasoning_details, merged (replay.go); it rides
	// on the Done chunks. plainReasoning: a delta carried reasoning_content or
	// reasoning, so details text is never read as reasoning text again (the
	// shim sends a thinking block's whole text once more, with its signature,
	// at the block's end).
	var details []reasoningItem
	plainReasoning := false
	opaque := func() json.RawMessage { return marshalReasoningDetails(details) }

	// The degenerate-loop watcher for this stream. Nil only when the guard is
	// off and the host installed none.
	var watch StreamWatcher
	if c.Watch != nil {
		watch = c.Watch(history)
	} else if !c.Repetition.Off {
		watch = NewStreamWatcher(c.Repetition)
	}
	// cutLoop reports the loop and ends the stream. Returning closes the body
	// (deferred above), which disconnects — and the disconnect is what makes the
	// server abandon the generation instead of running it to the context limit.
	cutLoop := func(info *RepetitionInfo) {
		obs.failed = true
		log.Printf(
			"llm: CUT A LOOPING GENERATION after %d events (%d content chars) — the model %s. "+
				"The stream was closed client-side; output up to the cut is kept. This is a MODEL "+
				"fault (degenerate repetition), not a transport error, and is not worth retrying "+
				"unchanged.", events, contentChars, info)
		send(StreamChunk{Done: true, StopReason: StopReasonRepetition, Repetition: info})
	}

	// flushTools emits the accumulated calls. reason is the provider's
	// finish_reason ("" when the stream simply ended).
	//
	// Calls with unparseable arguments ARE emitted. The transport's job is to
	// report faithfully what the provider sent, not to decide the turn's fate:
	// swallowing the call here would abort the turn with no tool_result, so the
	// model never learns its call was cut off and cannot retry smaller. The
	// consumer (agent.Session) refuses to DISPATCH such a call and answers it
	// with an error result instead — which keeps the call/result pair intact and
	// closes the loop.
	//
	// A clean finish is NOT evidence the payload is whole: a generation stopped
	// by the context window or a token cap terminates cleanly — measured
	// finish_reason="length" WITH [DONE], carrying 450 chars of unterminated
	// JSON. So the log below fires on every path, not just an abrupt end.
	flushTools := func(reason string) (truncated []string) {
		for _, idx := range toolOrder {
			tc := toolBuf[idx]
			if tc == nil {
				continue
			}
			// Default the type — OpenAI omits "function" on later
			// deltas but the dispatcher expects it set.
			if tc.Type == "" {
				tc.Type = "function"
			}
			if !json.Valid([]byte(tc.Function.Arguments)) {
				truncated = append(truncated, tc.Function.Name)
				why := "the stream ended before they were complete"
				if reason != "" {
					why = "generation stopped early (finish_reason=" + reason + ")"
				}
				log.Printf(
					"llm: TRUNCATED TOOL CALL — %q has unparseable arguments (%d chars) because %s. "+
						"It is emitted so the caller can answer it with an error result, but it must "+
						"NOT be dispatched or persisted verbatim. Cause is upstream, not the caller.",
					tc.Function.Name, len(tc.Function.Arguments), why)
			}
			send(StreamChunk{ToolCall: tc})
			obs.toolCalls++
		}
		toolBuf = map[int]*ToolCall{}
		toolOrder = nil
		return truncated
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF {
				readErr = err
			}
			if line == "" {
				break
			}
			// A final line without its newline is still a line.
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		// The SSE spec makes the space after the colon optional.
		data, isData := strings.CutPrefix(line, "data:")
		if !isData {
			// corrallm's late header: the lane that served, known only after
			// the response headers went out.
			if s, ok := lateServed(line); ok {
				obs.served = s
			} else if d, ok := lateServedDigest(line); ok {
				servedDigest = d
			}
			continue
		}
		data = strings.TrimPrefix(data, " ")
		events++
		if data == "[DONE]" {
			sawDone = true
			obs.done = true
			_ = flushTools("")
			send(StreamChunk{Done: true, ReasoningOpaque: opaque()})
			return
		}

		// Streaming-delta shape. Note `Index` on each tool_call entry —
		// OpenAI uses it to thread fragments of the same call together.
		var event struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
					// Two names for one thing. See StreamChunk.Reasoning.
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
					// OpenRouter's structured form of the same reasoning. Read
					// only when both fields above are empty. See reasoningFromDetails.
					// Raw: merged verbatim into the replay record (replay.go).
					ReasoningDetails json.RawMessage `json:"reasoning_details"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id,omitempty"`
						Type     string `json:"type,omitempty"`
						Function struct {
							Name string `json:"name,omitempty"`
							// RawMessage, not string: a provider that sends the
							// object directly would otherwise fail this event's
							// unmarshal, and the loop below drops unparseable
							// events without a word. See normalizeArgs.
							Arguments json.RawMessage `json:"arguments,omitempty"`
						} `json:"function"`
					} `json:"tool_calls,omitempty"`
				} `json:"delta"`
				FinishReason string `json:"finish_reason"`
				// OpenRouter: the upstream provider's own finish word.
				NativeFinishReason string `json:"native_finish_reason"`
			} `json:"choices"`
			Usage *Usage `json:"usage"`
			// Loop is set by a proxy that cut the stream for looping.
			Loop *RepetitionInfo `json:"loop"`
			// Timings is a SIBLING of usage in llama.cpp's final event, not a
			// member of it; folded into Usage where Usage is stamped below.
			Timings *Timings        `json:"timings"`
			Error   json.RawMessage `json:"error"`
			// Provider is OpenRouter's upstream that served the chunk.
			Provider          string `json:"provider"`
			SystemFingerprint string `json:"system_fingerprint"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			continue
		}
		if fingerprint == "" {
			fingerprint = event.SystemFingerprint
		}
		if obs.provider == "" {
			obs.provider = strings.TrimSpace(event.Provider)
			// A provider outside the pin ends the stream at its first word:
			// nothing more from it reaches the caller as a reply.
			if m := routeMismatch(sent.pin, obs.served, obs.provider); m != nil {
				if streamID == "" {
					streamID = event.ID
				}
				if event.Model != "" {
					lastModel = event.Model
				}
				r := streamRoute()
				m.Route = &r
				obs.failed = true
				send(StreamChunk{Error: m.Error(), RouteMismatch: m})
				return nil
			}
		}
		if se := parseStreamError(event.Error); se != nil {
			if obs.provider == "" {
				obs.provider = metadataProvider(se.Metadata)
			}
			// A context refusal inside the stream (basalt after a model swap,
			// llama.cpp's slot check) is the same condition as the HTTP 400 and
			// gets the same type, so a caller's shrink-and-resend runs. Checked
			// before the gate: resending the same bytes fails the same way,
			// whatever code the event carries (llama.cpp's batch overflow says
			// 500, which the gate would otherwise retry).
			tooLarge := streamInputTooLarge(se, data)
			// A data-policy refusal is never resent (Retryable says no) and
			// is typed as the refusal before a stream is.
			var policy *DataPolicyError
			if se.isDataPolicy() {
				r := streamRoute()
				st := se.Status
				if st == 0 {
					st = http.StatusForbidden
				}
				policy = &DataPolicyError{Status: st, Body: se.Raw, Asked: sent.ask.policy,
					Reason: ReasonZDRUnavailable, Route: &r}
			}
			// Nothing sent yet and the gate agrees it is transient: let the
			// caller resend. See pumpStream.
			if tooLarge == nil && policy == nil && gate != nil && !forwarded && gate(se) {
				return se
			}
			// Hand back whatever arguments had accumulated. The buffer holds the
			// partial write at exactly this moment; returning without it drops
			// work the caller could otherwise resume from.
			obs.failed = true
			send(StreamChunk{Error: se.Error(), StreamErr: se, InputTooLarge: tooLarge, DataPolicy: policy,
				PartialToolCalls: partialTools(toolBuf, toolOrder)})
			return
		}
		if streamID == "" {
			streamID = event.ID
		}
		if streamModel == "" {
			streamModel = event.Model
		}
		if event.Model != "" {
			lastModel = event.Model
		}
		// Usage-only chunk (no choices) — providers using
		// stream_options.include_usage send one of these after content.
		if len(event.Choices) == 0 {
			if event.Usage != nil {
				stampUsage(event.Usage, event.Timings, data)
				send(StreamChunk{Usage: event.Usage})
			}
			continue
		}
		choice := event.Choices[0]
		if choice.NativeFinishReason != "" {
			lastNative = choice.NativeFinishReason
		}
		if choice.FinishReason != "" {
			lastFinish = choice.FinishReason
		}

		// Reasoning is forwarded as it arrives, like content, and kept apart
		// from it: it is not part of the reply and is never replayed as reply
		// text (replay.go sends it back in its own field, when asked).
		r := choice.Delta.ReasoningContent + choice.Delta.Reasoning
		if r != "" {
			plainReasoning = true
		}
		ds := parseReasoningDetails(choice.Delta.ReasoningDetails)
		details = mergeReasoningDetails(details, ds)
		fromDetails := false
		if r == "" && !plainReasoning {
			r = reasoningFromDetails(ds)
			fromDetails = r != ""
		}
		if r != "" {
			if obs.reasoningField == "" {
				obs.reasoningField = reasoningFieldReasoning
				if choice.Delta.ReasoningContent != "" {
					obs.reasoningField = reasoningFieldContent
				}
				if fromDetails {
					obs.reasoningField = reasoningFieldDetails
				}
			}
			send(StreamChunk{Reasoning: r})
			if watch != nil {
				if info := watch.Watch(ChannelReasoning, r); info != nil {
					// The copies are in the reasoning, not the reply: there is
					// nothing of them for the caller to trim.
					info.Trailing = 0
					cutLoop(info)
					return
				}
			}
		}

		// Forward content immediately for token-level streaming.
		if choice.Delta.Content != "" {
			contentChars += len(choice.Delta.Content)
			send(StreamChunk{Content: choice.Delta.Content})
			if watch != nil {
				if info := watch.Watch(ChannelContent, choice.Delta.Content); info != nil {
					cutLoop(info)
					return
				}
			}
		}

		// Accumulate tool-call fragments by index.
		for _, td := range choice.Delta.ToolCalls {
			tc, ok := toolBuf[td.Index]
			if !ok {
				tc = &ToolCall{}
				toolBuf[td.Index] = tc
				toolOrder = append(toolOrder, td.Index)
			}
			if td.ID != "" {
				tc.ID = td.ID
			}
			if td.Type != "" {
				tc.Type = td.Type
			}
			if td.Function.Name != "" {
				tc.Function.Name = td.Function.Name
			}
			// Fragments concatenate: the protocol splits one call's arguments
			// across many deltas. normalizeArgs unquotes each fragment back to
			// the raw characters the model produced.
			if frag := normalizeArgs(td.Function.Arguments); frag != "" {
				tc.Function.Arguments += frag
				if watch == nil {
					continue
				}
				if info := watch.Watch(ToolChannel(td.Index), frag); info != nil {
					// The name is known by now even though it arrived on an
					// earlier delta than the fragment that tripped this.
					if tc.Function.Name != "" {
						info.Where = "tool:" + tc.Function.Name + " arguments"
					}
					// The accumulated call is DISCARDED, not flushed: its
					// arguments are mid-loop and unparseable, and emitting it
					// would put a call built from garbage into the history. The
					// consumer answers the repetition itself.
					cutLoop(info)
					return
				}
			}
		}

		// finish_reason marks the end of the assistant's response. For
		// "tool_calls" it's the trigger to flush the accumulated calls;
		// for "stop" with no tool calls accumulated, just done.
		if choice.FinishReason != "" {
			sawFinish = true
			// A proxy cut this stream for looping. The caller answers it like a
			// cut of our own, and open tool calls are dropped for the same reason
			// as there. A bare content_filter is some provider's own refusal.
			if choice.FinishReason == "content_filter" && event.Loop != nil {
				obs.failed = true
				send(StreamChunk{Done: true, StopReason: StopReasonRepetition, Repetition: event.Loop})
				return
			}
			if tw, ok := watch.(ToolCallWatcher); ok {
				for _, idx := range toolOrder {
					tc := toolBuf[idx]
					if info := tw.WatchToolCall(tc.Function.Name, tc.Function.Arguments); info != nil {
						cutLoop(info)
						return
					}
				}
			}
			truncated := flushTools(choice.FinishReason)
			obs.finish = choice.FinishReason
			done := StreamChunk{Done: true, FinishReason: lastFinish, NativeFinishReason: lastNative, ReasoningOpaque: opaque()}
			// "length" is the provider saying it ran out of room. Reported on
			// the Done chunk rather than swallowed, because the caller is the
			// only party that knows which ceiling was hit — the max_tokens it
			// sent, or the window. See StopReasonLength.
			if choice.FinishReason == "length" {
				done.StopReason = StopReasonLength
				done.TruncatedToolCalls = truncated
			}
			if event.Usage != nil {
				stampUsage(event.Usage, event.Timings, data)
				done.Usage = event.Usage
			}
			// A proxy saw a loop and let the stream pass. Information only: with
			// no StopReason nothing was cut, and what it means is the caller's.
			done.Repetition = event.Loop
			send(done)
		} else if event.Usage != nil {
			// Same stamp as the other two emission points: a usage chunk that
			// skipped it would report the round as all work.
			stampUsage(event.Usage, event.Timings, data)
			send(StreamChunk{Usage: event.Usage})
		}
	}
	if readErr != nil {
		stall := stallOf(readErr)
		if stall != nil && gate != nil && !forwarded && gate(stall) {
			return stall
		}
		send(StreamChunk{Error: readErr.Error(), Stall: stall})
	}
	// The stream ended WITHOUT a finish_reason — a dropped connection, a server
	// that gave up mid-generation, a truncated body. Anything still in the
	// accumulator is therefore INCOMPLETE.
	//
	// Flushing it as a normal tool call is how a malformed call enters a
	// conversation in the first place: the provider never sent one, we
	// manufacture it from a partial buffer, the caller dispatches it and
	// persists it, and every later request carrying that history is rejected at
	// parse time by any server that deserializes arguments to render them.
	//
	// So emit partials as an ERROR carrying the fragments, never as ToolCalls.
	// The caller can salvage the text; it cannot mistake it for a real call.
	if partial := partialTools(toolBuf, toolOrder); len(partial) > 0 {
		// Loud and specific: this is a PROVIDER fault (it closed the body
		// mid-message), and the numbers below are what distinguish it from a
		// client-side parsing mistake. Without them a reader sees only "bad
		// JSON somewhere" and blames the wrong component — which is exactly
		// what happened when this bug was first hit.
		var names []string
		bytes := 0
		for _, tc := range partial {
			names = append(names, tc.Function.Name)
			bytes += len(tc.Function.Arguments)
		}
		detail := fmt.Sprintf(
			"llm: PROVIDER TRUNCATED THE STREAM — body closed after %d events (%d content chars) "+
				"with finish_reason=%v and [DONE]=%v; %d tool call(s) %v left incomplete with %d "+
				"argument chars buffered. The partial call is NOT usable and was discarded rather "+
				"than emitted: persisting it would make every later request carrying this history "+
				"fail to parse. Cause is upstream (context exhausted mid-generation, or a dropped "+
				"connection), not the caller.",
			events, contentChars, sawFinish, sawDone, len(partial), names, bytes)
		log.Print(detail)
		send(StreamChunk{Error: detail, PartialToolCalls: partial})
		return
	}
	// No partial call, but also no terminator: the body closed with neither
	// [DONE] nor a finish_reason. The text so far reads as a complete answer to
	// a caller that sees only a closed channel, so say it is not. A read error
	// has already been reported above.
	if readErr == nil && !sawDone && !sawFinish {
		detail := fmt.Sprintf(
			"llm: PROVIDER TRUNCATED THE STREAM — body closed after %d events (%d content chars) "+
				"with no finish_reason and no [DONE]. The reply is incomplete. Cause is upstream "+
				"(a dropped connection or a server that gave up), not the caller.", events, contentChars)
		log.Print(detail)
		send(StreamChunk{Error: detail})
	}
	return nil
}

// StreamChunkToSSE formats a StreamChunk as an SSE event string.
func StreamChunkToSSE(chunk StreamChunk) string {
	var buf bytes.Buffer
	if chunk.Content != "" {
		buf.WriteString(fmt.Sprintf("data: %s\n\n", jsonString(map[string]string{"type": "content", "text": chunk.Content})))
	}
	if chunk.ToolCall != nil {
		call, _ := json.Marshal(chunk.ToolCall)
		buf.WriteString(fmt.Sprintf("data: %s\n\n", jsonString(map[string]any{"type": "tool_call", "call": string(call)})))
	}
	if chunk.Done {
		buf.WriteString("data: [DONE]\n\n")
	}
	if chunk.Error != "" {
		buf.WriteString(fmt.Sprintf("data: %s\n\n", jsonString(map[string]string{"type": "error", "text": chunk.Error})))
	}
	return buf.String()
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// partialTools snapshots the tool-call accumulator for an error chunk. The
// entries are incomplete by construction — the point is to let a caller see how
// far a cut-off write got, not to execute them.
func partialTools(buf map[int]*ToolCall, order []int) []ToolCall {
	if len(buf) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(buf))
	for _, idx := range order {
		if tc := buf[idx]; tc != nil {
			out = append(out, *tc)
		}
	}
	return out
}

// TruncatedToolCallError reports a response whose tool-call arguments could not
// be parsed because generation was CUT OFF — typically the context window
// filling mid-argument while the model writes a large file.
//
// It is separated from ordinary 5xx precisely so a caller does not retry it: at
// temperature 0 the same context reproduces the same truncation byte for byte.
// The useful responses are to compact the context and re-issue, or to ask for a
// smaller edit — not to try again unchanged.
type TruncatedToolCallError struct {
	Status int
	Body   string
}

func (e *TruncatedToolCallError) Error() string {
	return fmt.Sprintf("llm: tool-call arguments truncated (status %d) — context likely exhausted mid-write", e.Status)
}

// BudgetSpentError reports an HTTP 402: a spend budget that refills at a reset
// time is gone. It also reports a provider's own billing refusal sent as 400,
// 403 or 429 (Anthropic's low credit balance and workspace limit, OpenAI's
// insufficient_quota), recognised by marker text and typed
// upstream_funds_exhausted; Status stays the real one. corrallm types it as
// budget_exhausted, allocation_exhausted or allocation_spent (BP.Type); BP.AskedWait is the time to the reset (absent for
// allocation_spent, a meaningless 1s for a total), and BP.Budgets names each
// spent budget.
//
// Typed, and never retried, because the useful response is the CALLER'S: fall
// back to another model or stop. Waiting it out is hours. Its Error() text
// deliberately avoids the words TransientUpstream matches, and TransientUpstream
// also rejects the type outright — a spent budget is not the server going away.
type BudgetSpentError struct {
	Status int
	BP     Backpressure
	Body   string
}

func (e *BudgetSpentError) Error() string {
	s := fmt.Sprintf("llm: budget spent (status %d", e.Status)
	if e.BP.Type != "" {
		s += ", " + e.BP.Type
	}
	s += ", not retried)"
	if e.BP.Message != "" {
		return s + ": " + e.BP.Message
	}
	if body := strings.TrimSpace(firstLineOfBody(e.Body)); body != "" {
		return s + ": " + body
	}
	return s
}

// InputTooLargeError reports that the endpoint refused the REQUEST for its size
// — llama.cpp's physical batch, or a context that cannot hold the prompt.
//
// Typed rather than a bare fmt.Errorf because two callers have to act on it and
// neither can match a sentence reliably. A caller sending a document has to send
// less, and DiscoverContext has to read it as "this size does not fit", which is
// the whole answer the probe is looking for — string-matched, it read as a
// transport failure and aborted the probe on the exact endpoint that needed it.
//
// The Error() text is unchanged: it is already recorded in job rows.
type InputTooLargeError struct {
	Status int
	Body   string
	// PromptTokens and ContextTokens are the endpoint's own counts — the prompt
	// it measured and the window it holds — or 0 when the body did not say.
	// They are what a caller shrinks by: its estimate said the prompt fit, and
	// the ratio between the two is how far off that estimate was.
	PromptTokens  int
	ContextTokens int
	// Stream is the provider's error event when the refusal arrived inside a
	// 200 stream rather than as the response; nil for an HTTP refusal. Body is
	// that event's data then. Unwrap returns it, so errors.As finds either type.
	Stream *StreamError
}

// Unwrap returns the in-stream error event this refusal was read from, or nil.
func (e *InputTooLargeError) Unwrap() error {
	if e.Stream == nil {
		return nil
	}
	return e.Stream
}

// streamInputTooLarge types an error event inside a 200 stream as a context
// refusal when its payload says so, by the same classifier and count reader as
// an HTTP body. data is the event's whole payload (`{"error":{...}}`), so
// llama.cpp's n_prompt_tokens/n_ctx fields are read where they sit. Status is
// the event's own code or status when it is an HTTP-like number (llama.cpp
// sends 400), else 200, the status the response actually had. Nil when the
// event is any other error.
func streamInputTooLarge(se *StreamError, data string) *InputTooLargeError {
	if se == nil || !bodyIsInputTooLarge(data) {
		return nil
	}
	status := se.Status
	var n int
	if _, err := fmt.Sscanf(se.Code, "%d", &n); err == nil && n >= 400 && n <= 599 {
		status = n
	}
	if status < 400 || status > 599 {
		status = http.StatusOK
	}
	e := newInputTooLarge(status, data)
	e.Stream = se
	return e
}

// newInputTooLarge builds the error and reads the endpoint's token counts out
// of the body, from llama.cpp's n_prompt_tokens/n_ctx fields or from the
// sentence the OpenAI-shaped servers write.
func newInputTooLarge(status int, body string) *InputTooLargeError {
	e := &InputTooLargeError{Status: status, Body: body}
	e.PromptTokens, e.ContextTokens = overflowCounts(body)
	return e
}

var (
	// llama.cpp: "request (89653 tokens) exceeds the available context size (86016 tokens)"
	reLlamaOverflow = regexp.MustCompile(`request \((\d+) tokens\) exceeds the available context size \((\d+) tokens\)`)
	// OpenAI and vLLM: "maximum context length is 128000 tokens"
	reMaxContext = regexp.MustCompile(`maximum context length is (\d+) tokens`)
	// OpenAI: "your messages resulted in 130000 tokens"; vLLM: "(4000 in the messages"
	rePromptTokens = regexp.MustCompile(`resulted in (\d+) tokens|\((\d+) in the messages`)
	// Anthropic: "prompt is too long: 208310 tokens > 200000 maximum"
	reAnthropicOverflow = regexp.MustCompile(`(\d+) tokens > (\d+) maximum`)
	// basalt: "prompt (98347 tokens) + max tokens (32768) exceeds the context (131072)"
	reBasaltOverflow = regexp.MustCompile(`prompt \((\d+) tokens\) \+ max tokens \(\d+\) exceeds the context \((\d+)\)`)
	// basalt, a prompt that fills the window alone (serve/prompt.py room_error):
	// "prompt (131000 tokens) leaves no room to answer in the context (131072)"
	reBasaltNoRoom = regexp.MustCompile(`prompt \((\d+) tokens\) leaves no room to answer in the context \((\d+)\)`)
	// llama.cpp server-context.cpp: "input (90000 tokens) is larger than the max
	// context size (86016 tokens). skipping"
	reLlamaLarger = regexp.MustCompile(`input \((\d+) tokens\) is larger than the max context size \((\d+) tokens\)`)
	// vLLM v1 input_processor.py _validate_prompt_len: "The decoder prompt
	// (length 5000) is longer than the maximum model length of 4096." (also the
	// "... plus the number of requested output tokens (at least 1) is longer
	// than ..." form, for a prompt exactly the window's length)
	reVLLMModelLen = regexp.MustCompile(`prompt \(length (\d+)\)[^.]*? is longer than the maximum model length of (\d+)`)
)

// overflowCounts extracts (prompt, context) token counts from an overflow body.
// Either is 0 when absent.
func overflowCounts(body string) (prompt, window int) {
	var j struct {
		Error struct {
			NPrompt int `json:"n_prompt_tokens"`
			NCtx    int `json:"n_ctx"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(body), &j) == nil && j.Error.NPrompt > 0 {
		return j.Error.NPrompt, j.Error.NCtx
	}
	atoi := func(s string) int { n, _ := strconv.Atoi(s); return n }
	if m := reLlamaOverflow.FindStringSubmatch(body); m != nil {
		return atoi(m[1]), atoi(m[2])
	}
	if m := reAnthropicOverflow.FindStringSubmatch(body); m != nil {
		return atoi(m[1]), atoi(m[2])
	}
	for _, re := range []*regexp.Regexp{reBasaltOverflow, reBasaltNoRoom, reLlamaLarger, reVLLMModelLen} {
		if m := re.FindStringSubmatch(body); m != nil {
			return atoi(m[1]), atoi(m[2])
		}
	}
	if m := reMaxContext.FindStringSubmatch(body); m != nil {
		window = atoi(m[1])
	}
	if m := rePromptTokens.FindStringSubmatch(body); m != nil {
		prompt = atoi(m[1] + m[2])
	}
	return prompt, window
}

func (e *InputTooLargeError) Error() string {
	if body := strings.TrimSpace(firstLineOfBody(e.Body)); body != "" {
		return fmt.Sprintf("llm: input too large for this endpoint (status %d, not retried): %s", e.Status, body)
	}
	return fmt.Sprintf("llm: input too large for this endpoint (status %d, not retried)", e.Status)
}

// bodyIsInputTooLarge recognises the endpoint complaining that the REQUEST did
// not fit — a batch or context overflow. Deterministic: the same bytes fail the
// same way, so retrying is pure delay before an identical failure. The fix is in
// the caller (send less), which it cannot learn while this looks transient.
//
// The built-in phrase list is consulted first; profile phrases (loaded with
// LoadProfiles, wired by ProfileSet.Attach — profiles_attach.go) are consulted
// AFTER it, ADDITIVELY: a profile can add phrasings to this list, never
// replace or remove a built-in. That is what lets an endpoint whose overflow
// wording agentkit has never seen be handled by dropping a file on the machine
// that met the endpoint, instead of an agentkit release.
func bodyIsInputTooLarge(body string) bool {
	if bodyIsInputTooLargeBuiltIn(body) {
		return true
	}
	return bodyMatchesProfilePhrase(errorClassInputTooLarge, body)
}

// bodyIsInputTooLargeBuiltIn is the hard-coded phrase list. It only ever grows
// by release; profile phrasings live beside it in the profile-phrase store,
// consulted by bodyIsInputTooLarge.
func bodyIsInputTooLargeBuiltIn(body string) bool {
	b := strings.ToLower(body)
	if b == "" {
		return false
	}
	return strings.Contains(b, "too large to process") ||
		strings.Contains(b, "physical batch size") ||
		strings.Contains(b, "exceeds the available context") ||
		// basalt: "request exceeds the context window: prompt (N tokens) + max
		// tokens (M) exceeds the context (W)" (2026-12-06, dun on TB2: the
		// turn failed instead of the caller shrinking the request).
		strings.Contains(b, "exceeds the context window") ||
		strings.Contains(b, "context_length_exceeded") ||
		strings.Contains(b, "maximum context length") ||
		strings.Contains(b, "prompt is too long") ||
		strings.Contains(b, "exceed_context_size") ||
		// llama.cpp server-context.cpp, the message of an
		// exceed_context_size_error that can arrive without its type (an
		// in-stream error carries the message): "input (N tokens) is larger
		// than the max context size (M tokens)".
		strings.Contains(b, "larger than the max context size") ||
		// vLLM v1 (input_processor.py _validate_prompt_len), a 400: "The
		// decoder prompt (length N) is longer than the maximum model length of
		// M." Its other overflow ("This model's maximum context length is")
		// is matched above.
		strings.Contains(b, "longer than the maximum model length") ||
		// SGLang (older tokenizer_manager; litellm's context-window list
		// carries it): "The input (N tokens) is longer than the model's
		// context length (M tokens)." Current SGLang says "Requested token
		// count exceeds the model's maximum context length", matched above.
		strings.Contains(b, "longer than the model's context length")
}

// firstLineOfBody trims a provider error body to something loggable.
func firstLineOfBody(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// bodyIsTruncatedToolCall recognises the provider's complaint that it could not
// parse tool-call arguments. Deliberately narrow: a generic 5xx stays retryable,
// since only THIS shape is known to be deterministic.
func bodyIsTruncatedToolCall(body string) bool {
	if body == "" {
		return false
	}
	b := strings.ToLower(body)
	if !strings.Contains(b, "tool call") && !strings.Contains(b, "tool_call") {
		return false
	}
	return strings.Contains(b, "parse") &&
		(strings.Contains(b, "unexpected end") ||
			strings.Contains(b, "missing closing quote") ||
			strings.Contains(b, "parse_error") ||
			strings.Contains(b, "invalid string"))
}
