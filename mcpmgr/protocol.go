package mcpmgr

// The MCP layer: the handshake and the request methods this package speaks, on
// top of a JSON-RPC transport — stdio (jsonrpc.go) or Streamable HTTP
// (http.go).
//
// The vocabulary is initialize + tools/list + tools/call, the read side of
// resources (resources/list, resources/read) and of prompts (prompts/list,
// prompts/get), plus the notifications/initialized we owe the server and
// whatever notifications it pushes back. That subset has been stable across
// every published revision of the MCP spec, which is what makes owning this
// code cheap.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"strings"
)

// requestedProtocolVersion is what we offer in the handshake — the newest
// revision whose semantics for our three methods have been verified here. A
// server responds with the version it chose, which may be older.
const requestedProtocolVersion = "2025-06-18"

// maxToolPages bounds cursor-following in listTools. A server that keeps
// handing back a fresh cursor forever is broken, and an unbounded loop turns
// that into a hang at daemon boot.
const maxToolPages = 100

// toolDesc is one entry of tools/list.
//
// InputSchema is map[string]any ON PURPOSE. JSON Schema is an open vocabulary
// and a tool's schema is the only thing steering a constrained decoder: $defs,
// oneOf, additionalProperties, patternProperties, per-property descriptions.
// Decoding it into a struct with fields for {type, properties, required} —
// which is what the previous MCP library did — silently deleted the rest
// before any caller could see it. Round-trip it verbatim instead.
type toolDesc struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	// Kept raw and un-normalized; see MCPTool.
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

type listToolsResult struct {
	Tools      []toolDesc `json:"tools"`
	NextCursor string     `json:"nextCursor"`
}

// callToolResult is the tools/call reply. Content blocks are left as raw maps
// so an unrecognized block type degrades to its JSON rather than being dropped
// — a result the client cannot classify is still a result the model can read.
type callToolResult struct {
	Content           []map[string]any `json:"content"`
	IsError           bool             `json:"isError"`
	StructuredContent json.RawMessage  `json:"structuredContent,omitempty"`
}

// transport is one JSON-RPC connection to one MCP server.
type transport interface {
	call(ctx context.Context, method string, params, out any) error
	notify(ctx context.Context, method string, params any) error
	close() error
	setNotificationHandler(fn func(method string, params map[string]any))
	setRequestHandler(fn connRequestHandler)
}

// mcpClient speaks MCP over a transport.
type mcpClient struct{ transport }

type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      struct {
		Name    string `json:"name"`
		Title   string `json:"title"`
		Version string `json:"version"`
	} `json:"serverInfo"`
	// Instructions is the server's own account of what it is for and how to
	// use it (optional in the spec).
	Instructions string `json:"instructions"`
	// raw is the whole result, for fields this library does not model (a
	// server's own extensions beside the spec's).
	raw json.RawMessage
}

// initialize performs the MCP handshake: send initialize, then the
// notifications/initialized the server is entitled to wait for before
// answering anything else. Skipping that notification is a silent failure mode
// — a strict server accepts the connection and then refuses every call.
func (c mcpClient) initialize(ctx context.Context, clientName, clientVersion string, capabilities map[string]any) (*initializeResult, error) {
	if capabilities == nil {
		capabilities = map[string]any{}
	}
	var raw json.RawMessage
	err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": requestedProtocolVersion,
		"clientInfo":      map[string]any{"name": clientName, "version": clientVersion},
		// Present even when empty (the field is not optional). The host
		// declares what it will answer (MCPConfig.ClientCapabilities, e.g.
		// roots); with none set it is {} and the server must not ask.
		"capabilities": capabilities,
	}, &raw)
	if err != nil {
		return nil, err
	}
	var res initializeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode initialize result: %w", err)
	}
	res.raw = raw

	// Deliberately NOT policed against a list of known versions. We speak a
	// three-method subset that has not changed across revisions, so rejecting
	// a server for negotiating a version newer than this library knows about
	// would break working setups to enforce nothing. An empty version is a
	// different matter: it means the peer is not an MCP server.
	if res.ProtocolVersion == "" {
		return nil, fmt.Errorf("server negotiated no protocol version")
	}

	if err := c.notify(ctx, "notifications/initialized", map[string]any{}); err != nil {
		return nil, fmt.Errorf("initialized notification: %w", err)
	}
	return &res, nil
}

// listTools enumerates the server's tools, following pagination cursors.
func (c mcpClient) listTools(ctx context.Context, serverName string) ([]toolDesc, error) {
	var all []toolDesc
	cursor := ""
	for range maxToolPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var res listToolsResult
		if err := c.call(ctx, "tools/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		// A repeated cursor is the shape a paging bug actually takes; treat it
		// as the end rather than looping on it.
		if res.NextCursor == "" || res.NextCursor == cursor {
			return all, nil
		}
		cursor = res.NextCursor
	}
	// Return what we have rather than failing outright — a truncated tool set
	// is more useful than none — but say so, because silently advertising a
	// partial set is how a tool goes "missing" with nothing to point at.
	log.Printf("mcp: %s: stopped following tools/list cursors after %d pages; tool set may be truncated",
		serverName, maxToolPages)
	return all, nil
}

// callToolWire sends tools/call and returns the result bytes untouched. Both
// callTool (rendered) and callToolRaw decode from it, so there is one request
// path: thread scoping, secrets and cancellation apply to both.
func (c mcpClient) callToolWire(ctx context.Context, name string, args map[string]any) (json.RawMessage, error) {
	if args == nil {
		// Send an empty object, not null: servers that unmarshal arguments
		// into a struct reject null, and a caller passing no arguments is
		// indistinguishable from one passing {}.
		args = map[string]any{}
	}
	var raw json.RawMessage
	if err := c.call(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	}, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// callTool invokes one tool.
func (c mcpClient) callTool(ctx context.Context, name string, args map[string]any) (*callToolResult, error) {
	raw, err := c.callToolWire(ctx, name, args)
	if err != nil {
		return nil, err
	}
	var res callToolResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("decode tools/call result: %w", err)
	}
	return &res, nil
}

// ContentBlock is one entry of a tools/call result's content. The typed
// fields cover text, image, audio, resource (embedded: Resource) and
// resource_link (uri, name, mimeType, title, description); Raw is the block's
// JSON as sent, so a type this package does not know survives intact.
type ContentBlock struct {
	Type        string           `json:"type"`
	Text        string           `json:"text,omitempty"`
	Data        string           `json:"data,omitempty"`
	MimeType    string           `json:"mimeType,omitempty"`
	URI         string           `json:"uri,omitempty"`
	Name        string           `json:"name,omitempty"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Resource    *ResourceContent `json:"resource,omitempty"`
	Raw         json.RawMessage  `json:"-"`
}

// CallToolResult is a tools/call reply, unrendered. Raw is the whole result.
type CallToolResult struct {
	Content           []ContentBlock
	StructuredContent json.RawMessage
	IsError           bool
	Raw               json.RawMessage
}

func (c mcpClient) callToolRaw(ctx context.Context, name string, args map[string]any) (*CallToolResult, error) {
	raw, err := c.callToolWire(ctx, name, args)
	if err != nil {
		return nil, err
	}
	var w struct {
		Content           []json.RawMessage `json:"content"`
		IsError           bool              `json:"isError"`
		StructuredContent json.RawMessage   `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("decode tools/call result: %w", err)
	}
	res := &CallToolResult{IsError: w.IsError, StructuredContent: w.StructuredContent, Raw: raw}
	for _, b := range w.Content {
		var cb ContentBlock
		// A block that is not an object stays raw with an empty Type.
		_ = json.Unmarshal(b, &cb)
		cb.Raw = b
		res.Content = append(res.Content, cb)
	}
	return res, nil
}

// Resource is one entry of resources/list.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceContent is one entry of a resources/read reply: Text for a text
// resource, Blob (base64) for a binary one.
type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// Prompt is one entry of prompts/list.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// PromptMessage is one message of a prompts/get reply. Content is one content
// block, kept raw for the same reason tool results are; Text renders it.
type PromptMessage struct {
	Role    string         `json:"role"`
	Content map[string]any `json:"content"`
}

func (p PromptMessage) Text() string { return renderContent([]map[string]any{p.Content}) }

// listResources enumerates the server's resources, following cursors.
func (c mcpClient) listResources(ctx context.Context, serverName string) ([]Resource, error) {
	var all []Resource
	cursor := ""
	for range maxToolPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var res struct {
			Resources  []Resource `json:"resources"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := c.call(ctx, "resources/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Resources...)
		if res.NextCursor == "" || res.NextCursor == cursor {
			return all, nil
		}
		cursor = res.NextCursor
	}
	log.Printf("mcp: %s: stopped following resources/list cursors after %d pages", serverName, maxToolPages)
	return all, nil
}

func (c mcpClient) readResource(ctx context.Context, uri string) ([]ResourceContent, error) {
	var res struct {
		Contents []ResourceContent `json:"contents"`
	}
	if err := c.call(ctx, "resources/read", map[string]any{"uri": uri}, &res); err != nil {
		return nil, err
	}
	return res.Contents, nil
}

// listPrompts enumerates the server's prompts, following cursors.
func (c mcpClient) listPrompts(ctx context.Context, serverName string) ([]Prompt, error) {
	var all []Prompt
	cursor := ""
	for range maxToolPages {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var res struct {
			Prompts    []Prompt `json:"prompts"`
			NextCursor string   `json:"nextCursor"`
		}
		if err := c.call(ctx, "prompts/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Prompts...)
		if res.NextCursor == "" || res.NextCursor == cursor {
			return all, nil
		}
		cursor = res.NextCursor
	}
	log.Printf("mcp: %s: stopped following prompts/list cursors after %d pages", serverName, maxToolPages)
	return all, nil
}

func (c mcpClient) getPrompt(ctx context.Context, name string, args map[string]string) (string, []PromptMessage, error) {
	if args == nil {
		args = map[string]string{}
	}
	var res struct {
		Description string          `json:"description"`
		Messages    []PromptMessage `json:"messages"`
	}
	if err := c.call(ctx, "prompts/get", map[string]any{"name": name, "arguments": args}, &res); err != nil {
		return "", nil, err
	}
	return res.Description, res.Messages, nil
}

// renderContent flattens MCP content blocks into the single string a tool
// result has to be on the wire to the model.
//
// The default branch is load-bearing: MCP keeps adding block types, and a
// client that recognizes only text would drop the payload of every one it does
// not know. Emitting the JSON keeps the information in front of the model even
// when this package has no idea what it is.
func renderContent(content []map[string]any) string {
	var parts []string
	for _, block := range content {
		typ, _ := block["type"].(string)
		switch typ {
		case "text":
			s, _ := block["text"].(string)
			parts = append(parts, s)
		case "image":
			// The payload is base64 of a picture: tens of thousands of tokens
			// of noise the model cannot see through. Say what arrived.
			data, _ := block["data"].(string)
			mime, _ := block["mimeType"].(string)
			n := base64.StdEncoding.DecodedLen(len(data))
			if raw, err := base64.StdEncoding.DecodeString(data); err == nil {
				n = len(raw)
			}
			parts = append(parts, fmt.Sprintf("[image: %s, %d bytes]", mime, n))
		default:
			b, err := json.Marshal(block)
			if err != nil {
				continue
			}
			parts = append(parts, string(b))
		}
	}
	return strings.Join(parts, "\n")
}

// renderResult renders a tools/call result. structuredContent is the
// machine-readable twin of content; a server may send only it, and an empty
// string would read to the model as a tool that answered nothing.
func renderResult(res *callToolResult) string {
	out := renderContent(res.Content)
	if out == "" && len(res.StructuredContent) > 0 && string(res.StructuredContent) != "null" {
		return string(res.StructuredContent)
	}
	return out
}

// contentText pulls just the text blocks out, for building an error message
// from an isError result.
func contentText(content []map[string]any) []string {
	var msgs []string
	for _, block := range content {
		if t, _ := block["type"].(string); t == "text" {
			if s, ok := block["text"].(string); ok {
				msgs = append(msgs, s)
			}
		}
	}
	return msgs
}

// normalizeSchema fills in the sub-fields a JSON Schema must have for strict
// consumers, WITHOUT rewriting the rest of it.
//
// An MCP tool with no arguments commonly advertises `{"type":"object"}` or
// omits the schema entirely. Marshalled back out with nil sub-fields that
// becomes `"required": null`, which is invalid JSON Schema — llama.cpp rejects
// the whole chat request with `type must be array, but is null`, taking every
// other tool down with it.
//
// The copy is shallow and every unrecognized key is carried over untouched:
// this normalizes, it does not reconstruct. Anything it does not know about is
// none of its business.
func normalizeSchema(raw map[string]any) map[string]any {
	out := make(map[string]any, len(raw)+3)
	maps.Copy(out, raw)
	if t, _ := out["type"].(string); t == "" {
		out["type"] = "object"
	}
	if out["properties"] == nil {
		out["properties"] = map[string]any{}
	}
	if out["required"] == nil {
		out["required"] = []any{}
	}
	return out
}
