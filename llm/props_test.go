package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestPropsReadCachedAndShared is the composition test the spec is judged by:
// one cached /props read serves every caller of the endpoint's facts. Exactly
// one server hit serves both the ContextWindow caller and the
// chat_template / chat_template_caps caller; when the endpoint's model set
// changes the cache is invalidated and refetched.
func TestPropsReadCachedAndShared(t *testing.T) {
	var hits int32
	ids := []string{"llama-3", "qwen2"}
	const propsBody = `{"n_ctx":0,"default_generation_settings":{"n_ctx":180224},"chat_template":"<tpl>","chat_template_caps":{"supports_preserve_reasoning":true}}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/props"):
			atomic.AddInt32(&hits, 1)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, propsBody)
		case r.URL.Path == "/v1/models":
			type entry struct {
				ID string `json:"id"`
			}
			data := make([]entry, 0, len(ids))
			for _, id := range ids {
				data = append(data, entry{ID: id})
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"data": data})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	resetPropsCache()

	c := NewClient(ts.URL, "", "llama-3")
	ctx := context.Background()
	if err := c.LoadDeclared(ctx); err != nil {
		t.Fatalf("LoadDeclared: %v", err)
	}

	// The window caller and the template-caps caller share ONE fetch.
	n, ok := c.ContextWindow(ctx)
	if !ok || n != 180224 {
		t.Fatalf("ContextWindow = %d, %v; want 180224, true", n, ok)
	}
	p, ok := c.EndpointProps(ctx)
	if !ok {
		t.Fatal("EndpointProps: ok = false; want the same cached read")
	}
	if p.ChatTemplate != "<tpl>" {
		t.Errorf("ChatTemplate = %q; want <tpl>", p.ChatTemplate)
	}
	if got, _ := p.ChatTemplateCaps["supports_preserve_reasoning"].(bool); !got {
		t.Errorf("ChatTemplateCaps = %v; want supports_preserve_reasoning true", p.ChatTemplateCaps)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("server hit %d times; want exactly 1 (one cached read serves every caller)", got)
	}

	// The endpoint's model set changes: the cache is invalidated and refetched.
	ids = append(ids, "mistral-large")
	if err := c.LoadDeclared(ctx); err != nil {
		t.Fatalf("LoadDeclared after the model-set change: %v", err)
	}
	if _, ok := c.ContextWindow(ctx); !ok {
		t.Fatal("ContextWindow after the model-set change: ok = false; want the refetched read")
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("server hit %d times after the model-set change; want 2 (invalidated and refetched)", got)
	}
	// And the refetched read is cached again.
	if _, ok := c.EndpointProps(ctx); !ok {
		t.Fatal("EndpointProps after the refetch: ok = false")
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("server hit %d times; want 2 (the refetch is cached)", got)
	}
}

// TestPropsShadowedByNonPropsBody is the shadowing shape: a proxy answers the
// first candidate (/props?model=) with 200 and a parseable-but-empty JSON
// object, while the real props live behind it at /upstream/<model>/props. A
// body counts as props only when it states a window or a template, so the
// empty body is not definitive and the walk continues to the real route.
// Against code that treats any parseable body as definitive this test fails:
// the empty first body shadows the second and the window is lost.
func TestPropsShadowedByNonPropsBody(t *testing.T) {
	var hits int32
	const realProps = `{"default_generation_settings":{"n_ctx":4096}}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		switch r.URL.Path {
		case "/props": // shadow: 200 + parseable JSON that is not props
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{}`)
		case "/upstream/m/props": // the real route, behind the shadow
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, realProps)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	resetPropsCache()

	c := NewClient(ts.URL, "", "m")
	ctx := context.Background()
	n, ok := c.ContextWindow(ctx)
	if !ok || n != 4096 {
		t.Fatalf("ContextWindow = %d, %v; want 4096, true — the shadowing 200+{} must not end the walk", n, ok)
	}
	// The read is cached, so later callers pay nothing.
	after := atomic.LoadInt32(&hits)
	if _, ok := c.EndpointProps(ctx); !ok {
		t.Fatal("EndpointProps ok = false; want the cached read that found the window")
	}
	if got := atomic.LoadInt32(&hits); got != after {
		t.Fatalf("server hit %d more times after caching; want 0", got-after)
	}
}

// TestPropsReadAbsentNoError is the absence case: an endpoint with no /props
// route yields no window fact and no error, and the absence is remembered —
// a caller that polls does not re-probe every turn.
func TestPropsReadAbsentNoError(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.NotFound(w, r)
	}))
	defer ts.Close()
	resetPropsCache()

	c := NewClient(ts.URL, "", "m")
	ctx := context.Background()
	if n, ok := c.ContextWindow(ctx); ok || n != 0 {
		t.Fatalf("ContextWindow = %d, %v; want 0, false with no /props route", n, ok)
	}
	if _, ok := c.EndpointProps(ctx); ok {
		t.Fatal("EndpointProps ok = true; want no props fact")
	}
	before := atomic.LoadInt32(&hits)
	for i := 0; i < 3; i++ {
		c.ContextWindow(ctx)
	}
	if got := atomic.LoadInt32(&hits); got != before {
		t.Fatalf("server hit %d more times after the absence was cached; want 0", got-before)
	}
}
