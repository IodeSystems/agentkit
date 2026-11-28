package mcpmgr

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func startRawFake(t *testing.T, scenario string, set func(*Manager)) *Manager {
	t.Helper()
	m := NewManager()
	if set != nil {
		set(m)
	}
	t.Cleanup(m.Close)
	cmd, env := fakeServer(t, scenario, "")
	if err := m.StartServer(context.Background(), MCPConfig{ID: "s1", Name: "s", Command: cmd, Env: env, Timeout: 10}); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOutputSchemaAndAnnotationsSurviveToolsListByteForByte(t *testing.T) {
	m := startRawFake(t, "happy", nil)
	var echo *MCPTool
	for i := 0; i < 100 && echo == nil; i++ {
		for _, tl := range m.GetTools() {
			if tl.Name == "echo" {
				tl := tl
				echo = &tl
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if echo == nil {
		t.Fatal("echo not listed")
	}
	want := fakeTools()[0]
	wo, _ := json.Marshal(want["outputSchema"])
	wa, _ := json.Marshal(want["annotations"])
	if string(echo.OutputSchema) != string(wo) {
		t.Fatalf("outputSchema\n got %s\nwant %s", echo.OutputSchema, wo)
	}
	if string(echo.Annotations) != string(wa) {
		t.Fatalf("annotations\n got %s\nwant %s", echo.Annotations, wa)
	}
	for _, tl := range m.GetTools() {
		if tl.Name == "ping" && (tl.OutputSchema != nil || tl.Annotations != nil) {
			t.Fatalf("absent fields must stay nil: %s %s", tl.OutputSchema, tl.Annotations)
		}
	}
}

func TestCallToolRawReturnsEveryBlockTypeAndStructuredContent(t *testing.T) {
	m := startRawFake(t, "happy", nil)
	res, err := m.CallToolRaw(context.Background(), "s1", "allblocks", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || string(res.StructuredContent) != `{"n":3}` {
		t.Fatalf("isError=%v structured=%s", res.IsError, res.StructuredContent)
	}
	c := res.Content
	if len(c) != 6 {
		t.Fatalf("blocks: %d", len(c))
	}
	if c[0].Type != "text" || c[0].Text != "hi" {
		t.Fatalf("text: %+v", c[0])
	}
	if c[1].Type != "image" || c[1].Data != "aGVsbG8=" || c[1].MimeType != "image/png" {
		t.Fatalf("image: %+v", c[1])
	}
	if c[2].Type != "audio" || c[2].Data != "c291bmQ=" || c[2].MimeType != "audio/wav" {
		t.Fatalf("audio: %+v", c[2])
	}
	if r := c[3].Resource; r == nil || r.URI != "file:///a" || r.Text != "body" || r.MimeType != "text/plain" {
		t.Fatalf("resource text: %+v", c[3])
	}
	if r := c[4].Resource; r == nil || r.Blob != "AAE=" {
		t.Fatalf("resource blob: %+v", c[4])
	}
	if c[5].Type != "resource_link" || c[5].URI != "file:///c" || c[5].Name != "c" || c[5].Title != "C" || c[5].Description != "d" {
		t.Fatalf("resource_link: %+v", c[5])
	}
	for i, b := range c {
		if !json.Valid(b.Raw) {
			t.Fatalf("block %d raw invalid: %s", i, b.Raw)
		}
	}
	if !json.Valid(res.Raw) {
		t.Fatal("result Raw invalid")
	}
}

func TestCallToolRawIsErrorIsDataAndCallToolIsUnchanged(t *testing.T) {
	m := startRawFake(t, "happy", nil)
	res, err := m.CallToolRaw(context.Background(), "s1", "boom", nil)
	if err != nil {
		t.Fatalf("isError must not be a Go error: %v", err)
	}
	if !res.IsError || len(res.Content) != 1 || res.Content[0].Text != "it exploded" {
		t.Fatalf("got %+v", res)
	}
	if _, err := m.CallTool(context.Background(), "s1", "boom", nil); err == nil {
		t.Fatal("CallTool must still return an error for isError")
	}
	if _, err := m.CallToolRaw(context.Background(), "nope", "boom", nil); err == nil {
		t.Fatal("unknown server must be a Go error")
	}
}

func TestCallToolRawKeepsUnknownBlockTypeRaw(t *testing.T) {
	m := startRawFake(t, "happy", nil)
	res, err := m.CallToolRaw(context.Background(), "s1", "unknown-block", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Content) != 1 || res.Content[0].Type != "hologram" {
		t.Fatalf("got %+v", res.Content)
	}
	if string(res.Content[0].Raw) != `{"payload":{"k":[1,2]},"type":"hologram"}` {
		t.Fatalf("raw: %s", res.Content[0].Raw)
	}
}

func TestCallToolRawHonoursContext(t *testing.T) {
	m := startRawFake(t, "cancel-out", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := m.CallToolRaw(ctx, "s1", "hold", nil); err == nil {
		t.Fatal("want ctx error")
	}
}

// tools/list_changed is already observable per server through
// SetNotificationHandler; no second hook exists.
func TestToolsListChangedReachesHostWithServerID(t *testing.T) {
	got := make(chan Notification, 4)
	startRawFake(t, "list-changed", func(m *Manager) {
		m.SetNotificationHandler(func(n Notification) { got <- n })
	})
	select {
	case n := <-got:
		if n.Method != "notifications/tools/list_changed" || n.ServerID != "s1" {
			t.Fatalf("got %+v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no list_changed notification")
	}
}
