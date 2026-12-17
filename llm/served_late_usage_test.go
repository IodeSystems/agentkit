package llm

import (
	"io"
	"net/http"
	"testing"
)

// servedUsageServer streams one reply with HeaderServed = header (none when
// empty) and corrallm's late served comment = late (none when empty), placed
// before the usage chunk or, with lateAfterUsage, between it and [DONE].
func servedUsageServer(t *testing.T, header, late string, lateAfterUsage bool) *wireServer {
	return newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		if header != "" {
			w.Header().Set(HeaderServed, header)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		comment := ""
		if late != "" {
			comment = ": x-corrallm-served: " + late + "\n\n"
		}
		sse := "data: {\"id\":\"gen-1\",\"model\":\"body-model\",\"choices\":[{\"delta\":{\"content\":\"o\"},\"finish_reason\":\"stop\"}]}\n\n"
		if !lateAfterUsage {
			sse += comment
		}
		sse += "data: {\"id\":\"gen-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}\n\n"
		if lateAfterUsage {
			sse += comment
		}
		_, _ = io.WriteString(w, sse+"data: [DONE]\n\n")
	})
}

func onUsageServed(t *testing.T, srv *wireServer) (served, route string) {
	t.Helper()
	c := openrouterClient(srv.URL)
	var usages []Usage
	c.OnUsage = func(u Usage) { usages = append(usages, u) }
	if err := send(t, c, nil, true); err != nil {
		t.Fatal(err)
	}
	if len(usages) != 1 || usages[0].Route == nil {
		t.Fatalf("usages %+v", usages)
	}
	return usages[0].ServedModel, usages[0].Route.Served
}

// A host reading only Usage.ServedModel used to miss the late comment: stamp
// saw the headers alone, so it kept the header's name (or the body's model)
// while Route.Served had the lane that really answered.
func TestStreamUsageServedModelTakesTheLateServedComment(t *testing.T) {
	for _, tc := range []struct {
		name, header, late string
		after              bool
		want               string
	}{
		{"late overrides header", "header-lane", "late-lane", false, "late-lane"},
		{"late after the usage chunk", "header-lane", "late-lane", true, "late-lane"},
		{"late only", "", "late-lane", false, "late-lane"},
		{"header only", "header-lane", "", false, "header-lane"},
		{"neither falls back to the body model", "", "", false, "body-model"},
	} {
		served, route := onUsageServed(t, servedUsageServer(t, tc.header, tc.late, tc.after))
		if served != tc.want {
			t.Errorf("%s: Usage.ServedModel %q, want %q", tc.name, served, tc.want)
		}
		if tc.late != "" && route != served {
			t.Errorf("%s: Route.Served %q disagrees with Usage.ServedModel %q", tc.name, route, served)
		}
	}
}
