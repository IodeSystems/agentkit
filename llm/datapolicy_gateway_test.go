package llm

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// A gateway that is not OpenRouter but enforces its per-request data-policy
// fields (corrallm) is named with Client.Gateway; AccountZDR stays the
// account-level promise that sends no field.

// sentProvider is the `provider` object of a captured request body, nil when
// absent; store reports body["store"].
func sentProvider(t *testing.T, body []byte) (provider map[string]any, store any) {
	t.Helper()
	var b map[string]any
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatalf("body: %v", err)
	}
	p, _ := b["provider"].(map[string]any)
	return p, b["store"]
}

// okChat answers a buffered or streamed chat with a plain reply.
func okChat(w http.ResponseWriter, _ *http.Request, body []byte) {
	if strings.Contains(string(body), `"stream":true`) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sse(`{"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}`, `[DONE]`))
		return
	}
	_, _ = io.WriteString(w, okReply)
}

func TestDataPolicyOnAPlainEndpointFailsClosedBeforeSend(t *testing.T) {
	for _, stream := range []bool{false, true} {
		srv := newWireServer(t, okChat)
		// A corrallm address, its headers never heard: nothing says it enforces.
		c := NewClient(srv.URL+"/v1", "k", "coding")
		if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, stream); !errors.Is(err, ErrDataPolicyUnsupported) || srv.count() != 0 {
			t.Errorf("stream=%v: err %v, %d requests", stream, err, srv.count())
		}
		c.Gateway = "something-else" // names nothing
		if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, stream); !errors.Is(err, ErrDataPolicyUnsupported) || srv.count() != 0 {
			t.Errorf("stream=%v: unknown gateway: err %v, %d requests", stream, err, srv.count())
		}
	}
}

// Even after a corrallm header was heard, the gate stays shut without the
// opt-in: the same request must not pass or fail by history.
func TestHeardCorrallmHeaderDoesNotOpenTheDataPolicyGate(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set(HeaderRequestID, "tkt_1")
		okChat(w, r, body)
	})
	c := NewClient(srv.URL+"/v1", "k", "coding")
	if err := send(t, c, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, false); !errors.Is(err, ErrDataPolicyUnsupported) || srv.count() != 1 {
		t.Fatalf("err %v, %d requests", err, srv.count())
	}
}

func TestGatewaySendsOpenRoutersPolicyFieldsOnEveryDialect(t *testing.T) {
	for _, gw := range []string{GatewayCorrallm, GatewayProviderFields} {
		for name, mk := range map[string]func(string) *Client{
			"llamacpp": func(u string) *Client { return NewClient(u, "k", "coding") },
			"openai":   openaiClient,
		} {
			for _, stream := range []bool{false, true} {
				for _, pol := range []DataPolicy{DataPolicyZDR, DataPolicyNoTrain} {
					srv := newWireServer(t, okChat)
					c := mk(srv.URL + "/v1")
					c.Gateway = gw
					order := &ProviderRouting{Order: []string{"local-a"}}
					if err := send(t, c, &ChatOpts{DataPolicy: pol, Provider: order}, stream); err != nil {
						t.Fatalf("%s %s stream=%v %s: %v", gw, name, stream, pol, err)
					}
					p, store := sentProvider(t, srv.last())
					where := gw + " " + name + " " + string(pol)
					if p == nil || p["data_collection"] != "deny" {
						t.Fatalf("%s stream=%v: provider %v", where, stream, p)
					}
					if zdr, _ := p["zdr"].(bool); zdr != (pol == DataPolicyZDR) {
						t.Errorf("%s stream=%v: zdr %v", where, stream, p["zdr"])
					}
					if o, _ := p["order"].([]any); len(o) != 1 || o[0] != "local-a" {
						t.Errorf("%s stream=%v: the host's order was not kept: %v", where, stream, p)
					}
					if (store == false) != (name == "openai") {
						t.Errorf("%s stream=%v: store %v", where, stream, store)
					}
				}
			}
		}
	}
}

// AccountZDR is an account-level agreement: nothing on the request.
func TestAccountZDRAloneSendsNoProviderField(t *testing.T) {
	srv := newWireServer(t, okChat)
	c := NewClient(srv.URL+"/v1", "k", "coding")
	c.AccountZDR = true
	if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, false); err != nil {
		t.Fatal(err)
	}
	if p, store := sentProvider(t, srv.last()); p != nil || store != nil {
		t.Fatalf("provider %v store %v, want neither", p, store)
	}
	// Both set: the gateway enforces, so the fields go too.
	c.Gateway = GatewayCorrallm
	if err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, false); err != nil {
		t.Fatal(err)
	}
	if p, _ := sentProvider(t, srv.last()); p == nil || p["zdr"] != true {
		t.Fatalf("with Gateway too: provider %v", p)
	}
}

// corrallm's refusal when no member of the lane is ZDR-eligible, in both of its
// error shapes.
var zdrUnavailableBodies = map[string]string{
	"backpressure": `{"error":{"reason":"zdr_unavailable","message":"no ZDR-eligible member serves lane coding"}}`,
	"huma":         `{"title":"Forbidden","status":403,"detail":"zdr_unavailable: no ZDR-eligible member serves lane coding"}`,
}

func TestZDRUnavailableIsATypedDataPolicyRefusalNotRetried(t *testing.T) {
	fastBackoff(t)
	for shape, body := range zdrUnavailableBodies {
		for _, stream := range []bool{false, true} {
			srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, body)
			})
			c := NewClient(srv.URL+"/v1", "k", "coding")
			c.Gateway = GatewayCorrallm
			learned := 0
			c.OnLearn = func(Learned) { learned++ }
			err := send(t, c, &ChatOpts{DataPolicy: DataPolicyZDR}, stream)
			var dp *DataPolicyError
			if !errors.As(err, &dp) || dp.Status != 403 || dp.Reason != ReasonZDRUnavailable || dp.Asked != DataPolicyZDR {
				t.Fatalf("%s stream=%v: err %v (%+v)", shape, stream, err, dp)
			}
			if srv.count() != 1 || learned != 0 || TransientUpstream(err) {
				t.Errorf("%s stream=%v: %d requests, %d learned, transient %v", shape, stream, srv.count(), learned, TransientUpstream(err))
			}
		}
	}
}

func TestZDRUnavailableStreamEventIsTypedNotResent(t *testing.T) {
	fastBackoff(t)
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		// "unavailable" would read as transient; the reason says otherwise.
		_, _ = io.WriteString(w, sse(`{"error":{"message":"zdr unavailable for lane coding","code":"zdr_unavailable","reason":"zdr_unavailable","status":403}}`))
	})
	c := NewClient(srv.URL+"/v1", "k", "coding")
	c.Gateway = GatewayCorrallm
	ch, err := c.ChatStream(t.Context(), hiMsgs, nil, &ChatOpts{DataPolicy: DataPolicyZDR})
	if err != nil {
		t.Fatal(err)
	}
	var last error
	var chunk *DataPolicyError
	for c := range ch {
		if e := c.Err(); e != nil {
			last, chunk = e, c.DataPolicy
		}
	}
	var dp *DataPolicyError
	if !errors.As(last, &dp) || chunk == nil || dp.Reason != ReasonZDRUnavailable || dp.Status != 403 || dp.Route == nil {
		t.Fatalf("err %v (%+v)", last, dp)
	}
	if srv.count() != 1 {
		t.Errorf("%d requests, want 1 (not resent)", srv.count())
	}
}

// The context probe is a chat request: it carries the fields where they are
// honoured, and a gateway's refusal ends it typed.
func TestContextProbeCarriesThePolicyFieldsWhereHonoured(t *testing.T) {
	for name, mk := range map[string]func(string) *Client{
		"gateway": func(u string) *Client {
			c := NewClient(u+"/v1", "k", "coding")
			c.Gateway = GatewayCorrallm
			return c
		},
		"openrouter": openrouterClient,
	} {
		var n atomic.Int32
		srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
			if n.Add(1) == 1 {
				_, _ = io.WriteString(w, okReply)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"the request exceeds the available context size"}}`)
		})
		c := mk(srv.URL)
		c.DataPolicy = DataPolicyZDR
		if _, err := c.DiscoverContext(t.Context()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range srv.count() {
			srv.mu.Lock()
			b := srv.bodies[i]
			srv.mu.Unlock()
			if p, _ := sentProvider(t, b); p == nil || p["zdr"] != true || p["data_collection"] != "deny" {
				t.Fatalf("%s: probe %d sent provider %v", name, i, p)
			}
		}
	}
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, zdrUnavailableBodies["huma"])
	})
	c := NewClient(srv.URL+"/v1", "k", "coding")
	c.Gateway = GatewayCorrallm
	c.DataPolicy = DataPolicyZDR
	var dp *DataPolicyError
	if _, err := c.DiscoverContext(t.Context()); !errors.As(err, &dp) || dp.Reason != ReasonZDRUnavailable || srv.count() != 1 {
		t.Fatalf("err %v, %d requests", err, srv.count())
	}
}

// Token counting stays refused for a gateway: its shapes carry no `provider`
// object, and corrallm's /upstream path skips the lane's ZDR filter.
func TestTokenCountingStaysRefusedForAGateway(t *testing.T) {
	srv := newWireServer(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		_, _ = io.WriteString(w, `{"tokens":[1,2,3]}`)
	})
	c := NewClient(srv.URL+"/v1", "k", "coding")
	c.Gateway = GatewayCorrallm
	c.DataPolicy = DataPolicyZDR
	if _, ok := c.CountTokens(t.Context(), "abc"); ok {
		t.Error("tokenize counted under a policy")
	}
	if _, ok := c.CountPrompt(t.Context(), "sys", nil); ok {
		t.Error("count prompt counted under a policy")
	}
	if _, err := c.Embed(t.Context(), "e", []string{"a"}); !errors.Is(err, ErrDataPolicyUnsupported) {
		t.Errorf("embed: %v", err)
	}
	if srv.count() != 0 {
		t.Errorf("%d requests, want 0", srv.count())
	}
}
