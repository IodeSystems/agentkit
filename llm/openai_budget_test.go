package llm

import (
	"context"
	"strings"
	"testing"
)

func budgetBody(t *testing.T, c *Client, o *ChatOpts) (map[string]any, []Translation) {
	t.Helper()
	return c.chatBody(context.Background(), nil, nil, o, false)
}

func ip(n int) *int { return &n }

func TestOpenAIBudgetNotSentWithoutPositiveBudgetOrAtNone(t *testing.T) {
	c := openaiClient("http://x/v1")
	cases := map[string]*ChatOpts{
		"nil budget":  {Effort: EffortLow},
		"zero":        {Effort: EffortLow, ReasoningBudgetTokens: ip(0)},
		"minus one":   {Effort: EffortLow, ReasoningBudgetTokens: ip(-1)},
		"effort none": {Effort: EffortNone, ReasoningBudgetTokens: ip(400), ReasoningBudgetMessage: "m"},
	}
	for name, o := range cases {
		body, _ := budgetBody(t, c, o)
		for _, k := range []string{"reasoning_budget_tokens", "reasoning_budget_message"} {
			if _, ok := body[k]; ok {
				t.Errorf("%s: %s sent: %v", name, k, body)
			}
		}
	}
}

func TestOpenAIBudgetSentWithEffortAndMessageOnlyWithBudget(t *testing.T) {
	c := openaiClient("http://x/v1")
	body, trs := budgetBody(t, c, &ChatOpts{Effort: EffortLow, ReasoningBudgetTokens: ip(400), ReasoningBudgetMessage: "wrap up"})
	if body["reasoning_effort"] != "low" || body["reasoning_budget_tokens"] != 400 || body["reasoning_budget_message"] != "wrap up" {
		t.Fatalf("body %v", body)
	}
	found := false
	for _, tr := range trs {
		if tr.Key == "effort" && strings.Contains(tr.Reason, "reasoning_budget_tokens 400") {
			found = true
		}
	}
	if !found {
		t.Errorf("effort Translation does not report the budget: %+v", trs)
	}
	body, _ = budgetBody(t, c, &ChatOpts{Effort: EffortLow, ReasoningBudgetTokens: ip(400)})
	if _, ok := body["reasoning_budget_message"]; ok {
		t.Errorf("message sent with none set: %v", body)
	}
	body, _ = budgetBody(t, c, &ChatOpts{Effort: EffortLow, ReasoningBudgetMessage: "m"})
	if _, ok := body["reasoning_budget_message"]; ok {
		t.Errorf("message sent without a budget: %v", body)
	}
}

func TestOpenRouterBodyIgnoresOpenAIBudgetFields(t *testing.T) {
	c := NewClient("https://openrouter.ai/api/v1", "k", "x/y")
	body, _ := budgetBody(t, c, &ChatOpts{Effort: EffortLow, ReasoningBudgetTokens: ip(400), ReasoningBudgetMessage: "m"})
	for _, k := range []string{"reasoning_budget_tokens", "reasoning_budget_message", "reasoning_effort"} {
		if _, ok := body[k]; ok {
			t.Errorf("%s on openrouter body: %v", k, body)
		}
	}
	r, _ := body["reasoning"].(map[string]any)
	if r["max_tokens"] != 400 {
		t.Errorf("reasoning %v", body["reasoning"])
	}
}

func TestRefusedBudgetFieldIsLearnedResentOnceWithoutBothAndLaterOmitted(t *testing.T) {
	for name, refusal := range map[string]string{
		"azure":    `{"error":{"message":"Unrecognized request argument supplied: reasoning_budget_tokens","type":"invalid_request_error"}}`,
		"pydantic": `{"detail":[{"type":"extra_forbidden","loc":["body","reasoning_budget_message"],"msg":"Extra inputs are not permitted"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := newCapServer(t, func(_ int, b map[string]any) (int, string) {
				if _, ok := b["reasoning_budget_tokens"]; ok {
					return 400, refusal
				}
				return 200, okReply
			})
			c := openaiClient(srv.URL)
			opts := &ChatOpts{Effort: EffortLow, ReasoningBudgetTokens: ip(400), ReasoningBudgetMessage: "m"}
			msgs := []Message{{Role: "user", Content: "hi"}}
			for i := 0; i < 2; i++ {
				if _, err := c.ChatWithOpts(context.Background(), msgs, nil, opts); err != nil {
					t.Fatal(err)
				}
			}
			sent := srv.sent()
			if len(sent) != 3 {
				t.Fatalf("requests = %d, want 3 (one refused, resend, later)", len(sent))
			}
			for i, b := range sent[1:] {
				for _, k := range []string{"reasoning_budget_tokens", "reasoning_budget_message"} {
					if _, ok := b[k]; ok {
						t.Errorf("request %d still has %s", i+1, k)
					}
				}
				if b["reasoning_effort"] != "low" {
					t.Errorf("request %d lost the effort: %v", i+1, b)
				}
			}
		})
	}
}
