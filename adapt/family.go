package adapt

import "strings"

// families is the last resort, for a backend nothing else has spoken for: no
// refusal, no probe, no /props, no gateway verdict. Matched in order on the
// model id lowercased with -, _, . and spaces removed; every listed substring
// must be in it. Each row cites its evidence. Moved from dun (2026-12-08).
var families = []struct {
	has    []string
	replay Replay
	why    string
}{
	// First: an R1 distill is named for its base (Qwen, Llama) too.
	{[]string{"deepseekr1"}, ReplayRefuses, "DeepSeek R1's API rejects reasoning_content in input"},
	// V3.2+ (deepseek-chat, deepseek-reasoner, deepseek-v4-*): "the
	// reasoning_content must be fully passed back to the API in all
	// subsequent requests" with tools in thinking mode, else 400
	// (api-docs.deepseek.com/guides/thinking_mode, read 2026-12-08).
	{[]string{"deepseek"}, ReplayRequiresAll, "DeepSeek thinking mode with tools requires every turn's reasoning_content back"},
	{[]string{"claude"}, ReplayRenders, "Anthropic requires the signed thinking blocks with tool use"},
	{[]string{"qwen3"}, ReplayRenders, "Qwen3+ chat template renders reasoning after the last user query"},
	{[]string{"qwen4"}, ReplayRenders, "Qwen3+ chat template renders reasoning after the last user query"},
	{[]string{"kimik2", "thinking"}, ReplayRenders, "Kimi K2 Thinking: keep reasoning_content within a tool loop"},
	{[]string{"minimaxm2"}, ReplayRenders, "MiniMax M2: keep the think content in history"},
	{[]string{"glm45"}, ReplayRenders, "GLM 4.5+ chat template renders reasoning after the last user message"},
	{[]string{"glm46"}, ReplayRenders, "GLM 4.5+ chat template renders reasoning after the last user message"},
	{[]string{"glm47"}, ReplayRenders, "GLM 4.5+ chat template renders reasoning after the last user message"},
	{[]string{"glm5"}, ReplayRenders, "GLM 4.5+ chat template renders reasoning after the last user message"},
	// basalt museglimmer.py: "every assistant message's reasoning_content
	// kept in the prompt"; probed 2026-12-19, 689 -> 706 prompt tokens.
	{[]string{"museglimmer"}, ReplayRenders, "Muse Glimmer's template keeps every assistant message's reasoning_content"},
}

var idStrip = strings.NewReplacer("-", "", "_", "", ".", "", " ", "")

// ReplayFromFamily is the table's verdict for a model id, Known false when no
// row matches. It carries no fingerprint: it is about a name.
func ReplayFromFamily(model string) Verdict {
	id := idStrip.Replace(strings.ToLower(model))
	for _, f := range families {
		all := true
		for _, s := range f.has {
			if !strings.Contains(id, s) {
				all = false
				break
			}
		}
		if all {
			return Verdict{Replay: f.replay, Source: SourceFamily, Evidence: f.why}
		}
	}
	return Verdict{}
}
