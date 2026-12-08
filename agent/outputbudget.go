package agent

import "github.com/iodesystems/agentkit/llm"

// outputbudget.go — an opt-in OUTPUT max_tokens budget, computed per endpoint.
//
// The three problems this file does NOT solve (a settable overflow policy for a
// length-cut reply, and a prompt-too-large rescue) live beside it; this one is
// only the bound on the request side. An unbounded generation holds a serving
// slot for its whole length, and the only honest ceiling on it is the endpoint's
// OWN served window: window minus the prompt minus an output reserve.
//
// Two properties the specs demand, and the reason this is a table and not a
// constant:
//
//   - the bound is PER ENDPOINT. A caller can serve two models with different
//     windows, so one shared max_tokens cannot fit both. The table is keyed by
//     the model that will serve the round, and the reserve is declared with each
//     window — not a constant baked into the caller.
//   - a caller that declares NONE is untouched. Budget() then returns (0,false)
//     and the Session adds no max_tokens, so the request is byte-identical to
//     one built before this existed. A length-cut reply is still delivered as
//     the model produced it and a prompt-too-large refusal still surfaces.
//
// The Session consults the table per round: set Session.OutputBudget (and, when
// the host routes more than one model, Session.ModelKey) and streamChat applies
// it to every round's ChatOpts. A host that never sets it runs exactly as before.

// OutputBudget is an opt-in per-endpoint table of output max_tokens budgets.
//
// Zero value is the disabled state: Budget always reports (0,false) and the
// Session adds no max_tokens. That is the whole "caller declares none" branch —
// there is nothing to configure.
//
// Endpoints are keyed by model name. A host that routes several models resolves
// each round's model to a name and declares that model's served window and
// output reserve together, where the window is known; the reserve is a per-model
// margin, not a value shared across endpoints.
type OutputBudget struct {
	// windows and reserves are keyed by model name. Both are read together for a
	// given key: a key with a window but no reserve reserves OutputReservePct
	// percent (DefaultOutputReservePct), and a key with neither is the same as an
	// endpoint with no declared budget.
	windows map[string]int
	reserve map[string]int
	// reservePct, when > 0, is the DEFAULT output reserve taken for any endpoint
	// whose own reserve is unset. It is still per-endpoint in effect (each
	// endpoint's window is its own), but it lets a host declare windows and let
	// the reserve follow one policy figure instead of repeating it per model.
	reservePct int
}

// NewOutputBudget builds an empty, enabled budget table. Until an endpoint is
// declared (Declare) it adds no max_tokens for that endpoint, so a host can turn
// the feature on and fill it in as it learns each endpoint's window.
func NewOutputBudget() *OutputBudget {
	return &OutputBudget{
		windows: map[string]int{},
		reserve: map[string]int{},
	}
}

// Declare records an endpoint's served window and output reserve. window is the
// model's real context size in tokens — what the provider refuses above, not a
// budget already reduced (see PolicyFor). reserve is the per-model margin held
// back from that window for the reply; 0 takes the default (ReservePct, else
// DefaultOutputReservePct). Declaring the same model again replaces its window
// and reserve.
func (b *OutputBudget) Declare(model string, window, reserve int) {
	if b.windows == nil {
		b.windows = map[string]int{}
	}
	if b.reserve == nil {
		b.reserve = map[string]int{}
	}
	b.windows[model] = window
	b.reserve[model] = reserve
}

// SetReservePct sets the default output reserve percentage for endpoints that
// declare a window but no explicit reserve. 0 leaves the default
// (DefaultOutputReservePct).
func (b *OutputBudget) SetReservePct(pct int) { b.reservePct = pct }

// declared reports whether an endpoint has a usable window.
func (b *OutputBudget) declared(model string) (int, bool) {
	if b == nil || b.windows == nil {
		return 0, false
	}
	w, ok := b.windows[model]
	return w, ok && w > 0
}

// Budget computes the output max_tokens for a round about to be served by model:
// the endpoint's served window minus the estimated prompt tokens minus that
// model's output reserve.
//
// The second result is whether a budget applies at all:
//
//   - ok=false when the table is empty (the caller declared no output budget),
//     when this endpoint has no declared window, or when the window minus the
//     prompt leaves nothing to answer with. In every such case the caller adds NO
//     max_tokens and the request is exactly what it would have been without this
//     helper — that is the "declares none" behaviour, and it is the same path.
//   - ok=true returns the cap to put on the wire; it is always >= 1.
//
// promptTokens is the caller's own estimate of the round's prompt size (the
// Session passes its estimateTokens over the built message list). The reserve is
// taken off the window here, per endpoint: a host that passes an already-reduced
// window reserves twice and merely caps lower than it needed to.
func (b *OutputBudget) Budget(model string, promptTokens int) (maxTokens int, ok bool) {
	w, ok := b.declared(model)
	if !ok {
		return 0, false
	}
	reserve := b.reserveFor(model, w)
	avail := w - promptTokens - reserve
	if avail <= 0 {
		// The prompt already fills the window (or the reserve swallowed it).
		// Adding a cap of zero or a negative number would either be meaningless
		// or would cut the reply to nothing; leave the request as the caller
		// built it and let the endpoint refuse (the prompt-too-large path handles
		// that), rather than manufacturing a degenerate bound here.
		return 0, false
	}
	return avail, true
}

// reserveFor is the output reserve for one endpoint, given its window: its own
// declared reserve, else the table's default percentage, else the package default
// — applied to that endpoint's window.
func (b *OutputBudget) reserveFor(model string, window int) int {
	if b.reserve != nil {
		if r, ok := b.reserve[model]; ok && r > 0 {
			return r
		}
	}
	pct := b.reservePct
	if pct <= 0 {
		pct = DefaultOutputReservePct
	}
	// Budget(window, pct) is the ACTIVE-CONTEXT window — the part left for prompt
	// and compaction — so the reserve is what it takes off: window minus that.
	// (Returning Budget itself here would hold back window*(100-pct)/100, i.e.
	// 88% of the window for the default 12%.)
	return window - Budget(window, pct)
}

// Apply sets opts.MaxTokens for the round about to be served by model, when a
// budget applies. It never clears a cap the caller already set on ChatOpts: an
// explicit host cap wins over the computed one, and a request that had no cap and
// no budget is left untouched. It is the one call a Session makes per round.
func (b *OutputBudget) Apply(model string, promptTokens int, opts *llm.ChatOpts) {
	if opts == nil || opts.MaxTokens != 0 {
		// Either nothing to write, or the host set its own cap: keep it.
		return
	}
	if n, ok := b.Budget(model, promptTokens); ok {
		opts.MaxTokens = n
	}
}
