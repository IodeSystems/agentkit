package isolation

// Layers and explained decisions: the shapes a graded preset with
// overlays is written and read in. The system-call filter is the first
// dimension built on them (seccomp.go); the isolation profiles that grade
// every dimension the same way (box kinds, network, filesystem, caches,
// limits, provenance, GPUs, secrets: Carl, 2026-12-13) reuse them, so a
// profile-level Explain embeds each dimension's []LayerDecision as is.
//
// A layer holds two kinds of entries, kept apart in the data so a
// proposed layer (an LLM's, a person's) cannot blur what it changes:
//
//   - Override: changes a decision a layer below already made
//     ("paranoid denies X; this allows it"). Explained as
//     "overrides <layer>: was <verdict>".
//   - Add: decides what the layers below left undecided (to the
//     default), or adds what they did not cover (an argument rule on an
//     allowed call). Explained as "added by <layer>".
//
// A dimension's checker classifies every entry against the layers below
// and refuses one marked as the other kind, or one that changes nothing.

// Layer is one overlay on a preset: why, then its overrides and its
// additions, each in the dimension's own set type.
type Layer[T any] struct {
	Reason   string `json:"reason"`
	Override T      `json:"override,omitzero"`
	Add      T      `json:"add,omitzero"`
}

// LayerDecision is one explained decision of one dimension: what was
// decided (Subject), to what (Verdict), by which layer and how (Kind:
// "preset", "override", "addition", "default"), why, and for an override
// what it replaced.
type LayerDecision struct {
	Dimension string `json:"dimension"`
	Subject   string `json:"subject"`
	Verdict   string `json:"verdict"`
	Layer     string `json:"layer"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason,omitempty"`
	Was       string `json:"was,omitempty"`
	WasBy     string `json:"was_by,omitempty"`
}

// Phrase is d's origin in words: "added by layer 1", "overrides preset
// paranoid (was enosys ENOSYS) in layer 0", "preset loose".
func (d LayerDecision) Phrase() string {
	switch d.Kind {
	case "override":
		return "overrides " + d.WasBy + " (was " + d.Was + ") in " + d.Layer
	case "addition":
		return "added by " + d.Layer
	}
	return d.Layer
}
