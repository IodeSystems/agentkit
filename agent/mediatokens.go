package agent

// mediatokens.go — what a media part costs in agent's estimates.
//
// The pricing is llm.PartTokens (llm/parttokens.go): an image by its pixel
// dimensions under the provider's published formula, audio and video by
// duration, a PDF by its pages, never a payload's base64 as text. agent only
// chooses the hints. A plain TokenEstimator prices media with no dialect and no
// model, which counts an image as the most any known formula charges for it
// (Claude's high-resolution tier or OpenAI's newest row): the safe side, see
// TokenEstimator. A host that knows its endpoint sets Estimate to a
// MediaEstimator and gets that provider's number instead.
//
// One function for every caller (messageTokens → Shaper.tokens,
// Session.estimateTokens, the fold accounting), so the Shaper and the Session
// never disagree about a part.

import "github.com/iodesystems/agentkit/llm"

// PartEstimator is a TokenEstimator that also prices a content part. When
// Session.Estimate or Shaper.Estimate implements it, every media part is
// counted by EstimatePart; otherwise by llm.PartTokens with no hints.
type PartEstimator interface {
	TokenEstimator
	EstimatePart(p llm.ContentPart) int
}

// MediaEstimator prices media for a known endpoint: Dialect and Model are
// llm.PartTokenHints' (e.g. llm.DialectAnthropic, "claude-opus-4-7"). Text
// estimates strings; nil is Default().
type MediaEstimator struct {
	Text    TokenEstimator
	Dialect string
	Model   string
}

func (m MediaEstimator) text() TokenEstimator {
	if m.Text == nil {
		return Default()
	}
	return m.Text
}

// Estimate is Text's estimate.
func (m MediaEstimator) Estimate(s string) int { return m.text().Estimate(s) }

// EstimatePart is llm.PartTokens under this endpoint's hints.
func (m MediaEstimator) EstimatePart(p llm.ContentPart) int {
	return llm.PartTokens(p, llm.PartTokenHints{Dialect: m.Dialect, Model: m.Model, Text: m.text().Estimate})
}

// partTokens is the estimated cost of one content part.
func partTokens(est TokenEstimator, p llm.ContentPart) int {
	if pe, ok := est.(PartEstimator); ok {
		return pe.EstimatePart(p)
	}
	return llm.PartTokens(p, llm.PartTokenHints{Text: est.Estimate})
}
