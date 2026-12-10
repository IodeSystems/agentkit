// Attach: evaluating a loaded profile set against a Client. The format, the
// load and the media accessor live in profiles.go; the precedence ladder the
// facts land on lives in capabilities.go (SourceProfile, replaces).

package llm

import (
	"log"
	"strings"
)

// Attach evaluates every loaded profile's match globs against the client and
// applies the ones that match.
//
// A profile's facts go into the client's capability store under SourceProfile,
// subject to the precedence ladder in replaces: a host pin, anything learned
// (refused, observed, probed) or declared outranks a profile fact, and a
// profile fact never silently overrides a higher-ranked source. Within the
// profile set a nearer-scoped directory wins per key: profiles are applied
// farthest-scoped first, so a nearer profile's write to the same key lands
// last, and a profile fact replaces only another profile fact.
//
// Every applied profile is logged exactly once: one line naming the file, the
// match globs and the pinned keys. A profile with no facts pins nothing and
// is not logged. Error phrases and media limits are not applied here: the
// phrases are wired elsewhere, and media limits are read through
// ProfileSet.MediaLimits.
//
// The client knows its endpoint and model at construction; the provider that
// serves a route is learned from traffic later, so provider globs are matched
// against "": a profile pinning a provider name matches only a glob that ""
// satisfies ("*" or unset). The endpoint is matched in its normalized form
// (lowercase scheme and host, no query, fragment, userinfo or trailing
// slash) — the same string the capability store reports.
func (s *ProfileSet) Attach(c *Client) {
	if s == nil || c == nil {
		return
	}
	endpoint := normalizeEndpoint(c.baseURL)
	var matched []*Profile
	for i := range s.profiles {
		p := &s.profiles[i]
		if len(p.Facts) == 0 {
			continue // pins nothing: nothing to apply, nothing to log
		}
		if p.Match.Matches(endpoint, c.model, "") {
			matched = append(matched, p)
		}
	}
	// Farthest first, nearer last: a nearer profile's write to the same key
	// lands last and wins.
	for i := len(matched) - 1; i >= 0; i-- {
		p := matched[i]
		for _, key := range p.Keys() {
			c.learn(key, Fact{
				Value:    p.Facts[key],
				Source:   SourceProfile,
				Evidence: "profile " + p.File,
			})
		}
		log.Printf("llm: profile %s: applied to %s: match %s: pinned keys: %s",
			p.File, endpoint, p.Match.describe(), strings.Join(p.Keys(), ", "))
	}
}

// describe renders the match globs for a log line: only the fields the
// profile actually sets, so an omitted glob is visibly "matches anything".
func (m ProfileMatch) describe() string {
	var parts []string
	if m.Endpoint != "" {
		parts = append(parts, "endpoint="+m.Endpoint)
	}
	if m.Model != "" {
		parts = append(parts, "model="+m.Model)
	}
	if m.Provider != "" {
		parts = append(parts, "provider="+m.Provider)
	}
	if len(parts) == 0 {
		return "any endpoint, any model, any provider"
	}
	return strings.Join(parts, " ")
}
