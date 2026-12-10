// Attach: evaluating a loaded profile set against a Client. The format, the
// load and the media accessor live in profiles.go; the precedence ladder the
// facts land on lives in capabilities.go (SourceProfile, replaces).

package llm

import (
	"log"
	"sort"
	"strings"
	"sync"
)

// errorClassInputTooLarge is the error class whose phrases type a refusal as
// InputTooLargeError. It is the only class CONSULTED today: a profile may
// carry phrases for other classes and they are recorded (Attach adds them to
// the store, and names the classes on the applied line), but no classifier
// reads them yet — nothing in the specs asks for one. When a class gains a
// reader, that reader goes through bodyMatchesProfilePhrase like this one.
const errorClassInputTooLarge = "input_too_large"

// profilePhrases is the additive phrase store: error class → lowercased
// phrases, filled by ProfileSet.Attach and consulted by the classifiers AFTER
// their built-in lists (bodyIsInputTooLarge). Package-level, like the
// capability record it feeds: phrases loaded on this machine describe the
// endpoints this host met, whoever builds the client. Consultation can only
// ever GAIN a match — nothing here replaces or removes a built-in phrase or
// another profile's, and a malformed or absent profile leaves the built-ins
// exactly as they were.
var profilePhrases = struct {
	mu      sync.Mutex
	classes map[string][]string
}{classes: map[string][]string{}}

// addProfilePhrases adds phrases to an error class in the store. Phrases are
// stored lowercased: the classifiers lowercase the body before matching, and
// a profile's phrasing should not have to guess the endpoint's casing.
func addProfilePhrases(class string, phrases []string) {
	profilePhrases.mu.Lock()
	defer profilePhrases.mu.Unlock()
	for _, ph := range phrases {
		lower := strings.ToLower(ph)
		if lower == "" {
			continue
		}
		profilePhrases.classes[class] = append(profilePhrases.classes[class], lower)
	}
}

// bodyMatchesProfilePhrase reports whether body contains any phrase loaded
// for class. Callers consult it AFTER the built-in list, never instead of
// it: this is the additive rung, so it can only turn a "does not match"
// into a match, never the reverse.
func bodyMatchesProfilePhrase(class, body string) bool {
	if body == "" {
		return false
	}
	b := strings.ToLower(body)
	profilePhrases.mu.Lock()
	defer profilePhrases.mu.Unlock()
	for _, ph := range profilePhrases.classes[class] {
		if strings.Contains(b, ph) {
			return true
		}
	}
	return false
}

// profilePhraseClasses returns the class names of m, sorted, for a
// deterministic log line.
func profilePhraseClasses(m map[string][]string) []string {
	classes := make([]string, 0, len(m))
	for c := range m {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	return classes
}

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
// A profile's error phrases are ADDED to the profile-phrase store after the
// built-in classifier lists consult their own phrases (bodyIsInputTooLarge):
// built-ins are never replaced or removed, and a profile can only gain a
// match. Only the input_too_large class is consulted today; phrases for
// other classes are recorded here and named on the applied line.
//
// Every applied profile is logged exactly once: one line naming the file, the
// match globs and what the profile applied (the pinned keys and/or the error
// phrase classes). A profile that pins no facts and adds no phrases applies
// nothing and is not logged. Media limits are not applied here: they are
// read through ProfileSet.MediaLimits.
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
		if len(p.Facts) == 0 && len(p.Errors) == 0 {
			continue // pins no fact and adds no phrase: nothing to apply, nothing to log
		}
		if p.Match.Matches(endpoint, c.model, "") {
			matched = append(matched, p)
		}
	}
	// Farthest first, nearer last: a nearer profile's write to the same key
	// lands last and wins.
	for i := len(matched) - 1; i >= 0; i-- {
		p := matched[i]
		for _, class := range profilePhraseClasses(p.Errors) {
			addProfilePhrases(class, p.Errors[class])
		}
		for _, key := range p.Keys() {
			c.learn(key, Fact{
				Value:    p.Facts[key],
				Source:   SourceProfile,
				Evidence: "profile " + p.File,
			})
		}
		applied := "pinned keys: " + strings.Join(p.Keys(), ", ")
		if len(p.Errors) > 0 {
			applied += "; error phrases: " + strings.Join(profilePhraseClasses(p.Errors), ", ")
		}
		log.Printf("llm: profile %s: applied to %s: match %s: %s",
			p.File, endpoint, p.Match.describe(), applied)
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
