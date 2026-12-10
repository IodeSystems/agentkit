package llm

import (
	"net/http"
	"strings"
	"testing"
)

// The composition test for the phrase half of the profile mechanism: a
// profile directory supplies a fact (which lands as a capability pin) and an
// error phrase (which types the endpoint's wording), the built-in phrase
// still classifies after the profile is loaded, and — the absence case — with
// no profile loaded the built-ins alone classify and the profile's wording is
// NOT classified.
func TestLoadProfilesSuppliesFactsAndPhrases(t *testing.T) {
	// Wording only the profile knows: no built-in phrase matches it, so it
	// classifies exactly when the profile's phrase is wired.
	const profileWording = "bad request: the request exceeds the context budget (140000 > 128000)"
	// Wording the built-in list already knows.
	const builtInWording = `{"error":{"message":"Prompt is too long: 200000 tokens > 128000","code":"context_length_exceeded"}}`

	dir := t.TempDir()
	writeProfile(t, dir+"/basalt.json", `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*"},
  "facts": {"limits.context": 128000},
  "error_phrases": {"input_too_large": ["exceeds the context budget"]}
}`)

	// ABSENCE CASE, before anything is attached: the built-ins alone classify
	// their own wording, and the profile's wording is not classified.
	if err := statusErrorBody(http.StatusBadRequest, builtInWording); !isInputTooLargeErr(err) {
		t.Errorf("built-in phrase stopped classifying with no profile loaded: %T: %v", err, err)
	}
	if bodyIsInputTooLarge(profileWording) {
		t.Errorf("profile wording classified with no profile loaded; the absence case is broken")
	}

	c := attachClient()
	captureLog(t, func() { LoadProfiles(dir).Attach(c) })

	// The profile's fact landed as a capability pin.
	f := c.Capabilities().Facts[CapLimitsContext]
	if f.Value != "128000" || f.Source != SourceProfile {
		t.Errorf("profile fact did not land as a capability pin: %+v", f)
	}

	// The profile's phrase now classifies its wording — on the classifier
	// itself and end to end through the 400 path.
	if !bodyIsInputTooLarge(profileWording) {
		t.Errorf("profile phrase did not classify its wording after attach")
	}
	if err := statusErrorBody(http.StatusBadRequest, profileWording); !isInputTooLargeErr(err) {
		t.Errorf("statusErrorBody(400, profile wording) = %T: %v; want *InputTooLargeError", err, err)
	}

	// Built-ins are never replaced: the built-in wording STILL classifies
	// after the profile was applied.
	if !bodyIsInputTooLarge(builtInWording) {
		t.Errorf("built-in phrase stopped classifying after the profile was applied")
	}
	if err := statusErrorBody(http.StatusBadRequest, builtInWording); !isInputTooLargeErr(err) {
		t.Errorf("built-in wording no longer types as InputTooLargeError after attach: %T: %v", err, err)
	}
}

// TestProfilePhraseTypesRefusalAsInputTooLarge is the acceptance test for the
// originating failure: basalt's refusal ("request exceeds the context window:
// prompt (N tokens) + max tokens (M) exceeds the context (W)", dun on TB2,
// 2026-12-06) matched none of agentkit's built-in phrases, so the turn failed
// instead of the caller shrinking the request. The profile types that wording
// as input_too_large, and llm classifies the verbatim refusal body.
//
// One honest note on "a build without the hard-coded phrase": the wording IS
// in the built-in list on this build (it was hard-coded after the incident),
// and a run-time test cannot un-add it. The faithful half is the first
// assertion: the profile-phrase consultation ALONE — the rung a build
// without the hard-coded phrase would rely on — types the verbatim body.
// The built-in list can then only ever agree.
func TestProfilePhraseTypesRefusalAsInputTooLarge(t *testing.T) {
	// The endpoint's refusal body verbatim.
	const refusal = "request exceeds the context window: prompt (140000 tokens) + max tokens (4096) exceeds the context (131072)"

	dir := t.TempDir()
	writeProfile(t, dir+"/basalt.json", `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*"},
  "error_phrases": {"input_too_large": ["exceeds the context window"]}
}`)

	c := attachClient()
	captureLog(t, func() { LoadProfiles(dir).Attach(c) })

	// The profile rung standing alone types the verbatim body: this is what
	// a build WITHOUT the hard-coded phrase would lean on, and the phrase it
	// leans on is exactly the wording the built-in list missed.
	if !bodyMatchesProfilePhrase(errorClassInputTooLarge, refusal) {
		t.Errorf("profile phrases alone did not type the verbatim refusal as input_too_large")
	}

	// End to end on the full classifier: the verbatim refusal types as
	// InputTooLargeError through the 400 path and the predicate.
	if err := statusErrorBody(http.StatusBadRequest, refusal); !isInputTooLargeErr(err) {
		t.Errorf("statusErrorBody(400, verbatim refusal) = %T: %v; want *InputTooLargeError", err, err)
	}
	if !bodyIsInputTooLarge(refusal) {
		t.Errorf("bodyIsInputTooLarge did not classify the verbatim refusal")
	}

	// A phrase-only profile is applied and logged: no facts, but the applied
	// line must still name the file and the phrase class it added.
	out := captureLog(t, func() {
		LoadProfiles(dir).Attach(NewClient("https://basalt.example/v1", "k", "qwen3-32b"))
	})
	lines := appliedLines(out)
	if len(lines) != 1 || !strings.Contains(lines[0], "basalt.json") || !strings.Contains(lines[0], errorClassInputTooLarge) {
		t.Errorf("phrase-only profile was not applied and logged once; want one line naming basalt.json and %q; log:\n%s", errorClassInputTooLarge, out)
	}
}

// isInputTooLargeErr reports whether err is the typed input-too-large error.
func isInputTooLargeErr(err error) bool {
	_, ok := err.(*InputTooLargeError)
	return ok
}
