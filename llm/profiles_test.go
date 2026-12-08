package llm

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureLog redirects the standard logger into a buffer for the duration of
// fn and returns what was written. llm logs with the standard library, so
// this is the seam; tests in this package run sequentially, so swapping the
// process-wide output is safe here.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	fn()
	return buf.String()
}

func writeProfile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// linesMentioning counts the log LINES that mention name. One report is one
// line; the line may contain the name twice (the file and the error's path).
func linesMentioning(log, name string) int {
	n := 0
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, name) {
			n++
		}
	}
	return n
}

const goodProfile = `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*", "provider": "*"},
  "facts": {"limits.context": 128000, "limits.output": "8192", "reasoning.off": "none"},
  "error_phrases": {"input_too_large": ["exceeds the context window"]},
  "media": {"image_long_edge": 1024, "image_max_bytes": 5242880}
}`

// TestProfilesMalformedFileSkippedNotFatal is the proof for F42's
// robustness promise: a malformed or unreadable profile file in a loaded
// directory is skipped and reported once by name with a reason, the load does
// not fail fatally, and the remaining profiles still load.
func TestProfilesMalformedFileSkippedNotFatal(t *testing.T) {
	// Case 1: one well-formed and one malformed profile in the same directory.
	// The good ones load (both, in name order); the bad one is skipped, its
	// name and a reason appear in Skipped, and it is reported on the log
	// exactly once.
	t.Run("malformed_skipped_good_loaded", func(t *testing.T) {
		dir := t.TempDir()
		writeProfile(t, filepath.Join(dir, "a-good.json"), goodProfile)
		writeProfile(t, filepath.Join(dir, "b-broken.json"), `{"match": {"endpoint": "x" `) // truncated JSON
		writeProfile(t, filepath.Join(dir, "c-also-good.json"), `{"match": {"model": "*"}, "facts": {"limits.context": "32000"}}`)

		var set *ProfileSet
		out := captureLog(t, func() { set = LoadProfiles(dir) })

		profiles := set.Profiles()
		if len(profiles) != 2 {
			t.Fatalf("remaining profiles did not load: got %d profiles, want 2 (log: %s)", len(profiles), out)
		}
		if !strings.HasSuffix(profiles[0].File, "a-good.json") || !strings.HasSuffix(profiles[1].File, "c-also-good.json") {
			t.Errorf("load order not kept: got %s, %s", profiles[0].File, profiles[1].File)
		}
		got := profiles[0]
		if got.Facts["limits.context"] != "128000" {
			t.Errorf("good profile's facts missing: %v", got.Facts)
		}
		if !got.Match.Matches("https://basalt.example/v1/chat", "qwen3", "up/x") {
			t.Errorf("good profile's match globs did not compile: %+v", got.Match)
		}

		skipped := set.Skipped()
		if len(skipped) != 1 {
			t.Fatalf("Skipped = %+v, want exactly the one malformed file", skipped)
		}
		if !strings.HasSuffix(skipped[0].File, "b-broken.json") {
			t.Errorf("skipped file = %q, want b-broken.json", skipped[0].File)
		}
		if skipped[0].Reason == "" {
			t.Error("skipped file has no reason")
		}
		// Reported once, by name, with the reason.
		if n := linesMentioning(out, "b-broken.json"); n != 1 {
			t.Errorf("malformed file reported on %d log lines, want once; log:\n%s", n, out)
		}
		if !strings.Contains(out, "skipped") {
			t.Errorf("log line does not say skipped:\n%s", out)
		}
	})

	// Case 2: a directory of only malformed files yields an empty set. The
	// load itself does not fail — LoadProfiles has no error to return, and
	// every file is accounted for in Skipped.
	t.Run("only_malformed_empty_set", func(t *testing.T) {
		dir := t.TempDir()
		writeProfile(t, filepath.Join(dir, "x.json"), `{"match": {"endpoint": }`)
		writeProfile(t, filepath.Join(dir, "y.json"), `{"unknown_section": true}`)
		writeProfile(t, filepath.Join(dir, "z.json"), `not json at all`)

		var set *ProfileSet
		out := captureLog(t, func() { set = LoadProfiles(dir) })

		if got := set.Profiles(); len(got) != 0 {
			t.Errorf("Profiles = %+v, want empty", got)
		}
		if got := set.Skipped(); len(got) != 3 {
			t.Errorf("Skipped = %+v, want all three files", got)
		}
		for _, name := range []string{"x.json", "y.json", "z.json"} {
			if n := linesMentioning(out, name); n != 1 {
				t.Errorf("%s reported on %d log lines, want once; log:\n%s", name, n, out)
			}
		}
	})

	// Case 3: an unreadable file is reported the same way — by name, with a
	// reason, once — and does not stop the load. A dangling symlink named
	// *.json is a file entry whose read fails with ENOENT on every platform,
	// root included (chmod 000 would not stop root).
	t.Run("unreadable_file_reported_same_way", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink(filepath.Join(dir, "nowhere.json"), filepath.Join(dir, "broken.json")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		writeProfile(t, filepath.Join(dir, "good.json"), goodProfile)

		var set *ProfileSet
		out := captureLog(t, func() { set = LoadProfiles(dir) })

		if got := set.Profiles(); len(got) != 1 {
			t.Fatalf("Profiles = %+v, want the one good file (log:\n%s)", got, out)
		}
		skipped := set.Skipped()
		if len(skipped) != 1 || !strings.HasSuffix(skipped[0].File, "broken.json") {
			t.Fatalf("Skipped = %+v, want broken.json", skipped)
		}
		if skipped[0].Reason == "" {
			t.Error("unreadable file has no reason")
		}
		// Reported once: one log line names the file. (The line may contain
		// the name twice — the file and the read error's path — so count
		// lines, not occurrences.)
		if n := linesMentioning(out, "broken.json"); n != 1 {
			t.Errorf("unreadable file reported on %d log lines, want once; log:\n%s", n, out)
		}
	})

	// An unreadable DIRECTORY is reported the same way and is not fatal: the
	// directories after it still load.
	t.Run("unreadable_directory_not_fatal", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-dir")
		dir := t.TempDir()
		writeProfile(t, filepath.Join(dir, "good.json"), goodProfile)

		var set *ProfileSet
		out := captureLog(t, func() { set = LoadProfiles(missing, dir) })

		if got := set.Profiles(); len(got) != 1 {
			t.Fatalf("Profiles = %+v, want the good file from the second directory", got)
		}
		skipped := set.Skipped()
		if len(skipped) != 1 || skipped[0].File != missing {
			t.Fatalf("Skipped = %+v, want the missing directory", skipped)
		}
		if n := linesMentioning(out, "no-such-dir"); n != 1 {
			t.Errorf("missing directory reported on %d log lines, want once; log:\n%s", n, out)
		}
	})
}

// TestProfilesLoadOrderAndValidation covers the rest of the loader's contract:
// caller order is kept (nearer scope first), non-JSON entries are ignored,
// facts values normalize to strings, and invalid sections are file errors.
func TestProfilesLoadOrderAndValidation(t *testing.T) {
	first := t.TempDir()
	second := t.TempDir()
	writeProfile(t, filepath.Join(first, "z-first.json"), `{"match": {"model": "b"}}`)
	writeProfile(t, filepath.Join(first, "a-first.json"), `{"match": {"model": "a"}}`)
	writeProfile(t, filepath.Join(second, "m.json"), `{"match": {"model": "c"}}`)
	writeProfile(t, filepath.Join(first, "ignore.txt"), `not even json`)
	if err := os.Mkdir(filepath.Join(first, "sub.json"), 0o755); err != nil {
		t.Fatal(err)
	}

	set := LoadProfiles(first, second)
	profiles := set.Profiles()
	if len(profiles) != 3 {
		t.Fatalf("Profiles = %d, want 3 (only *.json files, non-dir)", len(profiles))
	}
	// Caller order first, name order within a directory.
	if profiles[0].Match.Model != "a" || profiles[1].Match.Model != "b" || profiles[2].Match.Model != "c" {
		t.Errorf("load order = %v, want a, b (name order in first dir), then c (second dir)",
			[]string{profiles[0].Match.Model, profiles[1].Match.Model, profiles[2].Match.Model})
	}

	// Facts values normalize: string as-is, number in literal form, bool.
	dir := t.TempDir()
	writeProfile(t, filepath.Join(dir, "facts.json"),
		`{"facts": {"limits.context": 128000, "reasoning.budget_field": "max_tokens", "modality.image": true, "limits.output": "8192"}}`)
	set = LoadProfiles(dir)
	p := set.Profiles()[0]
	want := map[string]string{
		"limits.context":         "128000",
		"reasoning.budget_field": "max_tokens",
		"modality.image":         "true",
		"limits.output":          "8192",
	}
	for k, v := range want {
		if p.Facts[k] != v {
			t.Errorf("fact %q = %q, want %q", k, p.Facts[k], v)
		}
	}
	wantKeys := []string{"limits.context", "limits.output", "modality.image", "reasoning.budget_field"}
	if keys := p.Keys(); len(keys) != len(wantKeys) {
		t.Errorf("Keys = %v, want %v", keys, wantKeys)
	} else {
		for i := range wantKeys {
			if keys[i] != wantKeys[i] {
				t.Errorf("Keys = %v, want %v (sorted)", keys, wantKeys)
				break
			}
		}
	}

	// Invalid sections are errors for that file: skipped with a reason, and
	// the reason names what is wrong.
	bad := []struct{ name, body, wantIn string }{
		{"unknown.json", `{"facts": {}, "bogus": 1}`, "bogus"},
		{"factobj.json", `{"facts": {"limits.context": {"no": 1}}}`, "limits.context"},
		{"emptyphrase.json", `{"error_phrases": {"input_too_large": [""]}}`, "empty phrase"},
		{"nophrases.json", `{"error_phrases": {"input_too_large": []}}`, "no phrases"},
		{"negative.json", `{"media": {"image_long_edge": -1}}`, "negative"},
		{"trailing.json", `{"match": {}} {}`, "trailing"},
	}
	for _, tc := range bad {
		d := t.TempDir()
		writeProfile(t, filepath.Join(d, tc.name), tc.body)
		writeProfile(t, filepath.Join(d, "good.json"), goodProfile)
		set := LoadProfiles(d)
		if got := set.Profiles(); len(got) != 1 {
			t.Errorf("%s: Profiles = %d, want 1 (good file still loads)", tc.name, len(got))
		}
		skipped := set.Skipped()
		if len(skipped) != 1 {
			t.Errorf("%s: Skipped = %+v, want one", tc.name, skipped)
			continue
		}
		if !strings.Contains(skipped[0].Reason, tc.wantIn) {
			t.Errorf("%s: reason %q does not mention %q", tc.name, skipped[0].Reason, tc.wantIn)
		}
	}
}

// TestProfileGlobMatch covers the compiled globs: "*" crosses "/", an empty
// pattern matches anything, and set patterns must match in full.
func TestProfileGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"", "anything at all", true},
		{"exact", "exact", true},
		{"exact", "exactly", false},
		{"https://x/v1*", "https://x/v1/chat/completions", true}, // * crosses /
		{"https://x/*", "https://x/", true},
		{"*basalt*", "https://basalt.example/v1", true},
		{"qwen*", "qwen3-235b", true},
		{"qwen*", "qw", false},
		{"a*b*c", "axbyc", true},
		{"a*b*c", "axcby", false},
		{"*b", "ab", true},
		{"a*", "a", true},
	}
	for _, tc := range cases {
		g := compileGlob(tc.pattern)
		if (g == nil) != (tc.pattern == "") {
			t.Fatalf("compileGlob(%q) = nil-ness wrong", tc.pattern)
		}
		if g == nil {
			if !tc.want {
				t.Errorf("compileGlob(%q): empty pattern should match %q", tc.pattern, tc.s)
			}
			continue
		}
		if got := g.match(tc.s); got != tc.want {
			t.Errorf("glob %q against %q = %v, want %v", tc.pattern, tc.s, got, tc.want)
		}
	}

	m := ProfileMatch{
		Endpoint: "https://x/*",
		Model:    "qwen*",
		Provider: "up",
		ep:       compileGlob("https://x/*"),
		model:    compileGlob("qwen*"),
		prov:     compileGlob("up/*"),
	}
	if !m.Matches("https://x/v1", "qwen3", "up/y") {
		t.Error("Matches refused a profile it should take")
	}
	if m.Matches("https://y/v1", "qwen3", "up") {
		t.Error("Matches accepted a wrong endpoint")
	}
	if m.Matches("https://x/v1", "llama3", "up") {
		t.Error("Matches accepted a wrong model")
	}
	// Unset globs match anything.
	var empty ProfileMatch
	if !empty.Matches("https://any", "any-model", "") {
		t.Error("empty ProfileMatch should match anything")
	}
}

// TestProfileMediaLimitsFromProfile is the proof for F42's media promise: a
// profile pinning media limits (image long edge, byte caps) exposes exactly
// those pins through MediaLimits, and with no profile, no matching profile or
// no media block every limit is the zero value — the host's own default then
// applies. llm never substitutes a hard-coded default of its own.
func TestProfileMediaLimitsFromProfile(t *testing.T) {
	// Positive: a profile pinning image_long_edge and byte caps returns
	// exactly those; fields it does not pin stay zero.
	dir := t.TempDir()
	writeProfile(t, filepath.Join(dir, "basalt.json"), `{
	  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*"},
	  "media": {"image_long_edge": 1024, "image_max_bytes": 5242880, "audio_max_bytes": 1048576}
	}`)
	set := LoadProfiles(dir)

	got := set.MediaLimits("https://basalt.example/v1/chat", "qwen3-235b", "up/x")
	want := ProfileMedia{ImageLongEdge: 1024, ImageMaxBytes: 5242880, AudioMaxBytes: 1048576}
	if got != want {
		t.Errorf("MediaLimits = %+v, want %+v", got, want)
	}

	// No matching endpoint or model: nothing is pinned, so every limit is
	// zero and the host's default applies.
	if got := set.MediaLimits("https://other.example/v1", "qwen3", "up"); got != (ProfileMedia{}) {
		t.Errorf("MediaLimits on a non-matching endpoint = %+v, want zero values", got)
	}
	if got := set.MediaLimits("https://basalt.example/v1/chat", "llama3", "up"); got != (ProfileMedia{}) {
		t.Errorf("MediaLimits on a non-matching model = %+v, want zero values", got)
	}

	// Absence: no profiles at all, and a profile with no media block — both
	// answer zero values, never a hard-coded default.
	if got := LoadProfiles(t.TempDir()).MediaLimits("https://basalt.example/v1", "qwen3", "up"); got != (ProfileMedia{}) {
		t.Errorf("MediaLimits with no profiles = %+v, want zero values", got)
	}
	nomed := t.TempDir()
	writeProfile(t, filepath.Join(nomed, "facts.json"), `{"match": {"model": "*"}, "facts": {"limits.context": 32000}}`)
	if got := LoadProfiles(nomed).MediaLimits("https://x/v1", "qwen3", "up"); got != (ProfileMedia{}) {
		t.Errorf("MediaLimits with no media block = %+v, want zero values", got)
	}

	// Nearer scope wins per field: the first-listed directory's pin for a
	// field beats the farther one's, and the farther one fills what the
	// nearer does not pin. Swapping the listing swaps the winner.
	near := t.TempDir()
	far := t.TempDir()
	writeProfile(t, filepath.Join(near, "n.json"), `{"media": {"image_long_edge": 1024}}`)
	writeProfile(t, filepath.Join(far, "f.json"), `{"media": {"image_long_edge": 2048, "image_max_bytes": 1000000, "pdf_max_bytes": 2000000}}`)
	got = LoadProfiles(near, far).MediaLimits("https://x/v1", "m", "p")
	want = ProfileMedia{ImageLongEdge: 1024, ImageMaxBytes: 1000000, PDFMaxBytes: 2000000}
	if got != want {
		t.Errorf("merged MediaLimits = %+v, want %+v (nearer scope wins per field)", got, want)
	}
	got = LoadProfiles(far, near).MediaLimits("https://x/v1", "m", "p")
	want = ProfileMedia{ImageLongEdge: 2048, ImageMaxBytes: 1000000, PDFMaxBytes: 2000000}
	if got != want {
		t.Errorf("merged MediaLimits (far listed first) = %+v, want %+v", got, want)
	}
}
