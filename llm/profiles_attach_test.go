package llm

import (
	"strings"
	"testing"
)

// The client every attach test builds: an endpoint whose normalized form is
// "https://basalt.example/v1" and a model the globs below match.
func attachClient() *Client {
	return NewClient("https://basalt.example/v1", "k", "qwen3-32b")
}

// appliedLines returns the log lines that report an applied profile.
func appliedLines(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "applied") {
			out = append(out, l)
		}
	}
	return out
}

// TestProfileApplicationIsLoggedOnce is the proof for F42's observability
// promise: every profile llm applied is logged exactly once, and the line
// names the file, the match globs and the pinned keys. A profile that does
// not match is not applied and not logged.
func TestProfileApplicationIsLoggedOnce(t *testing.T) {
	dir := t.TempDir()
	writeProfile(t, dir+"/basalt.json", `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*", "provider": "*"},
  "facts": {"limits.context": 128000, "reasoning.off": "none"}
}`)
	// A second profile in the same directory that does NOT match this client:
	// it must not be applied, and its name must not appear in the log.
	writeProfile(t, dir+"/elsewhere.json", `{
  "match": {"endpoint": "https://nowhere.example/v1*"},
  "facts": {"limits.context": 1}
}`)

	c := attachClient()
	out := captureLog(t, func() { LoadProfiles(dir).Attach(c) })

	lines := appliedLines(out)
	if len(lines) != 1 {
		t.Fatalf("want exactly one applied line, got %d; log:\n%s", len(lines), out)
	}
	line := lines[0]
	// names the file
	if !strings.Contains(line, "basalt.json") {
		t.Errorf("applied line does not name the file: %q", line)
	}
	// names the match
	for _, want := range []string{"endpoint=https://basalt.example/v1*", "model=qwen*", "provider=*"} {
		if !strings.Contains(line, want) {
			t.Errorf("applied line does not name the match %q: %q", want, line)
		}
	}
	// names the pinned keys
	for _, want := range []string{"limits.context", "reasoning.off"} {
		if !strings.Contains(line, want) {
			t.Errorf("applied line does not name the pinned key %q: %q", want, line)
		}
	}
	// the non-matching profile is neither applied nor logged
	if strings.Contains(out, "elsewhere.json") {
		t.Errorf("non-matching profile was logged: %s", out)
	}
	if f := c.Capabilities().Facts[CapLimitsContext]; f.Value != "128000" {
		t.Errorf("non-matching profile's fact was applied: %+v", f)
	}
}

// TestProfilesNearerDirectoryWinsPerKey is the proof for F42's scoping
// promise: with two directories and the nearer listed first, per key the
// nearer profile's value wins, and keys only the farther profile pins still
// apply.
func TestProfilesNearerDirectoryWinsPerKey(t *testing.T) {
	nearer := t.TempDir()
	farther := t.TempDir()
	writeProfile(t, nearer+"/pin.json", `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*"},
  "facts": {"limits.context": 128000, "limits.output": 8192}
}`)
	writeProfile(t, farther+"/loose.json", `{
  "match": {"endpoint": "https://basalt.example/*"},
  "facts": {"limits.context": 65536, "stream.usage": true}
}`)

	c := attachClient()
	captureLog(t, func() { LoadProfiles(nearer, farther).Attach(c) })

	facts := c.Capabilities().Facts
	// The key both profiles pin: the nearer directory's value wins.
	if f := facts[CapLimitsContext]; f.Value != "128000" || f.Source != SourceProfile {
		t.Errorf("limits.context = %+v; want 128000 from the nearer profile", f)
	}
	// A key only the nearer one pins: applies.
	if f := facts[CapLimitsOutput]; f.Value != "8192" || f.Source != SourceProfile {
		t.Errorf("limits.output = %+v; want 8192 from the nearer profile", f)
	}
	// A key only the farther one pins: still applies.
	if f := facts[CapStreamUsage]; f.Value != "true" || f.Source != SourceProfile {
		t.Errorf("stream.usage = %+v; want true from the farther profile", f)
	}
	// A key neither pins: absent.
	if _, ok := facts[CapReasoningOff]; ok {
		t.Errorf("unpinned key appeared: %+v", facts[CapReasoningOff])
	}
}

// TestProfilesDoNotOverrideHigherRankedSource is the proof for F42's
// no-silent-override promise: a declared fact and a learned (evidence) fact
// each survive a profile pinning the same key, in both arrival orders, and a
// host pin always wins over every profile.
func TestProfilesDoNotOverrideHigherRankedSource(t *testing.T) {
	dir := t.TempDir()
	// Matches anything (every match field omitted) and pins one key per
	// higher-ranked source plus one nobody else pins.
	writeProfile(t, dir+"/pin.json", `{
  "facts": {
    "limits.context": 128000,
    "limits.output": 8192,
    "reasoning.off": "none",
    "stream.usage": true
  }
}`)
	attach := func(c *Client) {
		captureLog(t, func() { LoadProfiles(dir).Attach(c) })
	}

	t.Run("declared_survives_both_orders", func(t *testing.T) {
		// Declared BEFORE the profile: the profile write is refused.
		c := attachClient()
		c.learn(CapLimitsContext, fact("999", SourceDeclared))
		attach(c)
		if f := c.Capabilities().Facts[CapLimitsContext]; f.Value != "999" || f.Source != SourceDeclared {
			t.Errorf("declared fact lost to profile: %+v", f)
		}
		// Declared AFTER the profile: declared outranks profile and wins.
		c2 := attachClient()
		attach(c2)
		c2.learn(CapLimitsContext, fact("999", SourceDeclared))
		if f := c2.Capabilities().Facts[CapLimitsContext]; f.Value != "999" || f.Source != SourceDeclared {
			t.Errorf("late declared fact lost: %+v", f)
		}
	})

	t.Run("learned_evidence_survives_both_orders", func(t *testing.T) {
		c := attachClient()
		c.learn(CapLimitsOutput, fact("4096", SourceObserved))
		attach(c)
		if f := c.Capabilities().Facts[CapLimitsOutput]; f.Value != "4096" || f.Source != SourceObserved {
			t.Errorf("evidence fact lost to profile: %+v", f)
		}
		c2 := attachClient()
		attach(c2)
		c2.learn(CapLimitsOutput, fact("4096", SourceRefused))
		if f := c2.Capabilities().Facts[CapLimitsOutput]; f.Value != "4096" || f.Source != SourceRefused {
			t.Errorf("late evidence fact lost: %+v", f)
		}
	})

	t.Run("host_pin_always_wins", func(t *testing.T) {
		// Host pin seeded before the profile: the profile write is refused.
		c := attachClient()
		c.SetCapabilities(Capabilities{Facts: map[string]Fact{
			CapReasoningOff: fact("low", SourceHost),
		}})
		attach(c)
		if f := c.Capabilities().Facts[CapReasoningOff]; f.Value != "low" || f.Source != SourceHost {
			t.Errorf("host pin lost to profile: %+v", f)
		}
		// Host pin seeded after the profile: SetCapabilities replaces the
		// record, and the host pin stands; evidence also cannot displace it.
		c2 := attachClient()
		attach(c2)
		c2.SetCapabilities(Capabilities{Facts: map[string]Fact{
			CapReasoningOff: fact("low", SourceHost),
		}})
		if f := c2.Capabilities().Facts[CapReasoningOff]; f.Value != "low" || f.Source != SourceHost {
			t.Errorf("late host pin lost: %+v", f)
		}
	})

	t.Run("uncontested_key_takes_the_profile", func(t *testing.T) {
		// The positive control: with no higher-ranked source on the key, the
		// profile fact lands as SourceProfile.
		c := attachClient()
		attach(c)
		f := c.Capabilities().Facts[CapStreamUsage]
		if f.Value != "true" || f.Source != SourceProfile {
			t.Errorf("stream.usage = %+v; want true from the profile", f)
		}
	})
}

// TestProfileFactsNamedInCapabilitiesView is the proof for F42's
// observability promise: after Attach, the client's capabilities view shows
// which facts are in effect and which of them came from a profile — value
// and provenance (SourceProfile) per pinned key.
func TestProfileFactsNamedInCapabilitiesView(t *testing.T) {
	dir := t.TempDir()
	writeProfile(t, dir+"/basalt.json", `{
  "match": {"endpoint": "https://basalt.example/v1*", "model": "qwen*"},
  "facts": {"limits.context": 128000, "limits.output": 8192, "reasoning.off": "none"}
}`)

	c := attachClient()
	captureLog(t, func() { LoadProfiles(dir).Attach(c) })

	caps := c.Capabilities()
	if caps.Endpoint != "https://basalt.example/v1" || caps.Model != "qwen3-32b" || caps.Provider != "" {
		t.Errorf("view identity = %+v; want this client's endpoint and model", caps)
	}
	// Each pinned key is in the view, with its value and profile provenance.
	for key, want := range map[string]string{
		CapLimitsContext: "128000",
		CapLimitsOutput:  "8192",
		CapReasoningOff:  "none",
	} {
		f := caps.Facts[key]
		if f.Value != want {
			t.Errorf("%s = %q; want %q", key, f.Value, want)
		}
		if f.Source != SourceProfile {
			t.Errorf("%s provenance = %q; want %q", key, f.Source, SourceProfile)
		}
	}
	// The typed getter reads the profile's pin.
	if n, known := caps.ContextWindow(); !known || n != 128000 {
		t.Errorf("ContextWindow() = %d, %v; want 128000, true", n, known)
	}
	// A key the profile did not pin is absent from the view.
	if _, ok := caps.Facts[CapStreamUsage]; ok {
		t.Errorf("unpinned key stream.usage appeared in the view")
	}
}
