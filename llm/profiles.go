// Endpoint profiles: host pins and endpoint quirks as DATA, not a release.
//
// Endpoints are too varied to cover in code. A host that met an odd one must be
// able to add endpoint facts — capability pins, extra error phrases, media
// limits — by dropping a JSON file on the machine that met the endpoint, with
// no agentkit rebuild. A profile file lives in a host-named directory; the
// host lists its directories (nearer scope first) and llm.LoadProfiles reads
// them.
//
// File format — one *.json per file:
//
//	{
//	  "match": {"endpoint": "<glob>", "model": "<glob>", "provider": "<glob>"},
//	  "facts": {"<capability key>": <string|number|bool>},
//	  "error_phrases": {"<error class>": ["<phrase>", ...]},
//	  "media": {"image_long_edge": 1568, "image_max_bytes": 5242880, ...}
//	}
//
// Every section is optional; an omitted match field matches anything (the
// widest scope). Globs are "*"-wildcards over the endpoint URL, the model id
// or the provider name; "*" crosses "/" (endpoint URLs contain slashes, which
// path.Match's "*" would not). Unknown fields are an error FOR THAT FILE: the
// file is skipped and reported, never fatal, and the remaining profiles still
// load.
//
// This file owns the format, the load and the media-limit accessor
// (ProfileSet.MediaLimits). Evaluating a profile against a client (Attach),
// the profile rung of the capability precedence ladder and the error-phrase
// wiring are separate concerns and live elsewhere; Profile carries the parsed
// data for them.
//
// llm never imports the host's file layout: media limits leave llm as the plain
// ProfileMedia struct below, which the host maps onto its own media policy.
package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ProfileMatch is the compiled "match" section: globs over the endpoint URL,
// the model id and the provider name. An empty glob matches anything.
type ProfileMatch struct {
	Endpoint string // glob over the endpoint URL; "" = any
	Model    string // glob over the model id; "" = any
	Provider string // glob over the provider name; "" = any

	ep, model, prov *glob // compiled at load; nil when the field was empty
}

// Matches reports whether endpoint, model and provider all satisfy the globs
// that were set. Every set glob must match; unset ones match anything.
func (m ProfileMatch) Matches(endpoint, model, provider string) bool {
	return (m.ep == nil || m.ep.match(endpoint)) &&
		(m.model == nil || m.model.match(model)) &&
		(m.prov == nil || m.prov.match(provider))
}

// glob is a compiled "*"-wildcard pattern: literal segments separated by "*",
// matched in order. "*" matches any run of characters including "/".
type glob struct {
	parts []string
}

func compileGlob(pattern string) *glob {
	if pattern == "" {
		return nil
	}
	return &glob{parts: strings.Split(pattern, "*")}
}

func (g *glob) match(s string) bool {
	if len(g.parts) == 1 { // no "*": exact match
		return s == g.parts[0]
	}
	rest := s
	// First part must be a prefix.
	if !strings.HasPrefix(rest, g.parts[0]) {
		return false
	}
	rest = rest[len(g.parts[0]):]
	// Last part must be a suffix.
	last := g.parts[len(g.parts)-1]
	if !strings.HasSuffix(rest, last) {
		return false
	}
	rest = rest[:len(rest)-len(last)]
	// Middle parts must appear in order.
	for _, part := range g.parts[1 : len(g.parts)-1] {
		i := strings.Index(rest, part)
		if i < 0 {
			return false
		}
		rest = rest[i+len(part):]
	}
	return true
}

// ProfileMedia is the parsed "media" section: limits a profile pins for an
// endpoint. Zero means "not pinned". The host maps these onto its own media
// policy (llm does not import the file toolset); they replace the host's
// hard-coded defaults for endpoints a profile matches.
type ProfileMedia struct {
	ImageLongEdge int   `json:"image_long_edge"` // longest edge llm may downscale an image to
	ImageMaxBytes int64 `json:"image_max_bytes"`
	AudioMaxBytes int64 `json:"audio_max_bytes"`
	VideoMaxBytes int64 `json:"video_max_bytes"`
	PDFMaxBytes   int64 `json:"pdf_max_bytes"`
}

// Profile is one parsed profile file. Facts values are normalized to the
// canonical string form the capability store keeps (Fact.Value is a string).
type Profile struct {
	File   string              // path the profile was loaded from
	Match  ProfileMatch        // compiled match globs
	Facts  map[string]string   // capability key → value (string form)
	Errors map[string][]string // error class → phrases ADDED to the built-in lists
	Media  ProfileMedia        // pins; zero = not pinned

	order int // position in load order: lower = nearer scope (callers list nearer first)
}

// Keys returns the profile's fact keys, sorted.
func (p Profile) Keys() []string {
	keys := make([]string, 0, len(p.Facts))
	for k := range p.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// SkippedProfile is one file llm could not load, with the reason. A skipped
// file is never fatal: the remaining profiles still load.
type SkippedProfile struct {
	File   string // path of the file (or directory) that could not be loaded
	Reason string // why: read error, parse error, or validation error
}

// ProfileSet is what LoadProfiles returned: the parsed profiles in load order
// (directories in the order the caller listed them, nearer scope first; files
// within a directory in name order), and the files that were skipped.
type ProfileSet struct {
	profiles []Profile
	skipped  []SkippedProfile
}

// Profiles returns the loaded profiles in load order: nearer-scoped
// directories first, as the caller listed them. Within a directory, files are
// in name order. A profile in this set was read and validated; whether it
// MATCHES a given endpoint is a separate question (ProfileMatch.Matches).
func (s *ProfileSet) Profiles() []Profile {
	if s == nil {
		return nil
	}
	out := make([]Profile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

// Skipped returns the files llm could not load, in the order they were seen,
// each with the reason. Each skipped file was also reported once by name on
// the log ("llm: profile ...: skipped: ...").
func (s *ProfileSet) Skipped() []SkippedProfile {
	if s == nil {
		return nil
	}
	out := make([]SkippedProfile, len(s.skipped))
	copy(out, s.skipped)
	return out
}

// MediaLimits returns the media limits the profiles matching endpoint, model
// and provider pin, merged field by field. Profiles are consulted in load
// order (nearer-scoped directories first, as the caller listed them): the
// first profile that pins a field wins it, and a profile that pins nothing
// for a field never overrides what a nearer one pinned. Every field no
// matching profile pins — and every field when nothing matches or no loaded
// profile carries a media block — is the zero value: "not pinned", which
// tells the host its own default applies. llm never substitutes a
// hard-coded default of its own. The host maps these onto its media policy
// (files.MediaPolicy for a files-based host); llm does not import it.
func (s *ProfileSet) MediaLimits(endpoint, model, provider string) ProfileMedia {
	var out ProfileMedia
	if s == nil {
		return out
	}
	for i := range s.profiles {
		p := &s.profiles[i]
		if !p.Match.Matches(endpoint, model, provider) {
			continue
		}
		if out.ImageLongEdge == 0 && p.Media.ImageLongEdge > 0 {
			out.ImageLongEdge = p.Media.ImageLongEdge
		}
		if out.ImageMaxBytes == 0 && p.Media.ImageMaxBytes > 0 {
			out.ImageMaxBytes = p.Media.ImageMaxBytes
		}
		if out.AudioMaxBytes == 0 && p.Media.AudioMaxBytes > 0 {
			out.AudioMaxBytes = p.Media.AudioMaxBytes
		}
		if out.VideoMaxBytes == 0 && p.Media.VideoMaxBytes > 0 {
			out.VideoMaxBytes = p.Media.VideoMaxBytes
		}
		if out.PDFMaxBytes == 0 && p.Media.PDFMaxBytes > 0 {
			out.PDFMaxBytes = p.Media.PDFMaxBytes
		}
	}
	return out
}

// LoadProfiles reads every *.json profile file from each directory, in the
// order given — callers list nearer-scoped directories first (home dir, then
// workspace dir). A malformed, unreadable or invalid file is SKIPPED and
// reported once by name with the reason; the load never fails fatally and the
// remaining profiles still load. A directory that cannot be read is reported
// the same way and skipped.
//
// LoadProfiles only reads and parses: it does not attach anything to a client.
func LoadProfiles(dirs ...string) *ProfileSet {
	set := &ProfileSet{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			set.skip(dir, fmt.Sprintf("read directory: %v", err))
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue // not a profile file: ignored silently
			}
			path := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				set.skip(path, fmt.Sprintf("read: %v", err))
				continue
			}
			p, err := parseProfile(path, data)
			if err != nil {
				set.skip(path, err.Error())
				continue
			}
			p.order = len(set.profiles)
			set.profiles = append(set.profiles, *p)
		}
	}
	return set
}

// skip records a skipped file and reports it once, by name, with the reason.
func (s *ProfileSet) skip(file, reason string) {
	s.skipped = append(s.skipped, SkippedProfile{File: file, Reason: reason})
	log.Printf("llm: profile %s: skipped: %s", file, reason)
}

// profileFile is the on-disk shape of one profile file. Decoded with
// DisallowUnknownFields, so an unknown field is an error for that file.
type profileFile struct {
	Match  profileMatchFile           `json:"match"`
	Facts  map[string]json.RawMessage `json:"facts"`
	Errors map[string][]string        `json:"error_phrases"`
	Media  *profileMediaFile          `json:"media"`
}

type profileMatchFile struct {
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	Provider string `json:"provider"`
}

type profileMediaFile struct {
	ImageLongEdge int   `json:"image_long_edge"`
	ImageMaxBytes int64 `json:"image_max_bytes"`
	AudioMaxBytes int64 `json:"audio_max_bytes"`
	VideoMaxBytes int64 `json:"video_max_bytes"`
	PDFMaxBytes   int64 `json:"pdf_max_bytes"`
}

// parseProfile decodes and validates one profile file's bytes. The error is
// the reason the file is skipped; callers report it and move on.
func parseProfile(path string, data []byte) (*Profile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // facts numbers keep their literal form
	dec.DisallowUnknownFields()
	var pf profileFile
	if err := dec.Decode(&pf); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	// Nothing may follow the profile object.
	if dec.More() {
		return nil, fmt.Errorf("parse: trailing data after the profile object")
	}

	p := &Profile{
		File: path,
		Match: ProfileMatch{
			Endpoint: pf.Match.Endpoint,
			Model:    pf.Match.Model,
			Provider: pf.Match.Provider,
			ep:       compileGlob(pf.Match.Endpoint),
			model:    compileGlob(pf.Match.Model),
			prov:     compileGlob(pf.Match.Provider),
		},
	}

	if len(pf.Facts) > 0 {
		p.Facts = make(map[string]string, len(pf.Facts))
		for key, raw := range pf.Facts {
			if strings.TrimSpace(key) == "" {
				return nil, fmt.Errorf("parse: fact key is empty")
			}
			v, err := profileFactValue(raw)
			if err != nil {
				return nil, fmt.Errorf("parse: fact %q: %w", key, err)
			}
			p.Facts[key] = v
		}
	}

	if len(pf.Errors) > 0 {
		p.Errors = make(map[string][]string, len(pf.Errors))
		for class, phrases := range pf.Errors {
			if strings.TrimSpace(class) == "" {
				return nil, fmt.Errorf("parse: error_phrases class is empty")
			}
			if len(phrases) == 0 {
				return nil, fmt.Errorf("parse: error_phrases %q: no phrases", class)
			}
			for _, ph := range phrases {
				// An empty phrase would match every body: reject it.
				if ph == "" {
					return nil, fmt.Errorf("parse: error_phrases %q: empty phrase", class)
				}
			}
			p.Errors[class] = append([]string(nil), phrases...)
		}
	}

	if pf.Media != nil {
		m := profileMediaFile(*pf.Media)
		limits := []int64{int64(m.ImageLongEdge), m.ImageMaxBytes, m.AudioMaxBytes, m.VideoMaxBytes, m.PDFMaxBytes}
		for _, v := range limits {
			if v < 0 {
				return nil, fmt.Errorf("parse: media: negative limit %d", v)
			}
		}
		p.Media = ProfileMedia{
			ImageLongEdge: int(m.ImageLongEdge),
			ImageMaxBytes: m.ImageMaxBytes,
			AudioMaxBytes: m.AudioMaxBytes,
			VideoMaxBytes: m.VideoMaxBytes,
			PDFMaxBytes:   m.PDFMaxBytes,
		}
	}

	return p, nil
}

// profileFactValue normalizes one facts value to the canonical string form the
// capability store keeps: strings as-is, numbers in their literal form,
// bools as "true"/"false". Objects and arrays are not facts.
func profileFactValue(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("no value")
	}
	switch trimmed[0] {
	case '{', '[':
		return "", fmt.Errorf("value must be a string, number or boolean")
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("bad string: %w", err)
		}
		return s, nil
	default:
		// A fresh decoder WITH UseNumber: the raw message did not pass
		// through the file's decoder, so numbers must be asked for again.
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return "", fmt.Errorf("bad value: %w", err)
		}
		switch n := v.(type) {
		case json.Number:
			return n.String(), nil
		case bool:
			return fmt.Sprintf("%t", n), nil
		default:
			return "", fmt.Errorf("value must be a string, number or boolean")
		}
	}
}
