package loopdetector

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// LanguagePolicy is which languages a reply may be written in, for the script
// kind (script.go). It is built by NewLanguagePolicy or ParseLanguageCommand,
// so a policy that exists is a valid one; the zero value allows nothing in
// particular and turns the kind off.
//
// THE CHECK SEES SCRIPTS, NOT LANGUAGES. A name is mapped to the Unicode
// scripts it is written in (languageScripts), and a letter is judged by its
// script alone. en, fr, de, es, vi and tr are all Latin and cannot be told
// apart here, so "allow en, deny fr" is refused when the policy is built
// rather than accepted and quietly meaning "deny Latin". What the check can
// tell apart is the failure it was built for: a model that switches from the
// user's English (or Russian, or Korean) into Chinese.
//
// Rules, in order, for one letter:
//
//   - a letter of the Common or Inherited script is neutral (it counts for
//     nothing either way);
//   - a letter of a DENIED script is off-policy: deny wins over allow;
//   - with nothing allowed (a deny-only policy), anything else is fine;
//   - a letter of an ALLOWED script is fine, and so is Latin whenever any
//     script is allowed (see below);
//   - anything else is off-policy.
//
// LATIN IS ALLOWED ALONGSIDE ANY ALLOWED SCRIPT, unless it is denied. A user
// who writes in Chinese, Russian or Japanese reads identifiers, product names,
// commands, units and English technical terms in the same reply, and the model
// writes them; counting those as drift would cut the answers that are right.
// "deny Latin" (or "deny en") takes it away for a host that wants pure CJK.
//
// Auto adds the scripts of the latest message from a person (ScriptsOf) to
// the allowed set when each reply begins, so a user who switches language is
// followed without a command. Deny still wins.
type LanguagePolicy struct {
	allow, deny []string // canonical names as given: "en", "zh", "Cyrillic"
	auto        bool

	// Resolved: the tables of the allowed and denied scripts, and their names.
	allowT, denyT []*unicode.RangeTable
	allowS, denyS []string
}

// Allow returns the allowed names, as canonical codes or script names.
func (p LanguagePolicy) Allow() []string { return slices.Clone(p.allow) }

// Deny returns the denied names.
func (p LanguagePolicy) Deny() []string { return slices.Clone(p.deny) }

// Auto reports whether the latest person message's scripts are allowed too.
func (p LanguagePolicy) Auto() bool { return p.auto }

// On reports whether the policy constrains anything: the script kind is off
// for a policy that allows, denies and infers nothing.
func (p LanguagePolicy) On() bool { return len(p.allow) > 0 || len(p.deny) > 0 || p.auto }

// String is the one line a harness shows after a /lang command, e.g.
// "allow en, zh (Han, Latin); deny ru (Cyrillic); auto".
func (p LanguagePolicy) String() string {
	if !p.On() {
		return "off: replies are not checked for language"
	}
	var parts []string
	if len(p.allow) > 0 {
		parts = append(parts, "allow "+strings.Join(p.allow, ", ")+" ("+strings.Join(p.allowed(), ", ")+")")
	}
	if len(p.deny) > 0 {
		parts = append(parts, "deny "+strings.Join(p.deny, ", ")+" ("+strings.Join(p.denyS, ", ")+")")
	}
	if p.auto {
		parts = append(parts, "auto (the user's own language is allowed)")
	}
	return strings.Join(parts, "; ")
}

// allowed is the scripts the allow side lets through, the Latin companion
// included, without the denied ones.
func (p LanguagePolicy) allowed() []string {
	var out []string
	for _, s := range p.allowS {
		if !slices.Contains(p.denyS, s) {
			out = append(out, s)
		}
	}
	if len(p.allowS) > 0 && !slices.Contains(out, "Latin") && !slices.Contains(p.denyS, "Latin") {
		out = append(out, "Latin")
	}
	sort.Strings(out)
	return out
}

// languageScripts maps ISO 639-1 codes to the Unicode scripts their ordinary
// writing uses. Script names (any key of unicode.Scripts, case ignored) are
// accepted besides these.
var languageScripts = map[string][]string{
	// Latin
	"en": {"Latin"}, "fr": {"Latin"}, "de": {"Latin"}, "es": {"Latin"}, "it": {"Latin"},
	"pt": {"Latin"}, "nl": {"Latin"}, "sv": {"Latin"}, "da": {"Latin"}, "no": {"Latin"},
	"nb": {"Latin"}, "fi": {"Latin"}, "pl": {"Latin"}, "cs": {"Latin"}, "sk": {"Latin"},
	"sl": {"Latin"}, "hr": {"Latin"}, "ro": {"Latin"}, "hu": {"Latin"}, "tr": {"Latin"},
	"vi": {"Latin"}, "id": {"Latin"}, "ms": {"Latin"}, "tl": {"Latin"}, "sw": {"Latin"},
	"et": {"Latin"}, "lv": {"Latin"}, "lt": {"Latin"}, "is": {"Latin"}, "ga": {"Latin"},
	"ca": {"Latin"}, "eu": {"Latin"}, "af": {"Latin"}, "sq": {"Latin"}, "az": {"Latin"},
	"uz": {"Latin"},
	// Cyrillic
	"ru": {"Cyrillic"}, "uk": {"Cyrillic"}, "bg": {"Cyrillic"}, "be": {"Cyrillic"},
	"mk": {"Cyrillic"}, "kk": {"Cyrillic"}, "ky": {"Cyrillic"}, "mn": {"Cyrillic"},
	"tg": {"Cyrillic"}, "sr": {"Cyrillic", "Latin"},
	// CJK
	"zh": {"Han"}, "ja": {"Han", "Hiragana", "Katakana"}, "ko": {"Hangul", "Han"},
	// The rest
	"ar": {"Arabic"}, "fa": {"Arabic"}, "ur": {"Arabic"}, "ps": {"Arabic"},
	"he": {"Hebrew"}, "yi": {"Hebrew"}, "el": {"Greek"},
	"hi": {"Devanagari"}, "mr": {"Devanagari"}, "ne": {"Devanagari"}, "sa": {"Devanagari"},
	"bn": {"Bengali"}, "pa": {"Gurmukhi"}, "gu": {"Gujarati"}, "ta": {"Tamil"},
	"te": {"Telugu"}, "kn": {"Kannada"}, "ml": {"Malayalam"}, "si": {"Sinhala"},
	"th": {"Thai"}, "lo": {"Lao"}, "km": {"Khmer"}, "my": {"Myanmar"},
	"ka": {"Georgian"}, "hy": {"Armenian"}, "am": {"Ethiopic"}, "bo": {"Tibetan"},
}

// scriptNames maps a lowercased unicode.Scripts key to the key.
var scriptNames = func() map[string]string {
	m := make(map[string]string, len(unicode.Scripts))
	for k := range unicode.Scripts {
		m[strings.ToLower(k)] = k
	}
	return m
}()

// ErrUnknownLanguage is the error for a name that is neither a code in the
// table nor a Unicode script; the message lists the valid ones.
var ErrUnknownLanguage = errors.New("loopdetector: unknown language")

// ErrIndistinguishable is the error for a policy that denies every script of
// a language it allows: "allow en, deny fr", which this check cannot do.
var ErrIndistinguishable = errors.New("loopdetector: languages share a script")

// resolveName returns the canonical name and its scripts.
func resolveName(name string) (string, []string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if s, ok := languageScripts[n]; ok {
		return n, s, nil
	}
	if k, ok := scriptNames[n]; ok {
		return k, []string{k}, nil
	}
	codes := make([]string, 0, len(languageScripts))
	for c := range languageScripts {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	return "", nil, fmt.Errorf("%w %q: use an ISO 639-1 code (%s) or a Unicode script name (Latin, Han, Cyrillic, Arabic, Hangul, ...)",
		ErrUnknownLanguage, name, strings.Join(codes, " "))
}

// NewLanguagePolicy builds a policy from names a person would type: ISO 639-1
// codes and Unicode script names, case ignored. It refuses an unknown name and
// a deny that covers every script of an allowed name ("allow en, deny fr":
// both are Latin, so the en would be dead).
func NewLanguagePolicy(allow, deny []string, auto bool) (LanguagePolicy, error) {
	p := LanguagePolicy{auto: auto}
	add := func(names []string, list *[]string, scripts *[]string) error {
		for _, name := range names {
			n, ss, err := resolveName(name)
			if err != nil {
				return err
			}
			if !slices.Contains(*list, n) {
				*list = append(*list, n)
			}
			for _, s := range ss {
				if !slices.Contains(*scripts, s) {
					*scripts = append(*scripts, s)
				}
			}
		}
		return nil
	}
	if err := add(allow, &p.allow, &p.allowS); err != nil {
		return LanguagePolicy{}, err
	}
	if err := add(deny, &p.deny, &p.denyS); err != nil {
		return LanguagePolicy{}, err
	}
	for _, a := range p.allow {
		_, ss, _ := resolveName(a)
		live := false
		for _, s := range ss {
			live = live || !slices.Contains(p.denyS, s)
		}
		if !live {
			return LanguagePolicy{}, fmt.Errorf("%w: %s is written in %s, which the deny list (%s) also covers; "+
				"this check sees scripts, not languages, so it cannot allow one and deny the other "+
				"(en, fr, de, es are all Latin)", ErrIndistinguishable, a, strings.Join(ss, " + "), strings.Join(p.deny, ", "))
		}
	}
	for _, s := range p.allowS {
		p.allowT = append(p.allowT, unicode.Scripts[s])
	}
	for _, s := range p.denyS {
		p.denyT = append(p.denyT, unicode.Scripts[s])
	}
	return p, nil
}

// ParseLanguageCommand applies a harness's /lang argument to the policy cur
// and returns the new one; base is the policy "reset" goes back to (the
// host's configured one). Tokens are separated by spaces or commas:
//
//	""  or "show"      cur, unchanged (for the harness to print)
//	"off"              no policy: the script kind stops checking
//	"reset"            base
//	"auto" / "+auto"   allow the latest person message's scripts too; "-auto" stops
//	"+zh" or "zh"      allow zh (and take it off the deny list)
//	"-ru"              deny ru (and take it off the allow list)
//	"allow zh ja"      allow each name that follows
//	"deny ru ar"       deny each name that follows
//
// "off" and "reset" may be followed by more tokens ("reset +ja"). Errors are
// the ones NewLanguagePolicy returns, and one for a token it cannot read; cur
// is returned with any error, so a harness can keep it.
func ParseLanguageCommand(cur, base LanguagePolicy, cmd string) (LanguagePolicy, error) {
	allow, deny, auto := slices.Clone(cur.allow), slices.Clone(cur.deny), cur.auto
	mode := byte('+')
	for _, tok := range strings.FieldsFunc(cmd, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		low := strings.ToLower(tok)
		switch low {
		case "show":
			continue
		case "off", "none":
			allow, deny, auto = nil, nil, false
			continue
		case "reset", "default":
			allow, deny, auto = slices.Clone(base.allow), slices.Clone(base.deny), base.auto
			continue
		case "allow":
			mode = '+'
			continue
		case "deny":
			mode = '-'
			continue
		}
		sign := mode
		if low[0] == '+' || low[0] == '-' {
			sign, low = low[0], low[1:]
		}
		if low == "" {
			return cur, fmt.Errorf("loopdetector: /lang: %q names nothing", tok)
		}
		if low == "auto" {
			auto = sign == '+'
			continue
		}
		n, _, err := resolveName(low)
		if err != nil {
			return cur, err
		}
		allow = slices.DeleteFunc(allow, func(s string) bool { return s == n })
		deny = slices.DeleteFunc(deny, func(s string) bool { return s == n })
		if sign == '+' {
			allow = append(allow, n)
		} else {
			deny = append(deny, n)
		}
	}
	p, err := NewLanguagePolicy(allow, deny, auto)
	if err != nil {
		return cur, err
	}
	return p, nil
}

// withScripts returns p with the named scripts allowed too, for Auto. It does
// not re-check ErrIndistinguishable: a person writing in a denied script is
// not a policy the host typed.
func (p LanguagePolicy) withScripts(scripts []string) LanguagePolicy {
	q := p
	q.allowS, q.allowT = slices.Clone(p.allowS), slices.Clone(p.allowT)
	for _, s := range scripts {
		if t := unicode.Scripts[s]; t != nil && !slices.Contains(q.allowS, s) {
			q.allowS = append(q.allowS, s)
			q.allowT = append(q.allowT, t)
		}
	}
	return q
}
