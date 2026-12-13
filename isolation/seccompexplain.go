package isolation

// What a policy does, said for every call (Carl: "each profile can be
// shown what it does"): the reader is as often a model proposing the next
// layer as a person approving it, so the explanation is structured data
// first (SyscallExplanation, whose decisions are layer.go's LayerDecision
// a profile-level Explain embeds) and compact text second (Markdown), and
// two explanations diff (DiffSyscalls) into exactly the calls whose
// decision changed, each with who decided it before and after.

import (
	"fmt"
	"sort"
	"strings"
)

// SyscallRuleDecision is one argument rule of a call, explained.
type SyscallRuleDecision struct {
	LayerDecision
	Arg     int    `json:"arg"`
	MaskSet uint64 `json:"mask_set"`
	Flag    string `json:"flag,omitempty"`
}

// SyscallDecision is one call on one arch: its base decision, and its
// rules (tried first, in order).
type SyscallDecision struct {
	LayerDecision
	Nr     uint32                `json:"nr"`
	Action SyscallAction         `json:"action"`
	Errno  int                   `json:"errno,omitempty"`
	Rules  []SyscallRuleDecision `json:"rules,omitempty"`
}

// summary is the call's whole decision as one string ("allow; arg0 &
// CLONE_NEWUSER: deny EPERM"): what a diff compares.
func (d SyscallDecision) summary() string {
	s := d.Verdict
	for _, r := range d.Rules {
		s += fmt.Sprintf("; arg%d & %s: %s", r.Arg, ruleMask(r.Flag, r.MaskSet), r.Verdict)
	}
	return s
}

func ruleMask(flag string, mask uint64) string {
	if flag != "" {
		return flag
	}
	return fmt.Sprintf("%#x", mask)
}

// SyscallExplanation is a policy on one arch, explained.
type SyscallExplanation struct {
	Arch   string      `json:"arch"`
	Policy string      `json:"policy"` // its Label: preset, layers, hash
	Mode   SyscallMode `json:"mode"`
	// Summary is the preset's own description.
	Summary string `json:"summary"`
	// ABI is the arch check, which no layer changes.
	ABI     string        `json:"abi"`
	Default LayerDecision `json:"default"`
	// Calls is every call of the arch, by number.
	Calls []SyscallDecision `json:"calls"`
	// Entries is every layer entry, classified (Check).
	Entries []SyscallEntry `json:"entries,omitempty"`
	// NotOnArch is the names the policy decides that this arch has no
	// call for: reported, never an error.
	NotOnArch []string `json:"not_on_arch,omitempty"`
}

// Explain is p on arch ("x86_64", "aarch64"; "" is this machine's).
func (p SyscallPolicy) Explain(arch string) (SyscallExplanation, error) {
	if arch == "" {
		arch = sysArchOf(goarchHere())
	}
	r, ck, err := p.resolve()
	if err != nil {
		return SyscallExplanation{}, err
	}
	pr, err := r.profile(arch)
	if err != nil {
		return SyscallExplanation{}, err
	}
	ex := SyscallExplanation{Arch: arch, Policy: p.Label(), Mode: p.mode(), Summary: sysPresets[p.Preset].Summary,
		ABI:     "a call from any other ABI (x32; i386 through int 0x80 on x86_64) is enosys ENOSYS, in every preset and mode",
		Default: originDecision("(default)", r.def, r.defO), Entries: ck.Entries, NotOnArch: pr.notOnArch}
	for nr, c := range pr.calls {
		d := SyscallDecision{LayerDecision: originDecision(c.name, c.base, c.o), Nr: nr, Action: c.base.Action, Errno: c.base.Errno}
		for _, ru := range c.rules {
			v := verdictOf(ru.Action, ru.Errno)
			d.Rules = append(d.Rules, SyscallRuleDecision{LayerDecision: originDecision(fmt.Sprintf("%s arg%d & %s", c.name, ru.Arg, ruleMask(ru.Flag, ru.MaskSet)), v, ru.o),
				Arg: ru.Arg, MaskSet: ru.MaskSet, Flag: ru.Flag})
		}
		ex.Calls = append(ex.Calls, d)
	}
	sort.Slice(ex.Calls, func(i, j int) bool { return ex.Calls[i].Nr < ex.Calls[j].Nr })
	return ex, nil
}

func originDecision(subject string, v sysVerdict, o sysOrigin) LayerDecision {
	d := LayerDecision{Dimension: "syscalls", Subject: subject, Verdict: v.String(), Layer: o.Layer, Kind: o.Kind, Reason: o.Reason, WasBy: o.WasBy}
	if o.Was != nil {
		d.Was = o.Was.String()
	}
	return d
}

// Markdown is e compactly: one line per group of calls decided alike by
// the same layer for the same reason, the default's share as a count.
func (e SyscallExplanation) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### syscalls: %s on %s (%s)\n\n%s.\n\n", e.Policy, e.Arch, e.Mode, e.Summary)
	fmt.Fprintf(&b, "- ABI: %s\n", e.ABI)
	type group struct {
		key   string
		names []string
	}
	var order []string
	groups := map[string]*group{}
	defaults := 0
	for _, c := range e.Calls {
		if c.Kind == "default" && len(c.Rules) == 0 {
			defaults++
			continue
		}
		key := fmt.Sprintf("**%s** (%s: %s)", c.summary(), c.Phrase(), c.Reason)
		for _, r := range c.Rules {
			key += fmt.Sprintf("; rule %s (%s: %s)", ruleMask(r.Flag, r.MaskSet), r.Phrase(), r.Reason)
		}
		g := groups[key]
		if g == nil {
			g = &group{key: key}
			groups[key] = g
			order = append(order, key)
		}
		g.names = append(g.names, c.Subject)
	}
	for _, k := range order {
		fmt.Fprintf(&b, "- %s: %s\n", groups[k].key, strings.Join(groups[k].names, ", "))
	}
	fmt.Fprintf(&b, "- every other call (%d): **%s** (%s: %s)\n", defaults, e.Default.Verdict, e.Default.Layer, e.Default.Reason)
	if len(e.NotOnArch) > 0 {
		fmt.Fprintf(&b, "- named but not on %s: %s\n", e.Arch, strings.Join(e.NotOnArch, ", "))
	}
	return b.String()
}

// SyscallChange is one call whose decision differs between two
// explanations.
type SyscallChange struct {
	Name   string `json:"name"`
	Nr     uint32 `json:"nr"`
	From   string `json:"from"`
	FromBy string `json:"from_by"`
	To     string `json:"to"`
	ToBy   string `json:"to_by"`
	Reason string `json:"reason,omitempty"` // the deciding layer's, after
	// Loosens: something From denied, To allows.
	Loosens bool `json:"loosens,omitempty"`
	// Tightens: something From allowed, To denies (an allow dropped).
	Tightens bool `json:"tightens,omitempty"`
	// Observed is how often the observation runs saw the call (a
	// proposal's diff: ProposeSyscalls), -1 when it was not measured (an
	// allowed call never reaches the listener).
	Observed int `json:"observed"`
}

// DiffSyscalls is every call of a's arch whose whole decision (base and
// rules) differs in b, by number. Both must be one arch's.
func DiffSyscalls(a, b SyscallExplanation) ([]SyscallChange, error) {
	if a.Arch != b.Arch {
		return nil, fmt.Errorf("isolation: a diff of %s against %s", a.Arch, b.Arch)
	}
	bs := map[uint32]SyscallDecision{}
	for _, c := range b.Calls {
		bs[c.Nr] = c
	}
	var out []SyscallChange
	for _, x := range a.Calls {
		y := bs[x.Nr]
		if x.summary() == y.summary() {
			continue
		}
		ch := SyscallChange{Name: x.Subject, Nr: x.Nr, From: x.summary(), FromBy: x.Phrase(), To: y.summary(), ToBy: y.Phrase(), Reason: y.Reason, Observed: -1}
		ch.Loosens, ch.Tightens = looserTighter(x, y)
		out = append(out, ch)
	}
	return out, nil
}

// looserTighter compares two decisions of one call: a base that went
// from denied to allowed loosens, the reverse tightens, and so does a
// rule's (a rule present on one side only is compared with the other's
// base).
func looserTighter(x, y SyscallDecision) (loosens, tightens bool) {
	cmp := func(a, b bool) {
		if a && !b {
			loosens = true
		}
		if !a && b {
			tightens = true
		}
	}
	cmp(x.Action != SysAllow, y.Action != SysAllow)
	ruleOf := func(d SyscallDecision, arg int, mask uint64) (bool, bool) {
		for _, r := range d.Rules {
			if r.Arg == arg && r.MaskSet == mask {
				return !strings.HasPrefix(r.Verdict, "allow"), true
			}
		}
		return d.Action != SysAllow, false
	}
	for _, r := range x.Rules {
		yd, _ := ruleOf(y, r.Arg, r.MaskSet)
		cmp(!strings.HasPrefix(r.Verdict, "allow"), yd)
	}
	for _, r := range y.Rules {
		if _, ok := ruleOf(x, r.Arg, r.MaskSet); !ok {
			cmp(x.Action != SysAllow, !strings.HasPrefix(r.Verdict, "allow"))
		}
	}
	return loosens, tightens
}

// SyscallChangesMarkdown is a diff as one line per call.
func SyscallChangesMarkdown(cs []SyscallChange) string {
	if len(cs) == 0 {
		return "no call's decision changes\n"
	}
	var b strings.Builder
	for _, c := range cs {
		dir := ""
		switch {
		case c.Loosens && c.Tightens:
			dir = " [looser and tighter]"
		case c.Loosens:
			dir = " [LOOSER]"
		case c.Tightens:
			dir = " [tighter]"
		}
		obs := ""
		if c.Observed >= 0 {
			obs = fmt.Sprintf(", observed %d", c.Observed)
		}
		fmt.Fprintf(&b, "- %s: %s (%s) → %s (%s)%s%s\n", c.Name, c.From, c.FromBy, c.To, c.ToBy, dir, obs)
	}
	return b.String()
}
