package trustisolation

// A profile delta as trust.Changes, and back.
//
// trust enforces narrowing without knowing what a dimension means; this
// file gives each part of a layer the change kind that makes "narrower"
// mean "loosens less":
//
//   - an ALLOW list (a dimension's items, or system calls) is Subset: the
//     person may drop entries, never add one;
//   - everything else is Exact: a deny list (dropping a deny would loosen),
//     ENOSYS, an errno, argument rules, a layer's reason, a syscall mode.
//
// Each change's dimension names where it goes: "L<i>." (profile layer i of
// the update) or "S<i>." (syscall layer i), then "override." or "add.",
// then the dimension and the list ("L0.override.secrets.allow",
// "S0.add.syscalls.deny"), and "#<n>" for the n-th chunk of a value longer
// than one change holds (trust caps a change at MaxRef bytes). A layer's
// reason is "L<i>.reason#<n>", a syscall update's mode "mode". The ttl is
// trust's own (GrantAsk.Expiry), never a change here.
//
// The profile delta has no domains, mount paths or access levels in it
// (those dimensions are fixed at Acquire: a live box cannot change them),
// so the Access, Prefix and Duration kinds are not produced; ttl is the one
// Duration, and trust adds it.
//
// Parsing back is strict: an unknown dimension, a missing chunk, a kind
// other than the one this file gives that dimension, an entry that was not
// asked: each is an error, so an approval that does not map to a layer
// exactly is never applied as one.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/trust"
)

// maxChange is how many bytes of dimension plus value one change holds
// (trust.MaxRef).
const maxChange = trust.MaxRef

// part is one list of a layer part: its dimension's name and the list.
type part struct {
	dim  string // "secrets.allow", "syscalls.errno"
	kind trust.ChangeKind
	val  string // comma-separated for a list
}

// itemDims are the profile dimensions with item lists (all but syscalls).
var itemDims = func() []string {
	var out []string
	for _, d := range isolation.ProfileDimensions {
		if d != isolation.DimSyscalls {
			out = append(out, d)
		}
	}
	return out
}()

func items(s *isolation.ProfileSet, dim string) *isolation.ProfileItems {
	switch dim {
	case isolation.DimKinds:
		return &s.Kinds
	case isolation.DimNetwork:
		return &s.Network
	case isolation.DimFilesystem:
		return &s.Filesystem
	case isolation.DimCaches:
		return &s.Caches
	case isolation.DimLimits:
		return &s.Limits
	case isolation.DimAccept:
		return &s.Accept
	case isolation.DimGPUs:
		return &s.GPUs
	case isolation.DimSecrets:
		return &s.Secrets
	}
	return nil
}

func list(xs []string) (string, error) {
	c := slices.Clone(xs)
	sort.Strings(c)
	c = slices.Compact(c)
	for _, x := range c {
		if x == "" || strings.ContainsAny(x, ", ") {
			return "", fmt.Errorf("trustisolation: entry %q cannot be asked as a list item (empty, or a comma or space in it)", x)
		}
	}
	return strings.Join(c, ","), nil
}

// unlist is a list's entries, as trust reads a Subset (trimmed, empty
// ones dropped).
func unlist(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// sysParts is a SyscallSet's parts under prefix ("syscalls.").
func sysParts(s isolation.SyscallSet) ([]part, error) {
	var out []part
	for _, l := range []struct {
		name string
		xs   []string
		kind trust.ChangeKind
	}{{"allow", s.Allow, trust.Subset}, {"deny", s.Deny, trust.Exact}, {"enosys", s.ENOSYS, trust.Exact}} {
		if len(l.xs) == 0 {
			continue
		}
		v, err := list(l.xs)
		if err != nil {
			return nil, err
		}
		out = append(out, part{"syscalls." + l.name, l.kind, v})
	}
	if s.Errno != 0 {
		out = append(out, part{"syscalls.errno", trust.Exact, strconv.Itoa(s.Errno)})
	}
	if len(s.Rules) > 0 {
		b, err := json.Marshal(s.Rules)
		if err != nil {
			return nil, err
		}
		out = append(out, part{"syscalls.rules", trust.Exact, string(b)})
	}
	return out, nil
}

// profileParts is a ProfileSet's parts.
func profileParts(s isolation.ProfileSet) ([]part, error) {
	var out []part
	for _, dim := range itemDims {
		it := items(&s, dim)
		if len(it.Allow) > 0 {
			v, err := list(it.Allow)
			if err != nil {
				return nil, err
			}
			out = append(out, part{dim + ".allow", trust.Subset, v})
		}
		if len(it.Deny) > 0 {
			v, err := list(it.Deny)
			if err != nil {
				return nil, err
			}
			out = append(out, part{dim + ".deny", trust.Exact, v})
		}
	}
	sp, err := sysParts(s.Syscalls)
	return append(out, sp...), err
}

// emit appends p under prefix to cs, in chunks of at most maxChange bytes
// (a list splits between items, so each chunk is a list of its own and
// narrows on its own; other text splits on rune boundaries).
func emit(cs []trust.Change, prefix string, p part) ([]trust.Change, error) {
	if !printableText(p.val) {
		return nil, fmt.Errorf("trustisolation: %s%s: control characters cannot be asked of trust", prefix, p.dim)
	}
	dim := func(n int) string { return fmt.Sprintf("%s%s#%d", prefix, p.dim, n) }
	room := maxChange - len(dim(99))
	var chunks []string
	if p.kind == trust.Subset {
		cur := ""
		for _, x := range unlist(p.val) {
			if len(x) > room {
				return nil, fmt.Errorf("trustisolation: entry %q is too long to ask", x)
			}
			switch {
			case cur == "":
				cur = x
			case len(cur)+1+len(x) <= room:
				cur += "," + x
			default:
				chunks, cur = append(chunks, cur), x
			}
		}
		if cur != "" {
			chunks = append(chunks, cur)
		}
	} else {
		v := p.val
		for len(v) > room {
			cut := room
			for cut > 0 && !utf8.RuneStart(v[cut]) {
				cut--
			}
			chunks, v = append(chunks, v[:cut]), v[cut:]
		}
		chunks = append(chunks, v)
	}
	if len(chunks) > 99 {
		return nil, fmt.Errorf("trustisolation: %s%s is too long to ask", prefix, p.dim)
	}
	for i, c := range chunks {
		cs = append(cs, trust.Change{Dimension: dim(i), Kind: p.kind, Ask: c})
	}
	return cs, nil
}

func printableText(s string) bool {
	for _, c := range s {
		if unicode.IsControl(c) || unicode.Is(unicode.Bidi_Control, c) {
			return false
		}
	}
	return utf8.ValidString(s)
}

// layersChanges is an update's profile layers as trust Changes.
func layersChanges(layers []isolation.ProfileLayer) ([]trust.Change, error) {
	var cs []trust.Change
	for i, l := range layers {
		pre := fmt.Sprintf("L%d.", i)
		var err error
		if cs, err = emit(cs, pre, part{"reason", trust.Exact, l.Reason}); err != nil {
			return nil, err
		}
		for _, side := range []struct {
			name string
			set  isolation.ProfileSet
		}{{"override.", l.Override}, {"add.", l.Add}} {
			ps, err := profileParts(side.set)
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				if cs, err = emit(cs, pre+side.name, p); err != nil {
					return nil, err
				}
			}
		}
	}
	return cs, checkCount(cs)
}

// syscallChanges is an UpdateSyscalls as trust Changes.
func syscallChanges(u isolation.SyscallUpdate) ([]trust.Change, error) {
	var cs []trust.Change
	var err error
	if u.Mode != "" {
		if cs, err = emit(cs, "", part{"mode", trust.Exact, string(u.Mode)}); err != nil {
			return nil, err
		}
	}
	for i, l := range u.Layers {
		pre := fmt.Sprintf("S%d.", i)
		if cs, err = emit(cs, pre, part{"reason", trust.Exact, l.Reason}); err != nil {
			return nil, err
		}
		for _, side := range []struct {
			name string
			set  isolation.SyscallSet
		}{{"override.", l.Override}, {"add.", l.Add}} {
			ps, err := sysParts(side.set)
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				if cs, err = emit(cs, pre+side.name, p); err != nil {
					return nil, err
				}
			}
		}
	}
	return cs, checkCount(cs)
}

func checkCount(cs []trust.Change) error {
	if len(cs) > 64 {
		return fmt.Errorf("trustisolation: the update is %d changes; trust takes at most 64 in one ask: split it", len(cs))
	}
	return nil
}

// checkApproved is the package's own narrowing check, whatever trust
// said: got must be exactly the asked dimensions, each once, with its
// kind and ask unchanged, each Approved within its Ask. A trust that
// widened (a compromised one, a delegated one with a bug) is refused
// here. Each once: the count alone let a repeated dimension ("mode#0"
// twice) stand in for an asked one it dropped (an exact deny, so the
// approved update allowed what the ask kept denied; secreview-4).
func checkApproved(asked, got []trust.Change) error {
	if len(got) != len(asked) {
		return fmt.Errorf("trustisolation: trust approved %d dimensions; %d were asked", len(got), len(asked))
	}
	seen := make(map[string]bool, len(got))
	for _, g := range got {
		if seen[g.Dimension] {
			return fmt.Errorf("%w: %s is approved twice", trust.ErrWidening, g.Dimension)
		}
		seen[g.Dimension] = true
		i := slices.IndexFunc(asked, func(a trust.Change) bool { return a.Dimension == g.Dimension })
		if i < 0 {
			return fmt.Errorf("%w: %s was not asked", trust.ErrWidening, g.Dimension)
		}
		if asked[i].Kind != g.Kind || asked[i].Ask != g.Ask {
			return fmt.Errorf("%w: %s: the approval restates the ask differently", trust.ErrWidening, g.Dimension)
		}
		if err := g.Within(); err != nil {
			return err
		}
	}
	return nil
}

// collected is the approved values of one prefix's parts, chunks joined.
type collected map[string]string // "override.secrets.allow" → value

// collect groups approved changes by their layer prefix ("L0", "S1",
// "" for mode), checking every dimension is one this file makes, with the
// kind it gives it, and its chunks are 0..n-1.
func collect(cs []trust.Change, layerPrefix byte) (map[int]collected, string, error) {
	type chunk struct {
		n int
		v string
	}
	byKey := map[int]map[string][]chunk{}
	mode := ""
	for _, c := range cs {
		d, nstr, ok := strings.Cut(c.Dimension, "#")
		n, nok := strictIndex(nstr)
		if !ok || !nok {
			return nil, "", fmt.Errorf("trustisolation: change %q: not a dimension this host asks", c.Dimension)
		}
		if d == "mode" && layerPrefix == 'S' {
			if c.Kind != trust.Exact || n != 0 {
				return nil, "", fmt.Errorf("trustisolation: change %q: mode is exact", c.Dimension)
			}
			mode = c.Approved
			continue
		}
		if len(d) < 2 || d[0] != layerPrefix {
			return nil, "", fmt.Errorf("trustisolation: change %q: not a dimension this host asks", c.Dimension)
		}
		idx, rest, ok := strings.Cut(d[1:], ".")
		i, iok := strictIndex(idx)
		if !ok || !iok || i > 64 {
			return nil, "", fmt.Errorf("trustisolation: change %q: not a dimension this host asks", c.Dimension)
		}
		if want, ok := kindOf(rest, layerPrefix == 'S'); !ok || want != c.Kind {
			return nil, "", fmt.Errorf("trustisolation: change %q is %s: not a dimension this host asks as that", c.Dimension, c.Kind)
		}
		if byKey[i] == nil {
			byKey[i] = map[string][]chunk{}
		}
		byKey[i][rest] = append(byKey[i][rest], chunk{n, c.Approved})
	}
	out := map[int]collected{}
	for i, m := range byKey {
		out[i] = collected{}
		for k, chs := range m {
			sort.Slice(chs, func(a, b int) bool { return chs[a].n < chs[b].n })
			var b strings.Builder
			list := strings.HasSuffix(k, ".allow")
			for j, ch := range chs {
				if ch.n != j {
					return nil, "", fmt.Errorf("trustisolation: %c%d.%s: chunk %d missing", layerPrefix, i, k, j)
				}
				if list && ch.v != "" && b.Len() > 0 {
					b.WriteByte(',')
				}
				b.WriteString(ch.v)
			}
			out[i][k] = b.String()
		}
	}
	return out, mode, nil
}

// strictIndex is s as an index this file writes (%d): decimal digits,
// no sign, no leading zero, at most 4 of them. strconv.Atoi takes "+1"
// and "01" too, which name the same chunk or layer as "1" in another
// spelling: two dimensions trust tells apart that collect would merge.
func strictIndex(s string) (int, bool) {
	if s == "" || len(s) > 4 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// grantSkew is how far ahead of this host's clock a grant's NotBefore
// may be (trust's clock, over a link, against ours).
const grantSkew = time.Minute

// grantNotYet refuses a signed grant whose NotBefore is still to come
// (past grantSkew), or that does not parse: ParseProfileGrant checks its
// form, not its window, and a grant signed for later is not one now.
func grantNotYet(body trust.ProfileGrantBody, now time.Time) error {
	nb, err := time.Parse(time.RFC3339, body.NotBefore)
	if err != nil {
		return fmt.Errorf("trustisolation: grant %s: not_before %q", body.ID, body.NotBefore)
	}
	if nb.After(now.Add(grantSkew)) {
		return fmt.Errorf("trustisolation: grant %s is valid from %s, not yet", body.ID, body.NotBefore)
	}
	return nil
}

// kindOf is the change kind this file gives rest ("override.secrets.allow",
// "reason"), and whether it makes it at all.
func kindOf(rest string, sysOnly bool) (trust.ChangeKind, bool) {
	if rest == "reason" {
		return trust.Exact, true
	}
	side, d, ok := strings.Cut(rest, ".")
	if !ok || (side != "override" && side != "add") {
		return "", false
	}
	dim, lst, ok := strings.Cut(d, ".")
	if !ok {
		return "", false
	}
	if dim == isolation.DimSyscalls {
		switch lst {
		case "allow":
			return trust.Subset, true
		case "deny", "enosys", "errno", "rules":
			return trust.Exact, true
		}
		return "", false
	}
	if sysOnly || !slices.Contains(itemDims, dim) {
		return "", false
	}
	switch lst {
	case "allow":
		return trust.Subset, true
	case "deny":
		return trust.Exact, true
	}
	return "", false
}

// sysSetOf is the SyscallSet a collected side holds (keys under prefix).
func sysSetOf(c collected, prefix string) (isolation.SyscallSet, error) {
	var s isolation.SyscallSet
	s.Allow = unlist(c[prefix+"syscalls.allow"])
	s.Deny = unlist(c[prefix+"syscalls.deny"])
	s.ENOSYS = unlist(c[prefix+"syscalls.enosys"])
	if v := c[prefix+"syscalls.errno"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return s, fmt.Errorf("trustisolation: errno %q", v)
		}
		s.Errno = n
	}
	if v := c[prefix+"syscalls.rules"]; v != "" {
		d := json.NewDecoder(bytes.NewReader([]byte(v)))
		d.DisallowUnknownFields()
		if err := d.Decode(&s.Rules); err != nil {
			return s, fmt.Errorf("trustisolation: rules: %w", err)
		}
	}
	return s, nil
}

func profileSetOf(c collected, prefix string) (isolation.ProfileSet, error) {
	var s isolation.ProfileSet
	for _, dim := range itemDims {
		it := items(&s, dim)
		it.Allow = unlist(c[prefix+dim+".allow"])
		it.Deny = unlist(c[prefix+dim+".deny"])
	}
	var err error
	s.Syscalls, err = sysSetOf(c, prefix)
	return s, err
}

func emptyProfileSet(s isolation.ProfileSet) bool {
	for _, dim := range itemDims {
		if it := items(&s, dim); len(it.Allow)+len(it.Deny) > 0 {
			return false
		}
	}
	return emptySysSet(s.Syscalls)
}

func emptySysSet(s isolation.SyscallSet) bool {
	return len(s.Allow)+len(s.Deny)+len(s.ENOSYS)+len(s.Rules) == 0
}

// approvedLayers is the profile layers an approval makes: index i of the
// update → its layer as approved (Source grant, unnamed, no Grant yet). A
// layer narrowed to no entries is absent.
func approvedLayers(cs []trust.Change) (map[int]isolation.ProfileLayer, error) {
	by, _, err := collect(cs, 'L')
	if err != nil {
		return nil, err
	}
	out := map[int]isolation.ProfileLayer{}
	for i, c := range by {
		l := isolation.ProfileLayer{Source: isolation.SourceGrant}
		l.Reason = c["reason"]
		if l.Override, err = profileSetOf(c, "override."); err != nil {
			return nil, err
		}
		if l.Add, err = profileSetOf(c, "add."); err != nil {
			return nil, err
		}
		if emptyProfileSet(l.Override) && emptyProfileSet(l.Add) {
			continue
		}
		out[i] = l
	}
	return out, nil
}

// approvedSyscalls is the SyscallUpdate an approval makes.
func approvedSyscalls(cs []trust.Change) (isolation.SyscallUpdate, error) {
	by, mode, err := collect(cs, 'S')
	if err != nil {
		return isolation.SyscallUpdate{}, err
	}
	u := isolation.SyscallUpdate{Mode: isolation.SyscallMode(mode)}
	idx := make([]int, 0, len(by))
	for i := range by {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for _, i := range idx {
		c := by[i]
		l := isolation.SyscallLayer{Reason: c["reason"]}
		if l.Override, err = sysSetOf(c, "override."); err != nil {
			return u, err
		}
		if l.Add, err = sysSetOf(c, "add."); err != nil {
			return u, err
		}
		if emptySysSet(l.Override) && emptySysSet(l.Add) {
			continue
		}
		if len(l.Override.Deny) == 0 {
			l.Override.Errno = 0
		}
		if len(l.Add.Deny) == 0 {
			l.Add.Errno = 0
		}
		u.Layers = append(u.Layers, l)
	}
	return u, nil
}
