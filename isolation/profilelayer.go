package isolation

// A profile's layers and where they come from (design §20; dun's and
// corrallm's reviews, accepted 2026-12-13).
//
// A layer is layer.go's Layer[ProfileSet]: a Reason, Override entries
// (changing what the PROFILE decided by an entry) and Add entries
// (deciding an item the profile left to its dimension's default). The
// classification is against the profile alone, never against another
// layer: a layer's author (a project file, a person, a trust approval)
// knows the profile it is written for, not the other layers a host will
// stack with it. An entry in the wrong part, or an allow of what the
// profile allows, is refused, exactly as a syscall layer's. A deny of
// what the profile denies is a PIN, not a no-op: it holds the item
// against any other layer's allow (rule 1).
//
// Every layer has a SOURCE, ranked host > grant > user > project > spec >
// exec:
//
//   - host: the host owner's (HostPolicy.Profile), the ceiling;
//   - grant: a trust approval (ProfileGrant: id, box scope, expiry, the
//     hash of the approved diff), honoured only when the host's
//     VerifyGrant accepts it, before it expires, on a box in its scope;
//   - user: the person's own config (dun's ~/.config file);
//   - project: a file in the repository the box works on, loaded with
//     ProjectLayer (which forces this source: the file's own "source"
//     field is never believed). UNTRUSTED: its
//     loosening entries are ignored, and reported as ignored, unless the
//     host trusts that file's content hash (HostPolicy.TrustedProjects,
//     ProfileLayer.Hash). Its tightening entries always apply;
//   - spec: automatic. The Spec's own explicit fields (Network full,
//     GPUProfiling, a SecretRef's Env) ask for items; one the profile
//     denies is allowed by the spec layer when Spec.Profile.Reason says
//     why, and refused otherwise;
//   - exec: per exec (ExecSpec.Profile), tightening only.
//
// The rules, order-free by construction (a layer's decision never depends
// on the order of layers of the same rank):
//
//  1. a DENY from any source stands: anyone may tighten, the exec
//     included;
//  2. an ALLOW loosens only what the profile denied: an item some layer
//     denies stays denied, and the allow is reported as ignored, naming
//     the layer that denies it (so the host's denials are a ceiling no
//     other source passes, and a user's a ceiling for the project);
//  3. a loosening needs a Reason (a tightening does not: a reason is
//     required only for going past the profile's ceiling);
//  4. an item the profile LOCKS (secure's GPU profiling) is loosened only
//     by the host layer;
//  5. a never-negotiable item (profile.go: neverItems) is never allowed,
//     by any source: naming one in an allow is refused outright.
//
// The deciding layer of a deny is the highest-ranked layer that denies
// it; of an allow, the highest-ranked valid allow.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// ProjectLayer is a profile layer read from a file in the repository a
// box works on (name: its path, as Explain shows it), with its Source
// forced to project, whatever the file says. A layer's source is the
// HOST's word, not the file's: a project file that claims "source":"user"
// (or host, or grant) and is decoded straight into a ProfileLayer would
// loosen the profile as the person's own config, with no trust asked.
// Hosts MUST load project files with this (or set Source themselves).
// A grant in the file is refused: a grant is trust's, carried by the
// host, never read from a repository. Unknown fields are refused.
func ProjectLayer(name string, data []byte) (ProfileLayer, error) {
	var l ProfileLayer
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return ProfileLayer{}, fmt.Errorf("isolation: project profile layer %s: %w", name, err)
	}
	if dec.More() {
		return ProfileLayer{}, fmt.Errorf("isolation: project profile layer %s: more than one JSON value", name)
	}
	if l.Grant != nil {
		return ProfileLayer{}, fmt.Errorf("isolation: project profile layer %s carries a grant: a grant is never a project file's", name)
	}
	l.Source, l.Name = SourceProject, name
	return l, nil
}

// LayerSource is where a profile layer comes from.
type LayerSource string

const (
	SourceHost    LayerSource = "host"
	SourceGrant   LayerSource = "grant"
	SourceUser    LayerSource = "user"
	SourceProject LayerSource = "project"
	SourceSpec    LayerSource = "spec"
	SourceExec    LayerSource = "exec"
	// sourcePreset is the profile itself, in records.
	sourcePreset LayerSource = "preset"
)

// sourceRank is the precedence, highest first.
var sourceRank = map[LayerSource]int{SourceHost: 0, SourceGrant: 1, SourceUser: 2, SourceProject: 3, SourceSpec: 4, SourceExec: 5}

// ProfileItems is one dimension's entries of a layer part: items to allow
// and items to deny.
type ProfileItems struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

func (p ProfileItems) empty() bool { return len(p.Allow) == 0 && len(p.Deny) == 0 }

// ProfileSet is one part (Override or Add) of a profile layer: entries
// per dimension, and for syscalls the filter's own SyscallSet.
type ProfileSet struct {
	Kinds      ProfileItems `json:"kinds,omitzero"`
	Network    ProfileItems `json:"network,omitzero"`
	Filesystem ProfileItems `json:"filesystem,omitzero"`
	Caches     ProfileItems `json:"caches,omitzero"`
	Limits     ProfileItems `json:"limits,omitzero"`
	Accept     ProfileItems `json:"accept,omitzero"`
	GPUs       ProfileItems `json:"gpus,omitzero"`
	Secrets    ProfileItems `json:"secrets,omitzero"`
	Syscalls   SyscallSet   `json:"syscalls,omitzero"`
}

// items is s's entries of dim (nil for syscalls).
func (s *ProfileSet) items(dim string) *ProfileItems {
	switch dim {
	case DimKinds:
		return &s.Kinds
	case DimNetwork:
		return &s.Network
	case DimFilesystem:
		return &s.Filesystem
	case DimCaches:
		return &s.Caches
	case DimLimits:
		return &s.Limits
	case DimAccept:
		return &s.Accept
	case DimGPUs:
		return &s.GPUs
	case DimSecrets:
		return &s.Secrets
	}
	return nil
}

func (s ProfileSet) empty() bool {
	for _, d := range ProfileDimensions {
		if it := s.items(d); it != nil && !it.empty() {
			return false
		}
	}
	return s.Syscalls.empty()
}

// ProfileGrant is a trust approval carried as a layer (Source grant): the
// layer's Override and Add are the approved diff, and Diff is its hash
// (ProfileLayer.DiffHash), so a layer changed after approval is not the
// one approved.
type ProfileGrant struct {
	ID string `json:"id"`
	// Scope is the boxes it applies to: "box:<instance>/<id>" (a live box
	// of one LocalHost instance, ProfileOptions.Instance) or
	// "label:<key>=<value>" (a box with that label, at Acquire too).
	Scope   string    `json:"scope"`
	Expires time.Time `json:"expires"`
	Diff    string    `json:"diff"`
	// Proof is the approver's evidence, opaque here and read only by
	// HostPolicy.VerifyGrant (a signature over the id, the scope, the
	// expiry and the approved diff, by a key the host pins): a grant layer
	// is honoured on what the verifier proves, never on these fields
	// alone, which anyone appending a layer can write.
	Proof string `json:"proof,omitempty"`
}

// ProfileLayer is one layer of a profile: its source and name (a file, a
// person, a grant id), then Layer[ProfileSet]'s reason and parts.
type ProfileLayer struct {
	Source LayerSource `json:"source"`
	// Name says which: ".dun/isolation.json", "~/.config/dun/isolation.json".
	Name string `json:"name,omitempty"`
	Layer[ProfileSet]
	Grant *ProfileGrant `json:"grant,omitempty"`
}

// canonical is l with every list sorted and deduplicated (rules keep
// their order: order decides).
func (l ProfileLayer) canonical() ProfileLayer {
	c := l
	c.Override, c.Add = canonProfileSet(l.Override), canonProfileSet(l.Add)
	return c
}

func canonProfileSet(s ProfileSet) ProfileSet {
	norm := func(xs []string) []string {
		if len(xs) == 0 {
			return nil
		}
		out := slices.Clone(xs)
		sort.Strings(out)
		return slices.Compact(out)
	}
	out := ProfileSet{Syscalls: canonSet(s.Syscalls)}
	for _, d := range ProfileDimensions {
		if in := s.items(d); in != nil {
			o := out.items(d)
			o.Allow, o.Deny = norm(in.Allow), norm(in.Deny)
		}
	}
	return out
}

func shortHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Hash is the layer's content hash: what a host trusts a project file by
// (HostPolicy.TrustedProjects). It covers everything the layer says.
func (l ProfileLayer) Hash() string { return shortHash(l.canonical()) }

// DiffHash is the hash of what the layer changes (its reason and parts):
// what a grant approves (ProfileGrant.Diff).
func (l ProfileLayer) DiffHash() string {
	c := l.canonical()
	return shortHash(c.Layer)
}

// ProfileSpec is a Spec's profile: which one ("balanced", "secure@v0.50"),
// the layers the caller brings (user, project, grant), and the reason for
// the Spec's own loosening (the spec layer's: required only when one of
// the Spec's explicit fields asks for what the profile denies).
type ProfileSpec struct {
	Name   string         `json:"name"`
	Layers []ProfileLayer `json:"layers,omitempty"`
	Reason string         `json:"reason,omitempty"`
	// Composed is set by the host once it composed Spec.Syscalls from the
	// profile (the box's record), and AskedSyscalls is then the Spec's
	// own filter as asked: a re-resolution (a live update, a handover's
	// successor) starts from the ask, never from its own output. A caller
	// setting them gains nothing: the host composes again from the ask.
	Composed      bool           `json:"composed,omitempty"`
	AskedSyscalls *SyscallPolicy `json:"asked_syscalls,omitempty"`
}

// ParseProfileSpec decodes a profile spec strictly (an unknown key is
// refused: a misspelt "deny" that decoded to nothing would be a layer that
// silently allows) and checks its layers.
func ParseProfileSpec(b []byte) (ProfileSpec, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var p ProfileSpec
	if err := d.Decode(&p); err != nil {
		return ProfileSpec{}, fmt.Errorf("isolation: profile: %w", err)
	}
	if d.More() {
		return ProfileSpec{}, errors.New("isolation: profile: trailing data")
	}
	st, err := resolveProfile(&p, ProfileOptions{}, nil)
	if err != nil {
		return ProfileSpec{}, err
	}
	if err := st.composeSyscalls(nil, ""); err != nil {
		return ProfileSpec{}, err
	}
	return p, nil
}

// ProfileOptions is the host's side of a resolution: its ceiling layers,
// the project files it trusts, how it checks a grant, and the box.
type ProfileOptions struct {
	// Host is the host owner's layers (Source host).
	Host []ProfileLayer
	// TrustedProjects are content hashes (ProfileLayer.Hash) of project
	// layers whose loosening the host honours.
	TrustedProjects []string
	// TrustProject, when set, is asked about each project layer whose
	// hash is not in TrustedProjects (HostPolicy.TrustProject, with the
	// deciding call's ctx bound): true trusts it too.
	TrustProject func(ProjectTrustAsk) bool
	// Root is the box's project root as the host resolved it (Spec.Tree,
	// cleaned, symlinks resolved on the host), passed to TrustProject.
	Root string
	// VerifyGrant checks a grant layer (its signature, its approver):
	// nil honours none.
	VerifyGrant func(g ProfileGrant, l ProfileLayer) error
	// Now is the time grants are judged at (zero: time.Now).
	Now time.Time
	// Instance, Box and Labels are the box a grant's scope is matched
	// against: a "box:" scope is "box:<Instance>/<Box>", so a grant for
	// box-1 of one LocalHost instance is never another's box-1 (another
	// host, or the same host restarted). With no Instance no "box:" grant
	// is honoured.
	Instance string
	Box      string
	Labels   map[string]string
	// Mounts are the host's named mounts (the caches dimension reads
	// whether a named mount is writable), ScratchMax its default scratch
	// bound (0: none).
	Mounts     map[string]NamedMount
	ScratchMax int64
}

func (o ProfileOptions) now() time.Time {
	if o.Now.IsZero() {
		return time.Now()
	}
	return o.Now
}

// itemDecision is one item's final decision and who made it.
type itemDecision struct {
	Verdict string
	Layer   string // "preset balanced", "project[0]"
	Source  LayerSource
	Kind    string // preset, default, override, addition
	Reason  string
	Lock    bool
}

// layerRef is a layer in the resolution: its label and what it is.
type layerRef struct {
	label   string
	l       ProfileLayer
	trusted bool   // a project file the host trusts
	invalid string // why a grant is not honoured ("" when it is)
}

// profileState is a resolved profile: every item's decision, the composed
// syscall policy, and the records of every layer entry (applied or
// ignored).
type profileState struct {
	stamp   ProfileStamp
	def     profileDef
	items   map[string]map[string]itemDecision
	sys     SyscallPolicy
	sysR    *sysResolved
	sysBy   map[string]string // "layer N" → the profile layer's label
	layers  []layerRef
	records []ProfileRecord
	// specReason is Spec.Profile.Reason, for the Spec's own Syscalls
	// layers (composeSyscalls' extra): a loosening past the preset is the
	// spec layer's and needs it, as every other spec-field loosening does.
	specReason string
	// sysRefused are the spec layers' syscall loosenings refused for want
	// of specReason: the Spec is refused with them (applyProfile).
	sysRefused []ProfileRecord
}

// profileErr is a refusal of a malformed layer.
func profileErr(where, format string, a ...any) error {
	return &profileLayerError{where: where, why: fmt.Sprintf(format, a...)}
}

// profileLayerError is a layer refused for what it says (profileErr): an
// entry in the wrong part, an allow that changes nothing, an unknown item,
// a loosening with no reason. Its own type so UpdateProfile can tell it
// from a resolution that failed for another reason: it is the caller's
// own layer measured against the box's profile, so it is returned as it
// is, before box.profile is asked (which would see no direction labels,
// and whose refusal would hide the reason).
type profileLayerError struct{ where, why string }

func (e *profileLayerError) Error() string { return "isolation: profile " + e.where + ": " + e.why }

// orderLayers is the spec's and the host's layers by rank (stable within
// one), each labelled source[i].
func orderLayers(ps *ProfileSpec, o ProfileOptions, execLayers []ProfileLayer) ([]layerRef, error) {
	var all []ProfileLayer
	for _, l := range o.Host {
		if l.Source != SourceHost {
			return nil, profileErr("host layer", "a host layer's source is host, not %q", l.Source)
		}
		all = append(all, l)
	}
	for _, l := range ps.Layers {
		switch l.Source {
		case SourceUser, SourceProject, SourceGrant:
		default:
			return nil, profileErr("layer", "a Spec's layer is user, project or grant, not %q (host layers are the host's, the spec layer is automatic, exec layers are ExecSpec.Profile's)", l.Source)
		}
		all = append(all, l)
	}
	for _, l := range execLayers {
		if l.Source != SourceExec {
			return nil, profileErr("exec layer", "an exec's layer's source is exec, not %q", l.Source)
		}
		all = append(all, l)
	}
	sort.SliceStable(all, func(i, j int) bool { return sourceRank[all[i].Source] < sourceRank[all[j].Source] })
	n := map[LayerSource]int{}
	out := make([]layerRef, 0, len(all))
	for _, l := range all {
		out = append(out, layerRef{label: fmt.Sprintf("%s[%d]", l.Source, n[l.Source]), l: l})
		n[l.Source]++
	}
	return out, nil
}

// unhonouredGrants refuses a grant layer that is not honoured now: at
// Acquire (and Resolve) a grant is honoured or the Spec is refused, so no
// grant the Acquire-time judgement ignored can loosen the box afterwards.
func (st *profileState) unhonouredGrants() error {
	for _, r := range st.layers {
		if r.l.Source != SourceGrant || r.invalid == "" {
			continue
		}
		where := r.label
		if r.l.Name != "" {
			where += " (" + r.l.Name + ")"
		}
		return fmt.Errorf("isolation: Spec.Profile layer %s is not honoured at Acquire: %s: %w", where, r.invalid, ErrDenied)
	}
	return nil
}

// grantInvalid is why grant layer l is not honoured, "" when it is.
func grantInvalid(l ProfileLayer, o ProfileOptions) string {
	g := l.Grant
	switch {
	case g == nil:
		return "a grant layer carries no grant"
	case !o.now().Before(g.Expires):
		return fmt.Sprintf("grant %s expired at %s", g.ID, g.Expires.UTC().Format(time.RFC3339))
	case g.Diff != l.DiffHash():
		return fmt.Sprintf("grant %s approved diff %s; this layer is %s", g.ID, g.Diff, l.DiffHash())
	}
	if !grantScopes(g.Scope, o) {
		return fmt.Sprintf("grant %s is scoped to %s", g.ID, g.Scope)
	}
	if o.VerifyGrant == nil {
		return fmt.Sprintf("grant %s: the host verifies no grant (HostPolicy.VerifyGrant)", g.ID)
	}
	if err := o.VerifyGrant(*g, l); err != nil {
		return fmt.Sprintf("grant %s: %v", g.ID, err)
	}
	return ""
}

func grantScopes(scope string, o ProfileOptions) bool {
	if id, ok := strings.CutPrefix(scope, "box:"); ok {
		return o.Instance != "" && o.Box != "" && id == o.Instance+"/"+o.Box
	}
	if kv, ok := strings.CutPrefix(scope, "label:"); ok {
		k, v, ok := strings.Cut(kv, "=")
		got, has := o.Labels[k]
		return ok && k != "" && has && got == v
	}
	return false
}

// resolveProfile resolves ps under o: the profile's tables, then every
// layer by the rules at the top of this file. execLayers are an exec's
// (tightening only). A malformed layer is an error; an entry the rules
// ignore is a record.
func resolveProfile(ps *ProfileSpec, o ProfileOptions, execLayers []ProfileLayer) (*profileState, error) {
	def, stamp, err := profileDefOf(ps.Name)
	if err != nil {
		return nil, err
	}
	refs, err := orderLayers(ps, o, execLayers)
	if err != nil {
		return nil, err
	}
	trusted := map[string]bool{}
	for _, h := range o.TrustedProjects {
		trusted[h] = true
	}
	for i := range refs {
		r := &refs[i]
		if r.l.Source == SourceProject {
			h := r.l.Hash()
			r.trusted = trusted[h] || (o.TrustProject != nil && o.TrustProject(ProjectTrustAsk{Hash: h, Root: o.Root, Name: r.l.Name}))
		}
		if r.l.Source == SourceGrant {
			r.invalid = grantInvalid(r.l, o)
		}
		if err := checkProfileLayer(def, *r); err != nil {
			return nil, err
		}
	}
	st := &profileState{stamp: stamp, def: def, items: map[string]map[string]itemDecision{}, layers: refs}
	for _, dim := range ProfileDimensions {
		if dim == DimSyscalls {
			continue
		}
		st.items[dim] = map[string]itemDecision{}
		for _, it := range def.items(dim) {
			st.items[dim][it] = st.decideItem(dim, it)
		}
	}
	return st, nil
}

// checkProfileLayer refuses what would not mean what it says: an unknown
// dimension item, a never-negotiable allowed, an entry in the wrong part
// or one that changes nothing the profile decided, a loosening with no
// reason, an exec layer that loosens, a layer with no entries.
func checkProfileLayer(def profileDef, r layerRef) error {
	where := r.label
	if r.l.Name != "" {
		where += " (" + r.l.Name + ")"
	}
	l := r.l
	if l.Override.empty() && l.Add.empty() {
		return profileErr(where, "no entries")
	}
	if l.Source == SourceGrant && l.Grant == nil {
		return profileErr(where, "a grant layer carries its grant (id, scope, expiry, the approved diff)")
	}
	if l.Source != SourceGrant && l.Grant != nil {
		return profileErr(where, "only a grant layer carries a grant")
	}
	for _, part := range []struct {
		kind string
		set  ProfileSet
	}{{"override", l.Override}, {"addition", l.Add}} {
		for _, dim := range ProfileDimensions {
			its := part.set.items(dim)
			if its == nil {
				continue
			}
			seen := map[string]bool{}
			for _, e := range []struct {
				names   []string
				verdict string
			}{{its.Allow, verdictAllow}, {its.Deny, verdictDeny}} {
				for _, it := range e.names {
					if why, never := neverItems[dim][it]; never {
						if e.verdict == verdictAllow {
							return profileErr(where, "%s %s is never allowed: %s", dim, it, why)
						}
						return profileErr(where, "%s %s is never allowed already: a deny changes nothing", dim, it)
					}
					if !def.known(dim, it) {
						if since := itemSince(dim, it); since != "" {
							return profileErr(where, "%q is not a %s item of this profile's revision (%s): it is from revision %s on (name the profile %s@%s)",
								it, dim, strings.Join(def.items(dim), ", "), since, def.Name, since)
						}
						return profileErr(where, "%q is not a %s item (%s)", it, dim, strings.Join(def.items(dim), ", "))
					}
					if seen[it] {
						return profileErr(where, "%s %s is named twice", dim, it)
					}
					seen[it] = true
					was, ent := def.itemOf(dim, it)
					kind := "addition"
					if ent != nil {
						kind = "override"
					}
					if kind != part.kind {
						if ent != nil {
							return profileErr(where, "%s %s is decided by %s (%s): changing it is an override, not an addition", dim, it, def.Name, was)
						}
						return profileErr(where, "%s %s is left to %s's default (%s): deciding it is an addition, not an override", dim, it, def.Name, was)
					}
					// An allow of what the profile allows changes nothing. A
					// deny of what it denies is a PIN: it holds the item
					// against every other layer's allow (a deny stands).
					if was == e.verdict && e.verdict == verdictAllow {
						return profileErr(where, "%s %s %s changes nothing (%s already allows it)", kind, dim, it, def.Name)
					}
					if e.verdict == verdictAllow {
						if l.Source == SourceExec {
							return profileErr(where, "an exec's layer only tightens: allowing %s %s loosens the box: %v", dim, it, ErrDenied)
						}
						if strings.TrimSpace(l.Reason) == "" {
							return profileErr(where, "allowing %s %s loosens %s past its ceiling: the layer needs a reason", dim, it, def.Name)
						}
					}
				}
			}
		}
	}
	if !l.Override.Syscalls.empty() || !l.Add.Syscalls.empty() {
		// Classified against the profile's own preset, like every other
		// dimension: the author knows the profile, not the other layers.
		// A pin (a deny of what the preset denies, the same way) is taken
		// out first: the filter's own Check calls it "changes nothing",
		// and here it holds the call against any other layer's allow.
		over, add, err := sysUnpinned(def, l.Override.Syscalls, l.Add.Syscalls)
		if err != nil {
			return profileErr(where, "%v", err)
		}
		if over.empty() && add.empty() {
			return nil
		}
		reason := cmpOr(strings.TrimSpace(l.Reason), r.label)
		ck, err := (SyscallPolicy{Preset: def.Name, Layers: []SyscallLayer{{Reason: reason, Override: over, Add: add}}}).Check()
		if err != nil {
			return profileErr(where, "syscalls: %v", err)
		}
		for _, e := range ck.Entries {
			if !e.Loosens {
				continue
			}
			if l.Source == SourceExec {
				return profileErr(where, "an exec's layer only tightens: syscalls %s %s loosens the box: %v", e.Kind, e.Name, ErrDenied)
			}
			if strings.TrimSpace(l.Reason) == "" {
				return profileErr(where, "syscalls %s %s loosens %s past its ceiling: the layer needs a reason", e.Kind, e.Name, def.Name)
			}
		}
	}
	return nil
}

// sysUnpinned checks a profile layer's syscall names against the
// profile's preset ALONE (the part: Override for a call the preset names,
// Add for one it leaves to its default, whatever another layer did to
// it) and returns the two parts with the pins taken out. A pin is a deny
// or enosys of a call the preset already decides exactly so: the same
// rule 1 as every item's, a deny that holds against any other layer's
// allow (composeSyscalls: sysPins). Without it a person could not take
// back a grant's loosening of a call the preset denies: an Override deny
// "changes nothing" against the preset, and an Add is the wrong part.
func sysUnpinned(def profileDef, over, add SyscallSet) (SyscallSet, SyscallSet, error) {
	pr, err := presetResolved(def.Name)
	if err != nil {
		return SyscallSet{}, SyscallSet{}, err
	}
	out := [2]SyscallSet{}
	for pi, part := range []struct {
		kind, field, other string
		set                SyscallSet
	}{{"override", "override.syscalls", "add.syscalls", over}, {"addition", "add.syscalls", "override.syscalls", add}} {
		o := SyscallSet{Errno: part.set.Errno, Rules: part.set.Rules}
		lists := []struct {
			names []string
			a     SyscallAction
			dst   *[]string
		}{{part.set.Allow, SysAllow, &o.Allow}, {part.set.Deny, SysDeny, &o.Deny}, {part.set.ENOSYS, SysENOSYS, &o.ENOSYS}}
		for _, ls := range lists {
			for _, n := range ls.names {
				if !knownSyscall(n) {
					*ls.dst = append(*ls.dst, n) // Check names it
					continue
				}
				cur, _, explicit := pr.decisionOf(n)
				if explicit != (part.kind == "override") {
					how := fmt.Sprintf("%s's preset decides it (%s), so it goes in %s, not %s", def.Name, cur, part.other, part.field)
					if !explicit {
						how = fmt.Sprintf("%s's preset leaves it to its default (%s), so it goes in %s, not %s", def.Name, cur, part.other, part.field)
					}
					return SyscallSet{}, SyscallSet{}, fmt.Errorf("syscalls %s: a layer's entry is classified against the profile's preset alone, never against the box's other layers or updates: %s", n, how)
				}
				if now := verdictOf(ls.a, part.set.Errno); now == cur && now.denies() {
					continue // a pin
				}
				*ls.dst = append(*ls.dst, n)
			}
		}
		if len(o.Deny) == 0 {
			o.Errno = 0
		}
		out[pi] = o
	}
	return out[0], out[1], nil
}

// sysPins is every call a layer pins (sysUnpinned), by the label of the
// highest-ranked layer that pins it: a deny that stands. An invalid
// grant's pin is not one (its deny is ignored, as every item's).
func (st *profileState) sysPins() map[string]string {
	pr, err := presetResolved(st.def.Name)
	if err != nil {
		return nil
	}
	pins := map[string]string{}
	for _, lr := range st.layers {
		if lr.invalid != "" {
			continue
		}
		for _, set := range []SyscallSet{lr.l.Override.Syscalls, lr.l.Add.Syscalls} {
			for _, ls := range []struct {
				names []string
				a     SyscallAction
			}{{set.Deny, SysDeny}, {set.ENOSYS, SysENOSYS}} {
				for _, n := range ls.names {
					if cur, _, _ := pr.decisionOf(n); cur == verdictOf(ls.a, set.Errno) {
						if _, ok := pins[n]; !ok {
							pins[n] = lr.label
						}
					}
				}
			}
		}
	}
	return pins
}

// layerEntryOf is how layer r decides dim/item: its verdict and part, "" when
// it does not name it.
func layerEntryOf(r layerRef, dim, item string) (verdict, kind string) {
	for _, part := range []struct {
		kind string
		set  ProfileSet
	}{{"override", r.l.Override}, {"addition", r.l.Add}} {
		its := part.set.items(dim)
		if slices.Contains(its.Allow, item) {
			return verdictAllow, part.kind
		}
		if slices.Contains(its.Deny, item) {
			return verdictDeny, part.kind
		}
	}
	return "", ""
}

// ignoredWhy is why layer r's loosening is not honoured, "" when it is.
func (st *profileState) ignoredWhy(r layerRef, lock bool) string {
	switch {
	case r.invalid != "":
		return r.invalid
	case r.l.Source == SourceProject && !r.trusted:
		return fmt.Sprintf("the project file is not trusted (its content hash %s is not in HostPolicy.TrustedProjects, and HostPolicy.TrustProject does not trust it)", r.l.Hash())
	case lock && r.l.Source != SourceHost:
		return st.def.Name + " locks it: only the host owner's layer loosens it"
	}
	return ""
}

// decideItem is dim/item's decision: the profile's, then the layers by
// the rules (a deny stands; an allow loosens only the profile's deny).
// Every layer entry on the item is recorded, applied or ignored.
func (st *profileState) decideItem(dim, item string) itemDecision {
	v, ent := st.def.itemOf(dim, item)
	d := itemDecision{Verdict: v, Layer: "default of preset " + st.def.Name, Source: sourcePreset, Kind: "default", Reason: st.def.Dims[dim].DefaultReason}
	if ent != nil {
		d.Layer, d.Kind, d.Reason, d.Lock = "preset "+st.def.Name, "preset", ent.Reason, ent.Lock
	}
	preset := d
	var denyBy, allowBy *layerRef
	var denyKind, allowKind string
	type pending struct {
		r    layerRef
		kind string
	}
	var allows []pending
	for i := range st.layers {
		r := st.layers[i]
		ev, kind := layerEntryOf(r, dim, item)
		switch ev {
		case verdictDeny:
			if r.invalid != "" {
				st.ignored(dim, item, r, kind, verdictDeny, preset, r.invalid)
				continue
			}
			if denyBy == nil {
				denyBy, denyKind = &st.layers[i], kind
			}
			st.applied(dim, item, r, kind, verdictDeny, preset)
		case verdictAllow:
			allows = append(allows, pending{r, kind})
		}
	}
	for _, a := range allows {
		if denyBy != nil {
			st.ignored(dim, item, a.r, a.kind, verdictAllow, preset, denyBy.label+" denies it, and a deny stands")
			continue
		}
		if why := st.ignoredWhy(a.r, preset.Lock); why != "" {
			st.ignored(dim, item, a.r, a.kind, verdictAllow, preset, why)
			continue
		}
		if allowBy == nil {
			r := a.r
			allowBy, allowKind = &r, a.kind
		}
		st.applied(dim, item, a.r, a.kind, verdictAllow, preset)
	}
	switch {
	case denyBy != nil:
		return itemDecision{Verdict: verdictDeny, Layer: denyBy.label, Source: denyBy.l.Source, Kind: denyKind, Reason: denyBy.l.Reason, Lock: preset.Lock}
	case allowBy != nil:
		return itemDecision{Verdict: verdictAllow, Layer: allowBy.label, Source: allowBy.l.Source, Kind: allowKind, Reason: allowBy.l.Reason, Lock: preset.Lock}
	}
	return d
}

func (st *profileState) applied(dim, item string, r layerRef, kind, verdict string, was itemDecision) {
	st.records = append(st.records, ProfileRecord{Dimension: dim, Item: item, Verdict: verdict, Layer: r.label, Source: string(r.l.Source),
		LayerName: r.l.Name, Kind: kind, Reason: r.l.Reason, Was: was.Verdict, WasBy: was.Layer})
}

func (st *profileState) ignored(dim, item string, r layerRef, kind, verdict string, was itemDecision, why string) {
	st.records = append(st.records, ProfileRecord{Dimension: dim, Item: item, Verdict: "ignored", Layer: r.label, Source: string(r.l.Source),
		LayerName: r.l.Name, Kind: kind, Reason: r.l.Reason, Was: was.Verdict, WasBy: was.Layer, Ignored: why, Wanted: verdict})
}

// ---- syscalls: the profile's preset with the layers' SyscallSets ------

// composeSyscalls builds the box's filter: the base preset (the profile's,
// or base when the Spec asks for another), then each layer's SyscallSet by
// rank, then extra (the Spec's own Syscalls layers, as the spec source),
// each entry reclassified against what the layers before it left (the
// authors classified against the profile), under the same rules as every
// item: a deny stands, an allow loosens only the preset's denial, and an
// untrusted project's or an invalid grant's loosening is ignored.
func (st *profileState) composeSyscalls(extra []SyscallLayer, base string) error {
	if base == "" {
		base = st.def.Name
	}
	pr, err := presetResolved(base)
	if err != nil {
		return err
	}
	r := pr.clone()
	pol := SyscallPolicy{Preset: base}
	st.sysBy = map[string]string{}
	type src struct {
		ref    layerRef
		set    SyscallSet
		reason string
	}
	var srcs []src
	for _, lr := range st.layers {
		for _, set := range []SyscallSet{lr.l.Override.Syscalls, lr.l.Add.Syscalls} {
			if !set.empty() {
				srcs = append(srcs, src{lr, set, cmpOr(strings.TrimSpace(lr.l.Reason), lr.label)})
			}
		}
	}
	for i, l := range extra {
		lr := layerRef{label: fmt.Sprintf("spec.syscalls[%d]", i), l: ProfileLayer{Source: SourceSpec, Layer: Layer[ProfileSet]{Reason: l.Reason}}}
		for _, set := range []SyscallSet{l.Override, l.Add} {
			if !set.empty() {
				srcs = append(srcs, src{lr, set, cmpOr(strings.TrimSpace(l.Reason), lr.label)})
			}
		}
	}
	// Exec sources come last by rank; spec's extra layers are inserted
	// before them.
	sort.SliceStable(srcs, func(i, j int) bool { return sourceRank[srcs[i].ref.l.Source] < sourceRank[srcs[j].ref.l.Source] })
	pins := st.sysPins()
	presetOf := func(name string) string {
		if by := pins[name]; by != "" {
			return by
		}
		b := r.names[name]
		if b != nil && b.explicit && strings.HasPrefix(b.o.Layer, "layer ") {
			return st.sysBy[b.o.Layer]
		}
		return ""
	}
	for _, s := range srcs {
		var out SyscallLayer
		out.Reason = s.ref.label + ": " + s.reason
		place := func(name string, explicit bool) *SyscallSet {
			if explicit {
				return &out.Override
			}
			return &out.Add
		}
		lists := []struct {
			names []string
			a     SyscallAction
		}{{s.set.Allow, SysAllow}, {s.set.Deny, SysDeny}, {s.set.ENOSYS, SysENOSYS}}
		for _, ls := range lists {
			for _, name := range ls.names {
				now := verdictOf(ls.a, s.set.Errno)
				cur, by, explicit := r.decisionOf(name)
				if now == cur {
					if pins[name] == s.ref.label {
						st.records = append(st.records, ProfileRecord{Dimension: DimSyscalls, Item: name, Verdict: verdictDeny, Layer: s.ref.label,
							Source: string(s.ref.l.Source), LayerName: s.ref.l.Name, Kind: "pin", Reason: s.reason, Was: cur.String(), WasBy: st.sysLayer(by)})
					}
					continue
				}
				if cur.denies() && !now.denies() {
					if layerBy := presetOf(name); layerBy != "" {
						st.sysIgnored(name, s.ref, cur, by, layerBy+" denies it, and a deny stands")
						continue
					}
					if why := st.ignoredWhy(s.ref, false); why != "" {
						st.sysIgnored(name, s.ref, cur, by, why)
						continue
					}
					if st.specLoosenRefused(name, s.ref, cur, by) {
						continue
					}
				} else if s.ref.invalid != "" {
					st.sysIgnored(name, s.ref, cur, by, s.ref.invalid)
					continue
				}
				dst := place(name, explicit)
				switch ls.a {
				case SysAllow:
					dst.Allow = append(dst.Allow, name)
				case SysENOSYS:
					dst.ENOSYS = append(dst.ENOSYS, name)
				default:
					if dst.Errno != 0 && dst.Errno != denyErrno(s.set.Errno) {
						// One errno per part: a second goes to its own layer.
						return profileErr(s.ref.label, "syscalls: two deny errnos in one part")
					}
					dst.Deny = append(dst.Deny, name)
					dst.Errno = denyErrno(s.set.Errno)
				}
			}
		}
		for _, ru := range s.set.Rules {
			b := r.names[ru.Name]
			base := r.def
			if b != nil {
				base = b.base
			}
			idx := -1
			if b != nil {
				idx = slices.IndexFunc(b.rules, func(x sysRuleR) bool { return x.Arg == ru.Arg && x.MaskSet == ru.MaskSet })
			}
			existing := idx >= 0
			// What the rule loosens is judged against what decided those
			// calls before it: the rule it overrides when there is one (a
			// deny rule on an allowed call, secure's CLONE_NEWUSER), else
			// the call's base. Judged against the base alone, an override
			// of secure's deny rule to allow was no loosening, and an
			// untrusted project's applied.
			was := base
			wasBy := ""
			if existing {
				was, wasBy = verdictOf(b.rules[idx].Action, b.rules[idx].Errno), b.rules[idx].o.Layer
			}
			now := verdictOf(ru.Action, ru.Errno)
			if was.denies() && !now.denies() {
				layerBy := presetOf(ru.Name)
				if existing {
					layerBy = ""
					if strings.HasPrefix(wasBy, "layer ") {
						layerBy = st.sysBy[wasBy]
					}
				}
				if layerBy != "" {
					st.sysIgnored(ru.Name, s.ref, was, wasBy, layerBy+" denies it, and a deny stands")
					continue
				}
				if why := st.ignoredWhy(s.ref, false); why != "" {
					st.sysIgnored(ru.Name, s.ref, was, wasBy, why)
					continue
				}
				if st.specLoosenRefused(ru.Name, s.ref, was, wasBy) {
					continue
				}
			} else if s.ref.invalid != "" {
				st.sysIgnored(ru.Name, s.ref, was, wasBy, s.ref.invalid)
				continue
			}
			if existing {
				out.Override.Rules = append(out.Override.Rules, ru)
			} else if now != base {
				out.Add.Rules = append(out.Add.Rules, ru)
			}
		}
		if out.Override.empty() && out.Add.empty() {
			continue
		}
		idx := len(pol.Layers)
		es, err := r.applyLayer(idx, out)
		if err != nil {
			return profileErr(s.ref.label, "syscalls: %v", err)
		}
		st.sysBy[fmt.Sprintf("layer %d", idx)] = s.ref.label
		for _, e := range es {
			was := e.Was
			_ = was
			st.records = append(st.records, ProfileRecord{Dimension: DimSyscalls, Item: e.Name, Verdict: e.Now, Layer: s.ref.label,
				Source: string(s.ref.l.Source), LayerName: s.ref.l.Name, Kind: e.Kind, Reason: s.reason, Was: was, WasBy: st.sysLayer(e.WasBy)})
		}
		pol.Layers = append(pol.Layers, out)
	}
	if err := r.checkMerged(); err != nil {
		return err
	}
	st.sys, st.sysR = pol, r
	return nil
}

// specLoosenRefused records a refusal and reports true when r is the
// Spec's own Syscalls layer loosening name past what decided it, with no
// Spec.Profile.Reason: "a reason is needed to loosen" holds for the
// Spec's layers as for its Preset and Mode.
func (st *profileState) specLoosenRefused(name string, r layerRef, cur sysVerdict, by string) bool {
	if r.l.Source != SourceSpec || strings.TrimSpace(st.specReason) != "" {
		return false
	}
	st.sysRefused = append(st.sysRefused, ProfileRecord{Dimension: DimSyscalls, Item: name, Verdict: "refused", Layer: st.sysLayer(by),
		Source: string(sourcePreset), Kind: "preset", Was: cur.String(), Field: "Spec.Syscalls.Layers",
		Reason: "a Spec.Syscalls layer (" + r.label + ") loosens the profile's filter, and a loosening needs Spec.Profile.Reason",
		Fix:    "say why in Spec.Profile.Reason"})
	return true
}

func (st *profileState) sysIgnored(name string, r layerRef, cur sysVerdict, by, why string) {
	st.records = append(st.records, ProfileRecord{Dimension: DimSyscalls, Item: name, Verdict: "ignored", Layer: r.label, Source: string(r.l.Source),
		LayerName: r.l.Name, Reason: r.l.Reason, Was: cur.String(), WasBy: st.sysLayer(by), Ignored: why, Wanted: verdictAllow})
}

// sysLayer names a syscall origin as the profile's layers do.
func (st *profileState) sysLayer(by string) string {
	if l, ok := st.sysBy[by]; ok {
		return l
	}
	return by
}

// sysDecision is the syscall's decision in the composed filter.
func (st *profileState) sysDecision(name string) itemDecision {
	v, by, _ := st.sysR.decisionOf(name)
	d := itemDecision{Verdict: verdictAllow, Layer: st.sysLayer(by), Source: sourcePreset, Kind: "preset"}
	if v.denies() {
		d.Verdict = verdictDeny
	}
	if b := st.sysR.names[name]; b != nil && b.explicit {
		d.Kind, d.Reason = b.o.Kind, b.o.Reason
		if strings.HasPrefix(b.o.Layer, "layer ") {
			for _, lr := range st.layers {
				if lr.label == d.Layer {
					d.Source = lr.l.Source
				}
			}
			if strings.HasPrefix(d.Layer, "spec") {
				d.Source = SourceSpec
			}
		}
	} else {
		d.Kind, d.Reason = "default", st.sysR.defO.Reason
	}
	return d
}

// verdictOf is dim/item's verdict in st, allow for an item st's revision
// does not have: a revision older than an item never denied it. What a
// judge across revisions (a move from balanced@v0.50 to @v0.51) reads.
func (st *profileState) verdictOf(dim, item string) string {
	if !st.def.known(dim, item) {
		return verdictAllow
	}
	return st.items[dim][item].Verdict
}

// effectiveHash is the resolution's whole decision as one string: the
// stamp, every item's verdict, the composed filter's hash.
func (st *profileState) effectiveHash() string {
	type kv struct{ D, I, V string }
	var all []kv
	for _, dim := range ProfileDimensions {
		for _, it := range st.def.items(dim) {
			all = append(all, kv{dim, it, st.items[dim][it].Verdict})
		}
	}
	return shortHash(struct {
		Stamp ProfileStamp
		Items []kv
		Sys   string
	}{st.stamp, all, st.sys.Hash()})
}
