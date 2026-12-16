package isolation

// What a profile decided for a box, said as data (design §20; corrallm's
// ask 3, dun's review): one ProfileRecord per decision or refusal, each
// naming the dimension and item, the deciding layer with its reason and
// source, the verdict, the smallest patch to the PROJECT file that would
// allow it and whether that patch loosens, and one stable sentence
// ("balanced denies bpf (preset); loosening needs the owner"). A validator
// fails a config on the records (PatchLoosens, Source); a person reads the
// sentences (Text).
//
// Explain is deterministic (records sorted by dimension, item, layer rank;
// the same inputs give the same bytes), bounded (at most maxProfileRecords
// records, each string at most maxProfileField bytes, Truncated counts
// what was cut) and says nothing of the host beyond what the box asked
// for: a named mount is named, never its host path; the host's layers
// appear as "host[0]" with their reasons, which are the owner's words for
// this purpose. A never-negotiable item says "never allowed" with no
// patch.
//
// The same pass applies a profile to a Spec (applyProfile): the items the
// Spec's explicit fields ask for (profileUses), the spec layer's
// loosening when Spec.Profile.Reason says why, the refusals, and the Spec
// the box starts with (the profile's network default, its composed
// filter, the guarantees it requires, the provenances it accepts).

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
)

// Bounds of an explanation.
const (
	maxProfileRecords = 256
	maxProfileField   = 200
)

// ProfileRecord is one decision or refusal.
type ProfileRecord struct {
	Dimension string `json:"dimension"`
	Item      string `json:"item"`
	// Verdict: allow, deny (a syscall's with its errno), required (a
	// guarantee the denial requires), refused (a Spec field asked for a
	// denied item), ignored (a layer's entry the rules did not honour),
	// never (a non-negotiable).
	Verdict   string `json:"verdict"`
	Layer     string `json:"layer"`
	Source    string `json:"source"`
	LayerName string `json:"layer_name,omitempty"`
	// Kind is how the layer decided: preset, default, override, addition.
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Was and WasBy are the profile's decision a layer changed, or the
	// one an ignored entry left standing.
	Was   string `json:"was,omitempty"`
	WasBy string `json:"was_by,omitempty"`
	// Ignored is why an entry was not honoured; Wanted what it asked.
	Ignored string `json:"ignored,omitempty"`
	Wanted  string `json:"wanted,omitempty"`
	// Field is the Spec field that asked for the item ("Spec.Network",
	// "Spec.Limits.MemoryMax", "Spec.Named[gocache]").
	Field string `json:"field,omitempty"`
	// Requires is the guarantee a denied property item requires.
	Requires Guarantee `json:"requires,omitempty"`
	// Patch is the smallest change to the project file that would allow
	// the item; PatchLoosens says whether it loosens the profile. nil
	// when no project change can (a host's or user's denial, a lock, a
	// never-negotiable).
	Patch        *ProfilePatch `json:"patch,omitempty"`
	PatchLoosens bool          `json:"patch_loosens,omitempty"`
	// Fix is a change that is not a loosening, when there is one ("set
	// Spec.Limits.MemoryMax").
	Fix string `json:"fix,omitempty"`
	// Loosen is who may loosen the item: "the owner", "the host owner",
	// "the user's own layer", "never". Op is the owner op that loosens it
	// on a live box, "" for a dimension fixed at Acquire.
	Loosen   string `json:"loosen,omitempty"`
	Op       string `json:"op,omitempty"`
	Sentence string `json:"sentence"`
}

// ProfilePatch is a change to a project file: add this layer, or remove
// these entries from the project's layer.
type ProfilePatch struct {
	Op    string       `json:"op"` // "add" or "remove"
	Layer ProfileLayer `json:"layer"`
}

// ProfileSetting is one dimension's effective setting and its basis (the
// layers that decided it).
type ProfileSetting struct {
	Dimension string `json:"dimension"`
	Setting   string `json:"setting"`
	Basis     string `json:"basis"`
}

// ProfileResolved is a box's profile as resolved: name, revision and
// content hash; Effective, the hash of every decision with its layers;
// each dimension's setting; the records (bounded).
type ProfileResolved struct {
	ProfileStamp
	Effective string           `json:"effective"`
	Settings  []ProfileSetting `json:"settings"`
	Records   []ProfileRecord  `json:"records,omitempty"`
	Truncated int              `json:"truncated,omitempty"`
}

// ProfileExplanation is Explain's answer: the profile, the settings, the
// records.
type ProfileExplanation struct {
	Profile   ProfileStamp     `json:"profile"`
	Effective string           `json:"effective"`
	Summary   string           `json:"summary"`
	Settings  []ProfileSetting `json:"settings"`
	Records   []ProfileRecord  `json:"records"`
	Truncated int              `json:"truncated,omitempty"`
	// Notes are what the records cannot say: that a layer's source is the
	// host's word (a project file is project only when the host loaded it
	// with ProjectLayer).
	Notes []string `json:"notes,omitempty"`
}

// JSON is e as canonical JSON (what a validator reads).
func (e ProfileExplanation) JSON() []byte {
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return b
}

// Text is e as lines: the profile, each setting, each record's sentence.
func (e ProfileExplanation) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "profile %s (effective %s): %s\n", e.Profile, e.Effective, e.Summary)
	for _, s := range e.Settings {
		fmt.Fprintf(&b, "  %s: %s [%s]\n", s.Dimension, s.Setting, s.Basis)
	}
	for _, r := range e.Records {
		fmt.Fprintf(&b, "- %s\n", r.Sentence)
	}
	if e.Truncated > 0 {
		fmt.Fprintf(&b, "- (%d more records cut)\n", e.Truncated)
	}
	for _, n := range e.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	return b.String()
}

// ProfileAsk is one item a caller asks Explain about (a sys.denied
// event's call, an item a validator checks).
type ProfileAsk struct {
	Dimension string `json:"dimension"`
	Item      string `json:"item"`
}

// ProfileRefusedError is an Acquire (or Resolve, Exec) the profile
// refuses: every refusal, as records. It wraps ErrDenied.
type ProfileRefusedError struct {
	Profile ProfileStamp
	Records []ProfileRecord
}

func (e *ProfileRefusedError) Error() string {
	var parts []string
	for _, r := range e.Records {
		parts = append(parts, r.Sentence)
	}
	return fmt.Sprintf("isolation: profile %s@%s refuses it: %s", e.Profile.Name, e.Profile.Revision, strings.Join(parts, "; and "))
}

func (e *ProfileRefusedError) Unwrap() error { return ErrDenied }

// liveOps is the owner op that loosens a dimension on a live box. The
// other dimensions are fixed at Acquire (a running box's kind, network,
// mounts, caches, accepted provenance and GPUs cannot change), so a
// loosening of one is a new box.
var liveOps = map[string]string{DimSyscalls: OpSyscallsLoosen, DimLimits: OpRaiseLimits, DimSecrets: OpSecretsLoosen}

// requiresOf is the guarantee a denied property item requires.
var requiresOf = map[string]map[string]Guarantee{
	DimNetwork:    {itemNetUnbrokered: GNetBroker},
	DimFilesystem: {itemFSHostData: GFSHideHostData, itemFSGitWritable: GFSGitRO},
	DimLimits:     {itemLimUnmeasured: GLimitsCgroup},
}

// fieldNoBroker is the Field of a broker-only box's refusal for naming no
// route.
const fieldNoBroker = "Spec.Broker"

// profileUse is one item a Spec's explicit field asks for.
type profileUse struct {
	dim, item, field string
}

// profileUses is every item spec asks for, in a fixed order. o.Mounts
// says whether a named mount is writable; cache paths are this host's
// (narrow's: XDG cache, GOCACHE, GOMODCACHE, …), and a record names the
// Spec field, never the host path behind a name. defNet is the network a
// Spec that leaves it "" gets (the profile's, or none when the box is
// broker-only). An item def's revision does not have is never asked: it
// was not a word then (v0.50 has no unbrokered).
func profileUses(spec Spec, def profileDef, o ProfileOptions, defNet Network) []profileUse {
	var us []profileUse
	add := func(dim, item, field string) {
		if def.known(dim, item) {
			us = append(us, profileUse{dim, item, field})
		}
	}
	if spec.Kind != "" {
		add(DimKinds, string(spec.Kind), "Spec.Kind")
	}
	if spec.Policy != nil {
		for _, k := range spec.Policy.Providers {
			add(DimKinds, string(k), "Spec.Policy.Providers")
		}
		for _, pv := range spec.Policy.Accept {
			if pv == Declared || pv == Attested {
				add(DimAccept, string(pv), "Spec.Policy.Accept")
			}
		}
	}
	net := spec.Network
	if net == "" {
		net = defNet
	}
	switch net {
	case NetFull:
		add(DimNetwork, itemNetFull, "Spec.Network")
		add(DimNetwork, itemNetUnbrokered, "Spec.Network")
	case NetEgress:
		add(DimNetwork, itemNetEgress, "Spec.Network")
		add(DimNetwork, itemNetUnbrokered, "Spec.Network")
	}
	if len(spec.HostPorts) > 0 {
		add(DimNetwork, itemNetHostPorts, "Spec.HostPorts")
		add(DimNetwork, itemNetUnbrokered, "Spec.HostPorts")
	}
	for i, r := range spec.Rules {
		if r.Action == "allow" && isDomainTo(r.To) {
			add(DimNetwork, itemNetDomainRules, fmt.Sprintf("Spec.Rules[%d]", i))
			break
		}
	}
	// Every other way in or out than the broker's routes: a rule of any
	// kind and action (an address, a name, a box, an endpoint; allow or
	// deny, egress or ingress: a deny domain rule moved a docker box off
	// --network none onto the bridge, security review 5, M1), a use of an
	// endpoint, an exposed one. The first of each.
	if len(spec.Rules) > 0 {
		add(DimNetwork, itemNetUnbrokered, "Spec.Rules[0]")
	}
	if len(spec.Uses) > 0 {
		add(DimNetwork, itemNetUnbrokered, "Spec.Uses[0]")
	}
	if len(spec.Expose) > 0 {
		add(DimNetwork, itemNetUnbrokered, "Spec.Expose[0]")
	}
	home, _ := os.UserHomeDir()
	caches := cachePaths(home)
	tree := ""
	if spec.Tree != "" {
		tree = real(spec.Tree)
		add(DimFilesystem, itemFSTreeWritable, "Spec.Tree")
	}
	for i, m := range spec.Mounts {
		if !m.RW {
			continue
		}
		// Judged on the HOST side: what the box can write is the mount's
		// Src, wherever its Dst puts it in the box. (The tree under the
		// mount, the old test, let a writable mount of the tree's parent,
		// $HOME, pass.)
		src := real(m.Src)
		if tree == "" || !under(src, tree) {
			add(DimFilesystem, itemFSRWOutsideTree, fmt.Sprintf("Spec.Mounts[%d]", i))
		}
		for _, c := range caches {
			if under(src, c) || under(c, src) {
				add(DimCaches, itemCacheSharedRW, fmt.Sprintf("Spec.Mounts[%d]", i))
				break
			}
		}
	}
	for i := range spec.Overlays {
		add(DimCaches, itemCacheSharedRO, fmt.Sprintf("Spec.Overlays[%d]", i))
	}
	for _, n := range spec.Named {
		m, ok := o.Mounts[n]
		field := "Spec.Named[" + n + "]"
		switch {
		case ok && m.SharedRW:
			// The host's directory itself, read-write: the item a raw RW
			// Mount of a host cache asks for.
			add(DimCaches, itemCacheSharedRW, field)
			add(DimFilesystem, itemFSRWOutsideTree, field)
		case ok && m.RW && !m.Overlay:
			add(DimCaches, itemCacheOwnerRW, field)
			add(DimFilesystem, itemFSRWOutsideTree, field)
		default:
			add(DimCaches, itemCacheSharedRO, field)
		}
	}
	l := spec.Limits
	if spec.Cgroup == "" {
		if l.MemoryMax == 0 {
			add(DimLimits, itemLimMemoryMax, "Spec.Limits.MemoryMax")
		}
		if l.Pids == 0 {
			add(DimLimits, itemLimPids, "Spec.Limits.Pids")
		}
		if l.CPUWeight == 0 {
			add(DimLimits, itemLimCPUWeight, "Spec.Limits.CPUWeight")
		}
		if l.MemoryHigh == 0 {
			add(DimLimits, itemLimMemoryHigh, "Spec.Limits.MemoryHigh")
		}
	} else {
		// The cgroup's limits are its owner's (Spec.Cgroup): none can be
		// set or known here, so every cap the profile requires is unmet.
		for _, it := range []string{itemLimMemoryMax, itemLimPids, itemLimCPUWeight, itemLimMemoryHigh} {
			add(DimLimits, it, "Spec.Cgroup")
		}
	}
	if spec.ScratchMax < 0 || (spec.ScratchMax == 0 && o.ScratchMax <= 0) {
		add(DimLimits, itemLimScratch, "Spec.ScratchMax")
	}
	if t := def.Tight; (t.MemoryMax > 0 && l.MemoryMax > t.MemoryMax) || (t.Pids > 0 && l.Pids > t.Pids) {
		add(DimLimits, itemLimOverTight, "Spec.Limits")
	}
	if len(spec.GPUs) > 0 {
		add(DimGPUs, itemGPU, "Spec.GPUs")
	}
	if spec.GPUProfiling {
		add(DimGPUs, itemGPUProfiling, "Spec.GPUProfiling")
	}
	for _, r := range spec.SecretRefs {
		if r.Env != "" {
			add(DimSecrets, itemSecretEnv, "Spec.SecretRefs["+r.Env+"]")
		}
		if r.File != "" {
			add(DimSecrets, itemSecretFile, "Spec.SecretRefs["+r.File+"]")
		}
	}
	return us
}

// decideUses is each use allowed (by the profile, or by the spec layer
// when reason says why and the item is not locked: recorded, and the item
// is the spec's from then on) or refused (the records returned).
func (st *profileState) decideUses(uses []profileUse, reason string) []ProfileRecord {
	var refused []ProfileRecord
	for _, u := range uses {
		d := st.items[u.dim][u.item]
		if d.Verdict == verdictAllow {
			continue
		}
		if d.Source == sourcePreset && !d.Lock && strings.TrimSpace(reason) != "" {
			_, ent := st.def.itemOf(u.dim, u.item)
			kind := "addition"
			if ent != nil {
				kind = "override"
			}
			st.records = append(st.records, ProfileRecord{Dimension: u.dim, Item: u.item, Verdict: verdictAllow, Layer: "spec", Source: string(SourceSpec),
				Kind: kind, Reason: reason, Was: d.Verdict, WasBy: d.Layer, Field: u.field})
			st.items[u.dim][u.item] = itemDecision{Verdict: verdictAllow, Layer: "spec", Source: SourceSpec, Kind: kind, Reason: reason, Lock: d.Lock}
			continue
		}
		refused = append(refused, ProfileRecord{Dimension: u.dim, Item: u.item, Verdict: "refused", Layer: d.Layer, Source: string(d.Source),
			Kind: d.Kind, Reason: d.Reason, Field: u.field})
	}
	return refused
}

// resolvedSecretUses are the secrets a fleet manager resolved for an
// Acquire (WithResolvedSecrets) as the profile's uses: the member's
// profile judges them as it judges the Spec's own SecretRefs, which the
// manager took out of the Spec it sent.
func resolvedSecretUses(env []string, files map[string]string) []profileUse {
	var us []profileUse
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		us = append(us, profileUse{DimSecrets, itemSecretEnv, "manager-resolved secret " + k})
	}
	paths := slices.Sorted(maps.Keys(files))
	for _, p := range paths {
		us = append(us, profileUse{DimSecrets, itemSecretFile, "manager-resolved secret file " + p})
	}
	return us
}

// profileApplied is a profile applied to a Spec.
type profileApplied struct {
	st       *profileState
	spec     Spec // as the box starts
	refused  []ProfileRecord
	requires []Guarantee
	reqDim   map[Guarantee]string
	kinds    []Kind // the kinds the profile allows
	resolved *ProfileResolved
}

// askedSyscalls is the Spec's own filter as the caller asked it: once a
// profile composed Spec.Syscalls (Spec.Profile.Composed), the asked one is
// kept in Spec.Profile.AskedSyscalls, so a re-resolution (a live update, a
// handover's successor) starts from the ask, not from its own output.
func askedSyscalls(spec Spec) *SyscallPolicy {
	if spec.Profile != nil && spec.Profile.Composed {
		return spec.Profile.AskedSyscalls
	}
	return spec.Syscalls
}

// applyProfile resolves spec's profile and applies it (pure: spec is not
// changed; the result's spec is a copy).
func applyProfile(spec Spec, o ProfileOptions) (*profileApplied, error) {
	if spec.Profile == nil {
		return nil, nil
	}
	ps := *spec.Profile
	def, _, err := profileDefOf(ps.Name)
	if err != nil {
		return nil, err
	}
	asked := askedSyscalls(spec)
	// The filter's own asks: a weaker preset, or observe, loosen it.
	base, mode := def.Name, SysEnforce
	var sysExtra []SyscallLayer
	var sysUses []profileUse
	if asked != nil {
		if asked.Preset != "" && asked.Preset != def.Name {
			pi := profileIndex(asked.Preset)
			if pi < 0 {
				return nil, fmt.Errorf("isolation: Spec.Syscalls: %q is not a syscall preset (%v)", asked.Preset, SyscallPresets)
			}
			if pi < profileIndex(def.Name) {
				sysUses = append(sysUses, profileUse{DimSyscalls, itemSysPresetPrefix + asked.Preset, "Spec.Syscalls.Preset"})
			}
			base = asked.Preset
		}
		if asked.mode() == SysObserve {
			sysUses = append(sysUses, profileUse{DimSyscalls, itemSysObserve, "Spec.Syscalls.Mode"})
		}
		mode = asked.mode()
		sysExtra = asked.Layers
	}
	st, err := resolveProfile(&ps, o, nil)
	if err != nil {
		return nil, err
	}
	pa := &profileApplied{st: st, reqDim: map[Guarantee]string{}}
	// The filter's own uses first: a refused weaker preset keeps the
	// profile's.
	for _, u := range sysUses {
		denied := u.item == itemSysObserve && profileIndex(def.Name) >= profileIndex(ProfileBalanced) || strings.HasPrefix(u.item, itemSysPresetPrefix)
		if !denied {
			continue
		}
		r := ProfileRecord{Dimension: u.dim, Item: u.item, Field: u.field, Layer: "preset " + def.Name, Source: string(sourcePreset), Kind: "preset",
			Reason: "the filter " + def.Name + " is the profile's: a weaker preset, or observe (it denies nothing), loosens it"}
		if strings.TrimSpace(ps.Reason) != "" {
			r.Verdict, r.Layer, r.Source, r.Reason, r.Was, r.WasBy = verdictAllow, "spec", string(SourceSpec), ps.Reason, verdictDeny, "preset "+def.Name
			st.records = append(st.records, r)
			continue
		}
		r.Verdict = "refused"
		r.Fix = "say why in Spec.Profile.Reason"
		pa.refused = append(pa.refused, r)
		if strings.HasPrefix(u.item, itemSysPresetPrefix) {
			base = def.Name
		} else {
			mode = SysEnforce
		}
	}
	st.specReason = ps.Reason
	if err := st.composeSyscalls(sysExtra, base); err != nil {
		return nil, err
	}
	pa.refused = append(pa.refused, st.sysRefused...)
	// Every other use: allowed, allowed by the spec layer, or refused.
	// A broker-only box (network unbrokered denied) gets none for its
	// default network: its broker routes are all it reaches.
	brokerOnly := st.items[DimNetwork][itemNetUnbrokered].Verdict == verdictDeny
	defNet := def.Network
	if brokerOnly {
		defNet = NetNone
	}
	pa.refused = append(pa.refused, st.decideUses(profileUses(spec, def, o, defNet), ps.Reason)...)
	if brokerOnly && len(spec.Broker) == 0 {
		// Not a use: the absence of the one network the box may have. A
		// box with no route and no other network is not what anyone asks
		// for by "broker only", and net.broker would be claimed of nothing.
		d := st.items[DimNetwork][itemNetUnbrokered]
		pa.refused = append(pa.refused, ProfileRecord{Dimension: DimNetwork, Item: itemNetUnbrokered, Verdict: "refused", Layer: d.Layer,
			Source: string(d.Source), Kind: d.Kind, Reason: d.Reason, Field: fieldNoBroker,
			Fix: "name the box's routes in Spec.Broker (the host's LocalHostConfig.Broker): under network unbrokered denied they are its only network"})
	}
	// The property items: a denial is a guarantee the box must have.
	for _, dim := range []string{DimNetwork, DimFilesystem, DimLimits} {
		for item, g := range requiresOf[dim] {
			if d := st.items[dim][item]; d.Verdict == verdictDeny && !slices.Contains(pa.requires, g) {
				pa.requires = append(pa.requires, g)
				pa.reqDim[g] = dim
			}
		}
	}
	if base != ProfileOpen && mode == SysEnforce {
		pa.requires = append(pa.requires, GProcSyscalls)
		pa.reqDim[GProcSyscalls] = DimSyscalls
	}
	sort.Slice(pa.requires, func(i, j int) bool { return pa.requires[i] < pa.requires[j] })
	for _, k := range def.items(DimKinds) {
		if st.items[DimKinds][k].Verdict == verdictAllow {
			pa.kinds = append(pa.kinds, Kind(k))
		}
	}
	// The Spec the box starts with.
	out := spec
	cp := ps
	if !cp.Composed {
		cp.AskedSyscalls, cp.Composed = asked, true
	}
	cp.Layers = slices.Clone(ps.Layers)
	out.Profile = &cp
	if out.Network == "" {
		out.Network = defNet
	}
	out.Syscalls = &SyscallPolicy{Preset: base, Layers: st.sys.Layers, Mode: mode}
	pol := Policy{}
	if spec.Policy != nil {
		pol = *spec.Policy
		pol.Require, pol.Prefer = slices.Clone(pol.Require), slices.Clone(pol.Prefer)
		pol.Providers, pol.Accept = slices.Clone(pol.Providers), slices.Clone(pol.Accept)
	}
	for _, g := range pa.requires {
		if !slices.Contains(pol.Require, g) {
			pol.Require = append(pol.Require, g)
		}
	}
	if pol.Accept == nil {
		// nil is probed only; a profile that lets declared or attested
		// count says so.
		var acc []Provenance
		for _, pv := range []Provenance{Declared, Attested} {
			if st.items[DimAccept][string(pv)].Verdict == verdictAllow {
				acc = append(acc, pv)
			}
		}
		if len(acc) > 0 {
			pol.Accept = append([]Provenance{Probed}, acc...)
		}
	}
	if def.VMFirst && spec.Kind == "" && len(pol.Providers) == 0 {
		for _, k := range []Kind{KindLima, KindBwrap, KindDocker} {
			if slices.Contains(pa.kinds, k) {
				pol.Providers = append(pol.Providers, k)
			}
		}
	}
	out.Policy = &pol
	pa.spec = out
	pa.resolved = st.resolved(def)
	return pa, nil
}

// resolved is st as a ProfileResolved: settings and bounded records.
func (st *profileState) resolved(def profileDef) *ProfileResolved {
	recs := st.finish(st.records)
	r := &ProfileResolved{ProfileStamp: st.stamp, Effective: st.effectiveHash(), Settings: st.settings()}
	r.Records, r.Truncated = boundRecords(recs)
	return r
}

// settings is each dimension's effective setting and basis.
func (st *profileState) settings() []ProfileSetting {
	var out []ProfileSetting
	for _, dim := range ProfileDimensions {
		if dim == DimSyscalls {
			basis := []string{"preset " + st.sys.Preset}
			for _, l := range st.sys.Layers {
				basis = append(basis, strings.SplitN(l.Reason, ":", 2)[0])
			}
			out = append(out, ProfileSetting{Dimension: dim, Setting: st.sys.Label(), Basis: strings.Join(slices.Compact(basis), ", ")})
			continue
		}
		var allowed, denied, basis []string
		for _, it := range st.def.items(dim) {
			d := st.items[dim][it]
			if d.Verdict == verdictAllow {
				allowed = append(allowed, it)
			} else {
				denied = append(denied, it)
			}
			b := d.Layer
			if d.Source == sourcePreset {
				b = "preset " + st.def.Name
			}
			if !slices.Contains(basis, b) {
				basis = append(basis, b)
			}
		}
		s := "allow " + cmpOr(strings.Join(allowed, ", "), "none")
		if len(denied) > 0 {
			s += "; deny " + strings.Join(denied, ", ")
		}
		sort.Strings(basis)
		out = append(out, ProfileSetting{Dimension: dim, Setting: s, Basis: strings.Join(basis, ", ")})
	}
	return out
}

// ExplainProfile explains spec's profile under o: every layer entry
// (applied or ignored), every item the Spec asks for that the profile
// denies (refused, or allowed by the spec layer), the guarantees it
// requires, and each asked item. An error is a malformed profile or
// layer; a refusal is a record.
func ExplainProfile(spec Spec, o ProfileOptions, asked ...ProfileAsk) (ProfileExplanation, error) {
	if spec.Profile == nil {
		return ProfileExplanation{}, fmt.Errorf("isolation: the spec names no profile (Spec.Profile)")
	}
	pa, err := applyProfile(spec, o)
	if err != nil {
		return ProfileExplanation{}, err
	}
	return pa.explain(asked), nil
}

func (pa *profileApplied) explain(asked []ProfileAsk) ProfileExplanation {
	st := pa.st
	recs := slices.Clone(st.records)
	recs = append(recs, pa.refused...)
	for _, g := range pa.requires {
		dim := pa.reqDim[g]
		item := ""
		for it, rg := range requiresOf[dim] {
			if rg == g {
				item = it
			}
		}
		if dim == DimSyscalls {
			recs = append(recs, ProfileRecord{Dimension: dim, Item: "enforce", Verdict: "required", Layer: "preset " + st.def.Name, Source: string(sourcePreset),
				Kind: "preset", Reason: "a profiled box runs its filter in enforce", Requires: g})
			continue
		}
		d := st.items[dim][item]
		recs = append(recs, ProfileRecord{Dimension: dim, Item: item, Verdict: "required", Layer: d.Layer, Source: string(d.Source), Kind: d.Kind, Reason: d.Reason, Requires: g})
	}
	for _, a := range asked {
		recs = append(recs, st.askRecord(a))
	}
	recs = st.finish(recs)
	e := ProfileExplanation{Profile: st.stamp, Effective: st.effectiveHash(), Summary: st.def.Summary, Settings: st.settings()}
	e.Records, e.Truncated = boundRecords(recs)
	if e.Records == nil {
		e.Records = []ProfileRecord{}
	}
	for _, r := range st.layers {
		if r.l.Source == SourceUser {
			name := ""
			if r.l.Name != "" {
				name = " (" + r.l.Name + ")"
			}
			e.Notes = append(e.Notes, fmt.Sprintf("%s%s is judged as the person's own (source user) because the host said so: "+
				"a file from the repository is a project layer only when loaded with isolation.ProjectLayer, which ignores the file's own \"source\"",
				r.label, name))
			break
		}
	}
	return e
}

// askRecord is the decision of one asked item.
func (st *profileState) askRecord(a ProfileAsk) ProfileRecord {
	r := ProfileRecord{Dimension: a.Dimension, Item: a.Item}
	if why, ok := neverItems[a.Dimension][a.Item]; ok {
		r.Verdict, r.Layer, r.Source, r.Reason = "never", "never-negotiable", "never", why
		return r
	}
	switch {
	case a.Dimension == DimSyscalls:
		if !knownSyscall(a.Item) {
			r.Verdict, r.Reason = "unknown", "not a system call on x86_64 or aarch64"
			return r
		}
		d := st.sysDecision(a.Item)
		v, _, _ := st.sysR.decisionOf(a.Item)
		r.Verdict, r.Layer, r.Source, r.Kind, r.Reason = v.String(), d.Layer, string(d.Source), d.Kind, d.Reason
		if d.Source == sourcePreset {
			r.Layer = "preset " + st.sys.Preset
		}
	case st.def.known(a.Dimension, a.Item):
		d := st.items[a.Dimension][a.Item]
		r.Verdict, r.Layer, r.Source, r.Kind, r.Reason = d.Verdict, d.Layer, string(d.Source), d.Kind, d.Reason
	default:
		r.Verdict, r.Reason = "unknown", fmt.Sprintf("not a %s item", a.Dimension)
	}
	return r
}

// finish fills each record's patch, who may loosen it, its op and its
// sentence, truncates its strings, and sorts the lot.
func (st *profileState) finish(in []ProfileRecord) []ProfileRecord {
	out := make([]ProfileRecord, 0, len(in))
	for _, r := range in {
		st.complete(&r)
		r = truncRecord(r)
		out = append(out, r)
	}
	dimIdx := func(d string) int { return slices.Index(ProfileDimensions, d) }
	rank := func(r ProfileRecord) int {
		if v, ok := sourceRank[LayerSource(r.Source)]; ok {
			return v
		}
		return 9
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if dimIdx(a.Dimension) != dimIdx(b.Dimension) {
			return dimIdx(a.Dimension) < dimIdx(b.Dimension)
		}
		if a.Item != b.Item {
			return a.Item < b.Item
		}
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if a.Layer != b.Layer {
			return a.Layer < b.Layer
		}
		return a.Verdict < b.Verdict
	})
	return slices.CompactFunc(out, func(a, b ProfileRecord) bool { return a.Sentence == b.Sentence && a.Field == b.Field })
}

func boundRecords(rs []ProfileRecord) ([]ProfileRecord, int) {
	if len(rs) > maxProfileRecords {
		return rs[:maxProfileRecords], len(rs) - maxProfileRecords
	}
	return rs, 0
}

func truncField(s string) string {
	if len(s) <= maxProfileField {
		return s
	}
	cut := maxProfileField - len("…")
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

func truncRecord(r ProfileRecord) ProfileRecord {
	for _, p := range []*string{&r.Item, &r.Layer, &r.LayerName, &r.Reason, &r.Was, &r.WasBy, &r.Ignored, &r.Field, &r.Fix, &r.Sentence} {
		*p = truncField(*p)
	}
	if r.Patch != nil {
		r.Patch.Layer.Reason = truncField(r.Patch.Layer.Reason)
	}
	return r
}

// subject is how a sentence names an item: a system call by its name,
// anything else with its dimension.
func subject(dim, item string) string {
	if dim == DimSyscalls {
		return item
	}
	return dim + " " + item
}

// shortLayer is a deciding layer as a sentence names it.
func shortLayer(layer, source string) string {
	if source == string(sourcePreset) || strings.HasPrefix(layer, "preset ") || strings.HasPrefix(layer, "default of preset ") {
		return "preset"
	}
	return layer
}

// complete fills r's patch, loosen, op and sentence.
func (st *profileState) complete(r *ProfileRecord) {
	p := st.def.Name
	s := subject(r.Dimension, r.Item)
	verb := "denies"
	if r.Dimension == DimLimits {
		verb = "requires"
		s = subject(r.Dimension, r.Item)
	}
	who := func(source, layer string, lock bool) string {
		switch {
		case lock || source == string(SourceHost):
			return "the host owner"
		case source == string(SourceUser):
			return "the user's own layer"
		}
		return "the owner"
	}
	switch r.Verdict {
	case "never":
		r.Loosen = "never"
		r.Sentence = fmt.Sprintf("%s: never allowed (%s)", s, r.Reason)
		if r.Field != "" {
			r.Sentence += " (in " + r.Field + ")"
		}
		return
	case "unknown":
		r.Sentence = fmt.Sprintf("%s: %s", s, r.Reason)
		return
	case "ignored":
		r.Sentence = fmt.Sprintf("%s's %s of %s is ignored: %s", r.Layer, cmpOr(r.Wanted, "entry"), s, r.Ignored)
		return
	case "required":
		r.Sentence = fmt.Sprintf("%s requires %s (%s: %s %s)", p, r.Requires, shortLayer(r.Layer, r.Source), r.Dimension, r.Item)
		return
	}
	lock := st.isLocked(r.Dimension, r.Item)
	denied := r.Verdict == "refused" || r.Verdict == verdictDeny || strings.HasPrefix(r.Verdict, "deny ") || strings.HasPrefix(r.Verdict, "enosys ")
	if !denied {
		// An allow: by the profile, or a layer's loosening past it.
		if r.Was != "" && r.Was != verdictAllow && r.Source != string(sourcePreset) {
			r.Sentence = fmt.Sprintf("%s %s %s (%s); %s allows it: %s", p, verb, s, shortLayer(r.WasBy, ""), r.Layer, r.Reason)
		} else {
			r.Sentence = fmt.Sprintf("%s allows %s (%s)", p, s, shortLayer(r.Layer, r.Source))
		}
		return
	}
	r.Loosen = who(r.Source, r.Layer, lock)
	r.Op = liveOps[r.Dimension]
	if r.Source != string(sourcePreset) && r.Was != "" && r.Verdict != "refused" {
		// A layer's own tightening.
		r.Sentence = fmt.Sprintf("%s %s %s: %s", r.Layer, verb, s, cmpOr(r.Reason, "a tightening"))
	} else {
		r.Sentence = fmt.Sprintf("%s %s %s (%s); loosening needs %s", p, verb, s, shortLayer(r.Layer, r.Source), r.Loosen)
	}
	switch {
	case r.Verdict == "refused" && r.Field == fieldNoBroker && r.Dimension == DimNetwork && r.Item == itemNetUnbrokered:
		r.Sentence = fmt.Sprintf("%s denies %s: the box's broker routes are its only network, and Spec.Broker names none", shortLayer(r.Layer, r.Source), s)
	case r.Verdict == "refused" && r.Field != "":
		r.Sentence += " (asked by " + r.Field + ")"
	}
	// The patch: the profile's own denial is loosened by a (trusted)
	// project layer; a project's denial by removing it; nothing a project
	// can write passes the host's, the user's or a lock.
	switch {
	case lock || r.Source == string(SourceHost) || r.Source == string(SourceUser):
	case r.Source == string(sourcePreset):
		if strings.HasPrefix(r.Item, itemSysPresetPrefix) || r.Item == itemSysObserve {
			break
		}
		l := ProfileLayer{Source: SourceProject, Layer: Layer[ProfileSet]{Reason: "why this project needs " + s}}
		set := &l.Add
		if r.Dimension == DimSyscalls {
			if b := st.sysR.names[r.Item]; b != nil && b.explicit {
				set = &l.Override
			}
			set.Syscalls.Allow = []string{r.Item}
		} else {
			if _, ent := st.def.itemOf(r.Dimension, r.Item); ent != nil {
				set = &l.Override
			}
			set.items(r.Dimension).Allow = []string{r.Item}
		}
		r.Patch, r.PatchLoosens = &ProfilePatch{Op: "add", Layer: l}, true
	case r.Source == string(SourceProject):
		l := ProfileLayer{Source: SourceProject, Name: r.LayerName}
		if r.Dimension == DimSyscalls {
			l.Add.Syscalls.Deny = []string{r.Item}
		} else {
			l.Add.items(r.Dimension).Deny = []string{r.Item}
		}
		r.Patch, r.PatchLoosens = &ProfilePatch{Op: "remove", Layer: l}, true
	}
	if r.Verdict == "refused" && r.Fix == "" {
		r.Fix = fixFor(r.Dimension, r.Item, r.Field)
		if r.Source == string(sourcePreset) && !lock {
			r.Fix = strings.TrimPrefix(r.Fix+"; or say why in Spec.Profile.Reason", "; or ")
		}
	}
}

// isLocked is whether the profile locks dim/item to the host owner.
func (st *profileState) isLocked(dim, item string) bool {
	_, ent := st.def.itemOf(dim, item)
	return ent != nil && ent.Lock
}

// fixFor is a change to the Spec that meets the profile without loosening
// it, when there is one.
func fixFor(dim, item, field string) string {
	switch dim {
	case DimLimits:
		switch item {
		case itemLimScratch:
			return "set Spec.ScratchMax (or the host's LocalHostConfig.ScratchMax)"
		case itemLimOverTight:
			return "lower Spec.Limits to the profile's tight bounds"
		}
		if field == "Spec.Cgroup" {
			return "use Spec.CgroupParent with Spec.Limits instead of Spec.Cgroup"
		}
		return "set " + field
	case DimSecrets:
		if item == itemSecretEnv {
			return "deliver it as a File secret"
		}
	case DimNetwork:
		if item == itemNetEgress || item == itemNetFull {
			return "Network none with allow rules"
		}
		if item == itemNetUnbrokered {
			if field == "Spec.Network" {
				return "Network none: the box's broker routes (Spec.Broker) are its only network"
			}
			return "drop " + field + ": the box's broker routes (Spec.Broker) are its only network"
		}
	}
	return ""
}
