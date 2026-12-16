package isolation

// The direction of a live profile update (profiledirection.go), and the
// gaps the audit of UpdateProfile's invariant found in the syscalls
// dimension: a deny RULE overridden to allow was judged against the
// call's base (allowed), so it was no loosening; syscallDelta saw a rule
// by (arg, mask) only, so a changed verdict never reached the box's
// filter; a grant's argument rules were not undone at expiry; and a
// person could not take back a grant's allow of a call the preset denies.

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

var secureSpec = Spec{Kind: KindBwrap, Limits: capped, ScratchMax: 1 << 30}

func profiled(t *testing.T, spec Spec, name string, o ProfileOptions, layers ...ProfileLayer) *profileApplied {
	t.Helper()
	spec.Profile = &ProfileSpec{Name: name, Layers: layers}
	pa, err := applyProfile(spec, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(pa.refused) > 0 {
		t.Fatalf("refused: %+v", pa.refused)
	}
	return pa
}

func ruleOn(r *sysResolved, name string, mask uint64) (sysVerdict, bool) {
	if b := r.names[name]; b != nil {
		for _, ru := range b.rules {
			if ru.MaskSet == mask {
				return verdictOf(ru.Action, ru.Errno), true
			}
		}
	}
	return sysVerdict{}, false
}

var allowNewUser = SyscallSet{Rules: []SyscallRule{{Name: "clone", Arg: 0, MaskSet: cloneNewUser, Action: SysAllow}}}

// The audit, as a table: every item of every dimension, by the mechanism
// that makes its deny the tighter verdict. An item added without a row
// fails here, so its sense is decided, not assumed.
func TestEveryProfileItemsAllowIsItsLooserVerdict(t *testing.T) {
	mechanism := map[string]map[string]string{
		DimKinds: {string(KindHost): "use", string(KindLandlock): "use", string(KindSeatbelt): "use", string(KindBwrap): "use",
			string(KindDocker): "use", string(KindLima): "use"},
		DimNetwork: {itemNetFull: "use", itemNetEgress: "use", itemNetHostPorts: "use", itemNetDomainRules: "use",
			itemNetUnbrokered: "opt-in"},
		DimFilesystem: {itemFSHostData: "requires", itemFSGitWritable: "requires", itemFSRWOutsideTree: "use", itemFSTreeWritable: "use"},
		DimCaches:     {itemCacheSharedRW: "use", itemCacheOwnerRW: "use", itemCacheSharedRO: "use"},
		DimLimits: {itemLimMemoryMax: "cap", itemLimPids: "cap", itemLimCPUWeight: "cap", itemLimMemoryHigh: "cap", itemLimScratch: "cap",
			itemLimOverTight: "bound", itemLimUnmeasured: "requires"},
		DimAccept:  {string(Declared): "use", string(Attested): "use"},
		DimGPUs:    {itemGPU: "use", itemGPUProfiling: "use"},
		DimSecrets: {itemSecretEnv: "use", itemSecretFile: "use"},
	}
	for _, dim := range ProfileDimensions {
		if dim == DimSyscalls {
			continue
		}
		for _, it := range profileRevisions[ProfileRevision][ProfileOpen].items(dim) {
			m := mechanism[dim][it]
			switch m {
			case "opt-in":
				// A use AND, denied, a required guarantee, denied by no
				// profile: a layer's deny opts in (the broker-only network).
				if _, ok := requiresOf[dim][it]; !ok {
					t.Errorf("%s %s: no guarantee is required when it is denied", dim, it)
				}
			case "requires":
				if _, ok := requiresOf[dim][it]; !ok {
					t.Errorf("%s %s: no guarantee is required when it is denied", dim, it)
				}
			case "use", "cap", "bound":
			default:
				t.Errorf("%s %s: no row: decide which way its verdicts point before itemDirection may treat allow as looser", dim, it)
			}
			if itemDirection(dim, it, verdictDeny, verdictAllow) != dirLoosen || itemDirection(dim, it, verdictAllow, verdictDeny) != dirTighten {
				t.Errorf("%s %s: deny→allow is not a loosening", dim, it)
			}
		}
		for it := range mechanism[dim] {
			if !profileRevisions[ProfileRevision][ProfileOpen].known(dim, it) {
				t.Errorf("%s %s: a row for no item", dim, it)
			}
		}
	}
	// Every required guarantee and cap is the deny side: the strongest
	// profile denies them all, the weakest none.
	defs := profileRevisions[ProfileRevision]
	for dim, items := range mechanism {
		for it, m := range items {
			if m == "opt-in" {
				for _, d := range defs {
					if v, _ := d.itemOf(dim, it); v != verdictAllow {
						t.Errorf("%s %s (opt-in): %s denies it by default", dim, it, d.Name)
					}
				}
				continue
			}
			if m == "use" {
				continue
			}
			if v, _ := defs[ProfileParanoid].itemOf(dim, it); v != verdictDeny {
				t.Errorf("%s %s (%s): paranoid allows it, so allow is not its looser verdict", dim, it, m)
			}
			if v, _ := defs[ProfileOpen].itemOf(dim, it); v != verdictAllow {
				t.Errorf("%s %s (%s): open denies it", dim, it, m)
			}
		}
	}
}

// ProfileUpdate carries layers and nothing else: a name, a revision or a
// reason in it would change the box's profile past its Acquire.
func TestAProfileUpdateCarriesLayersOnly(t *testing.T) {
	typ := reflect.TypeFor[ProfileUpdate]()
	if typ.NumField() != 1 || typ.Field(0).Name != "Layers" {
		t.Fatalf("ProfileUpdate has %d fields: an update changes layers only (UpdateProfile refuses a changed stamp too)", typ.NumField())
	}
}

func TestAnUntrustedProjectCannotOverrideAPresetDenyRuleToAllow(t *testing.T) {
	proj := layer(SourceProject, "rootless podman", allowNewUser.asOverride(), ProfileSet{})
	pa := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, proj)
	if v, ok := ruleOn(pa.st.sysR, "clone", cloneNewUser); !ok || !v.denies() {
		t.Fatalf("an untrusted project overrode secure's CLONE_NEWUSER deny rule: %v %v", v, ok)
	}
	if !slices.ContainsFunc(pa.st.records, func(r ProfileRecord) bool {
		return r.Item == "clone" && r.Verdict == "ignored" && strings.Contains(r.Ignored, "not trusted")
	}) {
		t.Errorf("the ignored rule is not recorded: %+v", pa.st.records)
	}
	pa = profiled(t, secureSpec, ProfileSecure, ProfileOptions{TrustedProjects: []string{proj.Hash()}}, proj)
	if v, _ := ruleOn(pa.st.sysR, "clone", cloneNewUser); v.denies() {
		t.Error("a trusted project's rule override did not apply")
	}
}

func TestASyscallPinTakesBackAnotherLayersAllowOfAPresetDeny(t *testing.T) {
	allowBPF := layer(SourceUser, "bpftrace", ProfileSet{Syscalls: SyscallSet{Allow: []string{"bpf"}}}, ProfileSet{})
	pin := layer(SourceUser, "", ProfileSet{Syscalls: SyscallSet{Deny: []string{"bpf"}}}, ProfileSet{})
	for _, order := range [][]ProfileLayer{{allowBPF, pin}, {pin, allowBPF}} {
		pa := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{}, order...)
		if v, _, _ := pa.st.sysR.decisionOf("bpf"); !v.denies() {
			t.Errorf("a pin of bpf did not hold against the allow (order %v)", order[0].Reason)
		}
		if _, err := pa.spec.Syscalls.Check(); err != nil {
			t.Errorf("the composed filter is not a policy: %v", err)
		}
	}
	// A pin alone is a valid layer, and an exec's too.
	profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{}, pin)
	if _, err := resolveProfile(&ProfileSpec{Name: ProfileBalanced}, ProfileOptions{}, []ProfileLayer{layer(SourceExec, "", pin.Override, ProfileSet{})}); err != nil {
		t.Errorf("an exec's pin: %v", err)
	}
	// An invalid grant's pin is not one.
	g := layer(SourceGrant, "", pin.Override, ProfileSet{})
	g.Grant = &ProfileGrant{ID: "g", Scope: "box:x"}
	pa := profiled(t, Spec{Kind: KindBwrap, Limits: capped}, ProfileBalanced, ProfileOptions{}, allowBPF, g)
	if v, _, _ := pa.st.sysR.decisionOf("bpf"); v.denies() {
		t.Error("an invalid grant's pin held")
	}
}

func TestAWrongPartSyscallEntryNamesThePresetAndTheRightPart(t *testing.T) {
	for _, c := range []struct {
		profile string
		l       ProfileLayer
		want    string
	}{
		{ProfileOpen, layer(SourceUser, "", ProfileSet{Syscalls: SyscallSet{Deny: []string{"getppid"}}}, ProfileSet{}),
			"open's preset leaves it to its default (allow), so it goes in add.syscalls, not override.syscalls"},
		{ProfileBalanced, layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"bpf"}}}),
			"balanced's preset decides it (deny EPERM), so it goes in override.syscalls, not add.syscalls"},
	} {
		_, err := applyProfile(Spec{Kind: KindBwrap, Limits: capped, Profile: &ProfileSpec{Name: c.profile, Layers: []ProfileLayer{c.l}}}, ProfileOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "preset alone") {
			t.Errorf("%s: %v", c.profile, err)
		}
	}
}

// running is the filter a box with pa runs.
func running(t *testing.T, pa *profileApplied) SyscallPolicy {
	t.Helper()
	p, err := effectiveSyscalls(pa.spec.Syscalls, pa.spec)
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

func wants(t *testing.T, pa *profileApplied) *sysResolved {
	t.Helper()
	r, err := runsSyscalls(pa)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// applyDelta is cur after the delta, resolved; and whether it loosens.
func applyDelta(t *testing.T, cur SyscallPolicy, u SyscallUpdate) (*sysResolved, bool) {
	t.Helper()
	next, loosens, err := u.apply(&cur)
	if err != nil {
		t.Fatal(err)
	}
	r, _, err := next.resolve()
	if err != nil {
		t.Fatal(err)
	}
	return r, loosens
}

func TestTheLiveDeltaCarriesARuleWhoseVerdictChanged(t *testing.T) {
	base := profiled(t, secureSpec, ProfileSecure, ProfileOptions{})
	loose := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, layer(SourceUser, "podman", allowNewUser.asOverride(), ProfileSet{}))
	delta, err := syscallDelta(running(t, base), wants(t, loose), false)
	if err != nil {
		t.Fatal(err)
	}
	r, loosens := applyDelta(t, running(t, base), delta)
	if v, _ := ruleOn(r, "clone", cloneNewUser); v.denies() || !loosens {
		t.Fatalf("the box's filter keeps the deny rule the profile now allows (delta %+v, loosens %v)", delta, loosens)
	}
}

func TestAnExpiredGrantsArgumentRulesAreUndone(t *testing.T) {
	// A grant's override of a rule (secure's CLONE_NEWUSER to allow).
	base := profiled(t, secureSpec, ProfileSecure, ProfileOptions{})
	loose := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, layer(SourceUser, "podman", allowNewUser.asOverride(), ProfileSet{}))
	delta, err := syscallDelta(running(t, loose), wants(t, base), true)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := applyDelta(t, running(t, loose), delta)
	if v, _ := ruleOn(r, "clone", cloneNewUser); !v.denies() {
		t.Errorf("an expired grant's rule override stays allowed (delta %+v)", delta)
	}
	// A grant's allow rule added under a denied call (bpf, balanced).
	bspec := Spec{Kind: KindBwrap, Limits: capped}
	plain := profiled(t, bspec, ProfileBalanced, ProfileOptions{})
	carve := profiled(t, bspec, ProfileBalanced, ProfileOptions{}, layer(SourceUser, "bpf map reads", ProfileSet{},
		ProfileSet{Syscalls: SyscallSet{Rules: []SyscallRule{{Name: "bpf", Arg: 0, MaskSet: 1, Action: SysAllow}}}}))
	delta, err = syscallDelta(running(t, carve), wants(t, plain), true)
	if err != nil {
		t.Fatal(err)
	}
	r, _ = applyDelta(t, running(t, carve), delta)
	if v, _ := ruleOn(r, "bpf", 1); !v.denies() {
		t.Errorf("an expired grant's allow rule stays (delta %+v)", delta)
	}
	// And a tighten-only delta never loosens a rule.
	delta, err = syscallDelta(running(t, plain), wants(t, carve), true)
	if err != nil || !delta.empty() {
		t.Errorf("a tighten-only delta toward a looser rule: %+v %v", delta, err)
	}
}

func TestTheDirectionLabelsSayWhichWayEachDimensionMoves(t *testing.T) {
	bspec := Spec{Kind: KindBwrap, Limits: capped}
	plain := profiled(t, bspec, ProfileBalanced, ProfileOptions{})
	sec := profiled(t, secureSpec, ProfileSecure, ProfileOptions{})
	for _, c := range []struct {
		name  string
		old   *profileApplied
		nw    *profileApplied
		want  map[string]string
		loose string
	}{
		{"a call denied", plain, profiled(t, bspec, ProfileBalanced, ProfileOptions{},
			layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"getppid"}}})),
			map[string]string{"profile.syscalls": dirTighten, "profile.syscalls.getppid": dirTighten}, ""},
		{"an errno changed", plain, profiled(t, bspec, ProfileBalanced, ProfileOptions{},
			layer(SourceUser, "", ProfileSet{Syscalls: SyscallSet{Deny: []string{"bpf"}, Errno: 13}}, ProfileSet{})),
			map[string]string{"profile.syscalls": dirTighten, "profile.syscalls.bpf": dirTighten}, ""},
		{"a deny rule allowed", sec, profiled(t, secureSpec, ProfileSecure, ProfileOptions{},
			layer(SourceUser, "podman", allowNewUser.asOverride(), ProfileSet{})),
			map[string]string{"profile.syscalls": dirLoosen, "profile.syscalls.clone": dirLoosen}, DimSyscalls},
		{"an allow rule under a denied call", plain, profiled(t, bspec, ProfileBalanced, ProfileOptions{},
			layer(SourceUser, "bpf map reads", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Rules: []SyscallRule{{Name: "bpf", Arg: 0, MaskSet: 1, Action: SysAllow}}}})),
			map[string]string{"profile.syscalls": dirLoosen, "profile.syscalls.bpf": dirLoosen}, DimSyscalls},
		{"env secrets allowed", sec, profiled(t, secureSpec, ProfileSecure, ProfileOptions{},
			layer(SourceUser, "the CLI reads a token from env", ProfileSet{Secrets: ProfileItems{Allow: []string{itemSecretEnv}}}, ProfileSet{})),
			map[string]string{"profile.secrets": dirLoosen, "profile.secrets.env": dirLoosen}, DimSecrets},
		{"file secrets denied", plain, profiled(t, bspec, ProfileBalanced, ProfileOptions{},
			layer(SourceUser, "", ProfileSet{}, ProfileSet{Secrets: ProfileItems{Deny: []string{itemSecretFile}}})),
			map[string]string{"profile.secrets": dirTighten, "profile.secrets.file": dirTighten}, ""},
	} {
		d := profileChanges(c.old, c.nw)
		got := d.labels(map[string]string{"project": "p", "profile.syscalls": dirSame, "profile.secrets.env": dirTighten})
		if got["project"] != "p" {
			t.Errorf("%s: the box's own labels are gone", c.name)
		}
		for _, dim := range ProfileDimensions {
			want := c.want[profileLabelPrefix+dim]
			if want == "" {
				want = dirSame
			}
			if got[profileLabelPrefix+dim] != want {
				t.Errorf("%s: profile.%s = %q, want %q", c.name, dim, got[profileLabelPrefix+dim], want)
			}
			if d.loosens(dim) != (dim == c.loose) {
				t.Errorf("%s: loosens(%s) = %v", c.name, dim, d.loosens(dim))
			}
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got[k], v)
			}
		}
		for k := range got {
			if strings.Count(k, ".") == 2 && strings.HasPrefix(k, profileLabelPrefix) && c.want[k] == "" {
				t.Errorf("%s: %s = %q: the box's own label, or an item that did not change", c.name, k, got[k])
			}
		}
	}
	if l := profileDelta(nil).labels(map[string]string{"profile.syscalls": dirTighten, "x": "y"}); len(l) != 1 || l["x"] != "y" {
		t.Errorf("before the direction is known, the labels are the box's less profile.*: %v", l)
	}
}

// asOverride is s as a layer's Override part.
func (s SyscallSet) asOverride() ProfileSet { return ProfileSet{Syscalls: s} }

// An approver's Decision.Layers that override a deny rule to allow are
// wider than an ask that did not: approvedWithin judged the filters by
// call name only, and clone is allowed by name in both.
func TestAnApproversAnswerAllowingADenyRuleIsWiderThanTheAsk(t *testing.T) {
	ask := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, layer(SourceUser, "", ProfileSet{}, ProfileSet{Syscalls: SyscallSet{Deny: []string{"getppid"}}}))
	answer := []ProfileLayer{layer(SourceUser, "podman", allowNewUser.asOverride(), ProfileSet{})}
	got := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, answer...)
	if err := approvedWithin(ask, got, answer); err == nil || !strings.Contains(err.Error(), "clone") {
		t.Errorf("an answer allowing CLONE_NEWUSER the ask did not: %v", err)
	}
	if err := approvedWithin(got, got, answer); err != nil {
		t.Errorf("an answer equal to the ask: %v", err)
	}
}

// A move into a box whose filter allows an argument rule the old one
// denied (secure's CLONE_NEWUSER overridden) is a syscalls loosening: the
// move's judge read the delta's calls allowed by name only.
func TestAMoveToAFilterAllowingADenyRuleIsASyscallsLoosening(t *testing.T) {
	tight := profiled(t, secureSpec, ProfileSecure, ProfileOptions{})
	loose := profiled(t, secureSpec, ProfileSecure, ProfileOptions{}, layer(SourceUser, "podman", allowNewUser.asOverride(), ProfileSet{}))
	box := func(pa *profileApplied) *localBox {
		b := &localBox{}
		b.sys.Store(newHostSys(running(t, pa)))
		return b
	}
	judge := func(a, b *localBox) ([]MoveLoosening, error) {
		as, err := sideOf(t.Context(), a)
		if err != nil {
			return nil, err
		}
		bs, err := sideOf(t.Context(), b)
		if err != nil {
			return nil, err
		}
		ls, _, err := moveLoosenings(as, bs)
		return ls, err
	}
	ls, err := judge(box(tight), box(loose))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(ls, func(l MoveLoosening) bool {
		return l.Dimension == DimSyscalls && l.Op == OpSyscallsLoosen && strings.Contains(l.To, "clone")
	}) {
		t.Errorf("the move's loosenings miss the rule: %+v", ls)
	}
	if ls, _ := judge(box(loose), box(tight)); len(ls) != 0 {
		t.Errorf("the tighter move: %+v", ls)
	}
}
