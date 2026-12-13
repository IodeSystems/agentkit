package isolation

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// verdictBPF is what prog returns for one call, as the kernel would act.
func verdictBPF(t *testing.T, prog []bpfInsn, arch, nr uint32, args [6]uint64) uint32 {
	t.Helper()
	k, err := bpfRun(prog, arch, nr, args)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustProfile(t *testing.T, p SyscallPolicy, arch string) *sysProfile {
	t.Helper()
	pr, err := syscallProfile(p, arch)
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

func mustCompile(t *testing.T, pr *sysProfile, notify bool) []bpfInsn {
	t.Helper()
	prog, err := pr.compile(notify)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

func nrOf(t *testing.T, arch, name string) uint32 {
	t.Helper()
	nr, ok := sysTable(arch)[name]
	if !ok {
		t.Fatalf("%s has no %s", arch, name)
	}
	return nr
}

// decideName is the profile's decision for a call by name, with args.
func decideName(t *testing.T, p SyscallPolicy, arch, name string, args [6]uint64) sysDecision {
	t.Helper()
	pr := mustProfile(t, p, arch)
	return pr.decide(pr.audit, nrOf(t, arch, name), args)
}

func TestSyscallNUMAIsAllowedInEveryPreset(t *testing.T) {
	for _, arch := range sysArches {
		for _, ps := range SyscallPresets {
			for _, n := range []string{"mbind", "set_mempolicy", "get_mempolicy", "move_pages", "migrate_pages"} {
				if d := decideName(t, SyscallPolicy{Preset: ps}, arch, n, [6]uint64{}); d.v.denies() {
					t.Errorf("%s on %s denies %s (%s): CUDA, libnuma and PyTorch call it", ps, arch, n, d.v)
				}
			}
		}
	}
}

func TestSyscallClone3IsENOSYSWhereverCloneHasARule(t *testing.T) {
	for _, arch := range sysArches {
		for _, ps := range SyscallPresets {
			p := SyscallPolicy{Preset: ps}
			pr := mustProfile(t, p, arch)
			clone := pr.calls[nrOf(t, arch, "clone")]
			c3 := pr.decide(pr.audit, nrOf(t, arch, "clone3"), [6]uint64{})
			if len(clone.rules) > 0 && (c3.v.Action != SysENOSYS || c3.v.Errno != linuxENOSYS) {
				t.Errorf("%s on %s: clone has a rule and clone3 is %s, not ENOSYS: glibc and Go would not fall back to clone", ps, arch, c3.v)
			}
			if c3.v.denies() && c3.v.Errno != linuxENOSYS {
				t.Errorf("%s on %s: clone3 denied with %s: EPERM stops the fallback", ps, arch, c3.v)
			}
		}
	}
	// And a layer that leaves clone3 allowed under a clone rule is refused.
	bad := SyscallPolicy{Preset: SysPresetSecure, Layers: []SyscallLayer{{Reason: "x", Override: SyscallSet{Allow: []string{"clone3"}}}}}
	if _, err := bad.Check(); err == nil || !strings.Contains(err.Error(), "clone3") {
		t.Fatalf("a clone rule with clone3 allowed was accepted: %v", err)
	}
	add := SyscallPolicy{Preset: SysPresetLoose, Layers: []SyscallLayer{{Reason: "x", Add: SyscallSet{Rules: []SyscallRule{{Name: "clone", Arg: 0, MaskSet: cloneNewUser, Action: SysDeny}}}}}}
	if _, err := add.Check(); err == nil || !strings.Contains(err.Error(), "clone3") {
		t.Fatalf("a clone rule added with clone3 left allowed was accepted: %v", err)
	}
}

func TestSyscallIOUringIsENOSYSFromBalancedOn(t *testing.T) {
	for _, arch := range sysArches {
		for _, ps := range []string{SysPresetBalanced, SysPresetSecure, SysPresetParanoid} {
			for _, n := range []string{"io_uring_setup", "io_uring_enter", "io_uring_register"} {
				if d := decideName(t, SyscallPolicy{Preset: ps}, arch, n, [6]uint64{}); d.v.Action != SysENOSYS || d.v.Errno != linuxENOSYS {
					t.Errorf("%s on %s: %s is %s, not ENOSYS: libraries probe it and fall back only on ENOSYS", ps, arch, n, d.v)
				}
			}
		}
	}
}

func TestSyscallPtraceAndFriendsStayAllowedThroughSecure(t *testing.T) {
	for _, arch := range sysArches {
		for _, ps := range []string{SysPresetOpen, SysPresetLoose, SysPresetBalanced, SysPresetSecure} {
			for _, n := range []string{"ptrace", "process_vm_readv", "process_vm_writev", "seccomp", "prctl"} {
				if d := decideName(t, SyscallPolicy{Preset: ps}, arch, n, [6]uint64{}); d.v.denies() {
					t.Errorf("%s on %s denies %s: debuggers, go test helpers and Chrome need it", ps, arch, n)
				}
			}
			// user namespaces: allowed through balanced, denied from secure.
			d := decideName(t, SyscallPolicy{Preset: ps}, arch, "unshare", [6]uint64{cloneNewUser})
			if want := ps == SysPresetSecure; d.v.denies() != want {
				t.Errorf("%s on %s: unshare(CLONE_NEWUSER) denied=%v, want %v", ps, arch, d.v.denies(), want)
			}
		}
	}
}

func TestSyscallPerfIsDeniedFromBalancedAndAllowedWithGPUProfiling(t *testing.T) {
	for _, ps := range SyscallPresets {
		p := SyscallPolicy{Preset: ps}
		d := decideName(t, p, "x86_64", "perf_event_open", [6]uint64{})
		want := ps != SysPresetOpen && ps != SysPresetLoose
		if d.v.denies() != want {
			t.Errorf("%s: perf_event_open denied=%v, want %v", ps, d.v.denies(), want)
		}
		eff, err := effectiveSyscalls(&p, Spec{GPUs: []string{GPUAll}, GPUProfiling: true})
		if err != nil {
			t.Fatal(err)
		}
		if d := decideName(t, *eff, "x86_64", "perf_event_open", [6]uint64{}); d.v.denies() {
			t.Errorf("%s with GPUProfiling: perf_event_open is %s: nsys and ncu need it", ps, d.v)
		}
		if eff2, _ := effectiveSyscalls(&p, Spec{}); eff2.Hash() != p.Hash() {
			t.Errorf("%s without GPUProfiling: the policy changed", ps)
		}
	}
}

func TestSyscallSecureNamesTheUserNamespaceFlagInItsRule(t *testing.T) {
	for _, arch := range sysArches {
		for _, n := range []string{"clone", "unshare"} {
			d := decideName(t, SyscallPolicy{Preset: SysPresetSecure}, arch, n, [6]uint64{cloneNewUser | 0x11})
			if !d.v.denies() || d.rule == nil || d.rule.Flag != "CLONE_NEWUSER" {
				t.Fatalf("%s on %s with CLONE_NEWUSER: %+v: the denial must name the flag", n, arch, d)
			}
			if d := decideName(t, SyscallPolicy{Preset: SysPresetSecure}, arch, n, [6]uint64{0x11}); d.v.denies() {
				t.Fatalf("%s on %s without CLONE_NEWUSER denied", n, arch)
			}
		}
		if d := decideName(t, SyscallPolicy{Preset: SysPresetSecure}, arch, "setns", [6]uint64{0, cloneNewUser}); !d.v.denies() {
			t.Fatalf("setns on %s allowed under secure", arch)
		}
	}
}

// TestSyscallBPFAgreesWithTheProfile checks the program against decide,
// the listener's answer, on every call of every preset and arch, with and
// without user notification, plus random numbers and arguments: the
// kernel's verdict and the agent's can never disagree.
func TestSyscallBPFAgreesWithTheProfile(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, arch := range sysArches {
		for _, ps := range SyscallPresets {
			for _, mode := range []SyscallMode{SysEnforce, SysObserve} {
				for _, notify := range []bool{true, false} {
					if mode == SysObserve && !notify {
						continue
					}
					pr := mustProfile(t, SyscallPolicy{Preset: ps, Mode: mode}, arch)
					prog := mustCompile(t, pr, notify)
					check := func(nr uint32, args [6]uint64) {
						d := pr.decide(pr.audit, nr, args)
						got := verdictBPF(t, prog, pr.audit, nr, args)
						want := uint32(secRetAllow)
						if d.v.denies() {
							want = secRetUserNotif
							if !notify {
								want = secRetErrno | uint32(d.v.Errno)
							}
						}
						if got != want {
							t.Fatalf("%s/%s/%s notify=%v: nr %d (%s) args %x: bpf %#x, profile %#x (%s)", arch, ps, mode, notify, nr, d.name, args, got, want, d.v)
						}
					}
					for nr := range pr.calls {
						check(nr, [6]uint64{})
						check(nr, [6]uint64{cloneNewUser, cloneNewUser, cloneNewUser})
					}
					for i := 0; i < 2000; i++ {
						var a [6]uint64
						for j := range a {
							a[j] = rng.Uint64()
						}
						check(uint32(rng.Intn(600)), a)
					}
				}
			}
		}
	}
}

func TestSyscallForeignABIIsRefusedInEveryPresetAndMode(t *testing.T) {
	for _, ps := range SyscallPresets {
		for _, mode := range []SyscallMode{SysEnforce, SysObserve} {
			pr := mustProfile(t, SyscallPolicy{Preset: ps, Mode: mode}, "x86_64")
			prog := mustCompile(t, pr, true)
			getpid := nrOf(t, "x86_64", "getpid")
			if got := verdictBPF(t, prog, auditArchX8664, getpid|x32SyscallBit, [6]uint64{}); got != secRetErrno|linuxENOSYS {
				t.Errorf("%s/%s: x32 getpid → %#x, want ENOSYS: x32 numbers bypass the x86_64 table", ps, mode, got)
			}
			if got := verdictBPF(t, prog, auditArchI386, 11, [6]uint64{}); got != secRetErrno|linuxENOSYS {
				t.Errorf("%s/%s: i386 (int 0x80) call 11 → %#x, want ENOSYS: i386's 11 is execve", ps, mode, got)
			}
			if got := verdictBPF(t, prog, auditArchX8664, getpid, [6]uint64{}); got != secRetAllow {
				t.Errorf("%s/%s: native getpid → %#x", ps, mode, got)
			}
			pa := mustProfile(t, SyscallPolicy{Preset: ps, Mode: mode}, "aarch64")
			proga := mustCompile(t, pa, true)
			if got := verdictBPF(t, proga, auditArchX8664, 39, [6]uint64{}); got != secRetErrno|linuxENOSYS {
				t.Errorf("%s/%s: an x86_64 call on an aarch64 filter → %#x", ps, mode, got)
			}
		}
	}
}

func TestSyscallObserveNeverCompilesWithoutUserNotification(t *testing.T) {
	pr := mustProfile(t, SyscallPolicy{Preset: SysPresetBalanced, Mode: SysObserve}, "x86_64")
	if _, err := pr.compile(false); err == nil {
		t.Fatal("observe compiled to RET_ERRNO: a would-deny nobody hears is a denial")
	}
}

func TestSyscallParanoidDefaultDeniesUnlistedCalls(t *testing.T) {
	pr := mustProfile(t, SyscallPolicy{Preset: SysPresetParanoid}, "x86_64")
	if d := pr.decide(pr.audit, 999, [6]uint64{}); d.v.Action != SysENOSYS {
		t.Fatalf("an unknown call under paranoid is %s: Default ignored", d.v)
	}
	if d := pr.decide(pr.audit, nrOf(t, "x86_64", "acct"), [6]uint64{}); !d.v.denies() {
		t.Fatal("acct allowed under paranoid")
	}
	if d := pr.decide(pr.audit, nrOf(t, "x86_64", "read"), [6]uint64{}); d.v.denies() {
		t.Fatal("read denied under paranoid")
	}
	prog := mustCompile(t, pr, false)
	if got := verdictBPF(t, prog, auditArchX8664, 999, [6]uint64{}); got != secRetErrno|linuxENOSYS {
		t.Fatalf("bpf: an unknown call under paranoid → %#x: Default ignored", got)
	}
}

// TestSyscallPresetsAreGraded: open ⊂ loose ⊂ balanced ⊂ secure ⊂
// paranoid in what they deny, call by call and rule by rule, and each
// denies something the one before allows.
func TestSyscallPresetsAreGraded(t *testing.T) {
	probes := [][6]uint64{{}, {cloneNewUser, cloneNewUser, cloneNewUser, cloneNewUser, cloneNewUser, cloneNewUser}}
	for _, arch := range sysArches {
		for i := 1; i < len(SyscallPresets); i++ {
			lo := mustProfile(t, SyscallPolicy{Preset: SyscallPresets[i-1]}, arch)
			hi := mustProfile(t, SyscallPolicy{Preset: SyscallPresets[i]}, arch)
			more := false
			for nr := uint32(0); nr < 600; nr++ {
				for _, a := range probes {
					dl, dh := lo.decide(lo.audit, nr, a), hi.decide(hi.audit, nr, a)
					if dl.v.denies() && !dh.v.denies() {
						t.Errorf("%s: %s denies nr %d (%s) and %s allows it", arch, SyscallPresets[i-1], nr, dl.name, SyscallPresets[i])
					}
					more = more || (!dl.v.denies() && dh.v.denies())
				}
			}
			if !more {
				t.Errorf("%s: %s denies nothing %s allows", arch, SyscallPresets[i], SyscallPresets[i-1])
			}
		}
	}
}

func TestSyscallLayerKindsAreChecked(t *testing.T) {
	cases := []struct {
		name  string
		layer SyscallLayer
		want  string // "" = ok
		kind  string
		loose bool
	}{
		{"override of a preset deny", SyscallLayer{Reason: "r", Override: SyscallSet{Allow: []string{"bpf"}}}, "", "override", true},
		{"addition marked override", SyscallLayer{Reason: "r", Override: SyscallSet{Deny: []string{"chroot"}}}, "an addition, not an override", "", false},
		{"override marked addition", SyscallLayer{Reason: "r", Add: SyscallSet{Allow: []string{"bpf"}}}, "an override, not an addition", "", false},
		{"addition of a deny", SyscallLayer{Reason: "r", Add: SyscallSet{Deny: []string{"chroot"}}}, "", "addition", false},
		{"no-op", SyscallLayer{Reason: "r", Override: SyscallSet{Deny: []string{"bpf"}}}, "changes nothing", "", false},
		{"no reason", SyscallLayer{Add: SyscallSet{Deny: []string{"chroot"}}}, "needs a reason", "", false},
		{"unknown name", SyscallLayer{Reason: "r", Add: SyscallSet{Deny: []string{"chroott"}}}, "not a system call", "", false},
		{"pointer rule", SyscallLayer{Reason: "r", Add: SyscallSet{Rules: []SyscallRule{{Name: "openat", Arg: 1, MaskSet: 1, Action: SysDeny}}}}, "not an integer argument", "", false},
		{"rule addition", SyscallLayer{Reason: "r", Add: SyscallSet{Rules: []SyscallRule{{Name: "socket", Arg: 0, MaskSet: 0x10, Action: SysDeny, Errno: linuxEACCES}}}}, "", "addition", false},
		{"bootstrap denied", SyscallLayer{Reason: "r", Add: SyscallSet{Deny: []string{"sendmsg"}}}, "start or end", "", false},
	}
	for _, c := range cases {
		p := SyscallPolicy{Preset: SysPresetBalanced, Layers: []SyscallLayer{c.layer}}
		ck, err := p.Check()
		if c.want != "" {
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(ck.Entries) != 1 || ck.Entries[0].Kind != c.kind || ck.Entries[0].Loosens != c.loose {
			t.Errorf("%s: entries %+v, want one %s loosens=%v", c.name, ck.Entries, c.kind, c.loose)
		}
	}
	// Paranoid: allowing an unlisted call is an ADDITION, and it loosens.
	p := SyscallPolicy{Preset: SysPresetParanoid, Layers: []SyscallLayer{{Reason: "dlv", Add: SyscallSet{Allow: []string{"ptrace"}}}}}
	ck, err := p.Check()
	if err != nil || ck.Entries[0].Kind != "addition" || !ck.Entries[0].Loosens {
		t.Fatalf("paranoid + allow ptrace: %+v %v", ck, err)
	}
}

func TestSyscallPolicyJSONIsStrictAndCanonical(t *testing.T) {
	if _, err := ParseSyscallPolicy([]byte(`{"preset":"balanced","layers":[{"reason":"x","add":{"denny":["chroot"]}}]}`)); err == nil {
		t.Fatal("an unknown key was accepted: a misspelled deny would silently allow")
	}
	if _, err := ParseSyscallPolicy([]byte(`{"preset":"strict"}`)); err == nil {
		t.Fatal("an unknown preset was accepted")
	}
	a, err := ParseSyscallPolicy([]byte(`{"preset":"balanced","layers":[{"reason":"x","add":{"deny":["chroot","acct","chroot"]}}]}`))
	if err == nil {
		t.Fatal("acct (already denied by loose) in an addition was accepted")
	}
	a, err = ParseSyscallPolicy([]byte(`{"preset":"balanced","layers":[{"reason":"x","add":{"deny":["vhangup","chroot"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseSyscallPolicy([]byte(`{"mode":"enforce","layers":[{"add":{"errno":1,"deny":["chroot","vhangup"]},"reason":"x"}],"preset":"balanced"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Canonical()) != string(b.Canonical()) || a.Hash() != b.Hash() {
		t.Fatalf("one meaning, two encodings:\n%s\n%s", a.Canonical(), b.Canonical())
	}
	var back SyscallPolicy
	if err := json.Unmarshal(a.Canonical(), &back); err != nil || !reflect.DeepEqual(back.Canonical(), a.Canonical()) {
		t.Fatalf("canonical does not round-trip: %v", err)
	}
}

func TestSyscallExplainSaysWhoDecidedEveryCall(t *testing.T) {
	p := SyscallPolicy{Preset: SysPresetParanoid, Layers: []SyscallLayer{
		{Reason: "dlv attaches", Add: SyscallSet{Allow: []string{"ptrace"}}},
		{Reason: "no raw sockets here", Override: SyscallSet{Deny: []string{"socket"}, Errno: linuxEACCES}},
	}}
	ex, err := p.Explain("x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Calls) != len(sysTabX8664) {
		t.Fatalf("%d calls explained, the arch has %d", len(ex.Calls), len(sysTabX8664))
	}
	by := map[string]SyscallDecision{}
	for _, c := range ex.Calls {
		by[c.Subject] = c
	}
	if c := by["ptrace"]; c.Kind != "addition" || c.Layer != "layer 0" || c.Reason != "dlv attaches" || c.Verdict != "allow" {
		t.Fatalf("ptrace: %+v", c)
	}
	if c := by["socket"]; c.Kind != "override" || c.Was != "allow" || c.WasBy != "preset paranoid" || c.Errno != linuxEACCES {
		t.Fatalf("socket: %+v", c)
	}
	if c := by["bpf"]; c.Layer != "preset balanced" || c.Reason == "" {
		t.Fatalf("bpf: %+v", c)
	}
	if c := by["acct"]; c.Layer != "preset loose" {
		t.Fatalf("acct: %+v", c)
	}
	if c := by["kcmp"]; c.Kind != "default" || c.Action != SysENOSYS {
		t.Fatalf("kcmp: %+v", c)
	}
	if c := by["clone"]; len(c.Rules) != 1 || c.Rules[0].Flag != "CLONE_NEWUSER" || c.Rules[0].Layer != "preset secure" {
		t.Fatalf("clone: %+v", c)
	}
	md := ex.Markdown()
	for _, want := range []string{"added by layer 0", "overrides preset paranoid (was allow) in layer 1", "replaces the running kernel", "every other call"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	base, _ := SyscallPolicy{Preset: SysPresetParanoid}.Explain("x86_64")
	ch, err := DiffSyscalls(base, ex)
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 2 || ch[0].Name != "socket" || !ch[0].Tightens || ch[1].Name != "ptrace" || !ch[1].Loosens {
		t.Fatalf("diff: %+v", ch)
	}
	ea, _ := SyscallPolicy{Preset: SysPresetLoose}.Explain("aarch64")
	if !strings.Contains(strings.Join(ea.NotOnArch, " "), "iopl") {
		t.Fatalf("iopl is not on aarch64 and the explanation does not say so: %v", ea.NotOnArch)
	}
}

func TestSyscallProposalIsDeterministicAndNamesDroppedAllows(t *testing.T) {
	obs := SyscallPolicy{Preset: SysPresetParanoid, Mode: SysObserve}
	ev := func(name, flag string, mask uint64, n int) SyscallEvent {
		return SyscallEvent{Syscall: name, Flag: flag, Mask: mask, Count: n, Mode: SysObserve}
	}
	run1 := []SyscallEvent{ev("ptrace", "", 0, 3), ev("kcmp", "", 0, 1)}
	run2 := []SyscallEvent{ev("ptrace", "", 0, 2), ev("unshare", "CLONE_NEWUSER", cloneNewUser, 1)}
	cur := SyscallPolicy{Preset: SysPresetBalanced}
	a, err := ProposeSyscalls(cur, obs, "x86_64", [][]SyscallEvent{run1, run2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ProposeSyscalls(cur, obs, "x86_64", [][]SyscallEvent{run2, {run1[1], run1[0]}})
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("the same events in another order gave another proposal:\n%s\n%s", ja, jb)
	}
	if a.Layer == nil || !reflectContains(a.Layer.Add.Allow, "ptrace") || !reflectContains(a.Layer.Add.Allow, "kcmp") ||
		len(a.Layer.Override.Rules) != 1 || a.Policy.Mode != SysEnforce {
		t.Fatalf("layer: %+v", a.Layer)
	}
	if !strings.Contains(a.Layer.Reason, "ptrace x5") {
		t.Fatalf("the counts are not in the layer's reason: %s", a.Layer.Reason)
	}
	// Every allow balanced has that the proposal drops is in the diff,
	// with its count (0: never used).
	drops := 0
	for _, c := range a.Changes {
		if c.Tightens {
			drops++
			if c.Observed != 0 {
				t.Errorf("%s dropped with observed=%d", c.Name, c.Observed)
			}
		}
		if c.Name == "ptrace" {
			t.Errorf("ptrace (allowed in both) is in the diff: %+v", c)
		}
	}
	if drops < 50 {
		t.Fatalf("only %d dropped allows named", drops)
	}
}

func reflectContains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
