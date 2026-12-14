package isolation

// A box's system-call filter (design §18; Carl, 2026-12-13: "unlikely to
// be configured by a user, and most likely an llm least-privilege
// evaluation and adjustment cycle").
//
// So the filter is DATA a machine proposes, reads, diffs and tightens:
// a SyscallPolicy is a graded preset (open, loose, balanced, secure,
// paranoid: seccomppresets.go, each entry's reason carried as data) with
// layers on top, applied in order. A layer says, per entry, whether it is
// an OVERRIDE (it changes what a layer below decided) or an ADDITION (it
// decides what the layers below left to the preset's default, or adds an
// argument rule): a proposed layer cannot hide what it changes, because an
// entry marked as one kind that is the other is refused. Explain
// (seccompexplain.go) says, for every system call of an arch, the final
// action, its errno, and which layer decided it and why.
//
// Mechanism (seccomp_linux.go, seccompagent.go): the box agent installs
// the filter on each exec's process through a trampoline (the agent's own
// binary, re-executed: PR_SET_NO_NEW_PRIVS, seccomp(SECCOMP_SET_MODE_FILTER,
// SECCOMP_FILTER_FLAG_NEW_LISTENER), the listener handed back, then execve
// of the command). An allowed call is SECCOMP_RET_ALLOW inside the BPF:
// no trap, no round trip. A denied one is SECCOMP_RET_USER_NOTIF: the
// agent records it and answers, with the errno (enforce) or with
// SECCOMP_USER_NOTIF_FLAG_CONTINUE (observe, which never fails a call).
// The agent itself is not filtered: it is the listener, and a filter on it
// would only make its own work trap into itself.
//
// Filters stack and can only be added to, never removed: a process in a
// box can install a stricter filter of its own (Chrome does), never loosen
// the box's. That holds by construction, not by a check here.
//
// What it is not: path rules (which file a call may open) stay out of
// seccomp. A filter sees register arguments only, never what a pointer
// points at, so a rule on an argument is a rule on a REGISTER: a flags
// word, a command number, never a path or a struct (clone3's flags are
// behind a pointer, which is why clone3 is ENOSYS wherever clone has a
// rule). It narrows the kernel surface a box reaches; it does not close
// it (docs: known gaps).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// SyscallAction is what a filter does with a call.
type SyscallAction string

const (
	// SysAllow runs the call (SECCOMP_RET_ALLOW: no trap).
	SysAllow SyscallAction = "allow"
	// SysDeny fails it with an errno (EPERM unless the entry names one).
	SysDeny SyscallAction = "deny"
	// SysENOSYS fails it with ENOSYS, as a kernel without the call would:
	// what a call with a fallback must get, so the caller falls back
	// (clone3 to clone, io_uring to epoll) instead of failing.
	SysENOSYS SyscallAction = "enosys"
)

// SyscallMode is how a box's filter acts on a denial.
type SyscallMode string

const (
	// SysEnforce fails a denied call with its errno and reports it
	// (sys.denied). The default.
	SysEnforce SyscallMode = "enforce"
	// SysObserve runs a denied call anyway and reports it
	// (sys.would-deny): a run under observe never fails on the filter. It
	// is never a guarantee (proc.syscalls is not claimed), and it needs
	// user notification (kernel 5.5+): without it observe is refused.
	SysObserve SyscallMode = "observe"
)

// Linux errno numbers. The profile's errnos are the BOX's (Linux), never
// this process's: a host on macOS compiles a lima guest's filter, and its
// own syscall.ENOSYS is 78.
const (
	linuxEPERM  = 1
	linuxENOENT = 2
	linuxEFAULT = 14
	linuxEINVAL = 22
	linuxEACCES = 13
	linuxENOSYS = 38
)

// errnoNames are the errnos a report names; any other is "errno N".
var errnoNames = map[int]string{1: "EPERM", 2: "ENOENT", 13: "EACCES", 14: "EFAULT", 22: "EINVAL", 38: "ENOSYS", 95: "EOPNOTSUPP"}

func errnoName(n int) string {
	if s, ok := errnoNames[n]; ok {
		return s
	}
	return fmt.Sprintf("errno %d", n)
}

// SyscallRule decides a call by one REGISTER argument: it matches when
// the argument has any of MaskSet's bits. Rules on a call are tried in
// order before its base decision; the first that matches decides. Only a
// known integer argument may be ruled on (sysIntArgs): a pointer's value
// says nothing about what it points at.
type SyscallRule struct {
	Name    string `json:"name"`
	Arg     int    `json:"arg"`
	MaskSet uint64 `json:"mask_set"`
	// Flag names the bits, for a person and a report: the denial event of
	// unshare(CLONE_NEWUSER) says "CLONE_NEWUSER".
	Flag   string        `json:"flag,omitempty"`
	Action SyscallAction `json:"action"`
	// Errno is a deny's errno (0: EPERM). A rule has its own: two rules on
	// one call may fail it differently.
	Errno  int    `json:"errno,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// SyscallSet is one kind of a layer's entries (SyscallLayer.Override or
// .Add): calls by name to allow, deny (with Errno, 0: EPERM) or fail with
// ENOSYS, and argument rules.
type SyscallSet struct {
	Allow  []string      `json:"allow,omitempty"`
	Deny   []string      `json:"deny,omitempty"`
	ENOSYS []string      `json:"enosys,omitempty"`
	Errno  int           `json:"errno,omitempty"`
	Rules  []SyscallRule `json:"rules,omitempty"`
}

func (s SyscallSet) empty() bool {
	return len(s.Allow) == 0 && len(s.Deny) == 0 && len(s.ENOSYS) == 0 && len(s.Rules) == 0
}

// SyscallLayer is one overlay on a preset (layer.go), with why
// (required). Override holds the entries that change what a layer below
// decided (paranoid denies X, this allows it); Add the ones that decide
// what the layers below left to the default, and argument rules no layer
// below has (an extra rule on an allowed call). An entry in the wrong one
// is refused (SyscallPolicy.Check), as is one that changes nothing.
type SyscallLayer = Layer[SyscallSet]

// SyscallPolicy is a box's filter: a preset, layers on it in order (the
// last that names a call decides it), and a mode. The zero Mode is
// enforce. Spec.Syscalls; per exec, ExecSpec.Syscalls adds layers that may
// only tighten.
type SyscallPolicy struct {
	Preset string         `json:"preset"`
	Layers []SyscallLayer `json:"layers,omitempty"`
	Mode   SyscallMode    `json:"mode,omitempty"`
}

// UnmarshalJSON is strict: an unknown key anywhere in a policy is refused,
// never ignored. A misspelled "deny" that decoded to nothing would be a
// layer that silently allows.
func (p *SyscallPolicy) UnmarshalJSON(b []byte) error {
	type plain SyscallPolicy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var v plain
	if err := d.Decode(&v); err != nil {
		return fmt.Errorf("isolation: syscall policy: %w", err)
	}
	if d.More() {
		return errors.New("isolation: syscall policy: trailing data")
	}
	*p = SyscallPolicy(v)
	return nil
}

// ParseSyscallPolicy decodes a policy strictly and checks it.
func ParseSyscallPolicy(b []byte) (SyscallPolicy, error) {
	var p SyscallPolicy
	if err := json.Unmarshal(b, &p); err != nil {
		return SyscallPolicy{}, err
	}
	if _, err := p.Check(); err != nil {
		return SyscallPolicy{}, err
	}
	return p, nil
}

// mode is p's mode, enforce for "".
func (p SyscallPolicy) mode() SyscallMode {
	if p.Mode == "" {
		return SysEnforce
	}
	return p.Mode
}

// Canonical is p's canonical encoding: mode spelled out, each set's names
// sorted and deduplicated, every errno explicit, rules in their order
// (order decides). Two policies that mean the same entries encode the
// same bytes, so they diff cleanly and hash alike.
func (p SyscallPolicy) Canonical() []byte {
	c := SyscallPolicy{Preset: p.Preset, Mode: p.mode()}
	for _, l := range p.Layers {
		c.Layers = append(c.Layers, SyscallLayer{Reason: l.Reason, Override: canonSet(l.Override), Add: canonSet(l.Add)})
	}
	b, _ := json.Marshal(c)
	return b
}

func canonSet(s SyscallSet) SyscallSet {
	norm := func(ns []string) []string {
		if len(ns) == 0 {
			return nil
		}
		out := slices.Clone(ns)
		sort.Strings(out)
		return slices.Compact(out)
	}
	out := SyscallSet{Allow: norm(s.Allow), Deny: norm(s.Deny), ENOSYS: norm(s.ENOSYS)}
	if len(out.Deny) > 0 {
		out.Errno = denyErrno(s.Errno)
	}
	for _, r := range s.Rules {
		r.Errno = ruleErrno(r)
		if r.Action != SysDeny {
			r.Errno = 0
		}
		out.Rules = append(out.Rules, r)
	}
	return out
}

// Hash is the first 16 hex digits of sha256 of Canonical: what a box's
// guarantee basis names, so two boxes' filters compare by one string.
func (p SyscallPolicy) Hash() string {
	sum := sha256.Sum256(p.Canonical())
	return hex.EncodeToString(sum[:8])
}

// Label is how a basis names p: preset, layer count, hash.
func (p SyscallPolicy) Label() string {
	s := p.Preset
	if n := len(p.Layers); n > 0 {
		s += fmt.Sprintf("+%d layer(s)", n)
	}
	return s + " sha256:" + p.Hash()
}

func denyErrno(e int) int {
	if e == 0 {
		return linuxEPERM
	}
	return e
}

func ruleErrno(r SyscallRule) int {
	switch r.Action {
	case SysENOSYS:
		return linuxENOSYS
	case SysDeny:
		return denyErrno(r.Errno)
	}
	return 0
}

// ---- resolution: a policy to one decision per call, by name ----------

// sysVerdict is a decision: an action and the errno it returns.
type sysVerdict struct {
	Action SyscallAction `json:"action"`
	Errno  int           `json:"errno,omitempty"`
}

func (v sysVerdict) denies() bool { return v.Action != SysAllow }

func (v sysVerdict) String() string {
	if v.Action == SysAllow {
		return "allow"
	}
	return string(v.Action) + " " + errnoName(v.Errno)
}

func verdictOf(a SyscallAction, errno int) sysVerdict {
	switch a {
	case SysAllow:
		return sysVerdict{Action: SysAllow}
	case SysENOSYS:
		return sysVerdict{Action: SysENOSYS, Errno: linuxENOSYS}
	}
	return sysVerdict{Action: SysDeny, Errno: denyErrno(errno)}
}

// sysOrigin says who decided: "preset loose", "layer 2", and how
// (preset, override, addition, default), with what it replaced.
type sysOrigin struct {
	Layer  string
	Kind   string // "preset", "override", "addition", "default"
	Reason string
	Was    *sysVerdict // an override's: what the layer below decided
	WasBy  string      // and which layer that was
}

type sysRuleR struct {
	SyscallRule
	o sysOrigin
}

// sysByName is one call's decision: its base (explicit when a layer
// named it; else the default's) and its rules.
type sysByName struct {
	base     sysVerdict
	o        sysOrigin
	explicit bool
	rules    []sysRuleR
}

// sysResolved is a policy resolved by NAME (arch-free); an arch's numbers
// come after (sysProfile).
type sysResolved struct {
	policy SyscallPolicy
	def    sysVerdict
	defO   sysOrigin
	names  map[string]*sysByName
}

func (r *sysResolved) clone() *sysResolved {
	c := &sysResolved{policy: r.policy, def: r.def, defO: r.defO, names: map[string]*sysByName{}}
	for k, v := range r.names {
		x := *v
		x.rules = slices.Clone(v.rules)
		c.names[k] = &x
	}
	return c
}

// decisionOf is the call's decision as the layers so far left it.
func (r *sysResolved) decisionOf(name string) (sysVerdict, string, bool) {
	if b, ok := r.names[name]; ok && b.explicit {
		return b.base, b.o.Layer, true
	}
	return r.def, r.defO.Layer, false
}

func (r *sysResolved) entry(name string) *sysByName {
	b := r.names[name]
	if b == nil {
		b = &sysByName{base: r.def, o: r.defO}
		r.names[name] = b
	}
	return b
}

// SyscallEntry is one checked entry of a layer: what it is, what it does,
// and whether it loosens (allows what was denied).
type SyscallEntry struct {
	Layer int    `json:"layer"`
	Kind  string `json:"kind"` // "override" or "addition"
	Name  string `json:"name"`
	// Rule is set for an argument rule's entry.
	Rule  *SyscallRule `json:"rule,omitempty"`
	Was   string       `json:"was"`
	WasBy string       `json:"was_by"`
	Now   string       `json:"now"`
	// Loosens: the entry allows calls that were denied (an override toward
	// allow, an addition that allows what the default denies, an allow
	// rule on a denied call). Only the box's owner may add one to a live
	// box (OpSyscallsLoosen); an exec's own layers may not.
	Loosens bool `json:"loosens,omitempty"`
}

// SyscallCheck is what Check found: every layer entry classified, and the
// names each arch does not have (reported, never fatal: a lima guest is
// arm64, and x86's iopl is not a call there).
type SyscallCheck struct {
	Entries   []SyscallEntry      `json:"entries,omitempty"`
	NotOnArch map[string][]string `json:"not_on_arch,omitempty"`
	Loosens   bool                `json:"loosens,omitempty"`
}

// sysArches are the arch names a filter is compiled for (AUDIT_ARCH's).
var sysArches = []string{"x86_64", "aarch64"}

// sysTable is arch's name → number table, nil for an arch not built.
func sysTable(arch string) map[string]uint32 {
	switch arch {
	case "x86_64":
		return sysTabX8664
	case "aarch64":
		return sysTabAArch64
	}
	return nil
}

// sysArchOf is a GOARCH's filter arch ("" when none is built for it).
func sysArchOf(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return ""
}

func knownSyscall(name string) bool {
	_, a := sysTabX8664[name]
	_, b := sysTabAArch64[name]
	return a || b
}

// sysIntArgs are the calls an argument rule may name, and which of their
// arguments are integers in a register on both arches (never a pointer).
// A rule anywhere else is refused: a filter reading a pointer's VALUE
// would be checking an address, and clone3's flags are only behind one.
var sysIntArgs = map[string][]int{
	"clone":       {0}, // flags (x86_64 and aarch64 both: arg 0)
	"unshare":     {0}, // flags
	"setns":       {1}, // nstype
	"socket":      {0, 1, 2},
	"personality": {0},
	"prctl":       {0},
	"ioctl":       {1}, // request
	"fcntl":       {1}, // cmd
	"kill":        {1}, // sig
	"mmap":        {2, 3},
	"mprotect":    {2},
	"ptrace":      {0}, // request
	"keyctl":      {0}, // operation
	"bpf":         {0}, // cmd
}

// sysBootstrap are the calls every box process needs to start and end
// under the filter: the trampoline hands the listener over with sendmsg
// (a trapped sendmsg would wait on the listener it is handing over),
// parks its thread on futex if the runtime preempts it there, returns
// from a signal with rt_sigreturn, and then execve's the command; exit and
// exit_group end every process. A policy that denies or rules on one is
// refused: nothing could start, or a start could hang.
var sysBootstrap = []string{"execve", "sendmsg", "rt_sigreturn", "futex", "exit", "exit_group"}

// Check validates p: its preset and mode, every layer's reason and names
// (known on some arch), each entry's kind against what the layers below
// decided, no entry that changes nothing, rules only on register
// arguments, and the merged result: clone3 is ENOSYS wherever clone has a
// rule, and the bootstrap calls stay allowed.
func (p SyscallPolicy) Check() (SyscallCheck, error) {
	_, ck, err := p.resolve()
	return ck, err
}

func (p SyscallPolicy) resolve() (*sysResolved, SyscallCheck, error) {
	var ck SyscallCheck
	switch p.Mode {
	case "", SysEnforce, SysObserve:
	default:
		return nil, ck, fmt.Errorf("isolation: syscall mode %q is not one (enforce, observe)", p.Mode)
	}
	base, err := presetResolved(p.Preset)
	if err != nil {
		return nil, ck, err
	}
	r := base.clone()
	r.policy = p
	for i, l := range p.Layers {
		es, err := r.applyLayer(i, l)
		if err != nil {
			return nil, ck, err
		}
		ck.Entries = append(ck.Entries, es...)
	}
	for _, e := range ck.Entries {
		ck.Loosens = ck.Loosens || e.Loosens
	}
	if err := r.checkMerged(); err != nil {
		return nil, ck, err
	}
	for _, arch := range sysArches {
		if miss := r.notOnArch(arch); len(miss) > 0 {
			if ck.NotOnArch == nil {
				ck.NotOnArch = map[string][]string{}
			}
			ck.NotOnArch[arch] = miss
		}
	}
	return r, ck, nil
}

// notOnArch is the names r decides that arch has no call for.
func (r *sysResolved) notOnArch(arch string) []string {
	tab := sysTable(arch)
	var out []string
	for n := range r.names {
		if _, ok := tab[n]; !ok {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (r *sysResolved) applyLayer(i int, l SyscallLayer) ([]SyscallEntry, error) {
	where := fmt.Sprintf("isolation: syscall layer %d", i)
	if strings.TrimSpace(l.Reason) == "" {
		return nil, fmt.Errorf("%s: a layer needs a reason", where)
	}
	if l.Override.empty() && l.Add.empty() {
		return nil, fmt.Errorf("%s (%s): no entries", where, l.Reason)
	}
	label := fmt.Sprintf("layer %d", i)
	seen := map[string]bool{}
	var out []SyscallEntry
	for _, part := range []struct {
		kind string
		set  SyscallSet
	}{{"override", l.Override}, {"addition", l.Add}} {
		lists := []struct {
			names []string
			a     SyscallAction
		}{{part.set.Allow, SysAllow}, {part.set.Deny, SysDeny}, {part.set.ENOSYS, SysENOSYS}}
		if part.set.Errno != 0 && len(part.set.Deny) == 0 {
			return nil, fmt.Errorf("%s: %s errno %d with no deny entry", where, part.kind, part.set.Errno)
		}
		if part.set.Errno < 0 || part.set.Errno > 4095 {
			return nil, fmt.Errorf("%s: errno %d is not one (1..4095)", where, part.set.Errno)
		}
		for _, ls := range lists {
			for _, name := range ls.names {
				if !knownSyscall(name) {
					return nil, fmt.Errorf("%s: %q is not a system call on x86_64 or aarch64", where, name)
				}
				if seen[name] {
					return nil, fmt.Errorf("%s: %s is named twice", where, name)
				}
				seen[name] = true
				now := verdictOf(ls.a, part.set.Errno)
				was, wasBy, explicit := r.decisionOf(name)
				kind := "addition"
				if explicit {
					kind = "override"
				}
				if kind != part.kind {
					if explicit {
						return nil, fmt.Errorf("%s: %s is decided by %s (%s): changing it is an override, not an addition", where, name, wasBy, was)
					}
					return nil, fmt.Errorf("%s: %s is left to the default (%s): deciding it is an addition, not an override", where, name, was)
				}
				if now == was {
					return nil, fmt.Errorf("%s: %s %s changes nothing (%s already decides %s)", where, kind, name, wasBy, was)
				}
				b := r.entry(name)
				o := sysOrigin{Layer: label, Kind: kind, Reason: l.Reason}
				if explicit {
					w := was
					o.Was, o.WasBy = &w, wasBy
				}
				b.base, b.o, b.explicit = now, o, true
				out = append(out, SyscallEntry{Layer: i, Kind: kind, Name: name, Was: was.String(), WasBy: wasBy, Now: now.String(),
					Loosens: was.denies() && !now.denies()})
			}
		}
		for _, ru := range part.set.Rules {
			e, err := r.applyRule(where, label, i, part.kind, l.Reason, ru)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
	}
	return out, nil
}

func checkRule(where string, ru SyscallRule) error {
	if !knownSyscall(ru.Name) {
		return fmt.Errorf("%s: rule on %q: not a system call on x86_64 or aarch64", where, ru.Name)
	}
	args, ok := sysIntArgs[ru.Name]
	if !ok || !slices.Contains(args, ru.Arg) {
		return fmt.Errorf("%s: rule on %s arg %d: not an integer argument a filter can read (rules may name %s)", where, ru.Name, ru.Arg, ruleable())
	}
	if ru.MaskSet == 0 {
		return fmt.Errorf("%s: rule on %s: mask_set is 0 (it would match nothing)", where, ru.Name)
	}
	switch ru.Action {
	case SysAllow, SysDeny, SysENOSYS:
	default:
		return fmt.Errorf("%s: rule on %s: action %q is not one (allow, deny, enosys)", where, ru.Name, ru.Action)
	}
	if ru.Errno != 0 && (ru.Action != SysDeny || ru.Errno < 0 || ru.Errno > 4095) {
		return fmt.Errorf("%s: rule on %s: errno %d only with a deny, 1..4095", where, ru.Name, ru.Errno)
	}
	return nil
}

func ruleable() string {
	var ks []string
	for k, v := range sysIntArgs {
		ks = append(ks, fmt.Sprintf("%s%v", k, v))
	}
	sort.Strings(ks)
	return strings.Join(ks, " ")
}

func (r *sysResolved) applyRule(where, label string, i int, kind, reason string, ru SyscallRule) (SyscallEntry, error) {
	if err := checkRule(where, ru); err != nil {
		return SyscallEntry{}, err
	}
	b := r.entry(ru.Name)
	now := verdictOf(ru.Action, ru.Errno)
	ru.Errno = now.Errno
	o := sysOrigin{Layer: label, Kind: kind, Reason: cmpOr(ru.Reason, reason)}
	idx := slices.IndexFunc(b.rules, func(x sysRuleR) bool { return x.Arg == ru.Arg && x.MaskSet == ru.MaskSet })
	e := SyscallEntry{Layer: i, Kind: kind, Name: ru.Name, Now: now.String()}
	rc := ru
	e.Rule = &rc
	if idx >= 0 {
		old := b.rules[idx]
		was := verdictOf(old.Action, old.Errno)
		if kind != "override" {
			return e, fmt.Errorf("%s: the rule on %s arg %d mask %#x is %s's (%s): changing it is an override, not an addition", where, ru.Name, ru.Arg, ru.MaskSet, old.o.Layer, was)
		}
		if was == now {
			return e, fmt.Errorf("%s: override of the rule on %s arg %d mask %#x changes nothing (%s)", where, ru.Name, ru.Arg, ru.MaskSet, was)
		}
		o.Was, o.WasBy = &was, old.o.Layer
		b.rules[idx] = sysRuleR{SyscallRule: ru, o: o}
		e.Was, e.WasBy, e.Loosens = was.String(), old.o.Layer, was.denies() && !now.denies()
		return e, nil
	}
	if kind != "addition" {
		return e, fmt.Errorf("%s: no layer below has a rule on %s arg %d mask %#x: adding one is an addition, not an override", where, ru.Name, ru.Arg, ru.MaskSet)
	}
	if now == b.base {
		return e, fmt.Errorf("%s: addition of a rule on %s that decides what its base already does (%s) changes nothing", where, ru.Name, b.base)
	}
	b.rules = append(b.rules, sysRuleR{SyscallRule: ru, o: o})
	e.Was, e.WasBy = b.base.String(), b.o.Layer
	// An allow rule appended after a call's rules carves allowed calls out
	// of a denied base: it loosens. Under an allowed base it changes
	// nothing a first-match could reach, and is refused above.
	e.Loosens = b.base.denies() && !now.denies()
	return e, nil
}

// checkMerged is the whole policy's rules: what no layer may leave.
func (r *sysResolved) checkMerged() error {
	for _, n := range sysBootstrap {
		v, by, _ := r.decisionOf(n)
		if v.denies() {
			return fmt.Errorf("isolation: syscall policy: %s denies %s, which every box process needs to start or end (%s)", by, n, strings.Join(sysBootstrap, ", "))
		}
		if b := r.names[n]; b != nil && len(b.rules) > 0 {
			return fmt.Errorf("isolation: syscall policy: a rule on %s (%s), which every box process needs to start or end", n, b.rules[0].o.Layer)
		}
	}
	if b := r.names["clone"]; b != nil && len(b.rules) > 0 {
		// clone3 takes its flags in a struct behind a pointer: a filter
		// cannot read them, so a clone3 that runs bypasses every clone
		// rule. ENOSYS (never EPERM) sends glibc and Go back to clone.
		if v, by, _ := r.decisionOf("clone3"); v.Action != SysENOSYS {
			return fmt.Errorf("isolation: syscall policy: clone has an argument rule (%s) and clone3 is %s by %s: clone3's flags are behind a pointer, so it must be enosys wherever clone is ruled", b.rules[0].o.Layer, v, by)
		}
	}
	return nil
}

// SyscallPolicyOn returns p with layers appended: what an exec's own
// layers (ExecSpec.Syscalls) make of its box's policy. A box with none is
// open.
func syscallsWith(p *SyscallPolicy, layers []SyscallLayer) SyscallPolicy {
	var out SyscallPolicy
	if p != nil {
		out = *p
		out.Layers = slices.Clone(p.Layers)
	} else {
		out.Preset = SysPresetOpen
	}
	out.Layers = append(out.Layers, layers...)
	return out
}

// tightenOnly checks layers added on top of base and refuses any entry
// that loosens: an exec's own layers, and a live box's layers added by
// anyone who is not its owner.
func tightenOnly(base *SyscallPolicy, layers []SyscallLayer) (SyscallPolicy, error) {
	p := syscallsWith(base, layers)
	ck, err := p.Check()
	if err != nil {
		return SyscallPolicy{}, err
	}
	first := len(p.Layers) - len(layers)
	for _, e := range ck.Entries {
		if e.Layer >= first && e.Loosens {
			return SyscallPolicy{}, fmt.Errorf("isolation: syscall layer %d loosens the box's filter (%s %s: %s → %s): only the box's owner may (OpSyscallsLoosen): %w",
				e.Layer, e.Kind, e.Name, e.Was, e.Now, ErrDenied)
		}
	}
	return p, nil
}

// goarchHere is this process's GOARCH (a var: a test explains another's).
var goarchHere = func() string { return runtime.GOARCH }

// SyscallEvent is one deduplicated denial (sys.denied, enforce) or would-
// be denial (sys.would-deny, observe): per exec, per call (and rule), per
// argv[0], with how often and when. A foreign-ABI call is never one: it
// is ENOSYS in the kernel and never reaches the listener.
type SyscallEvent struct {
	Syscall string `json:"syscall"`
	Nr      uint32 `json:"nr"`
	// Flag, Arg and Mask are set when an argument rule decided: "the
	// sandbox denied unshare(CLONE_NEWUSER)".
	Flag string `json:"flag,omitempty"`
	Arg  int    `json:"arg,omitempty"`
	Mask uint64 `json:"mask,omitempty"`
	// Action is the policy's; Errno what the call returned (0 in observe:
	// it ran).
	Action SyscallAction `json:"action"`
	Errno  int           `json:"errno"`
	// WouldErrno is what enforce returns for the call under the policy
	// (ENOSYS, EPERM, a rule's errno), in both modes: an observe run's
	// Errno is 0 (the call ran), and what a caller does when the call
	// fails depends on which errno it gets (most fall back on ENOSYS, few
	// on EPERM). 0 for a call the policy does not deny.
	WouldErrno int         `json:"would_errno,omitempty"`
	Mode       SyscallMode `json:"mode"`
	// Layer is who decided ("preset balanced", "layer 2").
	Layer string `json:"layer"`
	// Argv0 and PID are the process's (the last one seen), Exec the exec
	// (or job) it belongs to: the exec whose filter trapped it.
	Argv0 string    `json:"argv0"`
	PID   int       `json:"pid"`
	Exec  string    `json:"exec"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// RecordSeq is the event's place in the box's record: the host's
	// barrier (an exec's Wait returns once OnEvent has seen it).
	RecordSeq int64 `json:"record_seq,omitempty"`
}

// What names the denial for a person: "unshare(CLONE_NEWUSER)".
func (e SyscallEvent) What() string {
	if e.Flag != "" {
		return e.Syscall + "(" + e.Flag + ")"
	}
	return e.Syscall
}
