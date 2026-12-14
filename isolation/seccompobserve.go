package isolation

// The least-privilege cycle's step (design §18): run the workload under
// observe with a STRICT policy (paranoid, usually), collect what it would
// have been denied, and propose a layer that allows exactly that. The
// result is the strict policy plus one reviewable layer, never a rewritten
// preset: a model or a person reads what the layer allows and why (the
// counts), and the diff against the policy the box runs today names every
// allow the proposal drops.
//
// One run under-observes: a test that skips a branch never calls what the
// branch calls, and a profile tightened on it fails the next run. So the
// proposal takes SEVERAL runs and allows the union of what any of them
// needed; how many runs is the caller's evidence, and Runs records it.
// Deterministic: the same events in any order give the same layer, byte
// for byte (sorted names, counts summed).

import (
	"fmt"
	"sort"
	"strings"
)

// SyscallProposal is ProposeSyscalls's answer.
type SyscallProposal struct {
	// Policy is the observed policy with Layer on top, in enforce: what to
	// run next. Layer is nil when the runs needed nothing beyond it.
	Policy SyscallPolicy `json:"policy"`
	Layer  *SyscallLayer `json:"layer,omitempty"`
	// Entries is Layer's entries as Check classifies them.
	Entries []SyscallEntry `json:"entries,omitempty"`
	// Changes is the current policy against Policy, call by call, each
	// with how often the runs saw it (-1: not measured, an allowed call
	// never reaches the listener). Every allow the proposal drops is here,
	// marked Tightens.
	Changes []SyscallChange `json:"changes,omitempty"`
	Runs    int             `json:"runs"`
}

type sysSeen struct {
	name  string
	flag  string
	arg   int
	mask  uint64
	count int
	// errno is what enforce returned for it (SyscallEvent.WouldErrno): the
	// reason a reader can weigh, "io_uring_setup (ENOSYS)" being a call
	// most callers fall back from. The highest seen, for determinism.
	errno int
}

// ProposeSyscalls proposes observed plus a layer allowing every call the
// runs (each the sys.would-deny events of one observe run under observed,
// on arch) would have been denied, and diffs it against current.
func ProposeSyscalls(current, observed SyscallPolicy, arch string, runs [][]SyscallEvent) (SyscallProposal, error) {
	if len(runs) == 0 {
		return SyscallProposal{}, fmt.Errorf("isolation: a proposal needs at least one observation run")
	}
	r, _, err := observed.resolve()
	if err != nil {
		return SyscallProposal{}, err
	}
	pr, err := r.profile(arch)
	if err != nil {
		return SyscallProposal{}, err
	}
	seen := map[string]*sysSeen{}
	byName := map[string]int{}
	for _, run := range runs {
		for _, ev := range run {
			if ev.Mode != "" && ev.Mode != SysObserve {
				return SyscallProposal{}, fmt.Errorf("isolation: a %s event (%s) in an observation run: propose from observe runs, which saw what the workload needs", ev.Mode, ev.What())
			}
			if _, ok := sysTable(arch)[ev.Syscall]; !ok {
				return SyscallProposal{}, fmt.Errorf("isolation: observed %q, not a call on %s", ev.Syscall, arch)
			}
			k := ev.Syscall + "\x00" + ev.Flag + fmt.Sprintf("\x00%d\x00%d", ev.Arg, ev.Mask)
			s := seen[k]
			if s == nil {
				s = &sysSeen{name: ev.Syscall, flag: ev.Flag, arg: ev.Arg, mask: ev.Mask}
				seen[k] = s
			}
			n := ev.Count
			if n < 1 {
				n = 1
			}
			s.count += n
			s.errno = max(s.errno, ev.WouldErrno)
			byName[ev.Syscall] += n
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var layer SyscallLayer
	var why []string
	for _, k := range keys {
		s := seen[k]
		what := s.name
		if s.mask != 0 {
			what += "(" + ruleMask(s.flag, s.mask) + ")"
		}
		w := fmt.Sprintf("%s x%d", what, s.count)
		if s.errno != 0 {
			w += " (enforce: " + errnoName(s.errno) + ")"
		}
		why = append(why, w)
		if s.mask != 0 {
			// A rule decided: its override to allow, the call's base kept.
			b := r.names[s.name]
			if b == nil || !containsRule(b.rules, s.arg, s.mask) {
				return SyscallProposal{}, fmt.Errorf("isolation: observed %s, and %s has no such rule: the runs were not under this policy", what, observed.Label())
			}
			layer.Override.Rules = append(layer.Override.Rules, SyscallRule{Name: s.name, Arg: s.arg, MaskSet: s.mask, Flag: s.flag, Action: SysAllow,
				Reason: fmt.Sprintf("observed %d time(s) in %d run(s)", s.count, len(runs))})
			continue
		}
		v, _, explicit := r.decisionOf(s.name)
		if !v.denies() {
			return SyscallProposal{}, fmt.Errorf("isolation: observed %s, which %s allows: the runs were not under this policy", s.name, observed.Label())
		}
		if explicit {
			layer.Override.Allow = append(layer.Override.Allow, s.name)
		} else {
			layer.Add.Allow = append(layer.Add.Allow, s.name)
		}
	}
	out := SyscallProposal{Runs: len(runs)}
	out.Policy = observed
	out.Policy.Mode = SysEnforce
	out.Policy.Layers = append([]SyscallLayer(nil), observed.Layers...)
	if len(keys) > 0 {
		layer.Reason = fmt.Sprintf("observed under %s in %d run(s): %s", observed.Preset, len(runs), strings.Join(why, ", "))
		out.Layer = &layer
		out.Policy.Layers = append(out.Policy.Layers, layer)
		ck, err := out.Policy.Check()
		if err != nil {
			return SyscallProposal{}, err
		}
		for _, e := range ck.Entries {
			if e.Layer == len(out.Policy.Layers)-1 {
				out.Entries = append(out.Entries, e)
			}
		}
	}
	a, err := current.Explain(arch)
	if err != nil {
		return SyscallProposal{}, err
	}
	b, err := out.Policy.Explain(arch)
	if err != nil {
		return SyscallProposal{}, err
	}
	if out.Changes, err = DiffSyscalls(a, b); err != nil {
		return SyscallProposal{}, err
	}
	for i := range out.Changes {
		c := &out.Changes[i]
		// Measured when the observed policy trapped it (denied there, so
		// every use reached the listener): its count, 0 included.
		if d := pr.decide(pr.audit, c.Nr, [6]uint64{}); d.v.denies() || len(pr.calls[c.Nr].rules) > 0 {
			c.Observed = byName[c.Name]
		}
	}
	return out, nil
}

func containsRule(rs []sysRuleR, arg int, mask uint64) bool {
	for _, r := range rs {
		if r.Arg == arg && r.MaskSet == mask {
			return true
		}
	}
	return false
}
