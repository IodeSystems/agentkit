package isolation

// The host's side of a box's system-call filter (design §18).

import "fmt"

// gpuProfilingReason is the layer a GPUProfiling box's policy gets.
const gpuProfilingReason = "Spec.GPUProfiling: nsys and ncu read the card's counters through perf_event_open"

// effectiveSyscalls is the policy a box with spec runs: spec's, plus,
// with GPUProfiling, a layer allowing perf_event_open (an override where
// a preset denies it, an addition under paranoid's default; nothing where
// it is allowed already). nil stays nil: no filter.
func effectiveSyscalls(p *SyscallPolicy, spec Spec) (*SyscallPolicy, error) {
	if p == nil {
		return nil, nil
	}
	r, _, err := p.resolve()
	if err != nil {
		return nil, err
	}
	out := *p
	out.Layers = append([]SyscallLayer(nil), p.Layers...)
	if spec.GPUProfiling {
		if v, _, explicit := r.decisionOf("perf_event_open"); v.denies() {
			l := SyscallLayer{Reason: gpuProfilingReason}
			if explicit {
				l.Override.Allow = []string{"perf_event_open"}
			} else {
				l.Add.Allow = []string{"perf_event_open"}
			}
			out.Layers = append(out.Layers, l)
			if _, err := out.Check(); err != nil {
				return nil, fmt.Errorf("isolation: Spec.Syscalls with GPUProfiling: %w", err)
			}
		}
	}
	return &out, nil
}

// EffectiveSyscalls is the policy a box acquired with spec runs (Explain
// it to see what the box gets), nil when spec has none.
func EffectiveSyscalls(spec Spec) (*SyscallPolicy, error) { return effectiveSyscalls(spec.Syscalls, spec) }
