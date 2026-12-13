package isolation

// A policy compiled to one arch's classic BPF, the program
// seccomp(SECCOMP_SET_MODE_FILTER) takes. Pure Go on the standard library
// (no libseccomp: the module takes no third-party code, and a cgo library
// in a box agent is a toolchain the agent's host may not have), built and
// tested on every OS: a macOS host compiles its lima guest's program.
//
// The program, in order:
//
//  1. The ABI check. seccomp_data.arch must be the box's own AUDIT_ARCH;
//     on x86_64 the call number must also be below the x32 bit
//     (0x40000000). Anything else (int 0x80's i386 table, x32) gets
//     ENOSYS, in BOTH modes and in every preset, open included: its
//     numbers mean other calls (i386's 11 is execve, x86_64's is munmap),
//     so a profile of x86_64 numbers says nothing about it, and allowing
//     it would bypass every entry. It is never sent to the listener: the
//     agent decides by the native table, which would name the wrong call.
//  2. A binary search on the call number over the calls the policy
//     decides unlike its default: O(log n) compares, so an allowlist of
//     three hundred calls costs an allowed call about nine.
//  3. Per call, its argument rules in order (first match decides: the
//     argument's low and high words each tested against the mask), then
//     its base decision; every call not in the search gets the default.
//
// An allow is SECCOMP_RET_ALLOW: the call never leaves the kernel. A
// denial is SECCOMP_RET_USER_NOTIF when the kernel has user notification
// (the agent answers: the errno, or continue in observe), else, in
// enforce only, SECCOMP_RET_ERRNO with the errno (no per-call report:
// nobody is told). The listener never answers an ALLOW: notify-and-
// continue is only observe's, because with a pointer argument the call
// runs on memory the process can change after the listener looked (the
// kernel's own documentation calls it unsafe for decisions), and an allow
// decided in the kernel needs no answer at all.

import (
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
)

// Classic BPF opcodes (linux/filter.h) and seccomp's return values
// (linux/seccomp.h).
const (
	bpfLdWAbs = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJgeK   = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	bpfJsetK  = 0x45 // BPF_JMP | BPF_JSET | BPF_K
	bpfJa     = 0x05 // BPF_JMP | BPF_JA
	bpfRetK   = 0x06 // BPF_RET | BPF_K

	secRetKillProcess = 0x80000000
	secRetErrno       = 0x00050000
	secRetUserNotif   = 0x7fc00000
	secRetAllow       = 0x7fff0000
	secRetActionFull  = 0xffff0000
	secRetData        = 0x0000ffff

	// x32's calls are x86_64's table with this bit set.
	x32SyscallBit = 0x40000000

	auditArchX8664   = 0xc000003e
	auditArchAArch64 = 0xc00000b7
	auditArchI386    = 0x40000003

	// bpfMaxInsns is the kernel's BPF_MAXINSNS.
	bpfMaxInsns = 4096

	// seccomp_data's offsets: nr, arch, instruction pointer, args.
	secDataNr   = 0
	secDataArch = 4
	secDataArgs = 16
)

func auditArch(arch string) uint32 {
	switch arch {
	case "x86_64":
		return auditArchX8664
	case "aarch64":
		return auditArchAArch64
	}
	return 0
}

// bpfInsn is struct sock_filter.
type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// sysCall is one call's decision on an arch.
type sysCall struct {
	name  string
	base  sysVerdict
	o     sysOrigin
	rules []sysRuleR
}

// sysProfile is a resolved policy on one arch, by number: what the BPF is
// compiled from and what the listener decides by (the same data, so the
// kernel's verdict and the agent's answer cannot disagree).
type sysProfile struct {
	arch   string
	audit  uint32
	mode   SyscallMode
	def    sysVerdict
	defO   sysOrigin
	calls  map[uint32]sysCall // every native call
	policy SyscallPolicy
	// notOnArch is the names the policy decides that this arch lacks.
	notOnArch []string
}

func (r *sysResolved) profile(arch string) (*sysProfile, error) {
	tab := sysTable(arch)
	if tab == nil {
		return nil, fmt.Errorf("isolation: no system-call table for arch %q (%v)", arch, sysArches)
	}
	p := &sysProfile{arch: arch, audit: auditArch(arch), mode: r.policy.mode(), def: r.def, defO: r.defO,
		calls: map[uint32]sysCall{}, policy: r.policy, notOnArch: r.notOnArch(arch)}
	for name, nr := range tab {
		c := sysCall{name: name, base: r.def, o: r.defO}
		if b := r.names[name]; b != nil {
			if b.explicit {
				c.base, c.o = b.base, b.o
			}
			c.rules = b.rules
		}
		p.calls[nr] = c
	}
	return p, nil
}

// syscallProfile resolves p for arch.
func syscallProfile(p SyscallPolicy, arch string) (*sysProfile, error) {
	r, _, err := p.resolve()
	if err != nil {
		return nil, err
	}
	return r.profile(arch)
}

// sysDecision is what the profile decides for one call.
type sysDecision struct {
	nr      uint32
	name    string // "" for a number this arch's table has no name for
	v       sysVerdict
	rule    *sysRuleR
	foreign bool // a non-native ABI
}

// decide is the call's decision: the Go twin of the BPF (the listener's
// answer, and the tests' oracle for the program).
func (p *sysProfile) decide(arch uint32, nr uint32, args [6]uint64) sysDecision {
	if arch != p.audit || (p.audit == auditArchX8664 && nr >= x32SyscallBit) {
		return sysDecision{nr: nr, v: sysVerdict{Action: SysENOSYS, Errno: linuxENOSYS}, foreign: true}
	}
	c, ok := p.calls[nr]
	if !ok {
		return sysDecision{nr: nr, v: p.def}
	}
	for i := range c.rules {
		ru := &c.rules[i]
		if args[ru.Arg]&ru.MaskSet != 0 {
			return sysDecision{nr: nr, name: c.name, v: verdictOf(ru.Action, ru.Errno), rule: ru}
		}
	}
	return sysDecision{nr: nr, name: c.name, v: c.base}
}

// ---- the assembler -------------------------------------------------

// bpfOp is an instruction with symbolic targets: jt and jf are label
// ids, -1 for the next instruction; a label op (isLabel) emits nothing.
type bpfOp struct {
	code    uint16
	k       uint32
	jt, jf  int
	isLabel bool
	label   int
}

type bpfAsm struct {
	ops    []bpfOp
	labels int
}

func (a *bpfAsm) newLabel() int { a.labels++; return a.labels }
func (a *bpfAsm) mark(l int)    { a.ops = append(a.ops, bpfOp{isLabel: true, label: l}) }
func (a *bpfAsm) ld(off uint32) {
	a.ops = append(a.ops, bpfOp{code: bpfLdWAbs, k: off, jt: -1, jf: -1})
}
func (a *bpfAsm) ret(k uint32) { a.ops = append(a.ops, bpfOp{code: bpfRetK, k: k, jt: -1, jf: -1}) }
func (a *bpfAsm) ja(l int)     { a.ops = append(a.ops, bpfOp{code: bpfJa, jt: l, jf: -1}) }
func (a *bpfAsm) jmp(code uint16, k uint32, jt, jf int) {
	a.ops = append(a.ops, bpfOp{code: code, k: k, jt: jt, jf: jf})
}

// assemble resolves the labels. A conditional jump reaches at most 255
// instructions ahead: one that would go further is relaxed into a jump to
// an unconditional JA (32-bit offset) placed right after it, and the
// whole is resolved again until every offset fits.
func (a *bpfAsm) assemble() ([]bpfInsn, error) {
	for {
		pos := map[int]int{}
		n := 0
		for _, o := range a.ops {
			if o.isLabel {
				pos[o.label] = n
				continue
			}
			n++
		}
		if n > bpfMaxInsns {
			return nil, fmt.Errorf("isolation: the filter is %d instructions (the kernel takes %d)", n, bpfMaxInsns)
		}
		off := func(at, l int) int {
			if l < 0 {
				return 0
			}
			return pos[l] - at - 1
		}
		var out []bpfInsn
		relaxed := false
		at := 0
		for i := 0; i < len(a.ops); i++ {
			o := a.ops[i]
			if o.isLabel {
				continue
			}
			switch o.code {
			case bpfJa:
				out = append(out, bpfInsn{Code: o.code, K: uint32(off(at, o.jt))})
			case bpfJeqK, bpfJgeK, bpfJsetK:
				t, f := off(at, o.jt), off(at, o.jf)
				if t < 0 || f < 0 {
					return nil, fmt.Errorf("isolation: filter: a backward jump at %d", at)
				}
				if t > 255 || f > 255 {
					// "Next" moves once JAs follow the jump: name it first.
					jt, jf := o.jt, o.jf
					if jt < 0 || jf < 0 {
						nx := a.newLabel()
						a.ops = slices.Insert(a.ops, i+1, bpfOp{isLabel: true, label: nx})
						if jt < 0 {
							jt = nx
						}
						if jf < 0 {
							jf = nx
						}
					}
					la, lb := a.newLabel(), a.newLabel()
					repl := []bpfOp{{code: o.code, k: o.k, jt: la, jf: lb},
						{isLabel: true, label: la}, {code: bpfJa, jt: jt, jf: -1},
						{isLabel: true, label: lb}, {code: bpfJa, jt: jf, jf: -1}}
					a.ops = slices.Concat(a.ops[:i], repl, a.ops[i+1:])
					relaxed = true
				}
				out = append(out, bpfInsn{Code: o.code, K: o.k, Jt: uint8(t), Jf: uint8(f)})
			default:
				out = append(out, bpfInsn{Code: o.code, K: o.k})
			}
			if relaxed {
				break
			}
			at++
		}
		if !relaxed {
			return out, nil
		}
	}
}

// ---- the compiler --------------------------------------------------

// compile is p's program. notify: the kernel has user notification (each
// denial goes to the listener); without it a denial is its errno in the
// kernel, and observe cannot be compiled (a "would deny" nobody is told
// about is a denial).
func (p *sysProfile) compile(notify bool) ([]bpfInsn, error) {
	if p.mode == SysObserve && !notify {
		return nil, &UnavailableError{Kind: "seccomp", Reason: "observe needs seccomp user notification (Linux 5.5+); this kernel has none"}
	}
	retOf := func(v sysVerdict) uint32 {
		if v.Action == SysAllow {
			return secRetAllow
		}
		if notify {
			return secRetUserNotif
		}
		return secRetErrno | uint32(v.Errno)&secRetData
	}
	a := &bpfAsm{}
	foreign := a.newLabel()
	dflt := a.newLabel()
	a.ld(secDataArch)
	a.jmp(bpfJeqK, p.audit, -1, foreign)
	a.ld(secDataNr)
	if p.audit == auditArchX8664 {
		a.jmp(bpfJgeK, x32SyscallBit, foreign, -1)
	}
	// The calls whose decision is not the default's return.
	var nrs []uint32
	for nr, c := range p.calls {
		if len(c.rules) > 0 || retOf(c.base) != retOf(p.def) {
			nrs = append(nrs, nr)
		}
	}
	sort.Slice(nrs, func(i, j int) bool { return nrs[i] < nrs[j] })
	// One shared return per distinct verdict, one block per ruled call.
	rets := map[uint32]int{}
	retLabel := func(k uint32) int {
		if l, ok := rets[k]; ok {
			return l
		}
		l := a.newLabel()
		rets[k] = l
		return l
	}
	blocks := map[uint32]int{}
	target := func(nr uint32) int {
		c := p.calls[nr]
		if len(c.rules) == 0 {
			return retLabel(retOf(c.base))
		}
		l := a.newLabel()
		blocks[nr] = l
		return l
	}
	var search func(ns []uint32)
	search = func(ns []uint32) {
		if len(ns) <= 3 {
			for _, nr := range ns {
				a.jmp(bpfJeqK, nr, target(nr), -1)
			}
			a.ja(dflt)
			return
		}
		mid := len(ns) / 2
		right := a.newLabel()
		a.jmp(bpfJgeK, ns[mid], right, -1)
		search(ns[:mid])
		a.mark(right)
		search(ns[mid:])
	}
	search(nrs)
	var ruled []uint32
	for nr := range blocks {
		ruled = append(ruled, nr)
	}
	sort.Slice(ruled, func(i, j int) bool { return ruled[i] < ruled[j] })
	for _, nr := range ruled {
		c := p.calls[nr]
		a.mark(blocks[nr])
		for _, ru := range c.rules {
			k := retLabel(retOf(verdictOf(ru.Action, ru.Errno)))
			lo, hi := uint32(ru.MaskSet), uint32(ru.MaskSet>>32)
			off := uint32(secDataArgs + 8*ru.Arg)
			if lo != 0 {
				a.ld(off)
				a.jmp(bpfJsetK, lo, k, -1)
			}
			if hi != 0 {
				a.ld(off + 4)
				a.jmp(bpfJsetK, hi, k, -1)
			}
		}
		a.ja(retLabel(retOf(c.base)))
	}
	a.mark(dflt)
	a.ret(retOf(p.def))
	a.mark(foreign)
	a.ret(secRetErrno | linuxENOSYS)
	var ks []uint32
	for k := range rets {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	for _, k := range ks {
		a.mark(rets[k])
		a.ret(k)
	}
	return a.assemble()
}

// bpfBytes is the program as struct sock_filter[] in host byte order
// (both arches built are little-endian).
func bpfBytes(prog []bpfInsn) []byte {
	b := make([]byte, 8*len(prog))
	for i, in := range prog {
		binary.LittleEndian.PutUint16(b[8*i:], in.Code)
		b[8*i+2], b[8*i+3] = in.Jt, in.Jf
		binary.LittleEndian.PutUint32(b[8*i+4:], in.K)
	}
	return b
}

func bpfFromBytes(b []byte) ([]bpfInsn, error) {
	if len(b)%8 != 0 || len(b) == 0 || len(b)/8 > bpfMaxInsns {
		return nil, fmt.Errorf("isolation: a filter of %d bytes", len(b))
	}
	out := make([]bpfInsn, len(b)/8)
	for i := range out {
		out[i] = bpfInsn{Code: binary.LittleEndian.Uint16(b[8*i:]), Jt: b[8*i+2], Jf: b[8*i+3], K: binary.LittleEndian.Uint32(b[8*i+4:])}
	}
	return out, nil
}

// bpfRun interprets prog on one seccomp_data: the subset the compiler
// emits. It is the tests' kernel, so every decision is checked on every
// OS without installing a filter (x32 and int 0x80 cannot be issued from
// a Go test, and most kernels lack x32 anyway, answering ENOSYS whatever
// the filter says).
func bpfRun(prog []bpfInsn, arch, nr uint32, args [6]uint64) (uint32, error) {
	var data [64]byte
	binary.LittleEndian.PutUint32(data[0:], nr)
	binary.LittleEndian.PutUint32(data[4:], arch)
	for i, v := range args {
		binary.LittleEndian.PutUint64(data[16+8*i:], v)
	}
	var A uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case bpfLdWAbs:
			if in.K+4 > 64 || in.K%4 != 0 {
				return 0, fmt.Errorf("bpf: load at %d", in.K)
			}
			A = binary.LittleEndian.Uint32(data[in.K:])
		case bpfJa:
			pc += int(in.K)
		case bpfJeqK, bpfJgeK, bpfJsetK:
			var ok bool
			switch in.Code {
			case bpfJeqK:
				ok = A == in.K
			case bpfJgeK:
				ok = A >= in.K
			default:
				ok = A&in.K != 0
			}
			if ok {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfRetK:
			return in.K, nil
		default:
			return 0, fmt.Errorf("bpf: opcode %#x", in.Code)
		}
	}
	return 0, fmt.Errorf("bpf: fell off the end")
}
