package isolation

// Policy and provider resolution (isolation model §2a, Carl 2026-12-12:
// "determine if the available providers exist").
//
// A project or session asks for GUARANTEES, not a kind. Every driver probes
// what it can deliver on this machine (Driver.Probe); Resolve picks the
// first provider that meets every Require, ranked by how many Prefer items
// it meets, then by start cost. Nothing meets Require: fail closed, naming
// each missing guarantee and how to get it (hints.go). The pick misses a
// Prefer that another provider would meet: run, and return a Hint so the
// downgrade is said once, with its fix. A box records the provider and the
// guarantees it was delivered with (BoxInfo.Guarantees): a run under
// landlock is distinguishable from one under bwrap.
//
// Landlock is not a fallback by fiat: it is a provider that meets fewer
// guarantees, used only when the policy's Require allows it.

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Guarantee is one thing an isolation provider promises the code inside.
type Guarantee string

const (
	// GFSWriteScoped: writes only to the tree, tmp and leased paths.
	GFSWriteScoped Guarantee = "fs.write-scoped"
	// GFSHideHostData: the host's data is not visible: /home and $HOME,
	// /run (the daemon's, ssh-agent's, docker's and D-Bus's sockets), /tmp,
	// /mnt, /media, /srv, /var/tmp (aw4's set).
	GFSHideHostData Guarantee = "fs.hide-host-data"
	// GFSGitRO: in the tree's git, hooks, config, refs and every file
	// that tells git where its repository or more config is (the tree's
	// .git file; a linked worktree's commondir, gitdir and config.worktree)
	// are read-only; the object store and a worktree's own gitdir (index,
	// HEAD, logs, per-worktree refs) are read-write. Not covered, and git
	// reads them: the work tree and the index, so submodule checkouts and
	// nested repositories (gitro.go says how a host runs git on a tree a
	// box wrote), and objects/info/alternates (read redirection, no
	// command). Not claimed for a tree whose hooks or config the box can
	// write anyway (core.hooksPath in the tree, a symlinked .git).
	GFSGitRO Guarantee = "fs.git-ro"
	// GCacheNoPoison: no owner's or daemon's cache is written from inside
	// (Go build and module caches, pnpm, XDG cache): the box's writes to a
	// shared cache land in its own overlay upper, or in caches of its own.
	GCacheNoPoison Guarantee = "cache.no-poison"
	// GProcPidNS: the code cannot see or signal host processes.
	GProcPidNS Guarantee = "proc.pid-ns"
	// GProcReap: nothing outlives the call, the engine's death included
	// (group kill, die-with-parent, pid namespace, cgroup.kill, setsid).
	GProcReap Guarantee = "proc.reap"
	// GNetPolicy: network rules are enforced for every protocol (Spec.Network,
	// Spec.Rules).
	GNetPolicy Guarantee = "net.policy"
	// GNetDomains: domain Rules ("github.com", "*.golang.org") are enforced:
	// the box resolves through a filtering resolver of its own and reaches
	// no other; a NEW connect goes only to an address an allowed name
	// resolved to (on the rule's ports, for the record's TTL, floored and
	// capped), never to a private range through one. Probed only where a
	// real box measured it (dnsprobe.go). A name filter, not TLS
	// inspection: an address shared by many names (a CDN's) admits them
	// all (dnsrules.go has the limits).
	GNetDomains Guarantee = "net.domains"
	// GNetTCPPorts: TCP connect and bind are confined to the ports the rules
	// name (landlock ABI 4+). Not net.policy: no address rules, no UDP.
	GNetTCPPorts Guarantee = "net.tcp-ports"
	// GNetBroker: the box's only network is its egress broker routes
	// (Spec.Broker, broker.go): it runs in a network namespace of its own
	// with network none, no allow rule (address, name, box or endpoint),
	// no host port, no use of an endpoint and none exposed, and the
	// broker's listener is on that namespace's loopback (brokerNamespace:
	// never a shared one). Claimed per box, for a Spec that is so, where
	// net.policy is claimed for it (the none it rests on), with
	// net.policy's provenance; its Basis says so. Required by a profile
	// whose network denies unbrokered (v0.51, profile.go).
	GNetBroker Guarantee = "net.broker"
	// GLimitsCgroup: memory, cpu and pids limits apply.
	GLimitsCgroup Guarantee = "limits.cgroup"
	// GEnvClean: the environment starts empty.
	GEnvClean Guarantee = "env.clean"
	// GLinuxSame: the same Linux userland as CI (the host's or an image's).
	GLinuxSame Guarantee = "linux.same"
	// GDevGPU: the box can use its GPUs (Spec.GPUs): nvidia-smi -L inside
	// the box exits 0 and lists every one of them. Claimed per box, only
	// after that check ran in it (gpu.go): never from the probe alone.
	GDevGPU Guarantee = "dev.gpu"
	// GDevGPUScoped: the box sees ONLY its GPUs: no other card's
	// /dev/nvidia<N> node is present or openable in it, and nvidia-smi -L
	// lists exactly the requested cards. Measured per box like dev.gpu;
	// never claimed for "all" (no other card to be scoped from). It is not
	// exclusivity: other boxes and host processes may share the card
	// (Spec.GPUExclusive is that).
	GDevGPUScoped Guarantee = "dev.gpu-scoped"
	// GProcSyscalls: the box's processes run under its system-call filter
	// (Spec.Syscalls, enforce): a canary call the policy denies was denied
	// in the box with the policy's errno and reported by the listener
	// (seccompagent.go). Claimed per box, never for observe (it denies
	// nothing) nor open (it denies nothing native); Basis names the policy
	// (preset, layers, hash of its canonical JSON).
	GProcSyscalls Guarantee = "proc.syscalls"
)

// Provenance is how a guarantee is known (design §7, dun + aw4): a wall
// measured on this machine now is not the same claim as a deployment's
// statement, and a Require is met only by the provenances its policy
// accepts.
type Provenance string

const (
	// Probed: checked here, now, by the provider itself: a measurement
	// (docker's net.policy refusal, net.domains, dev.gpu, the user
	// namespace), or the presence of the mechanism each box's start relies
	// on and fails closed without (bwrap's net.policy: pasta and nft; a
	// cgroup's limits). Where it is the second, the guarantee's Basis says
	// so: a caller that wants only measured claims reads it.
	// "Here" is the machine that ran the probe: a fleet member's Probed
	// guarantees are its own report, made by the agent the member runs,
	// sent over its link. A member that lies (a modified agent, a
	// compromised machine) reports whatever it likes, and the Manager
	// cannot measure it from outside. Admitting a machine to a pool (its
	// Attestor accepting the key) is the act of trust that makes those
	// reports count.
	Probed Provenance = "probed"
	// Declared: stated by config (a raw host in a VM or container:
	// LocalHostConfig.Declared, a pool's recorded declaration).
	Declared Provenance = "declared"
	// Attested: stated by an Attestor at fleet enrollment.
	Attested Provenance = "attested"
)

// probedAll is gs, each Probed: what a driver that measured them says.
func probedAll(gs []Guarantee) map[Guarantee]Provenance {
	m := make(map[Guarantee]Provenance, len(gs))
	for _, g := range gs {
		m[g] = Probed
	}
	return m
}

// accepts reports whether a guarantee of provenance pv meets a Require
// under accept: nil is Probed only, and no provenance ("") never does.
func accepts(accept []Provenance, pv Provenance) bool {
	if pv == "" {
		return false
	}
	if accept == nil {
		return pv == Probed
	}
	return slices.Contains(accept, pv)
}

// AllGuarantees is the vocabulary, in the model's table order.
var AllGuarantees = []Guarantee{GFSWriteScoped, GFSHideHostData, GFSGitRO, GCacheNoPoison, GProcPidNS, GProcReap, GNetPolicy, GNetDomains, GNetTCPPorts, GNetBroker, GLimitsCgroup, GEnvClean, GLinuxSame, GDevGPU, GDevGPUScoped, GProcSyscalls}

// Policy is what a project asks of the box its code runs in (dun.json,
// .dun/isolation.json, aw4's config).
type Policy struct {
	Require []Guarantee `json:"require,omitempty"`
	Prefer  []Guarantee `json:"prefer,omitempty"`
	// Providers, when set, is the only kinds considered, in this order
	// (ranking by Prefer and cost is replaced by it). KindHost is only ever
	// picked when it is named here: no isolation is the owner's explicit
	// choice, never a ranking's.
	Providers []Kind `json:"providers,omitempty"`
	// Accept is which provenances meet Require (and count for Prefer). nil
	// = Probed only: a declared or attested guarantee never meets a
	// Require silently. On a fleet, Probed is the member's self-report
	// (see Probed): the default trusts every pooled machine's agent, so
	// pool membership, not Accept, is where a lying machine is kept out.
	Accept []Provenance `json:"accept,omitempty"`
}

// Probe is what a driver found it can do on this machine. There is no
// "partial": a guarantee met in part is split into the parts actually
// delivered (net.tcp-ports beside net.policy), so a Require is never met by
// half of it. A probe is cached for reports and resolution, and repeated
// at every box start: the cache never grants a Require.
type Probe struct {
	Kind      Kind `json:"kind"`
	Available bool `json:"available"`
	// Implemented is false for a provider that is named but not built in
	// this agentkit (a stub, landlock's exec helper): no install makes it
	// available, so it is never hinted.
	Implemented bool   `json:"implemented"`
	Reason      string `json:"reason,omitempty"`
	// Missing is what this host lacks for the provider to be available, or
	// to deliver its full set, as stable tokens (hints.go's grammar: bin:,
	// dev:, sysctl:, kernel:, service:, image:) a host maps to its own
	// install words without parsing Reason.
	Missing    []string    `json:"missing,omitempty"`
	Version    string      `json:"version,omitempty"`
	Guarantees []Guarantee `json:"guarantees,omitempty"`
	// Provenance and Basis are Provided's, the same meaning: every
	// guarantee in Guarantees has a provenance, and one without is NOT MET
	// (a driver that forgets to say fails closed).
	Provenance map[Guarantee]Provenance `json:"provenance,omitempty"`
	Basis      map[Guarantee]string     `json:"basis,omitempty"`
	// StartCost is the typical time to a running command.
	StartCost time.Duration `json:"start_cost"`
	// Detail is the probe's facts (a landlock ABI, a bwrap version).
	Detail map[string]string `json:"detail,omitempty"`
	// GPUs is the host's NVIDIA cards as this driver's probe read them
	// (gpu.go), whatever the box asks for: a caller checks a configured
	// UUID, or chooses a card, before Acquire.
	GPUs []GPU `json:"gpus,omitempty"`
	// Narrowed is why the box's Spec took a guarantee the provider makes
	// away, where the Spec alone does not say (forSpec): fs.git-ro's names
	// the config file and key, or the Mount, that broke it. Without it a
	// refusal of fs.git-ro on a husky repository (core.hooksPath=.husky)
	// read as a wall, when the fix is one line of the user's config.
	Narrowed map[Guarantee]string `json:"narrowed,omitempty"`
}

// Meets reports whether p delivers g in full, PROBED: a declared or
// attested g, or one with no provenance, does not meet it (MeetsAccepting
// for a policy that accepts more).
func (p Probe) Meets(g Guarantee) bool { return p.MeetsAccepting(g, nil) }

// MeetsAccepting is Meets under a Policy.Accept.
func (p Probe) MeetsAccepting(g Guarantee, accept []Provenance) bool {
	return p.Available && slices.Contains(p.Guarantees, g) && accepts(accept, p.Provenance[g])
}

// Resolution is the provider Resolve picked.
type Resolution struct {
	Kind Kind `json:"kind"`
	// Guarantees is what the pick delivers of what was asked (Require and
	// Prefer); Delivered is everything it delivers.
	Guarantees []Guarantee `json:"guarantees"`
	Delivered  []Guarantee `json:"delivered"`
	// Missed is the Prefer items the pick does not meet.
	Missed []Guarantee `json:"missed,omitempty"`
	// Unaccepted is the Missed items the pick DOES claim, under a provenance
	// the policy does not accept (a declared fs.hide-host-data with Accept
	// nil): the miss is the policy's choice, not the provider's lack, and
	// Accept is its fix. Each maps to the provenance it is claimed with.
	Unaccepted map[Guarantee]Provenance `json:"unaccepted,omitempty"`
	// Hints say which other provider would meet some of Missed, and how to
	// get it. Empty when none would.
	Hints []Hint `json:"hints,omitempty"`
	// Warnings are the Spec's legal-but-likely-unmeant rules (RuleWarnings:
	// a wildcard over a zone where anyone can make a name). Never a refusal.
	Warnings []string `json:"warnings,omitempty"`
	// Profile is the Spec's isolation profile as resolved (Spec.Profile):
	// name, revision, hash, each dimension's setting and basis, and the
	// records of every layer entry and loosening.
	Profile *ProfileResolved `json:"profile,omitempty"`
}

// UnmetError is Resolve's error when no available provider meets Require.
// Missing maps each required guarantee no provider meets to the kinds that
// would (were they available), and Hints says how to get them.
type UnmetError struct {
	Require []Guarantee
	// Closest is the available provider that met the most of Require, and
	// Missing what it lacks.
	Closest Kind
	Missing []Guarantee
	// Floor is the Missing items the HOST OWNER requires (HostPolicy.Floor),
	// so the refusal names the rule that asked for them: a caller cannot
	// drop them from its own Policy.
	Floor []Guarantee `json:",omitempty"`
	// Unaccepted is the Missing items Closest claims under a provenance the
	// policy (or the floor) does not accept: Accept, not an install, is
	// what would meet them.
	Unaccepted map[Guarantee]Provenance `json:",omitempty"`
	// Narrowed is Closest's Probe.Narrowed for the Missing items: why this
	// box's Spec (its tree, its Mounts) took them away.
	Narrowed map[Guarantee]string `json:",omitempty"`
	Hints    []Hint
}

// Is matches ErrUnavailable: no box could be had, which a one-shot's
// caller tests the same as a provider that cannot run.
func (e *UnmetError) Is(target error) bool { return target == ErrUnavailable }

func (e *UnmetError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "isolation: no provider here meets the policy's requirements")
	if e.Closest != "" {
		fmt.Fprintf(&b, "; the closest, %s, lacks %s", e.Closest, joinG(e.Missing))
	} else {
		fmt.Fprintf(&b, "; none is available (%s required)", joinG(e.Require))
	}
	if len(e.Floor) > 0 {
		fmt.Fprintf(&b, "; the host's floor requires %s (HostPolicy.Floor)", joinG(e.Floor))
	}
	for _, g := range e.Missing {
		if pv := e.Unaccepted[g]; pv != "" {
			fmt.Fprintf(&b, "; %s is %s there, a provenance the policy does not accept (Policy.Accept)", g, pv)
		}
		if why := e.Narrowed[g]; why != "" {
			fmt.Fprintf(&b, "; %s is dropped for this box: %s", g, why)
		}
	}
	// Facts only (Hints is the data a host words): kind, what it adds,
	// what it lacks here.
	for _, h := range e.Hints {
		fmt.Fprintf(&b, "; %s adds %s", h.Kind, joinG(h.Adds))
		if len(h.Missing) > 0 {
			fmt.Fprintf(&b, " (missing %s)", strings.Join(h.Missing, ", "))
		}
	}
	return b.String()
}

func joinG(gs []Guarantee) string {
	s := make([]string, len(gs))
	for i, g := range gs {
		s[i] = string(g)
	}
	return strings.Join(s, ", ")
}

// Resolve picks a provider for pol from probes (Probes() for this
// machine's), with hints from the default InstallSteps. It never runs
// anything.
func Resolve(pol Policy, probes []Probe, distro Distro) (Resolution, error) {
	return ResolveWith(pol, probes, distro, InstallSteps)
}

// ResolveWith is Resolve with the implementor's install table.
func ResolveWith(pol Policy, probes []Probe, distro Distro, steps []InstallStep) (Resolution, error) {
	if err := checkPolicy(pol); err != nil {
		return Resolution{}, err
	}
	return resolve(ask{require: needsOf(pol.Require, pol.Accept, false), prefer: needsOf(pol.Prefer, pol.Accept, false),
		providers: pol.Providers}, probes, distro, steps)
}

// checkPolicy refuses a guarantee or a provenance that is not one: a typo
// in a Require would otherwise be a requirement nothing meets, or worse, in
// an Accept, one that silently accepts nothing more.
func checkPolicy(pol Policy) error {
	for _, g := range append(slices.Clone(pol.Require), pol.Prefer...) {
		if !slices.Contains(AllGuarantees, g) {
			return fmt.Errorf("isolation: %q is not a guarantee (%s)", g, joinG(AllGuarantees))
		}
	}
	for _, pv := range pol.Accept {
		if pv != Probed && pv != Declared && pv != Attested {
			return fmt.Errorf("isolation: %q is not a provenance (probed, declared, attested)", pv)
		}
	}
	return nil
}

// need is one guarantee a pick must meet (or prefers), with the
// provenances that may meet it. A Require carries its OWN policy's Accept:
// the host owner's floor (HostPolicy.Floor) is met under the floor's
// Accept, the caller's under the caller's, so a caller that accepts
// declared claims for its own needs never makes a declared claim meet the
// owner's. A guarantee both ask for is two needs, and must meet both.
type need struct {
	g      Guarantee
	accept []Provenance
	floor  bool
}

func needsOf(gs []Guarantee, accept []Provenance, floor bool) []need {
	out := make([]need, 0, len(gs))
	for _, g := range gs {
		out = append(out, need{g, accept, floor})
	}
	return out
}

func (n need) metBy(p Probe) bool { return p.MeetsAccepting(n.g, n.accept) }

// ask is what resolve decides on: the needs, and the providers it may pick
// from (in order, unranked) when set.
type ask struct {
	require, prefer []need
	providers       []Kind
}

// claimedAs is the provenance p claims g with when p is available and
// claims it at all, else "": what a need p does not meet was refused on.
func claimedAs(p Probe, g Guarantee) Provenance {
	if !p.Available || !slices.Contains(p.Guarantees, g) {
		return ""
	}
	return p.Provenance[g]
}

func uniqueG(ns []need) []Guarantee {
	var out []Guarantee
	for _, n := range ns {
		if !slices.Contains(out, n.g) {
			out = append(out, n.g)
		}
	}
	return out
}

// unmet is the needs p does not meet, as the UnmetError fields: Missing,
// the floor's share of it, and what p claims under an unaccepted
// provenance.
func unmet(p Probe, ns []need) (missing, floor []Guarantee, unacc map[Guarantee]Provenance) {
	for _, n := range ns {
		if n.metBy(p) {
			continue
		}
		if !slices.Contains(missing, n.g) {
			missing = append(missing, n.g)
		}
		if n.floor && !slices.Contains(floor, n.g) {
			floor = append(floor, n.g)
		}
		if pv := claimedAs(p, n.g); pv != "" {
			if unacc == nil {
				unacc = map[Guarantee]Provenance{}
			}
			unacc[n.g] = pv
		}
	}
	return missing, floor, unacc
}

func resolve(a ask, probes []Probe, distro Distro, steps []InstallStep) (Resolution, error) {
	byKind := map[Kind]Probe{}
	for _, p := range probes {
		byKind[p.Kind] = p
	}
	var cands []Probe
	if len(a.providers) > 0 {
		for _, k := range a.providers {
			if p, ok := byKind[k]; ok {
				cands = append(cands, p)
			}
		}
	} else {
		for _, p := range probes {
			if p.Kind != KindHost {
				cands = append(cands, p)
			}
		}
		// Ranked: Prefer met, then start cost; stable, so probe order breaks
		// the remaining ties.
		sort.SliceStable(cands, func(i, j int) bool {
			ni, nj := countMet(cands[i], a.prefer), countMet(cands[j], a.prefer)
			if ni != nj {
				return ni > nj
			}
			return cands[i].StartCost < cands[j].StartCost
		})
	}
	for _, p := range cands {
		if !p.Available || countMet(p, a.require) < len(a.require) {
			continue
		}
		r := Resolution{Kind: p.Kind, Delivered: slices.Clone(p.Guarantees)}
		for _, n := range append(slices.Clone(a.require), a.prefer...) {
			if n.metBy(p) && !slices.Contains(r.Guarantees, n.g) {
				r.Guarantees = append(r.Guarantees, n.g)
			}
		}
		r.Missed, _, r.Unaccepted = unmet(p, a.prefer)
		r.Hints = hintsFor(p.Kind, r.Missed, probes, distro, steps)
		return r, nil
	}
	e := &UnmetError{Require: uniqueG(a.require)}
	best := -1
	for _, p := range cands {
		if n := countMet(p, a.require); p.Available && n > best {
			best, e.Closest = n, p.Kind
			e.Missing, e.Floor, e.Unaccepted = unmet(p, a.require)
			e.Narrowed = narrowedFor(p, e.Missing)
		}
	}
	want := e.Missing
	if e.Closest == "" {
		want = e.Require
		for _, n := range a.require {
			if n.floor && !slices.Contains(e.Floor, n.g) {
				e.Floor = append(e.Floor, n.g)
			}
		}
	}
	e.Hints = hintsFor(e.Closest, want, probes, distro, steps)
	return Resolution{}, e
}

// narrowedFor is p.Narrowed for the guarantees in gs, nil when none.
func narrowedFor(p Probe, gs []Guarantee) map[Guarantee]string {
	var out map[Guarantee]string
	for _, g := range gs {
		if why := p.Narrowed[g]; why != "" {
			if out == nil {
				out = map[Guarantee]string{}
			}
			out[g] = why
		}
	}
	return out
}

func countMet(p Probe, ns []need) int {
	n := 0
	for _, x := range ns {
		if x.metBy(p) {
			n++
		}
	}
	return n
}

var (
	probeMu sync.Mutex
	probed  = map[Kind]*kindProbe{}
)

type kindProbe struct {
	once sync.Once
	p    Probe
}

// probeKind is k's probe, run once per process and cached per kind (a
// probe may start a throwaway bwrap, or ask a VM). Resolving a Policy that
// names its Providers probes only those (aw4: a bwrap-only process never
// pays for the rest).
func probeKind(k Kind) Probe {
	probeMu.Lock()
	kp := probed[k]
	if kp == nil {
		kp = &kindProbe{}
		probed[k] = kp
	}
	probeMu.Unlock()
	kp.once.Do(func() {
		d := driverOf(k)
		if d == nil {
			kp.p = Probe{Kind: k, Reason: "no such provider"}
			return
		}
		kp.p = d.Probe()
		kp.p.Kind = k
		kp.p = withSyscallProbe(kp.p)
	})
	return kp.p
}

// clearProbes drops the cache: the next probeKind of each kind runs again.
func clearProbes() {
	probeMu.Lock()
	probed = map[Kind]*kindProbe{}
	probeMu.Unlock()
	clearReused()
}

// Probes is every registered driver's probe on this machine, each run once
// per process and cached (until LocalHost.Reprobe, or a pick that finds
// nothing: command.go). It is what Capacity.Kinds reports, and the whole
// matrix (dun isolate doctor): it always probes every driver.
func Probes() []Probe {
	var out []Probe
	for _, k := range registeredKinds() {
		out = append(out, probeKind(k))
	}
	return out
}

// probesFor is the probes Resolve needs for pol: only its Providers when it
// names them.
func probesFor(pol Policy) []Probe {
	if len(pol.Providers) == 0 {
		return Probes()
	}
	var out []Probe
	for _, k := range pol.Providers {
		out = append(out, probeKind(k))
	}
	return out
}

func registeredKinds() []Kind {
	driversMu.RLock()
	ds := make([]Driver, 0, len(drivers))
	for _, d := range drivers {
		ds = append(ds, d)
	}
	driversMu.RUnlock()
	sort.Slice(ds, func(i, j int) bool { return kindOrder(ds[i].Kind()) < kindOrder(ds[j].Kind()) })
	out := make([]Kind, len(ds))
	for i, d := range ds {
		out[i] = d.Kind()
	}
	return out
}

// kindOrder is the probe listing's order: the model's table.
func kindOrder(k Kind) int {
	if i := slices.Index([]Kind{KindLandlock, KindBwrap, KindDocker, KindLima, KindSeatbelt, KindHost}, k); i >= 0 {
		return i
	}
	return 100
}
