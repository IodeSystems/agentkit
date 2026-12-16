package isolation

// Isolation profiles (design §20; Carl, 2026-12-13: "they are basically
// isolation profiles - that can have their policies adjusted").
//
// open, loose, balanced, secure and paranoid began as the system-call
// filter's presets (seccomppresets.go). They are graded settings of EVERY
// dimension a box has: which kinds may run it, its network, its file
// system, its caches, its system calls, its limits, which provenance of a
// guarantee counts, its GPUs and its secrets. Each dimension is a set of
// ITEMS (network: full, egress, host-ports, domain-rules), each allowed or
// denied by the profile, with the reason carried as data, exactly as each
// syscall preset entry carries its reason: Explain reads the sentence this
// file was reviewed with.
//
// A profile is DATA and it is versioned: "balanced@v0.50" names the first
// revision's balanced, a bare "balanced" names this release's revision
// (ProfileRevision, v0.51: v0.50's tables plus the network item
// unbrokered), and every revision has a canonical content hash
// (ProfileStamp.Hash: 16 hex digits of sha256 of the revision's tables,
// its syscall preset included, and from v0.51 its item vocabulary). A box's Resolution, its BoxInfo and its
// events carry name, revision and hash, so two boxes made months apart
// under "balanced" compare by one string, and a revision is FROZEN: a
// change to its tables is a new revision, listed in
// docs/isolation-profiles-changelog.md, and TestProfileRevisionHashesAreStable
// fails until it is.
//
// Layers (layer.go's Layer[T], the template the syscall filter set) adjust
// a profile per box: profilelayer.go has the sources and their rules,
// profileexplain.go the structured Explain, profilehost.go what a
// LocalHost does with it. A Spec that names no profile behaves exactly as
// before profiles existed.
//
// The table (Carl approved it, 2026-12-13), as these tables implement it:
//
//	dimension   open        loose        balanced        secure            paranoid
//	kinds       any + host  no host      bwrap/docker/   = balanced        lima; bwrap only by
//	                                     lima                              an addition
//	network     full        egress       + no host-ports none unless       + no domain rules
//	                                                     allowlist
//	filesystem  as asked    host data    + git-ro        + no writable     + no writable tree
//	                        hidden                       mount outside     (writes via apply)
//	                                                     the tree
//	caches      shared RW   shared RW    per owner       read-only shared  none
//	syscalls    open        loose        balanced        secure            paranoid
//	limits      none        defaults     memory, pids,   + memory_high,    + tight bounds,
//	                                     cpu required    scratch cap       measured
//	accept      declared    declared     probed only     probed only       probed, this host
//	gpus        + profiling + profiling  profiling by    no profiling      refused unless
//	                                     override        (host only)       override
//	secrets     env, files  env, files   env, files      files only        none (see below)
//
// Where a cell was ambiguous for a driver the SAFE reading was taken, and
// docs/isolation-profiles.md lists each one. The ones that change what a
// cell seems to say:
//   - paranoid's "VM kinds first" on a host without lima (every Linux
//     host): lima is the only VM kind, so paranoid is UNAVAILABLE there
//     (ErrUnavailable naming kinds, lima's install tokens) until a layer
//     adds bwrap. Never a quiet fall back to a container.
//   - paranoid's secrets: "files, removed after first read" needs a box
//     agent that removes a secret file once it is read, which is not
//     built. So paranoid denies file secrets too, and an override that
//     allows them gets files for the box's life, said in Explain.
//   - open's "any incl. host" against the never-negotiable ABI block: the
//     block is a filter, and host, landlock and seatbelt have no box agent
//     to install one. A profiled box always has a filter, so on those
//     kinds the profile is unavailable, naming syscalls. kinds allows them;
//     the never-negotiable wins.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

// The profile names, weakest first: the syscall presets' names.
const (
	ProfileOpen     = SysPresetOpen
	ProfileLoose    = SysPresetLoose
	ProfileBalanced = SysPresetBalanced
	ProfileSecure   = SysPresetSecure
	ProfileParanoid = SysPresetParanoid
)

// ProfileNames is the profiles, weakest first.
var ProfileNames = []string{ProfileOpen, ProfileLoose, ProfileBalanced, ProfileSecure, ProfileParanoid}

// ProfileRevision is this release's revision of every profile: what a bare
// name means.
const ProfileRevision = "v0.51"

// The dimensions, in the table's order.
const (
	DimKinds      = "kinds"
	DimNetwork    = "network"
	DimFilesystem = "filesystem"
	DimCaches     = "caches"
	DimSyscalls   = "syscalls"
	DimLimits     = "limits"
	DimAccept     = "accept"
	DimGPUs       = "gpus"
	DimSecrets    = "secrets"
)

// ProfileDimensions is every dimension, in the table's order.
var ProfileDimensions = []string{DimKinds, DimNetwork, DimFilesystem, DimCaches, DimSyscalls, DimLimits, DimAccept, DimGPUs, DimSecrets}

// Verdicts of an item.
const (
	verdictAllow = "allow"
	verdictDeny  = "deny"
)

// The items of each dimension other than syscalls (whose items are system
// calls, decided by its preset and SyscallSet layers). An item is what a
// box can USE (a Spec field that asks for it) or, for a few, a property
// every box has, whose denial becomes a guarantee the box must be
// delivered with (requiresOf).
//
// The vocabulary is a revision's (profileDef.items): an item is added in a
// revision and is not an item of an older one, so "balanced@v0.50" never
// learns a word it was released without. profileItems is v0.50's, the
// first; profileItemsV051 adds network unbrokered.
var profileItems = map[string][]string{
	DimKinds:      {string(KindHost), string(KindLandlock), string(KindSeatbelt), string(KindBwrap), string(KindDocker), string(KindLima)},
	DimNetwork:    {itemNetFull, itemNetEgress, itemNetHostPorts, itemNetDomainRules},
	DimFilesystem: {itemFSHostData, itemFSGitWritable, itemFSRWOutsideTree, itemFSTreeWritable},
	DimCaches:     {itemCacheSharedRW, itemCacheOwnerRW, itemCacheSharedRO},
	DimLimits:     {itemLimMemoryMax, itemLimPids, itemLimCPUWeight, itemLimMemoryHigh, itemLimScratch, itemLimOverTight, itemLimUnmeasured},
	DimAccept:     {string(Declared), string(Attested)},
	DimGPUs:       {itemGPU, itemGPUProfiling},
	DimSecrets:    {itemSecretEnv, itemSecretFile},
}

// profileItemsV051 is v0.51's vocabulary: v0.50's, and network
// unbrokered (the broker-only network, below).
func profileItemsV051() map[string][]string {
	m := make(map[string][]string, len(profileItems))
	for dim, its := range profileItems {
		m[dim] = slices.Clone(its)
	}
	m[DimNetwork] = append(m[DimNetwork], itemNetUnbrokered)
	return m
}

// Item names.
const (
	itemNetFull        = "full"         // Spec.Network full: the host's namespace
	itemNetEgress      = "egress"       // Spec.Network egress: the internet
	itemNetHostPorts   = "host-ports"   // Spec.HostPorts: the host's loopback services
	itemNetDomainRules = "domain-rules" // an allow rule by name, not address
	// itemNetUnbrokered (v0.51) is a way in or out of the box that is NOT
	// one of its broker routes (Spec.Broker): Network egress or full, a
	// host port, any allow rule, a use of an endpoint, an exposed one.
	// Denied, the box's only network is its broker routes ("network:
	// broker"): its default network is none, every Spec field that asks
	// for it is refused, a Spec.Broker with no route is refused, and
	// net.broker is required. No profile denies it: a layer opts in (a
	// deny is a tightening, so any source may). It is not the inverse
	// sense ("broker" allowed = tighter): allow is the looser verdict, as
	// for every item (profiledirection.go).
	itemNetUnbrokered   = "unbrokered"
	itemFSHostData      = "host-data"    // the host's data visible (denied: fs.hide-host-data required)
	itemFSGitWritable   = "git-writable" // the tree's git config writable (denied: fs.git-ro required)
	itemFSRWOutsideTree = "rw-outside-tree"
	itemFSTreeWritable  = "tree-writable" // Spec.Tree bound read-write
	itemCacheSharedRW   = "shared-rw"     // a host cache directory bound read-write
	itemCacheOwnerRW    = "owner-rw"      // a writable named mount (keyed per owner)
	itemCacheSharedRO   = "shared-ro"     // a read-only named mount, or an overlay
	itemLimMemoryMax    = "memory_max"    // Limits.MemoryMax unset (denied: required)
	itemLimPids         = "pids"
	itemLimCPUWeight    = "cpu_weight"
	itemLimMemoryHigh   = "memory_high"
	itemLimScratch      = "scratch_max" // the scratch unbounded
	itemLimOverTight    = "over-tight"  // a limit above the profile's tight bound
	itemLimUnmeasured   = "unmeasured"  // limits.cgroup not probed here (denied: required)
	itemGPU             = "gpu"
	itemGPUProfiling    = "gpu-profiling"
	itemSecretEnv       = "env"
	itemSecretFile      = "file"
	// The syscalls dimension's own spec items: the Spec's filter asking for
	// observe, or for a weaker preset than the profile's.
	itemSysObserve      = "observe"
	itemSysPresetPrefix = "preset:"
)

// neverItems are the NON-NEGOTIABLE rules (Carl, 2026-12-13): no layer of
// any source may allow one, Explain says "never allowed" with no patch,
// and they bind every profiled box, open's included.
var neverItems = map[string]map[string]string{
	DimFilesystem: {
		"apply-git":              "a box-authored .git entry reaching the host through apply (hooks, config: code the host's git runs)",
		"apply-escaping-symlink": "a box-authored symlink leaving the tree (absolute, .., or into a .git) reaching the host through apply",
	},
	DimSyscalls: {
		"foreign-abi": "a call from a non-native ABI (x32; i386 through int 0x80 on x86_64): every filter fails it ENOSYS",
	},
	DimSecrets: {
		"argv": "a secret's value in an exec's argv: every process of the uid reads it in /proc",
	},
}

// profileEntry decides items: allow or deny, why, and whether only the
// host owner's layer may loosen it (Lock).
type profileEntry struct {
	Items   []string `json:"items"`
	Verdict string   `json:"verdict"`
	Lock    bool     `json:"lock,omitempty"`
	Reason  string   `json:"reason"`
}

// profileDim is one dimension of one profile: a default for an item no
// entry names, and the entries.
type profileDim struct {
	Default       string         `json:"default"`
	DefaultReason string         `json:"default_reason"`
	Entries       []profileEntry `json:"entries,omitempty"`
}

// profileDef is one profile at one revision.
type profileDef struct {
	Name    string                `json:"name"`
	Summary string                `json:"summary"`
	Dims    map[string]profileDim `json:"dims"`
	// Network is the Spec.Network a box gets when its Spec leaves it "".
	Network Network `json:"network"`
	// VMFirst orders the allowed kinds VM first when the Spec names none.
	VMFirst bool `json:"vm_first,omitempty"`
	// Tight is over-tight's bounds (0: none on that field).
	Tight Limits `json:"tight,omitzero"`

	// vocab is the revision's items per dimension (profileItems,
	// profileItemsV051): unexported, so not in a table's JSON. From v0.51
	// on it is hashed beside the tables (hashVocab): an item added is a
	// change of hash. v0.50's hash was cut before the vocabulary was a
	// revision's, so it is not in it, and the frozen hash stands.
	vocab     map[string][]string
	hashVocab bool
}

// The shared reasons, so a sentence reads the same in every profile.
const (
	whyHost       = "no isolation: the box agent runs as a plain child of the host agent"
	whyLandlock   = "landlock has no pid, mount or network namespace: host processes and host data stay visible"
	whySeatbelt   = "seatbelt is not Linux inside and has no network policy"
	whyDockerVM   = "a container shares the host's kernel: paranoid takes a VM first"
	whyKindsBox   = "a box kind with namespaces, a network policy and a box agent"
	whyNetFull    = "the host's network namespace: its loopback services, its LAN and its abstract unix sockets"
	whyEgress     = "the whole internet: a box can send anything it reads anywhere"
	whyHostPorts  = "the host's loopback services are the host's, not the box's"
	whyDomains    = "a name filter, not an address one: every name sharing an address (a CDN's) is admitted with it"
	whyHostData   = "the host's /home, $HOME, /run, /tmp and the rest are hidden (fs.hide-host-data)"
	whyGitRO      = "the tree's git hooks and config are read-only (fs.git-ro): a box writing them runs code as the host's git"
	whyRWOutside  = "a writable mount outside the tree is host state the box changes for whoever reads it next"
	whyTreeRW     = "the tree is the host's: its changes come back through Apply, refused per entry, not written in place"
	whySharedRW   = "a host cache directory written from a box is every later reader's (cache poisoning)"
	whyOwnerRW    = "a writable named mount is shared by every box of its owner"
	whySharedRO   = "even a read-only cache is host data the box reads"
	whyMemory     = "a box with no memory cap can take the host's memory"
	whyPids       = "a box with no pids cap can fork the host out of processes"
	whyCPU        = "a box with no cpu weight competes as the kernel's default, not as the owner decided"
	whyMemHigh    = "memory_high reclaims before the hard cap kills"
	whyScratch    = "an unbounded scratch can fill the host's disk"
	whyTight      = "paranoid's bounds: memory_max at most 8 GiB, pids at most 1024"
	whyMeasured   = "the box's limits are limits.cgroup measured on this host, not declared"
	whyDeclared   = "a declared guarantee is a deployment's word, not a measurement here"
	whyAttested   = "an attested guarantee is an enrollment's word, not a measurement here"
	whyGPU        = "a GPU's memory and driver are shared with the host and other boxes"
	whyProfiling  = "the profiling interface reads every process's counters on the card, other boxes' and the host's"
	whySecretEnv  = "an environment variable is inherited by every child and read from /proc/<pid>/environ"
	whySecretFile = "removing a file secret after its first read is not built: a file stays for the box's life"
)

func allow(reason string, items ...string) profileEntry {
	return profileEntry{Items: items, Verdict: verdictAllow, Reason: reason}
}

func deny(reason string, items ...string) profileEntry {
	return profileEntry{Items: items, Verdict: verdictDeny, Reason: reason}
}

func locked(e profileEntry) profileEntry { e.Lock = true; return e }

func dimAllow(why string, es ...profileEntry) profileDim {
	return profileDim{Default: verdictAllow, DefaultReason: why, Entries: es}
}

func dimDeny(why string, es ...profileEntry) profileDim {
	return profileDim{Default: verdictDeny, DefaultReason: why, Entries: es}
}

// profilesV050 is revision v0.50. FROZEN once released: a change here is a
// new revision (and a changelog entry), never an edit.
func profilesV050() map[string]profileDef {
	everything := "every item is allowed"
	kindsBalanced := dimDeny("a kind this profile does not name",
		allow(whyKindsBox, string(KindBwrap), string(KindDocker), string(KindLima)),
		deny(whyHost, string(KindHost)), deny(whyLandlock, string(KindLandlock)), deny(whySeatbelt, string(KindSeatbelt)))
	return map[string]profileDef{
		ProfileOpen: {Name: ProfileOpen, Network: NetEgress,
			Summary: "everything a Spec asks for, any kind included; only the never-negotiable rules bind",
			Dims: map[string]profileDim{
				DimKinds: dimAllow(everything), DimNetwork: dimAllow(everything), DimFilesystem: dimAllow(everything),
				DimCaches: dimAllow(everything), DimLimits: dimAllow(everything), DimAccept: dimAllow(everything),
				DimGPUs: dimAllow(everything), DimSecrets: dimAllow(everything),
			}},
		ProfileLoose: {Name: ProfileLoose, Network: NetEgress,
			Summary: "any box kind, never the host; the internet, never the host's network; host data hidden",
			Dims: map[string]profileDim{
				DimKinds:      dimAllow(whyKindsBox, deny(whyHost, string(KindHost))),
				DimNetwork:    dimAllow("the internet and allowlists", deny(whyNetFull, itemNetFull)),
				DimFilesystem: dimAllow("as asked", deny(whyHostData, itemFSHostData)),
				DimCaches:     dimAllow("shared caches, read-write"),
				DimLimits:     dimAllow("the host's defaults (ScratchMax, TmpfsMax); no cap is required"),
				DimAccept:     dimAllow("a declared or attested guarantee counts"),
				DimGPUs:       dimAllow("GPUs and their profiling interface"),
				DimSecrets:    dimAllow("secrets as environment or files"),
			}},
		ProfileBalanced: {Name: ProfileBalanced, Network: NetEgress,
			Summary: "a box kind with namespaces; the internet or an allowlist; git read-only; per-owner caches; memory, pids and cpu capped",
			Dims: map[string]profileDim{
				DimKinds: kindsBalanced,
				DimNetwork: dimAllow("the internet and allowlists",
					deny(whyNetFull, itemNetFull), deny(whyHostPorts, itemNetHostPorts)),
				DimFilesystem: dimAllow("as asked", deny(whyHostData, itemFSHostData), deny(whyGitRO, itemFSGitWritable)),
				DimCaches:     dimAllow("per-owner caches", deny(whySharedRW, itemCacheSharedRW)),
				DimLimits: dimAllow("the host's defaults for the rest",
					deny(whyMemory, itemLimMemoryMax), deny(whyPids, itemLimPids), deny(whyCPU, itemLimCPUWeight)),
				DimAccept:  dimAllow("probed guarantees", deny(whyDeclared, string(Declared)), deny(whyAttested, string(Attested))),
				DimGPUs:    dimAllow("GPUs", deny(whyProfiling, itemGPUProfiling)),
				DimSecrets: dimAllow("secrets as environment or files"),
			}},
		ProfileSecure: {Name: ProfileSecure, Network: NetNone,
			Summary: "no network unless an allowlist; no writable mount outside the tree; read-only caches; scratch capped; secrets as files",
			Dims: map[string]profileDim{
				DimKinds: kindsBalanced,
				DimNetwork: dimAllow("no network, or an allowlist",
					deny(whyNetFull, itemNetFull), deny(whyHostPorts, itemNetHostPorts), deny(whyEgress, itemNetEgress)),
				DimFilesystem: dimAllow("as asked", deny(whyHostData, itemFSHostData), deny(whyGitRO, itemFSGitWritable),
					deny(whyRWOutside, itemFSRWOutsideTree)),
				DimCaches: dimAllow("read-only shared caches", deny(whySharedRW, itemCacheSharedRW), deny(whyOwnerRW, itemCacheOwnerRW)),
				DimLimits: dimAllow("the host's defaults for the rest",
					deny(whyMemory, itemLimMemoryMax), deny(whyPids, itemLimPids), deny(whyCPU, itemLimCPUWeight),
					deny(whyMemHigh, itemLimMemoryHigh), deny(whyScratch, itemLimScratch)),
				DimAccept:  dimAllow("probed guarantees", deny(whyDeclared, string(Declared)), deny(whyAttested, string(Attested))),
				DimGPUs:    dimAllow("GPUs", locked(deny(whyProfiling, itemGPUProfiling))),
				DimSecrets: dimAllow("secrets as files", deny(whySecretEnv, itemSecretEnv)),
			}},
		ProfileParanoid: {Name: ProfileParanoid, Network: NetNone, VMFirst: true,
			Tight:   Limits{MemoryMax: 8 << 30, Pids: 1024},
			Summary: "a VM; an address allowlist only; a read-only tree; no caches; tight, measured limits; no GPU; no secret",
			Dims: map[string]profileDim{
				DimKinds: dimDeny("paranoid takes a VM: bwrap only by an addition",
					allow("a VM: its own kernel", string(KindLima)),
					deny(whyHost, string(KindHost)), deny(whyLandlock, string(KindLandlock)), deny(whySeatbelt, string(KindSeatbelt)),
					deny(whyDockerVM, string(KindDocker))),
				DimNetwork: dimAllow("no network, or an allowlist by address",
					deny(whyNetFull, itemNetFull), deny(whyHostPorts, itemNetHostPorts), deny(whyEgress, itemNetEgress),
					deny(whyDomains, itemNetDomainRules)),
				DimFilesystem: dimAllow("as asked", deny(whyHostData, itemFSHostData), deny(whyGitRO, itemFSGitWritable),
					deny(whyRWOutside, itemFSRWOutsideTree), deny(whyTreeRW, itemFSTreeWritable)),
				DimCaches: dimAllow("no caches", deny(whySharedRW, itemCacheSharedRW), deny(whyOwnerRW, itemCacheOwnerRW),
					deny(whySharedRO, itemCacheSharedRO)),
				DimLimits: dimAllow("the host's defaults for the rest",
					deny(whyMemory, itemLimMemoryMax), deny(whyPids, itemLimPids), deny(whyCPU, itemLimCPUWeight),
					deny(whyMemHigh, itemLimMemoryHigh), deny(whyScratch, itemLimScratch), deny(whyTight, itemLimOverTight),
					deny(whyMeasured, itemLimUnmeasured)),
				DimAccept: dimAllow("probed guarantees, measured by the host that runs the box",
					deny(whyDeclared, string(Declared)), deny(whyAttested, string(Attested))),
				DimGPUs:    dimAllow("no GPU", deny(whyGPU, itemGPU), locked(deny(whyProfiling, itemGPUProfiling))),
				DimSecrets: dimAllow("no secret", deny(whySecretEnv, itemSecretEnv), deny(whySecretFile, itemSecretFile)),
			}},
	}
}

// profilesV051 is revision v0.51: v0.50's tables, unchanged, under a
// vocabulary that adds network unbrokered (the broker-only network:
// docs/isolation-profiles.md "The broker-only network"). Every profile's
// network default allows it, so a v0.51 box with no layer naming it is a
// v0.50 box under another stamp; a layer's deny (an addition: no table
// names it) makes the box's broker routes its only network. FROZEN once
// released, as v0.50.
func profilesV051() map[string]profileDef { return profilesV050() }

// revisionOf is defs under vocab: each profile's items, hashed or not.
func revisionOf(defs map[string]profileDef, vocab map[string][]string, hashed bool) map[string]profileDef {
	for n, d := range defs {
		d.vocab, d.hashVocab = vocab, hashed
		defs[n] = d
	}
	return defs
}

// profileRevisions is every revision this release can resolve, by name.
// An old one stays as it was released, so "secure@v0.50" means the same
// box in every later release.
var profileRevisions = map[string]map[string]profileDef{
	"v0.50": revisionOf(profilesV050(), profileItems, false),
	"v0.51": revisionOf(profilesV051(), profileItemsV051(), true),
}

// ProfileRevisions is the revisions, oldest first.
func ProfileRevisions() []string {
	out := make([]string, 0, len(profileRevisions))
	for r := range profileRevisions {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return versionAtLeast(strings.TrimPrefix(out[j], "v"), strings.TrimPrefix(out[i], "v")) && out[i] != out[j]
	})
	return out
}

// ProfileStamp names a profile exactly: name, revision, content hash.
type ProfileStamp struct {
	Name     string `json:"name"`
	Revision string `json:"revision"`
	Hash     string `json:"hash"`
}

// String is "balanced@v0.50 sha256:<hash>".
func (s ProfileStamp) String() string { return s.Name + "@" + s.Revision + " sha256:" + s.Hash }

// Ref is "balanced@v0.50": the stamp as a ref ParseProfileRef and
// LookupProfile read back, its hash left out (VerifyStamp checks it).
func (s ProfileStamp) Ref() string { return s.Name + "@" + s.Revision }

// ParseProfileRef splits "secure@v0.50" (or a bare "secure": this
// release's revision) and checks both exist: a *ProfileRefError otherwise,
// matching ErrUnknownProfileRevision or ErrUnknownProfile.
func ParseProfileRef(ref string) (name, revision string, err error) {
	name, revision, _ = strings.Cut(ref, "@")
	if revision == "" {
		revision = ProfileRevision
	}
	defs, ok := profileRevisions[revision]
	if !ok {
		return "", "", &ProfileRefError{Ref: ref, Name: name, Revision: revision, Err: ErrUnknownProfileRevision}
	}
	if _, ok := defs[name]; !ok {
		return "", "", &ProfileRefError{Ref: ref, Name: name, Revision: revision, Err: ErrUnknownProfile}
	}
	return name, revision, nil
}

// profileDefOf is ref's tables and stamp.
func profileDefOf(ref string) (profileDef, ProfileStamp, error) {
	name, rev, err := ParseProfileRef(ref)
	if err != nil {
		return profileDef{}, ProfileStamp{}, err
	}
	d := profileRevisions[rev][name]
	return d, ProfileStamp{Name: name, Revision: rev, Hash: profileHash(rev, d)}, nil
}

// LookupProfile is ref's stamp: what a validator pins.
func LookupProfile(ref string) (ProfileStamp, error) {
	_, st, err := profileDefOf(ref)
	return st, err
}

// profileHash is the revision's canonical content: its tables (encoding/
// json sorts map keys; entries keep their order, which is data) and the
// syscall preset of the same name, so a change to either is a change of
// hash. 16 hex digits of sha256, as SyscallPolicy.Hash.
func profileHash(rev string, d profileDef) string {
	var items map[string][]string
	if d.hashVocab {
		items = d.vocab
	}
	b, err := json.Marshal(struct {
		Revision string              `json:"revision"`
		Profile  profileDef          `json:"profile"`
		Syscalls sysPreset           `json:"syscalls"`
		Items    map[string][]string `json:"items,omitempty"`
	}{rev, d, sysPresets[d.Name], items})
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// itemOf is the preset's decision of item in dim: verdict, entry (nil for
// the default) and whether an entry names it.
func (d profileDef) itemOf(dim, item string) (string, *profileEntry) {
	pd := d.Dims[dim]
	for i := range pd.Entries {
		if slices.Contains(pd.Entries[i].Items, item) {
			return pd.Entries[i].Verdict, &pd.Entries[i]
		}
	}
	return pd.Default, nil
}

// items is d's revision's items of dim.
func (d profileDef) items(dim string) []string {
	if d.vocab == nil {
		return profileItems[dim]
	}
	return d.vocab[dim]
}

// known reports whether item is one of dim's in d's revision.
func (d profileDef) known(dim, item string) bool { return slices.Contains(d.items(dim), item) }

// itemSince is the oldest revision whose dim has item, "" if none does:
// what an error names for an item a box's older revision lacks.
func itemSince(dim, item string) string {
	for _, rev := range ProfileRevisions() {
		for _, d := range profileRevisions[rev] {
			if d.known(dim, item) {
				return rev
			}
			break
		}
	}
	return ""
}

// denied is the items d denies in dim, sorted: what the ladder compares.
func (d profileDef) denied(dim string) []string {
	var out []string
	for _, it := range d.items(dim) {
		if v, _ := d.itemOf(dim, it); v == verdictDeny {
			out = append(out, it)
		}
	}
	sort.Strings(out)
	return out
}

// profileIndex is name's place in ProfileNames (weakest first), -1 if none.
func profileIndex(name string) int { return slices.Index(ProfileNames, name) }
