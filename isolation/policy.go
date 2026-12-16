package isolation

// Host-owner policy (design §6; aw4 gap 5, Carl's fixed-profile host) and
// declared guarantees (§7). The person who runs the host agent decides what
// every box on it must have (Floor), which host directories a Spec may use
// and how they are keyed (named mounts, never paths), and what a raw host
// without walls may claim (Declaration). A Spec can only ask for less of what
// the owner allows; nothing here loosens it.
//
// Where each rule binds, at the host agent (LocalHost.Acquire, and
// LocalHost.Resolve, which says what Acquire would pick):
//
//  1. The Authorizer sees the caller's Spec (Access.Spec, Redacted): raw
//     mount paths are its to decide.
//  2. Filter sees the Spec next and may rewrite or refuse it.
//  3. Named mounts resolve to binds, keyed per the mount's Scope.
//  4. The Floor joins the pick: its Require met under ITS Accept, never the
//     caller's; its Providers the only kinds the box may be.
//
// The Floor comes after the Filter by construction (it is not in the Spec
// the Filter sees), so no rewrite loosens it. Every refusal names the rule
// (*HostPolicyError, or an UnmetError whose Floor lists the owner's
// guarantees). A HostPolicy that would not mean what it says (an unscoped
// mount, a shared writable one) fails NewLocalHost: a rule accepted and
// then ignored would be a silent loosening.
//
// Resources (design §4b) are checked by checkRegistrations (resource.go):
// a registration that would not mean what it says fails NewLocalHost too.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// HostPolicy is the host owner's rules for every Acquire.
type HostPolicy struct {
	// Floor is required of EVERY Acquire, Kind specs included: its Require
	// is added to the box's, its Prefer to Prefer. Unmet fails closed
	// (UnmetError, its Floor naming them). Its Accept is its own: the
	// floor's Require is met under Floor.Accept (nil = probed only), never
	// under the caller's. Providers, when set, is the only kinds a box here
	// may be (a fixed profile): a Spec naming another is refused, and a
	// Spec naming none gets them, in order. A Spec with neither Kind nor
	// Policy is accepted when the Floor has a Require or Providers.
	Floor Policy
	// Mounts are named mounts a Spec uses by name (Spec.Named), never by
	// path.
	Mounts map[string]NamedMount
	// Filter sees each Acquire's Spec BEFORE the Floor is applied, so it
	// cannot loosen the Floor: it may rewrite the Spec (labels, named
	// mounts) or refuse it. It runs at the host agent.
	Filter func(ctx context.Context, who Identity, spec *Spec) error
	// Resources are the owner's registered host-side providers, by name
	// (resource.go): a Spec names one, never defines it.
	Resources map[string]ResourceRegistration
	// MaxLimits is the host's ceiling on every box's Limits, per field
	// (0: none on that field). An Acquire whose Spec (after the Filter)
	// asks more, or leaves a ceilinged field unset (unlimited memory, pids
	// or cpu_max; cpu_weight's unset is the kernel's 100), is refused, and so is
	// a SetLimits above it, the owner's included: no grant lifts it
	// (limits.go).
	MaxLimits Limits
	// Profiles are the host owner's layers per profile name (Source host):
	// the ceiling of every box acquired under that profile (profilelayer.go).
	// A host layer's deny no other source passes; its allow loosens the
	// profile here. Checked at NewLocalHost against this release's
	// revision.
	Profiles map[string][]ProfileLayer
	// MinimumProfiles are the host's floors of every box's profile, refs
	// ("balanced", "balanced@v0.50"; a bare name is this release's
	// revision, resolved once at NewLocalHost). A box must be at least as
	// tight as EVERY entry: two need not be ordered (one may loosen the
	// other on some dimension), so the list is not reduced to one. A box
	// whose resolution, layers included, is looser than any entry's tables
	// on any item of any dimension is refused at Acquire, Resolve and
	// MoveWorkspace, and UpdateProfile and UpdateSyscalls never take a box
	// below one, whoever approved the loosening (*ProfileFloorError,
	// ErrDenied, naming each minimum broken; profilefloor.go). A Spec that
	// names no profile is the loosest and breaks every entry. Empty: no
	// floor.
	MinimumProfiles []string
	// TrustedProjects are the content hashes (ProfileLayer.Hash) of the
	// project files whose loosening this host honours. Any other project
	// layer's loosening is ignored, and said in its records.
	TrustedProjects []string
	// TrustProject is the live form of TrustedProjects: asked, at each
	// profile resolution (Resolve, Acquire, an exec's, BoxInfo, Explain,
	// UpdateProfile), about each project layer whose hash is NOT in
	// TrustedProjects, so a person's "trust this file" takes effect at the
	// next Acquire with no restart. The two are combined: a hash is trusted
	// when the list has it OR the callback says so; the callback cannot
	// untrust a listed hash. ctx is the deciding call's (IdentityFrom names
	// who asked; a BoxInfo read is context.Background). Called on the
	// deciding goroutine: keep it quick, and never call back into the host.
	//
	// Key trust on (Root, Hash), not Hash alone: a hash alone trusts a
	// byte-identical file in ANY tree, including a hostile repo that
	// copied a trusted one. See ProjectTrustAsk for what each field proves.
	TrustProject func(ctx context.Context, q ProjectTrustAsk) bool
	// VerifyGrant checks a grant layer (a trust approval: its signature,
	// who approved it). nil: no grant is honoured.
	VerifyGrant func(g ProfileGrant, l ProfileLayer) error
	// Remedy is opt-in (nil, the default: off). It is asked when Resolve
	// or Acquire fails for want of something this machine could install:
	// a *ProfileUnmetError naming kinds, or an *UnmetError (a
	// ProfileUnmetError's guarantee dimension is one), whose kinds' probes
	// list Missing tokens (remedy.go). nil from it means "fixed": the host
	// probes every driver again (Reprobe) and retries the call ONCE; an
	// error is returned beside the original refusal. It runs on the
	// caller's goroutine with no lock held and may wait for a person
	// (a trust lift); ctx bounds it.
	Remedy func(ctx context.Context, ask RemedyAsk) error
}

// IsZero is true when no rule is set.
func (p HostPolicy) IsZero() bool {
	return len(p.Floor.Require) == 0 && len(p.Floor.Prefer) == 0 && len(p.Floor.Providers) == 0 &&
		len(p.Floor.Accept) == 0 && len(p.Mounts) == 0 && p.Filter == nil && len(p.Resources) == 0 && p.MaxLimits.IsZero() &&
		len(p.Profiles) == 0 && len(p.MinimumProfiles) == 0 && len(p.TrustedProjects) == 0 && p.TrustProject == nil && p.VerifyGrant == nil && p.Remedy == nil
}

// NamedMount is one host directory a Spec reaches by name.
type NamedMount struct {
	// Src is a host directory, for every kind: a docker box gets the keyed
	// directory as a bind, like bwrap (no volume a release would have to
	// find and remove).
	Src string `json:"src"`
	Dst string `json:"dst,omitempty"` // default Src
	RW  bool   `json:"rw,omitempty"`
	// Scope is REQUIRED: there is no default, and an empty Scope is a
	// config error. A shared mount is writable only with SharedRW (shared
	// RW without it is an error); a label scope is also split by owner, so a writable cache is
	// never shared across owners (dun). A label- or owner-scoped mount
	// keys on the caller's identity, so it refuses an in-process caller
	// with none: in-process callers: isolation.WithIdentity (on the ctx
	// given to Host.Acquire).
	Scope MountScope `json:"scope"`
	// Overlay mounts a READ-ONLY lower with a per-box upper (Spec.Overlays'
	// mechanism): the box writes, the shared lower never changes.
	Overlay bool `json:"overlay,omitempty"`
	// SharedRW is the host owner's explicit opt-in to bind Src itself
	// read-write into every box that names the mount, whoever its owner:
	// the user's warm build cache (~/.cache/go-build), shared with the
	// host and every other box. It needs Scope shared and RW, and refuses
	// Overlay (that is the safe way to share a cache) and Verified (no
	// statement makes a directory every box writes trustworthy: box A
	// plants a go-build action entry, box B and the host link it). A box
	// that names it loses cache.no-poison outright, never kept as
	// declared, and its Narrowed says which mount took it; under a
	// profile it is the caches dimension's shared-rw item (balanced and
	// stronger deny it unless a layer allows it; open and loose allow it).
	// Only HostPolicy can say it: a Spec reaches the mount by name
	// (Spec.Named), never by a path of its own.
	SharedRW bool `json:"shared_rw,omitempty"`
	// Verified is the host's statement of why its content can be trusted
	// ("go.sum + sumdb", "pnpm integrity"). It is recorded as a DECLARED
	// basis for cache.no-poison, never Probed: a box's env can turn
	// content verification off.
	Verified string `json:"verified,omitempty"`
	// A named mount is a mount of its own, apart from the box's Tree and
	// every other mount: a hardlink between them is EXDEV ("invalid
	// cross-device link"). Tools that hardlink out of a cache into the
	// tree (uv, pnpm) fall back to copying, or need their copy mode
	// (UV_LINK_MODE=copy, pnpm's package-import-method=copy).
	//
	// Cache budgets the mount's directory (design §15, disk.go): the sweep
	// trims it by its Kind's rule, and under a disk floor. Its Src is
	// checked at NewLocalHost (absolute, clean, this uid's directory, not
	// /, $HOME or the scratch or state dir). nil: never trimmed, and a
	// writable one is a Health warning.
	Cache *CacheBudget `json:"cache,omitempty"`
	// Medium is where Src is (medium.go): "" or MediumDisk, a directory
	// the owner provisions; MediumMemory, a directory under
	// $XDG_RUNTIME_DIR (made by the host if absent), RAM shared with the
	// login session's sockets, so it REQUIRES a Cache budget whose
	// MaxBytes is at most half that tmpfs, and the trimmer keeps a free
	// floor there (max(64 MiB, 25%)). It lives until the user's last
	// logout, or until reboot with linger (Health hints `loginctl
	// enable-linger` when linger is off). Its bytes are counted against
	// the host, never a box. Lima refuses one.
	Medium Medium `json:"medium,omitempty"`
}

// MountScope is how a named mount is keyed.
type MountScope string

const (
	// ScopeShared: one directory for every box (<Src>). Read-only, or
	// read-only with Overlay, or (SharedRW, the owner's opt-in) Src itself
	// read-write.
	ScopeShared MountScope = "shared"
	// ScopeOwner: one per owner (<Src>/<sha(owner)>).
	ScopeOwner MountScope = "owner"
	// ScopeLabelPrefix + key: one per owner and label value
	// (<Src>/<sha(owner, value)>), e.g. "label:project".
	ScopeLabelPrefix = "label:"
)

// Declaration is what a host without walls (KindHost, a raw host in a VM
// or container) claims, and who stands behind it. A declared guarantee
// meets a Require only when Policy.Accept includes Declared. (The design
// calls the type Declared; that name is the Provenance constant, and Go
// cannot have both.)
type Declaration struct {
	Guarantees []Guarantee `json:"guarantees"`
	// By is the deployment that stands behind them: the guarantees' Basis
	// ("k8s/agents-small").
	By string `json:"by"`
}

// HostPolicyError is a Spec the host owner's policy refuses: Rule names the
// rule ("Floor.Providers", "Mounts[gocache]", "Filter"), Reason says why.
// It wraps ErrDenied (and the Filter's own error), so it crosses a link as
// a denial.
type HostPolicyError struct {
	Rule   string
	Reason string
	Err    error // the Filter's error, when Rule is "Filter"
}

func (e *HostPolicyError) Error() string {
	msg := fmt.Sprintf("isolation: the host's policy refuses the spec: HostPolicy.%s: %s", e.Rule, e.Reason)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *HostPolicyError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrDenied, e.Err}
	}
	return []error{ErrDenied}
}

// binds is whether the Floor asks for anything a pick decides on. A Spec
// with neither Kind nor Policy is accepted on a host whose floor binds:
// the owner's policy is the box's.
func (p Policy) binds() bool { return len(p.Require) > 0 || len(p.Providers) > 0 }

// checkHostPolicy refuses a HostPolicy that would not mean what it says,
// at NewLocalHost: before any box, so a typo is never a rule that binds
// nothing.
func checkHostPolicy(p HostPolicy) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("isolation: LocalHostConfig.Policy.%s", fmt.Sprintf(format, a...))
	}
	if err := checkPolicy(p.Floor); err != nil {
		return bad("Floor: %v", err)
	}
	for _, k := range p.Floor.Providers {
		if driverOf(k) == nil {
			return bad("Floor.Providers: %q is not a provider", k)
		}
	}
	for name, ls := range p.Profiles {
		if profileIndex(name) < 0 || strings.Contains(name, "@") {
			return bad("Profiles[%s]: not a profile name (%s)", name, strings.Join(ProfileNames, ", "))
		}
		st, err := resolveProfile(&ProfileSpec{Name: name}, ProfileOptions{Host: ls}, nil)
		if err == nil {
			err = st.composeSyscalls(nil, "")
		}
		if err != nil {
			return bad("Profiles[%s]: %v", name, err)
		}
	}
	if _, err := floorsOf(p.MinimumProfiles); err != nil {
		return fmt.Errorf("isolation: LocalHostConfig.Policy.MinimumProfiles%w", err)
	}
	for name, m := range p.Mounts {
		if err := checkNamedMount(name, m); err != nil {
			return bad("Mounts[%s]: %v", name, err)
		}
	}
	return nil
}

func checkNamedMount(name string, m NamedMount) error {
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return errors.New("a mount name is non-empty, with no / or NUL")
	}
	if !filepath.IsAbs(m.Src) {
		return fmt.Errorf("Src %q is not an absolute path", m.Src)
	}
	if m.Dst != "" && !filepath.IsAbs(m.Dst) {
		return fmt.Errorf("Dst %q is not an absolute path", m.Dst)
	}
	if err := checkMedium("Medium", m.Medium); err != nil {
		return err
	}
	if m.SharedRW {
		switch {
		case m.Scope != ScopeShared:
			return fmt.Errorf("SharedRW is a shared mount's opt-in: Scope %q is keyed, so it is not shared (drop SharedRW, or make Scope shared)", m.Scope)
		case !m.RW:
			return errors.New("SharedRW needs RW: a read-only shared mount needs no opt-in")
		case m.Overlay:
			return errors.New("SharedRW and Overlay contradict: an Overlay keeps Src read-only (drop SharedRW to keep cache.no-poison)")
		case m.Verified != "":
			return errors.New("SharedRW refuses Verified: every box writes Src, so no statement keeps cache.no-poison for it")
		}
	}
	switch {
	case m.Scope == "":
		return errors.New("Scope is required (shared, owner or label:<key>): there is no default")
	case m.Scope == ScopeShared:
		// A shared directory written from one box is every box's: only an
		// Overlay (a per-box upper) makes a shared mount writable.
		if m.RW && !m.Overlay && !m.SharedRW {
			return errors.New("a shared mount is writable only with SharedRW (every box then writes Src, and loses cache.no-poison): make it read-only, or an Overlay (a per-box upper), or set SharedRW")
		}
	case m.Scope == ScopeOwner:
	case strings.HasPrefix(string(m.Scope), ScopeLabelPrefix):
		if strings.TrimPrefix(string(m.Scope), ScopeLabelPrefix) == "" {
			return errors.New("a label scope names its label: label:<key>")
		}
	default:
		return fmt.Errorf("Scope %q is not shared, owner or label:<key>", m.Scope)
	}
	return nil
}

// checkDeclaration refuses a Declaration that would not mean what it says:
// an unknown guarantee, or a claim nobody stands behind.
func checkDeclaration(d *Declaration) error {
	if d == nil {
		return nil
	}
	if strings.TrimSpace(d.By) == "" {
		return errors.New("isolation: LocalHostConfig.Declared.By is required: a declared guarantee names who stands behind it")
	}
	for _, g := range d.Guarantees {
		if !slices.Contains(AllGuarantees, g) {
			return fmt.Errorf("isolation: LocalHostConfig.Declared: %q is not a guarantee (%s)", g, joinG(AllGuarantees))
		}
	}
	return nil
}

// declare is p with what the host's Declaration claims, when p is
// KindHost's: each declared guarantee Declared, its Basis the declaration's
// By. A guarantee the probe itself measured stays Probed (the stronger
// word for the same claim). Any other kind's probe is returned as it is: a
// declaration speaks for the raw host only.
func declare(p Probe, d *Declaration) Probe {
	if p.Kind != KindHost || d == nil {
		return p
	}
	p.Guarantees = slices.Clone(p.Guarantees)
	prov := make(map[Guarantee]Provenance, len(p.Provenance)+len(d.Guarantees))
	for g, v := range p.Provenance {
		prov[g] = v
	}
	basis := map[Guarantee]string{}
	for g, v := range p.Basis {
		basis[g] = v
	}
	for _, g := range d.Guarantees {
		if prov[g] == Probed && slices.Contains(p.Guarantees, g) {
			continue
		}
		if !slices.Contains(p.Guarantees, g) {
			p.Guarantees = append(p.Guarantees, g)
		}
		prov[g] = Declared
		basis[g] = "declared by " + d.By
	}
	p.Provenance, p.Basis = prov, basis
	return p
}

// keyOf is the per-scope directory name: sha256 of the parts, NUL
// separated (an owner id never holds NUL), hex.
func keyOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// namedDir is where named mount m reaches for owner and labels: <Src> for
// shared, <Src>/<sha(owner)> for owner, <Src>/<sha(owner, value)> for a
// label scope. A label scope is ALSO split by owner, so a writable cache is
// never shared across owners (dun). A keyed scope needs an owner (an
// anonymous caller would share one directory with every other) and, for a
// label scope, the label.
func namedDir(name string, m NamedMount, owner string, labels map[string]string) (string, error) {
	refuse := func(reason string) error {
		return &HostPolicyError{Rule: "Mounts[" + name + "]", Reason: reason}
	}
	switch {
	case m.Scope == ScopeShared:
		return m.Src, nil
	case owner == "":
		return "", refuse(fmt.Sprintf("the mount is scoped %s and the caller has no identity to key it by", m.Scope))
	case m.Scope == ScopeOwner:
		return filepath.Join(m.Src, keyOf(owner)), nil
	default:
		key := strings.TrimPrefix(string(m.Scope), ScopeLabelPrefix)
		v, ok := labels[key]
		if !ok {
			return "", refuse(fmt.Sprintf("the mount is scoped by label %q and the spec has no such label", key))
		}
		return filepath.Join(m.Src, keyOf(owner, v)), nil
	}
}

// namedRW is one read-write bound named mount, for narrow: its name, its
// Verified statement ("" when it has none), and whether it is SharedRW.
type namedRW struct {
	name     string
	verified string
	shared   bool
}

// resolveNamed is spec with its Named mounts as binds (Mounts, or Overlays
// for an Overlay mount), and every read-write bound Mount's namedRW by its
// index in the result's Mounts (narrow). With create, a keyed
// directory is made (0700) under its Src, which must exist: the owner
// provisions Src, a box never makes it. Without (Resolve), nothing is made.
func resolveNamed(pol HostPolicy, owner string, spec Spec, create bool) (Spec, map[int]namedRW, error) {
	if len(spec.Named) == 0 {
		return spec, nil, nil
	}
	var verified map[int]namedRW
	spec.Mounts = slices.Clone(spec.Mounts)
	spec.Overlays = slices.Clone(spec.Overlays)
	seen := map[string]bool{}
	for _, name := range spec.Named {
		m, ok := pol.Mounts[name]
		if !ok {
			return Spec{}, nil, &HostPolicyError{Rule: "Mounts", Reason: fmt.Sprintf("no named mount %q", name)}
		}
		if seen[name] {
			return Spec{}, nil, &HostPolicyError{Rule: "Mounts[" + name + "]", Reason: "named twice"}
		}
		seen[name] = true
		dir, err := namedDir(name, m, owner, spec.Labels)
		if err != nil {
			return Spec{}, nil, err
		}
		if create {
			if fi, err := os.Stat(m.Src); err != nil || !fi.IsDir() {
				return Spec{}, nil, &HostPolicyError{Rule: "Mounts[" + name + "]", Reason: fmt.Sprintf("Src %s is not a directory here (the owner provisions it)", m.Src)}
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return Spec{}, nil, fmt.Errorf("isolation: named mount %s: %w", name, err)
			}
		}
		dst := m.Dst
		if dst == "" {
			dst = m.Src
		}
		if m.Overlay {
			spec.Overlays = append(spec.Overlays, Overlay{Lower: dir, Dst: dst})
			continue
		}
		if m.RW {
			// Every writable named mount is keyed by owner or label, or is
			// SharedRW, so shared across boxes: narrow drops
			// cache.no-poison for it, keeping it declared only on a
			// Verified statement (never for SharedRW).
			if verified == nil {
				verified = map[int]namedRW{}
			}
			verified[len(spec.Mounts)] = namedRW{name: name, verified: m.Verified, shared: m.SharedRW}
		}
		spec.Mounts = append(spec.Mounts, Mount{Src: dir, Dst: dst, RW: m.RW})
	}
	return spec, verified, nil
}

// ProjectTrustAsk is what HostPolicy.TrustProject is asked about one
// project layer. Hash and Root are the host's own facts; Name is the
// caller's label, shown to a person but never a key.
type ProjectTrustAsk struct {
	// Hash is ProfileLayer.Hash, computed by the host from the layer's
	// whole content: what a person reviewed.
	Hash string
	// Root is the box's project root (Spec.Tree) as this host resolved
	// it: cleaned, with symlinks resolved on the host, so two spellings
	// of one tree are one root and a symlink cannot borrow another
	// tree's trust. "" when the box has no Tree. The Spec's caller chose
	// the tree; the host resolved where it really is.
	Root string
	// Name is the layer's Name as the caller sent it
	// (".dun/isolation.json"): a label for the person, not proof of where
	// the file came from (it is read from a box-writable tree).
	Name string
}
