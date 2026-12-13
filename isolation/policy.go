package isolation

// Host-owner policy (design §6; aw4 gap 5, Carl's fixed-profile host) and
// declared guarantees (§7). The person who runs the host agent decides what
// every box on it must have (Floor), which host directories a Spec may use
// and how they are keyed (named mounts, never paths), and what a raw host
// without walls may claim (Declaration). A Spec can only ask for less of what
// the owner allows; nothing here loosens it.
//
// Wave 1 is types only: a LocalHostConfig with a non-zero Policy or a
// Declared, and a Spec with Named, are ErrNotImplemented. A Floor that was
// accepted and then ignored would be a silent loosening, so it is refused.

import "context"

// HostPolicy is the host owner's rules for every Acquire.
type HostPolicy struct {
	// Floor is required of EVERY Acquire, Kind specs included: its Require
	// is added to the box's, its Prefer to Prefer. Unmet fails closed
	// (UnmetError).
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
}

// IsZero is true when no rule is set.
func (p HostPolicy) IsZero() bool {
	return len(p.Floor.Require) == 0 && len(p.Floor.Prefer) == 0 && len(p.Floor.Providers) == 0 &&
		len(p.Floor.Accept) == 0 && len(p.Mounts) == 0 && p.Filter == nil && len(p.Resources) == 0
}

// NamedMount is one host directory (or docker volume prefix) a Spec reaches
// by name.
type NamedMount struct {
	// Src is a host directory (bwrap, lima) or volume name prefix (docker).
	Src string `json:"src"`
	Dst string `json:"dst,omitempty"` // default Src
	RW  bool   `json:"rw,omitempty"`
	// Scope is REQUIRED: there is no default, and an empty Scope is a
	// config error. A shared mount is never writable (shared RW is an
	// error); a label scope is also split by owner, so a writable cache is
	// never shared across owners (dun).
	Scope MountScope `json:"scope"`
	// Overlay mounts a READ-ONLY lower with a per-box upper (Spec.Overlays'
	// mechanism): the box writes, the shared lower never changes.
	Overlay bool `json:"overlay,omitempty"`
	// Verified is the host's statement of why its content can be trusted
	// ("go.sum + sumdb", "pnpm integrity"). It is recorded as a DECLARED
	// basis for cache.no-poison, never Probed: a box's env can turn
	// content verification off.
	Verified string `json:"verified,omitempty"`
}

// MountScope is how a named mount is keyed.
type MountScope string

const (
	// ScopeShared: one directory for every box (<Src>). Read-only, or
	// read-only with Overlay.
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
