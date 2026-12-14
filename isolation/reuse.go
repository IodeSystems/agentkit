package isolation

// Reuse and the after-policy (design §8; dun's defaults, aw4 5b). Both are
// FLEET PLACEMENT concepts: the fleet Manager applies them when it picks a
// member for a box. A LocalHost applies neither: every box is destroyed at
// Release, and a box never retires its machine. Root() is not an Acquire,
// so neither applies to the root box.
//
// The zero values are the safe ones: a machine with no tenant before
// (complete history, none), terminated after the box.

import (
	"fmt"
	"strings"
	"time"
)

// ReuseScope is which earlier tenants a box accepts on its machine.
type ReuseScope string

const (
	// ReuseFresh is the DEFAULT: a machine with no tenant before. Only a
	// provider-created machine (Complete history, zero uses) has it.
	ReuseFresh ReuseScope = ""
	// ReuseOwner: only this owner's boxes ran there before.
	ReuseOwner ReuseScope = "owner"
	// ReuseLabelPrefix + key ("label:project"): only boxes of this owner
	// with the same label value. Always split by owner. There is no "any":
	// with "never wipe-reuse across owners" (dun) it would equal owner.
	ReuseLabelPrefix = "label:"
)

// AfterPolicy is what happens to a provider machine after the box.
type AfterPolicy string

const (
	// AfterDestroy is the DEFAULT: the machine is terminated after the box.
	AfterDestroy AfterPolicy = ""
	// AfterWipe: a CLEAN CleanupReport returns the slot for reuse. A dirty
	// one taints the member; a NotChecked one never allows the reuse.
	AfterWipe AfterPolicy = "wipe"
)

// MachineHistory is what a fleet knows of the machine a box runs on.
type MachineHistory struct {
	// ID is the PROVIDER INSTANCE id (persisted in fleet.Store), not per
	// boot.
	ID    string    `json:"id"`
	Since time.Time `json:"since"`
	// Complete is false for a static machine: its life before the agent
	// is unknown, so it is never fresh.
	Complete bool `json:"complete"`
	Uses     int  `json:"uses"`
	Owners   int  `json:"owners"` // distinct owners, not who
}

// checkReuse refuses a Reuse or After value that is not one of the above.
func checkReuse(s Spec) error {
	switch r := s.Reuse; {
	case r == ReuseFresh, r == ReuseOwner:
	case strings.HasPrefix(string(r), ReuseLabelPrefix) && len(r) > len(ReuseLabelPrefix):
	default:
		return fmt.Errorf("isolation: Spec.Reuse %q is not fresh (\"\"), owner or label:<key>", r)
	}
	if s.After != AfterDestroy && s.After != AfterWipe {
		return fmt.Errorf("isolation: Spec.After %q is not destroy (\"\") or wipe", s.After)
	}
	return nil
}
