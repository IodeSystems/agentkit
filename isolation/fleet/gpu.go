package fleet

// GPU placement (design §8, §14): a member's cards are counted per member,
// as its slots are. A box that asks for GPUs goes only to a member whose
// Capacity lists every card it names ("all": the member has at least one);
// GPUExclusive is honoured between this Manager's boxes before the member
// is asked (the member's own ledger refuses a card another Manager's box
// holds, ErrBusy). And GPU memory is not scrubbed between processes, so
// after one owner's GPU box a member takes no other owner's box at all
// (MachineRecord.GPUTenants, kept across a recreate) unless its pool
// declares a scrub (Pool.GPUScrub): the reuse check alone, which a wipe
// passes, cannot see what a card kept.

import (
	"fmt"
	"slices"

	"github.com/iodesystems/agentkit/isolation"
)

// gpuRes is one box's cards on a member, held from the placement's
// reservation (before the box exists) to the box's end.
type gpuRes struct {
	box   string // the placed id once there is one ("" while reserved)
	holds []isolation.GPUHold
}

// gpuHoldsOn resolves spec's cards on mb's Capacity ("all": every card),
// or says why mb cannot have them (hard: no retry makes them appear).
func gpuHoldsOn(mb *member, spec isolation.Spec) ([]isolation.GPUHold, string) {
	if len(spec.GPUs) == 0 {
		return nil, ""
	}
	cards := mb.caps.GPUs
	if len(cards) == 0 {
		return nil, fmt.Sprintf("member %s has no GPU", mb.id)
	}
	var out []isolation.GPUHold
	if len(spec.GPUs) == 1 && spec.GPUs[0] == isolation.GPUAll {
		for _, c := range cards {
			out = append(out, isolation.GPUHold{UUID: c.UUID, Exclusive: spec.GPUExclusive})
		}
		return out, ""
	}
	for _, u := range spec.GPUs {
		if !slices.ContainsFunc(cards, func(c isolation.GPUState) bool { return c.UUID == u && !c.Missing }) {
			return nil, fmt.Sprintf("member %s has no GPU %s", mb.id, u)
		}
		out = append(out, isolation.GPUHold{UUID: u, Exclusive: spec.GPUExclusive})
	}
	return out, ""
}

// gpuBusyLocked is why holds cannot be had beside the cards this
// Manager's boxes (and reservations) on mb hold: an exclusive request on
// a card held at all, or any request on a card held exclusively; "" when
// they can.
func gpuBusyLocked(mb *member, holds []isolation.GPUHold) string {
	for r := range mb.gpus {
		for _, h := range r.holds {
			for _, w := range holds {
				if h.UUID != w.UUID || !w.Exclusive && !h.Exclusive {
					continue
				}
				who := r.box
				if who == "" {
					who = "a box being placed"
				}
				if w.Exclusive {
					return fmt.Sprintf("member %s's GPU %s is held by %s (GPUExclusive)", mb.id, w.UUID, who)
				}
				return fmt.Sprintf("member %s's GPU %s is held exclusively by %s", mb.id, w.UUID, who)
			}
		}
	}
	return ""
}

// gpuTenantLocked is why who's box may not follow another owner's GPU box
// on mb ("" when it may).
func (m *Manager) gpuTenantLocked(mb *member, rec *MachineRecord, who isolation.Identity) string {
	if rec == nil || m.pools[mb.pool].GPUScrub {
		return ""
	}
	for _, t := range rec.GPUTenants {
		if t.Owner != who.ID {
			return fmt.Sprintf("member %s ran another owner's GPU box, and GPU memory is not scrubbed between boxes (its pool declares no GPUScrub)", mb.id)
		}
	}
	return ""
}

// reserveGPUsLocked holds c's cards on its member from now.
func (c *candidate) reserveGPUsLocked() {
	if len(c.gpus) == 0 {
		return
	}
	c.gres = &gpuRes{holds: c.gpus}
	if c.mb.gpus == nil {
		c.mb.gpus = map[*gpuRes]bool{}
	}
	c.mb.gpus[c.gres] = true
}

// moveGPUsLocked moves pb's cards from the member value it was on to to
// (a new session of the same machine).
func moveGPUsLocked(pb *placed, to *member) {
	if pb.gres == nil {
		return
	}
	delete(pb.m.gpus, pb.gres)
	if to.gpus == nil {
		to.gpus = map[*gpuRes]bool{}
	}
	to.gpus[pb.gres] = true
}
