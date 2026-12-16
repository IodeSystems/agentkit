package fleet

// A live box's system-call filter update (isolation's Host.UpdateSyscalls,
// host.syscalls, design §18) through the fleet. The Manager forwards it to
// the member that holds the box, as the caller (a caller sideways to the
// box is asked OpSideways at the Manager first, as for a profile update);
// the member's session serves it for its own boxes only, its Ceiling asked
// first (as OpSyscallsLoosen when the update loosens, as host.syscalls when
// it only tightens), then the member's host decides as for any caller.
//
// Whether an update loosens is the member's to know (it compares the
// update with the filter the box runs), so a loosening's OpSyscallsLoosen
// is RELAYED, as a profile update's is (profilemove.go): the member's
// ManagerDecides sends it back to the Manager (member.authorize), which
// decides it with the fleet's Authorizer as the forwarded call's caller,
// Sideways, while the call is in flight. An approver's narrowed answer
// (Decision.Syscalls) and its end (Decision.Until) cross back and are
// judged at the member as any answer is. A member host with an Authorizer
// of its own (not ManagerDecides) decides the loosening itself.

import (
	"context"
	"fmt"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/mcpmgr"
)

type syscallsUpdater interface {
	UpdateSyscalls(ctx context.Context, box string, u isolation.SyscallUpdate) error
}

// syscallsMeasurer is a member host that says whether an update loosens
// (LocalHost, RemoteHost): what the member's Ceiling is asked it as.
type syscallsMeasurer interface {
	SyscallsUpdateLoosens(box string, u isolation.SyscallUpdate) (bool, error)
}

// UpdateSyscalls is host.syscalls on the member: the session's box only,
// the Ceiling asked first, and a loosening relayed.
func (h sessionHost) UpdateSyscalls(ctx context.Context, box string, u isolation.SyscallUpdate) error {
	if !h.mine(box) {
		return notFound(box)
	}
	up, ok := h.m.host.(syscallsUpdater)
	ms, ok2 := h.m.host.(syscallsMeasurer)
	if !ok || !ok2 {
		return fmt.Errorf("fleet: member: host.syscalls: %w", isolation.ErrNotImplemented)
	}
	loosens, err := ms.SyscallsUpdateLoosens(box, u)
	if err != nil {
		return err
	}
	op := "host.syscalls"
	if loosens {
		op = isolation.OpSyscallsLoosen
	}
	asked := u
	if err := h.ceil(ctx, isolation.Access{Op: op, Box: box, Target: box, Syscalls: &asked}); err != nil {
		return err
	}
	// The Ceiling was asked the loosening just now, with the update: the
	// relay does not ask it again (a Ceiling that asks a person would ask
	// twice).
	return up.UpdateSyscalls(h.relaying(ctx, box, isolation.OpSyscallsLoosen), box, u)
}

// UpdateSyscalls is host.syscalls on a fleet box: forwarded to its member
// as the caller, where the box's host judges it (isolation's
// LocalHost.UpdateSyscalls) and asks a loosening here (relayed). A caller
// sideways to the box is asked OpSideways first, here.
func (m *Manager) UpdateSyscalls(ctx context.Context, id string, u isolation.SyscallUpdate) error {
	pb, err := m.placedOf(id)
	if err != nil {
		return err
	}
	if sidewaysFor(isolation.IdentityFrom(ctx), pb) {
		if err := m.owns(ctx, pb, "syscalls"); err != nil {
			return err
		}
	}
	mb := m.memberOf(pb)
	if mb == nil {
		member, _, _ := splitID(id)
		return &mcpmgr.HostUnavailableError{Host: member, Err: isolation.ErrClosed}
	}
	defer m.relayBegin(ctx, mb, pb, relaySyscalls)()
	return mb.rh.UpdateSyscalls(ctx, pb.inner, u)
}

var (
	_ syscallsUpdater = (*Manager)(nil)
	_ syscallsUpdater = sessionHost{}
)
