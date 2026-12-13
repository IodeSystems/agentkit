package fleet

// A live box's system-call filter update (isolation's Host.UpdateSyscalls,
// design §18) through a member session: the session's own boxes only,
// the member's Ceiling asked first (as OpSyscallsLoosen when the update
// loosens, as host.syscalls when it only tightens), then the member's
// host decides as for any caller (its Authorizer for a loosening by
// anyone but the owner).

import (
	"context"
	"fmt"

	"github.com/iodesystems/agentkit/isolation"
)

type syscallsUpdater interface {
	UpdateSyscalls(ctx context.Context, box string, u isolation.SyscallUpdate) error
	SyscallsUpdateLoosens(box string, u isolation.SyscallUpdate) (bool, error)
}

// UpdateSyscalls is host.syscalls on the member: the session's box only.
func (h sessionHost) UpdateSyscalls(ctx context.Context, box string, u isolation.SyscallUpdate) error {
	if !h.mine(box) {
		return notFound(box)
	}
	up, ok := h.m.host.(syscallsUpdater)
	if !ok {
		return fmt.Errorf("fleet: member: host.syscalls: %w", isolation.ErrNotImplemented)
	}
	loosens, err := up.SyscallsUpdateLoosens(box, u)
	if err != nil {
		return err
	}
	op := "host.syscalls"
	if loosens {
		op = isolation.OpSyscallsLoosen
	}
	if err := h.ceil(ctx, isolation.Access{Op: op, Box: box, Target: box}); err != nil {
		return err
	}
	return up.UpdateSyscalls(ctx, box, u)
}
