package isolation

// The LocalHost's side of the egress broker (broker.go): a Spec.Broker is
// checked before the box starts, and once it runs the box agent listens at
// 127.0.0.1:<port> in the box's network namespace (Scope.Expose), every
// connection ferried over the box's own link to this box's binding. The
// identity is the link's: the binding was made for this box, from its
// record, and nothing the box sends can name another.

import (
	"context"
	"fmt"
	"slices"
	"strconv"
)

// boxBroker is a box's binding and the in-box listener feeding it.
type boxBroker struct {
	bind *BrokerBinding
	x    interface{ Close() error }
}

// brokerStart refuses a Spec.Broker this host or kind cannot serve, and
// names the broker in the box's environment (start is what the driver
// starts, not the record).
func (h *LocalHost) brokerStart(spec Spec, kind Kind, start *Spec) error {
	if len(spec.Broker) == 0 {
		return nil
	}
	if h.cfg.Broker == nil {
		return fmt.Errorf("isolation: Spec.Broker %v: this host has no egress broker (LocalHostConfig.Broker): %w", spec.Broker, ErrDenied)
	}
	switch kind {
	case KindBwrap, KindDocker, KindLima:
	default:
		// No network namespace of its own: the listener would be the
		// host's loopback, open to every process on the machine.
		return fmt.Errorf("isolation: Spec.Broker: a %s box has no network namespace of its own for the broker's listener: %w", kind, ErrNotImplemented)
	}
	if err := h.cfg.Broker.Check(spec.Broker); err != nil {
		return err
	}
	start.Env = append(slices.Clone(start.Env), BrokerEnv+"="+h.cfg.Broker.URL())
	return nil
}

// attachBroker makes b's binding and its in-box listener.
func (h *LocalHost) attachBroker(ctx context.Context, b *localBox) error {
	if len(b.spec.Broker) == 0 || h.cfg.Broker == nil {
		return nil
	}
	bind, err := h.cfg.Broker.Attach(BrokerBox{ID: b.id, Owner: b.owner, Labels: b.spec.Labels,
		Routes: slices.Clone(b.spec.Broker), Record: b.netEvent})
	if err != nil {
		return err
	}
	b.mu.Lock()
	scope := b.scope
	b.mu.Unlock()
	x, err := scope.Expose(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(h.cfg.Broker.Port()), bind.Dial)
	if err != nil {
		_ = bind.Close()
		return fmt.Errorf("isolation: the box's broker listener (127.0.0.1:%d): %w", h.cfg.Broker.Port(), err)
	}
	b.mu.Lock()
	if b.released {
		b.mu.Unlock()
		_ = x.Close()
		_ = bind.Close()
		return ErrClosed
	}
	b.broker = &boxBroker{bind: bind, x: x}
	b.mu.Unlock()
	return nil
}

// closeBroker ends b's binding (its calls in flight) and its listener.
func (b *localBox) closeBroker() {
	b.mu.Lock()
	bb := b.broker
	b.broker = nil
	b.mu.Unlock()
	if bb != nil {
		_ = bb.x.Close()
		_ = bb.bind.Close()
	}
}
