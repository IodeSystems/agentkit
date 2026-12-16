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
	"io"
	"maps"
	"slices"
	"strconv"
)

// boxBroker is a box's binding and the in-box listener feeding it.
type boxBroker struct {
	bind *BrokerBinding
	x    interface{ Close() error }
}

// brokerAdmit refuses a Spec.Broker this HOST cannot serve whatever the
// kind: no broker, or a route it does not have (ErrDenied). Acquire asks
// it before the pick, so the caller learns the policy's reason on every
// OS, not that the kind cannot run here (bwrap on macOS) and, after
// fixing that, the real one.
func (h *LocalHost) brokerAdmit(spec Spec) error {
	if len(spec.Broker) == 0 {
		return nil
	}
	if h.cfg.Broker == nil {
		return fmt.Errorf("isolation: Spec.Broker %v: this host has no egress broker (LocalHostConfig.Broker): %w", spec.Broker, ErrDenied)
	}
	return h.cfg.Broker.Check(spec.Broker)
}

// brokerStart refuses a Spec.Broker this host or kind cannot serve, and
// names the broker in the box's environment (start is what the driver
// starts, not the record).
func (h *LocalHost) brokerStart(spec Spec, kind Kind, start *Spec) error {
	if len(spec.Broker) == 0 {
		return nil
	}
	if err := h.brokerAdmit(spec); err != nil {
		return err
	}
	// The pick already left out a kind or network mode that cannot hold
	// the listener (brokerRule); checked again here, on what starts.
	if why := brokerNamespace(kind, spec); why != "" {
		return fmt.Errorf("isolation: Spec.Broker: %s: %w", why, ErrNotImplemented)
	}
	start.Env = append(slices.Clone(start.Env), BrokerEnv+"="+h.cfg.Broker.URL())
	return nil
}

// brokerNamespace is why a box of kind with spec has no network namespace
// of its OWN for the broker's listener, "" when it has one. The listener is
// 127.0.0.1:<port> in the box's namespace; where that namespace is shared,
// so is the listener, and with it the box's routes and credential: every
// process there could call them, recorded as the box's (security review 4,
// H1: a NetFull bwrap box's listener was on the host's loopback, reached by
// a host process and by another NetFull box, and a second NetFull broker
// box failed with EADDRINUSE).
//
//   - host, landlock: no namespace of their own at all;
//   - bwrap with NetFull: bwrap unshares the network only for none, and
//     pasta makes one for egress and domain rules; full is the host's;
//   - lima with NetFull: the same, in the guest: the guest's namespace,
//     shared by the guest's other boxes and processes;
//   - docker: always a namespace of its own (--network none or bridge,
//     never host): every mode takes the broker.
func brokerNamespace(kind Kind, spec Spec) string {
	switch kind {
	case KindDocker:
		return ""
	case KindBwrap, KindLima:
		if netOf(spec) == NetFull {
			return fmt.Sprintf("a %s box with network full shares its network namespace (the %s's), so the broker's listener would be open to every process there; use none or egress", kind, map[Kind]string{KindBwrap: "host", KindLima: "lima guest"}[kind])
		}
		return ""
	}
	return fmt.Sprintf("a %s box has no network namespace of its own for the broker's listener", kind)
}

// brokerRule makes a kind unavailable for a Spec.Broker it cannot hold
// in a namespace of the box's own (brokerNamespace): Resolve and the pick
// say why, and a Policy pick goes on to a kind that can.
func brokerRule(p Probe, spec Spec) Probe {
	if !p.Available || len(spec.Broker) == 0 {
		return p
	}
	if why := brokerNamespace(p.Kind, spec); why != "" {
		p.Available = false
		p.Reason = "Spec.Broker: " + why
	}
	return p
}

// brokerOnlyWhy is why spec's box has a way in or out other than its
// broker routes, "" when it has none: what net.broker claims, the Spec
// side of it (profileUses asks network unbrokered for the same fields).
func brokerOnlyWhy(spec Spec) string {
	switch {
	case len(spec.Broker) == 0:
		return "no Spec.Broker route"
	case netOf(spec) != NetNone:
		return "network " + string(netOf(spec))
	case len(spec.HostPorts) > 0:
		return "a host port"
	case len(spec.Rules) > 0:
		// Every rule, a deny one too: none has no rule to refine, and a
		// rule of any action moves a box off its preset's mechanism (a
		// docker box's deny domain rule put it on the bridge, reachable
		// from the other boxes there, security review 5, M1).
		return "a network rule"
	case len(spec.Uses) > 0:
		return "a use of an endpoint"
	case len(spec.Expose) > 0:
		return "an exposed endpoint"
	}
	return ""
}

// brokerClaim is p with net.broker claimed for a box with spec: its
// broker routes are its only network (brokerOnlyWhy), its namespace is
// its own (brokerNamespace), and p claims net.policy for it, the
// enforcement of the none it rests on. The provenance is net.policy's,
// and so is the strength: bwrap's is a mechanism check (pasta and nft,
// each start fails closed), docker's measured per mode. Anything else:
// p without net.broker, whatever claimed it before: an operator's
// declaration (LocalHostConfig.Declared) cannot make a box with a full network
// broker-only, so a declared net.broker is dropped here and only these
// conditions ever claim it (security review 5, L1).
func brokerClaim(p Probe, spec Spec) Probe {
	p = dropBroker(p)
	pv := claimedAs(p, GNetPolicy)
	if pv == "" || brokerOnlyWhy(spec) != "" || brokerNamespace(p.Kind, spec) != "" {
		return p
	}
	p.Guarantees = append(slices.Clone(p.Guarantees), GNetBroker)
	p.Provenance = maps.Clone(p.Provenance)
	p.Provenance[GNetBroker] = pv
	p.Basis = maps.Clone(p.Basis)
	if p.Basis == nil {
		p.Basis = map[Guarantee]string{}
	}
	basis := "network none, no network rule, host port, use or exposed endpoint, and the broker's listener on the box's own loopback"
	if b := p.Basis[GNetPolicy]; b != "" {
		basis += "; the none is net.policy's: " + b
	}
	p.Basis[GNetBroker] = basis
	return p
}

// dropBroker is p with no net.broker claim (its provenance and basis
// gone with it).
func dropBroker(p Probe) Probe {
	if !slices.Contains(p.Guarantees, GNetBroker) {
		return p
	}
	p.Guarantees = slices.DeleteFunc(slices.Clone(p.Guarantees), func(g Guarantee) bool { return g == GNetBroker })
	p.Provenance = maps.Clone(p.Provenance)
	delete(p.Provenance, GNetBroker)
	p.Basis = maps.Clone(p.Basis)
	delete(p.Basis, GNetBroker)
	return p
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

// brokerCarry is b's broker exposure for its BoxHandover (nil: none).
func (b *localBox) brokerCarry() *brokerCarry {
	if b.broker == nil {
		return nil
	}
	x, ok := b.broker.x.(*remoteExposure)
	if !ok {
		return nil
	}
	return &brokerCarry{Expose: x.id, Addr: x.addr}
}

// rebindBroker registers b's broker exposure on rs, the scope a thaw put
// on b's link: the box agent's listener (it never noticed the freeze)
// names the same exposure, and its connections go to the same binding.
func (b *localBox) rebindBroker(rs *RemoteScope) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.broker == nil {
		return
	}
	x, ok := b.broker.x.(*remoteExposure)
	if !ok {
		return
	}
	rs.mux.mu.Lock()
	rs.mux.exposes[x.id] = b.broker.bind.Dial
	rs.mux.mu.Unlock()
	b.broker.x = &remoteExposure{r: rs, id: x.id, addr: x.addr}
}

// adoptBroker is a successor's half of a box's broker: a binding of its
// own (this host's Broker, from the box's record: its id, owner, labels
// and routes), registered under the exposure the box agent still listens
// with. A host with no broker, or one that no longer has the box's
// routes, records box.broker-lost: the box's calls to it fail (no
// exposure answers), the box runs on.
func (h *LocalHost) adoptBroker(b *localBox, bc *brokerCarry) {
	if bc == nil || bc.Expose == "" {
		return
	}
	lost := func(why string) {
		h.event(Event{Kind: "box.broker-lost", Access: &Access{Box: b.id, Target: why}})
	}
	if h.cfg.Broker == nil {
		lost("this host has no egress broker (LocalHostConfig.Broker)")
		return
	}
	bind, err := h.cfg.Broker.Attach(BrokerBox{ID: b.id, Owner: b.owner, Labels: b.spec.Labels,
		Routes: slices.Clone(b.spec.Broker), Record: b.netEvent})
	if err != nil {
		lost(err.Error())
		return
	}
	b.scope.mux.mu.Lock()
	b.scope.mux.exposes[bc.Expose] = bind.Dial
	b.scope.mux.mu.Unlock()
	b.broker = &boxBroker{bind: bind, x: &remoteExposure{r: b.scope, id: bc.Expose, addr: bc.Addr}}
}

// brokerOnlyRefuse refuses op (Scope.Dial, Scope.Expose) on b when b is
// broker-only: it claims net.broker, or its profile denies network
// unbrokered now (the profile judged at the call, so a layer that denies
// it since the start binds too). Both are a way in or out other than the
// broker's routes: an Expose is a listener inside the box ferried to the
// caller (egress), a Dial a connection into the box's namespace (ingress),
// and either carries bytes both ways. Neither goes through Spec.Rules: the
// gate (the Authorizer) is the only other check they have, and it decides
// who may call, not what the box's network is (security review 5, M2).
// The broker's own listener is the host's (attachBroker: b.scope, never
// this handle). A profile that cannot be judged now refuses too.
func (b *localBox) brokerOnlyRefuse(ctx context.Context, op string) error {
	if slices.Contains(b.pv.Guarantees, GNetBroker) {
		return fmt.Errorf("isolation: %s: box %s claims net.broker (its broker routes are its only network): %w", op, b.id, ErrDenied)
	}
	pa, err := b.profileOf(ctx)
	if err != nil {
		return fmt.Errorf("isolation: %s: box %s: its profile: %w", op, b.id, err)
	}
	if pa != nil && slices.Contains(pa.requires, GNetBroker) {
		return fmt.Errorf("isolation: %s: box %s's profile denies network unbrokered (its broker routes are its only network): %w", op, b.id, ErrDenied)
	}
	return nil
}

// Dial is the box's Scope.Dial, refused on a broker-only box.
func (x *boxHandle) Dial(ctx context.Context, network, addr string) (Conn, error) {
	if err := x.b.brokerOnlyRefuse(ctx, "dial"); err != nil {
		return nil, err
	}
	return x.RemoteScope.Dial(ctx, network, addr)
}

// Expose is the box's Scope.Expose, refused on a broker-only box.
func (x *boxHandle) Expose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error) {
	if err := x.b.brokerOnlyRefuse(ctx, "expose"); err != nil {
		return nil, err
	}
	return x.RemoteScope.Expose(ctx, network, addr, dial)
}

// Dial is the workspace's Scope.Dial: the box's network, the box's rule.
func (w *hostWorkspace) Dial(ctx context.Context, network, addr string) (Conn, error) {
	if err := w.b.brokerOnlyRefuse(ctx, "dial"); err != nil {
		return nil, err
	}
	return w.RemoteScope.Dial(ctx, network, addr)
}

// Expose is the workspace's Scope.Expose: the box's network, the box's rule.
func (w *hostWorkspace) Expose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error) {
	if err := w.b.brokerOnlyRefuse(ctx, "expose"); err != nil {
		return nil, err
	}
	return w.RemoteScope.Expose(ctx, network, addr, dial)
}
