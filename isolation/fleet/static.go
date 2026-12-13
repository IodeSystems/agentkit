package fleet

// The in-tree Provider and Attestor (dun's machines): Static for machines
// that only dial in, Paired for a person's approved key pairings. A cloud's
// (an ASG, an instance identity document) lives in its own nested module.

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// Static is a provider for machines that only dial in: never launched or
// destroyed (dun). Its Instances are the members enrolled now, and its
// machines' history is never Complete (their life before the agent is
// unknown), so a Static member is never fresh. recreate, when non-nil (a
// compose container restart), satisfies an After destroy placement: the
// member is recreated after the box and dials in again; without it a
// Static member refuses one, naming itself.
func Static(recreate func(ctx context.Context, member string) error) Provider {
	return &staticProvider{recreateFn: recreate}
}

type staticProvider struct {
	recreateFn func(ctx context.Context, member string) error

	mu  sync.Mutex
	now []string // the enrolled members, as the Manager tells it
}

// SetDesired takes only the count enrolled now: a static pool's size is
// whoever dialed in.
func (p *staticProvider) SetDesired(ctx context.Context, n int) error {
	p.mu.Lock()
	cur := len(p.now)
	p.mu.Unlock()
	if n != cur {
		return fmt.Errorf("fleet: a static pool cannot be scaled to %d: its machines only dial in (%d now)", n, cur)
	}
	return nil
}

func (p *staticProvider) Terminate(ctx context.Context, instance string) error {
	return fmt.Errorf("fleet: member %s is static: it cannot be destroyed", instance)
}

func (p *staticProvider) Instances(ctx context.Context) ([]Instance, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Instance, 0, len(p.now))
	for _, id := range p.now {
		out = append(out, Instance{ID: id, State: "running"})
	}
	return out, nil
}

func (p *staticProvider) Info() ProviderInfo { return ProviderInfo{} }

// enrolled is the Manager telling the provider who is up.
func (p *staticProvider) enrolled(ids []string) {
	p.mu.Lock()
	p.now = slices.Clone(ids)
	p.mu.Unlock()
}

// staticOf is p as a static provider, or nil.
func staticOf(p Provider) *staticProvider {
	sp, _ := p.(*staticProvider)
	return sp
}

// Paired is an Attestor over a LIVE lookup of person-approved pairings
// (dun): it is asked at each enrollment, so a new pairing enrolls without a
// manager restart and a revoked one is refused at its next session. It
// attests the machine's name only, no guarantee.
func Paired(lookup func(key []byte) (machine string, ok bool)) Attestor {
	return pairedAttestor{lookup: lookup}
}

type pairedAttestor struct {
	lookup func(key []byte) (string, bool)
}

// isPaired reports whether a is Paired's: its keys are a person's
// pairings, so it can refuse a stranger's key in the handshake, and a
// SingleOwner pool may use it.
func isPaired(a Attestor) bool {
	_, ok := a.(pairedAttestor)
	return ok
}

func (a pairedAttestor) Verify(ctx context.Context, key []byte, _ isolation.MemberHello) (Attested, error) {
	if a.lookup == nil {
		return Attested{}, fmt.Errorf("fleet: no pairing lookup")
	}
	m, ok := a.lookup(key)
	if !ok || m == "" {
		return Attested{}, fmt.Errorf("fleet: key %s is not a paired member", securelink.KeyID(key))
	}
	return Attested{Machine: m}, nil
}

// clock is time.Now, for the history a placement records.
var clock = time.Now
