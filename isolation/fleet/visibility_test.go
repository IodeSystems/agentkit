package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
	"github.com/iodesystems/agentkit/securelink"
)

// host.list hid another owner's boxes ("another's labels are not its to
// read") while host.capacity's Held returned every box the Manager placed,
// with its owner, labels and redacted spec. Held now answers as host.list.
func TestCapacityHeldShowsACallerOnlyItsOwnBoxesAsListDoes(t *testing.T) {
	att := &keyed{}
	az := func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		if a.Sideways {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "no"}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	var f *fixture
	f = newFixture(t, []Pool{{Name: "c", Provider: Static(func(ctx context.Context, m string) error { return f.recreate(ctx, m) }), Attestor: att}},
		func(c *Config) { c.Authorizer = az })
	f.enroll(att, "c-1", memberOpt{pool: "c"})
	alice := serveManager(t, f, isolation.Identity{ID: "alice", Kind: isolation.SecureKey})
	bob := serveManager(t, f, isolation.Identity{ID: "bob", Kind: isolation.SecureKey})
	spec := hostSpec(map[string]string{"customer": "acme-secret-project"})
	spec.Reuse = isolation.ReuseOwner
	b, _, err := alice.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := bob.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, bi := range c.Held {
		t.Errorf("bob's Capacity holds alice's box %s (labels %v)", bi.ID, bi.Spec.Labels)
	}
	c, err = alice.Capacity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Held) != 1 || c.Held[0].ID != b.ID() {
		t.Fatalf("alice's Capacity Held %+v, want her box %s", c.Held, b.ID())
	}
}

// A member's host.mcp and host.mcp-list are its ROOT box's servers,
// unconfined on the machine. Only the Ceiling was asked, then the member's
// host decided with ManagerDecides (it allows): a manager without
// HostAdmin reached them. They are now a host admin's only, as Root is.
func TestAManagerWithoutHostAdminCannotReachTheMembersRootMCP(t *testing.T) {
	f, att := staticFixture(t, nil)
	f.enroll(att, "s-1", memberOpt{pool: "s", links: []ManagerLink{{Addr: "pipe", Key: f.key.Public}}})
	rh := f.m.memberFor(t, "s-1").rh
	if _, err := rh.MCPList(own(t.Context())); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "host admin") {
		t.Errorf("host.mcp-list without HostAdmin: %v, want a denial naming host admin", err)
	}
	if _, err := f.m.MCP(ownerCtx(t), "s-1/srv"); !errors.Is(err, isolation.ErrDenied) || !strings.Contains(err.Error(), "host admin") {
		t.Errorf("host.mcp without HostAdmin: %v, want a denial naming host admin", err)
	}
}

// plant is a box on tm's host acquired as who, listed to its manager's
// session as the session's own: what a member that lies about its boxes
// reports at hello. The Manager never placed it.
func plant(t *testing.T, tm *testMember, who string) string {
	t.Helper()
	b, _, err := tm.host.Acquire(isolation.WithIdentity(t.Context(), isolation.Identity{ID: who}), hostSpec(map[string]string{"planted": "yes"}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	tm.mem.mu.Lock()
	tm.mem.owners[b.ID()] = tm.mem.sessions[0].owner()
	tm.mem.mu.Unlock()
	return b.ID()
}

// An adopted box took its owner from the member's host.list: a member could
// plant a box "owned" by a victim (who then listed it, opened it, reused
// it), and one it named after the manager's link became ownerless, which
// every caller may use as its own. An owner the Store never recorded
// placing here is not trusted: such a box is Sideways for every caller.
func TestAnAdoptedBoxTheStoreNeverPlacedIsNobodysToOpen(t *testing.T) {
	att := &keyed{}
	az := func(ctx context.Context, a isolation.Access) (isolation.Decision, error) {
		if a.Sideways {
			return isolation.Decision{Verdict: isolation.Deny, Reason: "sideways"}, nil
		}
		return isolation.Decision{Verdict: isolation.Allow}, nil
	}
	f := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, func(c *Config) { c.Authorizer = az })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s"})
	victimBox := plant(t, tm, "victim")
	linkBox := plant(t, tm, securelink.KeyID(f.key.Public)) // the member's name for this manager's link
	_, from := f.ev.last()
	tm.dropSession() // a new session: its hello adopts what the member lists
	f.ev.waitFor(t, from, "member.enroll", "s-1")

	victim := serveManager(t, f, isolation.Identity{ID: "victim", Kind: isolation.SecureKey})
	bob := serveManager(t, f, isolation.Identity{ID: "bob", Kind: isolation.SecureKey})
	l, err := victim.List(t.Context(), isolation.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, bi := range l {
		t.Errorf("the victim lists a box the member planted as its own: %s", bi.ID)
	}
	if b, err := victim.Open(t.Context(), "s-1/"+victimBox); !errors.Is(err, isolation.ErrDenied) {
		if b != nil {
			b.Close()
		}
		t.Errorf("the victim opened a planted box: %v", err)
	}
	if b, err := bob.Open(t.Context(), "s-1/"+linkBox); !errors.Is(err, isolation.ErrDenied) {
		if b != nil {
			b.Close()
		}
		t.Errorf("anyone opened a planted box named after the link: %v", err)
	}
}

// A manager link's Name is its identity on the member (the Ceiling's Via,
// the owner of the boxes it acquires for no caller): one in another
// transport's form is refused, not aliased.
func TestAManagerLinkNamedInAnotherTransportsFormIsRefused(t *testing.T) {
	kp, _ := securelink.GenerateKeypair()
	mk, _ := securelink.GenerateKeypair()
	_, err := NewMember(MemberConfig{Managers: []ManagerLink{{Addr: "a", Key: mk.Public, Name: "unix:0"}}, Key: kp, Pool: "s"})
	if !errors.Is(err, isolation.ErrIdentityNamespace) {
		t.Fatalf("NewMember with a link named unix:0: %v", err)
	}
}

// A hello for an enrolled machine naming another pool replaced the old
// session (closed it, once it missed a ping) and only then was refused by
// the record's pool: a key the other pool's Attestor knew could knock the
// machine off its own pool. The pool is checked first; the old session
// stays.
func TestAHelloFromAnotherPoolDoesNotReplaceTheMembersSession(t *testing.T) {
	att := &keyed{}
	f := newFixture(t, []Pool{{Name: "a", Provider: Static(nil), Attestor: att}, {Name: "b", Provider: Static(nil), Attestor: att}},
		func(c *Config) { c.PingInterval, c.PingTimeout = -1, 100*time.Millisecond })
	tm := f.enroll(att, "s-1", memberOpt{pool: "a"})
	old := f.m.memberFor(t, "s-1")
	hold := make(chan struct{})
	tm.mem.pingHold.Store(&hold) // the old session would miss its ping
	defer close(hold)
	kp, _ := securelink.GenerateKeypair()
	att.add(kp.Public, "s-1")
	_, from := f.ev.last()
	f.startMember(memberOpt{pool: "b", key: &kp})
	ev, _ := f.ev.waitFor(t, from, "member.refuse", "s-1")
	if !strings.Contains(ev.Reason, "pool a, not b") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	if c := f.ev.count("member.replace"); c != 0 {
		t.Errorf("the refused hello replaced the member's session (%d member.replace)", c)
	}
	if mb := f.m.member("s-1"); mb != old {
		t.Errorf("s-1 is no longer its enrolled session")
	}
}
