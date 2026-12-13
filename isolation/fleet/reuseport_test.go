//go:build linux || darwin

package fleet

// aw4's real handover: the successor binds the SAME address beside the old
// process (SO_REUSEPORT, set by the host on a listener it hands to
// Config.Listen: the library sets no socket option) and signals ready;
// only then does the old one call Handover, which closes its listener
// FIRST and then asks each member to redial, so the redials can only land
// on the successor.

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/iodesystems/agentkit/isolation"
)

// reusePortListen is a TCP listener on addr with SO_REUSEPORT: the
// host's job, done here as a host would.
func reusePortListen(t *testing.T, addr string) net.Listener {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// Both Managers listen on one address with one key; the old one hands
// over while an exec runs on it. Every member ends with a session on the
// successor's instance, the old exec completes, nothing is lost or
// double-counted (the successor counts the old box's slot as held, never
// as its own), and the old one's Close frees the slot.
func TestAHandoverBetweenTwoReusePortListenersOnOneAddress(t *testing.T) {
	att := &keyed{}
	ln1 := reusePortListen(t, "127.0.0.1:0")
	addr := ln1.Addr().String()
	f := newFixture(t, []Pool{{Name: "s", Provider: Static(nil), Attestor: att}}, func(c *Config) {
		c.Listen, c.Instance = ln1, "old"
	})
	var tcp net.Dialer
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, slots: 2,
		links: []ManagerLink{{Addr: addr, Key: f.key.Public, HostAdmin: true}},
		dial:  func(ctx context.Context, a string) (net.Conn, error) { return tcp.DialContext(ctx, "tcp", a) }})
	old := f.m
	b, _, err := old.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stdin, done := catExec(t, b)

	ev2 := newEvents()
	cfg := f.cfg
	cfg.Listen, cfg.Instance, cfg.Events = reusePortListen(t, addr), "new", ev2.add
	succ, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer succ.Close()
	// READY: both listen on addr. Now the old one retires.
	if err := old.Handover(t.Context()); err != nil {
		t.Fatal(err)
	}
	ev2.waitFor(t, 0, "member.enroll", "s-1")
	waitSessions(t, tm, "old", "new")

	stdin.Write([]byte("across\n"))
	stdin.Close()
	if got := recv(t, done, "the old exec"); got != "across\n" {
		t.Errorf("the old exec across the handover: %q", got)
	}
	ms, _ := succ.Members(t.Context())
	if len(ms) != 1 || ms[0].Held != 1 || ms[0].Free != 1 {
		t.Errorf("the successor during the overlap: %+v", ms)
	}
	if bs, _ := succ.List(t.Context(), isolation.ListOptions{}); len(bs) != 0 {
		t.Errorf("the successor lists the old box: %+v", bs)
	}
	_, from := ev2.last()
	old.Close()
	waitSessions(t, tm, "new")
	for {
		ev, i := ev2.waitFor(t, from, "member.load", "s-1")
		from = i + 1
		if ev.Reason[0] == '0' {
			break
		}
	}
	ms, _ = succ.Members(t.Context())
	if len(ms) != 1 || ms[0].Held != 0 || ms[0].Free != 2 {
		t.Errorf("after the old one closed: %+v", ms)
	}
	nb, _, err := succ.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	nb.Close()
}
