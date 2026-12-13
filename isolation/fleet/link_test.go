package fleet

// Liveness on a link that is slow or stalls (aw4's (e)): the conns that
// make one in process, and the tests on them.

import (
	"bytes"
	"context"
	"maps"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// stallConn is a member's end of a link that can STALL: while frozen,
// what the member writes is held (not lost: a stall, as a half-open NAT
// mapping or a dead relay hop looks until it recovers) and what arrives is
// read off the wire but not handed up. Thawing sends the held writes and
// hands up what arrived, in order.
type stallConn struct {
	net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	frozen bool
	in     []byte
	inErr  error
	held   [][]byte
	wmu    sync.Mutex
}

func newStallConn(c net.Conn) *stallConn {
	s := &stallConn{Conn: c}
	s.cond = sync.NewCond(&s.mu)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Read(buf)
			s.mu.Lock()
			s.in = append(s.in, buf[:n]...)
			if err != nil {
				s.inErr = err
			}
			s.cond.Broadcast()
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *stallConn) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.frozen || (len(s.in) == 0 && s.inErr == nil) {
		s.cond.Wait()
	}
	if len(s.in) == 0 {
		return 0, s.inErr
	}
	n := copy(p, s.in)
	s.in = s.in[n:]
	return n, nil
}

func (s *stallConn) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	if s.frozen {
		s.held = append(s.held, bytes.Clone(p))
		s.mu.Unlock()
		return len(p), nil
	}
	s.mu.Unlock()
	return s.Conn.Write(p)
}

func (s *stallConn) freeze() {
	s.mu.Lock()
	s.frozen = true
	s.mu.Unlock()
}

func (s *stallConn) thaw() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.mu.Lock()
	held := s.held
	s.held, s.frozen = nil, false
	s.cond.Broadcast()
	s.mu.Unlock()
	for _, b := range held {
		if _, err := s.Conn.Write(b); err != nil {
			return
		}
	}
}

// stallDial is a member dial whose conns are stallConns; last is the
// newest.
type stallDial struct {
	f    *fixture
	mu   sync.Mutex
	last *stallConn
}

func (d *stallDial) dial(ctx context.Context, a string) (net.Conn, error) {
	c, err := d.f.dial(ctx, a)
	if err != nil {
		return nil, err
	}
	sc := newStallConn(c)
	d.mu.Lock()
	d.last = sc
	d.mu.Unlock()
	return sc, nil
}

func (d *stallDial) conn() *stallConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last
}

// A link that goes silent (nothing from the member: its transport
// stalled) is detached after pingMisses unanswered pings (member.detach),
// and the member, once its transport works again, enrolls on a new
// session.
func TestASilentLinkIsDetachedByThePing(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.PingInterval, c.PingTimeout = 10*time.Millisecond, 50*time.Millisecond })
	d := &stallDial{f: f}
	f.enroll(att, "s-1", memberOpt{pool: "s", dial: d.dial})
	_, from := f.ev.last()
	sc := d.conn()
	sc.freeze()
	ev, _ := f.ev.waitFor(t, from, "member.detach", "s-1")
	if !strings.Contains(ev.Reason, "3 unanswered") {
		t.Errorf("detach: %q", ev.Reason)
	}
	sc.thaw()
	f.ev.waitFor(t, from, "member.enroll", "s-1")
}

// (e) One or two unanswered pings are not a dead link: a stall shorter
// than pingMisses pings recovers on the same session, where one miss
// detached it.
func TestTwoMissedPingsDoNotDetach(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.PingInterval, c.PingTimeout = 10*time.Millisecond, 50*time.Millisecond })
	at2, resume := make(chan struct{}), make(chan struct{})
	recovered := make(chan struct{})
	var once, rec sync.Once
	stalled := false
	var smu sync.Mutex
	f.m.afterPing = func(_ string, misses int) {
		smu.Lock()
		st := stalled
		smu.Unlock()
		if !st {
			return
		}
		switch {
		case misses == 2:
			once.Do(func() { close(at2); <-resume }) // thawed before a third ping can miss
		case misses == 0:
			rec.Do(func() { close(recovered) })
		}
	}
	d := &stallDial{f: f}
	f.enroll(att, "s-1", memberOpt{pool: "s", dial: d.dial})
	_, from := f.ev.last()
	smu.Lock()
	stalled = true
	smu.Unlock()
	sc := d.conn()
	sc.freeze()
	recv(t, at2, "two missed pings")
	sc.thaw()
	close(resume)
	recv(t, recovered, "the link answering again")
	noEvent(t, f.ev, from, "member.detach", "s-1")
	noEvent(t, f.ev, from, "member.drop", "s-1")
}

// throttleConn is a member's end of a slow link: each direction carries
// rate bytes a second (a token bucket refilled by a ticker), as aw4's mac
// relay does (~0.7 MB/s), and the manager's direction holds up to inflight
// bytes on the way (what the relay and the kernels buffer): a frame the
// manager writes now arrives after everything ahead of it.
type throttleConn struct {
	net.Conn
	r, w *bucket
	mu   sync.Mutex
	cond *sync.Cond
	in   []byte
	err  error
}

const inflight = 1 << 20

func newThrottleConn(c net.Conn, rate int) *throttleConn {
	t := &throttleConn{Conn: c, r: newBucket(rate), w: newBucket(rate)}
	t.cond = sync.NewCond(&t.mu)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			t.mu.Lock()
			for len(t.in) >= inflight {
				t.cond.Wait()
			}
			t.mu.Unlock()
			n, err := c.Read(buf)
			t.mu.Lock()
			t.in = append(t.in, buf[:n]...)
			if err != nil {
				t.err = err
			}
			t.cond.Broadcast()
			t.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return t
}

type bucket struct {
	mu     sync.Mutex
	cond   *sync.Cond
	tokens int
	stop   chan struct{}
}

func newBucket(rate int) *bucket {
	b := &bucket{stop: make(chan struct{})}
	b.cond = sync.NewCond(&b.mu)
	const tick = 5 * time.Millisecond
	per := rate * int(tick) / int(time.Second)
	go func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-b.stop:
				b.mu.Lock()
				b.tokens = 1 << 30 // a closed link drains at once
				b.cond.Broadcast()
				b.mu.Unlock()
				return
			case <-t.C:
			}
			b.mu.Lock()
			b.tokens = min(b.tokens+per, 4*per)
			b.cond.Broadcast()
			b.mu.Unlock()
		}
	}()
	return b
}

func (b *bucket) take(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.tokens == 0 {
		b.cond.Wait()
	}
	n = min(n, b.tokens)
	b.tokens -= n
	return n
}

func (c *throttleConn) Read(p []byte) (int, error) {
	k := c.r.take(len(p))
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.in) == 0 && c.err == nil {
		c.cond.Wait()
	}
	if len(c.in) == 0 {
		return 0, c.err
	}
	n := copy(p[:k], c.in)
	c.in = c.in[n:]
	c.cond.Broadcast()
	return n, nil
}

func (c *throttleConn) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		k := c.w.take(len(p) - done)
		n, err := c.Conn.Write(p[done : done+k])
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

func (c *throttleConn) Close() error {
	select {
	case <-c.r.stop:
	default:
		close(c.r.stop)
		close(c.w.stop)
	}
	return c.Conn.Close()
}

// (e) A slow link (0.7 MB/s each way, up to 1 MiB in flight toward the
// member) with a 1 MiB push in flight is not detached: the push's own
// acks are the link's liveness, so no ping is sent while it flows, where
// a ping queued behind the push timed out and detached the member
// mid-push (aw4's mac relay).
func TestASlowLinkWithAPushInFlightIsNotDetached(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.PingInterval, c.PingTimeout = 50*time.Millisecond, 200*time.Millisecond })
	const rate = 700_000
	f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, dial: func(ctx context.Context, a string) (net.Conn, error) {
		c, err := f.dial(ctx, a)
		if err != nil {
			return nil, err
		}
		return newThrottleConn(c, rate), nil
	}})
	b, _, err := f.m.Acquire(t.Context(), wipeSpec(""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_, from := f.ev.last()
	push := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	start := time.Now()
	var out strings.Builder
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: []string{"sh", "-c", "wc -c"}, Stdin: bytes.NewReader(push), Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := p.Wait(); err != nil || st.Code != 0 {
		t.Fatalf("the push: %+v %v", st, err)
	}
	if got := strings.TrimSpace(out.String()); got != "1048576" {
		t.Errorf("the box read %q bytes, want 1048576", got)
	}
	if took := time.Since(start); took < time.Second {
		t.Errorf("the push took %s: the link is not slow, so the test proves nothing", took)
	}
	noEvent(t, f.ev, from, "member.detach", "s-1")
	noEvent(t, f.ev, from, "member.drop", "s-1")
}

// (e) Both ends answer member.ping without their big lock: a Manager whose
// m.mu is held (a placement saving to a slow Store) and a member whose
// m.mu is held still answer, so a busy end never reads as a dead link.
func TestPingsAreAnsweredWhileEachEndsLockIsHeld(t *testing.T) {
	f, att := staticFixture(t, func(c *Config) { c.PingInterval, c.PingTimeout = -1, 2*time.Second })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s"})
	mb := f.m.memberFor(t, "s-1")
	tm.mem.mu.Lock()
	err := f.m.ping(t.Context(), mb) // the member's handler
	tm.mem.mu.Unlock()
	if err != nil {
		t.Errorf("the member did not answer member.ping while its lock was held: %v", err)
	}
	tm.mem.mu.Lock()
	ms := tm.mem.sessions[0]
	tm.mem.mu.Unlock()
	f.m.mu.Lock()
	ok := tm.mem.answers(ms) // the Manager's handler
	f.m.mu.Unlock()
	if !ok {
		t.Error("the Manager did not answer member.ping while its lock was held")
	}
}

// mergedListener is one net.Listener over several (a Manager listening on
// 127.0.0.1 and [::1]): connections from real, distinct source addresses,
// where every pipeListener connection's source is "pipe".
type mergedListener struct {
	ls   []net.Listener
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func mergeListeners(ls ...net.Listener) *mergedListener {
	m := &mergedListener{ls: ls, ch: make(chan net.Conn), done: make(chan struct{})}
	for _, l := range ls {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				select {
				case m.ch <- c:
				case <-m.done:
					_ = c.Close()
					return
				}
			}
		}()
	}
	return m
}

func (m *mergedListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.done:
		return nil, net.ErrClosed
	}
}

func (m *mergedListener) Close() error {
	m.once.Do(func() {
		close(m.done)
		for _, l := range m.ls {
			_ = l.Close()
		}
	})
	return nil
}

func (m *mergedListener) Addr() net.Addr { return m.ls[0].Addr() }

// loopbacks listens on 127.0.0.1 and [::1] (the test is skipped where the
// host has no IPv6 loopback) and returns the merged listener and a dial
// to each.
func loopbacks(t *testing.T) (ln *mergedListener, v4, v6 func(context.Context) (net.Conn, error)) {
	t.Helper()
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no IPv4 loopback: %v", err)
	}
	l6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		l4.Close()
		t.Skipf("no IPv6 loopback: %v", err)
	}
	ln = mergeListeners(l4, l6)
	t.Cleanup(func() { ln.Close() })
	dialer := func(a string) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", a)
		}
	}
	return ln, dialer(l4.Addr().String()), dialer(l6.Addr().String())
}

// idleConn dials and never speaks; closed at the test's end.
func idleConn(t *testing.T, dial func(context.Context) (net.Conn, error)) net.Conn {
	t.Helper()
	c, err := dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// item 5: MaxPendingPerSource is per source ADDRESS, on real distinct
// ones: a second idle connection from 127.0.0.1 is refused, while one
// from ::1 is admitted beside the first (where every test connection
// shared the pipe listener's one source, "pipe").
func TestThePerSourceBoundCountsEachAddressApart(t *testing.T) {
	ln, v4, v6 := loopbacks(t)
	f, _ := staticFixture(t, func(c *Config) { c.Listen, c.MaxPending, c.MaxPendingPerSource, c.HandshakeTimeout = ln, 16, 1, wait })
	idleConn(t, v4)
	idleConn(t, v4)
	ev, n := f.ev.waitFor(t, 0, "member.refuse", "")
	if !strings.Contains(ev.Reason, "from one address") || !strings.Contains(ev.Reason, "(from 127.0.0.1)") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	idleConn(t, v6)
	idleConn(t, v6)
	ev, _ = f.ev.waitFor(t, n+1, "member.refuse", "")
	if !strings.Contains(ev.Reason, "from one address") || !strings.Contains(ev.Reason, "(from ::1)") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	f.m.mu.Lock()
	got := maps.Clone(f.m.bySource)
	f.m.mu.Unlock()
	if want := map[string]int{"127.0.0.1": 1, "::1": 1}; !maps.Equal(got, want) {
		t.Errorf("admitted by source %v, want %v", got, want)
	}
}

// (d) A connection that never handshakes gives its admission slot back
// after Config.HandshakeTimeout: it is closed then, not held for 30 s.
func TestAConnectionThatNeverHandshakesIsClosedAfterTheHandshakeTimeout(t *testing.T) {
	f, _ := staticFixture(t, func(c *Config) { c.MaxPending, c.HandshakeTimeout = 1, 50*time.Millisecond })
	idle, err := f.ln.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	_ = idle.SetReadDeadline(time.Now().Add(wait))
	_, err = idle.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Fatalf("a silent connection was not closed by the handshake timeout: %v", err)
	}
	f.m.mu.Lock()
	pending := f.m.pending
	f.m.mu.Unlock()
	if pending != 0 {
		t.Errorf("%d admission slots still held", pending)
	}
}

// (d) Silent connections from addresses no member enrolled from fill at
// most the strangers' share of MaxPending: a member whose address is
// known still gets in when it dials again.
func TestStrangersCannotTakeTheSlotsHeldForKnownMembers(t *testing.T) {
	ln, v4, v6 := loopbacks(t)
	f, att := staticFixture(t, func(c *Config) { c.Listen, c.MaxPending, c.HandshakeTimeout = ln, 4, wait })
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", dial: func(ctx context.Context, _ string) (net.Conn, error) { return v4(ctx) }})
	// The Manager closes first (cleanups run last-in first): a member
	// stopped first resets its TCP link, which the Manager's session takes
	// as a transport lost (it waits for a resume), and its bye waits out.
	t.Cleanup(func() { f.m.Close() })
	_, from := f.ev.last()
	for range 4 { // 3 fit beside the 1 held back; the 4th is refused
		idleConn(t, v6)
	}
	ev, _ := f.ev.waitFor(t, from, "member.refuse", "")
	if !strings.Contains(ev.Reason, "held for known members") {
		t.Errorf("refusal: %q", ev.Reason)
	}
	tm.dropSession()
	f.ev.waitFor(t, from, "member.enroll", "s-1")
}
