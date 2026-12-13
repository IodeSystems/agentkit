package isolation

// The box's filtering resolver (design §4d; the rules' semantics are in
// dnsrules.go). It is the box agent binary in its `dns` mode, run where it
// holds CAP_NET_ADMIN over the box's netns and nothing in the box does:
//
//   - bwrap: as root of pasta's user namespace, between the shell that
//     loads the table and bwrap itself (the guard starts bwrap as its
//     child and exits with its status). bwrap's user namespace is a child
//     of pasta's, so the box holds no capability over the netns; its pid
//     namespace is its own, so it cannot even name the guard; the guard is
//     undumpable, and its config is a file in the box's scratch, which
//     the box cannot see (the scratch is under the hidden $HOME).
//   - docker: a sidecar container of the NetHelper image in the holder's
//     netns, with NET_ADMIN and NET_BIND_SERVICE only; the box container
//     has every capability dropped and a pid namespace of its own.
//
// It listens on dnsGuardIP:53 (UDP and TCP), on the box's own loopback;
// the guard binds it first, without SO_REUSEPORT, so no box process can
// take it over (and bwrap's box has no capability to bind port 53 at all),
// and the chain refuses every other resolver. A query for an allowed name is
// forwarded to the upstream the box would have used (pasta's DNS forward,
// the container's resolvers) from a socket carrying dnsMark, the one way
// past the chain's port-53 reject. The A/AAAA answers' addresses (its
// CNAME chain followed) go into the rule's sets with a timeout, in ONE
// nft transaction, and only after it succeeded is the answer sent: a box
// that has the address can already connect. A failed update is SERVFAIL,
// never "allow all". Any other name is NXDOMAIN (NetNone) and an event.
//
// Bounds: 64 UDP queries and 16 TCP connections in flight (more are
// dropped), a 4 KiB query, a 10 s TCP read deadline, the upstream's answer
// at most 64 KiB; the learned-address map and the event limiter are
// capped. A packet that does not parse is dropped.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// dnsGuardConfig is the guard's whole configuration: argv's JSON (docker)
// or a file the box cannot see (bwrap). Nothing in the box can change it.
type dnsGuardConfig struct {
	Listen    string        `json:"listen"`
	Upstreams []string      `json:"upstreams"` // ip:port
	Nft       string        `json:"nft"`
	Rules     []dnsRuleConf `json:"rules"`
	// DefaultAllow forwards an unmatched name, learning nothing (NetEgress).
	DefaultAllow bool     `json:"default_allow,omitempty"`
	Covered      []string `json:"covered,omitempty"`
	MinTTL       int      `json:"min_ttl"` // seconds
	MaxTTL       int      `json:"max_ttl"`
	// Events is where denial events go: a FIFO the host reads (bwrap);
	// "" is stdout, after a "ready" line (docker).
	Events string `json:"events,omitempty"`
	// Control is where the host's flush requests come from (guardControl):
	// a FIFO in the scratch (bwrap, whose stdin is the box agent's link);
	// "" is stdin in the sidecar mode (docker's -i attach), none otherwise.
	Control string `json:"control,omitempty"`
}

// guardEvent is one line of the guard's event stream: a denial, or the
// answer to a flush request (Flush, the host's nonce). A box cannot write
// either: the stream is the guard's own, and a refused name is only ever
// a JSON string inside a denial.
type guardEvent struct {
	*DNSDenial
	Flush string `json:"flush,omitempty"`
}

// dnsElem is one set element to (re)write.
type dnsElem struct {
	set     string // d4_0
	addr    netip.Addr
	timeout time.Duration
}

// dnsSetter writes elements into the box's sets, all or none.
type dnsSetter interface {
	apply(ctx context.Context, els []dnsElem) error
}

// nftSetter is the real one: one `nft -f -` transaction. An element is
// destroyed then added, so its timeout is the new one (an add alone leaves
// an existing element's old timeout); destroy, unlike delete, does not
// fail on an absent element (nft 1.0.8, Linux 6.3).
type nftSetter struct{ nft string }

func (s nftSetter) apply(ctx context.Context, els []dnsElem) error {
	var b strings.Builder
	for _, e := range els {
		fmt.Fprintf(&b, "destroy element inet box %s { %s }\n", e.set, e.addr)
		fmt.Fprintf(&b, "add element inet box %s { %s timeout %ds }\n", e.set, e.addr, int(e.timeout/time.Second))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.nft, "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// dnsGuard is the resolver's state.
type dnsGuard struct {
	cfg     dnsGuardConfig
	covered []netip.Prefix
	own     []netip.Prefix
	v6      bool
	set     dnsSetter
	now     func() time.Time
	// exchange asks an upstream (dialUpstream: marked sockets).
	exchange func(ctx context.Context, q []byte) ([]byte, error)

	setMu sync.Mutex
	elems map[string]time.Time // set/addr → when its element expires

	lim *denyLimiter
	// events is the stream to the host, in order: a denial is queued
	// BEFORE its answer is sent, and a flush marker after every denial
	// queued before its request was read, which is what makes a flush a
	// barrier (guardControl).
	events chan guardEvent
}

// dnsMaxElems bounds the learned map (each entry is a set element too).
const dnsMaxElems = 4 * dnsSetSize

func newDNSGuard(cfg dnsGuardConfig, set dnsSetter) (*dnsGuard, error) {
	g := &dnsGuard{cfg: cfg, set: set, now: time.Now, elems: map[string]time.Time{},
		lim: newDenyLimiter(30*time.Second, 4096), events: make(chan guardEvent, 256)}
	for _, c := range cfg.Covered {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, aerr := netip.ParseAddr(c)
			if aerr != nil {
				return nil, fmt.Errorf("covered range %q: %v", c, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		g.covered = append(g.covered, p.Masked())
	}
	if cfg.MinTTL <= 0 || cfg.MaxTTL < cfg.MinTTL {
		return nil, fmt.Errorf("ttl bounds %d..%d", cfg.MinTTL, cfg.MaxTTL)
	}
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("no upstream resolver")
	}
	g.exchange = func(ctx context.Context, q []byte) ([]byte, error) { return exchangeUpstream(ctx, cfg.Upstreams, q) }
	return g, nil
}

// learnNets reads the netns's own addresses: its networks are never
// learned (rebinding), and v6 is whether the box has a global v6 address.
func (g *dnsGuard) learnNets() {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		ones, _ := ipn.Mask.Size()
		g.own = append(g.own, netip.PrefixFrom(ip, ones).Masked())
		if ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			g.v6 = true
		}
	}
}

func (g *dnsGuard) isCovered(a netip.Addr) bool {
	for _, p := range g.covered {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// handle answers one query; nil drops it (it did not parse). maxUDP is
// the transport's limit (0 for TCP).
func (g *dnsGuard) handle(ctx context.Context, raw []byte, udp bool) []byte {
	q, err := parseDNS(raw)
	if err != nil || q.Header.qr() {
		return nil
	}
	reply := func(rcode int, ans []dnsRR) []byte {
		b, err := buildDNS(q, rcode, ans, false)
		if err != nil {
			return nil
		}
		if udp && len(b) > udpLimit(q) {
			b, _ = buildDNS(q, rcode, nil, true)
		}
		return b
	}
	if q.Header.opcode() != 0 {
		return reply(dnsRcodeNotImp, nil)
	}
	if q.Question.Class != dnsClassIN {
		return reply(dnsRcodeRefused, nil)
	}
	d := decide(g.cfg.Rules, g.cfg.DefaultAllow, q.Question.Name, q.Question.Type)
	if d.rcode >= 0 {
		g.deny(q.Question.Name, q.Question.Type, d.reason)
		return reply(d.rcode, nil)
	}
	if q.Question.Type == dnsTypeAAAA && !g.v6 {
		return reply(dnsRcodeOK, nil) // no v6 here: an empty answer, not a v6 path
	}
	// Forwarded under an id of our own; the box's comes back on the answer.
	fwd := append([]byte(nil), raw...)
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	copy(fwd, idb[:])
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ans, err := g.exchange(ctx, fwd)
	if err != nil {
		return reply(dnsRcodeServFail, nil)
	}
	m, err := parseDNS(ans)
	if err != nil || !m.Header.qr() || m.Header.ID != binary.BigEndian.Uint16(idb[:]) || m.Question != q.Question {
		return reply(dnsRcodeServFail, nil)
	}
	if q.Question.Type != dnsTypeA && q.Question.Type != dnsTypeAAAA {
		// Another type for an allowed name passes as it came: nothing in it
		// is learned (an address in an MX's glue is not a set member).
		binary.BigEndian.PutUint16(ans, q.Header.ID)
		if udp && len(ans) > udpLimit(q) {
			b, _ := buildDNS(q, m.Header.rcode(), nil, true)
			return b
		}
		return ans
	}
	keep, els := g.answer(q.Question, m.Answers, d.sets)
	if len(els) > 0 {
		if err := g.learn(ctx, els); err != nil {
			fmt.Fprintln(os.Stderr, "box-agent dns: set update failed:", err)
			return reply(dnsRcodeServFail, nil)
		}
	}
	return reply(m.Header.rcode(), keep)
}

// udpLimit is the largest UDP answer the box asked for.
func udpLimit(q *dnsMsg) int {
	if q.UDPSize > 512 {
		return min(q.UDPSize, 4096)
	}
	return 512
}

// answer is the box's answer: the CNAME chain from the question's name
// (at most 16 links) and the A/AAAA at its names, TTLs capped; an address
// the rebinding guard blocks is stripped unless an IP rule covers it
// (then kept, not learned). els is what the sets learn.
func (g *dnsGuard) answer(qn dnsQuestion, rrs []dnsRR, sets []int) ([]dnsRR, []dnsElem) {
	chain := map[string]bool{qn.Name: true}
	cur := qn.Name
	var keep []dnsRR
	maxTTL := uint32(g.cfg.MaxTTL)
	for hop := 0; hop < 16; hop++ {
		next := ""
		for _, rr := range rrs {
			if rr.Type == dnsTypeCNAME && rr.Class == dnsClassIN && rr.Name == cur && !chain[rr.Target] {
				next = rr.Target
				rr.TTL = min(rr.TTL, maxTTL)
				keep = append(keep, rr)
				break
			}
		}
		if next == "" {
			break
		}
		chain[next] = true
		cur = next
	}
	var els []dnsElem
	seen := map[string]bool{}
	for _, rr := range rrs {
		if rr.Type != qn.Type || rr.Class != dnsClassIN || !chain[rr.Name] {
			continue
		}
		a, ok := netip.AddrFromSlice(rr.Data)
		if !ok || (rr.Type == dnsTypeA) != a.Is4() {
			continue
		}
		rr.TTL = min(rr.TTL, maxTTL)
		if rebindBlocked(a, g.own) {
			if g.isCovered(a) {
				keep = append(keep, rr)
			}
			continue
		}
		keep = append(keep, rr)
		ttl := time.Duration(max(rr.TTL, uint32(g.cfg.MinTTL))) * time.Second
		for _, s := range sets {
			name := "d4_"
			if a.Is6() {
				name = "d6_"
			}
			name += itoa(s)
			k := name + "/" + a.String()
			if seen[k] {
				continue
			}
			seen[k] = true
			els = append(els, dnsElem{set: name, addr: a, timeout: ttl})
		}
	}
	return keep, els
}

// learn writes els into the sets, skipping an element that already lives
// longer than asked. Serialized: one transaction at a time.
func (g *dnsGuard) learn(ctx context.Context, els []dnsElem) error {
	g.setMu.Lock()
	defer g.setMu.Unlock()
	now := g.now()
	var need []dnsElem
	for _, e := range els {
		// One second's margin: the kernel's clock and ours tick apart.
		if exp, ok := g.elems[e.set+"/"+e.addr.String()]; ok && exp.After(now.Add(e.timeout+time.Second)) {
			continue
		}
		need = append(need, e)
	}
	if len(need) == 0 {
		return nil
	}
	if len(g.elems)+len(need) > dnsMaxElems {
		for k, exp := range g.elems {
			if !exp.After(now) {
				delete(g.elems, k)
			}
		}
		if len(g.elems)+len(need) > dnsMaxElems {
			return errors.New("the learned-address bound is reached")
		}
	}
	if err := g.set.apply(ctx, need); err != nil {
		return err
	}
	for _, e := range need {
		g.elems[e.set+"/"+e.addr.String()] = now.Add(e.timeout)
	}
	return nil
}

// deny records a refusal, rate-limited per denyKey (DNSDenial says what
// one event means).
func (g *dnsGuard) deny(name string, qtype uint16, reason string) {
	n, ok := g.lim.allow(denyKey(name, qtype, reason), g.now())
	if !ok {
		return
	}
	select {
	case g.events <- guardEvent{DNSDenial: &DNSDenial{Name: name, QType: dnsTypeName(qtype), Reason: reason, Suppressed: n}}:
	default: // the host is not reading: drop, never block a query
	}
}

// denyKey is what the limiter counts a refusal under. "not-allowed" and
// "denied" refuse the NAME, every type of it alike (decide), so one key
// per name: a resolver's A and AAAA for one lookup are one event, not
// two. "qtype" refuses one type of a name that is otherwise answered
// (TXT no rule lists, ANY, AXFR, IXFR), so its type is part of the key.
func denyKey(name string, qtype uint16, reason string) string {
	if reason == "qtype" {
		return name + "/" + dnsTypeName(qtype)
	}
	return name
}

// writeEvents encodes the stream to out, one JSON line each, until
// g.events is closed. A failed write is skipped: the host is gone or not
// reading, and the queries go on either way.
func (g *dnsGuard) writeEvents(out io.Writer) {
	enc := json.NewEncoder(out)
	for ev := range g.events {
		_ = enc.Encode(ev)
	}
}

// guardControl reads the host's flush requests from r until it ends: a
// line "flush <nonce>" (nonce: 1..64 letters, digits, '-') queues a
// {"flush":nonce} marker behind every event queued so far. The host
// sends one once an exec it ran has exited (and at release), and waits
// for the marker: every denial of a query the exec saw answered is
// queued before that answer was sent, so it is in the stream ahead of
// the marker. Anything else on r is ignored. The marker's send blocks
// (a full stream means the host is not reading, and then nobody waits
// for the marker either), so only this reader stalls, never a query.
func (g *dnsGuard) guardControl(r io.Reader) {
	br := bufio.NewReaderSize(r, 256)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		nonce, ok := strings.CutPrefix(strings.TrimSpace(line), "flush ")
		if !ok || !validNonce(nonce) {
			continue
		}
		g.events <- guardEvent{Flush: nonce}
	}
}

func validNonce(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// denyLimiter reports a key at most once per window, counting the rest.
type denyLimiter struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	seen   map[string]*denySeen
}

type denySeen struct {
	last       time.Time
	suppressed int
}

func newDenyLimiter(window time.Duration, max int) *denyLimiter {
	return &denyLimiter{window: window, max: max, seen: map[string]*denySeen{}}
}

// allow reports whether name is reported now, and how many of its denials
// were suppressed since the last report.
func (l *denyLimiter) allow(name string, now time.Time) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.seen[name]
	if s != nil && now.Sub(s.last) < l.window {
		s.suppressed++
		return 0, false
	}
	if s == nil {
		if len(l.seen) >= l.max {
			l.seen = map[string]*denySeen{} // bounded: forget, report again
		}
		s = &denySeen{}
		l.seen[name] = s
	}
	n := s.suppressed
	s.last, s.suppressed = now, 0
	return n, true
}

// exchangeUpstream asks each upstream in turn over UDP, and over TCP when
// the answer is truncated.
func exchangeUpstream(ctx context.Context, ups []string, q []byte) ([]byte, error) {
	var errs []error
	for _, u := range ups {
		b, err := exchangeOne(ctx, "udp", u, q)
		if err == nil && len(b) >= 4 && b[2]&0x02 != 0 {
			b, err = exchangeOne(ctx, "tcp", u, q)
		}
		if err == nil {
			return b, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func exchangeOne(ctx context.Context, network, addr string, q []byte) ([]byte, error) {
	d := net.Dialer{Control: markControl(dnsMark), Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if network == "udp" {
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, dnsMaxMsg)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			// A stray datagram with another id is not the answer.
			if n >= 2 && n >= 12 && buf[0] == q[0] && buf[1] == q[1] {
				return buf[:n:n], nil
			}
		}
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(msg, q...)); err != nil {
		return nil, err
	}
	return readTCPMsg(bufio.NewReader(c), dnsMaxMsg)
}

func readTCPMsg(r io.Reader, max int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < 12 || n > max {
		return nil, errDNSMalformed
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// serve answers on udp and tcp until ctx ends.
func (g *dnsGuard) serve(ctx context.Context, uc *net.UDPConn, tl *net.TCPListener) {
	usem := make(chan struct{}, 64)
	go func() {
		for {
			buf := make([]byte, 4096)
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			select {
			case usem <- struct{}{}:
			default:
				continue // full: dropped, the box retries
			}
			go func() {
				defer func() { <-usem }()
				if out := g.handle(ctx, buf[:n], true); out != nil {
					_, _ = uc.WriteToUDP(out, from)
				}
			}()
		}
	}()
	tsem := make(chan struct{}, 16)
	for {
		c, err := tl.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case tsem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-tsem }()
			defer c.Close()
			r := bufio.NewReader(c)
			for i := 0; i < 64; i++ {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				q, err := readTCPMsg(r, 4096)
				if err != nil {
					return
				}
				out := g.handle(ctx, q, false)
				if out == nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
					return
				}
			}
		}()
	}
}

// DNSGuardMain is the box agent's `dns` mode: args[0] is the config, as
// JSON or the path of a JSON file; then, optionally, "--" and a command
// the guard runs once it serves (bwrap: bwrap itself), with fd 3 passed
// on, exiting with its status. Without one it serves until a signal. Setup failures exit 125
// (bwrap: before bwrap ran, a bootstrap failure, never a box unfenced).
func DNSGuardMain(args []string) {
	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "box-agent dns:", err)
		os.Exit(125)
	}
	var command []string
	if len(args) >= 3 && args[1] == "--" {
		command = args[2:]
	} else if len(args) != 1 {
		fail(errors.New("usage: box-agent dns <config.json | JSON> [-- command...]"))
	}
	raw := []byte(args[0])
	if !strings.HasPrefix(args[0], "{") {
		var err error
		if raw, err = os.ReadFile(args[0]); err != nil {
			fail(err)
		}
	}
	var cfg dnsGuardConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		fail(err)
	}
	if err := undumpable(); err != nil {
		fail(err)
	}
	nft := cfg.Nft
	if nft == "" {
		nft = "nft"
	}
	if p, err := exec.LookPath(nft); err == nil {
		nft = p
	}
	g, err := newDNSGuard(cfg, nftSetter{nft: nft})
	if err != nil {
		fail(err)
	}
	g.learnNets()
	// The set update must work before anything relies on it: a destroy
	// of an address no answer names (TEST-NET-1's last), which also
	// proves this nft and kernel know destroy.
	for _, r := range cfg.Rules {
		if r.Allow {
			cmd := exec.Command(nft, "destroy", "element", "inet", "box", "d4_"+itoa(r.Set), "{ 192.0.2.255 }")
			if out, err := cmd.CombinedOutput(); err != nil {
				fail(fmt.Errorf("the allow sets cannot be updated here: %v: %s", err, strings.TrimSpace(string(out))))
			}
			break
		}
	}
	uaddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		fail(err)
	}
	uc, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		fail(err)
	}
	tl, err := net.ListenTCP("tcp", (*net.TCPAddr)(uaddr))
	if err != nil {
		fail(err)
	}
	var out io.Writer = os.Stdout
	if cfg.Events != "" {
		f, err := os.OpenFile(cfg.Events, os.O_WRONLY, 0)
		if err != nil {
			fail(err)
		}
		out = f
	} else {
		fmt.Fprintln(os.Stdout, "ready")
	}
	go g.writeEvents(out)
	switch {
	case cfg.Control != "":
		// Read-write: the open never waits for the host's end, and a
		// read never sees EOF while the host holds it.
		f, err := os.OpenFile(cfg.Control, os.O_RDWR, 0)
		if err != nil {
			fail(err)
		}
		go g.guardControl(f)
	case len(command) == 0:
		go g.guardControl(os.Stdin) // the sidecar: docker's attach
	}
	go g.serve(context.Background(), uc, tl)
	if len(command) == 0 {
		// The sidecar: until it is killed with its box.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		os.Exit(0)
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{os.NewFile(3, "status")}
	if err := cmd.Start(); err != nil {
		fail(err)
	}
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			signal.Reset()
			_ = syscall.Kill(os.Getpid(), ws.Signal())
		}
		os.Exit(ee.ExitCode())
	}
	if err != nil {
		fail(err)
	}
	os.Exit(0)
}
