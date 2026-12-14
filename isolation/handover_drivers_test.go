package isolation

// Keep-boxes handovers of real boxes, with the successor in THIS process
// (adoptHere): the handover's descriptors dup'd as Exec dups them, the
// handover through its JSON, AdoptLocalHost. The predecessor is left as
// an exec leaves it: never closed (that would release what it handed
// over), its frozen readers stopped, its reaps held. What an exec adds
// (the image replaced, close-on-exec) is handover_exec_test.go's.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// dnsAsk is the test binary's dnsask mode: one A query for name to the
// first nameserver of /etc/resolv.conf (the box's resolver), its answer
// read. 0 once answered.
func dnsAsk(name string) int {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsask:", err)
		return 1
	}
	server := ""
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "nameserver" {
			server = f[1]
			break
		}
	}
	if server == "" {
		fmt.Fprintln(os.Stderr, "dnsask: no nameserver")
		return 1
	}
	c, err := net.Dial("udp", net.JoinHostPort(server, "53"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsask:", err)
		return 1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(makeDNSQuery(name, dnsTypeA)); err != nil {
		fmt.Fprintln(os.Stderr, "dnsask:", err)
		return 1
	}
	buf := make([]byte, 4096)
	if _, err := c.Read(buf); err != nil {
		fmt.Fprintln(os.Stderr, "dnsask:", err)
		return 1
	}
	return 0
}

// adoptHere is h's exec'd successor in this process, on cfg. h is
// forgotten as an exec forgets it: its boxes and locks are the
// successor's now.
func adoptHere(t *testing.T, h *LocalHost, ho *Handover, cfg LocalHostConfig) *LocalHost {
	t.Helper()
	err := ho.dupFiles(func(f *os.File) (int, error) {
		rc, err := f.SyscallConn()
		if err != nil {
			return -1, err
		}
		nfd, derr := -1, error(nil)
		if err := rc.Control(func(fd uintptr) { nfd, derr = syscall.Dup(int(fd)) }); err != nil {
			return -1, err
		}
		return nfd, derr
	})
	if err != nil {
		t.Fatal(err)
	}
	enc, err := json.Marshal(ho)
	if err != nil {
		t.Fatal(err)
	}
	var back Handover
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.boxes = map[string]*localBox{}
	h.mu.Unlock()
	h.state = nil
	h.docker.imu.Lock()
	h.docker.inst = nil
	h.docker.imu.Unlock()
	h2, err := AdoptLocalHost(cfg, &back)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h2.Close() })
	return h2
}

// handOver is BeginHandover, the links dropped, Handover.
func handOver(t *testing.T, h *LocalHost, l *hostLink) *Handover {
	t.Helper()
	if err := h.CanHandOver(); err != nil {
		t.Fatal(err)
	}
	if err := h.BeginHandover(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.drop()
	ho, err := h.Handover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ho
}

// waitOut waits, bounded, for line n of counter's output in out.
func waitOut(t *testing.T, out *syncBuf, n int) {
	t.Helper()
	done := make(chan struct{})
	go func() { waitLines(out, n); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		s := out.String()
		t.Fatalf("line %d never came; the output ends %q", n, s[max(0, len(s)-80):])
	}
}

// jobWhole checks the job came through: one pid, every line from 1, still
// writing; then a replay from an offset is exactly the rest of the ring.
func jobWhole(t *testing.T, b Box, job string, before *syncBuf) {
	t.Helper()
	pid, seen := counted(t, before.String())
	var again syncBuf
	jp, err := b.Job(t.Context(), job, 0, &again)
	if err != nil {
		t.Fatalf("the job after the handover: %v", err)
	}
	waitOut(t, &again, seen+20)
	jp.Detach()
	gotPid, n := counted(t, again.String())
	if gotPid != pid || n < seen+20 {
		t.Fatalf("across the handover: pid %s (was %s), %d lines (had %d)", gotPid, pid, n, seen)
	}
	all := again.String()
	cut := strings.Index(all, " 10\n") + len(" 10\n")
	var tail syncBuf
	tp, err := b.Job(t.Context(), job, int64(cut), &tail)
	if err != nil {
		t.Fatal(err)
	}
	tail.waitFor(" 11\n")
	tp.Detach()
	if got := tail.String(); !strings.HasPrefix(got, pid+" 11\n") || !strings.HasPrefix(all[cut:], got[:min(len(got), len(all)-cut)]) {
		t.Fatalf("a replay from offset %d starts %q", cut, got[:min(len(got), 40)])
	}
}

func denials(evs *hostEvents, box, name string) int {
	evs.mu.Lock()
	defer evs.mu.Unlock()
	n := 0
	for _, e := range evs.evs {
		if e.Kind == "net.dns-deny" && e.DNS != nil && e.DNS.Name == name && e.Access != nil && e.Access.Box == box {
			n++
		}
	}
	return n
}

// A bwrap box with domain rules is handed over with its job and its
// resolver: the job's output whole across it, a denial the resolver
// raised while the host was frozen delivered by the successor (once, in
// OnEvent and the box's record), the successor's flush answered by the
// resolver (its control channel carried), the scratch not taken for a
// dead run's by the successor's sweep (its lock carried), and the box's
// release, in the successor, clean.
func TestABwrapBoxIsHandedOverWithItsJobItsResolverAndItsScratch(t *testing.T) {
	needDomainBwrap(t)
	evs := newHostEvents()
	tree := t.TempDir()
	cfg := LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Orphan: time.Hour, ScratchDir: t.TempDir()}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	spec := Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}, Tree: tree,
		Policy: &Policy{Require: []Guarantee{GNetDomains}}, Rules: []Rule{allowRule("*.github.io")}}
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	ask := fmt.Sprintf("while [ ! -e %s/go ]; do sleep 0.02; done; %s dnsask pypi.org; touch %s/asked", tree, agentInBox, tree)
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", ask}, Background: true, Name: "ask"}); err != nil {
		t.Fatal(err)
	}
	waitOut(t, &out, 5)
	scratch := h.box(id).st.scratchDir
	ho := handOver(t, h, l)
	// The window: the host is frozen, and the box's resolver refuses a name.
	if err := os.WriteFile(filepath.Join(tree, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !waitFor(20*time.Second, func() bool { _, err := os.Stat(filepath.Join(tree, "asked")); return err == nil }) {
		t.Fatal("the box's query was never answered")
	}
	if n := denials(evs, id, "pypi.org"); n != 0 {
		t.Fatalf("a frozen host delivered %d denials", n)
	}
	h2 := adoptHere(t, h, ho, cfg)
	if !waitFor(20*time.Second, func() bool { return denials(evs, id, "pypi.org") > 0 }) {
		t.Fatal("the denial raised in the handover's window never reached the successor")
	}
	start := time.Now()
	h2.box(id).st.NetFlush()
	if d := time.Since(start); d >= netFlushTimeout {
		t.Errorf("the successor's flush ran out (%s): the resolver's control channel did not come across", d)
	}
	h2.reapScratchNow()
	if _, err := os.Stat(scratch); err != nil {
		t.Fatalf("the successor's sweep took the box's scratch for a dead run's: %v", err)
	}
	l2 := serveHostLink(t, h2)
	rh2 := remoteHost(t, l2, RemoteHostOptions{As: "session-a"})
	b2, err := rh2.Open(t.Context(), id)
	if err != nil {
		t.Fatalf("the box in the successor: %v", err)
	}
	jobWhole(t, b2, p.ID(), &out)
	if !denialInRecord(t, b2, "pypi.org") {
		t.Error("the denial is not in the box's record")
	}
	if n := denials(evs, id, "pypi.org"); n != 1 {
		t.Errorf("the denial was delivered %d times", n)
	}
	rep, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true})
	if err != nil || !rep.Clean {
		t.Fatalf("the release in the successor: %v %+v", err, rep)
	}
}

// A resource is handed over with its TTL: the successor sets its expiry
// timer from the same deadline (the expiry lands at it, not a TTL after
// the handover), its facts and state file are the predecessor's (the
// same instance: the successor's reaper destroys nothing), and its
// expiry releases it once.
func TestAHandedOverResourceKeepsItsTTL(t *testing.T) {
	needBwrap(t, NetNone)
	p := newFakeRes("pg")
	evs := newHostEvents()
	state := t.TempDir()
	cfg := LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Orphan: time.Hour, StateDir: state,
		ScratchDir: t.TempDir(), Policy: HostPolicy{Resources: reg(p)}}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	const ttl = 4 * time.Second
	b, _, err := rh.Acquire(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"},
		Resources: []Resource{{Name: "pg", TTL: ttl}}})
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	b.Close()
	h.box(id).res.mu.Lock()
	expires := h.box(id).res.held["pg"].expires
	h.box(id).res.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(state, "resources", "*.json"))
	ho := handOver(t, h, l)
	h2 := adoptHere(t, h, ho, cfg)
	if h2.instance != h.instance {
		t.Fatalf("the successor is instance %s, not %s", h2.instance, h.instance)
	}
	if got, _ := filepath.Glob(filepath.Join(state, "resources", "*.json")); !slices.Equal(got, files) || len(got) != 1 {
		t.Fatalf("the state files: %v, were %v", got, files)
	}
	if n := p.count("destroy"); n != 0 {
		t.Fatalf("the successor destroyed the resource: %v", p.Calls())
	}
	b2 := h2.box(id)
	b2.res.mu.Lock()
	hr := b2.res.held["pg"]
	b2.res.mu.Unlock()
	if hr == nil || !hr.expires.Equal(expires) || hr.facts.Env["DB_NAME"] == "" {
		t.Fatalf("the resource in the successor: %+v (expires %v)", hr, expires)
	}
	ev := evs.waitFor(t, "resource.expired", id)
	if late := ev.Time.Sub(expires); late < 0 || late > 2*time.Second {
		t.Fatalf("expired at %s, %s from its deadline", ev.Time.Format(time.RFC3339Nano), late)
	}
	if !waitFor(10*time.Second, func() bool { return p.count("release") == 1 }) {
		t.Fatalf("the expiry did not release it once: %v", p.Calls())
	}
}

// adopting is a lease provider whose grants a successor re-binds: each
// grant's release is counted, by grant id, wherever it runs.
type adopting struct {
	mu       sync.Mutex
	released map[string]int
	adopted  []string
}

func (a *adopting) Name() string { return "adopt" }
func (a *adopting) Acquire(_ context.Context, req LeaseRequest) (*Grant, error) {
	id := "g-" + req.Lease.Name
	return &Grant{ID: id, Env: []string{"DB=" + id}, Release: a.release(id)}, nil
}
func (a *adopting) release(id string) func(context.Context) error {
	return func(context.Context) error {
		a.mu.Lock()
		a.released[id]++
		a.mu.Unlock()
		return nil
	}
}
func (a *adopting) AdoptGrant(_ context.Context, g Grant) (func(context.Context) error, error) {
	a.mu.Lock()
	a.adopted = append(a.adopted, g.ID)
	a.mu.Unlock()
	return a.release(g.ID), nil
}

// A box's workspace is handed over: its spec and lease listed in the
// successor, its grant re-bound there (AdoptGrant) and given back once at
// the box's release, never by the predecessor.
func TestAHandedOverWorkspaceKeepsItsLeaseAndGivesItBackOnce(t *testing.T) {
	needBwrap(t, NetNone)
	a := &adopting{released: map[string]int{}}
	evs := newHostEvents()
	cfg := LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Orphan: time.Hour, ScratchDir: t.TempDir(), Leases: []LeaseProvider{a}}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"}})
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	wspec := WorkspaceSpec{Name: "w1", Owner: "session-a", Leases: []Lease{{Name: "db", Provider: "adopt", Mode: Shared}}}
	w, err := b.Workspace(t.Context(), wspec)
	if err != nil {
		t.Fatal(err)
	}
	if out := strings.TrimSpace(runIn(t, w, "echo $DB")); out != "g-db" {
		t.Fatalf("the workspace's env: %q", out)
	}
	ho := handOver(t, h, l)
	h2 := adoptHere(t, h, ho, cfg)
	if !slices.Equal(a.adopted, []string{"g-db"}) {
		t.Fatalf("adopted: %v", a.adopted)
	}
	l2 := serveHostLink(t, h2)
	rh2 := remoteHost(t, l2, RemoteHostOptions{As: "session-a"})
	b2, err := rh2.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := b2.Workspace(t.Context(), wspec) // the same Name and Owner: reattached
	if err != nil {
		t.Fatalf("the workspace in the successor: %v", err)
	}
	ls, err := w2.Leases(t.Context())
	if err != nil || len(ls) != 1 || ls[0].Name != "db" || ls[0].Provider != "adopt" {
		t.Fatalf("its leases: %+v %v", ls, err)
	}
	if out := strings.TrimSpace(runIn(t, w2, "echo $DB")); out != "g-db" {
		t.Fatalf("the workspace's env in the successor: %q", out)
	}
	if _, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.released["g-db"] != 1 {
		t.Fatalf("the grant was given back %d times", a.released["g-db"])
	}
}

// A box's GPU holds are handed over: the successor's ledger has the box
// as the card's holder (another exclusive hold is refused), until the
// box's release frees it.
func TestAHandedOverGPUHoldStaysInTheLedger(t *testing.T) {
	h, _ := plainHost(t)
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	id := b.ID()
	hold := GPUHold{UUID: "GPU-aaaaaaaa-1111-2222-3333-444444444444", Exclusive: true}
	lb := h.box(id)
	lb.mu.Lock()
	lb.gpus = []GPUHold{hold}
	lb.mu.Unlock()
	h.gpus.adopt(id, lb.gpus) // as Acquire's hold made it
	ho := handOver(t, h, l)
	h2 := adoptHere(t, h, ho, LocalHostConfig{AgentPath: agentPath(t), Orphan: time.Hour, ScratchDir: t.TempDir()})
	h2.gpus.mu.Lock()
	hs := slices.Clone(h2.gpus.holds[hold.UUID])
	h2.gpus.mu.Unlock()
	if len(hs) != 1 || hs[0].Box != id || !hs[0].Exclusive {
		t.Fatalf("the successor's ledger: %+v", hs)
	}
	if got := h2.box(id).gpus; !slices.Equal(got, []GPUHold{hold}) {
		t.Fatalf("the box's holds in the successor: %+v", got)
	}
	rh2 := remoteHost(t, serveHostLink(t, h2), RemoteHostOptions{As: "session-a"})
	if _, err := rh2.Release(t.Context(), id, ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	h2.gpus.mu.Lock()
	defer h2.gpus.mu.Unlock()
	if len(h2.gpus.holds[hold.UUID]) != 0 {
		t.Fatalf("the release did not free the card: %+v", h2.gpus.holds)
	}
}

// A box resolver's stream frozen and resumed: the line it was in the
// middle of is whole in the successor, a denial written while frozen is
// delivered once (never before the resume), the successor's first flush
// is numbered after the predecessor's (a late marker of an old flush is
// never taken for it), and a resolver that ran out stays slow (no flush
// waits on it again).
func TestAFrozenResolverStreamLosesAndRepeatsNothing(t *testing.T) {
	evR, evW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { evR.Close(); evW.Close(); ctlR.Close(); ctlW.Close() })
	var mu sync.Mutex
	var got []string
	sink := func(ev Event) { mu.Lock(); got = append(got, ev.DNS.Name); mu.Unlock() }
	seen := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(got) }
	reqs := make(chan string, 8)
	go func() {
		br := bufio.NewReader(ctlR)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			reqs <- strings.TrimSpace(line)
		}
	}()
	var ne netEvents
	ne.set(sink)
	ne.control(ctlW)
	go ne.read(evR)
	deny := func(name string) string { return `{"name":"` + name + `","qtype":"A","reason":"not-allowed"}` + "\n" }
	// A flush nobody answers: it runs out, and the resolver is slow.
	ne.flush()
	if r := <-reqs; r != "flush f1" {
		t.Fatalf("the first flush asked %q", r)
	}
	first := deny("a.test")
	half := deny("b.test")
	if _, err := evW.WriteString(first + half[:7]); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { return slices.Equal(seen(), []string{"a.test"}) }) {
		t.Fatalf("before the freeze: %q", seen())
	}
	st, err := ne.freeze(evR)
	if err != nil {
		t.Fatal(err)
	}
	if string(st.Carry) != half[:7] || st.Next != 1 || !st.Slow {
		t.Fatalf("frozen: %+v", st)
	}
	if _, err := evW.WriteString(half[7:] + deny("c.test")); err != nil {
		t.Fatal(err)
	}
	if s := seen(); !slices.Equal(s, []string{"a.test"}) {
		t.Fatalf("a frozen reader delivered: %q", s)
	}
	enc, _ := json.Marshal(st)
	var back netState
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	var ne2 netEvents
	ne2.resume(back, evR, ctlW)
	ne2.set(sink) // as adoptBox does: after the resume, and nothing is dropped
	if !waitFor(5*time.Second, func() bool { return len(seen()) == 3 }) || !slices.Equal(seen(), []string{"a.test", "b.test", "c.test"}) {
		t.Fatalf("after the resume: %q", seen())
	}
	start := time.Now()
	ne2.flush()
	if d := time.Since(start); d >= netFlushTimeout/2 {
		t.Errorf("a flush of a slow resolver after the resume waited %s", d)
	}
	if r := <-reqs; r != "flush f2" {
		t.Fatalf("the successor's first flush asked %q, want flush f2", r)
	}
	if s := seen(); len(s) != 3 {
		t.Fatalf("delivered twice: %q", s)
	}
}
