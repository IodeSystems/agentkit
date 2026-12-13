package isolation

// dun's review of the API (2026-12-13) and aw4's two conditions: a test per
// item, each named for the failure it guards.

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// accessLog records every Access an Authorizer is asked about.
type accessLog struct {
	mu   sync.Mutex
	as   []Access
	deny func(Access) bool
}

func (l *accessLog) authorize(ctx context.Context, a Access) (Decision, error) {
	l.mu.Lock()
	l.as = append(l.as, a)
	l.mu.Unlock()
	if l.deny != nil && l.deny(a) {
		return Decision{Verdict: Deny, Reason: "test"}, nil
	}
	return Decision{Verdict: Allow}, nil
}

func (l *accessLog) find(op string) (Access, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range l.as {
		if a.Op == op {
			return a, true
		}
	}
	return Access{}, false
}

// #1: no exec path set ExitStatus.Provided, so a run's record could not
// say what isolated it (dun filled it from BoxInfo).
func TestEveryExitStatusSaysWhatTheRunWasIsolatedBy(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	root, err := h.Root(WithIdentity(t.Context(), Identity{ID: "carl", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	p, err := root.Exec(t.Context(), ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := p.Wait(); st.Provided.Kind != KindHost {
		t.Errorf("the root box's run: %+v", st.Provided)
	}
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "s1"})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	p, err = b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	st, _ := p.Wait()
	info, _ := b.Info(t.Context())
	if st.Provided.Kind != KindBwrap || st.Provided.Version == "" || !slices.Equal(st.Provided.Guarantees, info.Provided.Guarantees) {
		t.Errorf("a box's run over the wire: %+v, the box: %+v", st.Provided, info.Provided)
	}
}

// #2: bwrap claimed limits.cgroup on a box with no cgroup, where no limit
// could apply: a silent downgrade.
func TestABoxWithNoCgroupDoesNotClaimLimits(t *testing.T) {
	p := Probe{Kind: KindBwrap, Available: true, Implemented: true, Guarantees: kindCan[KindBwrap], Provenance: probedAll(kindCan[KindBwrap])}
	if slices.Contains(forSpec(p, Spec{}).Guarantees, GLimitsCgroup) {
		t.Error("no cgroup, yet limits.cgroup is claimed")
	}
	for _, s := range []Spec{{CgroupParent: "/sys/fs/cgroup/x"}, {Cgroup: "/sys/fs/cgroup/x"}, {Limits: Limits{Pids: 10}}} {
		if !slices.Contains(forSpec(p, s).Guarantees, GLimitsCgroup) {
			t.Errorf("a cgroup is placed (%+v), yet limits.cgroup is not claimed", s)
		}
	}
	if !slices.Contains(p.Guarantees, GLimitsCgroup) {
		t.Error("forSpec changed the probe it was given")
	}
	// And at the box: Info and the run agree.
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{})
	defer b.Close()
	if info, _ := b.Info(t.Context()); slices.Contains(info.Provided.Guarantees, GLimitsCgroup) {
		t.Errorf("a box with no cgroup claims limits: %+v", info.Provided)
	}
	_, err := Resolve(Policy{Require: []Guarantee{GLimitsCgroup}, Providers: []Kind{KindBwrap}},
		[]Probe{forSpec(probeOf(KindBwrap), Spec{})}, hostDistro())
	var ue *UnmetError
	if !errors.As(err, &ue) {
		t.Errorf("requiring limits with no cgroup resolved: %v", err)
	}
}

// aw4 (B): a box claimed the probe's list, whatever its Spec gave away.
// Each guarantee a Spec field can weaken is dropped for that box, and
// kept where the field leaves it whole.
func TestABoxClaimsOnlyWhatItsSpecLeavesOfEachGuarantee(t *testing.T) {
	home := t.TempDir()
	for k, v := range map[string]string{"HOME": home, "XDG_CACHE_HOME": "", "GOCACHE": "", "GOMODCACHE": "",
		"GOPATH": "", "PNPM_HOME": "", "npm_config_cache": ""} {
		t.Setenv(k, v)
	}
	cache := filepath.Join(home, ".cache")
	modcache := filepath.Join(home, "go", "pkg", "mod")
	sibling := filepath.Join(home, "src", "sibling")
	for _, d := range []string{cache, modcache, sibling} {
		os.MkdirAll(d, 0o755)
	}
	tree := gitTree(t)
	sd, err := os.MkdirTemp("/tmp", "sk") // short: macOS caps a socket path at 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sd) })
	sock := filepath.Join(sd, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p := Probe{Kind: KindBwrap, Available: true, Implemented: true, Guarantees: kindCan[KindBwrap], Provenance: probedAll(kindCan[KindBwrap])}
	cases := []struct {
		name string
		spec Spec
		lost []Guarantee
	}{
		{"nothing given away", Spec{Tree: tree, CgroupParent: "/x"}, nil},
		{"full network", Spec{Network: NetFull, CgroupParent: "/x"}, []Guarantee{GNetPolicy}},
		{"no network", Spec{Network: NetNone, CgroupParent: "/x"}, nil},
		{"a read-write cache", Spec{Mounts: []Mount{{Src: modcache, RW: true}}, CgroupParent: "/x"}, []Guarantee{GCacheNoPoison}},
		{"a read-write mount holding a cache", Spec{Mounts: []Mount{{Src: filepath.Join(home, "go"), Dst: "/go", RW: true}}, CgroupParent: "/x"}, []Guarantee{GCacheNoPoison}},
		{"a read-only cache", Spec{Mounts: []Mount{{Src: cache}}, CgroupParent: "/x"}, nil},
		{"an overlaid cache", Spec{Overlays: []Overlay{{Lower: modcache, Dst: modcache}}, CgroupParent: "/x"}, nil},
		{"home mounted read-only", Spec{Mounts: []Mount{{Src: home}}, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"home mounted read-write", Spec{Mounts: []Mount{{Src: home, RW: true}}, CgroupParent: "/x"},
			[]Guarantee{GFSHideHostData, GFSWriteScoped, GCacheNoPoison}},
		{"home overlaid", Spec{Overlays: []Overlay{{Lower: home, Dst: "/h"}}, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"home as the tree", Spec{Tree: home, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"the host's /tmp", Spec{Mounts: []Mount{{Src: "/tmp", Dst: "/tmp"}}, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"a daemon's socket", Spec{Mounts: []Mount{{Src: sock, Dst: "/s"}}, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"inside /run", Spec{Mounts: []Mount{{Src: "/run/user", Dst: "/u"}}, CgroupParent: "/x"}, []Guarantee{GFSHideHostData}},
		{"a sibling repo, read-write", Spec{Mounts: []Mount{{Src: sibling, RW: true}}, CgroupParent: "/x"}, nil},
		{"root read-write", Spec{Mounts: []Mount{{Src: "/", Dst: "/host", RW: true}}, CgroupParent: "/x"},
			[]Guarantee{GFSHideHostData, GFSWriteScoped, GCacheNoPoison}},
		{"hooks made writable", Spec{Tree: tree, Mounts: []Mount{{Src: sibling, Dst: filepath.Join(tree, ".git", "hooks"), RW: true}}, CgroupParent: "/x"},
			[]Guarantee{GFSGitRO}},
		{"the git dir mounted read-write elsewhere", Spec{Tree: tree, Mounts: []Mount{{Src: filepath.Join(tree, ".git"), Dst: "/g", RW: true}}, CgroupParent: "/x"},
			[]Guarantee{GFSGitRO}},
		{"hooks read-only", Spec{Tree: tree, Mounts: []Mount{{Src: sibling, Dst: filepath.Join(tree, ".git", "hooks")}}, CgroupParent: "/x"}, nil},
	}
	for _, c := range cases {
		got := forSpec(p, c.spec).Guarantees
		var lost []Guarantee
		for _, g := range p.Guarantees {
			if !slices.Contains(got, g) {
				lost = append(lost, g)
			}
		}
		slices.Sort(lost)
		want := slices.Clone(c.lost)
		slices.Sort(want)
		if !slices.Equal(lost, want) {
			t.Errorf("%s: lost %v, want %v", c.name, lost, want)
		}
	}
}

// #4, #9: Access.Labels was the TARGET's labels under a doc that said the
// caller's, and a session on the owner's link looked the same as another
// uid's link.
func TestAnAccessNamesTheTargetsLabelsAndTheLinkBesideTheSession(t *testing.T) {
	log := &accessLog{}
	h, _ := newTestHost(t, LocalHostConfig{Authorizer: log.authorize})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "s1"})
	spec := boxSpec
	spec.Labels = map[string]string{"project": "p1"}
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	runIn(t, b, "true")
	uid := "unix:" + strconv.Itoa(os.Getuid())
	for _, op := range []string{OpAcquire, "exec.start"} {
		a, ok := log.find(op)
		if !ok {
			t.Fatalf("the Authorizer was not asked about %s", op)
		}
		if a.Who.ID != "session:s1" || a.Who.Owner || a.Link.ID != uid || !a.Link.Owner || a.TargetLabels["project"] != "p1" {
			t.Errorf("%s: %+v", op, a)
		}
	}
}

// #8: the Authorizer is asked about every gated call, same-owner ones
// included, and says which cross a boundary.
func TestTheAuthorizerIsAskedAboutTheOwnersOwnCallsWithSidewaysFalse(t *testing.T) {
	log := &accessLog{}
	h, _ := newTestHost(t, LocalHostConfig{Authorizer: log.authorize})
	rh := remoteHost(t, serveHostLink(t, h), RemoteHostOptions{As: "s1"})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	runIn(t, b, "true")
	if _, err := rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"exec.start", "box.release"} {
		if a, ok := log.find(op); !ok || a.Sideways {
			t.Errorf("%s: asked %v, %+v", op, ok, a)
		}
	}
}

// #14: the root box's ServeConfig had no Owner, and an empty Owner owns
// everything: a session granted the root box then dialed, exposed and read
// events with no further ask.
func TestTheRootBoxIsTheOwnersForEveryOpNotOnlyExec(t *testing.T) {
	l := newLocal(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	s := scopes()["remote"](t, Identity{ID: "session:s1"}, ServeConfig{Scope: l, Root: true})
	if _, err := s.Dial(t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, ErrDenied) {
		t.Errorf("a non-owner dialed from the root box with no authorizer: %v", err)
	}
	log := &accessLog{}
	s = scopes()["remote"](t, Identity{ID: "session:s1"}, ServeConfig{Scope: l, Root: true, Authorizer: log.authorize})
	c, err := s.Dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if a, ok := log.find("net.dial"); !ok || !a.Sideways {
		t.Errorf("net.dial on the root box: asked %v, %+v", ok, a)
	}
	own := scopes()["remote"](t, Identity{ID: "carl", Owner: true}, ServeConfig{Scope: l, Root: true})
	c, err = own.Dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Errorf("the owner: %v", err)
	} else {
		c.Close()
	}
}

// #11: List had no server-side selection; a client fetched every box.
func TestListSelectsBoxesByLabelsOnTheServer(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "s1"})
	for _, p := range []string{"a", "b"} {
		spec := boxSpec
		spec.Labels = map[string]string{"project": p, "kind": "test"}
		b, _, err := rh.Acquire(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
	}
	ls, err := rh.List(t.Context(), ListOptions{Labels: map[string]string{"project": "a"}})
	if err != nil || len(ls) != 1 || ls[0].Spec.Labels["project"] != "a" {
		t.Errorf("%+v %v", ls, err)
	}
	if ls, _ := h.List(t.Context(), ListOptions{Labels: map[string]string{"kind": "test"}}); len(ls) != 2 {
		t.Errorf("every pair matched: %+v", ls)
	}
	if ls, _ := h.List(t.Context(), ListOptions{Labels: map[string]string{"project": "a", "kind": "x"}}); len(ls) != 0 {
		t.Errorf("one pair of two matched: %+v", ls)
	}
}

// flipDriver is a provider whose availability a test sets.
type flipDriver struct {
	kind Kind
	on   *atomic.Bool
}

func (d flipDriver) Kind() Kind { return d.kind }
func (d flipDriver) Probe() Probe {
	return Probe{Kind: d.kind, Implemented: true, Available: d.on.Load(), Guarantees: []Guarantee{GEnvClean}, Provenance: probedAll([]Guarantee{GEnvClean}), Reason: "off"}
}
func (d flipDriver) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, ErrNotImplemented
}
func (d flipDriver) Start(context.Context, Spec, string) (*Started, error) {
	return nil, ErrNotImplemented
}

func registerFlip(t *testing.T) *atomic.Bool {
	on := &atomic.Bool{}
	k := Kind("test-flip")
	Register(flipDriver{k, on})
	clearProbes()
	t.Cleanup(func() {
		driversMu.Lock()
		delete(drivers, k)
		driversMu.Unlock()
		clearProbes()
	})
	return on
}

// #10: probes were cached for the process's life: a dun-agent up for days
// never saw bwrap installed.
func TestReprobeSeesAProviderInstalledAfterTheFirstProbe(t *testing.T) {
	on := registerFlip(t)
	h, err := NewLocalHost(LocalHostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	avail := func(ps []Probe) bool {
		i := slices.IndexFunc(ps, func(p Probe) bool { return p.Kind == "test-flip" })
		return i >= 0 && ps[i].Available
	}
	if avail(Probes()) {
		t.Fatal("on before it was turned on")
	}
	on.Store(true)
	if avail(Probes()) {
		t.Fatal("the cache was not used")
	}
	if !avail(h.Reprobe()) {
		t.Error("Reprobe did not probe again")
	}
}

// #10: a pick that finds nothing probes again, at most once a minute.
func TestAPickThatFindsNothingProbesAgainAtMostOnceAMinute(t *testing.T) {
	on := registerFlip(t)
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	autoMu.Lock()
	oldClock, oldLast := clock, lastAuto
	clock, lastAuto = func() time.Time { return now }, time.Time{}
	autoMu.Unlock()
	t.Cleanup(func() { autoMu.Lock(); clock, lastAuto = oldClock, oldLast; autoMu.Unlock() })
	spec := Spec{Policy: &Policy{Require: []Guarantee{GEnvClean}, Providers: []Kind{"test-flip"}}}
	probeKind("test-flip") // cached: off
	on.Store(true)
	if _, _, err := pick(spec); err != nil {
		t.Fatalf("a stale miss was not probed again: %v", err)
	}
	on.Store(false)
	clearProbes()
	probeKind("test-flip") // cached: off again
	on.Store(true)
	now = now.Add(10 * time.Second)
	if _, _, err := pick(spec); err == nil {
		t.Error("probed again within the minute")
	}
	now = now.Add(time.Minute)
	if _, _, err := pick(spec); err != nil {
		t.Errorf("not probed again after the minute: %v", err)
	}
}

// #12: ring_size reached only the root box: box agents took no config
// from their host.
func TestTheHostsRingSizeReachesABoxsJobs(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{Box: BoxAgentConfig{RingSize: 16}})
	b := acquire(t, h, Spec{})
	defer b.Close()
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "printf '%0100d' 0"}, Background: true})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	var out syncBuf
	jp, err := b.Job(t.Context(), p.ID(), 0, &out)
	if err != nil {
		t.Fatal(err)
	}
	jp.Wait()
	if n := len(out.String()); n != 16 {
		t.Errorf("kept %d bytes, the host said 16", n)
	}
}

// #7: ServeHost had an Authorizer of its own; a host agent that set only
// LocalHostConfig's served every link's box calls with none.
func TestServeHostDecidesWithTheHostsAuthorizer(t *testing.T) {
	log := &accessLog{deny: func(a Access) bool { return a.Op == "exec.start" }}
	h, _ := newTestHost(t, LocalHostConfig{Authorizer: log.authorize})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "s1"})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("the host's Authorizer denied exec, and it ran over the link: %v", err)
	}
}

// aw4 (A): its daemon owns reconnecting. With NoRedial a drop is final:
// each box says so, once, and the boxes live on at the host.
func TestNoRedialEndsEveryBoxOnTheFirstDrop(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	l := serveHostLink(t, h)
	gone := make(chan string, 4)
	rh := remoteHost(t, l, RemoteHostOptions{As: "s1", NoRedial: true, OnBoxGone: func(id string) { gone <- id }})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	l.drop()
	select {
	case id := <-gone:
		if id != b.ID() {
			t.Errorf("gone: %s, want %s", id, b.ID())
		}
	case <-t.Context().Done():
		t.Fatal("OnBoxGone was not told")
	}
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}}); !errors.Is(err, ErrGone) {
		t.Errorf("exec after the drop: %v", err)
	}
	if ls, _ := h.List(t.Context(), ListOptions{}); len(ls) != 1 {
		t.Errorf("the box did not live on at the host: %+v", ls)
	}
	select {
	case id := <-gone:
		t.Errorf("told twice: %s", id)
	default:
	}
}

// waitServing returns once the socket exists: Serve listens in its own
// goroutine, so a dial before that finds nothing. It looks rather than
// dials, so no link reaches Accept; a dial after this is queued by the
// listener even before the accept loop runs.
func waitServing(t *testing.T, path string, done chan error) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the host agent ended before serving: %v", err)
		case <-t.Context().Done():
			t.Fatal("the host agent never served")
		case <-tick.C:
		}
	}
}

// serveAgent runs a socket host agent for the test.
func serveAgent(t *testing.T, cfg HostAgentConfig) string {
	t.Helper()
	needBwrap(t, NetEgress)
	// A directory Serve makes (0700): t.TempDir may be group-writable
	// under a 002 umask, which Serve refuses.
	path := filepath.Join(sockDir(t), "run", "host.sock")
	cfg.Host.AgentPath = agentPath(t)
	ha, err := NewHostAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ha.Serve(ctx, path) }()
	waitServing(t, path, done)
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("the host agent ended with %v", err)
		}
		ha.Close()
	})
	return path
}

// The Lima shape: a long-lived host agent on a socket, the client's link
// carried to it by `box-agent dial` (here dialHostAgent on pipes). A link
// that drops leaves the box; a new client finds it by its labels.
func TestASocketHostAgentKeepsItsBoxesAcrossALinkThatDrops(t *testing.T) {
	path := serveAgent(t, HostAgentConfig{})
	var mu sync.Mutex
	var links []io.Closer
	dialer := func(ctx context.Context) (io.ReadWriteCloser, error) {
		cr, aw := io.Pipe() // client -> agent
		ar, cw := io.Pipe() // agent -> client
		go func() { dialHostAgent(path, time.Second, cr, cw); cw.Close() }()
		l := &pipeRW{r: ar, w: aw}
		mu.Lock()
		links = append(links, l)
		mu.Unlock()
		return l, nil
	}
	reconnected := make(chan struct{}, 1)
	rh, err := NewRemoteHost(t.Context(), dialer, RemoteHostOptions{As: "s1", OnReconnect: func() { reconnected <- struct{}{} }})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	spec := boxSpec
	spec.Labels = map[string]string{"run": "lima"}
	spec.Orphan = -1
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, b, "echo one"); out != "one\n" {
		t.Fatalf("%q", out)
	}
	mu.Lock()
	links[0].Close()
	mu.Unlock()
	select {
	case <-reconnected:
	case <-t.Context().Done():
		t.Fatal("no redial")
	}
	if out := runIn(t, b, "echo two"); out != "two\n" {
		t.Errorf("after the redial: %q", out)
	}
	fresh, err := NewRemoteHost(t.Context(), dialer, RemoteHostOptions{As: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	ls, err := fresh.List(t.Context(), ListOptions{Labels: spec.Labels})
	if err != nil || len(ls) != 1 {
		t.Fatalf("%+v %v", ls, err)
	}
	b2, err := fresh.Open(t.Context(), ls[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, b2, "echo three"); out != "three\n" {
		t.Errorf("a new client: %q", out)
	}
	fresh.Release(t.Context(), ls[0].ID, ReleaseOptions{Discard: true})
}

type pipeRW struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRW) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRW) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRW) Close() error {
	p.w.Close()
	return p.r.Close()
}

// dun: refuse a link at the door, before any call of it is read.
func TestAHostAgentsAcceptRefusesALinkBeforeAnyCall(t *testing.T) {
	var asked atomic.Int32
	var events atomic.Int32
	path := serveAgent(t, HostAgentConfig{
		Accept: func(id Identity) error {
			asked.Add(1)
			if id.Kind != UnixPeer || !strings.HasPrefix(id.ID, "unix:") {
				t.Errorf("Accept saw %+v", id)
			}
			return errors.New("not this uid")
		},
		Events: func(ev Event) Event { events.Add(1); return ev },
	})
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	if rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{}); err == nil {
		rh.Close()
		t.Fatal("a refused link was served")
	}
	if asked.Load() != 1 || events.Load() != 0 {
		t.Errorf("asked %d, events %d", asked.Load(), events.Load())
	}
}
