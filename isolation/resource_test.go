package isolation

// Box resources (design §4b). Most run on a test-proc box (the test binary
// as the box agent, no walls), so they run on macOS as on Linux; what
// needs a tmpfs (a secrets file) skips where there is none, and what needs
// the walls (a prestart mount narrowing the box's claims) runs in bwrap.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// testResourcesDirEnv hands a test-proc box agent the parent of its facts
// directory (a test-proc box's /run is the host's).
const testResourcesDirEnv = "ISOLATION_TEST_RESOURCESDIR"

// fakeRes is a ResourceProvider a test drives: its "shared service" is
// live (Key → made), every call is logged, and each verb's outcome is the
// test's to set.
type fakeRes struct {
	name string

	mu       sync.Mutex
	live     map[string]bool
	calls    []string
	slots    int           // 0: unlimited
	retry    time.Duration // RetryAfter at capacity
	facts    func(req ResourceRequest) ResourceFacts
	notReady int // Checks that answer not ready first
	checked  int
	relErr   error
	desErr   error
	acqErr   error
	usage    ResourceUsage
	capacity bool
	onCheck  func(ResourceHandle)
	relHook  func()
	acquired chan string // each grant's box, when set
}

type fakeHandle struct {
	Key string `json:"key"`
	Box string `json:"box"`
}

func newFakeRes(name string) *fakeRes { return &fakeRes{name: name, live: map[string]bool{}} }

func (p *fakeRes) Name() string { return p.name }

func (p *fakeRes) log(s string) {
	p.mu.Lock()
	p.calls = append(p.calls, s)
	p.mu.Unlock()
}

func (p *fakeRes) Calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func (p *fakeRes) count(verb string) int {
	n := 0
	for _, c := range p.Calls() {
		if strings.HasPrefix(c, verb+":") || c == verb {
			n++
		}
	}
	return n
}

func (p *fakeRes) inUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

func (p *fakeRes) Acquire(ctx context.Context, req ResourceRequest) (ResourceHandle, ResourceFacts, error) {
	p.log("acquire:" + req.Box)
	p.mu.Lock()
	if p.acqErr != nil {
		err := p.acqErr
		p.mu.Unlock()
		return nil, ResourceFacts{}, err
	}
	if !p.live[req.Key] && p.slots > 0 && len(p.live) >= p.slots {
		retry := p.retry
		p.mu.Unlock()
		return nil, ResourceFacts{}, &AtCapacityError{RetryAfter: retry}
	}
	p.live[req.Key] = true
	ch := p.acquired
	facts := p.facts
	p.mu.Unlock()
	if ch != nil {
		ch <- req.Box
	}
	f := ResourceFacts{Env: map[string]string{"DB_NAME": "box_" + req.Key}, Provided: ResourceProvided{Isolation: "logical", Provenance: Declared}}
	if facts != nil {
		f = facts(req)
	}
	h, _ := json.Marshal(fakeHandle{Key: req.Key, Box: req.Box})
	return ResourceHandle(h), f, nil
}

func (p *fakeRes) key(h ResourceHandle) string {
	var fh fakeHandle
	_ = json.Unmarshal(h, &fh)
	return fh.Key
}

func (p *fakeRes) Check(ctx context.Context, h ResourceHandle) (bool, string, error) {
	p.log("check")
	p.mu.Lock()
	p.checked++
	ready := p.checked > p.notReady
	on := p.onCheck
	p.mu.Unlock()
	if on != nil {
		on(h)
	}
	if !ready {
		return false, "warming up", nil
	}
	return true, "", nil
}

func (p *fakeRes) Clean(ctx context.Context, h ResourceHandle) error {
	p.log("clean")
	return nil
}

func (p *fakeRes) Release(ctx context.Context, h ResourceHandle) error {
	p.log("release")
	p.mu.Lock()
	hook := p.relHook
	p.mu.Unlock()
	if hook != nil {
		hook()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relErr != nil {
		return p.relErr
	}
	delete(p.live, p.key(h))
	return nil
}

func (p *fakeRes) Destroy(ctx context.Context, h ResourceHandle) error {
	p.log("destroy")
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.desErr != nil {
		return p.desErr
	}
	delete(p.live, p.key(h))
	return nil
}

func (p *fakeRes) Usage(ctx context.Context, h ResourceHandle) (ResourceUsage, error) {
	p.log("usage")
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usage, nil
}

// capFake is a fakeRes with a capacity verb.
type capFake struct{ *fakeRes }

func (p capFake) Capacity(ctx context.Context) (int, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.slots - len(p.live), len(p.live), nil
}

// fakeClock is a resClock moved by hand: advance fires what is due, in
// order.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		sort.SliceStable(c.timers, func(i, j int) bool { return c.timers[i].at.Before(c.timers[j].at) })
		var due *fakeTimer
		for _, t := range c.timers {
			if !t.stopped && !t.at.After(end) {
				due = t
				break
			}
		}
		if due == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		due.stopped = true
		if due.at.After(c.now) {
			c.now = due.at
		}
		c.mu.Unlock()
		due.f()
	}
}

// resHost is a host with regs registered, on a test-proc driver, a
// StateDir of its own, and box agents that make their facts directory
// under a dir of the test's (a tmpfs on Linux, so a secrets file can be
// written).
func resHost(t *testing.T, regs map[string]ResourceRegistration, mut func(*LocalHostConfig)) (*LocalHost, procDriver, *hostEvents) {
	t.Helper()
	d := registerProc(t, false)
	t.Setenv(testResourcesDirEnv, factsParent(t))
	evs := newHostEvents()
	cfg := LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, StateDir: t.TempDir(), Policy: HostPolicy{Resources: regs}}
	if mut != nil {
		mut(&cfg)
	}
	h, err := NewLocalHost(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, d, evs
}

// factsParent is a tmpfs dir on Linux (a secrets file is refused off
// one), else a temp dir (no secret is delivered there).
func factsParent(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "linux" {
		if d, err := os.MkdirTemp("/dev/shm", "iso-res-"); err == nil && isTmpfs(d) {
			t.Cleanup(func() { os.RemoveAll(d) })
			return d
		}
	}
	return t.TempDir()
}

// needSecretsTmpfs skips a test that delivers a secret where the facts
// directory is not a tmpfs.
func needSecretsTmpfs(t *testing.T) {
	t.Helper()
	if !isTmpfs(os.Getenv(testResourcesDirEnv)) {
		t.Skip("a resource's secrets file needs a tmpfs: boxes are Linux")
	}
}

func procBox(t *testing.T, h *LocalHost, d procDriver, spec Spec) Box {
	t.Helper()
	spec.Kind = d.kind
	if spec.Env == nil {
		spec.Env = []string{"PATH=/usr/bin:/bin"}
	}
	b, _, err := h.Acquire(WithIdentity(t.Context(), me), spec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reg(p ResourceProvider) map[string]ResourceRegistration {
	return map[string]ResourceRegistration{p.Name(): {Provider: p}}
}

var mine = func(t *testing.T) context.Context { return WithIdentity(t.Context(), me) }

// job starts script as a background job and returns it with its output.
func job(t *testing.T, s Scope, script string) (Process, *syncBuf) {
	t.Helper()
	var out syncBuf
	p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Background: true, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	return p, &out
}

// flagWait is a shell loop that waits for the test to create the flag.
func flagWait(flag string) string {
	return fmt.Sprintf("while [ ! -e %q ]; do sleep 0.02; done; ", flag)
}

func boxRecord(t *testing.T, b Box) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	var mu sync.Mutex
	var all []Event
	done := make(chan struct{})
	go func() {
		_ = b.Events(ctx, 0, func(e Event) { mu.Lock(); all = append(all, e); mu.Unlock() })
		close(done)
	}()
	// A marker event, so the replay is known complete once it arrives.
	runIn(t, b, "true")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(all)
		mu.Unlock()
		if n > 0 {
			break
		}
		runtime.Gosched()
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	raw, _ := json.Marshal(all)
	return string(raw)
}

// --- refusals before anything runs ---------------------------------------

func TestAHostManifestInASpecIsRefused(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	m := &Manifest{Where: WhereHost, Verbs: map[string][]string{}}
	for _, v := range ManifestVerbs {
		m.Verbs[v] = []string{"/bin/true"}
	}
	spec := Spec{Kind: d.kind, Resources: []Resource{{Name: "pg", Manifest: m}}}
	if _, _, err := h.Acquire(mine(t), spec); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "never define") {
		t.Fatalf("a Spec defined a host provider: %v", err)
	}
	if _, err := h.Resolve(mine(t), spec); err == nil {
		t.Fatal("Resolve took a host manifest")
	}
	if n := d.starts.Load(); n != 0 {
		t.Errorf("%d boxes started for a refused spec", n)
	}
}

func TestAnUnknownRegistrationIsRefusedWithItsName(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "aw4-db"}}})
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "aw4-db") {
		t.Fatalf("got %v", err)
	}
}

func TestAMissingRequiredParamIsNamed(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	m := boxManifest()
	m.Required = []string{"database", "port"}
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "pg", Manifest: m, Params: map[string]string{"database": "x"}}}})
	if err == nil || !strings.Contains(err.Error(), `"port"`) {
		t.Fatalf("got %v, want the missing param named", err)
	}
}

func TestAPortClashWithHostPortsIsRefused(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	m := boxManifest()
	m.Ports = []string{"port"}
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Network: NetEgress, HostPorts: []int{5433},
		Resources: []Resource{{Name: "pg", Manifest: m, Params: map[string]string{"port": "5433"}}}})
	if err == nil || !strings.Contains(err.Error(), "HostPorts") {
		t.Fatalf("got %v", err)
	}
	if err := checkResourceParams(Resource{Name: "pg", Params: map[string]string{"port": "5434"}}, nil, m, []int{5433}); err != nil {
		t.Errorf("a free port was refused: %v", err)
	}
}

func TestAParamOffTheAllowListIsRefused(t *testing.T) {
	p := newFakeRes("aw4-db")
	h, d, _ := resHost(t, map[string]ResourceRegistration{"aw4-db": {Provider: p, AllowParams: []string{"template"}}}, nil)
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "aw4-db", Params: map[string]string{"server": "10.0.0.9:5432"}}}})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), `"server"`) {
		t.Fatalf("got %v, want the param named", err)
	}
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "aw4-db", ResourceAcquireOptions{Params: map[string]string{"template": "x", "owner": "y"}}); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), `"owner"`) {
		t.Fatalf("runtime: got %v", err)
	}
	if n := p.count("acquire"); n != 0 {
		t.Errorf("the provider ran %d times for refused params", n)
	}
	if _, err := b.AcquireResource(mine(t), "aw4-db", ResourceAcquireOptions{Params: map[string]string{"template": "x"}}); err != nil {
		t.Fatalf("an allowed param: %v", err)
	}
}

func TestCommandRefusesResources(t *testing.T) {
	_, err := Command(t.Context(), Spec{Kind: KindBwrap, Resources: []Resource{{Name: "db"}}}, ExecSpec{Argv: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "Resources") {
		t.Fatalf("Command took a Spec with Resources: %v", err)
	}
}

func TestARegistrationWithoutAStateDirIsRefused(t *testing.T) {
	_, err := NewLocalHost(LocalHostConfig{Policy: HostPolicy{Resources: reg(newFakeRes("db"))}})
	if err == nil || !strings.Contains(err.Error(), "StateDir") {
		t.Fatalf("got %v", err)
	}
	_, err = NewLocalHost(LocalHostConfig{StateDir: t.TempDir(), Policy: HostPolicy{Resources: map[string]ResourceRegistration{
		"db": {Provider: NewManifestProvider("db", Manifest{Where: WhereBox})}}}})
	if err == nil || !strings.Contains(err.Error(), "Resources[db]") {
		t.Fatalf("a bad manifest registered: %v", err)
	}
}

// --- the gate -------------------------------------------------------------

func TestAHostProviderIsGatedByTheAuthorizer(t *testing.T) {
	p := newFakeRes("db")
	var mu sync.Mutex
	var asked []Access
	az := func(ctx context.Context, a Access) (Decision, error) {
		if a.Op != OpHostResource {
			return Decision{Verdict: Allow}, nil
		}
		mu.Lock()
		asked = append(asked, a)
		mu.Unlock()
		return Decision{Verdict: Deny, Reason: "not this project"}, nil
	}
	h, d, _ := resHost(t, reg(p), func(c *LocalHostConfig) { c.Authorizer = az })
	spec := Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}, Labels: map[string]string{"project": "p"},
		Resources: []Resource{{Name: "db", Params: map[string]string{}}}}
	if _, _, err := h.Acquire(mine(t), spec); !errors.Is(err, ErrDenied) {
		t.Fatalf("at Acquire: %v", err)
	}
	if n := d.starts.Load(); n != 0 {
		t.Errorf("a box started before the gate refused: %d", n)
	}
	b := procBox(t, h, d, Spec{Labels: map[string]string{"project": "p"}})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("at runtime: %v", err)
	}
	if n := p.count("acquire"); n != 0 {
		t.Errorf("the provider ran %d times though the gate refused", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || asked[0].Target != "db" || asked[1].TargetLabels["project"] != "p" || asked[1].Sideways {
		t.Errorf("the Authorizer saw %+v", asked)
	}
}

func TestASidewaysAcquireIsDenied(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{}) // session-a's
	other := WithIdentity(t.Context(), Identity{ID: "session-b"})
	if _, err := b.AcquireResource(other, "db", ResourceAcquireOptions{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("another session acquired on session-a's box: %v", err)
	}
	if err := b.ReleaseResource(other, "db", ResourceReleaseOptions{Force: true}); !errors.Is(err, ErrDenied) {
		t.Fatalf("another session's release: %v", err)
	}
	if n := p.count("acquire"); n != 0 {
		t.Fatalf("the provider ran for a sideways caller")
	}
	// The host's owner may.
	if _, err := b.AcquireResource(WithIdentity(t.Context(), Identity{ID: "unix:1", Owner: true}), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatalf("the owner: %v", err)
	}
}

// --- runtime acquire and the env ----------------------------------------

func TestAMidSessionAcquireReachesLaterExecs(t *testing.T) {
	p := newFakeRes("db")
	p.facts = func(req ResourceRequest) ResourceFacts {
		return ResourceFacts{Env: map[string]string{"PGDATABASE": "box_" + req.Key}}
	}
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if out := runIn(t, b, `echo "[$PGDATABASE]"`); out != "[]\n" {
		t.Fatalf("before the acquire: %q", out)
	}
	f, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if f.AppliesTo != AppliesToNewExecs || !strings.HasPrefix(f.Env["PGDATABASE"], "box_") {
		t.Fatalf("facts: %+v", f)
	}
	if out := runIn(t, b, `echo "[$PGDATABASE]"`); out != "["+f.Env["PGDATABASE"]+"]\n" {
		t.Fatalf("after the acquire: %q", out)
	}
	// The exec's own env still wins.
	var out syncBuf
	pr, _ := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo "$PGDATABASE"`}, Env: []string{"PGDATABASE=mine"}, Stdout: &out})
	pr.Wait()
	if out.String() != "mine\n" {
		t.Errorf("the exec's env lost to the resource's: %q", out.String())
	}
}

func TestADoubleAcquireReturnsTheSameFacts(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	f1, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f2, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(f1) != fmt.Sprint(f2) {
		t.Fatalf("a second acquire changed the facts: %+v vs %+v", f1, f2)
	}
	if n := p.count("acquire"); n != 1 {
		t.Errorf("the provider was asked %d times", n)
	}
}

func TestARunningJobDoesNotSeeANewResource(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	flag := filepath.Join(t.TempDir(), "go")
	j, out := job(t, b, flagWait(flag)+`echo "[$DB_NAME]"`)
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(flag, nil, 0o600)
	j.Wait()
	if s := out.String(); s != "[]\n" {
		t.Fatalf("a job started before the acquire got its env: %q", s)
	}
}

func TestARunningJobSeesTheFactsFileAfterAnAcquire(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	flag := filepath.Join(t.TempDir(), "go")
	j, out := job(t, b, flagWait(flag)+`cat "$ISOLATION_RESOURCES/db.env"`)
	f, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(flag, nil, 0o600)
	j.Wait()
	if s := out.String(); s != "DB_NAME="+f.Env["DB_NAME"]+"\n" {
		t.Fatalf("the running job read %q", s)
	}
}

func TestTheSecretsFileIs0600(t *testing.T) {
	p := newFakeRes("db")
	p.facts = func(req ResourceRequest) ResourceFacts {
		return ResourceFacts{Env: map[string]string{"PGUSER": "u"}, Secrets: map[string]string{"PGPASSWORD": "pw-" + req.Key}}
	}
	h, d, _ := resHost(t, reg(p), nil)
	needSecretsTmpfs(t)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(runIn(t, b, `echo "$ISOLATION_RESOURCES"`))
	if dir == "" {
		t.Fatal("no ISOLATION_RESOURCES in the exec's env")
	}
	for name, want := range map[string]os.FileMode{"": 0o700, "db.env": 0o600, "db.secrets.env": 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", filepath.Join(dir, name), got, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "db.env")); strings.Contains(string(b), "pw-") {
		t.Errorf("the plain facts file holds the secret: %q", b)
	}
}

func TestTheFactsDirectoryIsRefusedOverFs(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(runIn(t, b, `echo "$ISOLATION_RESOURCES"`))
	if _, err := b.ReadFile(t.Context(), filepath.Join(dir, "db.env"), 0, 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("fs.read reached the facts directory: %v", err)
	}
	if _, err := b.ReadDir(t.Context(), dir); !errors.Is(err, ErrDenied) {
		t.Fatalf("fs.readdir reached the facts directory: %v", err)
	}
}

func TestAResourceSecretIsMaskedInOutputAndTheRecord(t *testing.T) {
	secret := "pw-" + genSecret(t)
	p := newFakeRes("db")
	p.facts = func(req ResourceRequest) ResourceFacts {
		return ResourceFacts{Env: map[string]string{"PGUSER": "u"}, Secrets: map[string]string{"PGPASSWORD": secret}}
	}
	h, d, evs := resHost(t, reg(p), nil)
	needSecretsTmpfs(t)
	b := procBox(t, h, d, Spec{})
	flag := filepath.Join(t.TempDir(), "go")
	// A job from before the acquire that reads the secrets file: masked
	// from the acquire on, though it never got the value in its env.
	early, earlyOut := job(t, b, flagWait(flag)+`cat "$ISOLATION_RESOURCES/db.secrets.env"`)
	f, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Secrets) != 0 {
		t.Fatalf("the caller got the secrets back: %v", f.Secrets)
	}
	out := runIn(t, b, `echo "$PGPASSWORD"; cat "$ISOLATION_RESOURCES/db.secrets.env"; echo "$PGPASSWORD" >&2`)
	if strings.Contains(out, secret) || !strings.Contains(out, "***") {
		t.Fatalf("a later exec's output: %q", out)
	}
	// NoMask is the exec's own secrets', not the box's resources'.
	var nm syncBuf
	pr, _ := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo "$PGPASSWORD"`}, NoMask: true, Stdout: &nm})
	pr.Wait()
	if strings.Contains(nm.String(), secret) {
		t.Errorf("NoMask unmasked a resource's secret: %q", nm.String())
	}
	os.WriteFile(flag, nil, 0o600)
	early.Wait()
	if s := earlyOut.String(); strings.Contains(s, secret) || !strings.Contains(s, "PGPASSWORD=***") {
		t.Fatalf("the early job's output: %q", s)
	}
	// The record, the listing, the events: never the value.
	runIn(t, b, `echo "$PGPASSWORD" > /dev/null; exit 3`)
	if rec := boxRecord(t, b); strings.Contains(rec, secret) {
		t.Errorf("the box's record holds the secret")
	}
	held, err := b.Resources(mine(t))
	if err != nil || len(held) != 1 || len(held[0].Facts.Secrets) != 0 {
		t.Fatalf("Resources: %+v %v", held, err)
	}
	raw, _ := json.Marshal(held)
	if strings.Contains(string(raw), secret) {
		t.Errorf("the listing holds the secret")
	}
	evs.mu.Lock()
	raw, _ = json.Marshal(evs.evs)
	evs.mu.Unlock()
	if strings.Contains(string(raw), secret) {
		t.Errorf("a host event holds the secret")
	}
	info, _ := b.Info(t.Context())
	raw, _ = json.Marshal(info)
	if strings.Contains(string(raw), secret) {
		t.Errorf("BoxInfo holds the secret")
	}
}

func TestNeitherFactsFileReachesTheRecord(t *testing.T) {
	env := "env-" + genSecret(t)
	p := newFakeRes("db")
	p.facts = func(req ResourceRequest) ResourceFacts { return ResourceFacts{Env: map[string]string{"PGHOST": env}} }
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if rec := boxRecord(t, b); strings.Contains(rec, env) {
		t.Errorf("the record holds a facts file's content")
	}
}

// --- release --------------------------------------------------------------

func TestAReleasedResourceIsGoneFromLaterExecs(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, b, `echo "[$DB_NAME]"`); out != "[]\n" {
		t.Fatalf("a later exec still got the facts: %q", out)
	}
	if p.inUse() != 0 || p.count("release") != 1 {
		t.Errorf("the provider: %v", p.Calls())
	}
	if held, _ := b.Resources(mine(t)); len(held) != 0 {
		t.Errorf("still listed: %+v", held)
	}
}

func TestTheFactsFileIsGoneAfterRelease(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(runIn(t, b, `echo "$ISOLATION_RESOURCES"`))
	if _, err := os.Stat(filepath.Join(dir, "db.env")); err != nil {
		t.Fatal(err)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Fatalf("left in the facts directory: %v", ents)
	}
}

func TestARunningJobRefusesReleaseWithErrBusyNamingIt(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(t.TempDir(), "go")
	j, _ := job(t, b, flagWait(flag))
	err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{})
	if !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "job "+j.ID()) {
		t.Fatalf("got %v, want ErrBusy naming job %s", err, j.ID())
	}
	if p.count("release") != 0 {
		t.Error("the provider released a resource still in use")
	}
	if out := runIn(t, b, `echo "[$DB_NAME]"`); out == "[]\n" {
		t.Error("a refused release took the resource from later execs")
	}
	os.WriteFile(flag, nil, 0o600)
	j.Wait()
}

func TestReleaseSucceedsAfterTheJobEnds(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(t.TempDir(), "go")
	j, _ := job(t, b, flagWait(flag))
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
	os.WriteFile(flag, nil, 0o600)
	j.Wait()
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatalf("after the job ended: %v", err)
	}
}

func TestForceKillsTheJobThenReleases(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	j, _ := job(t, b, "exec sleep 600")
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	st, _ := j.Wait()
	if st.Signal == "" {
		t.Fatalf("the job was not killed: %+v", st)
	}
	if p.count("release") != 1 {
		t.Errorf("not released: %v", p.Calls())
	}
}

func TestAnExecStartedBeforeTheAcquireDoesNotBlock(t *testing.T) {
	p := newFakeRes("db")
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	flag := filepath.Join(t.TempDir(), "go")
	j, _ := job(t, b, flagWait(flag))
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{}); err != nil {
		t.Fatalf("a job from before the acquire blocked its release: %v", err)
	}
	os.WriteFile(flag, nil, 0o600)
	if st, _ := j.Wait(); st.Signal != "" {
		t.Errorf("the earlier job was killed: %+v", st)
	}
}

func TestAFailedReleaseTaintsAndDestroys(t *testing.T) {
	p := newFakeRes("db")
	p.relErr = errors.New("server said no")
	h, d, _ := resHost(t, reg(p), func(c *LocalHostConfig) { c.AllowWhenTainted = true })
	b := procBox(t, h, d, Spec{})
	if _, err := b.AcquireResource(mine(t), "db", ResourceAcquireOptions{}); err != nil {
		t.Fatal(err)
	}
	err := b.ReleaseResource(mine(t), "db", ResourceReleaseOptions{})
	if !errors.Is(err, ErrDirty) || !strings.Contains(err.Error(), "server said no") {
		t.Fatalf("got %v", err)
	}
	if p.count("destroy") != 1 || p.inUse() != 0 {
		t.Fatalf("Destroy did not run at once: %v", p.Calls())
	}
	ts, _ := h.Taints(t.Context())
	if len(ts) != 1 || ts[0].Box != b.ID() || ts[0].Owner != me.ID || len(ts[0].Report.Resources) != 1 || ts[0].Report.Resources[0].OK {
		t.Fatalf("taints: %+v", ts)
	}
	// At the box's Release too: the report says so and is dirty.
	b2 := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	rep, err := h.Release(mine(t), b2.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrDirty) || len(rep.Resources) != 1 || rep.Resources[0].OK || rep.Clean {
		t.Fatalf("box release: %+v %v", rep, err)
	}
	if p.count("destroy") != 2 {
		t.Errorf("destroy at box release: %v", p.Calls())
	}
}

func TestADestroyThatFailsIsLeftAndClearTaintDestroysIt(t *testing.T) {
	p := newFakeRes("db")
	p.relErr = errors.New("no")
	p.desErr = errors.New("still no")
	h, d, _ := resHost(t, reg(p), func(c *LocalHostConfig) { c.AllowWhenTainted = true })
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	rep, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	if !errors.Is(err, ErrDirty) || !slices.Equal(rep.ResourcesLeft, []string{"db"}) {
		t.Fatalf("got %+v %v", rep, err)
	}
	if err := h.ClearTaint(t.Context(), b.ID()); err == nil {
		t.Fatal("a clear whose Destroy failed cleared")
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 1 {
		t.Fatalf("taints after the failed clear: %v", ts)
	}
	p.mu.Lock()
	p.desErr = nil
	p.mu.Unlock()
	if err := h.ClearTaint(t.Context(), b.ID()); err != nil {
		t.Fatal(err)
	}
	if p.inUse() != 0 {
		t.Error("the clear did not destroy what was left")
	}
	if files, _ := filepath.Glob(filepath.Join(h.cfg.StateDir, "resources", "*.json")); len(files) != 0 {
		t.Errorf("handles left: %v", files)
	}
}

func TestUsageIsSampledAtRelease(t *testing.T) {
	p := newFakeRes("db")
	p.usage = ResourceUsage{DiskBytes: Metric{Value: 4096, Prov: MetricMeasured}}
	h, d, evs := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{Labels: map[string]string{"project": "aw4"}, Resources: []Resource{{Name: "db"}}})
	u, err := b.Usage(t.Context())
	if err != nil || u.Resources["db"].DiskBytes.Value != 4096 || u.Resources["db"].DiskBytes.Prov != MetricMeasured {
		t.Fatalf("Box.Usage: %+v %v", u, err)
	}
	if _, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	ev := evs.waitFor(t, "resource.usage", b.ID())
	if ev.Resource == nil || ev.Resource.Name != "db" || ev.Resource.Usage.DiskBytes.Value != 4096 || ev.Resource.Labels["project"] != "aw4" {
		t.Fatalf("the sample: %+v", ev.Resource)
	}
	calls := p.Calls()
	if u, r := slices.Index(calls, "usage"), slices.Index(calls, "release"); u < 0 || r < 0 || u > r {
		t.Errorf("usage not sampled before the release: %v", calls)
	}
}

func TestUsageIsSampledEveryPeriod(t *testing.T) {
	p := newFakeRes("db")
	clk := newFakeClock()
	h, d, evs := resHost(t, reg(p), func(c *LocalHostConfig) { c.ResourceSample = time.Minute })
	h.clk = clk
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	clk.advance(time.Minute)
	clk.advance(time.Minute)
	n := 0
	evs.mu.Lock()
	for _, e := range evs.evs {
		if e.Kind == "resource.usage" && e.Access.Box == b.ID() {
			n++
		}
	}
	evs.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d samples in two periods", n)
	}
}

// --- the persisted handle and the reaper ----------------------------------

func TestTheHandleIsPersistedBeforeTheFactsReturn(t *testing.T) {
	p := newFakeRes("db")
	var sawFile bool
	var stateDir string
	p.onCheck = func(ResourceHandle) {
		files, _ := filepath.Glob(filepath.Join(stateDir, "resources", "*.json"))
		sawFile = len(files) == 1
	}
	h, d, _ := resHost(t, reg(p), nil)
	stateDir = h.cfg.StateDir
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "db"}}})
	if !sawFile {
		t.Fatal("the handle was not on disk by the first Check")
	}
	files, _ := filepath.Glob(filepath.Join(stateDir, "resources", "*.json"))
	f, err := readResFile(files[0])
	if err != nil || f.Box != b.ID() || len(f.Handles) != 1 || f.Handles[0].Reg != "db" {
		t.Fatalf("persisted: %+v %v", f, err)
	}
	if _, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(stateDir, "resources", "*.json")); len(files) != 0 {
		t.Fatalf("a released resource's handle is kept: %v", files)
	}
}

// writeHandle persists a handle as a host instance would have.
func writeHandle(t *testing.T, stateDir, instance, box string, e resEntry) {
	t.Helper()
	dir := filepath.Join(stateDir, "resources")
	os.MkdirAll(dir, 0o700)
	b, _ := json.Marshal(resFile{Instance: instance, Box: box, Owner: "session-x", Handles: []resEntry{e}})
	if err := os.WriteFile(filepath.Join(dir, instance+"-"+box+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTheReaperDestroysAPersistedHandle(t *testing.T) {
	p := newFakeRes("db")
	p.live["k1"] = true
	stateDir := t.TempDir()
	h0, _ := json.Marshal(fakeHandle{Key: "k1"})
	writeHandle(t, stateDir, "DEADINSTANCE", "box-1", resEntry{Name: "db", Reg: "db", Handle: h0})
	h, err := NewLocalHost(LocalHostConfig{StateDir: stateDir, Policy: HostPolicy{Resources: reg(p)}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if p.inUse() != 0 || p.count("destroy") != 1 {
		t.Fatalf("the reaper: %v", p.Calls())
	}
	if files, _ := filepath.Glob(filepath.Join(stateDir, "resources", "*.json")); len(files) != 0 {
		t.Fatalf("the reaped handle is kept: %v", files)
	}
	if ts, _ := h.Taints(t.Context()); len(ts) != 0 {
		t.Errorf("a clean reap tainted: %v", ts)
	}
}

func TestTheReaperSparesALiveInstanceAndReclaimsAnExpiredLease(t *testing.T) {
	p := newFakeRes("db")
	p.live["live"], p.live["old"] = true, true
	stateDir := t.TempDir()
	// A live instance: its lock held, as a running host agent holds it.
	lock, err := os.OpenFile(filepath.Join(stateDir, "instance-LIVE.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := flockTest(lock); err != nil {
		t.Skipf("no flock here: %v", err)
	}
	hl, _ := json.Marshal(fakeHandle{Key: "live"})
	ho, _ := json.Marshal(fakeHandle{Key: "old"})
	writeHandle(t, stateDir, "LIVE", "box-1", resEntry{Name: "db", Reg: "db", Handle: hl})
	writeHandle(t, stateDir, "LIVE", "box-2", resEntry{Name: "db", Reg: "db", Handle: ho, Expires: time.Now().Add(-time.Minute)})
	h, err := NewLocalHost(LocalHostConfig{StateDir: stateDir, Policy: HostPolicy{Resources: reg(p)}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	p.mu.Lock()
	live, old := p.live["live"], p.live["old"]
	p.mu.Unlock()
	if !live {
		t.Error("the reaper destroyed a live instance's lease")
	}
	if old {
		t.Error("the reaper spared an expired lease")
	}
}

func TestTheReaperReclaimsAnExpiredLease(t *testing.T) {
	TestTheReaperSparesALiveInstanceAndReclaimsAnExpiredLease(t)
}

func TestAReapThatFailsTaints(t *testing.T) {
	p := newFakeRes("db")
	p.desErr = errors.New("server down")
	stateDir := t.TempDir()
	h0, _ := json.Marshal(fakeHandle{Key: "k1"})
	writeHandle(t, stateDir, "DEAD", "box-7", resEntry{Name: "db", Reg: "db", Handle: h0})
	h, err := NewLocalHost(LocalHostConfig{StateDir: stateDir, Policy: HostPolicy{Resources: reg(p)}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ts, _ := h.Taints(t.Context())
	if len(ts) != 1 || ts[0].Box != "box-7" || ts[0].Owner != "session-x" || !slices.Equal(ts[0].Report.ResourcesLeft, []string{"db"}) {
		t.Fatalf("taints: %+v", ts)
	}
}

// --- box manifests ----------------------------------------------------------

// boxManifest is a box manifest of the test binary's sh scripts: state in
// $TMPDIR-less files under the box's scratch.
func boxManifest() *Manifest {
	ok := []string{"sh", "-c", `cat >/dev/null; echo '{}'`}
	return &Manifest{Where: WhereBox, Verbs: map[string][]string{
		VerbAcquire: {"sh", "-c", `cat >/dev/null; echo '{"handle":{"made":true},"env":{"SERVER":"in-box"}}'`},
		VerbCheck:   {"sh", "-c", `cat >/dev/null; echo '{"ready":true}'`},
		VerbClean:   ok, VerbRelease: ok, VerbDestroy: ok,
		VerbUsage: {"sh", "-c", `cat >/dev/null; echo '{"cpu_ms":{"value":5,"prov":"measured"}}'`},
	}}
}

func TestABoxManifestRunsInTheBox(t *testing.T) {
	h, d, _ := resHost(t, nil, nil)
	m := boxManifest()
	// The acquire verb says where it ran: its cwd is the box's.
	m.Verbs[VerbAcquire] = []string{"sh", "-c", `read x; printf '{"handle":{"in":"%s"},"env":{"SERVER":"%s"}}' "$(pwd)" "$(pwd)"`}
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "pg", Manifest: m, Params: map[string]string{"db": "x'; DROP"}}}})
	where := strings.TrimSpace(runIn(t, b, "pwd"))
	if out := strings.TrimSpace(runIn(t, b, `echo "$SERVER"`)); out != where {
		t.Fatalf("the verb ran in %q, the box is %q", out, where)
	}
	u, _ := b.Usage(t.Context())
	if u.Resources["pg"].CPUMS.Value != 5 {
		t.Errorf("usage: %+v", u.Resources)
	}
	rep, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	if err != nil || len(rep.Resources) != 1 || !rep.Resources[0].OK {
		t.Fatalf("release: %+v %v", rep, err)
	}
}

// --- mounts and prestart ----------------------------------------------------

func TestARuntimeAcquireWithMountsIsRefused(t *testing.T) {
	p := newFakeRes("vol")
	src := t.TempDir()
	p.facts = func(ResourceRequest) ResourceFacts { return ResourceFacts{Mounts: []Mount{{Src: src, Dst: "/data"}}} }
	h, d, _ := resHost(t, reg(p), nil)
	b := procBox(t, h, d, Spec{})
	_, err := b.AcquireResource(mine(t), "vol", ResourceAcquireOptions{})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "Mounts") {
		t.Fatalf("got %v", err)
	}
	if p.inUse() != 0 || p.count("destroy") != 1 {
		t.Errorf("the made resource was not destroyed: %v", p.Calls())
	}
}

func TestAPrestartMountIsInTheSpecTheBoxStartsWith(t *testing.T) {
	p := newFakeRes("vol")
	src := t.TempDir()
	p.facts = func(ResourceRequest) ResourceFacts {
		return ResourceFacts{Mounts: []Mount{{Src: src, Dst: "/data", RW: true}}}
	}
	h, d, _ := resHost(t, reg(p), nil)
	procBox(t, h, d, Spec{Resources: []Resource{{Name: "vol", Phase: PhasePrestart}}})
	if ms := d.lastSpec().Mounts; !slices.Contains(ms, Mount{Src: src, Dst: "/data", RW: true}) {
		t.Fatalf("the box started with %+v", ms)
	}
}

func TestAPrestartMountIsInTheBoxAndNarrowed(t *testing.T) {
	needBwrap(t, NetNone)
	p := newFakeRes("vol")
	p.facts = func(ResourceRequest) ResourceFacts {
		return ResourceFacts{Mounts: []Mount{{Src: "/tmp", Dst: "/mnt/shared"}}}
	}
	h, _ := newTestHost(t, LocalHostConfig{StateDir: t.TempDir(), Policy: HostPolicy{Resources: reg(p)}})
	plain := acquire(t, h, Spec{Network: NetNone})
	pi, _ := plain.Info(t.Context())
	if !slices.Contains(pi.Provided.Guarantees, GFSHideHostData) {
		t.Skipf("bwrap claims no %s here", GFSHideHostData)
	}
	b := acquire(t, h, Spec{Network: NetNone, Resources: []Resource{{Name: "vol", Phase: PhasePrestart}}})
	marker := filepath.Join("/tmp", "iso-prestart-"+genSecret(t)[:8])
	os.WriteFile(marker, []byte("x"), 0o600)
	defer os.Remove(marker)
	if out := runIn(t, b, "cat /mnt/shared/"+filepath.Base(marker)); out != "x" {
		t.Fatalf("the mount is not in the box: %q", out)
	}
	bi, _ := b.Info(t.Context())
	if slices.Contains(bi.Provided.Guarantees, GFSHideHostData) {
		t.Fatalf("a prestart mount of /tmp kept %s", GFSHideHostData)
	}
	// Required, it fails closed, and what was made is destroyed.
	_, _, err := h.Acquire(WithIdentity(t.Context(), me), Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"PATH=/usr/bin:/bin"},
		Policy: &Policy{Require: []Guarantee{GFSHideHostData}}, Resources: []Resource{{Name: "vol", Phase: PhasePrestart}}})
	var ue *UnmetError
	if !errors.As(err, &ue) {
		t.Fatalf("got %v, want unmet", err)
	}
	if p.inUse() != 1 { // b's only
		t.Errorf("the refused box's prestart resource was not destroyed: %v", p.Calls())
	}
}

func TestADevicePrestartMountIsRefused(t *testing.T) {
	p := newFakeRes("dev")
	p.facts = func(ResourceRequest) ResourceFacts {
		return ResourceFacts{Mounts: []Mount{{Src: "/dev/null", Dst: "/x"}}}
	}
	h, d, _ := resHost(t, reg(p), nil)
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "dev", Phase: PhasePrestart}}})
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "device") {
		t.Fatalf("got %v", err)
	}
	if p.inUse() != 0 || d.starts.Load() != 0 {
		t.Errorf("made %v, started %d", p.Calls(), d.starts.Load())
	}
}

func TestAFailedPrestartDestroysTheRestAndFailsClosed(t *testing.T) {
	a, bad := newFakeRes("a"), newFakeRes("bad")
	bad.acqErr = errors.New("no template")
	h, d, _ := resHost(t, map[string]ResourceRegistration{"a": {Provider: a}, "bad": {Provider: bad}}, nil)
	_, _, err := h.Acquire(mine(t), Spec{Kind: d.kind, Resources: []Resource{{Name: "a", Phase: PhasePrestart}, {Name: "bad", Phase: PhasePrestart}}})
	if err == nil || !strings.Contains(err.Error(), "no template") {
		t.Fatalf("got %v", err)
	}
	if a.inUse() != 0 || a.count("destroy") != 1 {
		t.Errorf("the first prestart resource was not destroyed: %v", a.Calls())
	}
	if d.starts.Load() != 0 {
		t.Error("the box started")
	}
	// A runtime one that fails releases the box and everything with it.
	_, _, err = h.Acquire(mine(t), Spec{Kind: d.kind, Env: []string{"PATH=/usr/bin:/bin"}, Resources: []Resource{{Name: "a", Phase: PhasePrestart}, {Name: "bad"}}})
	if err == nil {
		t.Fatal("a failed runtime resource still handed out the box")
	}
	if a.inUse() != 0 {
		t.Errorf("after the runtime failure: %v", a.Calls())
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 0 {
		t.Errorf("boxes left: %+v", bs)
	}
}

func TestANeverReadyResourceFailsClosedWithTheReason(t *testing.T) {
	p := newFakeRes("db")
	p.notReady = 1 << 30
	h, d, _ := resHost(t, reg(p), nil)
	ctx, cancel := context.WithTimeout(mine(t), 300*time.Millisecond)
	defer cancel()
	_, _, err := h.Acquire(ctx, Spec{Kind: d.kind, Resources: []Resource{{Name: "db", Phase: PhasePrestart}}})
	if err == nil || !strings.Contains(err.Error(), "warming up") {
		t.Fatalf("got %v", err)
	}
	if p.inUse() != 0 {
		t.Error("a never-ready resource was kept")
	}
}

// orderProvider logs into a shared list, so the order across providers
// is checked.
type orderProvider struct {
	*fakeRes
	log func(string)
}

func (p orderProvider) Release(ctx context.Context, h ResourceHandle) error {
	p.log("release " + p.name)
	return p.fakeRes.Release(ctx, h)
}

func TestAPrestartResourceIsReleasedOnlyAfterTheBoxIsGone(t *testing.T) {
	var mu sync.Mutex
	var order []string
	log := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	pre := orderProvider{newFakeRes("vol"), log}
	run := orderProvider{newFakeRes("db"), log}
	src := t.TempDir()
	pre.facts = func(ResourceRequest) ResourceFacts { return ResourceFacts{Mounts: []Mount{{Src: src, Dst: "/data"}}} }
	h, d, evs := resHost(t, map[string]ResourceRegistration{"vol": {Provider: pre}, "db": {Provider: run}}, nil)
	b := procBox(t, h, d, Spec{Resources: []Resource{{Name: "vol", Phase: PhasePrestart}, {Name: "db"}}})
	// The box is gone when its driver's Release (scratch removal) has run:
	// the prestart release must see that.
	d.mu.Lock()
	scratch := (*d.scratches)[len(*d.scratches)-1]
	d.mu.Unlock()
	pre.onRelease(func() {
		if _, err := os.Stat(scratch); err == nil {
			log("box still there")
		}
	})
	if err := b.ReleaseResource(mine(t), "vol", ResourceReleaseOptions{Force: true}); !errors.Is(err, ErrBusy) {
		t.Fatalf("a prestart resource released from a running box: %v", err)
	}
	rep, err := h.Release(mine(t), b.ID(), ReleaseOptions{Discard: true})
	if err != nil || len(rep.Resources) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	evs.waitFor(t, "box.release", b.ID())
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(order, []string{"release db", "release vol"}) {
		t.Fatalf("order: %v", order)
	}
}

func flockTest(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func (p *fakeRes) onRelease(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.relHook
	p.relHook = func() {
		if prev != nil {
			prev()
		}
		f()
	}
}

func TestAHalfMadeManifestAcquireIsPersistedFirstAndDestroyed(t *testing.T) {
	dir := t.TempDir()
	ok := []string{"sh", "-c", `cat >/dev/null; echo '{}'`}
	m := Manifest{Where: WhereHost, Env: []string{"DIR=" + dir}, Verbs: map[string][]string{
		// Makes half of it, then waits for the test, then fails.
		VerbAcquire: {"sh", "-c", `cat >/dev/null; touch "$DIR/half"; while [ ! -e "$DIR/go" ]; do sleep 0.02; done; exit 1`},
		VerbDestroy: {"sh", "-c", `cat >/dev/null; rm -f "$DIR/half"; echo '{}'`},
		VerbCheck:   {"sh", "-c", `cat >/dev/null; echo '{"ready":true}'`},
		VerbClean:   ok, VerbRelease: ok, VerbUsage: ok,
	}}
	h, d, _ := resHost(t, map[string]ResourceRegistration{"db": {Provider: NewManifestProvider("db", m)}}, nil)
	b := procBox(t, h, d, Spec{})
	done := acquireAsync(mine(t), b, "db")
	for {
		if _, err := os.Stat(filepath.Join(dir, "half")); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the acquire ended early: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	files, _ := filepath.Glob(filepath.Join(h.cfg.StateDir, "resources", "*.json"))
	if len(files) != 1 {
		t.Fatal("an Acquire in flight has no persisted handle: a crash now leaks what it made")
	}
	if f, err := readResFile(files[0]); err != nil || len(f.Handles) != 1 || f.Handles[0].Name != "db" {
		t.Fatalf("persisted: %+v %v", f, err)
	}
	os.WriteFile(filepath.Join(dir, "go"), nil, 0o600)
	if err := waitErr(t, done); err == nil {
		t.Fatal("a failed acquire succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "half")); err == nil {
		t.Error("the half-made resource was not destroyed")
	}
	if files, _ := filepath.Glob(filepath.Join(h.cfg.StateDir, "resources", "*.json")); len(files) != 0 {
		t.Errorf("handles left: %v", files)
	}
}
