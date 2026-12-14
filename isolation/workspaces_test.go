package isolation

// Workspaces at Acquire and on a running box (design §3). Most of these run
// on a test-proc box: the test binary as the box agent with no walls, so
// they run on macOS as on Linux; what needs the walls (a grant's mount
// bound in, another box not seeing a workspace) runs in bwrap.

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testScratchEnv hands a test-proc box agent its private scratch.
const testScratchEnv = "ISOLATION_TEST_SCRATCH"

// procDriver starts the box agent as a plain process: no isolation, a
// scratch directory of its own per box (unless noScratch, which stands in
// for a kind that names none).
type procDriver struct {
	kind      Kind
	noScratch bool
	starts    *atomic.Int32
	mu        *sync.Mutex
	last      *Spec // the Spec the last Start was given
	scratches *[]string
}

func (d procDriver) Kind() Kind { return d.kind }

// boxFacts: a test-proc box's facts directory is its own, made under the
// test's parent (testResourcesDirEnv).
func (d procDriver) boxFacts() bool { return true }
func (d procDriver) Probe() Probe {
	return Probe{Kind: d.kind, Implemented: true, Available: true}
}
func (d procDriver) Command(context.Context, Spec, ExecSpec) (*OneShot, error) {
	return nil, ErrNotImplemented
}

func (d procDriver) Start(ctx context.Context, spec Spec, agent string) (*Started, error) {
	d.starts.Add(1)
	d.mu.Lock()
	*d.last = spec
	d.mu.Unlock()
	scratch, err := os.MkdirTemp("", "iso-proc-")
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	*d.scratches = append(*d.scratches, scratch)
	d.mu.Unlock()
	cmd := exec.Command(agent, "box")
	cmd.Env = slices.Clone(spec.Env)
	if !d.noScratch {
		cmd.Env = append(cmd.Env, testScratchEnv+"="+scratch)
	}
	if sd := os.Getenv(testSecretDirEnv); sd != "" {
		cmd.Env = append(cmd.Env, testSecretDirEnv+"="+sd) // secret_test.go
	}
	if rd := os.Getenv(testResourcesDirEnv); rd != "" {
		cmd.Env = append(cmd.Env, testResourcesDirEnv+"="+rd) // resource_test.go
	}
	cmd.Dir = scratch
	if spec.Tree != "" {
		cmd.Dir = spec.Tree
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stderr := &tailBuf{max: 8 << 10}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	inR.Close()
	outW.Close()
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	link := &pipeLink{r: outR, w: inW}
	return &Started{
		Link:     link,
		Provided: Provided{Kind: d.kind, Arch: runtime.GOARCH},
		Wait:     func() error { <-waited; return nil },
		// The link's close is the agent's end (it kills what it started);
		// SIGKILL only when it does not go.
		Kill: func() error {
			link.Close()
			t := time.NewTimer(10 * time.Second)
			defer t.Stop()
			select {
			case <-waited:
			case <-t.C:
				_ = cmd.Process.Kill()
			}
			return nil
		},
		Usage:     func() (Usage, error) { return Usage{}, nil },
		SetLimits: func(Limits) error { return &UnavailableError{Kind: d.kind, Reason: "test"} },
		Release: func() (CleanupReport, error) {
			return notChecked(""), os.RemoveAll(scratch)
		},
		Stderr: stderr.String,
	}, nil
}

func registerProc(t *testing.T, noScratch bool) procDriver {
	t.Helper()
	k := Kind("test-proc")
	if noScratch {
		k = "test-proc-noscratch"
	}
	d := procDriver{kind: k, noScratch: noScratch, starts: &atomic.Int32{}, mu: &sync.Mutex{}, last: &Spec{}, scratches: &[]string{}}
	Register(d)
	clearProbes()
	t.Cleanup(func() {
		driversMu.Lock()
		delete(drivers, k)
		driversMu.Unlock()
		clearProbes()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, s := range *d.scratches {
			if _, err := os.Stat(s); err == nil {
				t.Errorf("box scratch %s left behind", s)
				_ = os.RemoveAll(s)
			}
		}
	})
	return d
}

func (d procDriver) lastSpec() Spec {
	d.mu.Lock()
	defer d.mu.Unlock()
	return *d.last
}

// leaseLog is the order providers were asked to acquire and release.
type leaseLog struct {
	mu  sync.Mutex
	evs []string
}

func (l *leaseLog) add(s string) { l.mu.Lock(); l.evs = append(l.evs, s); l.mu.Unlock() }
func (l *leaseLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.evs)
}

// fakeLeases is a provider whose grant a test writes.
type fakeLeases struct {
	name  string
	log   *leaseLog
	grant func(req LeaseRequest) (*Grant, error)
}

func (p fakeLeases) Name() string { return p.name }
func (p fakeLeases) Acquire(ctx context.Context, req LeaseRequest) (*Grant, error) {
	p.log.add("acquire:" + req.Name)
	g := &Grant{}
	if p.grant != nil {
		var err error
		if g, err = p.grant(req); err != nil {
			return nil, err
		}
	}
	var once sync.Once
	g.Release = func(context.Context) error { once.Do(func() { p.log.add("release:" + req.Name) }); return nil }
	return g, nil
}

func procHost(t *testing.T, d procDriver, ps ...LeaseProvider) (*LocalHost, *hostEvents) {
	t.Helper()
	evs := newHostEvents()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Leases: ps})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

func procSpec(d procDriver, tree string, ws *WorkspaceSpec) Spec {
	return Spec{Kind: d.kind, Tree: tree, Env: []string{"PATH=/usr/bin:/bin", "FOO=box"}, Workspace: ws}
}

// serveOver serves h to a RemoteHost over in-process pipes, as the host's
// owner.
func serveOver(t *testing.T, h Host) *RemoteHost {
	t.Helper()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return rh
}

func TestAnAcquireWithAWorkspaceIsAllOrNone(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	ok := fakeLeases{name: "ok", log: log, grant: func(req LeaseRequest) (*Grant, error) {
		return &Grant{Files: []RenderedFile{{Path: req.Name + ".env", Content: []byte("X=1\n")}}}, nil
	}}
	bad := fakeLeases{name: "bad", log: log, grant: func(LeaseRequest) (*Grant, error) { return nil, errors.New("no database today") }}
	h, _ := procHost(t, d, ok, bad)

	// A lease that fails: the granted one goes back, no box ever starts.
	ws := &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{
		{Name: "a", Provider: "ok", Mode: Exclusive}, {Name: "b", Provider: "bad", Mode: Exclusive}}}
	if _, _, err := h.Acquire(t.Context(), procSpec(d, t.TempDir(), ws)); err == nil || !strings.Contains(err.Error(), "no database today") {
		t.Fatalf("got %v", err)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:a", "acquire:b", "release:a"}) {
		t.Errorf("leases: %v", got)
	}
	if n := d.starts.Load(); n != 0 {
		t.Errorf("a box started %d times for a workspace whose leases failed", n)
	}

	// Every lease granted, the box up, and the workspace fails in it (a
	// rendered file would overwrite one in the tree): the box goes, then
	// every grant, in reverse.
	tree := t.TempDir()
	os.WriteFile(filepath.Join(tree, "b.env"), []byte("mine"), 0o600)
	log.evs = nil
	ws = &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{
		{Name: "a", Provider: "ok", Mode: Exclusive}, {Name: "b", Provider: "ok", Mode: Shared}}}
	if _, _, err := h.Acquire(t.Context(), procSpec(d, tree, ws)); err == nil {
		t.Fatal("a workspace that failed in its box still gave a box")
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:a", "acquire:b", "release:b", "release:a"}) {
		t.Errorf("leases: %v", got)
	}
	if d.starts.Load() != 1 {
		t.Errorf("starts: %d", d.starts.Load())
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 0 {
		t.Errorf("a box outlived its failed workspace: %+v", bs)
	}
	if _, err := os.Stat(filepath.Join(tree, "a.env")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the failed workspace left a.env: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(tree, "b.env")); string(b) != "mine" {
		t.Errorf("the user's b.env was touched: %q", b)
	}
}

func TestAGrantWithMountsOnARunningBoxIsRefused(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	src := t.TempDir()
	wt := fakeLeases{name: "worktree", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Mounts: []Mount{{Src: src, RW: true}}}, nil
	}}
	h, _ := procHost(t, d, wt)
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	_, err = b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "tree", Provider: "worktree", Mode: Fork}}})
	var ue *UnavailableError
	if !errors.As(err, &ue) || !strings.Contains(err.Error(), "cannot take a new bind") {
		t.Fatalf("got %v, want an UnavailableError", err)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:tree", "release:tree"}) {
		t.Errorf("leases: %v", got)
	}
	if ws, _ := b.Workspaces(t.Context()); len(ws) != 0 {
		t.Errorf("a refused workspace is listed: %+v", ws)
	}

	// At Acquire the same grant's mount joins the box's binds, and its Dir
	// defaults to the forked worktree; the box's recorded Spec stays the
	// caller's.
	b2, _, err := h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o",
		Leases: []Lease{{Name: "tree", Provider: "worktree", Mode: Fork}}}))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b2.ID(), ReleaseOptions{Discard: true})
	if m := d.lastSpec().Mounts; len(m) != 1 || m[0].Src != src || !m[0].RW {
		t.Errorf("the box started with mounts %+v", m)
	}
	if info, _ := b2.Info(t.Context()); len(info.Spec.Mounts) != 0 || info.Workspaces != 1 {
		t.Errorf("BoxInfo: mounts %+v, workspaces %d", info.Spec.Mounts, info.Workspaces)
	}
	w, err := b2.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	wi, _ := w.Info(t.Context())
	if rs, _ := filepath.EvalSymlinks(src); wi.Dir != rs {
		t.Errorf("dir %s, want the worktree %s", wi.Dir, rs)
	}
}

func TestAPushIntoAWorkspaceComesBackThroughApplyNamingIt(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	rh := serveOver(t, h)
	b, _, err := rh.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w", Owner: "o"}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	wi, err := w.Info(t.Context())
	if err != nil || wi.Dir == "" {
		t.Fatalf("%+v %v", wi, err)
	}
	if err := w.PushTree(t.Context(), "", tarOf(t, map[string]string{"a.txt": "one\n", "gone.txt": "x"}, nil)); err != nil {
		t.Fatal(err)
	}
	if out := runIn(t, w, "echo two > a.txt; echo new > b.txt; rm gone.txt; pwd -P"); strings.TrimSpace(out) != wi.Dir {
		t.Fatalf("ran in %q, want %s", out, wi.Dir)
	}
	if _, err := rh.Release(t.Context(), b.ID(), ReleaseOptions{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("a release with neither Apply nor Discard dropped a workspace's tree: %v", err)
	}
	var where []TreeRef
	got := map[string]string{}
	var deleted []string
	_, err = rh.Release(t.Context(), b.ID(), ReleaseOptions{Apply: func(ref TreeRef, r io.Reader, del []string) error {
		where = append(where, ref)
		deleted = del
		tr := tar.NewReader(r)
		for {
			hd, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			body, _ := io.ReadAll(tr)
			got[hd.Name] = string(body)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(where) != 1 || where[0] != (TreeRef{Workspace: "w", Dir: wi.Dir}) {
		t.Fatalf("apply was told %+v, want workspace w at %s", where, wi.Dir)
	}
	if got["a.txt"] != "two\n" || got["b.txt"] != "new\n" || !slices.Equal(deleted, []string{"gone.txt"}) {
		t.Errorf("changes %v, deleted %v", got, deleted)
	}
}

func TestAWorkspaceExecGetsTheBoxEnvThenItsOwnThenTheGrantsThenTheExecs(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	db := fakeLeases{name: "db", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Env: []string{"BAR=grant", "DATABASE_URL=postgres://u:pw@h/db"}, Secrets: []string{"PGPASSWORD=hunter2"}, Ports: map[string]int{"pg": 5433}}, nil
	}}
	h, _ := procHost(t, d, db)
	rh := serveOver(t, h)
	b, _, err := rh.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Env: []string{"FOO=ws", "BAR=ws", "BAZ=ws"},
		Leases: []Lease{{Name: "db", Provider: "db", Mode: Fork}}})
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := w.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo "$FOO $BAR $BAZ $PGPASSWORD"; echo "$TMPDIR"`},
		Env: []string{"BAZ=exec"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || lines[0] != "ws grant exec ***" {
		t.Fatalf("env: %q", out.String())
	}
	if !strings.Contains(lines[1], filepath.Join("ws-tmp", "w")) {
		t.Errorf("TMPDIR %q is not the workspace's own", lines[1])
	}
	if fi, err := os.Stat(lines[1]); err != nil || !fi.IsDir() {
		t.Errorf("TMPDIR: %v", err)
	}
	// A box's main job ending releases the box: a workspace has none.
	if _, err := w.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, Background: true, Main: true}); !errors.Is(err, ErrDenied) {
		t.Errorf("a main job in a workspace: %v", err)
	}
	if addr, err := w.Port(t.Context(), "pg"); err != nil || addr != "127.0.0.1:5433" {
		t.Errorf("port: %q %v", addr, err)
	}
	if _, err := w.Port(t.Context(), "web"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unleased port: %v", err)
	}
	ls, err := w.Leases(t.Context())
	if err != nil || len(ls) != 1 {
		t.Fatalf("%+v %v", ls, err)
	}
	all := fmt.Sprint(ls)
	if strings.Contains(all, "hunter2") || strings.Contains(all, "pw@") || ls[0].Holder != "o" {
		t.Errorf("a listing showed a secret or lost its holder: %s", all)
	}

	// Closing it kills its jobs, gives its lease back and removes its tmp;
	// the box lives on.
	job, err := w.Exec(t.Context(), ExecSpec{Argv: []string{"sleep", "300"}, Background: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st, _ := job.Wait(); st.Code == 0 && st.Signal == "" {
		t.Errorf("the workspace's job survived its Close: %+v", st)
	}
	if !slices.Equal(log.get(), []string{"acquire:db", "release:db"}) {
		t.Errorf("leases: %v", log.get())
	}
	if _, err := os.Stat(lines[1]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tmp outlived its workspace: %v", err)
	}
	if ws, _ := b.Workspaces(t.Context()); len(ws) != 0 {
		t.Errorf("closed, still listed: %+v", ws)
	}
	if out := runIn(t, b, "echo alive"); !strings.Contains(out, "alive") {
		t.Errorf("the box went with its workspace: %q", out)
	}
}

// dun's case: Lookup through a workspace, Within its Dir (the workspace is
// the box's view a session has, the tree a subdirectory of the checkout).
func TestALookupThroughAWorkspaceResolvesAgainstItsDirAndWithinBoundsIt(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	rh := serveOver(t, h)
	tree := t.TempDir()
	os.MkdirAll(filepath.Join(tree, "sub"), 0o755)
	os.WriteFile(filepath.Join(tree, "sub", "a.go"), []byte("package a\n"), 0o644)
	os.WriteFile(filepath.Join(tree, "b.go"), []byte("package b\n"), 0o644)
	os.Symlink(filepath.Join(tree, "b.go"), filepath.Join(tree, "sub", "out.go"))
	b, _, err := rh.Acquire(t.Context(), procSpec(d, tree, &WorkspaceSpec{Name: "w", Owner: "o", Dir: "sub"}))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	wi, _ := w.Info(t.Context())
	rtree, _ := filepath.EvalSymlinks(tree)
	if wi.Dir != filepath.Join(rtree, "sub") {
		t.Fatalf("dir %s", wi.Dir)
	}
	fs, err := w.Lookup(t.Context(), []string{"a.go:3", "../b.go", "out.go", "sub/a.go"}, LookupOptions{Within: []string{wi.Dir}})
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Kind != FoundFile || fs[0].Path != filepath.Join(wi.Dir, "a.go") || fs[0].Line != 3 {
		t.Errorf("a.go: %+v", fs[0])
	}
	for _, f := range fs[1:3] {
		if f.Kind != "" || f.Reason != "denied" || f.Path != "" {
			t.Errorf("%s left the workspace: %+v", f.Ref, f)
		}
	}
	if fs[3].Kind != "" || fs[3].Reason != "not found" {
		t.Errorf("sub/a.go is not resolved against the Dir: %+v", fs[3])
	}
	// Without Within the box's whole view answers: the same ref resolves.
	fs, _ = w.Lookup(t.Context(), []string{"../b.go"}, LookupOptions{})
	if fs[0].Kind != FoundFile {
		t.Errorf("../b.go with no Within: %+v", fs[0])
	}
}

func TestAWorkspaceDirOutsideTheBoxTreeIsDenied(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	tree, outside := t.TempDir(), t.TempDir()
	os.Symlink(outside, filepath.Join(tree, "link"))
	b, _, err := h.Acquire(t.Context(), procSpec(d, tree, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	for _, dir := range []string{outside, "../x", "link/ws", filepath.Join(tree, "link", "ws")} {
		_, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Dir: dir})
		if !errors.Is(err, ErrDenied) {
			t.Errorf("dir %s: got %v, want ErrDenied", dir, err)
		}
	}
	if es, _ := os.ReadDir(outside); len(es) != 0 {
		t.Errorf("a denied dir was made outside the tree: %v", es)
	}
	// No tree: an absolute dir has nowhere to be, a relative one nothing
	// to be relative to.
	b2, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b2.ID(), ReleaseOptions{Discard: true})
	for _, dir := range []string{outside, "rel"} {
		if _, err := b2.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Dir: dir}); !errors.Is(err, ErrDenied) {
			t.Errorf("no tree, dir %s: got %v", dir, err)
		}
	}
}

func TestAWorkspaceNameThatIsAPathIsRefused(t *testing.T) {
	for _, n := range []string{"", "..", "../x", "a/b", ".hidden", "-x", strings.Repeat("a", 65)} {
		if err := checkWorkspaceSpec(WorkspaceSpec{Name: n}); err == nil {
			t.Errorf("name %q passed", n)
		}
	}
	if err := checkWorkspaceSpec(WorkspaceSpec{Name: "w", Leases: []Lease{{Name: "../db", Provider: "p", Mode: Fork}}}); err == nil {
		t.Error("a lease name that is a path passed")
	}
}

func TestAWorkspacePushOutsideItsDirIsDenied(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	rh := serveOver(t, h)
	tree, outside := t.TempDir(), t.TempDir()
	b, _, err := rh.Acquire(t.Context(), procSpec(d, tree, &WorkspaceSpec{Name: "w", Owner: "o", Dir: "ws"}))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, _ := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	wi, _ := w.Info(t.Context())
	os.Symlink(outside, filepath.Join(wi.Dir, "ln"))
	for _, dir := range []string{"..", outside, "ln", "ln/deeper", tree} {
		if err := w.PushTree(t.Context(), dir, tarOf(t, map[string]string{"x": "1"}, nil)); !errors.Is(err, ErrDenied) {
			t.Errorf("push to %s: got %v, want ErrDenied", dir, err)
		}
		if _, err := w.Changes(t.Context(), dir, io.Discard); !errors.Is(err, ErrDenied) {
			t.Errorf("changes of %s: got %v, want ErrDenied", dir, err)
		}
	}
	if es, _ := os.ReadDir(outside); len(es) != 0 {
		t.Errorf("a push landed outside the workspace: %v", es)
	}
	if err := w.PushTree(t.Context(), "inner", tarOf(t, map[string]string{"x": "1"}, nil)); err != nil {
		t.Errorf("a push inside the Dir: %v", err)
	}
}

func TestARenderedFileOutsideTheWorkspaceIsRefused(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	tree := t.TempDir()
	parent := filepath.Dir(tree)
	evil := "iso-evil-" + filepath.Base(tree)
	for _, path := range []string{"../" + evil, filepath.Join(parent, evil), "."} {
		p := fakeLeases{name: "p", log: log, grant: func(LeaseRequest) (*Grant, error) {
			return &Grant{Files: []RenderedFile{{Path: path, Content: []byte("x")}}}, nil
		}}
		h, _ := procHost(t, d, p)
		log.evs = nil
		_, _, err := h.Acquire(t.Context(), procSpec(d, tree, &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "l", Provider: "p", Mode: Shared}}}))
		if !errors.Is(err, ErrDenied) {
			t.Errorf("file %s: got %v", path, err)
		}
		if !slices.Equal(log.get(), []string{"acquire:l", "release:l"}) {
			t.Errorf("file %s: leases %v", path, log.get())
		}
		if _, err := os.Stat(filepath.Join(parent, evil)); err == nil {
			os.Remove(filepath.Join(parent, evil))
			t.Errorf("file %s was written outside the workspace", path)
		}
	}
	if d.starts.Load() != 0 {
		t.Errorf("a box started for a grant refused before it: %d", d.starts.Load())
	}
}

// A kind with no private scratch: the workspace's tmp has nowhere private
// to go, and a shared /tmp is where another box (or the host) would see it.
func TestAWorkspaceWithNoPrivateScratchIsRefusedNotPutInTmp(t *testing.T) {
	d := registerProc(t, true)
	h, _ := procHost(t, d)
	name := "w" + strings.ReplaceAll(filepath.Base(t.TempDir()), "-", "")
	if len(name) > maxWorkspaceName {
		name = name[:maxWorkspaceName]
	}
	defer func() {
		for _, base := range []string{os.TempDir(), "/tmp"} {
			for _, sub := range []string{"ws", "ws-tmp"} {
				p := filepath.Join(base, sub, name)
				if _, err := os.Stat(p); err == nil {
					os.RemoveAll(p)
					os.Remove(filepath.Dir(p)) // only when empty
					t.Errorf("a workspace was put in a shared tmp: %s", p)
				}
			}
		}
	}()
	_, _, err := h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: name, Owner: "o"}))
	// The box agent's refusal crosses its link as the sentinel (a box
	// link decodes no typed error: wireerr.go), its text naming the scratch.
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "scratch") {
		t.Fatalf("got %v, want ErrUnavailable naming the scratch", err)
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 0 {
		t.Errorf("the box outlived its refused workspace: %+v", bs)
	}
}

func TestAClientCannotHandAWorkspaceItsOwnGrants(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	rh := serveOver(t, h)
	b, _, err := rh.Acquire(t.Context(), procSpec(d, t.TempDir(), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	rb := b.(*remoteBox)
	for _, in := range []wsStartParams{
		{Spec: WorkspaceSpec{Name: "w"}, Grants: []wireGrant{{Grant: Grant{Name: "db", Env: []string{"X=1"}}}}},
		{Spec: WorkspaceSpec{Name: "w"}, Dir: "/", Roots: []string{"/"}},
		{Spec: WorkspaceSpec{Name: "w"}, Roots: []string{"/"}},
	} {
		if err := rb.RemoteScope.call(t.Context(), "ws.start", in, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%+v: got %v, want ErrDenied", in, err)
		}
	}
	if ws, _ := b.Workspaces(t.Context()); len(ws) != 0 {
		t.Errorf("a client-granted workspace started: %+v", ws)
	}
}

func TestAWorkspaceParentAndAnUnknownProviderAreRefused(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d) // the default: no providers
	_, _, err := h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w", Parent: "main"}))
	if !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), "Parent") {
		t.Errorf("Parent at Acquire: %v", err)
	}
	_, _, err = h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w", Leases: []Lease{{Name: "db", Provider: "postgres", Mode: Fork}}}))
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), `"postgres"`) {
		t.Errorf("an unknown provider: %v", err)
	}
	if d.starts.Load() != 0 {
		t.Errorf("a box started: %d", d.starts.Load())
	}
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	for field, spec := range map[string]WorkspaceSpec{
		"Parent": {Name: "w", Parent: "main"},
		"Uses":   {Name: "w", Uses: []Use{{}}},
		"Orphan": {Name: "w", Orphan: time.Minute},
	} {
		if _, err := b.Workspace(t.Context(), spec); !errors.Is(err, ErrNotImplemented) || !strings.Contains(err.Error(), field) {
			t.Errorf("%s on a running box: %v", field, err)
		}
	}
}

func TestANilOrDuplicateLeaseProviderIsRefused(t *testing.T) {
	log := &leaseLog{}
	for name, ps := range map[string][]LeaseProvider{
		"nil":       {nil},
		"twice":     {fakeLeases{name: "p", log: log}, fakeLeases{name: "p", log: log}},
		"anonymous": {fakeLeases{log: log}},
	} {
		if _, err := NewLocalHost(LocalHostConfig{Leases: ps}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAWorkspaceReattachesBySameNameAndOwnerAndRefusesAnother(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	h, _ := procHost(t, d, fakeLeases{name: "p", log: log})
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	spec := WorkspaceSpec{Name: "w", Owner: "a", Leases: []Lease{{Name: "l", Provider: "p", Mode: Exclusive}}}
	w1, err := b.Workspace(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	w2, err := b.Workspace(t.Context(), spec)
	if err != nil || w2 != w1 {
		t.Fatalf("reattach: %v %v", w2, err)
	}
	if _, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "b"}); !errors.Is(err, ErrBusy) {
		t.Errorf("another owner's name: %v", err)
	}
	if got := log.get(); !slices.Equal(got, []string{"acquire:l"}) {
		t.Errorf("a reattach acquired again: %v", got)
	}
}

func TestReleasingABoxReleasesItsWorkspacesLeasesNewestFirstEachInReverse(t *testing.T) {
	d := registerProc(t, false)
	log := &leaseLog{}
	h, evs := procHost(t, d, fakeLeases{name: "p", log: log})
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", &WorkspaceSpec{Name: "w1", Owner: "o",
		Leases: []Lease{{Name: "a", Provider: "p", Mode: Exclusive}, {Name: "b", Provider: "p", Mode: Exclusive}}}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w2", Owner: "o", Leases: []Lease{{Name: "c", Provider: "p", Mode: Shared}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	want := []string{"acquire:a", "acquire:b", "acquire:c", "release:c", "release:b", "release:a"}
	if got := log.get(); !slices.Equal(got, want) {
		t.Errorf("leases %v, want %v", got, want)
	}
	for _, k := range []string{"workspace.start", "workspace.end", "lease.acquire", "lease.release"} {
		if !evs.has(k, b.ID()) {
			t.Errorf("no %s event", k)
		}
	}
}

// ---- in bwrap: what the walls decide ----

func TestAGrantMountAtAcquireIsBoundIntoTheBwrapBox(t *testing.T) {
	log := &leaseLog{}
	fork := t.TempDir()
	os.WriteFile(filepath.Join(fork, "fork.txt"), []byte("forked\n"), 0o644)
	wt := fakeLeases{name: "worktree", log: log, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Mounts: []Mount{{Src: fork, RW: true}}}, nil
	}}
	h, _ := newTestHost(t, LocalHostConfig{Leases: []LeaseProvider{wt}})
	b := acquire(t, h, Spec{Workspace: &WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "tree", Provider: "worktree", Mode: Fork}}}})
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	out := runIn(t, w, "pwd -P; cat fork.txt; echo made > new.txt")
	if !strings.Contains(out, fork) || !strings.Contains(out, "forked") {
		t.Fatalf("in the box: %q", out)
	}
	if got, _ := os.ReadFile(filepath.Join(fork, "new.txt")); string(got) != "made\n" {
		t.Errorf("the fork was not bound read-write: %q", got)
	}
}

func TestABwrapBoxWorkspaceIsNotVisibleToAnotherBox(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	a := acquire(t, h, Spec{Workspace: &WorkspaceSpec{Name: "w", Owner: "o"}})
	defer h.Release(t.Context(), a.ID(), ReleaseOptions{Discard: true})
	other := acquire(t, h, Spec{})
	defer h.Release(t.Context(), other.ID(), ReleaseOptions{Discard: true})
	w, err := a.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o"})
	if err != nil {
		t.Fatal(err)
	}
	wi, _ := w.Info(t.Context())
	if !strings.HasPrefix(wi.Dir, "/tmp/ws/") {
		t.Fatalf("dir %s is not in the box's scratch", wi.Dir)
	}
	runIn(t, w, "echo secret > marker")
	if out := runIn(t, other, "cat "+wi.Dir+"/marker 2>&1 || echo absent"); !strings.Contains(out, "absent") {
		t.Errorf("another box sees the workspace: %q", out)
	}
	if _, err := os.Stat(filepath.Join(wi.Dir, "marker")); err == nil {
		t.Errorf("the host's %s holds the workspace", wi.Dir)
	}
}
