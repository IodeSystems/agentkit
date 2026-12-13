package isolation

// Secrets (design §9, secret.go): refs resolved at the host agent and never
// sent to the client, OpSecretUse decided per ref and recorded by ref only,
// file secrets on a tmpfs for exactly the exec's life, and every delivered
// value masked (mask.go) in what flows back. Most run on a test-proc box
// (the test binary as the box agent, no walls), so they run on macOS too;
// file secrets need a tmpfs, so they are Linux, and one runs in bwrap.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// testSecretDirEnv hands a test-proc box agent a tmpfs for SecretDir.
const testSecretDirEnv = "ISOLATION_TEST_SECRETDIR"

// mapResolver resolves from a map and remembers what it was asked.
type mapResolver struct {
	mu    sync.Mutex
	m     map[string]map[string]string
	asked []string
}

func (r *mapResolver) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, ref)
	e, ok := r.m[ref]
	if !ok {
		return nil, fmt.Errorf("no secret %s", ref)
	}
	return e, nil
}

func (r *mapResolver) askedFor(ref string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.asked, ref)
}

// tmpfsDir is a fresh directory on a tmpfs, or the test is skipped.
func tmpfsDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("a file secret needs a tmpfs: boxes are Linux")
	}
	d, err := os.MkdirTemp("/dev/shm", "iso-secrets-")
	if err != nil || !isTmpfs(d) {
		t.Skipf("no tmpfs at /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func pathScope(t *testing.T, secretDir string) *LocalScope {
	t.Helper()
	s := NewLocalScope(LocalConfig{Env: []string{"PATH=" + os.Getenv("PATH")}, Dir: "/", secretDir: secretDir})
	t.Cleanup(func() { s.Close() })
	return s
}

func recordJSON(s *LocalScope) string {
	s.rec.mu.Lock()
	defer s.rec.mu.Unlock()
	b, _ := json.Marshal(s.rec.ring)
	return string(b)
}

func TestAnExecSecretIsMaskedInItsStreamsItsJobReplayAndTheRecord(t *testing.T) {
	s := pathScope(t, "")
	v := genSecret(t)
	var out, errb syncBuf
	// v rides in argv too ($0), so the job.end event names it.
	script := `echo "out $TOKEN"; echo "err $TOKEN" >&2; printf %s "$TOKEN" | base64; echo done`
	p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script, v}, Secrets: []string{"TOKEN=" + v},
		Background: true, Name: "j", Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawStdEncoding.EncodeToString([]byte(v))
	for name, got := range map[string]string{"stdout": out.String(), "stderr": errb.String()} {
		if strings.Contains(got, v) || strings.Contains(got, b64) || !strings.Contains(got, maskWith) {
			t.Errorf("%s: %q", name, got)
		}
	}
	var replay syncBuf
	j, err := s.Job(t.Context(), p.ID(), 0, &replay)
	if err != nil {
		t.Fatal(err)
	}
	j.Wait()
	if got := replay.String(); strings.Contains(got, v) || strings.Contains(got, b64) || !strings.Contains(got, "out ***") {
		t.Errorf("the job's replay: %q", got)
	}
	rec := recordJSON(s)
	if !strings.Contains(rec, "job.end") || strings.Contains(rec, v) {
		t.Errorf("the record: %s", rec)
	}
}

func TestNoMaskUnmasksOnlyTheExecsOwnSecrets(t *testing.T) {
	s := pathScope(t, "")
	box, own := genSecret(t), genSecret(t)
	if err := s.apply(BoxAgentConfig{Secrets: []string{"BOX=" + box}}); err != nil {
		t.Fatal(err)
	}
	_, out, _ := run(t, s.exec, ExecSpec{Argv: []string{"sh", "-c", `echo "$BOX $OWN"`}, Secrets: []string{"OWN=" + own}, NoMask: true})
	if out != "*** "+own+"\n" {
		t.Errorf("NoMask: %q: the box's secret is not the exec's to unmask; its own is", out)
	}
	if got := s.rec.mask.String(own); got != maskWith {
		t.Errorf("a NoMask exec's secret is not masked in the record: %q", got)
	}
}

func TestASecretRefThatReachesTheBoxIsRefused(t *testing.T) {
	s := pathScope(t, "")
	marker := filepath.Join(t.TempDir(), "ran")
	_, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"touch", marker}, SecretRefs: []SecretRef{{Ref: "env:HOME", Env: "X"}}})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v: a box agent has no resolver", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the exec ran with an unresolved ref")
	}
}

func TestASecretFileIsGoneAfterTheExec(t *testing.T) {
	dir := tmpfsDir(t)
	s := pathScope(t, dir)
	v := genSecret(t)
	tok := filepath.Join(dir, "tok")
	var out syncBuf
	p, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `stat -c %a "$F"; cat "$F"; echo; echo ready; read x`},
		Env: []string{"F=" + tok}, SecretFiles: map[string]string{SecretDir + "/tok": v}, Background: true, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("ready")
	if got := out.String(); got != "400\n***\nready\n" {
		t.Errorf("the exec saw %q: a 0400 file, its content masked", got)
	}
	// While it runs: the file is the box's processes', never the link's.
	if _, err := s.ReadFile(t.Context(), tok, 0, 0); !errors.Is(err, ErrDenied) {
		t.Errorf("fs.read of a secret file: %v", err)
	}
	if _, err := s.ReadDir(t.Context(), dir); !errors.Is(err, ErrDenied) {
		t.Errorf("fs.readdir of the secret dir: %v", err)
	}
	if err := s.Remove(t.Context(), filepath.Dir(dir), true); !errors.Is(err, ErrDenied) {
		t.Errorf("a recursive remove over the secret dir: %v", err)
	}
	p.Stdin().Close()
	if _, err := p.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tok); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the secret file outlived its exec: %v", err)
	}
}

func TestAFileSecretIsRefusedOffATmpfsOrOutsideSecretDir(t *testing.T) {
	// On a disk: here, the package's own directory (a TempDir may be a tmpfs).
	disk, err := os.MkdirTemp(".", "secret-disk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(disk) })
	if disk, err = filepath.Abs(disk); err != nil || isTmpfs(disk) {
		t.Skipf("no disk directory here: %v", err)
	}
	s := pathScope(t, disk)
	v := genSecret(t)
	for _, p := range []string{SecretDir + "/tok", "/tmp/tok", SecretDir + "/../tok", SecretDir + "/a/b", SecretDir} {
		_, err := s.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, SecretFiles: map[string]string{p: v}})
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v", p, err)
		}
	}
	if es, _ := os.ReadDir(disk); len(es) != 0 {
		t.Errorf("a secret reached a disk: %v", es)
	}
}

func TestAnErrorNamesASecretsKeysNeverItsValue(t *testing.T) {
	v := genSecret(t)
	r := &mapResolver{m: map[string]map[string]string{"two": {"user": "u", "password": v}}}
	_, _, err := ResolveSecretRefs(t.Context(), r, []SecretRef{{Ref: "two", Env: "X"}})
	if err == nil || strings.Contains(err.Error(), v) || !strings.Contains(err.Error(), "password, user") {
		t.Errorf("no Key with two entries: %v", err)
	}
	_, _, err = ResolveSecretRefs(t.Context(), r, []SecretRef{{Ref: "two", Key: "token", Env: "X"}})
	if err == nil || strings.Contains(err.Error(), v) {
		t.Errorf("a missing Key: %v", err)
	}
	env, files, err := ResolveSecretRefs(t.Context(), r, []SecretRef{{Ref: "two", Key: "password", Env: "PW"}, {Ref: "two", Key: "user", File: SecretDir + "/u"}})
	if err != nil || !slices.Equal(env, []string{"PW=" + v}) || files[SecretDir+"/u"] != "u" {
		t.Errorf("%v %v %v", env, files, err)
	}
}

func TestABadRefIsRefusedBeforeAnythingIsResolved(t *testing.T) {
	r := &mapResolver{}
	for name, ref := range map[string]SecretRef{
		"broker":       {Ref: "x", Env: "X", Broker: "git-credential"},
		"no delivery":  {Ref: "x"},
		"both":         {Ref: "x", Env: "X", File: SecretDir + "/x"},
		"unknown At":   {Ref: "x", Env: "X", At: "elsewhere"},
		"no ref":       {Env: "X"},
		"bad env name": {Ref: "x", Env: "A=B"},
		"file outside": {Ref: "x", File: "/etc/x"},
	} {
		_, _, err := ResolveSecretRefs(t.Context(), r, []SecretRef{ref})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if name == "broker" && !errors.Is(err, ErrNotImplemented) {
			t.Errorf("broker: %v: reserved in v0.50.0", err)
		}
	}
	if len(r.asked) != 0 {
		t.Errorf("a bad ref reached the resolver: %v", r.asked)
	}
	if _, _, err := ResolveSecretRefs(t.Context(), nil, []SecretRef{{Ref: "x", Env: "X"}}); !errors.Is(err, ErrDenied) {
		t.Errorf("no resolver: %v", err)
	}
}

func TestSplitSecretRefsSendsOnlyMemberRefsOn(t *testing.T) {
	refs := []SecretRef{{Ref: "a", Env: "A"}, {Ref: "b", Env: "B", At: SecretAtMember}, {Ref: "c", Env: "C", At: SecretAtManager}}
	mgr, mem := SplitSecretRefs(refs)
	if len(mgr) != 2 || mgr[0].Ref != "a" || mgr[1].Ref != "c" || len(mem) != 1 || mem[0].Ref != "b" {
		t.Errorf("manager %v, member %v", mgr, mem)
	}
}

// secretHost is a test-proc LocalHost with res and az, and its events.
func secretHost(t *testing.T, d procDriver, res SecretResolver, az Authorizer) (*LocalHost, *hostEvents) {
	t.Helper()
	evs := newHostEvents()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Secrets: res, Authorizer: az})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

// seenAccess is an Authorizer that allows all but deny, and keeps every
// secret.use it was asked about.
type seenAccess struct {
	mu   sync.Mutex
	deny string
	seen []Access
}

func (s *seenAccess) authorize(ctx context.Context, a Access) (Decision, error) {
	if a.Op != OpSecretUse {
		return Decision{Verdict: Allow}, nil
	}
	s.mu.Lock()
	s.seen = append(s.seen, a)
	s.mu.Unlock()
	if a.Target == s.deny {
		return Decision{Verdict: Deny, Reason: "not this one"}, nil
	}
	return Decision{Verdict: Allow}, nil
}

func (s *seenAccess) asked() []Access {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

func TestSecretUseIsAuthorizedAndRecordedByRefOnly(t *testing.T) {
	d := registerProc(t, false)
	ok, no := genSecret(t), genSecret(t)
	res := &mapResolver{m: map[string]map[string]string{"vault:ok": {"v": ok}, "vault:no": {"v": no}}}
	az := &seenAccess{deny: "vault:no"}
	h, evs := secretHost(t, d, res, az.authorize)
	var served []Event
	var smu sync.Mutex
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{Events: func(ev Event) Event {
			smu.Lock()
			served = append(served, ev)
			smu.Unlock()
			return ev
		}})
		return b, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()

	inproc, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), inproc.ID(), ReleaseOptions{Discard: true})
	remote, _, err := rh.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), remote.ID(), ReleaseOptions{Discard: true})

	for name, b := range map[string]Box{"in process": inproc, "served": remote} {
		var out syncBuf
		p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `[ "$TOK" = "$WANT" ] && echo same; echo "$TOK"`},
			Secrets: []string{"WANT=" + ok}, SecretRefs: []SecretRef{{Ref: "vault:ok", Env: "TOK"}}, Stdout: &out})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p.Wait()
		if out.String() != "same\n***\n" {
			t.Errorf("%s: the exec printed %q", name, out.String())
		}
		marker := filepath.Join(t.TempDir(), "ran")
		_, err = b.Exec(t.Context(), ExecSpec{Argv: []string{"touch", marker},
			SecretRefs: []SecretRef{{Ref: "vault:ok", Env: "A"}, {Ref: "vault:no", Env: "B"}}})
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s: a denied ref: %v", name, err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Errorf("%s: an exec with a denied ref ran", name)
		}
	}
	if res.askedFor("vault:no") {
		t.Error("a denied ref was resolved")
	}
	asked := az.asked()
	if len(asked) != 6 { // per path: ok; ok, no
		t.Errorf("the Authorizer was asked %d times: %+v", len(asked), asked)
	}
	for _, a := range asked {
		if a.Op != OpSecretUse || a.Box == "" || (a.Target != "vault:ok" && a.Target != "vault:no") {
			t.Errorf("an OpSecretUse decision is about the box and the ref: %+v", a)
		}
	}
	if !slices.ContainsFunc(asked, func(a Access) bool { return a.Who.ID == "unix:test" && a.Link.ID == "unix:test" }) {
		t.Errorf("no served decision names the link's identity: %+v", asked)
	}
	// Recorded: the host's events and the served record, by ref only.
	evs.waitFor(t, "secret.use", inproc.ID())
	smu.Lock()
	evs.mu.Lock()
	all, _ := json.Marshal(append(slices.Clone(served), evs.evs...))
	evs.mu.Unlock()
	smu.Unlock()
	if strings.Contains(string(all), ok) || strings.Contains(string(all), no) {
		t.Errorf("a secret's value is in the record: %s", all)
	}
	var uses, denied int
	smu.Lock()
	for _, ev := range served {
		if ev.Kind == "secret.use" {
			uses++
			if ev.Denied != "" && ev.Access.Target == "vault:no" {
				denied++
			}
		}
	}
	smu.Unlock()
	if uses != 3 || denied != 1 {
		t.Errorf("the served record holds %d secret.use events, %d denied: want 3, 1", uses, denied)
	}
}

func TestARefWithNoResolverIsRefusedEverywhere(t *testing.T) {
	d := registerProc(t, false)
	h, _ := procHost(t, d)
	refs := []SecretRef{{Ref: "env:HOME", Env: "X"}}
	spec := procSpec(d, "", nil)
	spec.SecretRefs = refs
	if _, err := h.Resolve(t.Context(), spec); !errors.Is(err, ErrDenied) {
		t.Errorf("Resolve: %v", err)
	}
	if _, _, err := h.Acquire(t.Context(), spec); !errors.Is(err, ErrDenied) {
		t.Errorf("Acquire: %v", err)
	}
	if n := d.starts.Load(); n != 0 {
		t.Errorf("a box started for a ref nobody can resolve")
	}
	b, _, err := h.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, SecretRefs: refs}); !errors.Is(err, ErrDenied) {
		t.Errorf("Exec: %v", err)
	}
	root, err := h.Root(WithIdentity(t.Context(), Identity{ID: "me", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, SecretRefs: refs}); !errors.Is(err, ErrDenied) {
		t.Errorf("root Exec: %v", err)
	}
}

func TestTheRootBoxResolvesEnvRefsAndRefusesFileOnes(t *testing.T) {
	d := registerProc(t, false)
	v := genSecret(t)
	h, _ := secretHost(t, d, &mapResolver{m: map[string]map[string]string{"r": {"k": v}}}, nil)
	root, err := h.Root(WithIdentity(t.Context(), Identity{ID: "me", Owner: true}))
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithIdentity(t.Context(), Identity{ID: "me", Owner: true})
	var out syncBuf
	p, err := root.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", `echo "$R"`}, Env: []string{"PATH=" + os.Getenv("PATH")},
		SecretRefs: []SecretRef{{Ref: "r", Env: "R"}}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if out.String() != "***\n" {
		t.Errorf("%q", out.String())
	}
	if _, err := root.Exec(ctx, ExecSpec{Argv: []string{"true"}, SecretRefs: []SecretRef{{Ref: "r", File: SecretDir + "/r"}}}); err == nil {
		t.Error("the root box took a file secret: it has no tmpfs of its own")
	}
}

// tap records every byte a client's link carries, both ways.
type tap struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *tap) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	c.buf.Write(b[:n])
	c.mu.Unlock()
	return n, err
}

func (c *tap) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *tap) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

func TestASecretRefNeverReachesTheClient(t *testing.T) {
	d := registerProc(t, false)
	files := runtime.GOOS == "linux"
	var sdir string
	if files {
		sdir = tmpfsDir(t)
		t.Setenv(testSecretDirEnv, sdir)
	}
	boxV, execV, fileV := genSecret(t), genSecret(t), genSecret(t)
	res := &mapResolver{m: map[string]map[string]string{"box": {"k": boxV}, "exec": {"k": execV}, "file": {"k": fileV}}}
	h, _ := secretHost(t, d, res, nil)
	var taps []*tap
	var tmu sync.Mutex
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		ServeHost(a, Identity{ID: "unix:test", Owner: true}, h, ServeHostConfig{})
		c := &tap{Conn: b}
		tmu.Lock()
		taps = append(taps, c)
		tmu.Unlock()
		return c, nil
	}
	rh, err := NewRemoteHost(t.Context(), dial, RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	tree := t.TempDir()
	spec := procSpec(d, tree, nil)
	spec.SecretRefs = []SecretRef{{Ref: "box", Env: "BOXTOK"}}
	if files {
		spec.SecretRefs = append(spec.SecretRefs, SecretRef{Ref: "file", File: SecretDir + "/tok"})
	}
	b, _, err := rh.Acquire(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	if err := b.PushTree(t.Context(), tree, tarOf(t, map[string]string{"a.txt": "one\n"}, nil)); err != nil {
		t.Fatal(err)
	}
	script := `echo "$BOXTOK $EXECTOK"; printf %s "$EXECTOK" | base64; [ -n "$F" ] && cat "$F"; echo; echo two > a.txt`
	env := []string{}
	if files {
		env = append(env, "F="+filepath.Join(sdir, "tok"))
	}
	var out, errb syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Dir: tree, Env: env, Background: true,
		SecretRefs: []SecretRef{{Ref: "exec", Env: "EXECTOK"}}, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if !strings.HasPrefix(out.String(), "*** ***\n") {
		t.Errorf("the exec's stdout: %q %q", out.String(), errb.String())
	}
	var replay syncBuf
	j, err := b.Job(t.Context(), p.ID(), 0, &replay)
	if err != nil {
		t.Fatal(err)
	}
	j.Wait()
	if replay.String() != out.String() {
		t.Errorf("the replay %q is not the stream %q", replay.String(), out.String())
	}
	if files {
		if _, err := b.ReadFile(t.Context(), filepath.Join(sdir, "tok"), 0, 0); !errors.Is(err, ErrDenied) {
			t.Errorf("fs.read of the box's secret file: %v", err)
		}
		if _, err := b.Get(t.Context(), filepath.Join(sdir, "tok"), io.Discard); !errors.Is(err, ErrDenied) {
			t.Errorf("fs.get of the box's secret file: %v", err)
		}
	}
	var changes bytes.Buffer
	if _, err := b.Changes(t.Context(), tree, &changes); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(changes.Bytes(), []byte("two")) {
		t.Errorf("tree.changes did not carry the tree's change")
	}
	eventsUntil(b, "job.end")
	tmu.Lock()
	defer tmu.Unlock()
	for _, c := range taps {
		wire := c.bytes()
		for _, v := range []string{boxV, execV, fileV} {
			for _, form := range []string{v, base64.RawStdEncoding.EncodeToString([]byte(v)), base64.RawStdEncoding.EncodeToString([]byte(v[:len(v)/3*3]))} {
				if bytes.Contains(wire, []byte(form)) {
					t.Errorf("the client's wire holds a secret (%q)", form)
				}
			}
		}
	}
}

// eventsUntil is sc's record from the start up to its first event of
// kind (the test's timeout bounds the wait). fn runs on the stream's own
// goroutine over a link, so the events are handed over under a lock, and
// only once kind was seen.
func eventsUntil(sc Scope, kind string) []Event {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var evs []Event
	found := make(chan struct{})
	go func() {
		_ = sc.Events(ctx, 0, func(ev Event) {
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			evs = append(evs, ev)
			if ev.Kind == kind {
				cancel()
				close(found)
			}
		})
	}()
	<-found
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(evs)
}

func TestAWorkspaceGrantSecretPrintedByAnExecComesBackMasked(t *testing.T) {
	d := registerProc(t, false)
	pw, url := genSecret(t), "postgres://u:"+genSecret(t)+"@h/db"
	db := fakeLeases{name: "db", log: &leaseLog{}, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Secrets: []string{"PGPASSWORD=" + pw, "DATABASE_URL=" + url}}, nil
	}}
	h, _ := procHost(t, d, db)
	rh := serveOver(t, h)
	b, _, err := rh.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "db", Provider: "db", Mode: Fork}}})
	if err != nil {
		t.Fatal(err)
	}
	var out, errb syncBuf
	// $0 is the URL, so the record's job.end names it too.
	p, err := w.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `echo "$PGPASSWORD"; echo "$DATABASE_URL" >&2; printf %s "$PGPASSWORD" | base64`, url},
		Background: true, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	// The base64 is masked less its padding, which says nothing.
	if out.String() != "***\n***==\n" || errb.String() != "***\n" {
		t.Errorf("a grant's secret came back: stdout %q, stderr %q", out.String(), errb.String())
	}
	var replay syncBuf
	j, err := w.Job(t.Context(), p.ID(), 0, &replay)
	if err != nil {
		t.Fatal(err)
	}
	j.Wait()
	if r := replay.String(); strings.Contains(r, pw) || strings.Contains(r, url) {
		t.Errorf("the workspace job's replay: %q", r)
	}
	all, _ := json.Marshal(eventsUntil(b, "job.end"))
	if !strings.Contains(string(all), "job.end") || strings.Contains(string(all), pw) || strings.Contains(string(all), url) {
		t.Errorf("the box's record: %s", all)
	}
}

// The design's own case, in a real box: the file is on the box's tmpfs,
// 0400, for the exec's life only, and the box's own lives as long as it.
func TestASecretFileIsOnTheBoxsTmpfsForTheExecsLifeInABwrapBox(t *testing.T) {
	v, bv := genSecret(t), genSecret(t)
	res := &mapResolver{m: map[string]map[string]string{"x": {"k": v}, "b": {"k": bv}}}
	h, _ := newTestHost(t, LocalHostConfig{Secrets: res})
	b := acquire(t, h, Spec{SecretRefs: []SecretRef{{Ref: "b", File: SecretDir + "/box"}}})
	defer h.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	var out syncBuf
	p, err := b.Exec(WithIdentity(t.Context(), me), ExecSpec{Argv: []string{"sh", "-c",
		`cd /run/isolation/secrets && stat -f -c %T . && stat -c '%a %n' * && cat tok box`},
		SecretRefs: []SecretRef{{Ref: "x", File: SecretDir + "/tok"}}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if got := out.String(); got != "tmpfs\n400 box\n400 tok\n******" {
		t.Errorf("in the box: %q", got)
	}
	if got := runIn(t, b, `ls /run/isolation/secrets`); got != "box\n" {
		t.Errorf("after the exec the secret dir holds %q", got)
	}
	if _, err := b.ReadFile(t.Context(), SecretDir+"/box", 0, 0); !errors.Is(err, ErrDenied) {
		t.Errorf("fs.read of the box's secret: %v", err)
	}
}

// M3: a one-shot's secrets reach bwrap through a NUL-separated --args
// file: a NUL in a value ended the field, and what followed became bwrap
// arguments of the caller's (a --ro-bind of a host file over a box path,
// confirmed). Refused in every path that builds an argv or envp from an
// entry: secrets, env, a docker box's env.
func TestANULInASecretOrEnvEntryIsRefusedBeforeAnyArgvIsBuilt(t *testing.T) {
	h := hostFacts{bwrap: "/usr/bin/bwrap", home: "/home/u"}
	inject := "x\x00--ro-bind\x00/etc/passwd\x00/etc/hostname"
	for name, c := range map[string]struct {
		spec Spec
		ex   ExecSpec
	}{
		"secret value": {Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"true"}, Secrets: []string{"K=" + inject}}},
		"secret key":   {Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"true"}, Secrets: []string{"K\x00--x=v"}}},
		"spec env":     {Spec{Kind: KindBwrap, Network: NetNone, Env: []string{"E=" + inject}}, ExecSpec{Argv: []string{"true"}}},
		"exec env":     {Spec{Kind: KindBwrap, Network: NetNone}, ExecSpec{Argv: []string{"true"}, Env: []string{"E=" + inject}}},
	} {
		if a, err := bwrapArgv(h, c.spec, c.ex, "/s"); err == nil {
			t.Errorf("%s: bwrap argv built: %q", name, a)
		} else if strings.Contains(err.Error(), "passwd") {
			t.Errorf("%s: the error quotes the entry: %v", name, err)
		}
	}
	if _, err := dockerCreateArgs(Spec{Kind: KindDocker, Image: "img", Env: []string{"E=" + inject}}, "n", "h", "/a", nil); err == nil {
		t.Error("docker: an env entry with a NUL reached the docker argv")
	}
	e := engine()
	for name, spec := range map[string]ExecSpec{
		"exec secret": {Argv: []string{"true"}, Secrets: []string{"K=" + inject}},
		"exec env":    {Argv: []string{"true"}, Env: []string{"E=" + inject}},
	} {
		if _, err := e.Exec(t.Context(), spec); err == nil {
			t.Errorf("box exec %s: accepted", name)
		}
	}
	s := pathScope(t, "")
	if err := s.apply(BoxAgentConfig{Secrets: []string{"K=" + inject}}); err == nil {
		t.Error("box secret with a NUL: accepted")
	}
}

// checkEnv quoted the whole bad entry: a value pasted without its KEY=
// (the commonest mistake) is the secret itself, in an error a log keeps.
func TestABadEnvEntrysErrorNeverQuotesIt(t *testing.T) {
	v := genSecret(t)
	for _, kv := range []string{v, "=" + v, "K=" + v + "\x00"} {
		err := checkEnv("exec secret", []string{"A=1", kv})
		if err == nil {
			t.Fatalf("%q accepted", kv)
		}
		if strings.Contains(err.Error(), v[:8]) {
			t.Errorf("the error quotes the entry: %v", err)
		}
	}
}

// Low: a one-shot's secrets file stayed in its scratch until Release when
// the box's first shell never got to remove it (Start failed, or the
// process died first): a caller that held the OneShot kept the values on
// disk for as long as it liked.
func TestAOneShotsSecretsFileGoesAtAFailedStartAndAtAnEarlyExit(t *testing.T) {
	needBwrap(t, NetNone)
	for name, path := range map[string]string{"start fails": "/nonexistent/bwrap", "exits first": "/bin/false"} {
		root := t.TempDir()
		one, err := Command(t.Context(), Spec{Kind: KindBwrap, Network: NetNone, scratchRoot: root}, ExecSpec{Argv: []string{"true"}, Secrets: []string{"K=" + genSecret(t)}})
		if err != nil {
			t.Fatal(err)
		}
		if left, _ := filepath.Glob(filepath.Join(root, "box-*", secretArgsFile)); len(left) != 1 {
			t.Fatalf("%s: the file is not where the test looks: %v", name, left)
		}
		one.Cmd.Path = path // the box's first shell never runs
		_, _ = one.Run()
		if left, _ := filepath.Glob(filepath.Join(root, "box-*", secretArgsFile)); len(left) != 0 {
			t.Errorf("%s: the secrets file outlived the run: %v", name, left)
		}
		one.Release()
	}
}
