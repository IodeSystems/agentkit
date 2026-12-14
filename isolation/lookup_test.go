package isolation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// lookupScope is a LocalScope rooted at a resolved temp dir with a HOME.
func lookupScope(t *testing.T, allow func(string, bool) error) (*LocalScope, string) {
	t.Helper()
	dir := resolvedTemp(t)
	s := NewLocalScope(LocalConfig{Env: []string{"HOME=" + dir}, Dir: dir, Allow: allow})
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func TestLookupNormalizesEachFormAMessageSpellsAPathIn(t *testing.T) {
	s, dir := lookupScope(t, nil)
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub", "a.go"), []byte("package a\n"), 0o644)
	f := filepath.Join(dir, "sub", "a.go")
	cases := []struct {
		ref  string
		kind FoundKind
		line int
	}{
		{f, FoundFile, 0},
		{f + ":12", FoundFile, 12},
		{f + ":12:3", FoundFile, 12},
		{"./sub/a.go", FoundFile, 0},
		{"sub/a.go:7", FoundFile, 7},
		{"~/sub/a.go", FoundFile, 0},
		{"file://" + f, FoundFile, 0},
		{filepath.Join(dir, "sub"), FoundDir, 0},
		{filepath.Join(dir, "nope.go"), "", 0},
	}
	refs := make([]string, len(cases))
	for i, c := range cases {
		refs[i] = c.ref
	}
	got, err := s.Lookup(t.Context(), refs, LookupOptions{})
	if err != nil || len(got) != len(cases) {
		t.Fatalf("%v %+v", err, got)
	}
	for i, c := range cases {
		g := got[i]
		if g.Ref != c.ref || g.Kind != c.kind || g.Line != c.line {
			t.Errorf("%q: got %+v, want kind %q line %d", c.ref, g, c.kind, c.line)
		}
		if c.kind == FoundFile && (g.Path != f || g.Size != 10 || g.ModTime.IsZero()) {
			t.Errorf("%q: path/size/mtime %+v", c.ref, g)
		}
	}
	if got[len(got)-1].Reason != "not found" {
		t.Errorf("a missing path: %+v", got[len(got)-1])
	}
	// opts.Dir resolves relative refs instead of the scope's Dir.
	got, _ = s.Lookup(t.Context(), []string{"a.go"}, LookupOptions{Dir: filepath.Join(dir, "sub")})
	if got[0].Kind != FoundFile {
		t.Errorf("relative to opts.Dir: %+v", got[0])
	}
}

// A path the policy denies answers the same whether or not it exists, and
// the policy is asked before anything about it is stat'ed: a lookup must
// not tell a session what exists outside what it may see.
func TestADeniedPathDoesNotLeakWhetherItExists(t *testing.T) {
	outside := resolvedTemp(t)
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	var mu sync.Mutex
	var asked []string
	var s *LocalScope
	var dir string
	s, dir = lookupScope(t, func(p string, write bool) error {
		mu.Lock()
		asked = append(asked, p)
		mu.Unlock()
		if !strings.HasPrefix(p, dir) {
			return ErrDenied
		}
		return nil
	})
	got, err := s.Lookup(t.Context(), []string{filepath.Join(outside, "secret"), filepath.Join(outside, "nothing-here")}, LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != (Found{Ref: got[0].Ref, Reason: "denied"}) || got[1] != (Found{Ref: got[1].Ref, Reason: "denied"}) {
		t.Errorf("a denied path told more than denied:\n%+v\n%+v", got[0], got[1])
	}
	if len(asked) == 0 || asked[0] != filepath.Join(outside, "secret") {
		t.Errorf("the policy was not asked about the path as named first: %q", asked)
	}
	// A symlink inside the tree to outside is denied too (the resolved path
	// is asked about).
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "l"))
	got, _ = s.Lookup(t.Context(), []string{filepath.Join(dir, "l")}, LookupOptions{})
	if got[0].Reason != "denied" || got[0].Path != "" {
		t.Errorf("a link out of the tree: %+v", got[0])
	}
}

// countingScope counts Lookup calls on the serving side.
type countingScope struct {
	*LocalScope
	mu    sync.Mutex
	calls int
}

func (c *countingScope) Lookup(ctx context.Context, refs []string, opts LookupOptions) ([]Found, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.LocalScope.Lookup(ctx, refs, opts)
}

func TestALookupOverTheLinkIsOneCallForTheWholeBatch(t *testing.T) {
	l, dir := lookupScope(t, nil)
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o644)
	cs := &countingScope{LocalScope: l}
	var gates int
	cfg := ServeConfig{Scope: cs, Owner: "session-a", Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == "scope.lookup" {
			gates++
		}
		return Decision{Verdict: Allow}, nil
	}}
	r := scopes()["remote"](t, Identity{ID: "session-a"}, cfg)
	refs := make([]string, 50)
	for i := range refs {
		refs[i] = filepath.Join(dir, "x")
	}
	got, err := r.Lookup(t.Context(), refs, LookupOptions{})
	if err != nil || len(got) != 50 || got[49].Kind != FoundFile {
		t.Fatalf("%v %+v", err, got)
	}
	if cs.calls != 1 || gates != 1 {
		t.Errorf("50 refs took %d scope calls and %d gates, want 1 and 1", cs.calls, gates)
	}
}

func TestALookupOfTheRootBoxFromANonOwnerIsAskedAsRootExec(t *testing.T) {
	l, dir := lookupScope(t, nil)
	var ops []string
	cfg := ServeConfig{Scope: l, Root: true, Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		ops = append(ops, a.Op)
		return Decision{Verdict: Deny, Reason: "no"}, nil
	}}
	_, err := scopes()["remote"](t, Identity{ID: "agent"}, cfg).Lookup(t.Context(), []string{dir}, LookupOptions{})
	if !errors.Is(err, ErrDenied) || len(ops) != 1 || ops[0] != OpRootExec {
		t.Errorf("err %v, asked %q", err, ops)
	}
}

func TestMoreThanTheBatchLimitIsRefused(t *testing.T) {
	l, _ := lookupScope(t, nil)
	refs := make([]string, MaxLookupRefs+1)
	if _, err := l.Lookup(t.Context(), refs, LookupOptions{}); err == nil {
		t.Error("a batch over the limit was taken")
	}
	r := scopes()["remote"](t, Identity{ID: "me", Owner: true}, ServeConfig{Scope: l})
	if _, err := r.Lookup(t.Context(), refs, LookupOptions{}); err == nil {
		t.Error("a batch over the limit was taken over the link")
	}
}

// listen is a tcp listener on loopback, and a port nothing listens on.
func listen(t *testing.T) (port, closed int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	closed = dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	return ln.Addr().(*net.TCPAddr).Port, closed
}

func TestALocalURLIsFoundByTheListenerTable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the listener table is Linux's; the connect fallback is tested on its own")
	}
	l, _ := lookupScope(t, nil)
	port, closed := listen(t)
	refs := []string{
		"http://localhost:" + strconv.Itoa(port) + "/x",
		"127.0.0.1:" + strconv.Itoa(port),
		"http://127.0.0.1:" + strconv.Itoa(closed),
		"http://example.com:" + strconv.Itoa(port),
	}
	got, err := l.Lookup(t.Context(), refs, LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Kind != FoundHTTP || got[0].Probed || got[0].Addr != "127.0.0.1:"+strconv.Itoa(port) {
		t.Errorf("url: %+v", got[0])
	}
	if got[1].Kind != FoundTCP {
		t.Errorf("host:port: %+v", got[1])
	}
	if got[2].Kind != "" || got[2].Reason != "not listening" {
		t.Errorf("a closed port: %+v", got[2])
	}
	if got[3].Kind != "" || got[3].Reason != "not a local address" {
		t.Errorf("a remote host: %+v", got[3])
	}
}

// Where the listener table cannot be read (macOS), a connect answers: a
// live port is found, Probed; a closed one is "not listening".
func TestWithNoListenerTableAConnectAnswersInstead(t *testing.T) {
	old := listenersOf
	listenersOf = func(context.Context, func(int) (string, string)) ([]Listener, error) {
		return nil, fmt.Errorf("no table: %w", ErrNotImplemented)
	}
	t.Cleanup(func() { listenersOf = old })
	l, _ := lookupScope(t, nil)
	port, closed := listen(t)
	for name, s := range map[string]Scope{"local": l, "remote": scopes()["remote"](t, Identity{ID: "me", Owner: true}, ServeConfig{Scope: l})} {
		got, err := s.Lookup(t.Context(), []string{"localhost:" + strconv.Itoa(port), "http://127.0.0.1:" + strconv.Itoa(closed) + "/"}, LookupOptions{})
		if err != nil {
			t.Fatal(name, err)
		}
		if got[0].Kind != FoundTCP || !got[0].Probed || got[0].Addr == "" {
			t.Errorf("%s: a live port: %+v", name, got[0])
		}
		if got[1].Kind != "" || got[1].Reason != "not listening" || !got[1].Probed {
			t.Errorf("%s: a closed port: %+v", name, got[1])
		}
	}
}

func TestAnHTTPProbeSendsAHeadAndNeedsAnHTTPAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/app" {
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(srv.Close)
	notHTTP, _ := listen(t) // accepts and closes: no status line
	l, _ := lookupScope(t, nil)
	var dials []string
	cfg := ServeConfig{Scope: l, Owner: "session-a", Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == "net.dial" {
			dials = append(dials, a.Target)
		}
		return Decision{Verdict: Allow}, nil
	}}
	r := scopes()["remote"](t, Identity{ID: "session-a"}, cfg)
	got, err := r.Lookup(t.Context(), []string{srv.URL + "/app", "http://127.0.0.1:" + strconv.Itoa(notHTTP) + "/"}, LookupOptions{HTTPProbe: true})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Kind != FoundHTTP || !got[0].Probed {
		t.Errorf("an http server: %+v", got[0])
	}
	if got[1].Kind != "" || got[1].Reason != "no http response" {
		t.Errorf("a socket that is not http: %+v", got[1])
	}
	if len(dials) != 2 {
		t.Errorf("each probed address is gated as net.dial: %q", dials)
	}
}

func TestADeniedDialAnswersDeniedAndNeverReachesTheScope(t *testing.T) {
	l, _ := lookupScope(t, nil)
	cs := &countingScope{LocalScope: l}
	port, _ := listen(t)
	cfg := ServeConfig{Scope: cs, Owner: "session-a", Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == "net.dial" {
			return Decision{Verdict: Deny, Reason: "no"}, nil
		}
		return Decision{Verdict: Allow}, nil
	}}
	r := scopes()["remote"](t, Identity{ID: "session-a"}, cfg)
	got, err := r.Lookup(t.Context(), []string{"localhost:" + strconv.Itoa(port)}, LookupOptions{HTTPProbe: true})
	if err != nil || got[0].Reason != "denied" || got[0].Kind != "" {
		t.Errorf("%v %+v", err, got)
	}
	if cs.calls != 0 {
		t.Errorf("the scope was asked %d times about a denied address", cs.calls)
	}
}

// listen6 is a tcp listener on [::1] only; it skips where ::1 cannot be
// bound.
func listen6(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no ::1 here: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// noTable stands in for a host with no listener table (macOS).
func noTable(t *testing.T) {
	old := listenersOf
	listenersOf = func(context.Context, func(int) (string, string)) ([]Listener, error) {
		return nil, fmt.Errorf("no table: %w", ErrNotImplemented)
	}
	t.Cleanup(func() { listenersOf = old })
}

// Node 17+ resolves localhost to ::1 first, so Vite on a Mac often
// listens on ::1 only: localhost must find it, by the listener table and by
// the connect fallback, and report the address that answered.
func TestLocalhostFindsADevServerListeningOnIPv6LoopbackOnly(t *testing.T) {
	port := listen6(t)
	want := "[::1]:" + strconv.Itoa(port)
	check := func(t *testing.T, probed bool) {
		l, _ := lookupScope(t, nil)
		for _, ref := range []string{"http://localhost:" + strconv.Itoa(port) + "/", "localhost:" + strconv.Itoa(port), "http://[::1]:" + strconv.Itoa(port), "[::1]:" + strconv.Itoa(port)} {
			got, err := l.Lookup(t.Context(), []string{ref}, LookupOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Kind == "" || got[0].Addr != want || got[0].Probed != probed {
				t.Errorf("%s: %+v (want addr %s, probed %v)", ref, got[0], want, probed)
			}
		}
		got, _ := l.Lookup(t.Context(), []string{"127.0.0.1:" + strconv.Itoa(port)}, LookupOptions{})
		if got[0].Kind != "" {
			t.Errorf("a v4 literal found a v6-only listener: %+v", got[0])
		}
	}
	t.Run("table", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("the listener table is Linux's")
		}
		check(t, false)
	})
	t.Run("connect", func(t *testing.T) {
		noTable(t)
		check(t, true)
	})
}

func TestAnIPv6RefIsNotAnsweredByAnIPv4OnlyListener(t *testing.T) {
	listen6(t) // skip where ::1 cannot be bound
	port, _ := listen(t)
	check := func(t *testing.T) {
		l, _ := lookupScope(t, nil)
		got, err := l.Lookup(t.Context(), []string{"[::1]:" + strconv.Itoa(port), "http://[::1]:" + strconv.Itoa(port) + "/"}, LookupOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range got {
			if g.Kind != "" || g.Reason != "not listening" {
				t.Errorf("a v4-only listener answered a [::1] ref: %+v", g)
			}
		}
	}
	t.Run("table", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("the listener table is Linux's")
		}
		check(t)
	})
	t.Run("connect", func(t *testing.T) {
		noTable(t)
		check(t)
	})
}

func TestEveryAddressLocalhostMeansIsGatedAsADial(t *testing.T) {
	port := listen6(t)
	l, _ := lookupScope(t, nil)
	var dials []string
	cfg := ServeConfig{Scope: l, Owner: "session-a", Authorizer: func(ctx context.Context, a Access) (Decision, error) {
		if a.Op == "net.dial" {
			dials = append(dials, a.Target)
			if strings.Contains(a.Target, "::1") {
				return Decision{Verdict: Deny, Reason: "no v6"}, nil
			}
		}
		return Decision{Verdict: Allow}, nil
	}}
	r := scopes()["remote"](t, Identity{ID: "session-a"}, cfg)
	got, err := r.Lookup(t.Context(), []string{"localhost:" + strconv.Itoa(port)}, LookupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(dials) != 2 || got[0].Reason != "denied" {
		t.Errorf("gated %q, got %+v: both addresses are asked, and one denied denies the ref", dials, got[0])
	}
}

// An HTTPProbe's HEAD must go where the server is: Vite on a Mac listens
// on ::1 only, so a HEAD sent to 127.0.0.1 for "localhost" would read a
// live dev server as "no http response". By the listener table (the HEAD
// dials the listed address) and by the connect fallback (each candidate).
func TestAnHTTPProbeReachesADevServerOnIPv6LoopbackOnly(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no ::1 here: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/app" {
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	port := ln.Addr().(*net.TCPAddr).Port
	want := "[::1]:" + strconv.Itoa(port)
	check := func(t *testing.T) {
		l, _ := lookupScope(t, nil)
		got, err := l.Lookup(t.Context(), []string{"http://localhost:" + strconv.Itoa(port) + "/app"}, LookupOptions{HTTPProbe: true})
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Kind != FoundHTTP || !got[0].Probed || got[0].Addr != want {
			t.Errorf("a ::1-only http server: %+v (want http, probed, %s)", got[0], want)
		}
	}
	t.Run("table", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("the listener table is Linux's")
		}
		check(t)
	})
	t.Run("connect", func(t *testing.T) {
		noTable(t)
		check(t)
	})
}

// countFS counts every fs call a path lookup makes, and the policy's asks.
func countFS(t *testing.T) *int {
	t.Helper()
	var mu sync.Mutex
	n := new(int)
	st, ls, rl := lookupStat, lookupLstat, lookupReadlink
	lookupStat = func(p string) (os.FileInfo, error) { mu.Lock(); *n++; mu.Unlock(); return st(p) }
	lookupLstat = func(p string) (os.FileInfo, error) { mu.Lock(); *n++; mu.Unlock(); return ls(p) }
	lookupReadlink = func(p string) (string, error) { mu.Lock(); *n++; mu.Unlock(); return rl(p) }
	t.Cleanup(func() { lookupStat, lookupLstat, lookupReadlink = st, ls, rl })
	return n
}

// dun: a desk links only paths in the session's tree. A path outside
// Within is denied from its spelling alone: no stat, no policy ask, so
// nothing about it (not even whether it exists) is learned.
func TestAPathOutsideWithinIsDeniedWithoutTouchingTheFilesystem(t *testing.T) {
	asked := 0
	s, dir := lookupScope(t, func(string, bool) error { asked++; return nil })
	n := countFS(t)
	for _, ref := range []string{"/etc/hostname", "/etc/hostname:3", "file:///etc/hostname", "~/../../etc/hostname", "../../../etc/hostname"} {
		got, err := s.Lookup(t.Context(), []string{ref}, LookupOptions{Within: []string{dir}})
		if err != nil {
			t.Fatal(err)
		}
		if got[0] != (Found{Ref: ref, Reason: "denied"}) {
			t.Errorf("%s: %+v, want only denied", ref, got[0])
		}
	}
	if *n != 0 || asked != 0 {
		t.Errorf("a path outside Within cost %d fs calls and %d policy asks, want none", *n, asked)
	}
}

// A symlink inside the tree that points out is denied, whether its target
// exists or not: the target is checked before it is looked at.
func TestASymlinkOutOfWithinIsDeniedWhetherOrNotItsTargetExists(t *testing.T) {
	s, dir := lookupScope(t, nil)
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(filepath.Join(tree, "src"), 0o755)
	os.WriteFile(filepath.Join(tree, "src", "main.go"), []byte("package main\n"), 0o644)
	outside := resolvedTemp(t)
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(tree, "there"))
	os.Symlink(filepath.Join(outside, "missing"), filepath.Join(tree, "gone"))
	os.Symlink(outside, filepath.Join(tree, "dir"))
	os.Symlink("src", filepath.Join(tree, "inner")) // stays inside
	opts := LookupOptions{Within: []string{tree}, Dir: tree}
	got, err := s.Lookup(t.Context(), []string{"there", "gone", "dir/secret", "inner/main.go:4", "src/main.go", "src/nope.go"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if got[i].Kind != "" || got[i].Reason != "denied" || got[i].Path != "" {
			t.Errorf("%s: %+v, want denied", got[i].Ref, got[i])
		}
	}
	if got[3].Kind != FoundFile || got[3].Line != 4 || got[3].Path != filepath.Join(tree, "src", "main.go") {
		t.Errorf("a link that stays inside: %+v", got[3])
	}
	if got[4].Kind != FoundFile {
		t.Errorf("a path inside: %+v", got[4])
	}
	if got[5].Kind != "" || got[5].Reason != "not found" {
		t.Errorf("a missing path inside may say so: %+v", got[5])
	}
}

// Empty Within is the box's whole view, as before it existed.
func TestAnEmptyWithinKeepsTheWholeView(t *testing.T) {
	s, _ := lookupScope(t, nil)
	outside := resolvedTemp(t)
	os.WriteFile(filepath.Join(outside, "f"), []byte("x"), 0o644)
	got, err := s.Lookup(t.Context(), []string{filepath.Join(outside, "f")}, LookupOptions{})
	if err != nil || got[0].Kind != FoundFile {
		t.Errorf("%+v %v", got, err)
	}
}

// Within travels with the batch: a remote caller's roots bind the box.
func TestWithinBindsALookupOverTheLink(t *testing.T) {
	l, dir := lookupScope(t, nil)
	os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644)
	r := scopes()["remote"](t, Identity{ID: "session-a"}, ServeConfig{Scope: l, Owner: "session-a"})
	got, err := r.Lookup(t.Context(), []string{"/etc/hostname", filepath.Join(dir, "f")}, LookupOptions{Within: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Reason != "denied" || got[1].Kind != FoundFile {
		t.Errorf("over the link: %+v", got)
	}
}
