//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// The test binary is three programs: the tests, a box agent (the boxes
// the bwrap test makes start `<test binary> box`), and a slot holder (a
// SECOND process on the machine, which is what a slot budget is about:
// two goroutines sharing one fd table would prove nothing about flock).
func TestMain(m *testing.M) {
	isolation.MaybeServeBoxAgent()
	if spec := os.Getenv("BOXRUN_TEST_HOLD"); spec != "" {
		os.Exit(holdMain(spec))
	}
	os.Exit(m.Run())
}

// holdMain takes a slot of the budget "<dir>:<n>", prints "held <i>",
// and keeps it until its stdin closes (or it is killed).
func holdMain(spec string) int {
	dir, n, _ := strings.Cut(spec, ":")
	slots := isolation.Slots{Dir: dir, N: atoi(n)}
	slot, err := slots.TryAcquire(isolation.SlotHolder{PID: os.Getpid(), Cwd: "/holder/cwd", Argv: []string{"holder", "cmd"}, Start: time.Now()})
	if err != nil {
		os.Stdout.WriteString("none\n")
		return 1
	}
	os.Stdout.WriteString("held " + strconv.Itoa(slot.Index) + "\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// holder is a second process holding a slot of slots.
type holder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

func startHolder(t *testing.T, slots isolation.Slots) *holder {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), "BOXRUN_TEST_HOLD="+slots.Dir+":"+strconv.Itoa(slots.N))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &holder{cmd: cmd, stdin: stdin}
	t.Cleanup(func() { h.stdin.Close(); _ = h.cmd.Process.Kill(); _ = h.cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "held ") {
		t.Fatalf("holder: %q %v", line, err)
	}
	return h
}

// The slot budget's own tests are isolation's (slots_test.go); these are
// boxrun's use of it.

func TestStatusListsTheHoldersPidCwdCommandAndStartAndNotPastHolders(t *testing.T) {
	slots := isolation.Slots{Dir: slotDir(t), N: 3}
	h := startHolder(t, slots)
	// A past holder's record stays in its file: it must not be listed.
	past, err := slots.TryAcquire(isolation.SlotHolder{PID: 999999, Cwd: "/past", Argv: []string{"gone"}, Start: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	past.Release()

	var out, errb bytes.Buffer
	e := env{get: func(k string) string { return "" }}
	code := run(context.Background(), []string{"-slot-dir", slots.Dir, "-slots", "3", "-status"}, e, "/", &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	s := out.String()
	for _, want := range []string{"1 of 3 slots held", "pid " + strconv.Itoa(h.cmd.Process.Pid), "cwd /holder/cwd", "cmd holder cmd", "started 20"} {
		if !strings.Contains(s, want) {
			t.Errorf("status lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "/past") {
		t.Errorf("status lists a released slot's old record:\n%s", s)
	}
}

// signalWriter is a writer that closes said at its first write holding
// want.
type signalWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	want string
	said chan struct{}
	once sync.Once
}

func (w *signalWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if strings.Contains(w.buf.String(), w.want) {
		w.once.Do(func() { close(w.said) })
	}
	return len(p), nil
}

func (w *signalWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }

// A run with every slot held says so once, waits, and runs when the
// holder (another process) lets go.
func TestARunWaitsForTheSlotAnotherProcessHoldsAndSaysSoOnce(t *testing.T) {
	e, _ := testEnv(t)
	dir := slotDir(t)
	h := startHolder(t, isolation.Slots{Dir: dir, N: 1})
	errw := &signalWriter{want: "waiting for a slot", said: make(chan struct{})}
	var out bytes.Buffer
	code := make(chan int, 1)
	go func() {
		code <- run(context.Background(), []string{"-slot-dir", dir, "-slots", "1", "-host", "--", "sh", "-c", "echo ran"}, e, t.TempDir(), &out, errw)
	}()
	<-errw.said
	h.stdin.Close()
	if c := <-code; c != 0 {
		t.Fatalf("exit %d: %s", c, errw.String())
	}
	if out.String() != "ran\n" {
		t.Fatalf("stdout %q", out.String())
	}
	if n := strings.Count(errw.String(), "waiting for a slot"); n != 1 || !strings.Contains(errw.String(), "(1 running)") {
		t.Fatalf("said it was waiting %d times, or without the count:\n%s", n, errw.String())
	}
}

// A canceled run (a signal to boxrun) stops waiting and never runs.
func TestARunWaitingForASlotGivesUpWhenCanceled(t *testing.T) {
	e, _ := testEnv(t)
	dir := slotDir(t)
	startHolder(t, isolation.Slots{Dir: dir, N: 1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	if c := run(ctx, []string{"-slot-dir", dir, "-slots", "1", "-host", "--", "sh", "-c", "echo ran"}, e, t.TempDir(), &out, &errb); c != exitNeverRan || out.Len() != 0 {
		t.Fatalf("exit %d, stdout %q: %s", c, out.String(), errb.String())
	}
}

// testEnv is the caller's environment with its slot dir in a temp dir:
// a test must not take (or wait for) one of the machine's real slots.
// The caller's GOMAXPROCS is dropped too: boxrun keeps a caller's own
// (env.go), so a test suite run under GOMAXPROCS=6 would see 6 where a
// test asks -cpus for its number.
func testEnv(t *testing.T) (env, string) {
	dir := t.TempDir()
	all := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") || strings.HasPrefix(kv, "GOMAXPROCS=")
	})
	all = append(all, "XDG_RUNTIME_DIR="+dir)
	return env{get: func(k string) string {
		if k == "XDG_RUNTIME_DIR" {
			return dir
		}
		if k == "BOXRUN_SLOTS" {
			return ""
		}
		return os.Getenv(k)
	}, all: all}, dir
}

func TestTheCommandsExitCodeIsBoxrunsUnboxed(t *testing.T) {
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-host", "--", "sh", "-c", "echo hi; echo oops >&2; exit 7"}, e, t.TempDir(), &out, &errb)
	if code != 7 {
		t.Fatalf("exit %d, want 7; stderr: %s", code, errb.String())
	}
	if out.String() != "hi\n" || !strings.Contains(errb.String(), "oops\n") {
		t.Fatalf("streams: stdout %q stderr %q", out.String(), errb.String())
	}
}

func TestACommandThatCannotStartIsBoxrunsOwn125(t *testing.T) {
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"-host", "--", "/nonexistent/boxrun-cmd"}, e, t.TempDir(), &out, &errb); code != exitNeverRan {
		t.Fatalf("exit %d, want %d: %s", code, exitNeverRan, errb.String())
	}
}

// needBox skips when this machine cannot make a bwrap box.
func needBox(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("no bwrap")
	}
	for _, p := range isolation.Probes() {
		if p.Kind == isolation.KindBwrap && !p.Available {
			t.Skipf("bwrap unavailable: %s", p.Reason)
		}
	}
}

func TestTheCommandsExitCodeAndStreamsComeOutOfTheBox(t *testing.T) {
	needBox(t)
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"--", "sh", "-c", "echo hi; echo oops >&2; exit 9"}, e, t.TempDir(), &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	if code != 9 {
		t.Fatalf("exit %d, want 9; stderr: %s", code, errb.String())
	}
	if out.String() != "hi\n" || !strings.Contains(errb.String(), "oops\n") {
		t.Fatalf("streams: stdout %q stderr %q", out.String(), errb.String())
	}
}

func TestAGoTestRunsInABoxWithNoNetworkAndWritesOnlyItsTree(t *testing.T) {
	needBox(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	e, _ := testEnv(t)
	tree := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module boxed\n\ngo 1.22\n")
	// The test proves where it ran: GOMAXPROCS is -cpus, no network
	// reaches out, and the file it writes lands in the host's tree.
	write("boxed_test.go", `package boxed

import (
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestInTheBox(t *testing.T) {
	if n := runtime.GOMAXPROCS(0); n != 2 {
		t.Fatalf("GOMAXPROCS %d, want 2", n)
	}
	if c, err := net.DialTimeout("tcp", "1.1.1.1:80", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("reached the network from a NetNone box")
	}
	if err := os.WriteFile("ran.txt", []byte("yes"), 0o644); err != nil {
		t.Fatal(err)
	}
}
`)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-cpus", "2", "--", "go", "test", "-count=1", "./..."}, e, tree, &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "ok  \tboxed") {
		t.Fatalf("stdout: %s", out.String())
	}
	if b, err := os.ReadFile(filepath.Join(tree, "ran.txt")); err != nil || string(b) != "yes" {
		t.Fatalf("the box's write did not land in the tree: %q %v", b, err)
	}
}

func TestGoTestAndBuildGetPFromCpusUnlessTheCallerSetIt(t *testing.T) {
	for _, c := range []struct {
		argv    []string
		goflags string
		want    []string
	}{
		{[]string{"go", "test", "./..."}, "", []string{"go", "test", "-p=4", "./..."}},
		{[]string{"/usr/local/go/bin/go", "build", "./..."}, "", []string{"/usr/local/go/bin/go", "build", "-p=4", "./..."}},
		{[]string{"go", "test", "-p", "2", "./..."}, "", []string{"go", "test", "-p", "2", "./..."}},
		{[]string{"go", "test", "--p=2", "./..."}, "", []string{"go", "test", "--p=2", "./..."}},
		{[]string{"go", "test", "./..."}, "-race -p=8", []string{"go", "test", "./..."}},
		// -p after -args is the test binary's, not go's.
		{[]string{"go", "test", ".", "-args", "-p"}, "", []string{"go", "test", "-p=4", ".", "-args", "-p"}},
		{[]string{"go", "vet", "./..."}, "", []string{"go", "vet", "./..."}},
		{[]string{"make", "test"}, "", []string{"make", "test"}},
	} {
		if got := goArgv(c.argv, c.goflags, 4); !slices.Equal(got, c.want) {
			t.Errorf("goArgv(%q, %q) = %q, want %q", c.argv, c.goflags, got, c.want)
		}
	}
}

func TestTheBoxEnvKeepsGoAndDropsTheCallersSecrets(t *testing.T) {
	got := boxEnv([]string{"PATH=/bin", "ANTHROPIC_API_KEY=sk-x", "GOFLAGS=-race", "GOPROXY=https://p", "MY_TOKEN=t", "KEEP=1"}, []string{"KEEP"}, 4, true)
	want := []string{"PATH=/bin", "GOFLAGS=-race", "KEEP=1", "GOMAXPROCS=4", "GOPROXY=off"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := boxEnv([]string{"GOMAXPROCS=1"}, nil, 4, false); !slices.Equal(got, []string{"GOMAXPROCS=1"}) {
		t.Fatalf("the caller's GOMAXPROCS was overridden: %q", got)
	}
}

func TestSizesParseWithTheirSuffix(t *testing.T) {
	for in, want := range map[string]int64{"8G": 8 << 30, "512M": 512 << 20, "1024": 1024, "0": 0} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v", in, got, err)
		}
	}
	if _, err := parseSize("8GB"); err == nil {
		t.Error("8GB parsed")
	}
}

func TestBadFlagsAreAUsageErrorNotARun(t *testing.T) {
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	for _, args := range [][]string{{"-net", "lan", "--", "true"}, {}, {"-mem", "lots", "--", "true"}} {
		if code := run(context.Background(), args, e, "/", &out, &errb); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
}

// -host-port is the narrow way to a host service: it implies egress (a
// -net none box has no route to forward it on), and it is refused beside a
// -net none asked outright or a -net full that makes it meaningless,
// rather than quietly widening or ignoring the network the caller named.
func TestHostPortImpliesEgressAndRefusesANetworkThatContradictsIt(t *testing.T) {
	e, _ := testEnv(t)
	o, err := parse([]string{"-host-port", "5433", "-host-port", "6379", "--", "true"}, e, io.Discard)
	if err != nil || o.net != "egress" || !slices.Equal([]int(o.hostPorts), []int{5433, 6379}) {
		t.Fatalf("parse: %+v %v", o, err)
	}
	for _, args := range [][]string{
		{"-net", "none", "-host-port", "5433", "--", "true"},
		{"-net", "full", "-host-port", "5433", "--", "true"},
		{"-host-port", "0", "--", "true"},
		{"-host-port", "pg", "--", "true"},
	} {
		if _, err := parse(args, e, io.Discard); err == nil {
			t.Errorf("%q parsed", args)
		}
	}
}

// A boxed command reaches the host loopback port it was given, and not
// another one listening beside it: what a DB test needs of a host
// postgres, without -net full's every port and LAN.
func TestABoxReachesTheHostPortItWasGivenAndNoOther(t *testing.T) {
	needBox(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash (its /dev/tcp is the client)")
	}
	listen := func() (net.Listener, string) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		return l, port
	}
	_, given := listen()
	_, other := listen()
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	script := `for p in ` + given + ` ` + other + `; do if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then echo "$p open"; else echo "$p shut"; fi; done`
	code := run(context.Background(), []string{"-host-port", given, "--", "bash", "-c", script}, e, t.TempDir(), &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if want := given + " open\n" + other + " shut\n"; out.String() != want {
		t.Fatalf("stdout %q, want %q (stderr: %s)", out.String(), want, errb.String())
	}
}

// ---- -nest ---------------------------------------------------------------

func TestGoTestPackagesAreNotTheValuesOfItsFlags(t *testing.T) {
	for _, c := range []struct {
		args        []string
		pkgs, flags []string
	}{
		{[]string{"-count=1", "-run", "TestX/sub", "./isolation/", "-v"}, []string{"./isolation/"}, nil},
		{[]string{"-race", "-timeout", "5m", "-tags", "e2e", "./a", "./b/..."}, []string{"./a", "./b/..."}, []string{"-tags=e2e"}},
		{[]string{"-C", "sub", "-p=4"}, []string{"."}, []string{"-C=sub"}},
		// After -args the words are the test binary's.
		{[]string{".", "-args", "./notapkg"}, []string{"."}, nil},
	} {
		pkgs, flags := goTestPackages(c.args)
		if !slices.Equal(pkgs, c.pkgs) || !slices.Equal(flags, c.flags) {
			t.Errorf("goTestPackages(%q) = %q %q, want %q %q", c.args, pkgs, flags, c.pkgs, c.flags)
		}
	}
}

func TestATestRecompiledIsolationCountsAsADependency(t *testing.T) {
	if !dependsOnIsolation([]byte("fmt\n" + isolationPkg + " [" + isolationPkg + ".test]\n")) {
		t.Error("isolation's own test build was not seen")
	}
	if dependsOnIsolation([]byte("fmt\n" + isolationPkg + "/sub\n" + isolationPkg + "x\n")) {
		t.Error("a path that only starts with isolation's counted")
	}
}

// Agentkit's own packages: isolation's tests make boxes, llm's do not.
func TestAGoTestOfAnIsolationImporterIsSpottedUpFront(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if !makesBoxes([]string{"go", "test", "-count=1", "-run", "TestX", "./isolation/"}, root, os.Environ()) {
		t.Error("go test ./isolation/ was not seen to make boxes")
	}
	if makesBoxes([]string{"go", "test", "./llm/"}, root, os.Environ()) {
		t.Error("go test ./llm/ was seen to make boxes")
	}
	if makesBoxes([]string{"go", "vet", "./isolation/"}, root, os.Environ()) {
		t.Error("go vet was judged: only go test runs the packages")
	}
}

func TestARefusalSplitAcrossWritesIsStillSeen(t *testing.T) {
	var hit atomic.Bool
	var out bytes.Buffer
	w := &refusalWatch{w: &out, hit: &hit}
	msg := "isolation: bwrap " + nestRefusal + " here\n"
	for i := range len(msg) {
		_, _ = w.Write([]byte{msg[i]})
	}
	if !hit.Load() || out.String() != msg {
		t.Fatalf("hit %v, passed %q", hit.Load(), out.String())
	}
	var hit2 atomic.Bool
	w2 := &refusalWatch{w: io.Discard, hit: &hit2}
	_, _ = w2.Write([]byte("cannot make a"))
	_, _ = w2.Write([]byte(" sandwich; user namespace"))
	if hit2.Load() {
		t.Fatal("two halves that never met were taken for the refusal")
	}
}

func TestABoxedCommandThatCouldNotMakeItsOwnBoxIsToldToUseNest(t *testing.T) {
	needBox(t)
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"--", "sh", "-c", "echo 'bwrap " + nestRefusal + " here' >&2; exit 1"}, e, t.TempDir(), &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	if code != exitNeverRan || !strings.Contains(errb.String(), "use boxrun -nest") {
		t.Fatalf("exit %d, stderr %s", code, errb.String())
	}
	// The same words from a command that succeeded are its business.
	errb.Reset()
	if code := run(context.Background(), []string{"--", "sh", "-c", "echo '" + nestRefusal + "'"}, e, t.TempDir(), &out, &errb); code != 0 {
		t.Fatalf("a passing command's exit became %d: %s", code, errb.String())
	}
}

func TestNestRunsUnboxedWithItsRuntimesEnvironment(t *testing.T) {
	e, dir := testEnv(t)
	e.all = append(e.all, "DOCKER_HOST=unix:///run/user/1/docker.sock", "ISOLATION_LIMA_INSTANCE=x", "SECRET_TOKEN=t")
	tree := t.TempDir()
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-nest", "--", "sh", "-c", `echo "$XDG_RUNTIME_DIR|$DOCKER_HOST|$ISOLATION_LIMA_INSTANCE|$SECRET_TOKEN"; pwd`}, e, tree, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	// Unboxed: the host's /tmp, so the tree's real path is its cwd.
	want := dir + "|unix:///run/user/1/docker.sock|x|\n" + tree + "\n"
	if out.String() != want {
		t.Fatalf("stdout %q, want %q", out.String(), want)
	}
}

// nestScript makes a cgroup beside the -nest command's own (where a nested
// box's DelegatedCgroup makes its parent), prints the controllers it gets
// and the run directory offers, sets a cpu cap on it, and removes it.
const nestScript = `rel=$(sed -n 's/^0:://p' /proc/self/cgroup); run=/sys/fs/cgroup$(dirname "$rel"); n="$run/nest_probe_$$"
mkdir "$n" || exit 3
echo "got: $(cat "$n/cgroup.controllers")"
echo "offered: $(cat "$run/cgroup.controllers")"
echo 50000 100000 > "$n/cpu.max" && echo "cpu.max: $(cat "$n/cpu.max")"
rmdir "$n"`

// boxrun -nest's nested boxes got memory and pids only, so one could not
// set cpu.max and balanced (which requires a cpu cap) was unavailable in
// isolation's own tests run under it (dun). The run directory now passes
// cpu, and io when it is offered, to what is made beside the command.
func TestANestedBoxUnderNestGetsTheCPUAndIOControllers(t *testing.T) {
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-nest", "--", "sh", "-c", nestScript}, e, t.TempDir(), &out, &errb)
	if strings.Contains(errb.String(), "WITHOUT") {
		t.Skip(errb.String())
	}
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	fields := map[string][]string{}
	for _, l := range strings.Split(out.String(), "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok {
			fields[k] = strings.Fields(v)
		}
	}
	for _, c := range []string{"cpu", "memory", "pids", "io"} {
		if c == "io" && !slices.Contains(fields["offered"], "io") {
			continue // the machine does not delegate io: nothing to pass
		}
		if !slices.Contains(fields["got"], c) {
			t.Errorf("a cgroup beside the -nest command has %v, no %s (the run directory offers %v)", fields["got"], c, fields["offered"])
		}
	}
	if got := strings.Join(fields["cpu.max"], " "); got != "50000 100000" {
		t.Errorf("a nested cgroup's cpu.max: %q\n%s", got, out.String())
	}
}

// ---- go.mod replace -----------------------------------------------------

// replaceTree is a module whose go.mod replaces example.com/sib with
// target (written as is), and a sibling module beside it in a directory
// the box hides (/tmp is the box's own).
func replaceTree(t *testing.T, target string) (tree, sib string) {
	t.Helper()
	parent := t.TempDir()
	tree, sib = filepath.Join(parent, "main"), filepath.Join(parent, "sib")
	write := func(p, body string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(sib, "go.mod"), "module example.com/sib\n\ngo 1.22\n")
	write(filepath.Join(sib, "sib.go"), "package sib\n\nconst Name = \"sib\"\n")
	if target == "" {
		target = "../sib"
	}
	write(filepath.Join(tree, "go.mod"), "module example.com/main\n\ngo 1.22\n\nrequire example.com/sib v0.0.0\n\nreplace (\n\texample.com/other => example.com/fork v1.0.0\n\texample.com/sib => "+target+"\n)\n")
	write(filepath.Join(tree, "main_test.go"), "package main\n\nimport (\n\t\"testing\"\n\n\t\"example.com/sib\"\n)\n\nfunc TestSib(t *testing.T) {\n\tif sib.Name != \"sib\" {\n\t\tt.Fatal(sib.Name)\n\t}\n}\n")
	return tree, sib
}

func TestALocalReplaceTargetIsBoundIntoTheBox(t *testing.T) {
	needBox(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	for _, abs := range []bool{false, true} {
		e, _ := testEnv(t)
		tree, sib := replaceTree(t, "")
		if abs {
			tree, sib = replaceTree(t, "")
			if err := os.WriteFile(filepath.Join(tree, "go.mod"), []byte("module example.com/main\n\ngo 1.22\n\nrequire example.com/sib v0.0.0\n\nreplace example.com/sib => "+sib+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var out, errb bytes.Buffer
		code := run(context.Background(), []string{"-v", "--", "go", "test", "-count=1", "./..."}, e, tree, &out, &errb)
		if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
			t.Skip(errb.String())
		}
		if code != 0 {
			t.Fatalf("abs=%v: exit %d\nstdout: %s\nstderr: %s", abs, code, out.String(), errb.String())
		}
		if !strings.Contains(errb.String(), "example.com/sib => ") || !strings.Contains(errb.String(), sib+" bound read-only") {
			t.Errorf("abs=%v: -v did not say what it bound: %s", abs, errb.String())
		}
	}
}

func TestAMissingReplaceTargetIsNamedBeforeTheBoxStarts(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	e, _ := testEnv(t)
	tree, _ := replaceTree(t, "../gone")
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"--", "go", "test", "./..."}, e, tree, &out, &errb)
	want := filepath.Join(filepath.Dir(tree), "gone")
	if code != exitNeverRan || !strings.Contains(errb.String(), "../gone") || !strings.Contains(errb.String(), want) {
		t.Fatalf("exit %d, stderr %s", code, errb.String())
	}
}

// slotDir is a private temp dir (t.TempDir is 0775 under a 002 umask,
// which the slot dir check refuses).
func slotDir(t *testing.T) string {
	d := t.TempDir()
	os.Chmod(d, 0o700)
	return d
}

// The GO prefix passed GOOGLE_API_KEY into the box; the Go variables are
// passed by name now (secreview-3).
func TestTheEnvAllowlistPassesGoVariablesByNameNotByPrefix(t *testing.T) {
	got := boxEnv([]string{"GOOGLE_API_KEY=AIzaSECRET", "GOOGLE_APPLICATION_CREDENTIALS=/sa.json", "GODADDY_API_SECRET=x", "GOAUTH=netrc",
		"GOFLAGS=-race", "GOCACHE=/c", "CGO_ENABLED=0", "CGO_SECRET=y"}, nil, 0, false)
	if !slices.Equal(got, []string{"GOFLAGS=-race", "GOCACHE=/c", "CGO_ENABLED=0"}) {
		t.Fatalf("%q", got)
	}
}

// cgroupScript prints the command's own cgroup's cpu.max and pids.max and
// its parent's cpu.weight (the run's directory).
const cgroupScript = `rel=$(sed -n 's/^0:://p' /proc/self/cgroup); d=/sys/fs/cgroup$rel; cat "$d/cpu.max" "$d/pids.max" "$d/../cpu.weight"`

// checkCgroupOut is cgroupScript's output for -cpus 2 -pids 77 -weight 30:
// the cap and pids are isolation.Limits on the command's own cgroup (not
// boxrun's own writes on the run directory), and the weight is the run
// directory's, where it has siblings.
func checkCgroupOut(t *testing.T, code int, out, errb string) {
	t.Helper()
	if strings.Contains(errb, "WITHOUT") {
		t.Skip(errb)
	}
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errb)
	}
	if got := strings.Join(strings.Fields(out), " "); got != "200000 100000 77 30" {
		t.Errorf("cpu.max, pids.max, the run's cpu.weight: %q, want \"200000 100000 77 30\"", got)
	}
}

// boxrun wrote cpu.max on its run directory itself (Limits had no CPU cap)
// and, for -host, built its own cgroup leaf (KindHost refused Limits). Both
// paths now take -cpus as Limits.CPUMax on the command's own cgroup.
func TestAHostRunIsCappedThroughIsolationLimitsInACgroupOfItsOwn(t *testing.T) {
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-host", "-cpus", "2", "-pids", "77", "-weight", "30", "--", "sh", "-c", cgroupScript}, e, t.TempDir(), &out, &errb)
	checkCgroupOut(t, code, out.String(), errb.String())
}

func TestABoxRunIsCappedThroughIsolationLimits(t *testing.T) {
	needBox(t)
	e, _ := testEnv(t)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-cpus", "2", "-pids", "77", "-weight", "30", "--", "sh", "-c", cgroupScript}, e, t.TempDir(), &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	checkCgroupOut(t, code, out.String(), errb.String())
}

// DelegatedCgroup names a run's directory as a slice under a slice; the
// sweep must still find a dead run's.
func TestAStaleRunsDirectoryIsFoundUnderEitherName(t *testing.T) {
	for name, want := range map[string]int{"boxrun_42": 42, "app-boxrun_42.slice": 42, "app-x-boxrun_7.slice": 7} {
		if pid, ok := runPid(name); !ok || pid != want {
			t.Errorf("%s: %d %v", name, pid, ok)
		}
	}
	for _, name := range []string{"boxrun-42", "app-other_1.slice", "app-boxrun_x.slice", "isolation-abc"} {
		if _, ok := runPid(name); ok {
			t.Errorf("%s was taken for a run's", name)
		}
	}
}

// withGoCache is e with GOCACHE (and GOMODCACHE) at temp dirs: a test
// never writes the user's real build cache.
func withGoCache(t *testing.T, e env) (env, string, string) {
	t.Helper()
	cache, mod := t.TempDir(), t.TempDir()
	e.all = append(slices.DeleteFunc(slices.Clone(e.all), func(kv string) bool {
		return strings.HasPrefix(kv, "GOCACHE=") || strings.HasPrefix(kv, "GOMODCACHE=")
	}), "GOCACHE="+cache, "GOMODCACHE="+mod)
	get := e.get
	e.get = func(k string) string {
		switch k {
		case "GOCACHE":
			return cache
		case "GOMODCACHE":
			return mod
		}
		return get(k)
	}
	return e, cache, mod
}

// Gap 4: -warm-cache go shares the host's GOCACHE read-write through a
// SharedRW named mount, so a box's compile lands where the host (and the
// next box) reads it; GOMODCACHE is shared read-only. -warm-cache none
// gives the box a GOCACHE of its own in its /tmp: nothing reaches the
// host's.
func TestWarmCacheGoSharesTheHostsGOCACHEAndNoneKeepsItTheBoxs(t *testing.T) {
	needBox(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go")
	}
	base, _ := testEnv(t)
	script := `mkdir -p "$GOCACHE" && echo built > "$GOCACHE/probe" && echo "$GOCACHE" && if touch "$GOMODCACHE/w" 2>/dev/null; then echo modcache-writable; fi`
	e, cache, mod := withGoCache(t, base)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"-v", "--", "sh", "-c", script}, e, t.TempDir(), &out, &errb)
	if code == exitNeverRan && strings.Contains(errb.String(), "no bwrap box here") {
		t.Skip(errb.String())
	}
	if code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if b, err := os.ReadFile(filepath.Join(cache, "probe")); err != nil || string(b) != "built\n" {
		t.Fatalf("the box's write to GOCACHE did not reach the host's: %q %v", b, err)
	}
	if strings.Contains(out.String(), "modcache-writable") {
		t.Fatalf("GOMODCACHE is writable in the box: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(mod, "w")); err == nil {
		t.Fatal("the box wrote the host's GOMODCACHE")
	}
	if !strings.Contains(errb.String(), "does not claim cache.no-poison") {
		t.Errorf("-v does not say the box gave up cache.no-poison:\n%s", errb.String())
	}

	e, cache, _ = withGoCache(t, base)
	out.Reset()
	errb.Reset()
	if code := run(context.Background(), []string{"-warm-cache", "none", "--", "sh", "-c", script}, e, t.TempDir(), &out, &errb); code != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if !strings.HasPrefix(out.String(), boxGoCache+"\n") {
		t.Errorf("-warm-cache none: the box's GOCACHE is %q, want %s", out.String(), boxGoCache)
	}
	if _, err := os.Stat(filepath.Join(cache, "probe")); err == nil {
		t.Fatal("-warm-cache none: the box's write reached the host's GOCACHE")
	}
}

func TestWarmCacheTakesGoOrNone(t *testing.T) {
	var errb bytes.Buffer
	if _, err := parse([]string{"-warm-cache", "rust", "--", "true"}, env{get: func(string) string { return "" }}, &errb); err == nil || !strings.Contains(err.Error(), "-warm-cache") {
		t.Fatalf("got %v", err)
	}
}

// A GOPROXY URL may carry credentials (https://user:token@proxy): the box
// gets it without them, unless -env GOPROXY names it.
func TestGOPROXYCredentialsDoNotReachTheBox(t *testing.T) {
	env := []string{"GOPROXY=https://carl:ghp_secret@proxy.example/go,https://proxy.golang.org|direct"}
	got := boxEnv(env, nil, 0, false)
	if len(got) != 1 || got[0] != "GOPROXY=https://proxy.example/go,https://proxy.golang.org|direct" {
		t.Fatalf("got %v", got)
	}
	if got := boxEnv(env, []string{"GOPROXY"}, 0, false); got[0] != env[0] {
		t.Fatalf("-env GOPROXY changed it: %v", got)
	}
	if got := proxyNoUserinfo("off"); got != "off" {
		t.Fatalf("off: %q", got)
	}
}
