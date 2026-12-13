//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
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
	slots := Slots{Dir: dir, N: atoi(n)}
	slot, ok, err := slots.TryAcquire(Holder{PID: os.Getpid(), Cwd: "/holder/cwd", Argv: []string{"holder", "cmd"}, Start: time.Now()})
	if err != nil || !ok {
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

func startHolder(t *testing.T, slots Slots) *holder {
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

func TestASlotHeldByAnotherProcessIsNotTakenAndIsTakenOnceItsHolderLetsGo(t *testing.T) {
	slots := Slots{Dir: t.TempDir(), N: 1, Poll: time.Millisecond}
	h := startHolder(t, slots)
	if _, ok, err := slots.TryAcquire(Holder{PID: os.Getpid()}); err != nil || ok {
		t.Fatalf("took the slot another process holds: ok=%v err=%v", ok, err)
	}
	got := make(chan *Slot, 1)
	go func() {
		s, err := slots.Acquire(Holder{PID: os.Getpid()}, io.Discard, nil)
		if err != nil {
			t.Error(err)
		}
		got <- s
	}()
	h.stdin.Close() // the holder exits normally, releasing its slot
	if err := h.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s == nil || s.Index != 0 {
			t.Fatalf("got slot %+v", s)
		}
		s.Release()
	case <-time.After(30 * time.Second):
		t.Fatal("the waiter never got the freed slot")
	}
}

func TestADeadHolderFreesItsSlotWithNoCleanup(t *testing.T) {
	slots := Slots{Dir: t.TempDir(), N: 1}
	h := startHolder(t, slots)
	// SIGKILL: the holder runs no code at all, so only the kernel's drop
	// of the flock with its last fd can free the slot.
	if err := h.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = h.cmd.Wait()
	s, ok, err := slots.TryAcquire(Holder{PID: os.Getpid()})
	if err != nil || !ok {
		t.Fatalf("a killed holder's slot is still taken: ok=%v err=%v", ok, err)
	}
	s.Release()
}

func TestTheSecondSlotIsTakenWhenTheFirstIsHeld(t *testing.T) {
	slots := Slots{Dir: t.TempDir(), N: 2}
	startHolder(t, slots)
	s, ok, err := slots.TryAcquire(Holder{PID: os.Getpid()})
	if err != nil || !ok || s.Index != 1 {
		t.Fatalf("got %+v ok=%v err=%v, want slot 1", s, ok, err)
	}
	defer s.Release()
	if _, ok, _ := slots.TryAcquire(Holder{}); ok {
		t.Fatal("a third holder got a slot of a budget of 2")
	}
}

func TestStatusListsTheHoldersPidCwdCommandAndStartAndNotPastHolders(t *testing.T) {
	slots := Slots{Dir: t.TempDir(), N: 3}
	h := startHolder(t, slots)
	// A past holder's record stays in its file: it must not be listed.
	past, _, err := slots.TryAcquire(Holder{PID: 999999, Cwd: "/past", Argv: []string{"gone"}, Start: time.Now()})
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

func TestAWaiterSaysItIsWaitingOnceNotEveryPoll(t *testing.T) {
	var rounds atomic.Int32
	enough := make(chan struct{})
	slots := Slots{Dir: t.TempDir(), N: 1, Poll: time.Millisecond}
	slots.onTry = func() {
		if rounds.Add(1) == 5 {
			close(enough)
		}
	}
	h := startHolder(t, slots)
	var msg bytes.Buffer
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&msg, pr); close(done) }()
	res := make(chan error, 1)
	go func() {
		s, err := slots.Acquire(Holder{}, pw, nil)
		s.Release()
		pw.Close()
		res <- err
	}()
	<-enough // five rounds found the slot taken
	h.stdin.Close()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	<-done
	if n := strings.Count(msg.String(), "waiting for a slot"); n != 1 {
		t.Fatalf("said it was waiting %d times:\n%s", n, msg.String())
	}
	if !strings.Contains(msg.String(), "(1 running)") {
		t.Fatalf("the message does not count the holders: %q", msg.String())
	}
}

func TestAWaiterGivesUpWhenItIsCanceled(t *testing.T) {
	slots := Slots{Dir: t.TempDir(), N: 1, Poll: time.Millisecond}
	startHolder(t, slots)
	stop := make(chan struct{})
	close(stop)
	if _, err := slots.Acquire(Holder{}, io.Discard, stop); err == nil {
		t.Fatal("a canceled wait returned a slot")
	}
}

// testEnv is the caller's environment with its slot dir in a temp dir:
// a test must not take (or wait for) one of the machine's real slots.
func testEnv(t *testing.T) (env, string) {
	dir := t.TempDir()
	all := slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") })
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
