package isolation

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// syncBuf is a goroutine-safe buffer a test can wait on.
type syncBuf struct {
	mu   sync.Mutex
	b    bytes.Buffer
	cond *sync.Cond
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	n, err := s.b.Write(p)
	s.cond.Broadcast()
	return n, err
}

func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// waitFor blocks until the buffer holds sub (the test's own timeout bounds
// it).
func (s *syncBuf) waitFor(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	for !strings.Contains(s.b.String(), sub) {
		s.cond.Wait()
	}
}

func engine() *execEngine {
	return newExecEngine([]string{"PATH=" + os.Getenv("PATH")}, "/", nil)
}

func run(t *testing.T, e *execEngine, spec ExecSpec) (ExitStatus, string, string) {
	t.Helper()
	var out, errb syncBuf
	spec.Stdout, spec.Stderr = &out, &errb
	p, err := e.Exec(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return st, out.String(), errb.String()
}

func TestStdoutAndStderrStreamSeparatelyAndTheExitCodeIsTheCommands(t *testing.T) {
	st, out, errb := run(t, engine(), ExecSpec{Argv: []string{"sh", "-c", "echo out; echo err >&2; exit 3"}})
	if st.Code != 3 || st.Bootstrap || out != "out\n" || errb != "err\n" {
		t.Errorf("%+v %q %q", st, out, errb)
	}
}

func TestTheEnvStartsEmptyAndTheEnginesOwnIsNotInherited(t *testing.T) {
	t.Setenv("ISOLATION_LEAK", "x")
	st, out, _ := run(t, engine(), ExecSpec{Argv: []string{"env"}, Env: []string{"A=1"}, Secrets: []string{"S=2"}})
	if st.Code != 0 || strings.Contains(out, "ISOLATION_LEAK") || !strings.Contains(out, "A=1") || !strings.Contains(out, "S=2") {
		t.Errorf("%q", out)
	}
}

func TestACommandThatCannotStartExits125WithBootstrapSet(t *testing.T) {
	for _, spec := range []ExecSpec{
		{Argv: []string{"no-such-command-isolation"}},
		{Argv: []string{"true"}, Dir: "/no/such/dir"},
		{Argv: []string{"/no/such/bin"}},
	} {
		st, _, _ := run(t, engine(), spec)
		if st.Code != ExitBootstrap || !st.Bootstrap || st.Reason == "" {
			t.Errorf("%v: %+v", spec.Argv, st)
		}
	}
	// A command that itself exits 125 is not a bootstrap failure.
	if st, _, _ := run(t, engine(), ExecSpec{Argv: []string{"sh", "-c", "exit 125"}}); st.Bootstrap {
		t.Errorf("%+v", st)
	}
}

// A foreground exec's leftovers (a backgrounded child holding stdout) die
// at its exit, and the exit does not wait on them.
func TestNothingAForegroundExecStartedOutlivesIt(t *testing.T) {
	e := engine()
	st, out, _ := run(t, e, ExecSpec{Argv: []string{"sh", "-c", "sleep 600 & echo $!"}})
	if st.Code != 0 {
		t.Fatalf("%+v", st)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(out))
	if pid == 0 {
		t.Fatalf("no pid in %q", out)
	}
	// The kill is sent before Wait returns; the death is the kernel's to
	// deliver, so wait for it on a pidfd (readable once the process exits),
	// bounded well past any honest delivery.
	if !diesWithin(t, pid, 5*time.Second) {
		t.Errorf("the backgrounded child %d outlived its exec", pid)
	}
}

// diesWithin waits on a pidfd for pid to exit.
func diesWithin(t *testing.T, pid int, d time.Duration) bool {
	t.Helper()
	const sysPidfdOpen = 434
	fd, _, e := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if e != 0 {
		return e == syscall.ESRCH // already gone
	}
	defer syscall.Close(int(fd))
	pfd := struct {
		fd             int32
		events, revent int16
	}{int32(fd), 1 /* POLLIN */, 0}
	n, _, _ := syscall.Syscall(syscall.SYS_POLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(d.Milliseconds()))
	return n == 1
}

func TestATimeoutKillsTheGroupAndSaysSo(t *testing.T) {
	st, _, _ := run(t, engine(), ExecSpec{Argv: []string{"sleep", "600"}, Timeout: 50 * time.Millisecond})
	if !st.TimedOut || st.Signal != "killed" {
		t.Errorf("%+v", st)
	}
}

func TestAKillGraceSendsTermFirst(t *testing.T) {
	st, out, _ := run(t, engine(), ExecSpec{
		Argv:    []string{"sh", "-c", `trap 'echo term; exit 0' TERM; echo up; while :; do sleep 0.01; done`},
		Timeout: 100 * time.Millisecond, KillGrace: 5 * time.Second,
	})
	if !strings.Contains(out, "term") || st.Code != 0 {
		t.Errorf("%+v %q", st, out)
	}
}

func TestCancelingTheCtxKillsAForegroundExec(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var out syncBuf
	p, _ := engine().Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Stdout: &out})
	out.waitFor("up")
	cancel()
	st, _ := p.Wait()
	if st.Signal != "killed" {
		t.Errorf("%+v", st)
	}
}

// A background job survives its ctx, keeps its output in the ring, and is
// replayed from an offset on reattach.
func TestABackgroundJobSurvivesItsCtxAndReplaysFromAnOffset(t *testing.T) {
	e := engine()
	ctx, cancel := context.WithCancel(t.Context())
	p, _ := e.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo one; echo two; read x; echo got-$x"}, Background: true, Name: "j"})
	cancel()
	// Attaching from 0 first waits for both lines without polling.
	var all syncBuf
	h0, _ := e.Job(t.Context(), p.ID(), 0, &all)
	all.waitFor("two\n")
	h0.Detach()
	var out syncBuf
	h, err := e.Job(t.Context(), p.ID(), 4, &out) // from "two"
	if err != nil {
		t.Fatal(err)
	}
	h.Stdin().Write([]byte("x\n"))
	st, _ := h.Wait()
	if st.Code != 0 || out.String() != "two\ngot-x\n" {
		t.Errorf("%+v %q", st, out.String())
	}
	js, _ := e.Jobs(t.Context())
	if len(js) != 1 || js[0].Exit == nil || js[0].Name != "j" || js[0].LastOutput.IsZero() {
		t.Errorf("%+v", js)
	}
}

func TestAPromotedExecSurvivesItsCtx(t *testing.T) {
	e := engine()
	ctx, cancel := context.WithCancel(t.Context())
	var out syncBuf
	p, _ := e.Exec(ctx, ExecSpec{Argv: []string{"sh", "-c", "echo up; exec sleep 600"}, Stdout: &out})
	out.waitFor("up")
	if err := p.Background("promoted"); err != nil {
		t.Fatal(err)
	}
	cancel() // would SIGKILL a foreground exec
	js, _ := e.Jobs(t.Context())
	if len(js) != 1 || js[0].Name != "promoted" {
		t.Fatalf("jobs: %+v", js)
	}
	p.Signal(syscall.SIGTERM)
	if st, _ := p.Wait(); st.Signal != "terminated" {
		t.Errorf("the promoted exec ended by %q, not our SIGTERM: the ctx killed it", st.Signal)
	}
}

func TestAPtyExecSeesATerminalAndResizes(t *testing.T) {
	e := engine()
	var out syncBuf
	p, err := e.Exec(t.Context(), ExecSpec{
		Argv: []string{"sh", "-c", "[ -t 0 ] && echo tty; read x; stty size"},
		Pty:  &PtySize{Rows: 24, Cols: 80}, Stdout: &out, Background: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	out.waitFor("tty")
	if err := p.Resize(PtySize{Rows: 50, Cols: 132}); err != nil {
		t.Fatal(err)
	}
	p.Stdin().Write([]byte("\n"))
	st, _ := p.Wait()
	if st.Code != 0 || !strings.Contains(out.String(), "50 132") {
		t.Errorf("%+v %q", st, out.String())
	}
}

func TestOnlyOneMainJobPerBoxAndItsExitIsAnEvent(t *testing.T) {
	var events []string
	var mu sync.Mutex
	e := newExecEngine([]string{"PATH=" + os.Getenv("PATH")}, "/", func(ev Event) { mu.Lock(); events = append(events, ev.Kind); mu.Unlock() })
	p, _ := e.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "read x"}, Main: true})
	if _, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"true"}, Main: true}); err == nil {
		t.Error("a second main job started")
	}
	p.Stdin().Close()
	p.Wait()
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(events, ",") != "job.end,job.main-exit" {
		t.Errorf("%v", events)
	}
}

// stallWriter blocks every Write until released: a viewer (a frozen tab)
// that stopped reading.
type stallWriter struct{ release chan struct{} }

func (w stallWriter) Write(b []byte) (int, error) { <-w.release; return len(b), nil }

// A viewer that stops reading must not freeze the job, the job list or
// another viewer; once it falls a ring behind it is dropped.
func TestAStalledViewerFreezesNeitherTheJobNorTheJobList(t *testing.T) {
	e := newExecEngine([]string{"PATH=" + os.Getenv("PATH")}, t.TempDir(), func(Event) {})
	e.ring = 64 << 10
	defer e.killAll()
	p, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "read x; head -c 1000000 /dev/zero; echo done"}, Background: true})
	if err != nil {
		t.Fatal(err)
	}
	stall := stallWriter{release: make(chan struct{})}
	defer close(stall.release)
	if _, err := e.Job(t.Context(), p.ID(), 0, stall); err != nil {
		t.Fatal(err)
	}
	var tail syncBuf
	h, err := e.Job(t.Context(), p.ID(), 0, &tail)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(p.Stdin(), "go\n")
	done := make(chan struct{})
	go func() {
		for range 50 {
			e.Jobs(t.Context())
		}
		h.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a stalled viewer froze the job or the job list")
	}
	if !strings.HasSuffix(tail.String(), "done\n") {
		t.Errorf("the live viewer missed the end: %d bytes", len(tail.String()))
	}
}

// The binary run is the one found on the EXEC's PATH, not the agent's:
// node_modules/.bin on the workspace's PATH only.
func TestABareNameRunsFromTheExecsPathNotTheAgents(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "only-here-tool"), []byte("#!/bin/sh\necho from-exec-path\n"), 0o755)
	e := newExecEngine([]string{"PATH=" + bin + ":/usr/bin:/bin"}, t.TempDir(), func(Event) {})
	var out syncBuf
	p, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"only-here-tool"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := p.Wait(); st.Code != 0 || out.String() != "from-exec-path\n" {
		t.Errorf("%+v %q", st, out.String())
	}
	// And an agent-PATH-only binary is not found from an exec whose PATH
	// lacks it.
	e2 := newExecEngine([]string{"PATH=" + t.TempDir()}, t.TempDir(), func(Event) {})
	p, _ = e2.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "true"}})
	if st, _ := p.Wait(); !st.Bootstrap {
		t.Errorf("ran sh from the agent's PATH: %+v", st)
	}
}
