package isolation

import (
	"bufio"
	"context"
	"errors"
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
)

// slotHoldEnv makes the test binary a slot holder: "<dir>:<n>" (TestMain).
const slotHoldEnv = "ISOLATION_TEST_SLOT_HOLD"

// slotHoldMain takes a slot of the budget "<dir>:<n>", prints "held <i>",
// and keeps it until its stdin closes (or it is killed).
func slotHoldMain(spec string) int {
	dir, n, _ := strings.Cut(spec, ":")
	nn, _ := strconv.Atoi(n)
	slot, err := (Slots{Dir: dir, N: nn}).TryAcquire(SlotHolder{Cwd: "/holder/cwd", Argv: []string{"holder", "cmd"}})
	if err != nil {
		os.Stdout.WriteString("none " + err.Error() + "\n")
		return 1
	}
	os.Stdout.WriteString("held " + strconv.Itoa(slot.Index) + "\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return 0
}

// slotHolder is a SECOND process holding a slot: what a machine-wide
// budget is about.
type slotHolder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

func startSlotHolder(t *testing.T, s Slots) *slotHolder {
	t.Helper()
	cmd := exec.Command(agentPath(t))
	cmd.Env = append(os.Environ(), slotHoldEnv+"="+s.Dir+":"+strconv.Itoa(s.N))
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
	h := &slotHolder{cmd: cmd, stdin: stdin}
	// Only the process this test started is killed.
	t.Cleanup(func() { h.stdin.Close(); _ = h.cmd.Process.Kill(); _ = h.cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "held ") {
		t.Fatalf("holder: %q %v", line, err)
	}
	return h
}

// privateSlotDir is a fresh 0700 directory for a budget.
func privateSlotDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "slots")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func wantAtCapacity(t *testing.T, err error) *AtCapacityError {
	t.Helper()
	var ac *AtCapacityError
	if !errors.As(err, &ac) || !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("got %v, want an *AtCapacityError", err)
	}
	if ac.RetryAfter <= 0 {
		t.Fatalf("no RetryAfter: %+v", ac)
	}
	return ac
}

// flock is per open file description: two Slots values in one process
// exclude each other as two processes do, so two LocalHosts here share
// one budget of N.
func TestTwoLocalHostsShareOneBudgetOfSlots(t *testing.T) {
	dir := privateSlotDir(t)
	mk := func() *LocalHost {
		return declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Admission: &Admission{Slots: Slots{Dir: dir, N: 2}}})
	}
	h1, h2 := mk(), mk()
	ctx := t.Context()
	b1, _, err := h1.Acquire(ctx, Spec{Kind: KindHost})
	if err != nil {
		t.Fatal(err)
	}
	b2, _, err := h2.Acquire(ctx, Spec{Kind: KindHost})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := (Slots{Dir: dir, N: 2}).Status()
	if err != nil || len(hs) != 2 {
		t.Fatalf("status %+v %v", hs, err)
	}
	var boxes []string
	for _, h := range hs {
		if h.PID != os.Getpid() || h.Kind != KindHost || h.Start.IsZero() {
			t.Errorf("holder record %+v", h)
		}
		boxes = append(boxes, h.Box)
	}
	if !slices.Contains(boxes, b1.ID()) || !slices.Contains(boxes, b2.ID()) {
		t.Errorf("the records do not name the boxes: %v (%s, %s)", boxes, b1.ID(), b2.ID())
	}
	_, _, err = h1.Acquire(ctx, Spec{Kind: KindHost})
	if ac := wantAtCapacity(t, err); !strings.Contains(ac.Error(), "slots") {
		t.Errorf("the refusal does not name the budget: %v", ac)
	}
	// A slot is the box's for its life: its release frees it, for the
	// OTHER host too.
	if _, err := h2.Release(ctx, b2.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	b3, _, err := h1.Acquire(ctx, Spec{Kind: KindHost})
	if err != nil {
		t.Fatalf("a freed slot was not taken: %v", err)
	}
	h1.Release(ctx, b3.ID(), ReleaseOptions{Discard: true})
	h1.Release(ctx, b1.ID(), ReleaseOptions{Discard: true})
	if hs, _ := (Slots{Dir: dir, N: 2}).Status(); len(hs) != 0 {
		t.Fatalf("released boxes still hold slots: %+v", hs)
	}
}

func TestAWaitingAcquireProceedsWhenASlotFrees(t *testing.T) {
	dir := privateSlotDir(t)
	h2 := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Admission: &Admission{Slots: Slots{Dir: dir, N: 1}}})
	waiting := make(chan []SlotHolder, 1)
	h1 := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Admission: &Admission{Wait: true,
		Slots: Slots{Dir: dir, N: 1, Poll: time.Millisecond, OnWait: func(hs []SlotHolder) { waiting <- hs }}}})
	ctx := t.Context()
	held, _, err := h2.Acquire(ctx, Spec{Kind: KindHost})
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		b   Box
		err error
	}
	res := make(chan got, 1)
	go func() {
		b, _, err := h1.Acquire(ctx, Spec{Kind: KindHost})
		res <- got{b, err}
	}()
	hs := <-waiting
	if len(hs) != 1 || hs[0].Box != held.ID() {
		t.Errorf("OnWait was not told who holds the slot: %+v", hs)
	}
	if _, err := h2.Release(ctx, held.ID(), ReleaseOptions{Discard: true}); err != nil {
		t.Fatal(err)
	}
	r := <-res
	if r.err != nil {
		t.Fatalf("the waiter did not get the freed slot: %v", r.err)
	}
	h1.Release(ctx, r.b.ID(), ReleaseOptions{Discard: true})
}

func TestAWaitingAcquireEndsWithItsCtx(t *testing.T) {
	dir := privateSlotDir(t)
	startSlotHolder(t, Slots{Dir: dir, N: 1})
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Admission: &Admission{Wait: true, Slots: Slots{Dir: dir, N: 1, Poll: time.Millisecond}}})
	ctx, cancel := context.WithCancel(t.Context())
	waited := make(chan struct{})
	var rounds atomic.Int32
	h.cfg.Admission.Slots.onTry = func() {
		if rounds.Add(1) == 3 {
			close(waited)
		}
	}
	errc := make(chan error, 1)
	go func() {
		_, _, err := h.Acquire(ctx, Spec{Kind: KindHost})
		errc <- err
	}()
	<-waited
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if bs, _ := h.List(t.Context(), ListOptions{}); len(bs) != 0 {
		t.Fatalf("a canceled wait made a box: %+v", bs)
	}
}

func TestAWaiterSaysItIsWaitingOnceNotEveryPoll(t *testing.T) {
	dir := privateSlotDir(t)
	h := startSlotHolder(t, Slots{Dir: dir, N: 1})
	var said, rounds atomic.Int32
	enough := make(chan struct{})
	s := Slots{Dir: dir, N: 1, Poll: time.Millisecond, OnWait: func([]SlotHolder) { said.Add(1) }}
	s.onTry = func() {
		if rounds.Add(1) == 5 {
			close(enough)
		}
	}
	res := make(chan error, 1)
	go func() {
		slot, err := s.Acquire(t.Context(), SlotHolder{})
		slot.Release()
		res <- err
	}()
	<-enough
	h.stdin.Close()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if n := said.Load(); n != 1 {
		t.Fatalf("OnWait ran %d times over %d rounds", n, rounds.Load())
	}
}

// SIGKILL: the holder runs no code at all, so only the kernel's drop of
// the flock with its last fd can free the slot.
func TestADeadHoldersSlotIsFreeWithNoCleanup(t *testing.T) {
	s := Slots{Dir: privateSlotDir(t), N: 1}
	h := startSlotHolder(t, s)
	hs, err := s.Status()
	if err != nil || len(hs) != 1 || hs[0].PID != h.cmd.Process.Pid || hs[0].Cwd != "/holder/cwd" || hs[0].Gone {
		t.Fatalf("the live holder's record: %+v %v", hs, err)
	}
	wantAtCapacity(t, func() error { _, err := s.TryAcquire(SlotHolder{}); return err }())
	if err := h.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = h.cmd.Wait()
	if hs, _ := s.Status(); len(hs) != 0 {
		t.Fatalf("a dead holder is listed: %+v", hs)
	}
	slot, err := s.TryAcquire(SlotHolder{})
	if err != nil {
		t.Fatalf("a killed holder's slot is still taken: %v", err)
	}
	slot.Release()
}

// The slot dir is the trust boundary: another user's (or an open) one,
// a symlinked one, and a planted symlink slot file are refused, and the
// link's target is never written.
func TestTheSlotDirMustBePrivateAndSlotFilesAreNeverFollowed(t *testing.T) {
	open := t.TempDir()
	os.Chmod(open, 0o777)
	if _, err := (Slots{Dir: open, N: 1}).TryAcquire(SlotHolder{}); err == nil || !strings.Contains(err.Error(), "not 0700") {
		t.Fatalf("a 0777 slot dir: %v", err)
	}
	if _, err := (Slots{Dir: open, N: 1}).Status(); err == nil {
		t.Fatal("Status read an open slot dir")
	}
	if _, err := NewLocalHost(LocalHostConfig{Admission: &Admission{Slots: Slots{Dir: open, N: 1}}}); err == nil || !strings.Contains(err.Error(), "Admission") {
		t.Fatalf("NewLocalHost took an open slot dir: %v", err)
	}
	dir := privateSlotDir(t)
	victim := filepath.Join(t.TempDir(), "precious")
	os.WriteFile(victim, []byte("keep me"), 0o600)
	os.Symlink(victim, filepath.Join(dir, "slot-0"))
	if _, err := (Slots{Dir: dir, N: 1}).TryAcquire(SlotHolder{PID: 1}); err == nil {
		t.Fatal("a symlinked slot file was opened")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatalf("the symlink's target was written: %q", b)
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(privateSlotDir(t), link)
	if _, err := (Slots{Dir: link, N: 1}).TryAcquire(SlotHolder{}); err == nil {
		t.Fatal("a symlinked slot dir was used")
	}
	for _, s := range []Slots{{Dir: privateSlotDir(t)}, {Dir: "rel/slots", N: 1}} {
		if err := s.Check(); err == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
	if _, err := NewLocalHost(LocalHostConfig{Admission: &Admission{Hold: "forever", Slots: Slots{Dir: privateSlotDir(t), N: 1}}}); err == nil {
		t.Error("an unknown Hold was accepted")
	}
	// A missing dir is made, private.
	made := filepath.Join(t.TempDir(), "new")
	if err := (Slots{Dir: made, N: 1}).Check(); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(made); fi == nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("made %v", fi)
	}
}

// Hold start: the slot bounds the starts, not the boxes.
func TestAStartHoldFreesTheSlotOnceTheBoxIsUp(t *testing.T) {
	dir := privateSlotDir(t)
	h := declaredHost(t, LocalHostConfig{AgentPath: agentPath(t), Admission: &Admission{Hold: AdmitForStart, Slots: Slots{Dir: dir, N: 1}}})
	ctx := t.Context()
	var ids []string
	for range 2 {
		b, _, err := h.Acquire(ctx, Spec{Kind: KindHost})
		if err != nil {
			t.Fatalf("a start hold kept its slot past Acquire: %v", err)
		}
		ids = append(ids, b.ID())
	}
	for _, id := range ids {
		h.Release(ctx, id, ReleaseOptions{Discard: true})
	}
}

// Command takes the slot too: held until Release, and a full budget is
// an environment gap (ErrUnavailable) that still carries RetryAfter.
func TestCommandIsAdmittedAndHoldsItsSlotUntilRelease(t *testing.T) {
	adm := &Admission{Slots: Slots{Dir: privateSlotDir(t), N: 1}}
	one, err := Command(t.Context(), Spec{Kind: KindHost}, ExecSpec{Argv: []string{"true"}, Dir: "/"}, CommandOptions{Admission: adm})
	if err != nil {
		t.Fatal(err)
	}
	hs, _ := adm.Slots.Status()
	if len(hs) != 1 || !slices.Equal(hs[0].Argv, []string{"true"}) || hs[0].Cwd != "/" {
		t.Fatalf("the one-shot's record: %+v", hs)
	}
	_, err = Command(t.Context(), Spec{Kind: KindHost}, ExecSpec{Argv: []string{"true"}}, CommandOptions{Admission: adm})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
	wantAtCapacity(t, err)
	if _, err := one.Run(); err != nil {
		t.Fatal(err)
	}
	if hs, _ := adm.Slots.Status(); len(hs) != 1 {
		t.Fatalf("Run freed the slot before Release: %+v", hs)
	}
	if _, _, err := one.Release(); err != nil {
		t.Fatal(err)
	}
	if hs, _ := adm.Slots.Status(); len(hs) != 0 {
		t.Fatalf("Release kept the slot: %+v", hs)
	}
}
