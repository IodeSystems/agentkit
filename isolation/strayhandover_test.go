package isolation

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// gatedWriter holds its first Write until release returns true (polled on
// a ticker, not a sleep, bounded), so the exec's copier is held with the
// exec's own bytes still unread in the pipe while its exit is handled. The
// caller's writer is written in line by the copier (outSink.write), so
// this is a slow caller, nothing the engine does not already allow.
type gatedWriter struct {
	syncBuf
	once    sync.Once
	release func() bool
}

func (g *gatedWriter) Write(b []byte) (int, error) {
	g.once.Do(func() {
		tick := time.NewTicker(100 * time.Microsecond)
		defer tick.Stop()
		for deadline := time.Now().Add(10 * time.Second); !g.release() && time.Now().Before(deadline); <-tick.C {
		}
	})
	return g.syncBuf.Write(b)
}

// handoverBurst is what the foreground writes after "started": more than
// one copier read (32 KiB) and less than a pipe (64 KiB on Linux), so it
// is all in the pipe, unread, when the foreground exits with its copier
// held (leaderStdoutFits checks the pipe the engine made).
const handoverBurst = 56000

// burstFor is the burst a pipe of size bytes holds whole with room to
// spare (two pages, for writes that end mid-page), at most handoverBurst.
func burstFor(size int) int { return min(handoverBurst, size-2*4096) }

// pipeSize is the size of the pipe f is an end of (Linux, F_GETPIPE_SZ);
// 0 when it cannot say. Linux makes new pipes two pages once a user's
// pipes pass pipe-user-pages-soft (a loaded machine), so a burst can be
// too big for the very pipe the engine made.
func pipeSize(f *os.File) int {
	if runtime.GOOS != "linux" {
		return 0
	}
	const fGetPipeSz = 1032
	size, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), fGetPipeSz, 0)
	if e != 0 {
		return 0
	}
	return int(size)
}

// leaderStdoutFits says whether the pipe at pid's stdout holds burst
// whole. Where it does not, the foreground would block behind the held
// copier and never exit: the gate opens at once (the run is weaker, not
// wrong). Where it cannot say (no /proc), it trusts burst.
func leaderStdoutFits(pid, burst int) bool {
	f, err := os.OpenFile("/proc/"+strconv.Itoa(pid)+"/fd/1", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return true
	}
	defer f.Close()
	size := pipeSize(f)
	return size == 0 || burstFor(size) >= burst
}

// A KeepBackground exec's own output, written right before its exit, is
// all in its Stdout, none of it in the strays' ring, though the strays
// hold the pipe (no EOF marks the exit) and the copier is held up past
// the exit: the hand-over to the ring is at the exit, not at whenever the
// engine got round to it. What the stray writes after is the ring's.
func TestKeepBackgroundOutputWrittenBeforeTheExitIsTheExecsNotTheStraysRing(t *testing.T) {
	burst := handoverBurst
	if runtime.GOOS != "linux" {
		burst = 12000 // a fresh pipe's smallest buffer elsewhere (16 KiB on macOS)
	}
	e := engine()
	t.Cleanup(e.killAll)
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "G"), 0o600); err != nil {
		t.Fatal(err)
	}
	pidc := make(chan int, 1)
	lead := 0
	out := &gatedWriter{}
	// Released once the leader is reaped (gone from the process table):
	// the exit is being handled, and the bytes the copier has not read yet
	// are the ones a hand-over at the reap would miss.
	out.release = func() bool {
		if lead == 0 {
			lead = <-pidc
			if !leaderStdoutFits(lead, burst) {
				return true
			}
		}
		_, ok := procInfo(lead)
		return !ok
	}
	script := `( read x < G; echo LATER ) & echo started; head -c ` + strconv.Itoa(burst) + ` /dev/zero | tr '\0' x`
	p, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script}, Dir: dir,
		KeepBackground: true, OutputGrace: -1, Stdout: out})
	if err != nil {
		t.Fatal(err)
	}
	pidc <- p.(*localProc).lead.pid
	inTime(t, 15*time.Second, "the KeepBackground exec's Wait", func() { _, _ = p.Wait() })
	want := "started\n" + strings.Repeat("x", burst)
	if got := out.String(); got != want {
		t.Errorf("the exec's Stdout has %d bytes (%d x), want %d: lost %d of its own output to the hand-over",
			len(got), strings.Count(got, "x"), len(want), len(want)-len(got))
	}
	js := strayJobs(t, e, p.ID())
	if len(js) != 1 {
		t.Fatalf("stray jobs %+v", js)
	}
	f, err := os.OpenFile(filepath.Join(dir, "G"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("go\n")
	f.Close()
	var ring syncBuf
	h, err := e.Job(t.Context(), js[0].ID, 0, &ring)
	if err != nil {
		t.Fatal(err)
	}
	inTime(t, 10*time.Second, "the stray's LATER in its ring", func() { ring.waitFor("LATER\n") })
	if got := ring.String(); got != "LATER\n" {
		t.Errorf("the strays' ring %d bytes (%d x), want only the stray's LATER", len(got), strings.Count(got, "x"))
	}
	_ = h.Detach()
}

// Over the link the cut is the same: the far end writes the exec's
// Stdout stream in line from its copier, the hand-over finishes before
// the exec's Wait returns there, and the stream is closed only after
// that, so every byte the exec wrote before its exit is on the wire
// ahead of its end and in the caller's Stdout when its Wait returns.
func TestKeepBackgroundOutputWrittenBeforeTheExitArrivesWholeOverTheWire(t *testing.T) {
	l := newTreeLink(t, newPeerConfig(LinkOptions{}), newPeerConfig(LinkOptions{}))
	var out syncBuf
	burst := handoverBurst
	script := `( exec sleep 600 ) & echo started; head -c ` + strconv.Itoa(burst) + ` /dev/zero | tr '\0' x`
	p, err := l.r.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", script},
		KeepBackground: true, OutputGrace: -1, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	inTime(t, 15*time.Second, "the exec's Wait over the wire", func() { _, _ = p.Wait() })
	if got, want := out.String(), "started\n"+strings.Repeat("x", burst); got != want {
		t.Errorf("the exec's Stdout over the wire has %d bytes, want %d", len(got), len(want))
	}
	if err := l.local.Close(); err != nil {
		t.Fatal(err)
	}
}
