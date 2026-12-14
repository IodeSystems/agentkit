package isolation

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOnlyABoxsFirstProcessQuiesces(t *testing.T) {
	for _, c := range []struct {
		pid, ppid int
		ok        bool
	}{{1, 0, true}, {2, 1, true}, {2, 5, false}, {3, 1, false}, {4242, 1, false}, {os.Getpid(), os.Getppid(), false}} {
		if boxFirstProcess(c.pid, c.ppid) != c.ok {
			t.Errorf("pid %d ppid %d: want %v", c.pid, c.ppid, c.ok)
		}
	}
	if err := quiesceBox(true); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("the test process (not a box's first) quiesced: %v", err)
	}
}

// box.quiesce stops every other process in a bwrap box and continues them:
// what holds a box still while Release reads its changes.
func TestQuiesceStopsAndContinuesTheBoxsProcesses(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	b := acquire(t, h, Spec{Network: NetNone})
	defer h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{Discard: true})
	// setsid: the job's own group is killed when the job ends, so the job
	// waits until the loop has left it (it wrote its pid).
	pid := strings.TrimSpace(runIn(t, b, escapee("while :; do :; done")))
	if pid == "" {
		t.Fatal("no loop pid")
	}
	sc := h.box(b.ID()).scope
	if err := sc.quiesce(t.Context(), true); err != nil {
		t.Fatalf("quiesce in a bwrap box: %v", err)
	}
	// Polled in the box (a new exec runs: it was started after the stop),
	// until the state is want or a bound of reads.
	state := func(want string) string {
		return strings.TrimSpace(runIn(t, b, `i=0; while [ $i -lt 5000 ]; do s=$(sed -n 's/^State:\t\(.\).*/\1/p' /proc/`+pid+`/status 2>/dev/null); [ "$s" = "`+want+`" ] && break; i=$((i+1)); done; echo "$s"`))
	}
	if s := state("T"); s != "T" {
		t.Errorf("after the stop the loop is %q, want T", s)
	}
	if err := sc.quiesce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if s := state("R"); s == "T" {
		t.Error("after the continue the loop is still stopped")
	}
}

// The review's H3: a box that stops its own agent (kill -STOP, same uid,
// same pid namespace) hung Release(Apply) forever, and the box was never
// killed. The read has a deadline; past it the box is released anyway and
// the report names the tree whose changes were lost.
func TestReleaseOfABoxThatStoppedItsAgentReturnsAndReleasesIt(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	work := t.TempDir()
	b := acquire(t, h, Spec{Network: NetNone, Mounts: []Mount{{Src: work, RW: true}}})
	dir := filepath.Join(work, "tree")
	if err := b.PushTree(t.Context(), dir, tarOf(t, map[string]string{"a": "1"}, nil)); err != nil {
		t.Fatal(err)
	}
	trigger, done := filepath.Join(work, "go"), filepath.Join(work, "done")
	for _, p := range []string{trigger, done} {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The agent is the exec's parent. The stopper waits on a FIFO the test
	// writes, stops the agent, and says so on another.
	runIn(t, b, "echo changed > "+dir+"/a; export A=$PPID; "+escapee("read x < "+trigger+"; kill -STOP $A; echo stopped > "+done))
	if err := os.WriteFile(trigger, []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(done); err != nil || !strings.Contains(string(b), "stopped") {
		t.Fatalf("the stopper: %q %v", b, err)
	}
	var rep CleanupReport
	var err error
	applied := false
	returnsWithin(t, 60*time.Second, "Release of a box with a stopped agent", func() {
		rep, err = h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{ApplyTimeout: 2 * time.Second,
			Apply: func(TreeRef, io.Reader, []string) error { applied = true; return nil }})
	})
	if err == nil || len(rep.ChangesLost) != 1 || !strings.Contains(rep.ChangesLost[0], dir) {
		t.Errorf("err %v, lost %q: want the tree named", err, rep.ChangesLost)
	}
	if applied {
		t.Error("Apply ran on changes that were never read")
	}
	if bs, _ := h.List(WithIdentity(t.Context(), me), ListOptions{}); len(bs) != 0 {
		t.Errorf("the box outlived its Release: %+v", bs)
	}
}

// escapee is a script that starts body in a session of its own, out of the
// job's group (killed when the job ends), and returns once it is out,
// printing its pid.
func escapee(body string) string {
	return `f=$(mktemp); setsid sh -c 'echo $$ > '$f'; ` + body + `' </dev/null >/dev/null 2>&1 & while [ ! -s $f ]; do :; done; cat $f; rm -f $f`
}
