package main

// queue_test.go: --drain and --watch. The queue is untrusted input, so
// each refusal is a test: a link, a name that is not an id, an oversize
// or foreign file, a directory, a FIFO, a replayed id. The watch is
// driven by a fake event source (a channel); no test sleeps.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/securelink"
	"github.com/iodesystems/agentkit/trust"
)

// newQueue makes a queue directory as the gateway's would be (the group's
// to add to, sticky, no world bits), owned by the test's user.
func newQueue(t *testing.T) string {
	t.Helper()
	q := filepath.Join(tdir(t), "queue")
	if err := os.Mkdir(q, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(q, 0o1730)
	return q
}

func put(t *testing.T, q, name, body string) string {
	t.Helper()
	p := filepath.Join(q, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func drainAll(t *testing.T, tg *target, q string, d execDeps) []execOutcome {
	t.Helper()
	var out []execOutcome
	if err := drainQueue(tg.cfg, q, d, func(o execOutcome) { out = append(out, o) }); err != nil {
		t.Fatal(err)
	}
	return out
}

func leftIn(t *testing.T, q string) []string {
	t.Helper()
	ents, _ := os.ReadDir(q)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// A good entry (empty, or holding its own id) runs through execGrant, is
// gone before the script starts, and the run is recorded as used.
func TestDrainRunsAGoodEntryAfterRemovingIt(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	a, b := tg.approved(t), tg.approved(t)
	put(t, q, a, "")
	put(t, q, b, b+"\n")
	tg.run = func(sp runSpec) trust.LiftResult {
		if _, err := os.Lstat(filepath.Join(q, sp.g.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("entry %s still queued while it runs: %v", sp.g.ID, err)
		}
		return trust.LiftResult{Stdout: "ok\n"}
	}
	out := drainAll(t, tg, q, tg.deps())
	if len(out) != 2 || out[0].State != "ok" || out[1].State != "ok" || tg.ran != 2 {
		t.Fatalf("%+v (ran %d)", out, tg.ran)
	}
	if left := leftIn(t, q); len(left) != 0 {
		t.Fatalf("left in the queue: %v", left)
	}
	used, _ := os.ReadFile(tg.cfg.Used)
	if !strings.Contains(string(used), a+" ") || !strings.Contains(string(used), b+" ") {
		t.Fatalf("used: %q", used)
	}
}

// Each kind of hostile entry is refused, removed (so a path unit is not
// retriggered by it), and runs nothing: a link to a file holding a real
// id (the file it names is untouched), a name that is not a grant id (an
// option, a path-ish name), an oversize file, a file holding another id,
// an empty directory, a FIFO. A non-empty directory cannot be removed: it
// is refused, left, and not descended into.
func TestDrainRefusesAndRemovesEveryHostileEntryAndRunsNothing(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	id := tg.approved(t)
	other := tg.approved(t)
	victim := filepath.Join(tdir(t), "victim")
	os.WriteFile(victim, []byte(id), 0o644)
	os.Symlink(victim, filepath.Join(q, id))
	put(t, q, "-rf", "")
	put(t, q, "not-an-id", "")
	put(t, q, ".."+strings.Repeat("a", 16), "")
	big := strings.Repeat("ab", 16)
	put(t, q, big, strings.Repeat("x", queueEntryMax+1))
	put(t, q, other, id)
	dirEntry := strings.Repeat("cd", 16)
	os.Mkdir(filepath.Join(q, dirEntry), 0o700)
	full := strings.Repeat("ef", 16)
	os.Mkdir(filepath.Join(q, full), 0o700)
	os.WriteFile(filepath.Join(q, full, strings.Repeat("ab", 16)), nil, 0o644)
	fifo := strings.Repeat("01", 16)
	if err := syscall.Mkfifo(filepath.Join(q, fifo), 0o644); err != nil {
		t.Fatal(err)
	}
	out := drainAll(t, tg, q, tg.deps())
	if tg.ran != 0 {
		t.Fatalf("ran %d", tg.ran)
	}
	want := map[string]string{
		id: "a link", `"-rf"`: "not a grant id", "not-an-id": "not a grant id", `"..`: "not a grant id",
		big: "at most", other: "other than its own id", dirEntry: "a directory", full: "left in the queue", fifo: "not a regular file",
	}
	for k, w := range want {
		found := false
		for _, o := range out {
			if o.ID == "" && o.State == "error" && strings.Contains(o.Error, k) && strings.Contains(o.Error, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("no refusal of %s with %q in %+v", k, w, out)
		}
	}
	if left := leftIn(t, q); len(left) != 1 || left[0] != full {
		t.Fatalf("left in the queue: %v", left)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != id {
		t.Fatalf("the link's target: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(q, full, strings.Repeat("ab", 16))); err != nil {
		t.Fatalf("a directory's contents were touched: %v", err)
	}
	if _, err := os.Stat(tg.cfg.Used); !os.IsNotExist(err) {
		t.Fatalf("a refused entry reached the used record: %v", err)
	}
}

// An id queued again after it ran is refused by the used record, the same
// gate a second `sudo trust exec ID` meets, even when trust (a replay of
// its answer) hands the claim out again.
func TestDrainRefusesAReplayedIDByTheUsedRecord(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	id := tg.approved(t)
	var first trust.RunClaim
	tg.claim = func(c trust.RunClaim) trust.RunClaim { first = c; return c }
	put(t, q, id, "")
	if out := drainAll(t, tg, q, tg.deps()); len(out) != 1 || out[0].State != "ok" {
		t.Fatalf("%+v", out)
	}
	replay := tg.deps()
	replay.dial = func(context.Context, trust.ExecConfig, securelink.Identity, trust.TrustKeys) (claimer, error) {
		return replayed{first}, nil
	}
	put(t, q, id, "")
	out := drainAll(t, tg, q, replay)
	if len(out) != 1 || out[0].State != "error" || !strings.Contains(out[0].Error, errUsed.Error()) || tg.ran != 1 {
		t.Fatalf("a replayed id: %+v (ran %d)", out, tg.ran)
	}
	if left := leftIn(t, q); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
}

// The directory itself: a link, one every user can write, one not the
// expected owner's, and (as root) any but exec-link.json's queue, or any
// at all when it names none.
func TestTheQueueDirectoryIsCheckedAndAsRootIsTheConfigsOnly(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	if _, err := queueDir(tg.cfg, q); err != nil {
		t.Fatal(err)
	}
	if _, err := queueDir(tg.cfg, "queue"); err == nil {
		t.Fatal("a relative queue")
	}
	alias := filepath.Join(tdir(t), "alias")
	os.Symlink(q, alias)
	if _, err := queueDir(tg.cfg, alias); err == nil || !strings.Contains(err.Error(), "a link") {
		t.Fatalf("a queue through a link: %v", err)
	}
	os.Chmod(q, 0o1777)
	if _, err := queueDir(tg.cfg, q); err == nil || !strings.Contains(err.Error(), "every user") {
		t.Fatalf("a world-writable queue: %v", err)
	}
	os.Chmod(q, 0o1730)
	expectedOwner = func() int { return os.Geteuid() + 1 }
	if _, err := queueDir(tg.cfg, q); err == nil || !strings.Contains(err.Error(), "not owned") {
		t.Fatalf("a queue of another owner: %v", err)
	}
	expectedOwner = os.Geteuid
	geteuid = func() int { return 0 }
	defer func() { geteuid = os.Geteuid }()
	if _, err := queueDir(tg.cfg, q); err == nil || !strings.Contains(err.Error(), "names none") {
		t.Fatalf("as root with no queue configured: %v", err)
	}
	tg.cfg.Queue = filepath.Join(tdir(t), "the-queue")
	if _, err := queueDir(tg.cfg, q); err == nil || !strings.Contains(err.Error(), "only") {
		t.Fatalf("as root, another directory: %v", err)
	}
	tg.cfg.Queue = q + "/"
	if _, err := queueDir(tg.cfg, q); err != nil {
		t.Fatalf("as root, the configured queue: %v", err)
	}
}

// fakeEvents is a watch driven by the test: a send is "the directory
// changed", a close is "the watch is gone".
type fakeEvents struct {
	ch     chan struct{}
	closed bool
}

func (f *fakeEvents) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case _, ok := <-f.ch:
		if !ok {
			return errors.New("the watch is gone")
		}
		return nil
	}
}

func (f *fakeEvents) Close() error { f.closed = true; return nil }

// --watch drains at start, again on each event, stops cleanly when ctx
// ends, and fails when the watch does.
func TestWatchDrainsAtStartAndOnEachEventUntilStopped(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	a := tg.approved(t)
	put(t, q, a, "")
	ev := &fakeEvents{ch: make(chan struct{})}
	outs := make(chan execOutcome, 16)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- watchQueue(ctx, tg.cfg, q, tg.deps(), ev, func(o execOutcome) { outs <- o })
	}()
	if o := <-outs; o.ID != a || o.State != "ok" {
		t.Fatalf("the first drain: %+v", o)
	}
	b := tg.approved(t)
	put(t, q, b, "")
	ev.ch <- struct{}{} // taken by Wait: the drain after it sees b (or the one before did)
	if o := <-outs; o.ID != b || o.State != "ok" {
		t.Fatalf("after the event: %+v", o)
	}
	cancel()
	if err := <-done; err != nil || !ev.closed {
		t.Fatalf("stopped: %v (closed %v)", err, ev.closed)
	}

	ev2 := &fakeEvents{ch: make(chan struct{})}
	close(ev2.ch)
	if err := watchQueue(t.Context(), tg.cfg, q, tg.deps(), ev2, func(execOutcome) {}); err == nil {
		t.Fatal("a watch that is gone did not end --watch")
	}
}

// The poll waits for its timer (a channel here) or ctx.
func TestPollEventsWaitForTheTimerOrTheContext(t *testing.T) {
	tick := make(chan time.Time, 1)
	p := pollEvents{every: time.Hour, after: func(d time.Duration) <-chan time.Time {
		if d != time.Hour {
			t.Errorf("interval %s", d)
		}
		return tick
	}}
	tick <- time.Time{}
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Through the CLI: --drain with --json prints one object a line, exits 0
// though an entry was refused; --drain with an ID or with --init is a
// usage error; a refused queue exits 2.
func TestExecDrainCLIPrintsOneOutcomeALine(t *testing.T) {
	tg := newTarget(t)
	q := newQueue(t)
	id := tg.approved(t)
	put(t, q, id, "")
	put(t, q, "nope", "")
	cb, _ := json.Marshal(tg.cfg)
	cfgPath := filepath.Join(tdir(t), "exec-link.json")
	os.WriteFile(cfgPath, cb, 0o644)
	d := tg.deps()
	code, out, e := runApp(t, &d, "exec", "--config", cfgPath, "--json", "--drain", q)
	if code != 0 {
		t.Fatal(code, e)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%q", out)
	}
	var o1, o2 execOutcome
	if json.Unmarshal([]byte(lines[0]), &o1) != nil || json.Unmarshal([]byte(lines[1]), &o2) != nil {
		t.Fatalf("%q", out)
	}
	if o1.ID != id || o1.State != "ok" || o2.ID != "" || !strings.Contains(o2.Error, `"nope"`) {
		t.Fatalf("%+v %+v", o1, o2)
	}
	put(t, q, "nope", "")
	if code, _, e := runApp(t, &d, "exec", "--config", cfgPath, "--drain", q); code != 0 || !strings.Contains(e, `trust exec: queue entry "nope": refused: not a grant id`) {
		t.Fatalf("text: %d %q", code, e)
	}
	if code, _, _ := runApp(t, &d, "exec", "--config", cfgPath, "--drain", q, id); code != exitError {
		t.Fatalf("--drain with an ID: %d", code)
	}
	if code, _, _ := runApp(t, &d, "exec", "--config", cfgPath, "--drain", q, "--init"); code != exitError {
		t.Fatalf("--drain with --init: %d", code)
	}
	os.Chmod(q, 0o777)
	if code, _, e := runApp(t, &d, "exec", "--config", cfgPath, "--drain", q); code != exitError || !strings.Contains(e, "every user") {
		t.Fatalf("a world-writable queue: %d %s", code, e)
	}
}
