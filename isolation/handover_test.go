package isolation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// plainHost is a LocalHost for host boxes (no bwrap needed), with events.
func plainHost(t *testing.T) (*LocalHost, *hostEvents) {
	t.Helper()
	evs := newHostEvents()
	h, err := NewLocalHost(LocalHostConfig{AgentPath: agentPath(t), OnEvent: evs.add, Orphan: time.Hour, ScratchDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, evs
}

var plainSpec = Spec{Kind: KindHost, Env: []string{"PATH=/usr/bin:/bin"}}

// A handover that is thawed (the exec failed) gives the box back to this
// process with its job untouched: the same process (one pid in every
// line) and its whole output in the ring, read again from offset 0 with
// no gap, and the job still writing after. The link's drop during the
// handover killed nothing, though the box has no Reattach: the links end
// because the process is replaced, not because a caller went away.
func TestAThawedHandoverKeepsTheJobAndItsWholeOutput(t *testing.T) {
	h, evs := plainHost(t)
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	waitLines(&out, 5)
	id, job := b.ID(), p.ID()
	if err := h.CanHandOver(); err != nil {
		t.Fatalf("a host box with a job: %v", err)
	}
	if err := h.BeginHandover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.Acquire(t.Context(), plainSpec); !errors.Is(err, ErrDraining) {
		t.Fatalf("an Acquire during a handover: %v, want ErrDraining", err)
	}
	l.drop()
	ho, err := h.Handover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(ho.Boxes) != 1 || ho.Boxes[0].ID != id || len(ho.Boxes[0].Driver) == 0 {
		t.Fatalf("handover: %+v", ho.Boxes)
	}
	enc, err := json.Marshal(ho)
	if err != nil {
		t.Fatalf("a handover must be JSON: %v", err)
	}
	var back Handover
	if err := json.Unmarshal(enc, &back); err != nil || len(back.Boxes) != 1 {
		t.Fatalf("a handover's JSON: %v", err)
	}
	h.mu.Lock()
	want := h.boxes[id]
	h.mu.Unlock()
	if back.Boxes[0].Mem != want.mem || back.Boxes[0].DiskScratch != want.diskScratch {
		t.Fatalf("the box's media across the handover: %+v %q, want %+v %q", back.Boxes[0].Mem, back.Boxes[0].DiskScratch, want.mem, want.diskScratch)
	}
	if err := h.Thaw(ho); err != nil {
		t.Fatal(err)
	}
	if evs.has("job.drop-kill", id) {
		t.Fatal("the handover's drop killed a job")
	}
	rh2 := remoteHost(t, l, RemoteHostOptions{As: "session-a"})
	b2, err := rh2.Open(t.Context(), id)
	if err != nil {
		t.Fatalf("the box after the thaw: %v", err)
	}
	defer b2.Close()
	var again syncBuf
	if _, err := b2.Job(t.Context(), job, 0, &again); err != nil {
		t.Fatalf("the job after the thaw: %v", err)
	}
	_, seen := counted(t, out.String())
	waitLines(&again, seen+20) // still running, and all of it is there
	pid1, _ := counted(t, out.String())
	pid2, n := counted(t, again.String())
	if pid1 != pid2 || n < seen+20 {
		t.Fatalf("after the thaw: pid %s (was %s), %d lines (had %d)", pid2, pid1, n, seen)
	}
	// And the host serves on: a new box.
	b3, _, err := rh2.Acquire(t.Context(), plainSpec)
	if err != nil {
		t.Fatalf("an Acquire after the thaw: %v", err)
	}
	if code, _ := runSh(t, b3, "true"); code != 0 {
		t.Fatalf("a new box after the thaw: exit %d", code)
	}
}

func runSh(t *testing.T, sc Scope, sh string) (int, string) {
	t.Helper()
	var o bytes.Buffer
	p, err := sc.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", sh}, Stdout: &o})
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return st.Code, o.String()
}

// A frozen link hands on the bytes its reader had of a frame not yet
// whole: the successor's reader starts with them, so a frame the far end
// was writing across the freeze arrives whole, once.
func TestAFrozenLinkHandsOnThePartOfAFrameItRead(t *testing.T) {
	ar, bw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	br, aw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer bw.Close()
	defer br.Close()
	link := &notifyLink{pipeLink: &pipeLink{r: ar, w: aw}, read: make(chan int, 16)}
	got := make(chan string, 4)
	h := func(ctx context.Context, p *Peer, method string, params json.RawMessage) (any, error) {
		got <- method + " " + string(params)
		return nil, nil
	}
	p := newPeer(link, true, "client", Identity{}, h, newPeerConfig(LinkOptions{}))
	if _, err := bw.Write([]byte(`{"jsonrpc":"2.0","method":"x.first","params":{"n":1}}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if g := <-got; g != `x.first {"n":1}` {
		t.Fatalf("first: %s", g)
	}
	<-link.read
	half := `{"jsonrpc":"2.0","method":"x.second","params":{"n":`
	if _, err := bw.Write([]byte(half)); err != nil {
		t.Fatal(err)
	}
	if n := <-link.read; n != len(half) { // the reader holds it, unparsed
		t.Fatalf("read %d of %d", n, len(half))
	}
	ls, err := p.freeze(link)
	if err != nil {
		t.Fatal(err)
	}
	if string(ls.Carry) != half {
		t.Fatalf("carry %q, want %q", ls.Carry, half)
	}
	if err := p.write(&frame{Method: "after"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("a write after the freeze: %v", err)
	}
	p.retire()
	q := resumePeer(link, ls, h)
	defer q.Close()
	if _, err := bw.Write([]byte(`2}}` + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case g := <-got:
		if g != `x.second {"n":2}` {
			t.Fatalf("the frame across the freeze: %s", g)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the frame written across the freeze never arrived whole")
	}
	if q.nextID.Load() != p.nextID.Load() {
		t.Fatalf("the call ids restart: %d after %d", q.nextID.Load(), p.nextID.Load())
	}
	if err := q.Notify("y.after", nil); err != nil {
		t.Fatalf("the successor writes: %v", err)
	}
	line := make([]byte, 64)
	n, _ := br.Read(line)
	if !bytes.Contains(line[:n], []byte(`"y.after"`)) {
		t.Fatalf("the far end read %q", line[:n])
	}
}

// notifyLink tells each read's byte count: a test knows the reader took
// what was written.
type notifyLink struct {
	*pipeLink
	read chan int
}

func (l *notifyLink) Read(b []byte) (int, error) {
	n, err := l.pipeLink.Read(b)
	if n > 0 {
		l.read <- n
	}
	return n, err
}

// upgrade-check is answered by MaybeServeBoxAgent: one JSON line with
// the version, this platform, and the binary's hash of its own file.
func TestUpgradeCheckSaysItsVersionPlatformAndOwnHash(t *testing.T) {
	self := agentPath(t)
	c, err := RunUpgradeCheck(t.Context(), self, append(os.Environ(), maybeServeEnv+"=1"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hs := sha256.New()
	if _, err := io.Copy(hs, f); err != nil {
		t.Fatal(err)
	}
	if c.OS != runtime.GOOS || c.Arch != runtime.GOARCH || c.SHA256 != hex.EncodeToString(hs.Sum(nil)) || c.Version != AgentVersion() {
		t.Fatalf("upgrade-check: %+v", c)
	}
	// A binary that is not one (no such mode) fails it.
	if _, err := RunUpgradeCheck(t.Context(), "/bin/sh", nil); err == nil {
		t.Fatal("/bin/sh passed upgrade-check")
	}
}

// The watchdog: a record not Done by its deadline has the old binary put
// back and a hung image (Kill: an exec in place) killed; a Done record,
// or none, is left alone and nothing is killed.
func TestTheWatchdogRestoresTheOldBinaryAtItsDeadlineAndOnlyThen(t *testing.T) {
	dir := t.TempDir()
	bin, old := filepath.Join(dir, "member"), filepath.Join(dir, ".member.old")
	rec := filepath.Join(dir, ".member.upgrade")
	write := func(w UpgradeWatch) {
		b, _ := json.Marshal(map[string]any{"pid": w.Pid, "kill": w.Kill, "binary": w.Binary, "backup": w.Backup,
			"watch_deadline": w.Deadline, "done": w.Done, "member_field": "kept"})
		if err := os.WriteFile(rec, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(bin, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	past := func() time.Time { return time.Now().Add(time.Hour) }
	var killed []int
	kill := func(pid int) error { killed = append(killed, pid); return nil }

	write(UpgradeWatch{Pid: 4242, Kill: true, Binary: bin, Backup: old, Deadline: time.Now(), Done: true})
	if err := serveUpgradeWatch(rec, past, kill); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "new" || len(killed) != 0 {
		t.Fatalf("a Done record: binary %q, killed %v", b, killed)
	}

	write(UpgradeWatch{Pid: 4242, Kill: true, Binary: bin, Backup: old, Deadline: time.Now()})
	if err := serveUpgradeWatch(rec, past, kill); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "old" {
		t.Fatalf("past the deadline the binary is %q, want the old one back", b)
	}
	if len(killed) != 1 || killed[0] != 4242 {
		t.Fatalf("a hung image in place: killed %v", killed)
	}
	w, err := ReadUpgradeWatch(rec)
	if err != nil || !w.Restored {
		t.Fatalf("the record after: %+v %v", w, err)
	}
	if b, _ := os.ReadFile(rec); !bytes.Contains(b, []byte(`"member_field":"kept"`)) {
		t.Fatalf("the watchdog dropped the member's fields: %s", b)
	}
	_ = os.Remove(rec)
	if err := serveUpgradeWatch(rec, past, kill); err != nil {
		t.Fatalf("no record (the member came back): %v", err)
	}
}

func TestRunUpgradeCheckRefusesARelativePath(t *testing.T) {
	if _, err := RunUpgradeCheck(t.Context(), "box-agent", nil); err == nil {
		t.Fatal("a relative path ran")
	}
}

// What cannot be carried is refused before anything changes, each named:
// a workspace still starting, a lease whose provider cannot re-bind its
// grant in a successor, a resource acquire still queued, a resource whose
// expiry has begun. A grant with nothing to give back (no Release) needs no
// adopter, and a lease provider that is a LeaseAdopter is carried.
func TestWhatAHandoverCannotCarryIsRefusedByName(t *testing.T) {
	h, _ := plainHost(t)
	h.leases = map[string]LeaseProvider{"plain": plainLeases{}, "adopts": adoptingLeases{}}
	st := &Started{handover: func() (*driverHandover, error) { return nil, errors.New("not reached") }}
	newBox := func() *localBox {
		return &localBox{h: h, id: "box-x", spec: plainSpec, st: st, res: newBoxResHost(),
			ws: map[string]*hostWorkspace{}, wsPending: map[string]bool{}}
	}
	release := func(context.Context) error { return nil }
	withGrant := func(b *localBox, provider string, rel func(context.Context) error) {
		w := &hostWorkspace{b: b, spec: WorkspaceSpec{Name: "w", Owner: "o"},
			held: heldGrants{gs: []*Grant{{ID: "g1", Name: "db", Provider: provider, Release: rel}}, at: []time.Time{time.Now()}}}
		b.ws["w"], b.wsOrder = w, append(b.wsOrder, w)
	}
	cases := []struct {
		name, want string
		mod        func(*localBox)
	}{
		{"nothing", "", func(*localBox) {}},
		{"a workspace starting", "workspace starting", func(b *localBox) { b.wsPending["w"] = true }},
		{"a lease with no adopter", `lease db: provider "plain" cannot adopt`, func(b *localBox) { withGrant(b, "plain", release) }},
		{"a grant with nothing to give back", "", func(b *localBox) { withGrant(b, "plain", nil) }},
		{"a lease whose provider adopts", "", func(b *localBox) { withGrant(b, "adopts", release) }},
		{"a queued acquire", "resource pg: an acquire is queued", func(b *localBox) { b.res.pending["pg"] = &resWaiter{} }},
		{"an expiry begun", "resource pg: its expiry has begun", func(b *localBox) {
			hr := &heldRes{name: "pg", expiring: true}
			b.res.held["pg"], b.res.order = hr, []*heldRes{hr}
		}},
		{"a release running", "resource pg: an acquire, release or clean is running", func(b *localBox) {
			b.res.lock("pg")() // made, then
			b.res.locks["pg"].Lock()
		}},
	}
	for _, c := range cases {
		b := newBox()
		c.mod(b)
		err := h.handoverRefusal(b, true)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want a refusal naming %q", c.name, err, c.want)
		}
	}
}

type plainLeases struct{}

func (plainLeases) Name() string { return "plain" }
func (plainLeases) Acquire(context.Context, LeaseRequest) (*Grant, error) {
	return nil, errors.New("not here")
}

type adoptingLeases struct{ plainLeases }

func (adoptingLeases) Name() string { return "adopts" }
func (adoptingLeases) AdoptGrant(context.Context, Grant) (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}
