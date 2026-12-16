package fleet

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/isolation"
)

// A client drop through a fleet Manager (design §8, "Drop and close"): a
// client of a ServeHost serving the Manager whose link ends with a box
// still open is a DROP at the member, as it is for a client of the
// member's LocalHost served directly: the job is killed (job.drop-kill;
// Job is ErrGone), and the box stays for its orphan timer. A clean Close
// before the link ends is still a close: the job runs on. Each case runs
// against both servings, side by side, so the two cannot drift apart.

// droppable is a client of h over a pipe whose server end the test closes:
// the link ending under the client, as when the client process dies.
type droppable struct {
	rh  *isolation.RemoteHost
	end net.Conn
}

func serveDroppable(t *testing.T, h isolation.Host, id isolation.Identity) *droppable {
	t.Helper()
	a, b := net.Pipe()
	isolation.ServeHost(b, id, h, isolation.ServeHostConfig{})
	used := false
	dial := func(context.Context) (io.ReadWriteCloser, error) {
		if used {
			return nil, errors.New("test: one link only")
		}
		used = true
		return a, nil
	}
	rh, err := isolation.NewRemoteHost(t.Context(), dial, isolation.RemoteHostOptions{NoRedial: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rh.Close() })
	return &droppable{rh: rh, end: b}
}

// clientDropCase is one serving: the host a client is served, the Spec it
// acquires, and the member host's id for a box it was handed.
type clientDropCase struct {
	name  string
	host  isolation.Host
	spec  isolation.Spec
	inner func(id string) string
}

func clientDropCases(t *testing.T) (*hostWait, []clientDropCase) {
	t.Helper()
	f, att := staticFixture(t, nil)
	hw := newHostWait()
	tm := f.enroll(att, "s-1", memberOpt{pool: "s", fake: isolation.KindLandlock, onEvent: hw.add})
	viaManager := wipeSpec("")
	viaManager.Orphan = time.Hour
	direct := isolation.Spec{Kind: isolation.KindHost, Orphan: time.Hour, Env: testEnv}
	return hw, []clientDropCase{
		{name: "manager", host: f.m, spec: viaManager, inner: func(id string) string { return inner(t, id) }},
		{name: "local host", host: tm.host, spec: direct, inner: func(id string) string { return id }},
	}
}

var dropClient = isolation.Identity{ID: "alice", Kind: isolation.SecureKey}

// start acquires c's box through a droppable client and runs counter in
// it, returning the client, the box, the job and its member-side box id.
func (c clientDropCase) start(t *testing.T) (*droppable, isolation.Box, isolation.Process, string) {
	t.Helper()
	d := serveDroppable(t, c.host, dropClient)
	b, _, err := d.rh.Acquire(t.Context(), c.spec)
	if err != nil {
		t.Fatal(err)
	}
	var out lineBuf
	p, err := b.Exec(t.Context(), isolation.ExecSpec{Argv: counter, Background: true, Name: "counter", Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	out.waitLine(3)
	return d, b, p, c.inner(b.ID())
}

// reopen is the box again, from a new client of the same serving (an Open
// waits for a drop kill in progress to finish, so it never sees a job
// about to die).
func (c clientDropCase) reopen(t *testing.T, id string) isolation.Box {
	t.Helper()
	nb, err := serveDroppable(t, c.host, dropClient).rh.Open(t.Context(), id)
	if err != nil {
		t.Fatalf("the box after the link ended: %v", err)
	}
	t.Cleanup(func() { nb.Close() })
	return nb
}

func TestAClientDropThroughAManagerKillsTheJobAsADirectOneDoes(t *testing.T) {
	hw, cases := clientDropCases(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, b, p, in := c.start(t)
			d.end.Close() // the client's link ends with b open: a drop
			hw.waitFor(t, "job.drop-kill", in)
			hw.waitFor(t, "box.orphan", in)
			nb := c.reopen(t, b.ID())
			js, err := nb.Jobs(t.Context())
			if err != nil || len(js) != 1 || js[0].Exit == nil {
				t.Fatalf("the job after the drop: %+v %v (want it killed)", js, err)
			}
			if _, err := nb.Job(t.Context(), p.ID(), 0, nil); !errors.Is(err, isolation.ErrGone) {
				t.Errorf("Job after a drop kill: %v, want ErrGone", err)
			}
			if hw.has("box.release", in) {
				t.Error("the drop released the box: it waits for its orphan timer")
			}
		})
	}
}

func TestACleanCloseThroughAManagerKeepsTheJobAsADirectOneDoes(t *testing.T) {
	hw, cases := clientDropCases(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, b, p, in := c.start(t)
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			// box.orphan is recorded under the box's lock after the kill
			// decision, so once it is seen a drop kill, had there been one,
			// is already started, and the reopen below waits for it.
			hw.waitFor(t, "box.orphan", in)
			d.end.Close() // nothing left open on the link to drop
			nb := c.reopen(t, b.ID())
			js, err := nb.Jobs(t.Context())
			if err != nil || len(js) != 1 || js[0].Exit != nil {
				t.Fatalf("the job after a clean close: %+v %v (want it running)", js, err)
			}
			if hw.has("job.drop-kill", in) {
				t.Error("a close was taken as a drop")
			}
			var again lineBuf
			jp, err := nb.Job(t.Context(), p.ID(), 0, &again)
			if err != nil {
				t.Fatal(err)
			}
			_, seen := counted(t, again.String())
			again.waitLine(seen + 5) // still producing
			jp.Detach()
		})
	}
}
