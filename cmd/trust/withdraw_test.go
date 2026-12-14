package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iodesystems/agentkit/trust"
)

// interruptedWait runs `request run --wait` (plus extra) as the owner and
// cancels its ctx once it starts waiting: what Ctrl-C does, with no
// signal and no sleep.
func (w *cliWorld) interruptedWait(t *testing.T, script string, extra ...string) (int, string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(w.dir, "cfg-owner.key"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, errb bytes.Buffer
	a := &app{name: "trust", stdin: strings.NewReader(""), stdout: &out, stderr: &errb, ctx: ctx,
		onWait: func(trust.View) { cancel() }}
	args := append([]string{"request", "run", "--host", "target", "--as", "nobody", "--script", script, "--wait"}, extra...)
	return a.run(args), errb.String()
}

func (w *cliWorld) state(t *testing.T, id string) trust.State {
	t.Helper()
	_, out, _ := w.as(t, "owner.key", "", "status", "--json", id)
	var v trust.View
	json.Unmarshal([]byte(out), &v)
	return v.State
}

func TestAnInterruptedWaitWithdrawsOnlyTheRequestItFiled(t *testing.T) {
	w := newCLIWorld(t)
	if code, _, e := w.as(t, "owner.key", "correct horse\n\n", "unlock"); code != 0 {
		t.Fatal(code, e)
	}
	mk := func(name string) string {
		p := filepath.Join(w.dir, name)
		os.WriteFile(p, []byte("echo "+name+"\n"), 0o644)
		return p
	}
	idOf := func(e string) string {
		f := strings.Fields(e[strings.Index(e, "interrupted: "):])
		return f[2]
	}

	// Filed here: withdrawn, exit 7.
	code, e := w.interruptedWait(t, mk("a.sh"))
	if code != exitWithdrawn || !strings.Contains(e, "withdrawn") {
		t.Fatalf("%d %s", code, e)
	}
	if st := w.state(t, idOf(e)); st != trust.StateWithdrawn {
		t.Fatalf("%s", st)
	}

	// --keep: left waiting, exit 5.
	code, e = w.interruptedWait(t, mk("b.sh"), "--keep")
	if code != exitWaiting || !strings.Contains(e, "left waiting") {
		t.Fatalf("%d %s", code, e)
	}
	if st := w.state(t, idOf(e)); st != trust.StatePending {
		t.Fatalf("--keep: %s", st)
	}

	// Joined: an identical run was waiting already; never withdrawn.
	c := mk("c.sh")
	_, out, _ := w.as(t, "owner.key", "", "request", "run", "--host", "target", "--as", "nobody", "--script", c)
	first := strings.TrimSpace(out)
	code, e = w.interruptedWait(t, c)
	if code != exitWaiting || !strings.Contains(e, "joined") || idOf(e) != first {
		t.Fatalf("%d %s", code, e)
	}
	if st := w.state(t, first); st != trust.StatePending {
		t.Fatalf("a joined request was touched: %s", st)
	}

	// `trust withdraw ID` is the same call, by hand.
	if code, _, e := w.as(t, "owner.key", "", "withdraw", first); code != exitWithdrawn {
		t.Fatalf("%d %s", code, e)
	}
}

func TestRevokedAndWithdrawnHaveTheirExitCodes(t *testing.T) {
	if stateExit(trust.StateRevoked, false) != exitRejected || stateExit(trust.StateWithdrawn, false) != exitWithdrawn || exitWithdrawn != 7 {
		t.Fatal("exit codes")
	}
}
