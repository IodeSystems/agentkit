package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/trust"
)

// waited is how long a view was given (expires - created).
func waited(t *testing.T, v trust.View) time.Duration {
	t.Helper()
	c, err1 := time.Parse(time.RFC3339, v.Created)
	e, err2 := time.Parse(time.RFC3339, v.Expires)
	if err1 != nil || err2 != nil {
		t.Fatalf("%q %q", v.Created, v.Expires)
	}
	return e.Sub(c)
}

// --expires-in reaches trust as the ask; past the cap the CLI says so
// and files nothing; a wait that is not positive never leaves the CLI.
func TestExpiresInIsAskedRefusedPastTheCapAndExtendIsTheOwners(t *testing.T) {
	w := newCLIWorld(t)
	if code, _, e := w.as(t, "owner.key", "correct horse\n\n", "unlock"); code != 0 {
		t.Fatal(code, e)
	}
	script := filepath.Join(w.dir, "s.sh")
	os.WriteFile(script, []byte("true\n"), 0o644)
	run := func(extra ...string) (int, string, string) {
		return w.as(t, "owner.key", "", append([]string{"request", "run", "--host", "target", "--as", "nobody", "--script", script, "--json"}, extra...)...)
	}
	code, out, e := run("--expires-in", "5m")
	var v trust.View
	if code != exitWaiting || json.Unmarshal([]byte(out), &v) != nil || waited(t, v) != 5*time.Minute { // filed: pending, 5
		t.Fatalf("%d %s %s", code, out, e)
	}
	if code, _, e := run("--expires-in", "31m"); code != exitError || !strings.Contains(e, "at most 30m") {
		t.Fatalf("past the run cap: %d %s", code, e)
	}
	for _, bad := range []string{"0", "-5m", "3x"} {
		if code, _, _ := run("--expires-in", bad); code != exitError {
			t.Fatalf("--expires-in %s: %d", bad, code)
		}
	}

	// An enrollment asks for 2 days; the owner extends it to 5 from now,
	// not past its 7-day cap; a host is no owner.
	if code, _, e := w.as(t, "target.key", "", "enroll", "--name", "target", "--expires-in", "2d"); code != 0 || !strings.Contains(e, "waits until") {
		t.Fatal(code, e)
	}
	_, out, _ = w.as(t, "owner.key", "", "pending", "--json")
	var pend []trust.View
	json.Unmarshal([]byte(out), &pend)
	var enr trust.View
	for _, p := range pend {
		if p.Kind == trust.KindEnroll {
			enr = p
		}
	}
	if enr.ID == "" || waited(t, enr) != 48*time.Hour {
		t.Fatalf("%s", out)
	}
	if code, _, e := w.as(t, "owner.key", "", "extend", enr.ID, "5d"); code != 0 || !strings.Contains(e, "pending until") {
		t.Fatalf("extend: %d %s", code, e)
	}
	if code, _, e := w.as(t, "owner.key", "", "extend", enr.ID, "8d"); code == 0 || !strings.Contains(e, "at most") {
		t.Fatalf("extend past the cap: %d %s", code, e)
	}
	if code, _, e := w.as(t, "target.key", "", "extend", enr.ID, "6d"); code == 0 {
		t.Fatalf("the requester extended its own enrollment: %s", e)
	}
	_, out, _ = w.as(t, "owner.key", "", "pending", "--json")
	json.Unmarshal([]byte(out), &pend)
	for _, p := range pend {
		if p.ID == enr.ID && !(waited(t, p) >= 5*24*time.Hour && waited(t, p) <= 5*24*time.Hour+time.Minute) {
			t.Fatalf("after the extend it waits %v from filing", waited(t, p))
		}
	}
}
