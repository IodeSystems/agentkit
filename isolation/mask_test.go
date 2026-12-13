package isolation

// Where isolation applies masking (mask.go): which streams, listings and
// events, with which set. The algorithm's own rules (forms, overlaps,
// write boundaries) are pinned in agentkit/secretmask.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iodesystems/agentkit/secretmask"
)

// genSecret is a fresh value per call: never a real secret in a test.
func genSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "gen-" + hex.EncodeToString(b) // 28 bytes: 28 % 3 != 0
}

// TestASecretIsMaskedAcrossAWriteBoundary is the design's (§9): a pipe
// read can end anywhere in a value, so every split point is tried, on a
// sink that is a job's (the ring) with a live writer.
func TestASecretIsMaskedAcrossAWriteBoundary(t *testing.T) {
	v := genSecret(t)
	m := secretmask.New([]string{v})
	msg := "before " + v + " after\n"
	want := m.String(msg)
	for cut := 1; cut < len(msg); cut++ {
		var out bytes.Buffer
		s := &outSink{stdout: &out, cap: 1 << 16, ring: []byte{}}
		s.setMasker(m)
		s.write(1, []byte(msg[:cut]))
		s.write(1, []byte(msg[cut:]))
		s.finish()
		if out.String() != want || string(s.ring) != want || strings.Contains(want, v) {
			t.Fatalf("cut at %d: writer %q, ring %q", cut, out.String(), s.ring)
		}
	}
}

func TestAHeldPrefixThatIsNotASecretIsWrittenAtTheEnd(t *testing.T) {
	v := genSecret(t)
	var out bytes.Buffer
	s := &outSink{stdout: &out, cap: 1 << 16}
	s.setMasker(secretmask.New([]string{v}))
	s.write(1, []byte("tail "+v[:5]))
	if strings.Contains(out.String(), v[:5]) {
		t.Fatalf("a possible start of a secret was written before it was known: %q", out.String())
	}
	s.finish()
	if out.String() != "tail "+v[:5] {
		t.Errorf("the stream's end lost its carry-over: %q", out.String())
	}
}

// M2: finish flushed a held prefix as final, and a straggler's later
// write (a setsid child past OutputGrace) went through on its own: the
// caller saw prefix + suffix, the whole value.
func TestAWriteAfterTheSinkFinishedIsDropped(t *testing.T) {
	v := genSecret(t)
	var out bytes.Buffer
	s := &outSink{stdout: &out, cap: 1 << 16, ring: []byte{}}
	s.setMasker(secretmask.New([]string{v}))
	s.write(1, []byte("x "+v[:10]))
	s.finish()
	s.write(1, []byte(v[10:]+"\n"))
	if strings.Contains(out.String()+string(s.ring), v[10:]) {
		t.Errorf("a write after finish reached the caller: writer %q, ring %q", out.String(), s.ring)
	}
}

// H1: masks were per exec, so a value exec A wrote to the box's disk came
// back in clear when exec B, which never had it, printed the file.
func TestAValueAnotherExecDeliveredIsMaskedInThisExecsOutput(t *testing.T) {
	s := pathScope(t, "")
	v := genSecret(t)
	f := filepath.Join(t.TempDir(), "dotenv")
	run(t, s.exec, ExecSpec{Argv: []string{"sh", "-c", `printf 'TOKEN=%s\n' "$T" > "$0"`, f}, Secrets: []string{"T=" + v}})
	_, out, _ := run(t, s.exec, ExecSpec{Argv: []string{"cat", f}})
	if strings.Contains(out, v) || out != "TOKEN=***\n" {
		t.Errorf("exec B printed exec A's secret: %q", out)
	}
	// And an exec already running when another delivers its value.
	w := genSecret(t)
	g := filepath.Join(t.TempDir(), "late")
	pr, pw := io.Pipe()
	var late syncBuf
	p, err := s.exec.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `read x; cat "$0"`, g}, Stdin: pr, Stdout: &late})
	if err != nil {
		t.Fatal(err)
	}
	run(t, s.exec, ExecSpec{Argv: []string{"sh", "-c", `printf %s "$T" > "$0"`, g}, Secrets: []string{"T=" + w}})
	_, _ = pw.Write([]byte("go\n"))
	pw.Close()
	p.Wait()
	if strings.Contains(late.String(), w) || late.String() != maskWith {
		t.Errorf("a running exec printed a value delivered after it started: %q", late.String())
	}
}

// H1: a workspace's execs had the box's and the grant's values but not
// another exec's; the box's own execs never had a grant's.
func TestAWorkspaceExecMasksValuesTheBoxsOtherExecsDelivered(t *testing.T) {
	d := registerProc(t, false)
	db := fakeLeases{name: "db", log: &leaseLog{}, grant: func(LeaseRequest) (*Grant, error) {
		return &Grant{Secrets: []string{"PGPASSWORD=grant-" + strings.Repeat("q", 12)}}, nil
	}}
	h, _ := procHost(t, d, db)
	rh := serveOver(t, h)
	b, _, err := rh.Acquire(t.Context(), procSpec(d, "", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Release(t.Context(), b.ID(), ReleaseOptions{Discard: true})
	w, err := b.Workspace(t.Context(), WorkspaceSpec{Name: "w", Owner: "o", Leases: []Lease{{Name: "db", Provider: "db", Mode: Fork}}})
	if err != nil {
		t.Fatal(err)
	}
	v := genSecret(t)
	f := filepath.Join(t.TempDir(), "dotenv")
	var o1, o2, o3 syncBuf
	p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `printf %s "$T" > "$0"`, f}, Secrets: []string{"T=" + v}, Stdout: &o1})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if p, err = w.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `cat "$0"; echo; echo "$PGPASSWORD" > "$0.pg"`, f}, Stdout: &o2}); err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if p, err = b.Exec(t.Context(), ExecSpec{Argv: []string{"cat", f + ".pg"}, Stdout: &o3}); err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if strings.Contains(o2.String(), v) || !strings.Contains(o2.String(), maskWith) {
		t.Errorf("the workspace exec printed the box exec's secret: %q", o2.String())
	}
	if strings.Contains(o3.String(), "grant-q") || !strings.Contains(o3.String(), maskWith) {
		t.Errorf("the box exec printed the grant's secret: %q", o3.String())
	}
}

// H3, end to end: a file secret's trailing newline, and a PEM on a pty.
func TestATrimmedValueAndAPtysCRLFFormAreMaskedInAnExec(t *testing.T) {
	e := engine()
	v := genSecret(t)
	_, out, _ := run(t, e, ExecSpec{Argv: []string{"sh", "-c", `x=$(printf %s "$T"); echo "Bearer $x"`}, Secrets: []string{"T=" + v + "\n"}})
	if strings.Contains(out, v) {
		t.Errorf("the $(...)-trimmed value came through: %q", out)
	}
	body := "MII" + genSecret(t)
	pem := "-----BEGIN KEY-----\n" + body + "\n-----END KEY-----\n"
	var pout syncBuf
	p, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", `printf %s "$K"`}, Secrets: []string{"K=" + pem}, Pty: &PtySize{Rows: 24, Cols: 80}, Stdout: &pout})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait()
	if strings.Contains(pout.String(), body) {
		t.Errorf("the pty's output carries the key body: %q", pout.String())
	}
}

// H2: a stray's argv is read from /proc, where its exec's values are
// expanded; Jobs returned it as it was.
func TestAStraysArgvInJobsIsMasked(t *testing.T) {
	e := engine()
	t.Cleanup(e.killAll)
	v := genSecret(t)
	p, _, _ := keepExec(t, e, "/", `sh -c "sleep 300; : $T" & echo started`, func(s *ExecSpec) { s.Secrets = []string{"T=" + v} })
	var js []JobInfo
	if !waitFor(10*time.Second, func() bool { js = strayJobs(t, e, p.ID()); return len(js) > 0 }) {
		t.Fatal("no stray adopted")
	}
	for _, j := range js {
		if strings.Contains(strings.Join(j.Argv, " ")+j.Name, v) {
			t.Errorf("Jobs lists the secret in a stray: %q", j.Argv)
		}
	}
}

func TestAJobsArgvAndNameAreMaskedInJobs(t *testing.T) {
	e := engine()
	t.Cleanup(e.killAll)
	v := genSecret(t)
	p, err := e.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "sleep 300 # " + v}, Name: "job-" + v, Secrets: []string{"T=" + v}, Background: true, NoMask: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Signal(9)
	js, _ := e.Jobs(t.Context())
	for _, j := range js {
		if strings.Contains(strings.Join(j.Argv, " ")+j.Name, v) {
			t.Errorf("Jobs: %+v", j)
		}
	}
}

// H2: the host's job.drop-kill (to OnEvent) carried the Job as Jobs
// listed it: argv and name in clear.
func TestAJobDropKillEventToOnEventIsMasked(t *testing.T) {
	h, evs := newTestHost(t, LocalHostConfig{Orphan: time.Hour})
	l := serveHostLink(t, h)
	rh := remoteHost(t, l, RemoteHostOptions{As: "session-a", NoRedial: true})
	b, _, err := rh.Acquire(t.Context(), boxSpec)
	if err != nil {
		t.Fatal(err)
	}
	v := genSecret(t)
	var out syncBuf
	if _, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo up; sleep 300 # " + v}, Name: v, Secrets: []string{"T=" + v}, Background: true, Stdout: &out}); err != nil {
		t.Fatal(err)
	}
	out.waitFor("up")
	l.drop()
	ev := evs.waitFor(t, "job.drop-kill", b.ID())
	if ev.Job == nil || strings.Contains(strings.Join(ev.Job.Argv, " ")+ev.Job.Name, v) {
		t.Errorf("job.drop-kill to OnEvent: %+v", ev.Job)
	}
}

func TestARecordedEventIsMaskedAndTheCallersCopyIsNot(t *testing.T) {
	v := genSecret(t)
	r := newRecord()
	r.mask.Extend([]string{v})
	a := &Access{Op: "exec.start", Target: "/bin/" + v}
	job := &JobInfo{Argv: []string{"sh", "-c", "echo " + v}, Name: v, Exit: &ExitStatus{Reason: "no " + v}}
	got := r.add(Event{Kind: "access", Access: a, Job: job, Denied: "denied " + v})
	all := got.Denied + got.Access.Target + strings.Join(got.Job.Argv, " ") + got.Job.Name + got.Job.Exit.Reason
	if strings.Contains(all, v) {
		t.Errorf("the record kept a secret: %+v", got)
	}
	if !strings.Contains(a.Target, v) || !strings.Contains(job.Argv[2], v) {
		t.Error("masking the record rewrote the caller's own event")
	}
}

// M1: maskEvent named its fields one by one and skipped DNS and Disk (a
// refused name quoted a value in clear). This fills EVERY string reachable
// from an Event, through every pointer, slice, map and struct, so a field
// added anywhere and left unmasked fails here.
func TestEveryStringFieldOfAnEventIsMasked(t *testing.T) {
	v := genSecret(t)
	m := secretmask.New([]string{v})
	var ev Event
	n := fill(reflect.ValueOf(&ev).Elem(), "<"+v+">", 0)
	if n < 40 {
		t.Fatalf("filled only %d strings: the walk is not reaching the event's types", n)
	}
	got := maskEvent(m, ev)
	var leaks []string
	walkStrings(reflect.ValueOf(got), "Event", func(path, s string) {
		if strings.Contains(s, v) {
			leaks = append(leaks, path)
		}
	})
	if len(leaks) > 0 {
		t.Errorf("unmasked string fields: %v", leaks)
	}
	// The caller's event is untouched.
	still := 0
	walkStrings(reflect.ValueOf(ev), "Event", func(_, s string) {
		if strings.Contains(s, v) {
			still++
		}
	})
	if still != n {
		t.Errorf("maskEvent wrote through the caller's event: %d of %d strings still hold the value", still, n)
	}
}

// fill sets every settable string under v to s (allocating pointers, one
// element per slice and map), returning how many it set.
func fill(v reflect.Value, s string, depth int) int {
	if depth > 12 {
		return 0
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
		return 1
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fill(v.Elem(), s, depth+1)
	case reflect.Struct:
		n := 0
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				n += fill(v.Field(i), s, depth+1)
			}
		}
		return n
	case reflect.Slice:
		el := reflect.New(v.Type().Elem()).Elem()
		n := fill(el, s, depth+1)
		v.Set(reflect.Append(reflect.MakeSlice(v.Type(), 0, 1), el))
		return n
	case reflect.Map:
		k := reflect.New(v.Type().Key()).Elem()
		el := reflect.New(v.Type().Elem()).Elem()
		n := fill(k, s, depth+1) + fill(el, s, depth+1)
		mp := reflect.MakeMap(v.Type())
		mp.SetMapIndex(k, el)
		v.Set(mp)
		return n
	case reflect.Array:
		n := 0
		for i := 0; i < v.Len(); i++ {
			n += fill(v.Index(i), s, depth+1)
		}
		return n
	}
	return 0
}

func walkStrings(v reflect.Value, path string, fn func(path, s string)) {
	switch v.Kind() {
	case reflect.String:
		fn(path, v.String())
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			walkStrings(v.Elem(), path, fn)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				walkStrings(v.Field(i), path+"."+v.Type().Field(i).Name, fn)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walkStrings(v.Index(i), path+"[]", fn)
		}
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			walkStrings(it.Key(), path+"{key}", fn)
			walkStrings(it.Value(), path+"{}", fn)
		}
	}
}

// M1: box.record (a host-side resolver event) returns the masked copy,
// and that copy is what the host hands OnEvent.
func TestBoxRecordReturnsTheMaskedEvent(t *testing.T) {
	s := pathScope(t, "")
	v := genSecret(t)
	if err := s.apply(BoxAgentConfig{Secrets: []string{"BOX=" + v}}); err != nil {
		t.Fatal(err)
	}
	got := s.Record(Event{Kind: "net.dns-deny", DNS: &DNSDenial{Name: v + ".exfil.example", QType: "A"}})
	if got.DNS == nil || strings.Contains(got.DNS.Name, v) {
		t.Errorf("box.record's copy: %+v", got.DNS)
	}
}

// Review (trust): a pty prompt that ends in a possible start of a value
// was held by the masker's carry-over until more output came, and a shell
// waiting for input sends none: the prompt showed only after the user
// typed blind. The idle flush (ptyIdleFlush) writes it after a quiet.
func TestAPtyPromptThatCouldStartASecretShowsWhileTheExecWaits(t *testing.T) {
	e := engine()
	v := "$ " + genSecret(t)
	var out syncBuf
	p, err := e.Exec(t.Context(), ExecSpec{
		Argv:    []string{"sh", "-c", `printf 'ready\n$ '; read x; printf '%s\n' "$T"`},
		Secrets: []string{"T=" + v}, Pty: &PtySize{Rows: 24, Cols: 80}, Stdout: &out, Background: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	shown := make(chan struct{})
	go func() { out.waitFor("ready\r\n$ "); close(shown) }()
	select {
	case <-shown:
	case <-time.After(10 * time.Second):
		p.Signal(syscall.SIGKILL)
		t.Fatalf("the prompt was held back while the exec waited for input: %q", out.String())
	}
	p.Stdin().Write([]byte("\n"))
	p.Wait()
	if strings.Contains(out.String(), v[2:]) || !strings.Contains(out.String(), secretmask.Mask) {
		t.Errorf("the value printed after the prompt is not masked: %q", out.String())
	}
}

func TestAnIdleFlushWritesTheCarryToTheWriterAndTheRing(t *testing.T) {
	v := genSecret(t)
	var out bytes.Buffer
	s := &outSink{stdout: &out, cap: 1 << 16, ring: []byte{}}
	s.setMasker(secretmask.New([]string{v}))
	s.write(1, []byte("x "+v[:6]))
	if !s.pending(1) {
		t.Fatal("a possible start of the value is not held")
	}
	if s.flushIdle(1, 0) || out.String() != "x "+v[:6] || string(s.ring) != out.String() {
		t.Fatalf("the idle flush did not write the carry to the writer and the ring: %q, ring %q", out.String(), s.ring)
	}
	if s.pending(1) {
		t.Error("the carry is still held after the idle flush wrote it")
	}
}
