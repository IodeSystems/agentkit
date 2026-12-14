package isolation

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// The bug (a consumer, 5 runs in 15): Stdout and Stderr on ONE
// bytes.Buffer came back empty, or as zeros. Each exec here writes both
// streams to one plain bytes.Buffer, not a syncBuf: under -race a second
// concurrent Write is itself a failure, and the output is asserted
// exactly. Locally and over the link, foreground and background.
func TestOneWriterForBothStreamsGetsAllTheOutputIntact(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		for i := range 200 {
			for _, c := range []struct {
				script string
				want   []string
				bg     bool
			}{
				{"echo hello", []string{"hello\n"}, false},
				{"echo out; echo err >&2", []string{"out\nerr\n", "err\nout\n"}, false},
				{"echo out; echo err >&2", []string{"out\nerr\n", "err\nout\n"}, true},
			} {
				if c.bg && i%4 != 0 {
					continue // a job costs more; 50 of them
				}
				var buf bytes.Buffer
				spec := ExecSpec{Argv: []string{"sh", "-c", c.script}, Stdout: &buf, Stderr: &buf}
				if c.bg {
					spec.Background, spec.Name = true, "same-writer"
				}
				p, err := s.Exec(t.Context(), spec)
				if err != nil {
					t.Fatal(err)
				}
				if st, err := p.Wait(); err != nil || st.Code != 0 {
					t.Fatalf("%q: %+v %v", c.script, st, err)
				}
				got := buf.String()
				ok := false
				for _, w := range c.want {
					ok = ok || got == w
				}
				if !ok {
					t.Fatalf("run %d of %q (background %v): one writer for both streams got %q, want one of %q", i, c.script, c.bg, got, c.want)
				}
			}
		}
	})
}

// A writer that cannot be compared is never "the same": no panic, and
// both streams still arrive.
type funcWriter func([]byte) (int, error)

func (f funcWriter) Write(p []byte) (int, error) { return f(p) }

func TestSameWriterIsInterfaceEqualityAndNeverPanics(t *testing.T) {
	var b bytes.Buffer
	f := funcWriter(func(p []byte) (int, error) { return len(p), nil })
	for _, c := range []struct {
		a, b io.Writer
		want bool
	}{
		{&b, &b, true},
		{&b, &bytes.Buffer{}, false},
		{nil, nil, false},
		{&b, nil, false},
		{f, f, false},
		{io.Discard, io.Discard, true},
	} {
		if got := sameWriter(c.a, c.b); got != c.want {
			t.Errorf("sameWriter(%T, %T) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	so, se := shareStreams(&b, &b)
	if _, ok := so.(io.ReaderFrom); ok || so != se {
		t.Error("a shared writer is a ReaderFrom, or not one writer for both")
	}
}

// Command's Cmd is os/exec's, which keeps the same promise: one writer for
// both streams of a one-shot is intact too.
func TestAOneShotWithOneWriterForBothStreamsGetsAllTheOutput(t *testing.T) {
	for range 50 {
		one, err := Command(t.Context(), Spec{Kind: KindHost}, ExecSpec{Argv: []string{"/bin/sh", "-c", "echo out; echo err >&2"}})
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		one.Cmd.Stdout, one.Cmd.Stderr = &buf, &buf
		if _, err := one.Run(); err != nil {
			t.Fatal(err)
		}
		one.Release()
		if got := buf.String(); got != "out\nerr\n" && got != "err\nout\n" {
			t.Fatalf("got %q", got)
		}
	}
}

// The consumer's case: a fresh bwrap box per run, Box.Exec of
// `sh -c "echo hello"` with both streams on one bytes.Buffer and
// OutputGrace 5s. It was empty at Wait in 5 of 15.
func TestAFreshBoxPerRunWithOneWriterForBothStreamsGetsItsOutput(t *testing.T) {
	h, _ := newTestHost(t, LocalHostConfig{})
	for i := range 15 {
		b := acquire(t, h, Spec{Network: NetNone})
		var buf bytes.Buffer
		p, err := b.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo hello"}, Stdout: &buf, Stderr: &buf, OutputGrace: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Wait(); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Release(WithIdentity(t.Context(), me), b.ID(), ReleaseOptions{}); err != nil {
			t.Fatal(err)
		}
		if got := buf.String(); got != "hello\n" {
			t.Fatalf("run %d: got %q, want %q", i, got, "hello\n")
		}
	}
}
