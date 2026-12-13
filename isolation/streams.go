package isolation

// One writer for both streams. An ExecSpec whose Stdout and Stderr are the
// SAME writer (one bytes.Buffer for "the output") lost it: a consumer saw
// the buffer empty at Wait in 5 runs of 15, and once "\x00\x00\x00". Two
// copiers, one per stream, drove the one writer at once, and the loss was
// not only the data race of two Writes: RemoteScope's copier is io.Copy,
// which hands a writer that is an io.ReaderFrom (bytes.Buffer is) the
// stream to read itself. bytes.Buffer.ReadFrom grows the buffer, then
// blocks in Read on the far end's stream with that slice in hand, and on
// EOF cuts the buffer back to what IT read: the empty stderr's EOF cut the
// "hello" the stdout copier had written meanwhile (the empty buffer), or
// left the grown, never-written bytes in it (the zeros). A mutex on Write
// alone would not have fixed that.
//
// So, as os/exec promises: when Stdout == Stderr (interface equality, a
// type that cannot be compared is never equal), both streams go through
// one serialWriter, which calls Write one at a time and is not a
// ReaderFrom, so no copier holds the caller's buffer across a read.

import (
	"io"
	"sync"
)

// sameWriter is os/exec's test: a == b for comparable dynamic types; two
// values of an uncomparable type (a func-backed writer, a slice) are
// never the same, as comparing them panics.
func sameWriter(a, b io.Writer) (same bool) {
	if a == nil || b == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// serialWriter calls w.Write one call at a time. It has Write only, on
// purpose: io.Copy into it reads into its own buffer and writes, never
// w.ReadFrom.
type serialWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s serialWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// shareStreams is stdout and stderr as an exec writes them: unchanged
// when they differ, one serialWriter for both when they are the same.
func shareStreams(stdout, stderr io.Writer) (io.Writer, io.Writer) {
	if !sameWriter(stdout, stderr) {
		return stdout, stderr
	}
	s := serialWriter{mu: &sync.Mutex{}, w: stdout}
	return s, s
}
