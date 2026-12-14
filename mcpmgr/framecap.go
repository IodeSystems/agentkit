package mcpmgr

// The frame-size cap. Every byte an MCP server sends is read by this
// package before anyone else sees it: a stdio frame is one line, an HTTP
// reply is one JSON body or an SSE stream of lines. Read unbounded, one
// endless line from a hostile or broken server (a remote one over HTTP
// most of all) grows a buffer until the host runs out of memory. So every
// read path is bounded by one number, MaxFrameBytes: a stdio line, an HTTP
// JSON body, an SSE line, and the data of one SSE event as it accumulates.
//
// The default is generous on purpose, 256 MiB: a tool result is routinely
// megabytes (a file read, a search dump), and a cap that cut a legitimate
// result would be a worse bug than the one it fixes. The cap is a bound on
// damage, not a size policy. A host that trusts a server with more raises
// it per server (MCPConfig.MaxFrameBytes), per manager
// (Manager.SetMaxFrameBytes) or per relay (HTTPRelayConfig.MaxFrameBytes).
//
// Over the cap, the read stops (at most the cap plus one buffer was read)
// and fails with a *FrameTooLargeError (errors.Is ErrFrameTooLarge) naming
// the cap and the option that raises it. On stdio that ends the
// connection: the stream is mid-frame and cannot be resynchronized, so the
// read loop closes and the teardown ladder runs, as for a server that died.
// On HTTP it fails that request only; the next one is a new response.
//
// The cap is PER FRAME, and so per request: it bounds what one read path
// holds, not what a connection holds. Over HTTP every request in flight
// is its own response (and the relay's GET stream one more), each read
// under its own cap, so N concurrent requests may hold N times the cap.
// And a frame under the cap is held a few times over while it is used (the
// line, the event's data, the decoded message: measured, one 256 MiB SSE
// event peaked at about 620 MiB of heap). A host that needs a bound on
// the whole connection lowers the cap or limits its concurrency.
//
// The line reader keeps ReadString's semantics (one frame is one line, of
// any length under the cap) and is NOT a bufio.Scanner, which stops for
// good on a long line.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// DefaultMaxFrameBytes is the frame cap when none is set: 256 MiB.
const DefaultMaxFrameBytes int64 = 256 << 20

// ErrFrameTooLarge is what a *FrameTooLargeError matches with errors.Is.
var ErrFrameTooLarge = errors.New("mcp: frame too large")

// FrameTooLargeError is a frame (a stdio line, an HTTP body, an SSE line
// or event) that passed the cap. What says which; Raise names the option
// that raises the cap.
type FrameTooLargeError struct {
	Limit int64
	What  string
	Raise string
}

func (e *FrameTooLargeError) Error() string {
	return fmt.Sprintf("mcp: %s is over the %s frame cap; the read stopped there (raise %s if the server is trusted)",
		e.What, sizeString(e.Limit), e.Raise)
}

func (e *FrameTooLargeError) Is(target error) bool { return target == ErrFrameTooLarge }

// How to raise the cap, by who set it.
const (
	raiseManager = "MCPConfig.MaxFrameBytes or Manager.SetMaxFrameBytes; 0 is the 256 MiB default"
	raiseRelay   = "HTTPRelayConfig.MaxFrameBytes; 0 is the 256 MiB default"
)

// frameCap is n, or the default for n <= 0.
func frameCap(n int64) int64 {
	if n <= 0 {
		return DefaultMaxFrameBytes
	}
	return n
}

func sizeString(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d-byte", n)
}

// frameReader reads lines of at most max bytes, newline included.
type frameReader struct {
	br    *bufio.Reader
	max   int64
	what  string
	raise string
}

// frameReadBuf is the bufio size: the most a read past the cap consumes.
const frameReadBuf = 64 << 10

func newFrameReader(r io.Reader, max int64, what, raise string) *frameReader {
	return &frameReader{br: bufio.NewReaderSize(r, frameReadBuf), max: frameCap(max), what: what, raise: raise}
}

func (f *frameReader) tooLarge() error {
	return &FrameTooLargeError{Limit: f.max, What: f.what, Raise: f.raise}
}

// readLine is bufio.Reader.ReadString('\n') with the cap: the line and its
// delimiter, or what was read before err (EOF, a read failure). Past the
// cap it returns "" and a *FrameTooLargeError and stops reading; the rest
// of the line is left unread, so the stream cannot be resumed.
//
// Like ReadString, full buffers are collected and copied once into the
// result, so a 100 MiB line costs about 2x, not the 3-4x of append
// doubling.
func (f *frameReader) readLine() (string, error) {
	var full [][]byte
	var total int64
	for {
		chunk, err := f.br.ReadSlice('\n')
		total += int64(len(chunk))
		if total > f.max {
			return "", f.tooLarge()
		}
		if err == bufio.ErrBufferFull {
			full = append(full, append([]byte(nil), chunk...))
			continue
		}
		var b strings.Builder
		b.Grow(int(total))
		for _, p := range full {
			b.Write(p)
		}
		b.Write(chunk)
		return b.String(), err
	}
}

// cappedReader passes through at most max bytes; a byte past them is a
// *FrameTooLargeError, so a body of exactly max bytes still reads to EOF.
type cappedReader struct {
	r    io.Reader
	left int64
	err  *FrameTooLargeError
}

func newCappedReader(r io.Reader, max int64, what, raise string) *cappedReader {
	max = frameCap(max)
	return &cappedReader{r: r, left: max, err: &FrameTooLargeError{Limit: max, What: what, Raise: raise}}
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.left <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, c.err
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
