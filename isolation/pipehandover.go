package isolation

// The pipe hand-over at a KeepBackground exit (ExecSpec.KeepBackground,
// stray.go): where the exec's own output ends and its strays' ring begins.
//
// The strays inherited the exec's stdout and stderr, so its exit brings no
// EOF: nothing in the byte stream marks it. The engine learns of the exit
// from the reap, on a goroutine of its own, while the copiers read the
// pipes on theirs. Switching the copiers' sink at the reap (what the engine
// did first) cut wherever the copier happened to be: bytes the exec wrote
// and the kernel held in the pipe, unread, went to the ring, and the
// caller's Stdout missed them (dun: "echo started; server &" returned
// without its "started", about once in 50 loaded runs; with the caller's
// writer slow, a 56 KB burst before the exit lost up to 27 KB in a fifth
// of runs, a third under -race: strayhandover_test.go).
//
// The boundary is one the kernel orders. A write(2) to a pipe returns once
// its bytes are in the pipe, and the exec's exit follows its writes, so
// after the reap every byte the exec wrote is either read already or in
// the pipe now. The hand-over stops each copier (a read deadline in the
// past wakes a blocked Read, and the next Read of one that is writing
// fails at once), asks the kernel how many bytes the pipe holds
// (FIONREAD), reads exactly that many into the exec's own sink, and holds
// the copier there until the sink is switched; the copier then reads on
// into the ring. Nothing else reads the pipe meanwhile, so the count is
// exact: no byte written before the exit reaches the ring, and none is
// read twice or dropped. What a stray wrote in the moment between the
// exit and the count is in the pipe too and goes to the exec's Stdout
// with the rest (a pipe does not say who wrote): the cut errs toward the
// caller, never past the exit.
//
// Where a pipe cannot be stopped (not pollable: SetReadDeadline fails) or
// counted (FIONREAD fails), the hand-over falls back to the switch as it
// was. The masking carry-over still moves to the ring at the switch
// (stray.go): a tail of the exec's output that may be the start of a
// secret is the ring's, so no secret is split across two outputs.

import (
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// outPipe is one output pipe of an exec and its copier's hand-over state.
type outPipe struct {
	r        *os.File
	stopping atomic.Bool   // set before the deadline that stops the copier
	parked   chan struct{} // closed by the copier: drained, waiting for resume
	resumed  chan struct{} // closed by resume: the copier reads on
	done     chan struct{} // closed when the copier returned
	once     sync.Once
}

func newOutPipe(r *os.File) *outPipe {
	return &outPipe{r: r, parked: make(chan struct{}), resumed: make(chan struct{}), done: make(chan struct{})}
}

// halting says whether a deadline error is the hand-over's.
func (op *outPipe) halting() bool { return op.stopping.Load() }

// halt stops the copier and returns once it has written what the pipe
// holds to the exec's sink (or it ended: EOF, nothing left to hand over).
func (op *outPipe) halt() {
	op.stopping.Store(true)
	if err := op.r.SetReadDeadline(time.Unix(1, 0)); err != nil {
		return // closed (the copier is done) or not pollable: no hand-over
	}
	select {
	case <-op.parked:
	case <-op.done:
	}
}

// drain is the copier's side: the pipe's unread bytes, counted once, read
// and written, then the wait for resume. buf is the copier's buffer.
func (op *outPipe) drain(buf []byte, write func([]byte)) {
	_ = op.r.SetReadDeadline(time.Time{})
	for n := op.unread(); n > 0; {
		k, err := op.r.Read(buf[:min(n, len(buf))])
		if k > 0 {
			write(buf[:k])
			n -= k
		}
		if err != nil {
			break
		}
	}
	close(op.parked)
	<-op.resumed
}

// unread is the bytes the pipe holds (FIONREAD); 0 when it cannot say.
func (op *outPipe) unread() int {
	rc, err := op.r.SyscallConn()
	if err != nil {
		return 0
	}
	var n int32
	var ierr error
	if err := rc.Control(func(fd uintptr) { ierr = ioctl(fd, fionread, uintptr(unsafe.Pointer(&n))) }); err != nil || ierr != nil {
		return 0
	}
	return int(n)
}

// resume lets a parked copier read on; a no-op for one never halted.
func (op *outPipe) resume() { op.once.Do(func() { close(op.resumed) }) }
