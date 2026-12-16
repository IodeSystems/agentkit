//go:build linux

package main

// queue_linux.go: --watch by inotify (syscall.InotifyInit1, the stdlib's;
// no fsnotify). The fd is non-blocking and wrapped by os.NewFile, so its
// Read waits in Go's poller and a read deadline ends it: ctx's end, or the
// rescan. The rescan is a pass every queueRescan even with no event, the
// belt to inotify's braces (a queue overflow, an entry made by a rename
// from a mount inotify does not see).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const queueRescan = time.Minute

// queueMask is what a pass is made for: a file made or moved in, or closed
// after writing (an `echo ID >` entry), and the directory itself going.
const queueMask = syscall.IN_CREATE | syscall.IN_MOVED_TO | syscall.IN_CLOSE_WRITE |
	syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR | syscall.IN_DONT_FOLLOW

type inotifyEvents struct {
	f      *os.File
	rescan time.Duration
	buf    []byte
}

// newQueueEvents watches dir by inotify, or polls (saying so) when the
// kernel will not give a watch (inotify's per-user limits).
func newQueueEvents(dir string) (queueEvents, error) {
	ev, err := newInotify(dir)
	if err != nil {
		fmt.Fprintf(execStderr, "trust exec --watch: no inotify watch on %s (%v): polling every %s\n", dir, err, queuePoll)
		return newPollEvents(), nil
	}
	return ev, nil
}

func newInotify(dir string) (*inotifyEvents, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	if _, err := syscall.InotifyAddWatch(fd, dir, queueMask); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "inotify:"+dir)
	if err := f.SetReadDeadline(time.Time{}); err != nil { // not in the poller: no way to end a Read
		f.Close()
		return nil, err
	}
	return &inotifyEvents{f: f, rescan: queueRescan, buf: make([]byte, 64*(syscall.SizeofInotifyEvent+syscall.NAME_MAX+1))}, nil
}

func (w *inotifyEvents) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.f.SetReadDeadline(time.Now().Add(w.rescan)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { w.f.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	n, err := w.f.Read(w.buf)
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil // the rescan
	case err != nil:
		return err
	}
	for off := 0; off+syscall.SizeofInotifyEvent <= n; {
		e := (*syscall.InotifyEvent)(unsafe.Pointer(&w.buf[off]))
		if e.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_IGNORED|syscall.IN_UNMOUNT) != 0 {
			return errors.New("the queue directory was removed or moved: the watch is gone")
		}
		off += syscall.SizeofInotifyEvent + int(e.Len)
	}
	return nil // IN_Q_OVERFLOW included: the pass reads the directory itself
}

func (w *inotifyEvents) Close() error { return w.f.Close() }
