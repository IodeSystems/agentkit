package isolation

// A lima box across a keep-boxes handover (handover.go, design §17). The
// guest keeps running, and so does the box in it; on this side the box is
// limactl shell (this process's child, whose ssh carries the helper's
// stdio) and the demux that splits the helper's stream into the link's
// bytes and the start and end frames. Passed on: limactl's pid (reaped
// through a leader whose lock the handover holds to the exec) and its
// pipes, and the demux's position mid-stream (limaDemux: the bytes read
// and not yet a frame, the frame's bytes not yet written to the link).
// The link's read side is a pipe the demux writes, so what the demux had
// written and the box's Peer had not read yet waits in it, and the
// successor's Peer reads it after the frozen Peer's carry.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// limaRecord is a lima box's driver record in a handover. Its files are
// the helper's stream (outR), the link pipe's write end (dw) and
// limactl's stderr, in that order.
type limaRecord struct {
	Pid      int           `json:"pid"`
	Grace    time.Duration `json:"grace"`
	Hostname string        `json:"hostname,omitempty"`
	Demux    limaPos       `json:"demux"`
	End      *limaEnd      `json:"end,omitempty"`
	Stderr   string        `json:"stderr,omitempty"`
}

// handover stops the demux at a deadline (both its read of the stream and
// its write into the link's pipe) and writes the box down.
func (b *limaBox) handover(hostname string) (*driverHandover, error) {
	b.lead.mu.Lock()
	unlock := b.lead.mu.Unlock
	if b.lead.gone {
		unlock()
		return nil, errHandoverEnded
	}
	select {
	case <-b.demuxed:
		unlock()
		return nil, errHandoverEnded // the guest's stream ended: the box is ending
	default:
	}
	b.dx.stopping.Store(true)
	_ = b.outR.SetReadDeadline(time.Now())
	_ = b.dw.SetWriteDeadline(time.Now())
	resume := func() {
		b.dx.stopping.Store(false)
		_ = b.outR.SetReadDeadline(time.Time{})
		_ = b.dw.SetWriteDeadline(time.Time{})
	}
	select {
	case <-b.dx.stopped:
	case <-time.After(netFreezeWait):
		resume()
		unlock()
		return nil, errors.New("the lima stream's demux did not stop at its deadline")
	}
	resume()
	if !b.dx.halted {
		unlock()
		return nil, errHandoverEnded
	}
	b.mu.Lock()
	r := limaRecord{Pid: b.pid, Grace: b.grace, Hostname: hostname, End: b.end, Stderr: b.stderr.String(),
		Demux: b.dx.limaPos}
	b.mu.Unlock()
	rec, err := json.Marshal(r)
	if err != nil {
		b.startDemux()
		unlock()
		return nil, err
	}
	thaw := func() {
		b.startDemux()
		unlock()
	}
	return &driverHandover{rec: rec, files: []*os.File{b.outR, b.dw, b.errR}, thaw: thaw}, nil
}

// resumeLimaBox is a lima box in a handover's successor.
func resumeLimaBox(_ *LocalHost, bh BoxHandover, link *pipeLink, files []*os.File) (*Started, error) {
	var r limaRecord
	if err := json.Unmarshal(bh.Driver, &r); err != nil || r.Pid <= 0 || len(files) != 3 || !r.Demux.Magic {
		return nil, fmt.Errorf("isolation: box %s: a lima box's handover record does not match its %d files", bh.ID, len(files))
	}
	proc, err := os.FindProcess(r.Pid)
	if err != nil {
		return nil, err
	}
	b := &limaBox{pid: r.Pid, lead: ownedLeader(r.Pid), stdin: link.w, dr: link.r, outR: files[0], dw: files[1], errR: files[2],
		stderr: &tailBuf{max: 8 << 10}, grace: r.Grace, exited: make(chan struct{}), demuxed: make(chan struct{}),
		started: make(chan limaStart, 1), gotStart: true, end: r.End}
	b.dx.limaPos = r.Demux
	_, _ = b.stderr.Write([]byte(r.Stderr))
	go func() { _, _ = io.Copy(b.stderr, b.errR) }()
	go func() {
		b.werr = b.lead.reap(nil, func() error { _, err := proc.Wait(); return err })
		close(b.exited)
	}()
	b.startDemux()
	return b.startedAs(bh.Provided, r.Hostname), nil
}
