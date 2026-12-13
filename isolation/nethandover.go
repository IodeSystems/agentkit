package isolation

// A box resolver's event stream and flush channel across a keep-boxes
// handover (handover.go, design §17). The resolver runs on in the box
// (bwrap: in its namespaces; docker: its sidecar), writing denials and
// flush markers into a pipe (bwrap: a FIFO) whose read end, like the
// control channel's write end, is a descriptor the successor inherits.
// What lives only in this process is the reader's position in the stream
// and the flush state; freeze writes both down:
//
//   - the flushes in flight end first (each by its marker or by its
//     netFlushTimeout bound), and no new one waits: a flush while frozen
//     returns at once (nothing in a handover waits on one: the links'
//     handles are closed, and a box being released is refused);
//   - the control writer ends after the requests it was given, so none is
//     half written into the channel;
//   - the reader stops at a read deadline (both ends are pollable: a FIFO,
//     a pipe) and keeps the bytes of a line not yet whole. It runs the
//     sink synchronously, so once it stopped no denial is in flight to the
//     box's record (box.record on the box link): the resolver is frozen
//     BEFORE the box link is quiesced.
//
// Denials the resolver raises from here to the successor's reader wait in
// the pipe (64 KiB; a resolver that fills it blocks its next denial's
// write, not its answers' order), and the successor reads them after the
// carry: every denial is delivered once. The nonce counter is carried, so
// a successor's flush never takes an earlier flush's late marker for its
// own; slow and ended are carried, so a dead or wedged resolver costs the
// successor what it would have cost this process.

import (
	"errors"
	"io"
	"os"
	"slices"
	"time"
)

// netState is a frozen netEvents.
type netState struct {
	Next  int    `json:"next"`
	Slow  bool   `json:"slow,omitempty"`
	Ended bool   `json:"ended,omitempty"`
	Carry []byte `json:"carry,omitempty"`
	Skip  bool   `json:"skip,omitempty"`
}

// netFreezeWait bounds each step of a freeze: the flushes in flight (each
// bounded by netFlushTimeout already), the control writer, the reader's
// stop (a sink call in progress: box.record's own 5s bound).
const netFreezeWait = 10 * time.Second

var errNetFreeze = errors.New("the box resolver's event reader did not stop")

// freeze stops n as above; rd is the event stream's read end. A freeze
// that fails leaves n frozen: thaw it.
func (n *netEvents) freeze(rd interface{ SetReadDeadline(time.Time) error }) (netState, error) {
	n.mu.Lock()
	n.frozen = true
	n.mu.Unlock()
	deadline := time.Now().Add(netFreezeWait)
	for {
		n.mu.Lock()
		busy := len(n.waits)
		n.mu.Unlock()
		if busy == 0 {
			break
		}
		if time.Now().After(deadline) {
			return netState{}, errors.New("a flush of the box resolver did not end")
		}
		time.Sleep(2 * time.Millisecond)
	}
	n.mu.Lock()
	reqs, wdone := n.reqs, n.wdone
	n.reqs = nil
	ended, rdone := n.ended, n.rdone
	n.mu.Unlock()
	if reqs != nil {
		close(reqs)
		select {
		case <-wdone:
		case <-time.After(netFreezeWait):
			return netState{}, errors.New("the box resolver's control channel did not take its requests")
		}
	}
	if !ended && rdone != nil {
		n.stopping.Store(true)
		if err := rd.SetReadDeadline(time.Now()); err != nil {
			n.stopping.Store(false)
			return netState{}, err
		}
		select {
		case <-rdone:
		case <-time.After(netFreezeWait):
			return netState{}, errNetFreeze
		}
		n.stopping.Store(false)
		_ = rd.SetReadDeadline(time.Time{})
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return netState{Next: n.next, Slow: n.slow, Ended: n.ended, Carry: slices.Clone(n.carry), Skip: n.skip}, nil
}

// thaw gives a frozen n back to this process: the control writer again,
// the deadline off, and the reader again from its carry if it stopped (a
// freeze that failed may have left it running: it reads on).
func (n *netEvents) thaw(rd *os.File, ctl io.Writer) {
	n.stopping.Store(false)
	_ = rd.SetReadDeadline(time.Time{})
	n.mu.Lock()
	n.frozen = false
	restart := n.rstopped && !n.ended
	carry, skip := n.carry, n.skip
	n.carry, n.skip, n.rstopped = nil, false, false
	reqs := n.reqs
	n.mu.Unlock()
	if ctl != nil && reqs == nil {
		n.control(ctl)
	}
	if restart {
		go n.readFrom(rd, carry, skip)
	}
}

// resume is n in a successor, from its state, on the inherited ends.
func (n *netEvents) resume(s netState, rd *os.File, ctl io.Writer) {
	n.mu.Lock()
	n.next, n.slow, n.ended = s.Next, s.Slow, s.Ended
	n.mu.Unlock()
	if ctl != nil {
		n.control(ctl)
	}
	if !s.Ended {
		// Not before the host sets its sink: a denial read first would
		// be dropped.
		n.mu.Lock()
		n.pending = func() { go n.readFrom(rd, s.Carry, s.Skip) }
		n.mu.Unlock()
	}
}
