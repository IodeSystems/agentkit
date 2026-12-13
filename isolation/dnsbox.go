package isolation

// The host side of a box's resolver (dnsguard.go): its config, and the
// denial events it reports, as a driver hands them to its host.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// guardConfig is the resolver's config for a plan.
func guardConfig(dp *domainPlan, upstream, nft, events string) dnsGuardConfig {
	return dnsGuardConfig{
		Listen:       dnsGuardIP + ":53",
		Upstreams:    []string{upstream},
		Nft:          nft,
		Rules:        dp.rules,
		DefaultAllow: dp.defaultAllow,
		Covered:      dp.covered,
		MinTTL:       int(dnsMinTTL / time.Second),
		MaxTTL:       int(dnsMaxTTL / time.Second),
		Events:       events,
	}
}

// writeGuardScratch puts a bwrap box's resolver files in its scratch (which
// the box cannot see): dns.json, the event FIFO, the control FIFO
// (flush requests, guardControl), and the resolv.conf the box gets,
// naming the resolver. It returns the two FIFOs' paths.
func writeGuardScratch(scratch string, dp *domainPlan, upstream, nft string) (events, control string, err error) {
	events, control = filepath.Join(scratch, "dns-events"), filepath.Join(scratch, "dns-control")
	for _, f := range []string{events, control} {
		if err := syscall.Mkfifo(f, 0o600); err != nil {
			return "", "", err
		}
	}
	cfg := guardConfig(dp, upstream, nft, events)
	cfg.Control = control
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(scratch, "dns.json"), raw, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(scratch, "resolv.conf"), []byte("nameserver "+dnsGuardIP+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return events, control, nil
}

// netFlushTimeout bounds one flush (netEvents.flush): what a wedged or
// dead resolver costs an exec's Wait, once. A live one answers in well
// under a millisecond (bwrap's FIFOs) to a few (docker's attach); a flush
// that ran out marks the resolver slow, and later flushes only send
// their request until a marker comes back, so a resolver that died never
// adds this to every Wait.
const netFlushTimeout = 500 * time.Millisecond

// netEvents carries a box resolver's events to the host's sink
// (Started.OnNetEvent); before a sink is set they are dropped. With a
// control writer (control) it also answers Started.NetFlush.
type netEvents struct {
	sink atomic.Pointer[func(Event)]

	mu    sync.Mutex
	reqs  chan string              // to the control writer; nil: no control
	waits map[string]chan struct{} // flushes in flight, by nonce
	next  int
	ended bool // read returned: the resolver is gone
	slow  bool // a flush ran out, and no marker came back since
	// A keep-boxes handover (nethandover.go): frozen, a flush returns at
	// once; wdone is closed as the control writer ends, rdone as the
	// reader stops at its deadline (stopping), leaving carry (the bytes
	// of a line not yet whole) and skip (inside an over-long line).
	frozen   bool
	wdone    chan struct{}
	rdone    chan struct{}
	stopping atomic.Bool
	carry    []byte
	skip     bool
	rstopped bool
	pending  func()
}

func (n *netEvents) set(f func(Event)) {
	n.sink.Store(&f)
	n.mu.Lock()
	start := n.pending
	n.pending = nil
	n.mu.Unlock()
	if start != nil {
		start() // a resume's reader, held for its sink (nethandover.go)
	}
}

// control makes w where flush requests go: one line "flush <nonce>"
// each, written by one goroutine (a stuck w stalls only it; a request
// that finds its queue full is dropped, and its flush runs out).
func (n *netEvents) control(w io.Writer) {
	reqs := make(chan string, 16)
	wdone := make(chan struct{})
	n.mu.Lock()
	n.reqs, n.wdone = reqs, wdone
	n.mu.Unlock()
	go func() {
		defer close(wdone)
		for nonce := range reqs {
			if _, err := io.WriteString(w, "flush "+nonce+"\n"); err != nil {
				return
			}
		}
	}()
}

// flush returns once every event the resolver queued before this call
// was handed to the sink, or after netFlushTimeout. It returns at once
// without a control writer, after the resolver's stream ended, or while
// the resolver is slow (the request still goes, so a late marker clears
// that). The order holds because the resolver queues a denial before it
// sends the answer, and its marker behind everything queued before the
// request (guardControl): what an exited command was refused is in.
func (n *netEvents) flush() {
	n.mu.Lock()
	if n.reqs == nil || n.ended || n.frozen {
		n.mu.Unlock()
		return
	}
	n.next++
	nonce := "f" + strconv.Itoa(n.next)
	done := make(chan struct{})
	slow := n.slow
	if !slow {
		if n.waits == nil {
			n.waits = map[string]chan struct{}{}
		}
		n.waits[nonce] = done
	}
	select {
	case n.reqs <- nonce:
	default:
	}
	n.mu.Unlock()
	if slow {
		return
	}
	t := time.NewTimer(netFlushTimeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		n.mu.Lock()
		delete(n.waits, nonce)
		n.slow = true
		n.mu.Unlock()
	}
}

// marked is a marker's arrival: its flush is done, and the resolver is
// answering again.
func (n *netEvents) marked(nonce string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.slow = false
	if ch, ok := n.waits[nonce]; ok {
		close(ch)
		delete(n.waits, nonce)
	}
}

// read turns r's lines into net.dns-deny events until r ends, and a
// flush marker into its flush's end. A line that is neither ("ready",
// an over-long line) is skipped. The sink is called in the stream's
// order, so a marker is seen only after the events ahead of it were
// handed over.
func (n *netEvents) read(r io.Reader) { n.readFrom(r, nil, false) }

// netLineMax is the longest line read: a longer one is skipped whole.
const netLineMax = 4096

// readFrom is read starting from carry (a handover's: the bytes of a line
// not yet whole, skip when inside an over-long one). It owns its buffer,
// with no reader ahead of it, so a stop at a read deadline while stopping
// (freeze) leaves exactly the bytes read and not yet a line: nothing the
// resolver wrote is lost or read twice across a handover.
func (n *netEvents) readFrom(r io.Reader, carry []byte, skip bool) {
	rdone := make(chan struct{})
	n.mu.Lock()
	n.rdone = rdone
	n.mu.Unlock()
	stopped := false
	defer func() {
		n.mu.Lock()
		if !stopped {
			n.ended = true
			for k, ch := range n.waits {
				close(ch)
				delete(n.waits, k)
			}
		}
		n.mu.Unlock()
		close(rdone)
	}()
	buf := make([]byte, 2*netLineMax)
	m := copy(buf, carry)
	// drain hands on every whole line in buf[:m] and keeps the rest.
	drain := func() {
		start := 0
		for {
			i := bytes.IndexByte(buf[start:m], '\n')
			if i < 0 {
				break
			}
			line := buf[start : start+i+1]
			start += i + 1
			if skip {
				skip = false // the end of an over-long line
				continue
			}
			n.line(line)
		}
		m = copy(buf, buf[start:m])
		if m >= netLineMax {
			m, skip = 0, true // over-long: skip the rest of it
		}
	}
	for {
		drain()
		k, err := r.Read(buf[m:])
		m += k
		if err == nil {
			continue
		}
		drain() // the lines this read completed, before its error
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if !n.stopping.Load() {
				continue // a freeze undone (thaw): never the stream's end
			}
			n.mu.Lock()
			n.carry, n.skip, n.rstopped = slices.Clone(buf[:m]), skip, true
			n.mu.Unlock()
			stopped = true
		}
		return
	}
}

// line is one whole line of the stream.
func (n *netEvents) line(line []byte) {
	var d struct {
		DNSDenial
		Flush string `json:"flush"`
	}
	if json.Unmarshal(line, &d) != nil {
		return
	}
	if d.Flush != "" {
		n.marked(d.Flush)
		return
	}
	if d.Name == "" && d.Reason == "" {
		return
	}
	if f := n.sink.Load(); f != nil {
		den := d.DNSDenial
		(*f)(Event{Kind: "net.dns-deny", Time: time.Now(), DNS: &den})
	}
}

// netFlushProc is an exec whose Wait flushes the box resolver's events
// before it returns (localBox.flushOnWait).
type netFlushProc struct {
	Process
	flush func()
}

func (p netFlushProc) Wait() (ExitStatus, error) {
	st, err := p.Process.Wait()
	p.flush()
	return st, err
}

// flushOnWait wraps an exec of b's so its Wait returns only once the
// denials its command drew are events (OnEvent, and Box.Events): a short
// command that failed on a refused name otherwise exits, and its Wait
// returns, before its only explanation arrived. A box without a resolver
// is unwrapped.
func (b *localBox) flushOnWait(p Process, err error) (Process, error) {
	p = b.sysOnWait(p) // its filter's denials too (seccomphost.go)
	if err != nil || b.st.NetFlush == nil {
		return p, err
	}
	return netFlushProc{Process: p, flush: b.st.NetFlush}, nil
}

// netEvent is a box resolver's event at the host: the box's id on it, into
// the box's own record (Box.Events streams the box's record, and a denial
// is the box's), then to OnEvent, in the resolver's order. OnEvent gets
// the copy box.record returns, masked with every value delivered in the
// box: the host holds none of them, and a refused name can quote one
// (`curl $TOKEN.example`). When the box cannot answer (it is ending), the
// name is withheld rather than sent unmasked.
func (b *localBox) netEvent(ev Event) {
	ev.Access = &Access{Box: b.id}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var masked Event
	if err := b.scope.Peer().Call(ctx, "box.record", recordParams{Event: ev}, &masked); err != nil || masked.Kind == "" {
		masked = ev
		if ev.DNS != nil {
			d := *ev.DNS
			d.Name = "(withheld: the box could not mask it)"
			masked.DNS = &d
		}
	}
	masked.Seq = 0 // the box's numbering, not the host's
	b.h.event(masked)
}

// recordParams is box.record's: a host-side event (a resolver's) for the
// box's record.
type recordParams struct {
	Event Event `json:"event"`
}
