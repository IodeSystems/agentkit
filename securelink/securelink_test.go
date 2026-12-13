package securelink

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type dunVectors struct {
	Noise struct {
		Prologue                  string
		DevStatic, DevStaticPub   string
		HostStatic, HostStaticPub string
		DevEph, DevEphPub         string
		HostEph, HostEphPub       string
		Payload1, Payload2        string
		Msg1, Msg2                string
		Transport                 []struct {
			FromDevice    bool
			Plain, Cipher string
		}
		Rekey  struct{ Key, Rekeyed string }
		Frames []struct {
			Type    byte
			Seq     uint64
			Ack     uint64
			Encoded string
		}
	}
}

func loadVectors(t *testing.T) dunVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/dun-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v dunVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// msgConn is a Conn over channels, recording what each side wrote.
type msgConn struct {
	in    <-chan []byte
	out   chan<- []byte
	wrote *[][]byte
	mu    *sync.Mutex
	once  sync.Once
	done  chan struct{}
}

func msgPair() (*msgConn, *msgConn, *[][]byte, *[][]byte) {
	a2b, b2a := make(chan []byte, 64), make(chan []byte, 64)
	var wa, wb [][]byte
	var mu sync.Mutex
	done := make(chan struct{})
	return &msgConn{in: b2a, out: a2b, wrote: &wa, mu: &mu, done: done},
		&msgConn{in: a2b, out: b2a, wrote: &wb, mu: &mu, done: done}, &wa, &wb
}

func (c *msgConn) ReadMessage() ([]byte, error) {
	select {
	case b := <-c.in:
		return b, nil
	case <-c.done:
		return nil, io.EOF
	}
}

func (c *msgConn) WriteMessage(b []byte) error {
	c.mu.Lock()
	*c.wrote = append(*c.wrote, append([]byte(nil), b...))
	c.mu.Unlock()
	select {
	case c.out <- append([]byte(nil), b...):
		return nil
	case <-c.done:
		return io.ErrClosedPipe
	}
}

func (c *msgConn) Close() error {
	c.once.Do(func() {
		defer func() { _ = recover() }() // the pair shares done
		close(c.done)
	})
	return nil
}

// The gate for moving dun's tunnel onto this package: with dun's keys and
// ephemerals, both handshake messages and every transport message are the
// bytes flynn/noise produced, so no peer on the wire can tell the two apart.
func TestTheHandshakeAndTransportAreDunsTunnelByteForByte(t *testing.T) {
	v := loadVectors(t).Noise
	dev, _ := KeypairFromPrivate(unhex(t, v.DevStatic))
	host, _ := KeypairFromPrivate(unhex(t, v.HostStatic))
	if hex.EncodeToString(dev.Public) != v.DevStaticPub || hex.EncodeToString(host.Public) != v.HostStaticPub {
		t.Fatal("X25519 public keys differ from the vectors")
	}
	a, b, wa, wb := msgPair()
	type res struct {
		t   *Transport
		acc Accepted
		err error
	}
	rc := make(chan res, 1)
	go func() {
		tr, acc, err := Respond(t.Context(), b, RespConfig{Prologue: v.Prologue, Static: host,
			Random: bytes.NewReader(unhex(t, v.HostEph)),
			Verify: func(h Hello) (Accepted, error) {
				if string(h.Payload) != v.Payload1 || !bytes.Equal(h.Static, dev.Public) || h.Prologue != v.Prologue {
					return Accepted{}, fmt.Errorf("hello %+v", h)
				}
				return Accepted{Reply: []byte(v.Payload2)}, nil
			}})
		rc <- res{tr, acc, err}
	}()
	dt, reply, err := Initiate(t.Context(), a, InitConfig{Prologue: v.Prologue, Static: dev,
		PeerStatic: host.Public, Payload: []byte(v.Payload1), Random: bytes.NewReader(unhex(t, v.DevEph))})
	if err != nil {
		t.Fatal(err)
	}
	r := <-rc
	if r.err != nil {
		t.Fatal(r.err)
	}
	if string(reply) != v.Payload2 {
		t.Errorf("reply %q", reply)
	}
	if r.acc.ID != KeyID(dev.Public) || !r.t.SamePeer(dev.Public) || !dt.SamePeer(host.Public) {
		t.Errorf("peers: %+v", r.acc)
	}
	if got := hex.EncodeToString((*wa)[0]); got != v.Msg1 {
		t.Errorf("msg1\n got %s\nwant %s", got, v.Msg1)
	}
	if got := hex.EncodeToString((*wb)[0]); got != v.Msg2 {
		t.Errorf("msg2\n got %s\nwant %s", got, v.Msg2)
	}
	na, nb := 1, 1
	for i, m := range v.Transport {
		from, to, w, n := dt, r.t, wa, &na
		if !m.FromDevice {
			from, to, w, n = r.t, dt, wb, &nb
		}
		if err := from.Write([]byte(m.Plain)); err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString((*w)[*n]); got != m.Cipher {
			t.Errorf("transport %d\n got %s\nwant %s", i, got, m.Cipher)
		}
		*n++
		p, err := to.Read()
		if err != nil || string(p) != m.Plain {
			t.Errorf("transport %d read %q %v", i, p, err)
		}
	}
}

func TestRekeyIsNoisesRekeyAsDunComputesIt(t *testing.T) {
	v := loadVectors(t).Noise.Rekey
	cs := newCipherState(unhex(t, v.Key))
	cs.rekey()
	if got := hex.EncodeToString(cs.k); got != v.Rekeyed {
		t.Errorf("got %s want %s", got, v.Rekeyed)
	}
}

func TestSessionFramesAreDunsTunnelFrames(t *testing.T) {
	for i, f := range loadVectors(t).Noise.Frames {
		enc := unhex(t, f.Encoded)
		if got := frame(f.Type, f.Seq, f.Ack, enc[frameHeader:]); !bytes.Equal(got, enc) {
			t.Errorf("frame %d: %x", i, got)
		}
	}
}

func TestTheResumeHandshakeJSONIsDuns(t *testing.T) {
	v := loadVectors(t).Noise
	h, _ := json.Marshal(resumeHello{V: 1})
	w, _ := json.Marshal(resumeWelcome{V: 1, Session: "S"})
	if string(h) != v.Payload1 || string(w) != v.Payload2 {
		t.Errorf("%s %s", h, w)
	}
}

// pair runs a handshake over a byte pipe (FrameConn).
func pair(t *testing.T, ic InitConfig, rc RespConfig) (*Transport, *Transport, error, error) {
	t.Helper()
	a, b := net.Pipe()
	var rt *Transport
	var rerr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt, _, rerr = Respond(t.Context(), FrameConn(b), rc)
	}()
	it, _, ierr := Initiate(t.Context(), FrameConn(a), ic)
	<-done
	t.Cleanup(func() { a.Close(); b.Close() })
	return it, rt, ierr, rerr
}

func keys(t *testing.T) (Keypair, Keypair) {
	a, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateKeypair()
	return a, b
}

func allowAll(Hello) (Accepted, error) { return Accepted{}, nil }

func TestAHandshakeForOneProtocolDoesNotCompleteAsAnother(t *testing.T) {
	c, s := keys(t)
	_, _, ierr, rerr := pair(t,
		InitConfig{Prologue: "dun-agent/1", Static: c, PeerStatic: s.Public},
		RespConfig{Prologue: "dun-peer/4", Static: s, Verify: allowAll})
	if ierr == nil || !errors.Is(rerr, ErrHandshake) {
		t.Errorf("init %v resp %v", ierr, rerr)
	}
}

func TestAnUnpinnedKeyIsRefusedWithNothingSentBack(t *testing.T) {
	c, s := keys(t)
	other, _ := GenerateKeypair()
	_, _, ierr, rerr := pair(t,
		InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public},
		RespConfig{Prologue: "p", Static: s, Verify: Pinned(map[string]Accepted{KeyID(other.Public): {}})})
	if !errors.Is(rerr, ErrUnknownKey) {
		t.Errorf("resp %v", rerr)
	}
	// The initiator learns nothing but a closed connection.
	if ierr == nil || errors.Is(ierr, ErrHandshake) {
		t.Errorf("init %v", ierr)
	}
}

func TestAnInitiatorTalksOnlyToThePinnedResponder(t *testing.T) {
	c, s := keys(t)
	impostor, _ := GenerateKeypair()
	_, _, ierr, rerr := pair(t,
		InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public},
		RespConfig{Prologue: "p", Static: impostor, Verify: allowAll})
	if ierr == nil || !errors.Is(rerr, ErrHandshake) {
		t.Errorf("init %v resp %v", ierr, rerr)
	}
}

func TestPinnedCarriesTheCallersIDAndAttrs(t *testing.T) {
	c, s := keys(t)
	a, b := net.Pipe()
	defer a.Close()
	got := make(chan Accepted, 1)
	go func() {
		_, acc, _ := Respond(t.Context(), FrameConn(b), RespConfig{Prologue: "p", Static: s,
			Verify: Pinned(map[string]Accepted{KeyID(c.Public): {ID: "dund:laptop", Attrs: map[string]string{"owner": "1"}}})})
		got <- acc
	}()
	if _, _, err := Initiate(t.Context(), FrameConn(a), InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public}); err != nil {
		t.Fatal(err)
	}
	acc := <-got
	if acc.ID != "dund:laptop" || acc.Attrs["owner"] != "1" || !bytes.Equal(acc.Static, c.Public) {
		t.Errorf("%+v", acc)
	}
}

// established is a channel over msgConns, so a test can tamper with what
// is in flight.
func established(t *testing.T) (*Transport, *Transport, *msgConn, *msgConn) {
	t.Helper()
	c, s := keys(t)
	a, b, _, _ := msgPair()
	rc := make(chan *Transport, 1)
	go func() {
		tr, _, err := Respond(t.Context(), b, RespConfig{Prologue: "p", Static: s, Verify: allowAll})
		if err != nil {
			t.Error(err)
		}
		rc <- tr
	}()
	it, _, err := Initiate(t.Context(), a, InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public})
	if err != nil {
		t.Fatal(err)
	}
	return it, <-rc, a, b
}

func TestAnAlteredMessageDoesNotDecrypt(t *testing.T) {
	it, rt, a, _ := established(t)
	it.c = tamper{a, func(b []byte) []byte { b[3] ^= 1; return b }}
	_ = it.Write([]byte("hello"))
	if _, err := rt.Read(); !errors.Is(err, ErrDecrypt) {
		t.Errorf("%v", err)
	}
}

func TestAReplayedMessageDoesNotDecrypt(t *testing.T) {
	it, rt, a, _ := established(t)
	var last []byte
	it.c = tamper{a, func(b []byte) []byte { last = append([]byte(nil), b...); return b }}
	_ = it.Write([]byte("pay 1"))
	if p, err := rt.Read(); err != nil || string(p) != "pay 1" {
		t.Fatal(p, err)
	}
	_ = a.WriteMessage(last)
	if _, err := rt.Read(); !errors.Is(err, ErrDecrypt) {
		t.Errorf("a replay was accepted: %v", err)
	}
}

func TestReorderedMessagesDoNotDecrypt(t *testing.T) {
	it, rt, a, _ := established(t)
	var held [][]byte
	it.c = tamper{a, func(b []byte) []byte { held = append(held, append([]byte(nil), b...)); return nil }}
	_ = it.Write([]byte("one"))
	_ = it.Write([]byte("two"))
	_ = a.WriteMessage(held[1])
	if _, err := rt.Read(); !errors.Is(err, ErrDecrypt) {
		t.Errorf("out of order accepted: %v", err)
	}
}

type tamper struct {
	*msgConn
	f func([]byte) []byte
}

func (c tamper) WriteMessage(b []byte) error {
	b = c.f(append([]byte(nil), b...))
	if b == nil {
		return nil
	}
	return c.msgConn.WriteMessage(b)
}

func TestBothSidesRekeyAtTheSameMessage(t *testing.T) {
	it, rt, _, _ := established(t)
	it.every, rt.every = 3, 3
	for i := range 10 {
		msg := fmt.Sprint("m", i)
		if err := it.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		if p, err := rt.Read(); err != nil || string(p) != msg {
			t.Fatalf("%d: %q %v", i, p, err)
		}
		if err := rt.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		if p, err := it.Read(); err != nil || string(p) != msg {
			t.Fatalf("back %d: %q %v", i, p, err)
		}
	}
}

func TestAMessageOverTheLimitIsRefused(t *testing.T) {
	it, _, _, _ := established(t)
	if err := it.Write(make([]byte, MaxPlain+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("%v", err)
	}
	if err := FrameConn(nopRWC{}).WriteMessage(make([]byte, MaxMessage+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("frame %v", err)
	}
}

type nopRWC struct{}

func (nopRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (nopRWC) Close() error                { return nil }

func TestAHandshakeEndsWithItsContext(t *testing.T) {
	_, s := keys(t)
	c, _ := GenerateKeypair()
	a, b := net.Pipe()
	defer b.Close()
	go io.Copy(io.Discard, b) // a responder that never answers
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := Initiate(ctx, FrameConn(a), InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public})
		done <- err
	}()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

func TestTransportStreamCarriesMoreThanOneMessage(t *testing.T) {
	it, rt, _, _ := established(t)
	big := bytes.Repeat([]byte("abcdefgh"), MaxPlain/4) // two messages' worth
	go func() { _, _ = it.Stream().Write(big) }()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(rt.Stream(), got); err != nil || !bytes.Equal(got, big) {
		t.Errorf("%v equal=%v", err, bytes.Equal(got, big))
	}
}

// dropConn is a FrameConn on a pipe the test can cut.
func dropPair() (Conn, Conn, func()) {
	a, b := net.Pipe()
	return FrameConn(a), FrameConn(b), func() { a.Close(); b.Close() }
}

// A session survives its transport dropping mid-stream: what was sent on
// both sides arrives exactly once, in order, after the reconnect.
func TestASessionResumesAcrossADroppedTransport(t *testing.T) {
	c, s := keys(t)
	sstreams := make(chan io.ReadWriteCloser, 2)
	sv := &ResumeServer{Prologue: "dun-agent/1", Static: s, Verify: allowAll,
		OnSession: func(se *Session, _ Accepted) { sstreams <- se.Stream() }}
	cl := &ResumeClient{Prologue: "dun-agent/1", Static: c, PeerStatic: s.Public}
	var cs io.ReadWriteCloser
	cl.OnSession = func(se *Session) { cs = se.Stream() }

	connect := func() (func(), bool) {
		ca, sa, cut := dropPair()
		errc := make(chan error, 1)
		go func() { _, _, err := sv.Serve(t.Context(), sa); errc <- err }()
		_, resumed, err := cl.Connect(t.Context(), ca)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		return cut, resumed
	}
	cut, resumed := connect()
	if resumed {
		t.Fatal("the first connect resumed")
	}
	ss := <-sstreams
	io.WriteString(cs, "one ")
	buf := make([]byte, 4)
	io.ReadFull(ss, buf)
	cut()
	// Written while no transport is attached: held, resent on resume.
	io.WriteString(cs, "two ")
	io.WriteString(ss, "back")
	_, resumed = connect()
	if !resumed {
		t.Fatal("the reconnect started a new session")
	}
	if len(sstreams) != 0 {
		t.Fatal("the server made a second session")
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(ss, got); err != nil || string(got) != "two " {
		t.Errorf("server read %q %v", got, err)
	}
	if _, err := io.ReadFull(cs, got); err != nil || string(got) != "back" {
		t.Errorf("client read %q %v", got, err)
	}
}

func TestAnotherKeyCannotResumeASession(t *testing.T) {
	c, s := keys(t)
	thief, _ := GenerateKeypair()
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll}
	connect := func(cl *ResumeClient) (*Session, bool) {
		ca, sa, _ := dropPair()
		served := make(chan struct{})
		go func() { sv.Serve(t.Context(), sa); close(served) }()
		se, resumed, err := cl.Connect(t.Context(), ca)
		if err != nil {
			t.Fatal(err)
		}
		<-served // registered: a later connect can find it
		return se, resumed
	}
	owner := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public}
	orig, _ := connect(owner)
	// The thief knows the id (it is no secret) and names it.
	th := &ResumeClient{Prologue: "p", Static: thief, PeerStatic: s.Public}
	th.SetSession(NewSession(orig.ID, nil))
	got, resumed := connect(th)
	if resumed || got.ID == orig.ID {
		t.Errorf("another key resumed %s", orig.ID)
	}
}

func TestClosingASessionEndsTheFarStreamWithEOF(t *testing.T) {
	c, s := keys(t)
	sstreams := make(chan io.ReadWriteCloser, 1)
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll,
		OnSession: func(se *Session, _ Accepted) { sstreams <- se.Stream() }}
	var cs io.ReadWriteCloser
	cl := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public, OnSession: func(se *Session) { cs = se.Stream() }}
	ca, sa, _ := dropPair()
	go sv.Serve(t.Context(), sa)
	if _, _, err := cl.Connect(t.Context(), ca); err != nil {
		t.Fatal(err)
	}
	ss := <-sstreams
	io.WriteString(cs, "last")
	cs.Close()
	b, err := io.ReadAll(ss)
	if err != nil || string(b) != "last" {
		t.Errorf("%q %v", b, err)
	}
}

func TestARemovedKeysSessionsAreClosed(t *testing.T) {
	c, s := keys(t)
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll}
	cl := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public}
	ca, sa, _ := dropPair()
	served := make(chan struct{})
	go func() { sv.Serve(t.Context(), sa); close(served) }()
	se, _, err := cl.Connect(t.Context(), ca)
	if err != nil {
		t.Fatal(err)
	}
	<-served // the session is registered before it is looked for
	sv.CloseWhere(func(x *Session) bool { return bytes.Equal(x.Peer, c.Public) }, errors.New("removed"))
	<-se.Done()
	if _, err := se.Closed(); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Errorf("%v", err)
	}
}

// LastRecv moves on every frame from the peer, acks included: a side
// that only sends (bulk data one way) still sees the peer alive by the
// acks of that data, with nothing extra on the wire. A fleet Manager's
// ping asks only when it is old.
func TestLastRecvMovesOnThePeersAcksAlone(t *testing.T) {
	c, s := keys(t)
	sstreams := make(chan io.ReadWriteCloser, 1)
	sv := &ResumeServer{Prologue: "p", Static: s, Verify: allowAll,
		OnSession: func(se *Session, _ Accepted) { sstreams <- se.Stream() }}
	var cs io.ReadWriteCloser
	cl := &ResumeClient{Prologue: "p", Static: c, PeerStatic: s.Public, OnSession: func(se *Session) { cs = se.Stream() }}
	ca, sa, _ := dropPair()
	go sv.Serve(t.Context(), sa)
	se, _, err := cl.Connect(t.Context(), ca)
	if err != nil {
		t.Fatal(err)
	}
	ss := <-sstreams
	before := se.LastRecv()
	// Only the client sends data; the server's side writes nothing but
	// the acks of what it reads.
	go io.Copy(io.Discard, ss)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(10 * time.Second)
	for se.LastRecv().Equal(before) {
		if _, err := io.WriteString(cs, "data"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("LastRecv never moved on the peer's acks")
		}
		<-tick.C
	}
}
