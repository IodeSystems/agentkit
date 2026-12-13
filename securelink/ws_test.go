package securelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// wsServer serves WSAccept with opts; each accepted Conn goes to conns.
func wsServer(t *testing.T, tlsOn bool, opts WSOptions) (*httptest.Server, chan Conn, chan error) {
	t.Helper()
	conns, errs := make(chan Conn, 4), make(chan error, 4)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := WSAccept(w, r, opts)
		if err != nil {
			errs <- err
			return
		}
		conns <- c
	})
	var srv *httptest.Server
	if tlsOn {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, conns, errs
}

func wsURL(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/link"
}

func clientTLS(srv *httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &tls.Config{RootCAs: pool, ServerName: "example.com"}
}

func TestANoiseLinkRunsOverWSS(t *testing.T) {
	srv, conns, _ := wsServer(t, true, WSOptions{PingEvery: -1})
	c, s := keys(t)
	rc := make(chan *Transport, 1)
	go func() {
		tr, _, err := Respond(context.Background(), <-conns, RespConfig{Prologue: "p", Static: s, Verify: allowAll})
		if err != nil {
			t.Error(err)
		}
		rc <- tr
	}()
	wc, err := WSDial(t.Context(), wsURL(srv), WSOptions{TLSConfig: clientTLS(srv), PingEvery: -1})
	if err != nil {
		t.Fatal(err)
	}
	ct, _, err := Initiate(t.Context(), wc, InitConfig{Prologue: "p", Static: c, PeerStatic: s.Public})
	if err != nil {
		t.Fatal(err)
	}
	st := <-rc
	defer ct.Close()
	big := bytes.Repeat([]byte("x"), MaxPlain)
	for _, m := range [][]byte{[]byte("hello"), big, {}} {
		if err := ct.Write(m); err != nil {
			t.Fatal(err)
		}
		got, err := st.Read()
		if err != nil || !bytes.Equal(got, m) {
			t.Fatalf("%d bytes: %v", len(m), err)
		}
	}
	st.Close()
	if _, err := ct.Read(); err == nil {
		t.Fatal("read after the peer closed")
	}
}

func TestOriginIsNoneOrTheServersOwnOnly(t *testing.T) {
	own := "https://trust.example.com"
	srv, conns, errs := wsServer(t, false, WSOptions{Origin: own, PingEvery: -1})
	for _, o := range []string{"", own, "HTTPS://Trust.Example.com:443"} {
		c, err := WSDial(t.Context(), wsURL(srv), WSOptions{Origin: o, PingEvery: -1})
		if err != nil {
			t.Fatalf("origin %q: %v", o, err)
		}
		c.Close()
		(<-conns).Close()
	}
	for _, o := range []string{"https://evil.example", "http://trust.example.com", "https://trust.example.com:8443", "null"} {
		_, err := WSDial(t.Context(), wsURL(srv), WSOptions{Origin: o, PingEvery: -1})
		var pb *ProxyBlockedError
		if !errors.As(err, &pb) || pb.Status != 403 {
			t.Fatalf("origin %q: %v, want a 403", o, err)
		}
		if err := <-errs; !errors.Is(err, ErrWSOrigin) {
			t.Fatalf("origin %q: server said %v", o, err)
		}
	}
	// A server with no own origin accepts only requests with none.
	srv2, _, _ := wsServer(t, false, WSOptions{PingEvery: -1})
	if _, err := WSDial(t.Context(), wsURL(srv2), WSOptions{Origin: own, PingEvery: -1}); !errors.Is(err, ErrBlockedByProxy) {
		t.Fatalf("an origin at a server with none configured: %v", err)
	}
}

func TestA302OrA403AtUpgradeIsBlockedByProxy(t *testing.T) {
	for _, status := range []int{302, 403} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status == 302 {
				w.Header().Set("Location", "https://sso.example/login")
			}
			w.WriteHeader(status)
		}))
		_, err := WSDial(t.Context(), wsURL(srv), WSOptions{})
		var pb *ProxyBlockedError
		if !errors.As(err, &pb) || pb.Status != status || !errors.Is(err, ErrBlockedByProxy) {
			t.Errorf("%d: %v", status, err)
		}
		if status == 302 && pb.Location != "https://sso.example/login" {
			t.Errorf("302 Location %q", pb.Location)
		}
		srv.Close()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	if _, err := WSDial(t.Context(), wsURL(srv), WSOptions{}); err == nil || errors.Is(err, ErrBlockedByProxy) {
		t.Errorf("500: %v", err)
	}
}

// rawClient upgrades by hand, so a test writes frames the adapter would
// never send.
func rawClient(t *testing.T, srv *httptest.Server) (net.Conn, *bufio.Reader) {
	t.Helper()
	nc, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	io.WriteString(nc, "GET /link HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("%v %v", resp, err)
	}
	return nc, br
}

// wsFrame is a client frame: masked unless unmasked is set.
func wsFrame(fin bool, op byte, payload []byte, unmasked bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	var m byte = 0x80
	if unmasked {
		m = 0
	}
	out := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		out = append(out, m|byte(n))
	case n <= 0xFFFF:
		out = append(out, m|126, byte(n>>8), byte(n))
	default:
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(n))
		out = append(append(out, m|127), e[:]...)
	}
	if unmasked {
		return append(out, payload...)
	}
	key := [4]byte{1, 2, 3, 4}
	out = append(out, key[:]...)
	for i, c := range payload {
		out = append(out, c^key[i%4])
	}
	return out
}

func serverRead(t *testing.T, raw ...[]byte) ([]byte, error) {
	t.Helper()
	srv, conns, _ := wsServer(t, false, WSOptions{PingEvery: -1})
	nc, br := rawClient(t, srv)
	c := <-conns
	defer c.Close()
	go func() {
		for _, r := range raw {
			if _, err := nc.Write(r); err != nil {
				return
			}
		}
	}()
	go io.Copy(io.Discard, br) // pongs and the close frame
	return c.ReadMessage()
}

func TestAFrameOverTheNoiseMaximumIsRefusedBeforeItsPayloadIsRead(t *testing.T) {
	// Only the header: the payload it announces never comes. A reader
	// that waited for it would hang; one that allocated it would take
	// 1 GiB.
	hdr := []byte{0x82, 0x80 | 127, 0, 0, 0, 0, 0x40, 0, 0, 0, 1, 2, 3, 4}
	if _, err := serverRead(t, hdr); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("a 1 GiB frame: %v", err)
	}
	if _, err := serverRead(t, wsFrame(true, wsOpBinary, make([]byte, MaxMessage+1), false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("a 65536-byte frame: %v", err)
	}
	if got, err := serverRead(t, wsFrame(true, wsOpBinary, make([]byte, MaxMessage), false)); err != nil || len(got) != MaxMessage {
		t.Fatalf("a 65535-byte frame: %d %v", len(got), err)
	}
	// Fragments of a message are capped as a whole.
	half := make([]byte, MaxMessage/2+1)
	if _, err := serverRead(t, wsFrame(false, wsOpBinary, half, false), wsFrame(true, wsOpCont, half, false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("a fragmented message over the cap: %v", err)
	}
	if got, err := serverRead(t, wsFrame(false, wsOpBinary, []byte("ab"), false), wsFrame(true, wsOpCont, []byte("cd"), false)); err != nil || string(got) != "abcd" {
		t.Fatalf("a fragmented message: %q %v", got, err)
	}
}

func TestAFragmentedControlFrameIsRefused(t *testing.T) {
	if _, err := serverRead(t, wsFrame(false, wsOpPing, []byte("x"), false), wsFrame(true, wsOpBinary, []byte("ok"), false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("a fragmented ping: %v", err)
	}
	if _, err := serverRead(t, wsFrame(true, wsOpPing, make([]byte, 126), false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("a 126-byte ping: %v", err)
	}
	// A whole ping between fragments is fine (§5.4).
	if got, err := serverRead(t, wsFrame(false, wsOpBinary, []byte("a"), false), wsFrame(true, wsOpPing, nil, false), wsFrame(true, wsOpCont, []byte("b"), false)); err != nil || string(got) != "ab" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestAnUnmaskedClientFrameOrATextMessageIsRefused(t *testing.T) {
	if _, err := serverRead(t, wsFrame(true, wsOpBinary, []byte("hi"), true)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("unmasked: %v", err)
	}
	if _, err := serverRead(t, wsFrame(true, wsOpText, []byte("hi"), false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("text: %v", err)
	}
	if _, err := serverRead(t, wsFrame(true, wsOpBinary|0x40, []byte("hi"), false)); !errors.Is(err, ErrWSProtocol) {
		t.Fatalf("RSV1: %v", err)
	}
}

func waitAnswered(t *testing.T, c *wsConn, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.mu.Lock()
		a, sent := c.awaiting, c.pings
		c.mu.Unlock()
		if sent == n && !a {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the ping was never answered")
		}
		runtime.Gosched()
	}
}

func TestPingsAnsweredKeepTheLinkAndAMissedPongClosesIt(t *testing.T) {
	srv, conns, _ := wsServer(t, false, WSOptions{PingEvery: -1})
	tick := make(chan time.Time)
	cc, err := WSDial(t.Context(), wsURL(srv), WSOptions{tick: tick})
	if err != nil {
		t.Fatal(err)
	}
	sc := <-conns
	defer sc.Close()
	reads := make(chan error, 1)
	go func() { _, err := cc.ReadMessage(); reads <- err }() // sees the pongs
	go func() { _, _ = sc.ReadMessage() }()                  // answers the pings
	for i := range 3 {
		tick <- time.Now()
		waitAnswered(t, cc.(*wsConn), i+1)
	}
	if err := cc.WriteMessage([]byte("alive")); err != nil {
		t.Fatalf("after answered pings: %v", err)
	}

	// A server that upgrades and then never reads (a half-open link).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(nc)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.WriteString(nc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+
			wsAccept(req.Header.Get("Sec-WebSocket-Key"))+"\r\n\r\n")
		go io.Copy(io.Discard, br) // reads, never answers
	}()
	tick2 := make(chan time.Time)
	dc, err := WSDial(t.Context(), "ws://"+ln.Addr().String()+"/link", WSOptions{tick: tick2})
	if err != nil {
		t.Fatal(err)
	}
	dead := make(chan error, 1)
	go func() { _, err := dc.ReadMessage(); dead <- err }()
	tick2 <- time.Now() // ping
	tick2 <- time.Now() // still unanswered: closed
	if err := <-dead; !errors.Is(err, ErrPongMissed) {
		t.Fatalf("a missed pong: %v", err)
	}
	if err := dc.WriteMessage([]byte("x")); err == nil {
		t.Fatal("a write after a missed pong")
	}
}

func TestPingIntervalIsCappedUnderTheProxyTimeout(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: defaultPingEvery, time.Minute: MaxPingEvery, 5 * time.Second: 5 * time.Second} {
		if got := (WSOptions{PingEvery: in}).pingEvery(); got != want {
			t.Errorf("%v: %v, want %v", in, got, want)
		}
	}
}

func TestWSDialRefusesOtherSchemes(t *testing.T) {
	for _, u := range []string{"http://x/link", "unix:///tmp/s", "wss:///nohost"} {
		if _, err := WSDial(t.Context(), u, WSOptions{}); err == nil {
			t.Errorf("%s dialed", u)
		}
	}
}
