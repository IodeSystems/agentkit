package isolation

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

func TestDialAndExposeBridgeTCP(t *testing.T) {
	s := NewLocalScope(LocalConfig{})
	// Expose: a listener "in the box" whose connections go to an upstream.
	up, _ := net.Listen("tcp", "127.0.0.1:0")
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "upstream\n")
			c.Close()
		}
	}()
	x, err := s.Expose(t.Context(), "tcp", "127.0.0.1:0", func(ctx context.Context) (Conn, error) {
		return net.Dial("tcp", up.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	addr := x.(interface{ Addr() net.Addr }).Addr().String()
	c, err := s.Dial(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "upstream\n" {
		t.Errorf("%q", line)
	}
}

func TestExposeBridgesUDPPerPeer(t *testing.T) {
	s := NewLocalScope(LocalConfig{})
	echo, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		b := make([]byte, 100)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(append([]byte("echo:"), b[:n]...), from)
		}
	}()
	x, err := s.Expose(t.Context(), "udp", "127.0.0.1:0", func(ctx context.Context) (Conn, error) {
		return net.Dial("udp", echo.LocalAddr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	addr := x.(interface{ Addr() net.Addr }).Addr().String()
	c, _ := s.Dial(t.Context(), "udp", addr)
	c.Write([]byte("hi"))
	b := make([]byte, 100)
	n, err := c.Read(b)
	if err != nil || string(b[:n]) != "echo:hi" {
		t.Errorf("%q %v", b[:n], err)
	}
}

func TestListenersFindsAListeningSocketAndItsJob(t *testing.T) {
	s := NewLocalScope(LocalConfig{Env: []string{"PATH=" + os.Getenv("PATH")}})
	defer s.Close()
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc/net")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	ls, err := s.Listeners(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		if l.Proto == "tcp" && l.Port == port {
			if l.PID != os.Getpid() {
				t.Errorf("pid %d, want %d", l.PID, os.Getpid())
			}
			return
		}
	}
	t.Errorf("port %d not in %+v", port, ls)
}

func TestAStdioMCPServerIsProxiedAndKilledOnClose(t *testing.T) {
	s := NewLocalScope(LocalConfig{Env: []string{"PATH=" + os.Getenv("PATH")}})
	if err := s.SetMCPServers(t.Context(), []MCPServer{{Name: "cat", Command: []string{"cat"}}}); err != nil {
		t.Fatal(err)
	}
	conn, err := s.MCP(t.Context(), "cat")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn.Stdio, "{\"jsonrpc\":\"2.0\"}\n")
	line, _ := bufio.NewReader(conn.Stdio).ReadString('\n')
	if !strings.Contains(line, "jsonrpc") {
		t.Errorf("%q", line)
	}
	conn.Stdio.Close()
	if _, err := s.MCP(t.Context(), "nope"); err == nil {
		t.Error("an unconfigured server started")
	}
}

func TestEventsReplayFromASeqThenStream(t *testing.T) {
	s := NewLocalScope(LocalConfig{})
	s.Record(Event{Kind: "a"})
	s.Record(Event{Kind: "b"})
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan string, 4)
	go s.Events(ctx, 2, func(e Event) { got <- e.Kind })
	if k := <-got; k != "b" {
		t.Errorf("replay from 2: %s", k)
	}
	s.Record(Event{Kind: "c"})
	if k := <-got; k != "c" {
		t.Errorf("live: %s", k)
	}
	cancel()
}

// A client that half-closes after its request (nc -N, HTTP/1.0 clients)
// still gets the reply, in process and over a link.
func TestAHalfClosedConnectionStillGetsItsReply(t *testing.T) {
	eachScope(t, func(t *testing.T, s Scope, _ *LocalScope) {
		srv, _ := net.Listen("tcp", "127.0.0.1:0")
		defer srv.Close()
		go func() {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			req, _ := io.ReadAll(c) // reads to the client's half close
			io.WriteString(c, "reply-to:"+string(req))
			c.Close()
		}()
		c, err := s.Dial(t.Context(), "tcp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "req")
		c.(interface{ CloseWrite() error }).CloseWrite()
		got, _ := io.ReadAll(c)
		if string(got) != "reply-to:req" {
			t.Errorf("%q", got)
		}
	})
}
