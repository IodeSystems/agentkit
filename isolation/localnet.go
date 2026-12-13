package isolation

// A scope's network access on this machine, from inside the box's network
// namespace (the box agent runs there): Dial, Expose and Listeners. The
// rules (network.go) are the netns firewall's to enforce; these are the
// access paths through it.

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

func checkNetwork(network string) error {
	switch network {
	case "tcp", "udp":
		return nil
	}
	return fmt.Errorf("isolation: network %q is not tcp or udp", network)
}

func localDial(ctx context.Context, network, addr string) (Conn, error) {
	if err := checkNetwork(network); err != nil {
		return nil, err
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// localExpose listens at addr and bridges every connection (tcp) or peer
// (udp) to a conn from dial.
func localExpose(ctx context.Context, network, addr string, dial func(context.Context) (Conn, error)) (io.Closer, error) {
	if err := checkNetwork(network); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &exposure{cancel: cancel}
	if network == "tcp" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			cancel()
			return nil, err
		}
		x.closers = append(x.closers, ln)
		x.addr = ln.Addr()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					up, err := dial(ctx)
					if err != nil {
						c.Close()
						return
					}
					x.track(c, up)
					pipe(c, up)
				}()
			}
		}()
		return x, nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		cancel()
		return nil, err
	}
	x.closers = append(x.closers, pc)
	x.addr = pc.LocalAddr()
	go func() {
		peers := map[string]Conn{}
		var mu sync.Mutex
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			up := peers[from.String()]
			if up == nil {
				up, err = dial(ctx)
				if err != nil {
					mu.Unlock()
					continue
				}
				peers[from.String()] = up
				x.track(up)
				go func(up Conn, from net.Addr) {
					rb := make([]byte, 65535)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						_, _ = pc.WriteTo(rb[:n], from)
					}
				}(up, from)
			}
			mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	return x, nil
}

type exposure struct {
	cancel  context.CancelFunc
	addr    net.Addr
	mu      sync.Mutex
	closers []io.Closer
}

// Addr is where the exposure listens (a ":0" request's real port).
func (x *exposure) Addr() net.Addr { return x.addr }

func (x *exposure) track(cs ...io.Closer) {
	x.mu.Lock()
	x.closers = append(x.closers, cs...)
	x.mu.Unlock()
}

func (x *exposure) Close() error {
	x.cancel()
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, c := range x.closers {
		_ = c.Close()
	}
	x.closers = nil
	return nil
}

// pipe copies both ways. One direction's end is passed on as a half close
// (CloseWrite) where the other side has one (tcp, a link stream), so a
// client that shuts its sending after a request still gets the reply;
// both are closed once both directions are done. With no half close, the
// first end closes both, as before.
func pipe(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst io.ReadWriteCloser, src io.Reader) {
		_, _ = io.Copy(dst, src)
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		} else {
			a.Close()
			b.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}

// localListeners reads the sockets listening in this network namespace,
// owners from /proc/*/fd.
func localListeners(ctx context.Context, owner func(pid int) (ws, job string)) ([]Listener, error) {
	if runtime.GOOS != "linux" {
		// /proc/net is Linux's; an empty list would claim nothing listens.
		return nil, fmt.Errorf("isolation: listeners on %s: %w", runtime.GOOS, ErrNotImplemented)
	}
	inodes := map[string]int{}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", p.Name(), "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join("/proc", p.Name(), "fd", fd.Name()))
			if err == nil && strings.HasPrefix(l, "socket:[") {
				inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = pid
			}
		}
	}
	var out []Listener
	for _, f := range []struct {
		file, proto string
		v6          bool
	}{{"/proc/net/tcp", "tcp", false}, {"/proc/net/tcp6", "tcp", true}, {"/proc/net/udp", "udp", false}, {"/proc/net/udp6", "udp", true}} {
		fh, err := os.Open(f.file)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 {
				continue
			}
			state := fl[3]
			if f.proto == "tcp" && state != "0A" { // LISTEN
				continue
			}
			if f.proto == "udp" && !strings.HasSuffix(fl[2], ":0000") {
				continue // connected, not bound to listen
			}
			ip, port, ok := parseProcAddr(fl[1], f.v6)
			if !ok {
				continue
			}
			l := Listener{Proto: f.proto, Addr: net.JoinHostPort(ip.String(), strconv.Itoa(port)), Port: port, PID: inodes[fl[9]]}
			if l.PID != 0 && owner != nil {
				l.Workspace, l.Job = owner(l.PID)
			}
			out = append(out, l)
		}
		fh.Close()
	}
	return out, nil
}

// parseProcAddr reads /proc/net's "0100007F:1F90": a little-endian (per
// 32-bit word) hex address and a hex port.
func parseProcAddr(s string, v6 bool) (net.IP, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return nil, 0, false
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b), int(port), true
}
