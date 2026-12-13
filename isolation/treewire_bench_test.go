package isolation

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// What design §1 buys, measured: a tree pushed by a 1.0 end (a plain tar,
// 64 KiB of window) against this build (gzip, 1 MiB), over a link with a
// round trip and a rate. A stream moves at most one window per round trip,
// so on aw4's links the 1.0 push was window-bound, not bandwidth-bound.

// delayLink is two conns joined by a link of one-way delay d and rate bps
// each way (bytes per second): a round trip of 2d, with queueing.
func delayLink(d time.Duration, bps float64) (net.Conn, net.Conn) {
	a, a2 := net.Pipe()
	b2, b := net.Pipe()
	go delayPump(a2, b2, d, bps)
	go delayPump(b2, a2, d, bps)
	return a, b
}

func delayPump(src, dst net.Conn, d time.Duration, bps float64) {
	type chunk struct {
		b  []byte
		at time.Time
	}
	ch := make(chan chunk, 1<<14)
	go func() {
		defer close(ch)
		next := time.Now()
		for {
			buf := make([]byte, 64<<10)
			n, err := src.Read(buf)
			if n > 0 {
				now := time.Now()
				if next.Before(now) {
					next = now
				}
				next = next.Add(time.Duration(float64(n) / bps * float64(time.Second)))
				ch <- chunk{buf[:n], next.Add(d)}
			}
			if err != nil {
				return
			}
		}
	}()
	for c := range ch {
		if w := time.Until(c.at); w > 0 {
			time.Sleep(w) // the link's delay: this is the model, not a wait for a condition
		}
		if _, err := dst.Write(c.b); err != nil {
			break
		}
	}
	dst.Close()
}

// windowOnly is this build without tree.gzip: the window's share of the
// gain, apart from compression's.
func windowOnly() peerConfig {
	c := newPeerConfig(LinkOptions{})
	c.features = legacyConfig().features
	return c
}

// benchTree is about size bytes of this module's source as a tar.
func benchTree(b *testing.B, size int) []byte {
	src := sourceTree(b, 2<<20)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for copyN := 0; buf.Len() < size; copyN++ {
		for name, body := range src {
			tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("c%d/%s", copyN, name), Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

func benchPush(b *testing.B, rw io.ReadWriteCloser, cfg peerConfig, tree []byte, dirOf func(i int) string) {
	r := &RemoteScope{mux: newClientMux(), owns: true}
	p, err := dialPeer(context.Background(), rw, r.mux.handle, cfg)
	if err != nil {
		b.Fatal(err)
	}
	r.conn.Store(&scopeConn{p: p})
	defer r.Close()
	b.SetBytes(int64(len(tree)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := r.PushTree(context.Background(), dirOf(i), bytes.NewReader(tree)); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	for i := 0; i < b.N; i++ {
		_ = r.Remove(context.Background(), dirOf(i), true)
	}
}

// BenchmarkTreePushOverASlowLink: 8 MiB of source over a 20 ms round trip
// at 100 Mbit/s (aw4's 41.9 MB at 14-15 s is ~64 KiB per 22 ms).
func BenchmarkTreePushOverASlowLink(b *testing.B) {
	tree := benchTree(b, 8<<20)
	for _, c := range []struct {
		name string
		cfg  peerConfig
	}{{"1.0-plain-64KiB", legacyConfig()}, {"window-only-plain-1MiB", windowOnly()}, {"1.1-gzip-1MiB", newPeerConfig(LinkOptions{})}} {
		b.Run(c.name, func(b *testing.B) {
			local := NewLocalScope(LocalConfig{Dir: b.TempDir()})
			defer local.Close()
			dir := b.TempDir()
			a, s := delayLink(10*time.Millisecond, 12.5e6)
			srv := Accept(s, "box", Identity{ID: "me", Owner: true}, newServer(ServeConfig{Scope: local, Tree: local}, nil).handle)
			defer srv.Close()
			benchPush(b, a, c.cfg, tree, func(i int) string { return filepath.Join(dir, strconv.Itoa(i)) })
		})
	}
}

// BenchmarkTreePushOverSSH is the same push to a real far end: set
// ISOLATION_PUSH_SSH to a command whose stdio is a box agent (this test
// binary's `box`), e.g. `ssh host 'cd dir && ./isolation.test box'`, and
// ISOLATION_PUSH_DIR to an absolute directory there for the trees (each is
// removed after).
func BenchmarkTreePushOverSSH(b *testing.B) {
	cmd := os.Getenv("ISOLATION_PUSH_SSH")
	if cmd == "" {
		b.Skip("ISOLATION_PUSH_SSH is not set")
	}
	base := os.Getenv("ISOLATION_PUSH_DIR")
	if !filepath.IsAbs(base) {
		b.Fatal("ISOLATION_PUSH_DIR is not an absolute path")
	}
	size := 40 << 20
	if s, err := strconv.Atoi(os.Getenv("ISOLATION_PUSH_MB")); err == nil {
		size = s << 20
	}
	tree := benchTree(b, size)
	for _, c := range []struct {
		name string
		cfg  peerConfig
	}{{"1.0-plain-64KiB", legacyConfig()}, {"window-only-plain-1MiB", windowOnly()}, {"1.1-gzip-1MiB", newPeerConfig(LinkOptions{})}} {
		b.Run(c.name, func(b *testing.B) {
			x := exec.Command("sh", "-c", cmd)
			x.Stderr = os.Stderr
			in, _ := x.StdinPipe()
			out, _ := x.StdoutPipe()
			if err := x.Start(); err != nil {
				b.Fatal(err)
			}
			defer x.Wait()
			benchPush(b, cmdLink{out, in}, c.cfg, tree, func(i int) string { return filepath.Join(base, c.name+"-"+strconv.Itoa(i)) })
		})
	}
}

type cmdLink struct {
	io.ReadCloser
	w io.WriteCloser
}

func (c cmdLink) Write(b []byte) (int, error) { return c.w.Write(b) }
func (c cmdLink) Close() error                { c.w.Close(); return c.ReadCloser.Close() }
